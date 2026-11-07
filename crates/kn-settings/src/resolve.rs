//! Resolution: the lowest allowed scope with a value wins, else the default (spec p1/04 →
//! Resolution contract). Memory only: no I/O, no await.

use std::sync::Arc;
use std::time::Duration;

use kn_db::TenantId;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::model::{Definition, RESOLUTION_ORDER, Scope, Tier};
use crate::registry::{Registry, TenantSnapshot};

/// A lookup failed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LookupError {
    /// No definition has this key.
    #[error("unknown setting {0}")]
    Unknown(String),
    /// The effective value does not have the type the caller asked for.
    #[error("setting {key}: {problem}")]
    Type {
        /// The setting.
        key: String,
        /// What did not match.
        problem: String,
    },
}

/// Where an effective value came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source<'a> {
    /// The tenant's value.
    Tenant(TenantId),
    /// The value of the tenant's tier.
    Tier(&'a Tier),
    /// The platform value.
    Platform,
    /// The definition's default.
    Default,
}

impl Source<'_> {
    /// The scope name: a [`Scope`] name or `default`.
    pub fn scope(&self) -> &'static str {
        match self {
            Source::Tenant(_) => Scope::Tenant.as_str(),
            Source::Tier(_) => Scope::Tier.as_str(),
            Source::Platform => Scope::Platform.as_str(),
            Source::Default => "default",
        }
    }

    /// The scope id as the API shows it: a tenant id, a tier code or `platform`; `None` for the
    /// default.
    pub fn scope_id(&self) -> Option<String> {
        match self {
            Source::Tenant(t) => Some(t.to_string()),
            Source::Tier(t) => Some(t.code.clone()),
            Source::Platform => Some(Scope::Platform.as_str().to_owned()),
            Source::Default => None,
        }
    }
}

/// `{scope, scopeId?}` as the API serves a source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceDoc {
    /// The scope name, or `default`.
    pub scope: &'static str,
    /// The scope id; absent for the default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<String>,
}

impl From<Source<'_>> for SourceDoc {
    fn from(source: Source<'_>) -> Self {
        Self {
            scope: source.scope(),
            scope_id: source.scope_id(),
        }
    }
}

/// An effective value and where it came from.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Effective<'a> {
    /// The value.
    pub value: &'a Value,
    /// Its source.
    pub source: Source<'a>,
}

/// One entry of a setting's chain: an allowed scope the context has an id for, with its stored
/// value or none, then the default.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainEntry {
    /// The scope name, or `default`.
    pub scope: &'static str,
    /// The scope id; absent on the default entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<String>,
    /// Whether the scope holds a value; absent on the default entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub set: Option<bool>,
    /// The stored value when set, or the default on the default entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
}

/// What a lookup resolves against: the registry and, for a tenant context, that tenant's
/// snapshot. Cheap to clone; holds no lock.
#[derive(Clone, Debug)]
pub struct View {
    registry: Arc<Registry>,
    tenant: Option<Arc<TenantSnapshot>>,
}

impl View {
    /// A view of `registry`, for `tenant` when given.
    pub fn new(registry: Arc<Registry>, tenant: Option<Arc<TenantSnapshot>>) -> Self {
        Self { registry, tenant }
    }

    /// The registry.
    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// The tenant, when this is a tenant view.
    pub fn tenant(&self) -> Option<TenantId> {
        self.tenant.as_ref().map(|t| t.tenant())
    }

    /// The tenant's snapshot, when this is a tenant view.
    pub fn snapshot(&self) -> Option<&TenantSnapshot> {
        self.tenant.as_deref()
    }

    /// The tenant's tier: its edition's tier, else `tenancy.default-tier` (R5). `None` with no
    /// tenant, or when neither names a tier.
    pub fn tier(&self) -> Option<&Tier> {
        let snapshot = self.tenant.as_ref()?;
        self.registry.tier_for(snapshot.code())
    }

    /// The definition of `key`.
    pub fn definition(&self, key: &str) -> Option<&Definition> {
        self.registry.definition(key)
    }

    /// The effective value of `key` and its source.
    pub fn effective(&self, key: &str) -> Result<Effective<'_>, LookupError> {
        let definition = self
            .registry
            .definition(key)
            .ok_or_else(|| LookupError::Unknown(key.to_owned()))?;
        for scope in RESOLUTION_ORDER {
            if !definition.allows(scope) {
                continue;
            }
            if let Some(found) = self.stored(scope, key) {
                return Ok(found);
            }
        }
        Ok(Effective {
            value: &definition.default,
            source: Source::Default,
        })
    }

    /// The value stored at `scope` for this context, if the context has an id for that scope.
    fn stored(&self, scope: Scope, key: &str) -> Option<Effective<'_>> {
        match scope {
            // Not stored in Phase 1 (Q29): a context has no profile or user id yet.
            Scope::User | Scope::Profile => None,
            Scope::Tenant => {
                let snapshot = self.tenant.as_ref()?;
                snapshot.value(key).map(|value| Effective {
                    value,
                    source: Source::Tenant(snapshot.tenant()),
                })
            }
            Scope::Tier => {
                let tier = self.tier()?;
                self.registry.tier_value(tier.id, key).map(|value| Effective {
                    value,
                    source: Source::Tier(tier),
                })
            }
            Scope::Platform => self.registry.platform_value(key).map(|value| Effective {
                value,
                source: Source::Platform,
            }),
        }
    }

    /// The chain of `key`: each allowed scope this context has an id for, in resolution order,
    /// then the default.
    pub fn chain(&self, key: &str) -> Result<Vec<ChainEntry>, LookupError> {
        let definition = self
            .registry
            .definition(key)
            .ok_or_else(|| LookupError::Unknown(key.to_owned()))?;
        let mut chain = Vec::new();
        for scope in RESOLUTION_ORDER {
            if !definition.allows(scope) {
                continue;
            }
            let scope_id = match scope {
                Scope::User | Scope::Profile => None,
                Scope::Tenant => self.tenant().map(|t| t.to_string()),
                Scope::Tier => self.tier().map(|t| t.code.clone()),
                Scope::Platform => Some(Scope::Platform.as_str().to_owned()),
            };
            let Some(scope_id) = scope_id else {
                continue;
            };
            let value = self.stored(scope, key).map(|e| e.value.clone());
            chain.push(ChainEntry {
                scope: scope.as_str(),
                scope_id: Some(scope_id),
                set: Some(value.is_some()),
                value,
            });
        }
        chain.push(ChainEntry {
            scope: "default",
            scope_id: None,
            set: None,
            value: Some(definition.default.clone()),
        });
        Ok(chain)
    }

    /// The effective value of `key` as `T`.
    pub fn get<T: DeserializeOwned>(&self, key: &str) -> Result<T, LookupError> {
        let effective = self.effective(key)?;
        T::deserialize(effective.value).map_err(|e| LookupError::Type {
            key: key.to_owned(),
            problem: e.to_string(),
        })
    }

    /// [`View::get`], or `fallback` when the key is unknown or the value has another type. For
    /// consumers whose fallback is the compiled-in default.
    pub fn get_or<T: DeserializeOwned>(&self, key: &str, fallback: T) -> T {
        self.get(key).unwrap_or(fallback)
    }

    /// An integer setting, or `fallback`.
    pub fn u64_or(&self, key: &str, fallback: u64) -> u64 {
        match self.effective(key) {
            Ok(Effective { value, .. }) => value.as_u64().unwrap_or(fallback),
            Err(_) => fallback,
        }
    }

    /// A `-ms` setting as a duration, or `fallback`.
    pub fn millis_or(&self, key: &str, fallback: Duration) -> Duration {
        match self.effective(key) {
            Ok(Effective { value, .. }) => value.as_u64().map_or(fallback, Duration::from_millis),
            Err(_) => fallback,
        }
    }

    /// A `-seconds` setting as a duration, or `fallback`.
    pub fn seconds_or(&self, key: &str, fallback: Duration) -> Duration {
        match self.effective(key) {
            Ok(Effective { value, .. }) => value.as_u64().map_or(fallback, Duration::from_secs),
            Err(_) => fallback,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::json;
    use uuid::Uuid;

    use super::*;
    use crate::model::{Exposure, Layers, PlatformValue, TenantLayer, TenantValue};

    #[test]
    fn guard_defaults_to_false_and_round_trips() {
        let mut value = serde_json::to_value(definition("a.b", &[Scope::Tenant], json!(1))).unwrap();
        assert_eq!(value["guard"], json!(false));
        value.as_object_mut().unwrap().remove("guard");
        let read: Definition = serde_json::from_value(value.clone()).unwrap();
        assert!(!read.guard);
        value["guard"] = json!(true);
        let read: Definition = serde_json::from_value(value).unwrap();
        assert!(read.guard);
    }

    pub(crate) fn definition(key: &str, scopes: &[Scope], default: Value) -> Definition {
        Definition {
            key: key.into(),
            label: key.into(),
            description: String::new(),
            category: "test".into(),
            schema: json!({}),
            default,
            allowed_scopes: scopes.to_vec(),
            exposure: Exposure::Client,
            write_permission: "CUSTOMIZE_APPLICATION".into(),
            user_editable: false,
            protected: false,
            guard: false,
            owner: "core".into(),
        }
    }

    const ALL: [Scope; 3] = [Scope::Platform, Scope::Tier, Scope::Tenant];

    fn tier(code: &str, n: u128) -> Tier {
        Tier {
            id: Uuid::from_u128(n),
            code: code.into(),
            label: code.into(),
        }
    }

    fn view(
        definitions: Vec<Definition>,
        platform: &[(&str, Value)],
        free: &[(&str, Value)],
        tenant: Option<(&str, &[(&str, Value)])>,
    ) -> View {
        let tiers = vec![tier("FREE", 1), tier("PROFESSIONAL", 2)];
        let mut values: Vec<PlatformValue> = platform
            .iter()
            .map(|(k, v)| PlatformValue {
                scope: Scope::Platform,
                tier_id: None,
                key: (*k).into(),
                value: v.clone(),
            })
            .collect();
        values.extend(free.iter().map(|(k, v)| PlatformValue {
            scope: Scope::Tier,
            tier_id: Some(tiers[0].id),
            key: (*k).into(),
            value: v.clone(),
        }));
        let mut definitions = definitions;
        definitions.push(definition(
            "tenancy.default-tier",
            &[Scope::Platform],
            json!("PROFESSIONAL"),
        ));
        let registry = Registry::from_layers(Layers {
            definitions,
            tiers,
            values,
            tenant: None,
        });
        let snapshot = tenant.map(|(edition, values)| {
            let tenant = TenantId::from_uuid(Uuid::from_u128(9)).unwrap();
            Arc::new(TenantSnapshot::new(
                tenant,
                TenantLayer {
                    tenant_id: tenant.as_uuid(),
                    edition: Some(edition.into()),
                    values: values
                        .iter()
                        .map(|(k, v)| TenantValue {
                            scope: Scope::Tenant,
                            key: (*k).into(),
                            value: v.clone(),
                        })
                        .collect(),
                },
            ))
        });
        View::new(Arc::new(registry), snapshot)
    }

    #[test]
    fn lower_scope_wins() {
        let defs = vec![definition("query.page-size.default", &ALL, json!(20))];
        let key = "query.page-size.default";
        let v = view(defs.clone(), &[], &[], Some(("free", &[])));
        assert_eq!(v.effective(key).unwrap().source, Source::Default);
        assert_eq!(v.get::<u64>(key).unwrap(), 20);

        let v = view(defs.clone(), &[(key, json!(25))], &[], Some(("FREE", &[])));
        assert_eq!(v.get::<u64>(key).unwrap(), 25);
        assert_eq!(v.effective(key).unwrap().source, Source::Platform);

        let v = view(
            defs.clone(),
            &[(key, json!(25))],
            &[(key, json!(30))],
            Some((" free ", &[])),
        );
        assert_eq!(v.get::<u64>(key).unwrap(), 30);
        assert_eq!(v.effective(key).unwrap().source.scope_id().as_deref(), Some("FREE"));

        let v = view(
            defs,
            &[(key, json!(25))],
            &[(key, json!(30))],
            Some(("FREE", &[(key, json!(50))])),
        );
        let effective = v.effective(key).unwrap();
        assert_eq!(effective.value, &json!(50));
        assert_eq!(effective.source.scope(), "tenant");
        assert_eq!(
            v.chain(key).unwrap(),
            vec![
                ChainEntry {
                    scope: "tenant",
                    scope_id: Some(Uuid::from_u128(9).to_string()),
                    set: Some(true),
                    value: Some(json!(50)),
                },
                ChainEntry {
                    scope: "tier",
                    scope_id: Some("FREE".into()),
                    set: Some(true),
                    value: Some(json!(30)),
                },
                ChainEntry {
                    scope: "platform",
                    scope_id: Some("platform".into()),
                    set: Some(true),
                    value: Some(json!(25)),
                },
                ChainEntry {
                    scope: "default",
                    scope_id: None,
                    set: None,
                    value: Some(json!(20)),
                },
            ]
        );
    }

    #[test]
    fn missing_scope_id_is_skipped() {
        let key = "query.page-size.default";
        let defs = vec![definition(key, &ALL, json!(20))];
        // No tenant: tenant and tier have no id, so only platform and the default apply.
        let v = view(defs, &[(key, json!(25))], &[(key, json!(30))], None);
        assert_eq!(v.effective(key).unwrap().source, Source::Platform);
        let scopes: Vec<&str> = v.chain(key).unwrap().iter().map(|e| e.scope).collect();
        assert_eq!(scopes, ["platform", "default"]);
        assert_eq!(v.tier(), None);
    }

    #[test]
    fn disallowed_scope_is_skipped() {
        let key = "db.platform-tx.statement-timeout-ms";
        let defs = vec![definition(key, &[Scope::Platform], json!(120_000))];
        let v = view(defs, &[], &[(key, json!(5))], Some(("FREE", &[(key, json!(7))])));
        assert_eq!(
            v.get::<u64>(key).unwrap(),
            120_000,
            "tier and tenant values are not allowed"
        );
        let scopes: Vec<&str> = v.chain(key).unwrap().iter().map(|e| e.scope).collect();
        assert_eq!(scopes, ["platform", "default"]);
    }

    #[test]
    fn object_value_replaces_whole() {
        let key = "ui.map.style";
        let defs = vec![definition(key, &ALL, json!({"style": "dark", "zoom": 3}))];
        let v = view(
            defs,
            &[(key, json!({"style": "light", "zoom": 5, "pitch": 1}))],
            &[],
            Some(("FREE", &[(key, json!({"style": "satellite"}))])),
        );
        assert_eq!(v.effective(key).unwrap().value, &json!({"style": "satellite"}));
    }

    #[test]
    fn json_null_is_a_value() {
        let key = "users.locale.default";
        let defs = vec![definition(key, &ALL, json!("en_US"))];
        let v = view(
            defs,
            &[(key, json!("nl_NL"))],
            &[],
            Some(("FREE", &[(key, Value::Null)])),
        );
        let effective = v.effective(key).unwrap();
        assert_eq!(effective.value, &Value::Null);
        assert_eq!(effective.source.scope(), "tenant");
    }

    #[test]
    fn unknown_edition_and_unknown_key() {
        let key = "query.page-size.default";
        let defs = vec![definition(key, &ALL, json!(20))];
        let v = view(defs, &[], &[(key, json!(30))], Some(("GOLD", &[])));
        assert_eq!(
            v.tier().unwrap().code,
            "PROFESSIONAL",
            "unknown edition: the default tier"
        );
        assert_eq!(v.get::<u64>(key).unwrap(), 20, "the default tier holds no value");
        assert_eq!(v.get::<u64>("nope.nope"), Err(LookupError::Unknown("nope.nope".into())));
        assert!(matches!(v.get::<String>(key), Err(LookupError::Type { .. })));
        assert_eq!(v.u64_or("nope.nope", 3), 3);
    }
}
