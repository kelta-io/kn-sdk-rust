//! Resolution: the lowest allowed scope with a value wins, else the default (spec p1/04 →
//! Resolution contract). Memory only: no I/O, no await.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use kn_db::TenantId;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use uuid::Uuid;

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
    /// The user's own value.
    User(Uuid),
    /// The value of the user's profile.
    Profile(Uuid),
    /// The value of a node of the caller's path: the nearest that holds one (kn-dev spec p9/08).
    OrgNode(Uuid),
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
            Source::User(_) => Scope::User.as_str(),
            Source::Profile(_) => Scope::Profile.as_str(),
            Source::OrgNode(_) => Scope::OrgNode.as_str(),
            Source::Tenant(_) => Scope::Tenant.as_str(),
            Source::Tier(_) => Scope::Tier.as_str(),
            Source::Platform => Scope::Platform.as_str(),
            Source::Default => "default",
        }
    }

    /// The scope id as the API shows it: a user, profile, node or tenant id, a tier code or
    /// `platform`; `None` for the default.
    pub fn scope_id(&self) -> Option<String> {
        match self {
            Source::User(id) | Source::Profile(id) | Source::OrgNode(id) => Some(id.to_string()),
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

impl SourceDoc {
    /// The source as a caller's own read shows it (`/api/me/**`, kn-dev spec p9/08 R10): a value
    /// from a node names no node, so a caller never learns an ancestor's id.
    pub fn own(source: Source<'_>) -> Self {
        Self {
            scope: source.scope(),
            scope_id: match source {
                Source::OrgNode(_) => None,
                other => other.scope_id(),
            },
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

/// What a lookup resolves against: the registry, for a tenant context that tenant's snapshot,
/// and when given a caller's profile and own values. Cheap to clone; holds no lock.
#[derive(Clone, Debug)]
pub struct View {
    registry: Arc<Registry>,
    tenant: Option<Arc<TenantSnapshot>>,
    profile: Option<Uuid>,
    nodes: Arc<[Uuid]>,
    /// The combined node values of the definitions with `combine` (kn-dev spec p9/09 R24), each
    /// with the nearest node of the path that holds a value: computed once in
    /// [`View::with_nodes`], only for keys a node of the path holds.
    combined: Arc<HashMap<String, (Value, Uuid)>>,
    user: Option<(Uuid, Arc<HashMap<String, Value>>)>,
}

impl View {
    /// A view of `registry`, for `tenant` when given.
    pub fn new(registry: Arc<Registry>, tenant: Option<Arc<TenantSnapshot>>) -> Self {
        Self {
            registry,
            tenant,
            profile: None,
            nodes: Arc::from([]),
            combined: Arc::new(HashMap::new()),
            user: None,
        }
    }

    /// This view for a caller of `profile`: its values come from the tenant snapshot.
    #[must_use]
    pub fn with_profile(mut self, profile: Option<Uuid>) -> Self {
        self.profile = profile;
        self
    }

    /// This view at a node (kn-dev spec p9/08 R1, C4): `path` is the node and its ancestors below
    /// the root, nearest first, read in the request's transaction (nothing caches it). An empty
    /// path (a root binding, a module's principal, a platform job) skips the node step. The
    /// tenant's own id (the root) is never part of a path and is dropped if given.
    #[must_use]
    pub fn with_nodes(mut self, path: Vec<Uuid>) -> Self {
        let root = self.tenant().map(|t| t.as_uuid());
        self.nodes = path.into_iter().filter(|node| Some(*node) != root).collect();
        self.combined = Arc::new(self.combine_nodes());
        self
    }

    /// Kn-dev spec p9/09 R24, C15: for each definition with `combine` that allows the node scope,
    /// the fold of its base value (tenant, tier, platform or default: never a profile or user
    /// value) and every value the path's nodes hold, with the nearest such node. A key no node of
    /// the path holds is left out: its effective value is the base, as resolution finds it.
    fn combine_nodes(&self) -> HashMap<String, (Value, Uuid)> {
        let mut combined = HashMap::new();
        let Some(snapshot) = self.tenant.as_ref() else {
            return combined;
        };
        if self.nodes.is_empty() {
            return combined;
        }
        for definition in self.registry.definitions() {
            let Some(combine) = definition.combine else {
                continue;
            };
            if !definition.allows(Scope::OrgNode) {
                continue;
            }
            let key = definition.key.as_str();
            let held: Vec<(Uuid, &Value)> = self
                .nodes
                .iter()
                .filter_map(|node| snapshot.node_value(*node, key).map(|value| (*node, value)))
                .collect();
            let Some(nearest) = held.first().map(|(node, _)| *node) else {
                continue;
            };
            let base = self.base(definition);
            // The base, then the path from the root down: `intersect` keeps the base's order.
            let values = std::iter::once(base).chain(held.iter().rev().map(|(_, value)| *value));
            combined.insert(key.to_owned(), (combine.fold(values), nearest));
        }
        combined
    }

    /// The value of `definition` without the user, profile and node steps.
    fn base<'s>(&'s self, definition: &'s Definition) -> &'s Value {
        [Scope::Tenant, Scope::Tier, Scope::Platform]
            .into_iter()
            .filter(|scope| definition.allows(*scope))
            .find_map(|scope| self.stored(scope, &definition.key))
            .map_or(&definition.default, |found| found.value)
    }

    /// The node path this view resolves through, nearest first.
    pub fn nodes(&self) -> &[Uuid] {
        &self.nodes
    }

    /// This view for `user`, whose own `values` the caller read in the request's transaction
    /// (spec p2/23 C3: nothing caches them).
    #[must_use]
    pub fn with_user(mut self, user: Uuid, values: HashMap<String, Value>) -> Self {
        self.user = Some((user, Arc::new(values)));
        self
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
            Scope::User => {
                let (user, values) = self.user.as_ref()?;
                values.get(key).map(|value| Effective {
                    value,
                    source: Source::User(*user),
                })
            }
            Scope::Profile => {
                let profile = self.profile?;
                self.tenant
                    .as_ref()?
                    .profile_value(profile, key)
                    .map(|value| Effective {
                        value,
                        source: Source::Profile(profile),
                    })
            }
            Scope::OrgNode => {
                let snapshot = self.tenant.as_ref()?;
                if self.registry.definition(key).is_some_and(|d| d.combine.is_some()) {
                    // Kn-dev spec p9/09 R24: the fold along the path, sourced at the nearest
                    // node that holds a value.
                    return self.combined.get(key).map(|(value, node)| Effective {
                        value,
                        source: Source::OrgNode(*node),
                    });
                }
                self.nodes.iter().find_map(|node| {
                    snapshot.node_value(*node, key).map(|value| Effective {
                        value,
                        source: Source::OrgNode(*node),
                    })
                })
            }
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
            if scope == Scope::OrgNode {
                // One entry per node of the path, nearest first (kn-dev spec p9/08 R5).
                let Some(snapshot) = self.tenant.as_ref() else {
                    continue;
                };
                for node in self.nodes.iter() {
                    let value = snapshot.node_value(*node, key).cloned();
                    chain.push(ChainEntry {
                        scope: scope.as_str(),
                        scope_id: Some(node.to_string()),
                        set: Some(value.is_some()),
                        value,
                    });
                }
                continue;
            }
            let scope_id = match scope {
                Scope::User => self.user.as_ref().map(|(user, _)| user.to_string()),
                Scope::Profile => self.profile.filter(|_| self.tenant.is_some()).map(|p| p.to_string()),
                Scope::OrgNode => None,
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
            local: false,
            combine: None,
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
                            profile_id: None,
                            org_node_id: None,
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

    /// Spec p2/23 R8: user, profile, tenant, tier, platform, default, each with its source.
    #[test]
    fn precedence_walks_every_scope() {
        let key = "query.page-size.default";
        let scopes = [Scope::Platform, Scope::Tier, Scope::Tenant, Scope::Profile, Scope::User];
        let defs = vec![definition(key, &scopes, json!(20))];
        let (profile, other, user) = (Uuid::from_u128(21), Uuid::from_u128(22), Uuid::from_u128(23));
        let base = view(
            defs,
            &[(key, json!(25))],
            &[(key, json!(30))],
            Some(("FREE", &[(key, json!(50))])),
        );
        let snapshot = base.snapshot().unwrap();
        let mut layer = snapshot.to_layer(&[]);
        layer.values.push(TenantValue {
            scope: Scope::Profile,
            profile_id: Some(profile),
            org_node_id: None,
            key: key.into(),
            value: json!(60),
        });
        let tenant = snapshot.tenant();
        let base = View::new(
            Arc::new(base.registry().clone()),
            Some(Arc::new(TenantSnapshot::new(tenant, layer))),
        );

        assert_eq!(base.effective(key).unwrap().source, Source::Tenant(tenant));
        let of_profile = base.clone().with_profile(Some(profile));
        let effective = of_profile.effective(key).unwrap();
        assert_eq!(effective.value, &json!(60));
        assert_eq!(effective.source, Source::Profile(profile));
        assert_eq!(effective.source.scope_id(), Some(profile.to_string()));
        assert_eq!(
            base.clone().with_profile(Some(other)).effective(key).unwrap().source,
            Source::Tenant(tenant),
            "another profile's value does not apply"
        );

        let values = HashMap::from([(key.to_owned(), json!(70))]);
        let of_user = of_profile.clone().with_user(user, values);
        let effective = of_user.effective(key).unwrap();
        assert_eq!(effective.value, &json!(70));
        assert_eq!(effective.source, Source::User(user));
        assert_eq!(effective.source.scope(), "user");
        let chain: Vec<&str> = of_user.chain(key).unwrap().iter().map(|e| e.scope).collect();
        assert_eq!(chain, ["user", "profile", "tenant", "tier", "platform", "default"]);

        assert_eq!(
            of_profile
                .with_user(user, HashMap::new())
                .effective(key)
                .unwrap()
                .source,
            Source::Profile(profile),
            "no user value: the profile's"
        );
    }

    /// A view of `key` (every scope but user allowed) with a tenant value, a profile value of
    /// profile 21 and node values at nodes 31 (`a`) and 32 (`b`), node 32 the child of 31.
    fn noded(key: &str) -> View {
        let scopes = [
            Scope::Platform,
            Scope::Tier,
            Scope::Tenant,
            Scope::OrgNode,
            Scope::Profile,
        ];
        let base = view(
            vec![definition(key, &scopes, json!("d"))],
            &[],
            &[],
            Some(("FREE", &[(key, json!("tenant"))])),
        );
        let snapshot = base.snapshot().unwrap();
        let mut layer = snapshot.to_layer(&[]);
        let stored = |scope, profile_id, org_node_id, value: &str| TenantValue {
            scope,
            profile_id,
            org_node_id,
            key: key.into(),
            value: json!(value),
        };
        layer
            .values
            .push(stored(Scope::Profile, Some(Uuid::from_u128(21)), None, "profile"));
        layer
            .values
            .push(stored(Scope::OrgNode, None, Some(Uuid::from_u128(31)), "a"));
        layer
            .values
            .push(stored(Scope::OrgNode, None, Some(Uuid::from_u128(32)), "b"));
        // A node value naming the root is not a node value (kn-dev spec p9/08 R2).
        layer
            .values
            .push(stored(Scope::OrgNode, None, Some(snapshot.tenant().as_uuid()), "root"));
        View::new(
            Arc::new(base.registry().clone()),
            Some(Arc::new(TenantSnapshot::new(snapshot.tenant(), layer))),
        )
    }

    /// Kn-dev spec p9/08 R1, C3: user, profile, org-node, tenant.
    #[test]
    fn org_node_sits_between_profile_and_tenant() {
        let key = "ui.brand.name";
        let (a, b) = (Uuid::from_u128(31), Uuid::from_u128(32));
        let base = noded(key);
        let at_a = base.clone().with_nodes(vec![a]);
        let effective = at_a.effective(key).unwrap();
        assert_eq!(effective.value, &json!("a"));
        assert_eq!(effective.source, Source::OrgNode(a));
        assert_eq!(effective.source.scope(), "org-node");
        assert_eq!(effective.source.scope_id(), Some(a.to_string()));
        assert_eq!(SourceDoc::own(effective.source).scope_id, None, "/api/me names no node");
        let with_profile = at_a.clone().with_profile(Some(Uuid::from_u128(21)));
        assert_eq!(
            with_profile.effective(key).unwrap().source,
            Source::Profile(Uuid::from_u128(21))
        );
        let chain: Vec<(&str, Option<String>)> = with_profile
            .with_nodes(vec![b, a])
            .chain(key)
            .unwrap()
            .into_iter()
            .map(|e| (e.scope, e.scope_id))
            .collect();
        assert_eq!(
            chain.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
            [
                "profile", "org-node", "org-node", "tenant", "tier", "platform", "default"
            ]
        );
        assert_eq!(chain[1].1, Some(b.to_string()), "nearest first");
        assert_eq!(chain[2].1, Some(a.to_string()));
    }

    /// Kn-dev spec p9/08 R1: the first node of the path that holds a value wins.
    #[test]
    fn the_nearest_node_wins() {
        let key = "ui.brand.name";
        let (a, b, below) = (Uuid::from_u128(31), Uuid::from_u128(32), Uuid::from_u128(33));
        let base = noded(key);
        let deep = base.clone().with_nodes(vec![below, b, a]);
        let effective = deep.effective(key).unwrap();
        assert_eq!(effective.source, Source::OrgNode(b));
        assert_eq!(effective.value, &json!("b"));
        let skipping = base.clone().with_nodes(vec![below, a]);
        assert_eq!(skipping.effective(key).unwrap().source, Source::OrgNode(a));
        let sibling = base.with_nodes(vec![Uuid::from_u128(40)]);
        let sibling = sibling.effective(key).unwrap();
        assert_eq!(sibling.source.scope(), "tenant", "another subtree's values never apply");
    }

    /// Kn-dev spec p9/08 R1, R2: no path (a root binding, a module, a platform job) resolves as
    /// before; the root in a path is dropped, and a definition without `org-node` skips the step.
    #[test]
    fn no_path_resolves_as_before() {
        let key = "ui.brand.name";
        let base = noded(key);
        assert_eq!(base.effective(key).unwrap().value, &json!("tenant"));
        let tenant = base.tenant().unwrap().as_uuid();
        let rooted = base.clone().with_nodes(vec![tenant]);
        assert!(rooted.nodes().is_empty());
        assert_eq!(rooted.effective(key).unwrap().value, &json!("tenant"));
        assert!(!rooted.chain(key).unwrap().iter().any(|e| e.scope == "org-node"));

        let narrow = view(
            vec![definition(key, &ALL, json!("d"))],
            &[],
            &[],
            Some(("FREE", &[(key, json!("tenant"))])),
        );
        let mut layer = narrow.snapshot().unwrap().to_layer(&[]);
        layer.values.push(TenantValue {
            scope: Scope::OrgNode,
            profile_id: None,
            org_node_id: Some(Uuid::from_u128(31)),
            key: key.into(),
            value: json!("a"),
        });
        let tenant = narrow.snapshot().unwrap().tenant();
        let narrow = View::new(
            Arc::new(narrow.registry().clone()),
            Some(Arc::new(TenantSnapshot::new(tenant, layer))),
        )
        .with_nodes(vec![Uuid::from_u128(31)]);
        assert_eq!(
            narrow.effective(key).unwrap().value,
            &json!("tenant"),
            "org-node not allowed"
        );
    }

    /// Kn-dev spec p9/09 R24, C15: a definition with `combine` folds the base and every node
    /// value of the path, so a child only tightens; a key no node holds is the base; a sibling's
    /// value never applies.
    #[test]
    fn combine_along_the_path() {
        use crate::model::Combine;
        let (a, b, below, sibling) = (
            Uuid::from_u128(31),
            Uuid::from_u128(32),
            Uuid::from_u128(33),
            Uuid::from_u128(40),
        );
        let scopes = [Scope::Platform, Scope::Tier, Scope::Tenant, Scope::OrgNode];
        let with = |key: &str, combine: Combine, default: Value| {
            let mut d = definition(key, &scopes, default);
            d.combine = Some(combine);
            d
        };
        let definitions = vec![
            with("p.mfa", Combine::Any, json!(false)),
            with("p.methods", Combine::Intersect, Value::Null),
            with("p.min", Combine::Max, json!(15)),
            with("p.age", Combine::MinNonzero, json!(0)),
            with("p.classes", Combine::Union, json!([])),
        ];
        let base = view(definitions, &[], &[], Some(("FREE", &[("p.min", json!(20))])));
        let snapshot = base.snapshot().unwrap();
        let mut layer = snapshot.to_layer(&[]);
        let mut put = |node: Uuid, key: &str, value: Value| {
            layer.values.push(TenantValue {
                scope: Scope::OrgNode,
                profile_id: None,
                org_node_id: Some(node),
                key: key.into(),
                value,
            });
        };
        put(a, "p.mfa", json!(true));
        put(b, "p.mfa", json!(false));
        put(a, "p.methods", json!(["sso", "password"]));
        put(b, "p.methods", json!(["sso", "other"]));
        put(a, "p.min", json!(18));
        put(b, "p.min", json!(30));
        put(a, "p.age", json!(90));
        put(b, "p.age", json!(0));
        put(b, "p.classes", json!(["digit"]));
        put(a, "p.classes", json!(["symbol", "digit"]));
        put(sibling, "p.mfa", json!(true));
        let tenant = snapshot.tenant();
        let base = View::new(
            Arc::new(base.registry().clone()),
            Some(Arc::new(TenantSnapshot::new(tenant, layer))),
        );
        let deep = base.clone().with_nodes(vec![below, b, a]);
        let value = |v: &View, key: &str| v.effective(key).unwrap().value.clone();
        assert_eq!(value(&deep, "p.mfa"), json!(true), "a child's false does not loosen");
        assert_eq!(
            deep.effective("p.mfa").unwrap().source,
            Source::OrgNode(b),
            "nearest holder"
        );
        assert_eq!(value(&deep, "p.methods"), json!(["sso"]));
        assert_eq!(value(&deep, "p.min"), json!(30), "the tenant's 20 is below b's 30");
        assert_eq!(value(&deep, "p.age"), json!(90), "0 is never; the smallest above it");
        assert_eq!(value(&deep, "p.classes"), json!(["symbol", "digit"]));
        let at_a = base.clone().with_nodes(vec![a]);
        assert_eq!(
            value(&at_a, "p.min"),
            json!(20),
            "a's 18 does not loosen the tenant's 20"
        );
        let sibling_view = base.clone().with_nodes(vec![sibling]);
        assert_eq!(
            value(&sibling_view, "p.methods"),
            Value::Null,
            "nothing set: every method"
        );
        assert_eq!(value(&sibling_view, "p.min"), json!(20), "no node value: the base");
        assert_eq!(sibling_view.effective("p.min").unwrap().source.scope(), "tenant");
        let rootless = base.with_nodes(vec![]);
        assert_eq!(value(&rootless, "p.mfa"), json!(false));
    }

    #[test]
    fn fold_operators() {
        use crate::model::Combine;
        assert_eq!(Combine::Intersect.fold([&Value::Null, &Value::Null]), Value::Null);
        assert_eq!(Combine::Any.fold([&Value::Null]), Value::Null);
        assert_eq!(Combine::MinNonzero.fold([&json!(0), &json!(0)]), json!(0));
        assert_eq!(Combine::MinNonzero.fold([&json!(0), &json!(30), &json!(7)]), json!(7));
        assert_eq!(Combine::Max.fold([&json!(3), &Value::Null, &json!("x")]), json!(3));
        assert_eq!(serde_json::to_value(Combine::MinNonzero).unwrap(), json!("min-nonzero"));
    }

    /// A definition narrows the walk at the lower scopes too.
    #[test]
    fn a_user_value_of_a_scope_not_allowed_is_ignored() {
        let key = "query.page-size.default";
        let v = view(vec![definition(key, &ALL, json!(20))], &[], &[], Some(("FREE", &[])))
            .with_user(Uuid::from_u128(23), HashMap::from([(key.to_owned(), json!(70))]));
        assert_eq!(v.effective(key).unwrap().source, Source::Default);
    }

    /// The layers endpoint serves tenant values alone (spec p2/23), and the wire keeps its shape.
    #[test]
    fn a_layer_leaves_profile_and_user_values_out() {
        let tenant = TenantId::from_uuid(Uuid::from_u128(9)).unwrap();
        let value = |scope, profile_id| TenantValue {
            scope,
            profile_id,
            org_node_id: None,
            key: "a.b".into(),
            value: json!(1),
        };
        let snapshot = TenantSnapshot::new(
            tenant,
            TenantLayer {
                tenant_id: tenant.as_uuid(),
                edition: None,
                values: vec![
                    value(Scope::Tenant, None),
                    value(Scope::Profile, Some(Uuid::from_u128(21))),
                    value(Scope::User, None),
                ],
            },
        );
        assert_eq!(
            serde_json::to_value(snapshot.to_layer(&[]).values).unwrap(),
            json!([{"scope": "tenant", "key": "a.b", "value": 1}])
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
