//! The registry (platform data, indexed) and one tenant's snapshot.

use std::collections::HashMap;

use kn_db::TenantId;
use serde_json::Value;
use uuid::Uuid;

use crate::model::{
    Definition, Layers, PlatformValue, Scope, TenantLayer, TenantValue, Tier, edition_code, under_prefixes,
};

/// The platform setting that names the tier of a tenant whose edition is blank or unknown
/// (spec p1/04 R5, Q28).
pub const DEFAULT_TIER_KEY: &str = "tenancy.default-tier";

/// Every definition, platform value, tier value and tier, indexed for lookups. Immutable: a
/// change builds a new one.
#[derive(Clone, Debug, Default)]
pub struct Registry {
    definitions: HashMap<String, Definition>,
    keys: Vec<String>,
    tiers: Vec<Tier>,
    tier_by_code: HashMap<String, usize>,
    platform: HashMap<String, Value>,
    tier_values: HashMap<Uuid, HashMap<String, Value>>,
    loaded: bool,
}

impl Registry {
    /// The registry a process starts with: the definitions compiled into it, no values. Lookups
    /// answer each definition's default until the first load.
    pub fn fallback(definitions: impl IntoIterator<Item = Definition>) -> Self {
        let mut registry = Self::default();
        for d in definitions {
            registry.definitions.insert(d.key.clone(), d);
        }
        registry.index_keys();
        registry
    }

    fn index_keys(&mut self) {
        self.keys = self.definitions.keys().cloned().collect();
        self.keys.sort_unstable();
    }

    /// The registry of `layers` (its tenant part is ignored). A tier value whose tier is unknown
    /// and a value of an undefined key are dropped.
    pub fn from_layers(layers: Layers) -> Self {
        let mut registry = Self {
            loaded: true,
            ..Self::default()
        };
        for d in layers.definitions {
            registry.definitions.insert(d.key.clone(), d);
        }
        registry.index_keys();
        for (i, tier) in layers.tiers.iter().enumerate() {
            registry.tier_by_code.insert(tier.code.clone(), i);
        }
        registry.tiers = layers.tiers;
        for PlatformValue {
            scope,
            tier_id,
            key,
            value,
        } in layers.values
        {
            if !registry.definitions.contains_key(&key) {
                continue;
            }
            match (scope, tier_id) {
                (Scope::Platform, None) => {
                    registry.platform.insert(key, value);
                }
                (Scope::Tier, Some(tier)) if registry.tiers.iter().any(|t| t.id == tier) => {
                    registry.tier_values.entry(tier).or_default().insert(key, value);
                }
                _ => {}
            }
        }
        registry
    }

    /// The platform layers under `prefixes` (every key when empty), as the internal layers
    /// endpoint serves them.
    pub fn to_layers(&self, prefixes: &[String]) -> Layers {
        let definitions = self
            .definitions()
            .filter(|d| under_prefixes(&d.key, prefixes))
            .cloned()
            .collect();
        let mut values: Vec<PlatformValue> = self
            .platform
            .iter()
            .filter(|(k, _)| under_prefixes(k, prefixes))
            .map(|(key, value)| PlatformValue {
                scope: Scope::Platform,
                tier_id: None,
                key: key.clone(),
                value: value.clone(),
            })
            .collect();
        for (tier, by_key) in &self.tier_values {
            values.extend(
                by_key
                    .iter()
                    .filter(|(k, _)| under_prefixes(k, prefixes))
                    .map(|(key, value)| PlatformValue {
                        scope: Scope::Tier,
                        tier_id: Some(*tier),
                        key: key.clone(),
                        value: value.clone(),
                    }),
            );
        }
        values.sort_by(|a, b| (&a.key, a.tier_id).cmp(&(&b.key, b.tier_id)));
        Layers {
            definitions,
            tiers: self.tiers.clone(),
            values,
            tenant: None,
        }
    }

    /// `false` for the [`Registry::fallback`]: nothing has been loaded yet.
    pub fn is_loaded(&self) -> bool {
        self.loaded
    }

    /// The definition of `key`.
    pub fn definition(&self, key: &str) -> Option<&Definition> {
        self.definitions.get(key)
    }

    /// Every definition, in key order.
    pub fn definitions(&self) -> impl Iterator<Item = &Definition> {
        self.keys.iter().filter_map(|k| self.definitions.get(k))
    }

    /// Every tier, in load order.
    pub fn tiers(&self) -> &[Tier] {
        &self.tiers
    }

    /// The tier with `code` (trimmed, any case).
    pub fn tier(&self, code: &str) -> Option<&Tier> {
        let code = edition_code(Some(code))?;
        self.tier_by_code.get(&code).map(|&i| &self.tiers[i])
    }

    /// The platform value of `key`.
    pub fn platform_value(&self, key: &str) -> Option<&Value> {
        self.platform.get(key)
    }

    /// The value of `key` for `tier`.
    pub fn tier_value(&self, tier: Uuid, key: &str) -> Option<&Value> {
        self.tier_values.get(&tier)?.get(key)
    }

    /// The tier named by the platform setting [`DEFAULT_TIER_KEY`] (its platform value, else its
    /// default); `None` when it names no tier.
    pub fn default_tier(&self) -> Option<&Tier> {
        let value = self
            .platform
            .get(DEFAULT_TIER_KEY)
            .or_else(|| self.definitions.get(DEFAULT_TIER_KEY).map(|d| &d.default))?;
        self.tier(value.as_str()?)
    }

    /// The tier of a tenant whose normalized edition is `code` ([`edition_code`]): that tier,
    /// else the default tier (R5).
    pub fn tier_for(&self, code: Option<&str>) -> Option<&Tier> {
        code.and_then(|c| self.tier_by_code.get(c).map(|&i| &self.tiers[i]))
            .or_else(|| self.default_tier())
    }
}

/// One tenant's values and edition, loaded in its own transaction (core) or from core's
/// internal endpoint. Read-only.
#[derive(Clone, Debug)]
pub struct TenantSnapshot {
    tenant: TenantId,
    edition: Option<String>,
    code: Option<String>,
    values: HashMap<String, Value>,
    profiles: HashMap<Uuid, HashMap<String, Value>>,
    nodes: HashMap<Uuid, HashMap<String, Value>>,
    pub(crate) epoch: (u64, u64),
}

impl TenantSnapshot {
    /// The snapshot of `layer`: its tenant, profile and node values (kn-dev spec p9/08 R8: keyed
    /// by `(node, key)`). A value of any other scope is ignored: a user value is never in a
    /// snapshot (spec p2/23 C3).
    pub fn new(tenant: TenantId, layer: TenantLayer) -> Self {
        let code = edition_code(layer.edition.as_deref());
        let mut values = HashMap::new();
        let mut profiles: HashMap<Uuid, HashMap<String, Value>> = HashMap::new();
        let mut nodes: HashMap<Uuid, HashMap<String, Value>> = HashMap::new();
        for stored in layer.values {
            match (stored.scope, stored.profile_id, stored.org_node_id) {
                (Scope::Tenant, _, _) => {
                    values.insert(stored.key, stored.value);
                }
                (Scope::Profile, Some(profile), _) => {
                    profiles.entry(profile).or_default().insert(stored.key, stored.value);
                }
                // The root's id is the tenant's, and its values are the tenant values (R2).
                (Scope::OrgNode, _, Some(node)) if node != tenant.as_uuid() => {
                    nodes.entry(node).or_default().insert(stored.key, stored.value);
                }
                _ => {}
            }
        }
        Self {
            tenant,
            edition: layer.edition,
            code,
            values,
            profiles,
            nodes,
            epoch: (0, 0),
        }
    }

    /// The tenant.
    pub fn tenant(&self) -> TenantId {
        self.tenant
    }

    /// The tenant's `edition` as stored.
    pub fn edition(&self) -> Option<&str> {
        self.edition.as_deref()
    }

    /// The tenant value of `key`.
    pub fn value(&self, key: &str) -> Option<&Value> {
        self.values.get(key)
    }

    /// The value of `key` for `profile`.
    pub fn profile_value(&self, profile: Uuid, key: &str) -> Option<&Value> {
        self.profiles.get(&profile)?.get(key)
    }

    /// The value of `key` at `node` itself, not inherited (kn-dev spec p9/08).
    pub fn node_value(&self, node: Uuid, key: &str) -> Option<&Value> {
        self.nodes.get(&node)?.get(key)
    }

    /// The layer this snapshot serves other processes, its tenant values under `prefixes`: the
    /// edge and kn-identity read no profile or node value (spec p2/23; kn-dev spec p9/08 R21:
    /// node values reach another process only through core's effective route).
    pub fn to_layer(&self, prefixes: &[String]) -> TenantLayer {
        let mut values: Vec<TenantValue> = self
            .values
            .iter()
            .filter(|(k, _)| under_prefixes(k, prefixes))
            .map(|(key, value)| TenantValue {
                scope: Scope::Tenant,
                profile_id: None,
                org_node_id: None,
                key: key.clone(),
                value: value.clone(),
            })
            .collect();
        values.sort_by(|a, b| a.key.cmp(&b.key));
        TenantLayer {
            tenant_id: self.tenant.as_uuid(),
            edition: self.edition.clone(),
            values,
        }
    }

    pub(crate) fn code(&self) -> Option<&str> {
        self.code.as_deref()
    }
}
