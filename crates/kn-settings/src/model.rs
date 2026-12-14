//! The wire types: kn-protocol `schemas/settings/settings-layers.v1.schema.json` and the
//! definition and tier schemas it references.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

/// Where a value applies. Resolution always runs [`RESOLUTION_ORDER`]; a definition only
/// narrows it with `allowedScopes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// One user's value (spec p2/23): read in the request's transaction, never cached.
    User,
    /// One profile's value (spec p2/23): part of the tenant snapshot.
    Profile,
    /// A node's value (kn-dev spec p9/08): part of the tenant snapshot, resolved through the
    /// caller's node path, nearest first. `rename_all` would say `orgnode`.
    #[serde(rename = "org-node")]
    OrgNode,
    /// The tenant's value.
    Tenant,
    /// The value of the tenant's tier.
    Tier,
    /// The platform value.
    Platform,
}

impl Scope {
    /// The name in the API and in storage.
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::User => "user",
            Scope::Profile => "profile",
            Scope::OrgNode => "org-node",
            Scope::Tenant => "tenant",
            Scope::Tier => "tier",
            Scope::Platform => "platform",
        }
    }

    /// The scope named `name`.
    pub fn parse(name: &str) -> Option<Self> {
        RESOLUTION_ORDER.into_iter().find(|s| s.as_str() == name)
    }
}

/// The fixed resolution order, lowest scope first (spec p1/04 → Resolution contract; kn-dev spec
/// p9/08 R1 puts the node between the profile and the tenant).
pub const RESOLUTION_ORDER: [Scope; 6] = [
    Scope::User,
    Scope::Profile,
    Scope::OrgNode,
    Scope::Tenant,
    Scope::Tier,
    Scope::Platform,
];

/// Who may read a setting's effective value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Exposure {
    /// Any signed-in user of the tenant (`/api/me/settings`).
    Client,
    /// Callers with `VIEW_SETUP`.
    Admin,
    /// Platform admins only.
    Platform,
}

/// The permission a tenant-scope write needs when a definition names none.
pub const DEFAULT_WRITE_PERMISSION: &str = "CUSTOMIZE_APPLICATION";

/// `allowedScopes` without the names this build does not know (kn-dev spec p9/08 C1).
fn known_scopes<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<Scope>, D::Error> {
    #[derive(Deserialize)]
    enum Named {
        #[serde(rename = "user")]
        User,
        #[serde(rename = "profile")]
        Profile,
        #[serde(rename = "org-node")]
        OrgNode,
        #[serde(rename = "tenant")]
        Tenant,
        #[serde(rename = "tier")]
        Tier,
        #[serde(rename = "platform")]
        Platform,
        #[serde(other)]
        Unknown,
    }
    let names = Vec::<Named>::deserialize(deserializer)?;
    Ok(names
        .into_iter()
        .filter_map(|name| match name {
            Named::User => Some(Scope::User),
            Named::Profile => Some(Scope::Profile),
            Named::OrgNode => Some(Scope::OrgNode),
            Named::Tenant => Some(Scope::Tenant),
            Named::Tier => Some(Scope::Tier),
            Named::Platform => Some(Scope::Platform),
            Named::Unknown => None,
        })
        .collect())
}

fn default_write_permission() -> String {
    DEFAULT_WRITE_PERMISSION.to_owned()
}

/// One setting definition (`setting-definition.v1`, with `owner`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Definition {
    /// The key; its first segment is the namespace.
    pub key: String,
    /// Display label.
    pub label: String,
    /// Help text.
    #[serde(default)]
    pub description: String,
    /// Groups settings for search and the editor.
    pub category: String,
    /// The JSON Schema (the allowed subset) every value passes.
    pub schema: Value,
    /// The effective value when no scope holds one.
    pub default: Value,
    /// Where values may be stored; order is ignored. A scope name this build does not know is
    /// dropped (kn-dev spec p9/08 C1): a process built before a scope existed still loads the
    /// definitions that name it, during a rolling deploy and after.
    #[serde(deserialize_with = "known_scopes")]
    pub allowed_scopes: Vec<Scope>,
    /// Who may read the effective value.
    pub exposure: Exposure,
    /// The permission a tenant-scope write needs.
    #[serde(default = "default_write_permission")]
    pub write_permission: String,
    /// A user may write their own user value.
    #[serde(default)]
    pub user_editable: bool,
    /// A tenant-scope write also needs the platform-admin grant.
    #[serde(default)]
    pub protected: bool,
    /// A guard setting: a PAT may not write it (spec p2/31 R49).
    #[serde(default)]
    pub guard: bool,
    /// A local setting (kn-dev spec p3/15 C2): its values are this environment's own, in no tree,
    /// export or plan. Only with `allowed_scopes` `[tenant]`.
    #[serde(default)]
    pub local: bool,
    /// How node values combine along a path (kn-dev spec p9/09 R24, C15): `None` takes the
    /// nearest value (kn-dev spec p9/08 R1); a [`Combine`] folds the base value (tenant, tier,
    /// platform or default) and every node value of the path, so a child node only tightens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub combine: Option<Combine>,
    /// `core` or `module:<id>`: the package the definition comes from.
    pub owner: String,
}

/// How a definition's node values combine with each other and with the base value (kn-dev spec
/// p9/09 R24). `null` values hold nothing and are skipped; when every value is `null` the result
/// is `null`. A value of another JSON type than the operator takes is skipped too.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Combine {
    /// Arrays: the items every non-null value holds, in the order of the nearest value.
    Intersect,
    /// Arrays: every item any value holds, in order of first appearance from the base up.
    Union,
    /// Booleans: `true` when any value is.
    Any,
    /// Numbers: the largest.
    Max,
    /// Numbers: the smallest above zero, or `0` when none is (`0` means "never", as a maximum
    /// password age does).
    MinNonzero,
}

impl Combine {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Combine::Intersect => "intersect",
            Combine::Union => "union",
            Combine::Any => "any",
            Combine::Max => "max",
            Combine::MinNonzero => "min-nonzero",
        }
    }

    /// Folds `values` (the base first, then the path from the root down, or in any order: every
    /// operator is commutative but for the order of an array's items).
    pub fn fold<'v>(self, values: impl IntoIterator<Item = &'v Value>) -> Value {
        let mut present = values.into_iter().filter(|v| !v.is_null());
        match self {
            Combine::Intersect => {
                let mut arrays = present.filter_map(Value::as_array);
                let Some(first) = arrays.next() else {
                    return Value::Null;
                };
                let mut kept: Vec<Value> = first.clone();
                for array in arrays {
                    kept.retain(|item| array.contains(item));
                }
                Value::Array(kept)
            }
            Combine::Union => {
                let mut seen = false;
                let mut all: Vec<Value> = Vec::new();
                for array in present.filter_map(Value::as_array) {
                    seen = true;
                    for item in array {
                        if !all.contains(item) {
                            all.push(item.clone());
                        }
                    }
                }
                if seen { Value::Array(all) } else { Value::Null }
            }
            Combine::Any => {
                let mut seen = false;
                let mut any = false;
                for flag in present.filter_map(Value::as_bool) {
                    seen = true;
                    any |= flag;
                }
                if seen { Value::Bool(any) } else { Value::Null }
            }
            Combine::Max => present
                .filter(|v| v.is_number())
                .max_by(|a, b| number(a).total_cmp(&number(b)))
                .cloned()
                .unwrap_or(Value::Null),
            Combine::MinNonzero => {
                let numbers: Vec<&Value> = present.by_ref().filter(|v| v.is_number()).collect();
                if numbers.is_empty() {
                    return Value::Null;
                }
                numbers
                    .iter()
                    .filter(|v| number(v) > 0.0)
                    .min_by(|a, b| number(a).total_cmp(&number(b)))
                    .map_or_else(|| Value::from(0), |v| (*v).clone())
            }
        }
    }
}

fn number(value: &Value) -> f64 {
    value.as_f64().unwrap_or(0.0)
}

impl Definition {
    /// Whether values may be stored at `scope`.
    pub fn allows(&self, scope: Scope) -> bool {
        self.allowed_scopes.contains(&scope)
    }
}

/// One tier (`tier.v1`, with `id`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tier {
    /// The platform-assigned id tier values reference.
    pub id: Uuid,
    /// The upper-case code a tenant's `edition` names.
    pub code: String,
    /// Display label.
    pub label: String,
}

/// A platform or tier value (`settings-layers.v1` → `platformValue`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformValue {
    /// [`Scope::Platform`] or [`Scope::Tier`].
    pub scope: Scope,
    /// The tier, exactly when `scope` is [`Scope::Tier`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier_id: Option<Uuid>,
    /// The setting key.
    pub key: String,
    /// The stored value; JSON `null` is a value.
    pub value: Value,
}

/// A tenant's stored value (`settings-layers.v1` → `tenantLayer.values`). The wire carries scope
/// `tenant` only; core's own [`crate::LayerSource`] adds its profile values (spec p2/23) and its
/// node values (kn-dev spec p9/08).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantValue {
    /// [`Scope::Tenant`], [`Scope::Profile`] or [`Scope::OrgNode`].
    pub scope: Scope,
    /// The profile, exactly when `scope` is [`Scope::Profile`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<Uuid>,
    /// The node, exactly when `scope` is [`Scope::OrgNode`] (never the root: its values are the
    /// tenant's, kn-dev spec p9/08 R2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_node_id: Option<Uuid>,
    /// The setting key.
    pub key: String,
    /// The stored value; JSON `null` is a value.
    pub value: Value,
}

/// One tenant's layer: its edition as stored and its values.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantLayer {
    /// The tenant.
    pub tenant_id: Uuid,
    /// The tenant row's `edition` as stored; `None` when the tenant has no row.
    pub edition: Option<String>,
    /// The tenant's values.
    pub values: Vec<TenantValue>,
}

/// The answer of `GET /internal/settings/layers`: the platform layers, and a tenant's layer when
/// the request named one.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Layers {
    /// Definitions under the requested prefixes.
    pub definitions: Vec<Definition>,
    /// Every tier.
    pub tiers: Vec<Tier>,
    /// Platform and tier values under the requested prefixes.
    pub values: Vec<PlatformValue>,
    /// The tenant's layer, when asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<TenantLayer>,
}

/// Whether `key` starts with one of `prefixes`; every key when `prefixes` is empty.
pub fn under_prefixes(key: &str, prefixes: &[String]) -> bool {
    prefixes.is_empty() || prefixes.iter().any(|p| key.starts_with(p.as_str()))
}

/// The tier code an `edition` names: trimmed and upper case; `None` when blank.
pub fn edition_code(edition: Option<&str>) -> Option<String> {
    let trimmed = edition?.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_uppercase())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::json;

    use super::*;

    /// Kn-dev spec p9/08 C1: the wire name is `org-node`, not `rename_all`'s `orgnode`.
    #[test]
    fn org_node_wire_name() {
        assert_eq!(serde_json::to_value(Scope::OrgNode).unwrap(), json!("org-node"));
        assert_eq!(
            serde_json::from_value::<Scope>(json!("org-node")).unwrap(),
            Scope::OrgNode
        );
        assert_eq!(Scope::parse("org-node"), Some(Scope::OrgNode));
        assert_eq!(Scope::OrgNode.as_str(), "org-node");
        assert!(serde_json::from_value::<Scope>(json!("orgnode")).is_err());
    }

    /// Kn-dev spec p9/08 C1: a scope this build does not know is dropped from `allowedScopes`.
    #[test]
    fn an_unknown_scope_is_dropped() {
        let definition: Definition = serde_json::from_value(json!({
            "key": "a.b", "label": "a", "category": "x", "schema": {}, "default": 1,
            "allowedScopes": ["tenant", "galaxy", "org-node"], "exposure": "client", "owner": "core"
        }))
        .unwrap();
        assert_eq!(definition.allowed_scopes, vec![Scope::Tenant, Scope::OrgNode]);
        assert!(definition.allows(Scope::OrgNode));
    }
}
