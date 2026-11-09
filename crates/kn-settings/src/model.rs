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

/// The fixed resolution order, lowest scope first (spec p1/04 → Resolution contract).
pub const RESOLUTION_ORDER: [Scope; 5] = [Scope::User, Scope::Profile, Scope::Tenant, Scope::Tier, Scope::Platform];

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
    /// Where values may be stored; order is ignored.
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
    /// `core` or `module:<id>`: the package the definition comes from.
    pub owner: String,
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
/// `tenant` only; core's own [`crate::LayerSource`] adds its profile values (spec p2/23).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantValue {
    /// [`Scope::Tenant`] or [`Scope::Profile`].
    pub scope: Scope,
    /// The profile, exactly when `scope` is [`Scope::Profile`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<Uuid>,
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
