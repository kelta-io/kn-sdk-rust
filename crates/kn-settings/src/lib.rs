//! Settings: typed runtime knobs with values at platform, tier, tenant, profile and user scope
//! (spec p1/04, p2/23).
//!
//! One crate resolves settings in every process, so resolution never differs: core loads
//! through `core-settings` (its own tables), kn-edge and kn-identity through core's internal
//! layers endpoint ([`HttpLayers`]).
//!
//! Wiring, in `main()`:
//!
//! 1. Build [`Settings::new`] with the process's [`LayerSource`] and a fallback [`Registry`] of
//!    the definitions compiled into the binary.
//! 2. Bind [`Settings::apply`] on the config dispatcher to every name in [`CONFIG_NAMES`],
//!    subscribe, then call [`Settings::load`] in a startup task.
//! 3. Read: [`Settings::platform`] for platform knobs, [`Settings::tenant`] (or the memory-only
//!    [`Settings::cached_tenant`]) for a tenant's effective values, then [`View::get`].
//!
//! A library that takes a knob takes a [`kn_config::Live`] built from these lookups, so it never
//! depends on this crate.

mod cache;
mod http;
mod model;
mod registry;
mod resolve;
mod source;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

pub use cache::{
    BACKSTOP_DEFAULT, BACKSTOP_KEY, CONFIG_NAMES, MAX_TENANTS_DEFAULT, MAX_TENANTS_KEY, SETTING_DEFINITIONS,
    SETTING_PLATFORM_VALUES, SETTING_VALUES, Settings, TENANTS, TIERS,
};
pub use http::{HttpLayers, LAYERS_PATH};
pub use model::{
    Combine, DEFAULT_WRITE_PERMISSION, Definition, Exposure, Layers, PlatformValue, RESOLUTION_ORDER, Scope,
    TenantLayer, TenantValue, Tier, edition_code, under_prefixes,
};
pub use registry::{DEFAULT_TIER_KEY, Registry, TenantSnapshot};
pub use resolve::{ChainEntry, Effective, LookupError, Source, SourceDoc, View};
pub use source::{LayerSource, SettingsError};

#[cfg(test)]
mod bench;
