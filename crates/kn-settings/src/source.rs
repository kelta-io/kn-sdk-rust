//! Where a [`crate::Settings`] loads from.

use futures::future::BoxFuture;
use kn_db::TenantId;

use crate::model::{Layers, TenantLayer};

/// A load failed.
#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    /// The source could not answer.
    #[error("settings source: {0}")]
    Source(String),
}

impl SettingsError {
    /// A source error from anything printable.
    pub fn source(error: impl std::fmt::Display) -> Self {
        Self::Source(error.to_string())
    }
}

/// Where settings come from: core's tables (core, through `core-settings`) or core's internal
/// layers endpoint ([`crate::HttpLayers`]: kn-edge, kn-identity). Every call reads current
/// data; the caching is [`crate::Settings`]'.
pub trait LayerSource: Send + Sync + 'static {
    /// The platform layers: definitions, tiers, platform and tier values. `tenant` is unset.
    fn platform(&self) -> BoxFuture<'_, Result<Layers, SettingsError>>;

    /// One tenant's layer, read for that tenant only.
    fn tenant(&self, tenant: TenantId) -> BoxFuture<'_, Result<TenantLayer, SettingsError>>;
}
