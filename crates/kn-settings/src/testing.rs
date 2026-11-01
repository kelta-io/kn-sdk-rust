//! An in-memory [`LayerSource`] for tests (feature `testing`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use futures::FutureExt as _;
use futures::future::BoxFuture;
use kn_db::TenantId;

use crate::model::{Layers, TenantLayer};
use crate::source::{LayerSource, SettingsError};

/// Layers held in memory; tests change them and count the loads.
#[derive(Debug, Default)]
pub struct StaticLayers {
    platform: Mutex<Layers>,
    tenants: Mutex<HashMap<TenantId, TenantLayer>>,
    platform_loads: AtomicUsize,
    tenant_loads: AtomicUsize,
}

impl StaticLayers {
    /// A source answering `platform`.
    pub fn new(platform: Layers) -> Self {
        Self {
            platform: Mutex::new(platform),
            ..Self::default()
        }
    }

    /// Replaces the platform layers.
    pub fn set_platform(&self, layers: Layers) {
        *self.platform.lock().unwrap_or_else(PoisonError::into_inner) = layers;
    }

    /// Changes the platform layers in place.
    pub fn update_platform(&self, f: impl FnOnce(&mut Layers)) {
        f(&mut self.platform.lock().unwrap_or_else(PoisonError::into_inner));
    }

    /// Replaces one tenant's layer.
    pub fn set_tenant(&self, tenant: TenantId, layer: TenantLayer) {
        self.tenants
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(tenant, layer);
    }

    /// How many platform loads ran.
    pub fn platform_loads(&self) -> usize {
        self.platform_loads.load(Ordering::SeqCst)
    }

    /// How many tenant loads ran.
    pub fn tenant_loads(&self) -> usize {
        self.tenant_loads.load(Ordering::SeqCst)
    }

    /// The current platform layers.
    pub fn platform_now(&self) -> Layers {
        self.platform.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// The current layer of `tenant`: its stored one, else an empty one with no edition.
    pub fn tenant_now(&self, tenant: TenantId) -> TenantLayer {
        self.tenants
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&tenant)
            .cloned()
            .unwrap_or_else(|| TenantLayer {
                tenant_id: tenant.as_uuid(),
                edition: None,
                values: Vec::new(),
            })
    }
}

impl LayerSource for StaticLayers {
    fn platform(&self) -> BoxFuture<'_, Result<Layers, SettingsError>> {
        self.platform_loads.fetch_add(1, Ordering::SeqCst);
        let layers = self.platform_now();
        async move { Ok(layers) }.boxed()
    }

    fn tenant(&self, tenant: TenantId) -> BoxFuture<'_, Result<TenantLayer, SettingsError>> {
        self.tenant_loads.fetch_add(1, Ordering::SeqCst);
        let layer = self.tenant_now(tenant);
        async move { Ok(layer) }.boxed()
    }
}
