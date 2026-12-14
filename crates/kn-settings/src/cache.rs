//! [`Settings`]: the registry, the tenant snapshot cache and the config handler that keeps them
//! current (spec p1/04 → Cache and invalidation contract).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock};
use std::time::{Duration, Instant};

use kn_config::Live;
use kn_db::TenantId;
use kn_nats::config::{ConfigDelivery, ConfigRegistry};

use crate::registry::{Registry, TenantSnapshot};
use crate::resolve::View;
use crate::source::{LayerSource, SettingsError};

/// The tenant values collection: a tenant event drops that tenant's snapshot.
pub const SETTING_VALUES: &str = "setting-values";
/// The tenants collection: a tenant row change (its edition) drops that tenant's snapshot.
pub const TENANTS: &str = "tenants";
/// The platform resource of platform and tier values: reloads the registry.
pub const SETTING_PLATFORM_VALUES: &str = "setting-platform-values";
/// The platform resource of definitions: reloads the registry.
pub const SETTING_DEFINITIONS: &str = "setting-definitions";
/// The platform resource of tiers: reloads the registry and drops every snapshot.
pub const TIERS: &str = "tiers";
/// Every name the settings handler is bound to, in `main()`, on the config dispatcher.
pub const CONFIG_NAMES: [&str; 5] = [
    SETTING_VALUES,
    TENANTS,
    SETTING_PLATFORM_VALUES,
    SETTING_DEFINITIONS,
    TIERS,
];

/// The setting that bounds the tenant snapshot cache.
pub const MAX_TENANTS_KEY: &str = "settings.cache.max-tenants";
/// Its default.
pub const MAX_TENANTS_DEFAULT: u64 = 10_000;
/// The time to live of every NATS-invalidated cache entry (C11).
pub const BACKSTOP_KEY: &str = "cache.backstop-ttl-seconds";
/// Its default.
pub const BACKSTOP_DEFAULT: Duration = Duration::from_secs(600);

/// A tenant load that keeps racing invalidations gives up caching after this many tries and
/// answers its last, fresh, result.
const MAX_LOAD_TRIES: usize = 3;

/// The settings of one process. Clone it freely: clones share the caches.
///
/// Lookups ([`Settings::platform`], [`Settings::cached_tenant`], the [`View`] methods) are
/// memory only. Two paths change the caches (agent guide rule 3): [`Settings::apply`], the
/// config handler, which replaces the registry or drops snapshots, and the read-through load of
/// [`Settings::tenant`], which only fills an absent snapshot. Nothing else can.
#[derive(Clone)]
pub struct Settings {
    inner: Arc<Inner>,
}

struct Inner {
    source: Arc<dyn LayerSource>,
    fallback: Arc<Registry>,
    registry: OnceLock<ConfigRegistry<Registry>>,
    init: tokio::sync::Mutex<()>,
    tenants: RwLock<TenantCache>,
    epochs: Mutex<Epochs>,
    gates: Mutex<HashMap<TenantId, Arc<tokio::sync::Mutex<()>>>>,
    /// When the read of the newest successful registry load or reload started. A platform event
    /// this process held before that instant is already in the registry (see [`Settings::apply`]).
    read_from: Mutex<Option<Instant>>,
}

impl Inner {
    /// Records a successful registry read that started at `started`.
    fn read(&self, started: Instant) {
        let mut read_from = self.read_from.lock().unwrap_or_else(PoisonError::into_inner);
        *read_from = Some(read_from.map_or(started, |at| at.max(started)));
    }

    /// Whether a successful registry read started after this process held `delivery`.
    fn covers(&self, delivery: &ConfigDelivery) -> bool {
        let Some(held) = delivery.received_at() else {
            return false;
        };
        self.read_from
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some_and(|started| held < started)
    }
}

/// The tenant snapshots: at most `capacity`, each for at most `ttl` after its load. A read is a
/// map lookup under a read lock with no bookkeeping, so its cost never spikes; the rare insert
/// (a miss) drops expired entries, then the oldest, when the map is full.
struct TenantCache {
    entries: HashMap<TenantId, (Arc<TenantSnapshot>, Instant)>,
    capacity: u64,
    ttl: Duration,
}

impl TenantCache {
    fn new(capacity: u64, ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            capacity,
            ttl,
        }
    }

    fn get(&self, tenant: TenantId) -> Option<Arc<TenantSnapshot>> {
        let (snapshot, loaded) = self.entries.get(&tenant)?;
        (loaded.elapsed() < self.ttl).then(|| snapshot.clone())
    }

    fn insert(&mut self, tenant: TenantId, snapshot: Arc<TenantSnapshot>) {
        let full = |entries: &HashMap<_, _>| u64::try_from(entries.len()).unwrap_or(u64::MAX) >= self.capacity;
        if !self.entries.contains_key(&tenant) && full(&self.entries) {
            let ttl = self.ttl;
            self.entries.retain(|_, (_, loaded)| loaded.elapsed() < ttl);
            while full(&self.entries) {
                let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, (_, loaded))| *loaded)
                    .map(|(t, _)| *t)
                else {
                    break;
                };
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(tenant, (snapshot, Instant::now()));
    }
}

/// The stale fill guard (C12): a global generation (bumped by a flush) and a counter per
/// tenant (bumped by a tenant event), both bumped before the entry goes.
#[derive(Default)]
struct Epochs {
    generation: u64,
    tenants: HashMap<TenantId, u64>,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("loaded", &self.is_loaded())
            .finish_non_exhaustive()
    }
}

impl Settings {
    /// Settings loaded from `source`. Until [`Settings::load`] succeeds, lookups answer from
    /// `fallback`: the definitions compiled into the binary, so each key resolves to its default.
    pub fn new(source: Arc<dyn LayerSource>, fallback: Registry) -> Self {
        let cache = TenantCache::new(MAX_TENANTS_DEFAULT, BACKSTOP_DEFAULT);
        Self {
            inner: Arc::new(Inner {
                source,
                fallback: Arc::new(fallback),
                registry: OnceLock::new(),
                init: tokio::sync::Mutex::new(()),
                tenants: RwLock::new(cache),
                epochs: Mutex::new(Epochs::default()),
                gates: Mutex::new(HashMap::new()),
                read_from: Mutex::new(None),
            }),
        }
    }

    /// The startup load of the registry. Subscribe the config handler first: an event that
    /// arrives during the load is applied after it. A second call does nothing.
    pub async fn load(&self) -> Result<(), SettingsError> {
        let _init = self.inner.init.lock().await;
        if self.inner.registry.get().is_some() {
            return Ok(());
        }
        let started = Instant::now();
        let registry = Registry::from_layers(self.inner.source.platform().await?);
        self.inner.read(started);
        let _ = self.inner.registry.set(ConfigRegistry::new(registry));
        self.reshape_cache();
        Ok(())
    }

    /// Whether the startup load has succeeded.
    pub fn is_loaded(&self) -> bool {
        self.inner.registry.get().is_some()
    }

    /// The current registry.
    pub fn registry(&self) -> Arc<Registry> {
        match self.inner.registry.get() {
            Some(registry) => registry.get(),
            None => self.inner.fallback.clone(),
        }
    }

    /// The platform view: no tenant, so only platform values and defaults apply.
    pub fn platform(&self) -> View {
        View::new(self.registry(), None)
    }

    /// A live memory-only platform view that does not keep this Settings/source alive.
    /// This can configure the settings source's own timeout without an Arc ownership cycle.
    pub fn live_platform(&self) -> Live<View> {
        let weak = Arc::downgrade(&self.inner);
        let fallback = self.inner.fallback.clone();
        Live::from_fn(move || match weak.upgrade() {
            Some(inner) => Settings { inner }.platform(),
            None => View::new(fallback.clone(), None),
        })
    }

    /// The view of `tenant` if its snapshot is cached and current. Memory only.
    pub fn cached_tenant(&self, tenant: TenantId) -> Option<View> {
        let snapshot = self.cached_snapshot(tenant)?;
        Some(View::new(self.registry(), Some(snapshot)))
    }

    /// The view of `tenant`, loading its snapshot on a miss. Concurrent misses for one tenant
    /// share one load; a load that raced an invalidation is dropped and run again.
    pub async fn tenant(&self, tenant: TenantId) -> Result<View, SettingsError> {
        if let Some(view) = self.cached_tenant(tenant) {
            return Ok(view);
        }
        let gate = self.gate(tenant);
        let outcome = self.load_tenant(tenant, &gate).await;
        self.release_gate(tenant, gate);
        outcome.map(|snapshot| View::new(self.registry(), Some(snapshot)))
    }

    async fn load_tenant(
        &self,
        tenant: TenantId,
        gate: &tokio::sync::Mutex<()>,
    ) -> Result<Arc<TenantSnapshot>, SettingsError> {
        let _flight = gate.lock().await;
        let mut last = None;
        for _ in 0..MAX_LOAD_TRIES {
            if let Some(snapshot) = self.cached_snapshot(tenant) {
                return Ok(snapshot);
            }
            let epoch = self.epoch(tenant);
            let mut snapshot = TenantSnapshot::new(tenant, self.inner.source.tenant(tenant).await?);
            snapshot.epoch = epoch;
            let snapshot = Arc::new(snapshot);
            if self.epoch(tenant) == epoch {
                self.inner
                    .tenants
                    .write()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(tenant, snapshot.clone());
                return Ok(snapshot);
            }
            last = Some(snapshot);
        }
        // Still racing writes: answer the latest load without caching it.
        last.ok_or_else(|| SettingsError::Source("tenant load did not run".into()))
    }

    /// The config handler: bind it in `main()` to every name in [`CONFIG_NAMES`].
    ///
    /// A tenant value or tenant row event drops that tenant's snapshot; a platform value or
    /// definition event reloads the registry; a tier event reloads it and drops every snapshot;
    /// a `reloaded` delivery (reconnect, sequence gap, backstop) does both.
    ///
    /// A platform value or definition event that this process held before the newest successful
    /// registry read started is skipped: its write was committed before it was published, so
    /// that read already saw it. A burst (a migration's definitions, a bulk import) then costs
    /// one reload per drain of the consumer, not one per event
    /// ([`ConfigDelivery::received_at`]). A tier event always reloads, since it also drops
    /// every snapshot.
    pub async fn apply(&self, delivery: &ConfigDelivery) -> Result<(), SettingsError> {
        if delivery.is_reloaded() {
            self.flush_tenants();
            return self.reload_registry(delivery).await;
        }
        match delivery.collection() {
            Some(SETTING_VALUES | TENANTS) => {
                if let Some(tenant) = delivery.tenant() {
                    self.invalidate(tenant);
                }
                Ok(())
            }
            Some(SETTING_PLATFORM_VALUES | SETTING_DEFINITIONS) => {
                if self.inner.covers(delivery) {
                    return Ok(());
                }
                self.reload_registry(delivery).await
            }
            Some(TIERS) => {
                let reloaded = self.reload_registry(delivery).await;
                self.flush_tenants();
                reloaded
            }
            _ => Ok(()),
        }
    }

    async fn reload_registry(&self, delivery: &ConfigDelivery) -> Result<(), SettingsError> {
        let registry = match self.inner.registry.get() {
            Some(registry) => registry,
            None => {
                // A load may be running: let it finish, so this event is not lost under it.
                let _init = self.inner.init.lock().await;
                match self.inner.registry.get() {
                    Some(registry) => registry,
                    // Not loaded: the startup load will read the change.
                    None => return Ok(()),
                }
            }
        };
        let inner = self.inner.clone();
        registry
            .apply(delivery, |_, _| async move {
                let started = Instant::now();
                let registry = Registry::from_layers(inner.source.platform().await?);
                inner.read(started);
                Ok::<_, SettingsError>(registry)
            })
            .await?;
        self.reshape_cache();
        Ok(())
    }

    /// Rebuilds the snapshot cache empty when its capacity or time to live setting changed.
    fn reshape_cache(&self) {
        let view = self.platform();
        let capacity = view.u64_or(MAX_TENANTS_KEY, MAX_TENANTS_DEFAULT).max(1);
        let ttl = view
            .seconds_or(BACKSTOP_KEY, BACKSTOP_DEFAULT)
            .max(Duration::from_secs(1));
        let mut tenants = self.inner.tenants.write().unwrap_or_else(PoisonError::into_inner);
        if tenants.capacity != capacity || tenants.ttl != ttl {
            *tenants = TenantCache::new(capacity, ttl);
        }
    }

    fn cached_snapshot(&self, tenant: TenantId) -> Option<Arc<TenantSnapshot>> {
        let snapshot = self
            .inner
            .tenants
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(tenant)?;
        (snapshot.epoch == self.epoch(tenant)).then_some(snapshot)
    }

    fn epoch(&self, tenant: TenantId) -> (u64, u64) {
        let epochs = self.inner.epochs.lock().unwrap_or_else(PoisonError::into_inner);
        (epochs.generation, epochs.tenants.get(&tenant).copied().unwrap_or(0))
    }

    fn invalidate(&self, tenant: TenantId) {
        {
            let mut epochs = self.inner.epochs.lock().unwrap_or_else(PoisonError::into_inner);
            *epochs.tenants.entry(tenant).or_insert(0) += 1;
        }
        self.inner
            .tenants
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .remove(&tenant);
    }

    fn flush_tenants(&self) {
        {
            let mut epochs = self.inner.epochs.lock().unwrap_or_else(PoisonError::into_inner);
            epochs.generation += 1;
            epochs.tenants.clear();
        }
        self.inner
            .tenants
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .clear();
    }

    fn gate(&self, tenant: TenantId) -> Arc<tokio::sync::Mutex<()>> {
        self.inner
            .gates
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(tenant)
            .or_default()
            .clone()
    }

    fn release_gate(&self, tenant: TenantId, gate: Arc<tokio::sync::Mutex<()>>) {
        let mut gates = self.inner.gates.lock().unwrap_or_else(PoisonError::into_inner);
        // The map's reference and ours: nobody else waits on it.
        if Arc::strong_count(&gate) == 2 {
            gates.remove(&tenant);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::Arc;

    use kn_db::TenantId;
    use kn_nats::config::ConfigChange;
    use kn_nats::testing::config_delivery;
    use serde_json::json;
    use uuid::Uuid;

    use super::{SETTING_VALUES, Settings};
    use crate::model::{Definition, Exposure, Layers, Scope, TenantLayer, TenantValue};
    use crate::registry::Registry;
    use crate::testing::StaticLayers;

    const KEY: &str = "ui.brand.name";

    fn layers() -> Layers {
        Layers {
            definitions: vec![Definition {
                key: KEY.into(),
                label: "Brand".into(),
                description: String::new(),
                category: "ui".into(),
                schema: json!({}),
                default: json!(null),
                allowed_scopes: vec![Scope::Tenant, Scope::OrgNode],
                exposure: Exposure::Client,
                write_permission: "CUSTOMIZE_APPLICATION".into(),
                user_editable: false,
                protected: false,
                guard: false,
                local: false,
                combine: None,
                owner: "core".into(),
            }],
            ..Layers::default()
        }
    }

    fn layer(tenant: TenantId, node: Uuid, value: &str) -> TenantLayer {
        TenantLayer {
            tenant_id: tenant.as_uuid(),
            edition: None,
            values: vec![TenantValue {
                scope: Scope::OrgNode,
                profile_id: None,
                org_node_id: Some(node),
                key: KEY.into(),
                value: json!(value),
            }],
        }
    }

    /// Kn-dev spec p9/08 R8: node values are in the tenant snapshot, keyed by node, and never in
    /// the layer the snapshot serves other processes.
    #[tokio::test]
    async fn node_values_live_in_the_tenant_snapshot() {
        let tenant = TenantId::from_uuid(Uuid::from_u128(42)).unwrap();
        let node = Uuid::from_u128(7);
        let source = Arc::new(StaticLayers::new(layers()));
        source.set_tenant(tenant, layer(tenant, node, "Acme"));
        let settings = Settings::new(source.clone(), Registry::default());
        settings.load().await.unwrap();
        let view = settings.tenant(tenant).await.unwrap();
        assert_eq!(view.snapshot().unwrap().node_value(node, KEY), Some(&json!("Acme")));
        assert_eq!(view.clone().with_nodes(vec![node]).get::<String>(KEY).unwrap(), "Acme");
        assert_eq!(view.get::<Option<String>>(KEY).unwrap(), None, "no path, no node value");
        assert!(view.snapshot().unwrap().to_layer(&[]).values.is_empty());
        // A second view resolves from the same cached snapshot: no second load.
        settings.tenant(tenant).await.unwrap();
        assert_eq!(source.tenant_loads(), 1);
    }

    /// Kn-dev spec p9/08 R8: a node value write drops the tenant's snapshot through its
    /// `setting-values` `ConfigChanged`, as every value write does (rule 3).
    #[tokio::test]
    async fn a_node_value_write_drops_the_snapshot() {
        let tenant = TenantId::from_uuid(Uuid::from_u128(42)).unwrap();
        let node = Uuid::from_u128(7);
        let source = Arc::new(StaticLayers::new(layers()));
        source.set_tenant(tenant, layer(tenant, node, "Old"));
        let settings = Settings::new(source.clone(), Registry::default());
        settings.load().await.unwrap();
        settings.tenant(tenant).await.unwrap();
        source.set_tenant(tenant, layer(tenant, node, "New"));
        let event = config_delivery(SETTING_VALUES, Some(tenant), Uuid::now_v7(), ConfigChange::Updated);
        settings.apply(&event).await.unwrap();
        assert!(settings.cached_tenant(tenant).is_none());
        let view = settings.tenant(tenant).await.unwrap().with_nodes(vec![node]);
        assert_eq!(view.get::<String>(KEY).unwrap(), "New");
    }
}
