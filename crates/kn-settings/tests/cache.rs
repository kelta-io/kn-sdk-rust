//! The cache contract of `Settings` (spec p1/04 → Cache and invalidation contract, C9, C11,
//! C12). Regenerate `ui/fail/*.stderr` after a toolchain bump with `TRYBUILD=overwrite`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use futures::FutureExt as _;
use futures::future::BoxFuture;
use kn_db::TenantId;
use kn_nats::config::ConfigChange;
use kn_nats::testing::{config_delivery, config_delivery_held_at, reloaded_delivery};
use kn_settings::testing::StaticLayers;
use kn_settings::{
    Definition, Exposure, LayerSource, Layers, PlatformValue, Registry, SETTING_DEFINITIONS, SETTING_PLATFORM_VALUES,
    SETTING_VALUES, Scope, Settings, SettingsError, TIERS, TenantLayer, TenantValue, Tier,
};
use serde_json::{Value, json};
use tokio::sync::Notify;
use uuid::Uuid;

const KEY: &str = "query.page-size.default";

fn layers(platform: u64) -> Layers {
    Layers {
        definitions: vec![Definition {
            key: KEY.into(),
            label: "Default page size".into(),
            description: String::new(),
            category: "query".into(),
            schema: json!({"type": "integer"}),
            default: json!(20),
            allowed_scopes: vec![Scope::Platform, Scope::Tier, Scope::Tenant],
            exposure: Exposure::Client,
            write_permission: "CUSTOMIZE_APPLICATION".into(),
            user_editable: false,
            protected: false,
            guard: false,
            local: false,
            combine: None,
            owner: "core".into(),
        }],
        tiers: vec![Tier {
            id: Uuid::from_u128(1),
            code: "FREE".into(),
            label: "Free".into(),
        }],
        values: vec![PlatformValue {
            scope: Scope::Platform,
            tier_id: None,
            key: KEY.into(),
            value: json!(platform),
        }],
        tenant: None,
    }
}

fn tenant_layer(tenant: TenantId, value: Value) -> TenantLayer {
    TenantLayer {
        tenant_id: tenant.as_uuid(),
        edition: Some("FREE".into()),
        values: vec![TenantValue {
            scope: Scope::Tenant,
            profile_id: None,
            org_node_id: None,
            key: KEY.into(),
            value,
        }],
    }
}

fn tenant() -> TenantId {
    TenantId::from_uuid(Uuid::from_u128(42)).unwrap()
}

#[test]
fn request_code_cannot_mutate() {
    trybuild::TestCases::new().compile_fail("tests/ui/fail/*.rs");
}

#[tokio::test]
async fn reloaded_delivery_flushes_tenants_and_reloads_registry() {
    let source = Arc::new(StaticLayers::new(layers(25)));
    let t = tenant();
    source.set_tenant(t, tenant_layer(t, json!(50)));
    let settings = Settings::new(source.clone(), Registry::default());
    settings.load().await.unwrap();
    assert_eq!(settings.tenant(t).await.unwrap().get::<u64>(KEY).unwrap(), 50);
    assert_eq!(settings.platform().get::<u64>(KEY).unwrap(), 25);
    assert_eq!((source.platform_loads(), source.tenant_loads()), (1, 1));

    // Changes whose events were lost, then the reconnect's `reloaded`.
    source.set_platform(layers(30));
    source.set_tenant(t, tenant_layer(t, json!(60)));
    assert_eq!(
        settings.cached_tenant(t).unwrap().get::<u64>(KEY).unwrap(),
        50,
        "still cached"
    );
    settings.apply(&reloaded_delivery()).await.unwrap();
    assert!(settings.cached_tenant(t).is_none(), "every snapshot dropped");
    assert_eq!(settings.platform().get::<u64>(KEY).unwrap(), 30, "registry reloaded");
    assert_eq!(settings.tenant(t).await.unwrap().get::<u64>(KEY).unwrap(), 60);
    assert_eq!((source.platform_loads(), source.tenant_loads()), (2, 2));
}

#[tokio::test]
async fn tenant_event_drops_only_that_tenant() {
    let source = Arc::new(StaticLayers::new(layers(25)));
    let (a, b) = (tenant(), TenantId::from_uuid(Uuid::from_u128(43)).unwrap());
    let settings = Settings::new(source.clone(), Registry::default());
    settings.load().await.unwrap();
    settings.tenant(a).await.unwrap();
    settings.tenant(b).await.unwrap();
    let event = config_delivery(SETTING_VALUES, Some(a), Uuid::now_v7(), ConfigChange::Updated);
    settings.apply(&event).await.unwrap();
    assert!(settings.cached_tenant(a).is_none());
    assert!(settings.cached_tenant(b).is_some());
    assert_eq!(source.platform_loads(), 1, "a tenant event never reloads the registry");
}

#[tokio::test]
async fn a_platform_event_held_before_a_registry_read_is_skipped() {
    // A burst of platform events (a migration's definitions) costs one reload, not one each:
    // an event held before a read started is already in what that read saw.
    let source = Arc::new(StaticLayers::new(layers(25)));
    let settings = Settings::new(source.clone(), Registry::default());
    let before_load = std::time::Instant::now();
    settings.load().await.unwrap();
    let event =
        |collection: &str, held| config_delivery_held_at(collection, None, Uuid::now_v7(), ConfigChange::Created, held);
    for collection in [SETTING_DEFINITIONS, SETTING_PLATFORM_VALUES] {
        settings.apply(&event(collection, before_load)).await.unwrap();
    }
    assert_eq!(source.platform_loads(), 1, "the startup load covers both");

    // Held after the newest read started: reload.
    source.set_platform(layers(30));
    let after_load = std::time::Instant::now();
    settings.apply(&event(SETTING_DEFINITIONS, after_load)).await.unwrap();
    assert_eq!(source.platform_loads(), 2);
    assert_eq!(settings.platform().get::<u64>(KEY).unwrap(), 30);
    // ...and that reload covers every event held before it began.
    settings
        .apply(&event(SETTING_PLATFORM_VALUES, after_load))
        .await
        .unwrap();
    assert_eq!(source.platform_loads(), 2);

    // A tier event always reloads (it drops every snapshot); so does a delivery with no instant.
    settings.apply(&event(TIERS, before_load)).await.unwrap();
    assert_eq!(source.platform_loads(), 3);
    let unstamped = config_delivery(SETTING_DEFINITIONS, None, Uuid::now_v7(), ConfigChange::Created);
    settings.apply(&unstamped).await.unwrap();
    assert_eq!(source.platform_loads(), 4);
}

#[tokio::test]
async fn before_load_lookups_answer_the_compiled_default() {
    let source = Arc::new(StaticLayers::new(layers(25)));
    let settings = Settings::new(source, Registry::fallback(layers(0).definitions));
    let effective = settings.platform();
    assert_eq!(effective.get::<u64>(KEY).unwrap(), 20);
    assert_eq!(effective.effective(KEY).unwrap().source.scope(), "default");
    assert!(!settings.is_loaded());
}

/// A source whose first tenant load reads the value, then waits for the test before it answers:
/// a load that started before a write and finishes after the write's event.
struct Racing {
    inner: StaticLayers,
    hold: AtomicBool,
    reading: Notify,
    release: Notify,
}

impl LayerSource for Racing {
    fn platform(&self) -> BoxFuture<'_, Result<Layers, SettingsError>> {
        self.inner.platform()
    }

    fn tenant(&self, tenant: TenantId) -> BoxFuture<'_, Result<TenantLayer, SettingsError>> {
        let layer = self.inner.tenant_now(tenant);
        let hold = self.hold.swap(false, Ordering::SeqCst);
        async move {
            if hold {
                self.reading.notify_one();
                self.release.notified().await;
            }
            Ok(layer)
        }
        .boxed()
    }
}

#[tokio::test]
async fn load_racing_invalidation_never_sticks() {
    let t = tenant();
    let source = Arc::new(Racing {
        inner: StaticLayers::new(layers(25)),
        hold: AtomicBool::new(true),
        reading: Notify::new(),
        release: Notify::new(),
    });
    source.inner.set_tenant(t, tenant_layer(t, json!(50)));
    let settings = Settings::new(source.clone(), Registry::default());
    settings.load().await.unwrap();

    let loading = tokio::spawn({
        let settings = settings.clone();
        async move { settings.tenant(t).await.unwrap().get::<u64>(KEY).unwrap() }
    });
    // The load has read 50. The write of 60 commits and its event arrives before the load ends.
    source.reading.notified().await;
    source.inner.set_tenant(t, tenant_layer(t, json!(60)));
    let event = config_delivery(SETTING_VALUES, Some(t), Uuid::now_v7(), ConfigChange::Updated);
    settings.apply(&event).await.unwrap();
    source.release.notify_one();

    assert_eq!(loading.await.unwrap(), 60, "the raced load was dropped and run again");
    assert_eq!(settings.cached_tenant(t).unwrap().get::<u64>(KEY).unwrap(), 60);
}

#[tokio::test]
async fn concurrent_misses_share_one_load() {
    let source = Arc::new(StaticLayers::new(layers(25)));
    let settings = Settings::new(source.clone(), Registry::default());
    settings.load().await.unwrap();
    let t = tenant();
    let views = futures::future::join_all((0..16).map(|_| settings.tenant(t))).await;
    assert!(views.iter().all(Result::is_ok));
    assert_eq!(source.tenant_loads(), 1);
}
