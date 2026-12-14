//! The `kn-settings` client of core's internal layers endpoint (spec p1/04 C10, C21), against a
//! stand-in core that answers from the same layers.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use kn_config::Secret;
use kn_db::TenantId;
use kn_nats::config::ConfigChange;
use kn_nats::testing::config_delivery;
use kn_settings::testing::StaticLayers;
use kn_settings::{
    Definition, Exposure, HttpLayers, LAYERS_PATH, LayerSource as _, Layers, PlatformValue, Registry,
    SETTING_PLATFORM_VALUES, SETTING_VALUES, Scope, Settings, TENANTS, TenantLayer, TenantValue, Tier, View,
    under_prefixes,
};
use serde_json::{Value, json};
use uuid::Uuid;

const TOKEN: &str = "test-internal-token-0123456789abcdef";

fn definition(key: &str, scopes: &[Scope], default: Value) -> Definition {
    Definition {
        key: key.into(),
        label: key.into(),
        description: String::new(),
        category: "test".into(),
        schema: json!({}),
        default,
        allowed_scopes: scopes.to_vec(),
        exposure: Exposure::Admin,
        write_permission: "CUSTOMIZE_APPLICATION".into(),
        user_editable: false,
        protected: false,
        guard: false,
        local: false,
        combine: None,
        owner: "module:kn-edge".into(),
    }
}

const ALL: [Scope; 3] = [Scope::Platform, Scope::Tier, Scope::Tenant];

fn tiers() -> Vec<Tier> {
    ["FREE", "PROFESSIONAL"]
        .iter()
        .enumerate()
        .map(|(i, code)| Tier {
            id: Uuid::from_u128(i as u128 + 1),
            code: (*code).into(),
            label: (*code).into(),
        })
        .collect()
}

fn platform_layers() -> Layers {
    let tiers = tiers();
    Layers {
        definitions: vec![
            definition("edge.request.max-body-bytes", &ALL, json!(10_485_760)),
            definition("edge.rate.window-seconds", &ALL, json!(60)),
            definition("tenancy.default-tier", &[Scope::Platform], json!("PROFESSIONAL")),
            definition("db.pool.acquire-timeout-ms", &[Scope::Platform], json!(20_000)),
        ],
        values: vec![
            PlatformValue {
                scope: Scope::Platform,
                tier_id: None,
                key: "edge.request.max-body-bytes".into(),
                value: json!(20_971_520),
            },
            PlatformValue {
                scope: Scope::Tier,
                tier_id: Some(tiers[0].id),
                key: "edge.request.max-body-bytes".into(),
                value: json!(1_048_576),
            },
            PlatformValue {
                scope: Scope::Tier,
                tier_id: Some(tiers[1].id),
                key: "edge.rate.window-seconds".into(),
                value: json!(30),
            },
        ],
        tiers,
        tenant: None,
    }
}

fn tenant_layer(tenant: TenantId, edition: Option<&str>, values: &[(&str, Value)]) -> TenantLayer {
    TenantLayer {
        tenant_id: tenant.as_uuid(),
        edition: edition.map(Into::into),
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
    }
}

/// A stand-in for core's endpoint: the token check, then the layers under the prefixes, from
/// a resolver over the same source (as core answers from its registry and snapshots).
async fn layers(State(source): State<Arc<StaticLayers>>, headers: HeaderMap, RawQuery(query): RawQuery) -> Response {
    let expected = format!("Bearer {TOKEN}");
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(expected.as_str()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let mut prefixes = Vec::new();
    let mut tenant = None;
    for pair in query.unwrap_or_default().split('&').filter(|p| !p.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap();
        match name {
            "prefix" => prefixes.push(value.to_owned()),
            "tenantId" => tenant = Some(TenantId::parse(value).unwrap()),
            _ => return StatusCode::BAD_REQUEST.into_response(),
        }
    }
    let registry = Registry::from_layers(source.platform_now());
    let mut answer = registry.to_layers(&prefixes);
    answer.tenant = tenant.map(|t| {
        let mut layer = source.tenant_now(t);
        layer.values.retain(|v| under_prefixes(&v.key, &prefixes));
        layer
    });
    axum::Json(answer).into_response()
}

async fn core(source: Arc<StaticLayers>) -> url::Url {
    let app = Router::new().route(LAYERS_PATH, get(layers)).with_state(source);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{address}/").parse().unwrap()
}

fn client(url: &url::Url, token: &str, prefixes: &[&str]) -> HttpLayers {
    HttpLayers::new(
        url,
        Secret::new(token.to_owned()),
        prefixes.iter().map(|p| (*p).to_owned()).collect(),
        Duration::from_secs(5),
    )
    .unwrap()
}

fn tenant(n: u128) -> TenantId {
    TenantId::from_uuid(Uuid::from_u128(n)).unwrap()
}

/// Everything a lookup returns for `key`: value, source and chain.
fn resolved(view: &View, key: &str) -> (Value, &'static str, Option<String>, Value) {
    let effective = view.effective(key).unwrap();
    (
        effective.value.clone(),
        effective.source.scope(),
        effective.source.scope_id(),
        serde_json::to_value(view.chain(key).unwrap()).unwrap(),
    )
}

#[tokio::test]
async fn resolves_like_core() {
    let source = Arc::new(StaticLayers::new(platform_layers()));
    let (free, unknown, blank) = (tenant(1), tenant(2), tenant(3));
    source.set_tenant(
        free,
        tenant_layer(free, Some("free"), &[("edge.rate.window-seconds", json!(5))]),
    );
    source.set_tenant(unknown, tenant_layer(unknown, Some("GOLD"), &[]));
    source.set_tenant(
        blank,
        tenant_layer(blank, Some("  "), &[("edge.request.max-body-bytes", Value::Null)]),
    );
    let url = core(source.clone()).await;

    // Core resolves from its own source; the edge through the endpoint.
    let at_core = Settings::new(source.clone(), Registry::default());
    let at_edge = Settings::new(Arc::new(client(&url, TOKEN, &[])), Registry::default());
    at_core.load().await.unwrap();
    at_edge.load().await.unwrap();
    let keys: Vec<String> = at_core.registry().definitions().map(|d| d.key.clone()).collect();
    assert_eq!(keys.len(), 4);
    for key in &keys {
        assert_eq!(
            resolved(&at_core.platform(), key),
            resolved(&at_edge.platform(), key),
            "{key}"
        );
        for t in [free, unknown, blank] {
            let core_view = at_core.tenant(t).await.unwrap();
            let edge_view = at_edge.tenant(t).await.unwrap();
            assert_eq!(resolved(&core_view, key), resolved(&edge_view, key), "{key} for {t}");
            assert_eq!(core_view.tier().map(|t| &t.code), edge_view.tier().map(|t| &t.code));
        }
    }
    let view = at_edge.tenant(free).await.unwrap();
    assert_eq!(view.get::<u64>("edge.request.max-body-bytes").unwrap(), 1_048_576);
    assert_eq!(view.get::<u64>("edge.rate.window-seconds").unwrap(), 5);
    let view = at_edge.tenant(unknown).await.unwrap();
    assert_eq!(view.tier().unwrap().code, "PROFESSIONAL");
    assert_eq!(view.get::<u64>("edge.rate.window-seconds").unwrap(), 30);
    assert_eq!(
        at_edge
            .tenant(blank)
            .await
            .unwrap()
            .get::<Value>("edge.request.max-body-bytes")
            .unwrap(),
        Value::Null
    );
}

#[tokio::test]
async fn asks_only_for_its_prefixes() {
    let source = Arc::new(StaticLayers::new(platform_layers()));
    let t = tenant(1);
    source.set_tenant(
        t,
        tenant_layer(
            t,
            Some("FREE"),
            &[
                ("edge.rate.window-seconds", json!(5)),
                ("db.pool.acquire-timeout-ms", json!(1)),
            ],
        ),
    );
    let url = core(source).await;
    let edge = client(&url, TOKEN, &["edge.", "tenancy."]);
    let platform = edge.platform().await.unwrap();
    let keys: Vec<&str> = platform.definitions.iter().map(|d| d.key.as_str()).collect();
    assert_eq!(
        keys,
        [
            "edge.rate.window-seconds",
            "edge.request.max-body-bytes",
            "tenancy.default-tier"
        ]
    );
    assert_eq!(platform.tiers.len(), 2, "the whole tier list");
    let layer = edge.tenant(t).await.unwrap();
    assert_eq!(layer.values.len(), 1);
    assert_eq!(layer.edition.as_deref(), Some("FREE"));
}

#[tokio::test]
async fn refuses_a_wrong_token() {
    let url = core(Arc::new(StaticLayers::new(platform_layers()))).await;
    let error = client(&url, "not-the-internal-token-0123456789abc", &[])
        .platform()
        .await
        .unwrap_err();
    assert!(error.to_string().contains("401"), "{error}");
}

#[tokio::test]
async fn applies_config_changed() {
    let source = Arc::new(StaticLayers::new(platform_layers()));
    let t = tenant(1);
    source.set_tenant(
        t,
        tenant_layer(t, Some("FREE"), &[("edge.rate.window-seconds", json!(5))]),
    );
    let url = core(source.clone()).await;
    let settings = Settings::new(Arc::new(client(&url, TOKEN, &["edge."])), Registry::default());
    settings.load().await.unwrap();
    let key = "edge.rate.window-seconds";
    assert_eq!(settings.tenant(t).await.unwrap().get::<u64>(key).unwrap(), 5);

    // A tenant value write: its event drops the snapshot, the next lookup loads the new value.
    source.set_tenant(t, tenant_layer(t, Some("FREE"), &[(key, json!(7))]));
    let event = config_delivery(SETTING_VALUES, Some(t), Uuid::now_v7(), ConfigChange::Updated);
    settings.apply(&event).await.unwrap();
    assert_eq!(settings.tenant(t).await.unwrap().get::<u64>(key).unwrap(), 7);

    // An edition change: the tenants event drops the snapshot, so the tier follows.
    source.set_tenant(t, tenant_layer(t, Some("PROFESSIONAL"), &[]));
    let event = config_delivery(TENANTS, Some(t), t.as_uuid(), ConfigChange::Updated);
    settings.apply(&event).await.unwrap();
    let view = settings.tenant(t).await.unwrap();
    assert_eq!(view.tier().unwrap().code, "PROFESSIONAL");
    assert_eq!(view.get::<u64>(key).unwrap(), 30);
}

#[tokio::test]
async fn platform_event_reloads_registry() {
    let source = Arc::new(StaticLayers::new(platform_layers()));
    let url = core(source.clone()).await;
    let settings = Settings::new(Arc::new(client(&url, TOKEN, &["edge."])), Registry::default());
    settings.load().await.unwrap();
    let key = "edge.request.max-body-bytes";
    assert_eq!(settings.platform().get::<u64>(key).unwrap(), 20_971_520);

    source.update_platform(|layers| layers.values[0].value = json!(4096));
    let event = config_delivery(SETTING_PLATFORM_VALUES, None, Uuid::now_v7(), ConfigChange::Updated);
    settings.apply(&event).await.unwrap();
    assert_eq!(settings.platform().get::<u64>(key).unwrap(), 4096);

    // The same event again (the NATS copy of a local echo) is applied once.
    source.update_platform(|layers| layers.values[0].value = json!(8192));
    settings.apply(&event).await.unwrap();
    assert_eq!(settings.platform().get::<u64>(key).unwrap(), 4096);
}

#[tokio::test]
async fn http_timeout_is_read_live_for_each_request() {
    use kn_config::Live;
    use std::sync::atomic::{AtomicU64, Ordering};

    let app = Router::new().route(
        LAYERS_PATH,
        get(|| async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            axum::Json(platform_layers())
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap()).parse().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let source = client(&url, TOKEN, &["edge."]);
    let millis = Arc::new(AtomicU64::new(2_000));
    let read = millis.clone();
    source.set_timeout(Live::from_fn(move || {
        Duration::from_millis(read.load(Ordering::Relaxed))
    }));
    assert!(source.platform().await.is_ok());
    millis.store(1, Ordering::Relaxed);
    assert!(source.platform().await.is_err());
    server.abort();
}

#[tokio::test]
async fn live_platform_follows_reload_without_keeping_source_alive() {
    let source = Arc::new(StaticLayers::new(platform_layers()));
    let settings = Settings::new(source.clone(), Registry::from_layers(platform_layers()));
    let view = settings.live_platform();
    settings.load().await.unwrap();
    let key = "edge.request.max-body-bytes";
    source.update_platform(|layers| layers.values[0].value = json!(4096));
    settings
        .apply(&config_delivery(
            SETTING_PLATFORM_VALUES,
            None,
            Uuid::now_v7(),
            ConfigChange::Updated,
        ))
        .await
        .unwrap();
    assert_eq!(view.get().get::<u64>(key).unwrap(), 4096);
    drop(settings);
    assert_eq!(
        Arc::strong_count(&source),
        1,
        "live view must not retain the settings source"
    );
    assert_eq!(
        view.get().get::<u64>(key).unwrap(),
        20_971_520,
        "dropped settings use compiled fallback"
    );
}
