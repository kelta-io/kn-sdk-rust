//! The warm-lookup budget (spec p1/04 → Latency budget, C16): a cached tenant view plus one
//! effective value, p99 at most 2 µs, with no I/O and no await. Debug builds get ten times the
//! budget; the release figure is the gate (`cargo nextest run --release -p kn-settings bench`).

#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use kn_db::TenantId;
use serde_json::json;
use uuid::Uuid;

use crate::testing::StaticLayers;
use crate::{Definition, Exposure, Layers, PlatformValue, Registry, Scope, Settings, TenantLayer, TenantValue, Tier};

const KEYS: usize = 200;

fn layers() -> Layers {
    let tier = Tier {
        id: Uuid::from_u128(1),
        code: "PROFESSIONAL".into(),
        label: "Professional".into(),
    };
    let definitions = (0..KEYS)
        .map(|i| Definition {
            key: format!("bench.key-{i}.value"),
            label: "bench".into(),
            description: String::new(),
            category: "bench".into(),
            schema: json!({"type": "integer"}),
            default: json!(i),
            allowed_scopes: vec![Scope::Platform, Scope::Tier, Scope::Tenant],
            exposure: Exposure::Client,
            write_permission: "CUSTOMIZE_APPLICATION".into(),
            user_editable: false,
            protected: false,
            guard: false,
            local: false,
            combine: None,
            owner: "core".into(),
        })
        .collect();
    let values = (0..KEYS)
        .step_by(2)
        .map(|i| PlatformValue {
            scope: Scope::Tier,
            tier_id: Some(tier.id),
            key: format!("bench.key-{i}.value"),
            value: json!(i * 10),
        })
        .collect();
    Layers {
        definitions,
        tiers: vec![tier],
        values,
        tenant: None,
    }
}

#[tokio::test]
async fn resolve_warm() {
    let source = Arc::new(StaticLayers::new(layers()));
    let tenant = TenantId::from_uuid(Uuid::from_u128(7)).unwrap();
    source.set_tenant(
        tenant,
        TenantLayer {
            tenant_id: tenant.as_uuid(),
            edition: Some("PROFESSIONAL".into()),
            values: (0..KEYS)
                .step_by(3)
                .map(|i| TenantValue {
                    scope: Scope::Tenant,
                    profile_id: None,
                    org_node_id: None,
                    key: format!("bench.key-{i}.value"),
                    value: json!(i),
                })
                .collect(),
        },
    );
    let settings = Settings::new(source, Registry::default());
    settings.load().await.unwrap();
    settings.tenant(tenant).await.unwrap();
    let keys: Vec<String> = (0..KEYS).map(|i| format!("bench.key-{i}.value")).collect();

    let mut samples = Vec::with_capacity(20_000);
    for round in 0..20_000 {
        let key = &keys[round % KEYS];
        let started = Instant::now();
        let view = settings.cached_tenant(tenant).unwrap();
        let value = view.u64_or(key, 0);
        samples.push(started.elapsed());
        std::hint::black_box(value);
    }
    samples.sort_unstable();
    let p99 = samples[samples.len() * 99 / 100];
    let budget = if cfg!(debug_assertions) {
        Duration::from_micros(20)
    } else {
        Duration::from_micros(2)
    };
    assert!(p99 <= budget, "warm lookup p99 {p99:?} is over {budget:?}");
}
