use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use crate::process::BuildInfo;
use crate::routes::Routes;
use kn_config::Live;

use crate::{BoxFuture, timings};

pub(crate) const HEALTH: &str = "/actuator/health";
pub(crate) const LIVENESS: &str = "/actuator/health/liveness";
pub(crate) const READINESS: &str = "/actuator/health/readiness";
pub(crate) const INFO: &str = "/actuator/info";

const GROUPS: [&str; 2] = ["liveness", "readiness"];

/// State of one dependency, or of the process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HealthStatus {
    /// Working.
    Up,
    /// Not working.
    Down,
    /// Temporarily unavailable, e.g. reconnecting.
    OutOfService,
}

/// A probe of one dependency. It only feeds the aggregate `/actuator/health`; its name is
/// logged when it fails and never appears in a response.
#[derive(Clone)]
pub struct HealthCheck {
    name: &'static str,
    check: Arc<dyn Fn() -> BoxFuture<HealthStatus> + Send + Sync>,
}

impl std::fmt::Debug for HealthCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HealthCheck")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl HealthCheck {
    /// A named check. It runs on each `/actuator/health` request, concurrently with the other
    /// checks, and reports DOWN when it takes longer than the health check timeout.
    pub fn new<F, Fut>(name: &'static str, check: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = HealthStatus> + Send + 'static,
    {
        Self {
            name,
            check: Arc::new(move || Box::pin(check())),
        }
    }

    /// The check's name, for logs.
    pub fn name(&self) -> &'static str {
        self.name
    }
}

/// One service's member of `/actuator/info`: a top-level key whose value is built at each
/// request, so a value read from a live setting shows its current state. The value is served
/// with no token on every listener: it must never hold a secret.
#[derive(Clone)]
pub struct InfoEntry {
    key: &'static str,
    value: Arc<dyn Fn() -> serde_json::Value + Send + Sync>,
}

impl std::fmt::Debug for InfoEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InfoEntry")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl InfoEntry {
    /// The member `key`, valued by `value` at each request. `build` is the process's own member
    /// and two entries of a process may not share a key ([`crate::Process::run`] refuses both).
    pub fn new<F>(key: &'static str, value: F) -> Self
    where
        F: Fn() -> serde_json::Value + Send + Sync + 'static,
    {
        Self {
            key,
            value: Arc::new(value),
        }
    }

    /// The member's key.
    pub fn key(&self) -> &'static str {
        self.key
    }
}

/// The member every `/actuator/info` answer carries: the binary's name and version.
pub(crate) const BUILD_KEY: &str = "build";

const STARTING: u8 = 0;
const READY: u8 = 1;
const DRAINING: u8 = 2;

/// Process-wide readiness: starting, then ready once every startup task has succeeded, then
/// draining after a shutdown signal. It only moves forward; a dependency outage after startup
/// does not make the process unready (spec 01, R3).
#[derive(Debug, Clone, Default)]
pub struct Readiness(Arc<AtomicU8>);

impl Readiness {
    /// `true` between startup and shutdown.
    pub fn is_ready(&self) -> bool {
        self.0.load(Ordering::Acquire) == READY
    }

    /// `true` once a shutdown signal arrived: readiness answers `503` and the listeners still
    /// serve for the drain delay. kn-edge answers `Connection: close` then (spec p1/10).
    pub fn is_draining(&self) -> bool {
        self.0.load(Ordering::Acquire) == DRAINING
    }

    pub(crate) fn mark_ready(&self) {
        // Only a starting process becomes ready; a draining one stays draining.
        let _ = self
            .0
            .compare_exchange(STARTING, READY, Ordering::AcqRel, Ordering::Acquire);
    }

    pub(crate) fn mark_draining(&self) {
        self.0.store(DRAINING, Ordering::Release);
    }
}

pub(crate) struct HealthState {
    pub(crate) readiness: Readiness,
    pub(crate) checks: Vec<HealthCheck>,
    pub(crate) check_timeout: Live<Duration>,
    pub(crate) build: BuildInfo,
    pub(crate) info: Vec<InfoEntry>,
}

#[derive(Serialize)]
struct Probe {
    status: HealthStatus,
}

#[derive(Serialize)]
struct Aggregate {
    status: HealthStatus,
    groups: [&'static str; 2],
}

/// The health and info routes. Every listener of the process serves them, with no token, no
/// tenant, no request log and no trace.
pub(crate) fn routes() -> Routes<Arc<HealthState>> {
    Routes::new()
        .get(HEALTH, aggregate)
        .get(LIVENESS, liveness)
        .get(READINESS, readiness)
        .get(INFO, info)
}

async fn liveness() -> Response {
    (
        StatusCode::OK,
        Json(Probe {
            status: HealthStatus::Up,
        }),
    )
        .into_response()
}

async fn readiness(State(state): State<Arc<HealthState>>) -> Response {
    if state.readiness.is_ready() {
        (
            StatusCode::OK,
            Json(Probe {
                status: HealthStatus::Up,
            }),
        )
            .into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(Probe {
                status: HealthStatus::OutOfService,
            }),
        )
            .into_response()
    }
}

async fn aggregate(State(state): State<Arc<HealthState>>) -> Response {
    let status = if state.readiness.is_ready() && run_checks(&state.checks, state.check_timeout.get()).await {
        HealthStatus::Up
    } else {
        HealthStatus::Down
    };
    let code = match status {
        HealthStatus::Up => StatusCode::OK,
        HealthStatus::Down | HealthStatus::OutOfService => StatusCode::SERVICE_UNAVAILABLE,
    };
    (code, Json(Aggregate { status, groups: GROUPS })).into_response()
}

async fn info(State(state): State<Arc<HealthState>>) -> Response {
    let mut body = serde_json::Map::new();
    body.insert(
        BUILD_KEY.to_owned(),
        serde_json::to_value(state.build).unwrap_or(serde_json::Value::Null),
    );
    for entry in &state.info {
        body.insert(entry.key.to_owned(), (entry.value)());
    }
    (StatusCode::OK, Json(serde_json::Value::Object(body))).into_response()
}

/// The first problem of `entries`: a key that is `build` or that an earlier entry holds.
pub(crate) fn info_key_problem(entries: &[InfoEntry]) -> Option<String> {
    entries.iter().enumerate().find_map(|(i, entry)| {
        if entry.key == BUILD_KEY {
            Some(format!("the /actuator/info key {BUILD_KEY} is the process's own"))
        } else if entries[..i].iter().any(|e| e.key == entry.key) {
            Some(format!("the /actuator/info key {} is registered twice", entry.key))
        } else {
            None
        }
    })
}

/// Runs every check concurrently; `true` when all are UP within the timeout.
async fn run_checks(checks: &[HealthCheck], timeout: Duration) -> bool {
    let results = futures::future::join_all(checks.iter().map(|c| async move {
        let status = tokio::time::timeout(timeout, (c.check)())
            .await
            .unwrap_or(HealthStatus::Down);
        if status != HealthStatus::Up {
            tracing::warn!(check = c.name, ?status, "health check not up");
        }
        status
    }))
    .await;
    results.iter().all(|s| *s == HealthStatus::Up)
}

impl Default for HealthState {
    fn default() -> Self {
        Self {
            readiness: Readiness::default(),
            checks: Vec::new(),
            check_timeout: timings::HEALTH_CHECK_TIMEOUT.into(),
            build: BuildInfo {
                name: "test",
                version: "0.0.0",
            },
            info: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::sync::atomic::AtomicUsize;

    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt as _;

    use super::*;
    use crate::testing::{self, TestProcess};
    use crate::{Service, StartupTask};

    fn router(state: HealthState) -> axum::Router {
        routes().with_state(Arc::new(state)).into_router()
    }

    async fn get(router: &axum::Router, path: &str) -> (StatusCode, String, String) {
        let response = router
            .clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let content_type = response
            .headers()
            .get("content-type")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        let body = axum::body::to_bytes(response.into_body(), 1 << 16).await.unwrap();
        (status, content_type, String::from_utf8(body.to_vec()).unwrap())
    }

    fn counting_check(counter: Arc<AtomicUsize>, status: HealthStatus) -> HealthCheck {
        HealthCheck::new("counting", move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                status
            }
        })
    }

    fn ready_state(checks: Vec<HealthCheck>) -> HealthState {
        let state = HealthState {
            checks,
            ..HealthState::default()
        };
        state.readiness.mark_ready();
        state
    }

    #[tokio::test]
    async fn liveness_never_runs_checks() {
        let runs = Arc::new(AtomicUsize::new(0));
        let starting = HealthState {
            checks: vec![counting_check(runs.clone(), HealthStatus::Down)],
            ..HealthState::default()
        };
        let router = router(starting);
        let (status, content_type, body) = get(&router, LIVENESS).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type, "application/json");
        assert_eq!(body, r#"{"status":"UP"}"#);
        let _ = get(&router, READINESS).await;
        assert_eq!(runs.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn readiness_is_503_until_startup_tasks_finish() {
        let (release, wait) = tokio::sync::oneshot::channel::<()>();
        let wait = Arc::new(tokio::sync::Mutex::new(Some(wait)));
        let task = StartupTask::new("waits", move || {
            let wait = wait.clone();
            async move {
                if let Some(rx) = wait.lock().await.take() {
                    let _ = rx.await;
                }
                Ok(())
            }
        });
        let p = TestProcess::start(
            Service::new("test", testing::routes()).startup_task(task),
            testing::timings(),
        )
        .await;
        let (status, body) = p.get(READINESS).await;
        assert_eq!(status, 503);
        assert_eq!(body, r#"{"status":"OUT_OF_SERVICE"}"#);
        assert_eq!(p.get(HEALTH).await.0, 503);
        release.send(()).unwrap();
        p.wait_ready().await;
        assert_eq!(p.get(READINESS).await, (200, r#"{"status":"UP"}"#.to_owned()));
        p.stop().await;
    }

    #[tokio::test]
    async fn readiness_stays_up_when_a_check_fails_after_startup() {
        let service = Service::new("test", testing::routes())
            .health_check(HealthCheck::new("db", || async { HealthStatus::Down }));
        let p = TestProcess::start(service, testing::timings()).await;
        p.wait_ready().await;
        assert_eq!(p.get(READINESS).await.0, 200);
        assert_eq!(
            p.get(HEALTH).await,
            (503, r#"{"status":"DOWN","groups":["liveness","readiness"]}"#.to_owned())
        );
        assert_eq!(p.get(READINESS).await.0, 200);
        p.stop().await;
    }

    #[tokio::test]
    async fn aggregate_maps_down_and_out_of_service_to_503() {
        let runs = Arc::new(AtomicUsize::new(0));
        for (check, expected) in [
            (HealthStatus::Up, StatusCode::OK),
            (HealthStatus::Down, StatusCode::SERVICE_UNAVAILABLE),
            (HealthStatus::OutOfService, StatusCode::SERVICE_UNAVAILABLE),
        ] {
            let router = router(ready_state(vec![
                counting_check(runs.clone(), HealthStatus::Up),
                counting_check(runs.clone(), check),
            ]));
            let (status, content_type, body) = get(&router, HEALTH).await;
            assert_eq!(status, expected, "{check:?}");
            assert_eq!(content_type, "application/json");
            let word = if expected == StatusCode::OK { "UP" } else { "DOWN" };
            assert_eq!(
                body,
                format!(r#"{{"status":"{word}","groups":["liveness","readiness"]}}"#)
            );
        }
        // Not ready means DOWN even when every check is up.
        let router = router(HealthState {
            checks: vec![counting_check(runs.clone(), HealthStatus::Up)],
            ..HealthState::default()
        });
        assert_eq!(get(&router, HEALTH).await.0, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_check_reports_down_after_2s() {
        let slow = HealthCheck::new("slow", || async {
            tokio::time::sleep(Duration::from_secs(3)).await;
            HealthStatus::Up
        });
        let router = router(ready_state(vec![slow]));
        let started = tokio::time::Instant::now();
        let (status, _, body) = get(&router, HEALTH).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(body.contains("DOWN"));
        assert_eq!(started.elapsed(), timings::HEALTH_CHECK_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn checks_run_concurrently() {
        let check = || {
            HealthCheck::new("one-and-a-half-seconds", || async {
                tokio::time::sleep(Duration::from_millis(1500)).await;
                HealthStatus::Up
            })
        };
        let router = router(ready_state(vec![check(), check(), check()]));
        let started = tokio::time::Instant::now();
        let (status, _, _) = get(&router, HEALTH).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(started.elapsed(), Duration::from_millis(1500));
    }

    #[tokio::test]
    async fn unknown_group_and_other_actuator_paths_are_404() {
        let router = router(ready_state(vec![]));
        for path in [
            "/actuator/health/livenes",
            "/actuator/health/db",
            "/actuator/metrics",
            "/actuator/prometheus",
            "/actuator/env",
        ] {
            assert_eq!(get(&router, path).await.0, StatusCode::NOT_FOUND, "{path}");
        }
    }

    #[tokio::test]
    async fn info_is_build_name_and_version() {
        let router = router(HealthState {
            build: BuildInfo {
                name: "kn-core",
                version: "0.1.0",
            },
            ..HealthState::default()
        });
        let (status, content_type, body) = get(&router, INFO).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type, "application/json");
        assert_eq!(body, r#"{"build":{"name":"kn-core","version":"0.1.0"}}"#);
    }

    /// A service's info entry joins `build` and is built at each request.
    #[tokio::test]
    async fn info_entries_join_build_and_are_live() {
        let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let read = flag.clone();
        let router = router(HealthState {
            info: vec![InfoEntry::new(
                "identity",
                move || serde_json::json!({ "directLogin": { "enabled": read.load(Ordering::Acquire) } }),
            )],
            ..HealthState::default()
        });
        let (_, _, body) = get(&router, INFO).await;
        assert_eq!(
            body,
            r#"{"build":{"name":"test","version":"0.0.0"},"identity":{"directLogin":{"enabled":false}}}"#
        );
        flag.store(true, Ordering::Release);
        let (_, _, body) = get(&router, INFO).await;
        assert!(
            body.ends_with(r#""identity":{"directLogin":{"enabled":true}}}"#),
            "{body}"
        );
    }

    #[test]
    fn info_keys_are_unique_and_never_build() {
        let entry = |key| InfoEntry::new(key, || serde_json::Value::Null);
        assert_eq!(info_key_problem(&[entry("a"), entry("b")]), None);
        assert!(info_key_problem(&[entry("a"), entry("a")]).unwrap().contains("twice"));
        assert!(info_key_problem(&[entry("build")]).unwrap().contains("process's own"));
    }
}
