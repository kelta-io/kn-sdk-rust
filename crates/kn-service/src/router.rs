use std::sync::Arc;

use axum::Router;
use axum::extract::{DefaultBodyLimit, MatchedPath, Request};
use tower_http::trace::TraceLayer;
use tracing::Span;
use tracing::field::Empty;

use crate::assertion::AssertionKeys;

use axum::routing::MethodRouter;

use crate::body_limit::{self, Limits};
use crate::health::{self, HealthState};
use crate::request_id::{self, RequestId};
use crate::routes::Routes;

/// The router one listener serves.
///
/// Request tracing and logging wrap the services' routes only. The health routes are merged in
/// after the layers, so probes are never traced, logged or counted (spec 01, R10). Later
/// per-request layers (tenant resolution, concurrency limits, request metrics) go on the
/// services' routes in the same place.
///
/// axum's fixed body limit is off; the body-limit layer bounds every service route's body at the
/// process's live limit instead and answers over it with the service's answer (spec p1/10 X13).
pub(crate) fn listener_router(
    services: Routes,
    fallback: Option<MethodRouter>,
    limits: Limits,
    health: Arc<HealthState>,
    trace_keys: Option<Arc<AssertionKeys>>,
    deprecations: Option<Arc<crate::deprecation::Deprecations>>,
) -> Router {
    let router = services.into_router();
    // Kn-dev spec p10/15 R27: inside the trace layer, so the span names the operation.
    let router = match deprecations.filter(|table| !table.is_empty()) {
        Some(table) => router.layer(axum::middleware::from_fn_with_state(
            crate::deprecation::DeprecationState::new(table),
            crate::deprecation::layer,
        )),
        None => router,
    };
    let router = match fallback {
        Some(fallback) => router.fallback_service(fallback),
        None => router,
    };
    // The request-id layer wraps the trace layer, so the span sees the id (spec p1/08 C4), and
    // both wrap the body limit, so its answer carries the id and is traced.
    let traced = router
        .layer(axum::middleware::from_fn_with_state(
            Arc::new(limits),
            body_limit::layer,
        ))
        .layer(DefaultBodyLimit::disable())
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(move |request: &Request| request_span(request, trace_keys.as_deref()))
                .on_response(completed),
        )
        .layer(axum::middleware::from_fn(request_id::layer));
    traced.merge(health::routes().with_state(health).into_router())
}

/// A span named by method and route pattern, with the request id. The raw URI is left out: a
/// query string can carry a token. `kn.user.id` and the status are recorded later; the tenant is
/// recorded through `kn_telemetry::tenant` once the handler's assertion verifies (kn-dev spec
/// p5/17 C3).
///
/// The request's `traceparent` is the span's parent only when `trace_keys` holds a key the edge
/// signed the request's `Kn-Assertion` with; any other request starts a new trace.
fn request_span(request: &Request, trace_keys: Option<&AssertionKeys>) -> Span {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or("unmatched", MatchedPath::as_str);
    let id = request.extensions().get::<RequestId>().map_or("", RequestId::as_str);
    let span = tracing::info_span!(
        "http.request",
        otel.kind = "server",
        http.request.method = %request.method(),
        http.route = route,
        request_id = id,
        kn.user.id = Empty,
        http.response.status_code = Empty,
        kn.api.deprecated = Empty,
    );
    if let Some(keys) = trace_keys
        && let Some(traceparent) = request.headers().get("traceparent").and_then(|v| v.to_str().ok())
        && keys.signed_by_edge(request.headers(), now_unix())
    {
        let tracestate = request.headers().get("tracestate").and_then(|v| v.to_str().ok());
        kn_telemetry::set_remote_parent(&span, traceparent, tracestate);
    }
    span
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// The request's completion line: its tenant may read it (kn-dev spec p5/17 C7), so it holds only
/// the status and the duration; the method and the route are the span's.
fn completed<B>(response: &axum::http::Response<B>, latency: std::time::Duration, span: &Span) {
    let status = response.status().as_u16();
    span.record("http.response.status_code", status);
    kn_telemetry::tenant_event!(
        tracing::Level::INFO,
        "request completed",
        http.response.status_code = status,
        duration_ms = latency,
    );
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::Mutex;

    use axum::body::Body;
    use tower::ServiceExt as _;
    use tracing::Subscriber;
    use tracing::span::{Attributes, Id};
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::{Context, SubscriberExt as _};

    use super::*;
    use crate::testing;

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<String>>>);

    impl<S: Subscriber> Layer<S> for Captured {
        fn on_new_span(&self, attrs: &Attributes<'_>, _id: &Id, _ctx: Context<'_, S>) {
            self.0.lock().unwrap().push(format!("span {}", attrs.metadata().name()));
        }

        fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
            self.0
                .lock()
                .unwrap()
                .push(format!("event {}", event.metadata().target()));
        }
    }

    impl Captured {
        fn take(&self) -> Vec<String> {
            std::mem::take(&mut *self.0.lock().unwrap())
        }
    }

    #[tokio::test]
    async fn health_routes_skip_tenant_logging_and_tracing_layers() {
        let captured = Captured::default();
        let _guard = tracing::subscriber::set_default(tracing_subscriber::registry().with(captured.clone()));
        let state = Arc::new(HealthState::default());
        state.readiness.mark_ready();
        let router = listener_router(testing::routes(), None, Limits::default(), state, None, None);

        let call = |path: &'static str| {
            let router = router.clone();
            async move {
                router
                    .oneshot(Request::get(path).body(Body::empty()).unwrap())
                    .await
                    .unwrap()
                    .status()
            }
        };

        assert_eq!(call("/api/test").await, 200);
        let traced = captured.take();
        assert!(traced.contains(&"span http.request".to_owned()), "{traced:?}");
        assert!(traced.iter().any(|e| e == "event kn_service::router"), "{traced:?}");

        for path in [health::HEALTH, health::LIVENESS, health::READINESS, health::INFO] {
            assert_eq!(call(path).await, 200, "{path}");
            assert_eq!(captured.take(), Vec::<String>::new(), "{path} was traced or logged");
        }
    }

    /// Kn-dev spec p10/15 R27, R28: the process's router puts the deprecation layer on the
    /// services' routes. A fixture operation named by the table answers `Deprecation`, `Sunset`
    /// and `Link`, on the router the listener serves; its replacement and a probe answer none.
    #[tokio::test]
    async fn a_deprecated_fixture_operation_answers_its_headers_on_the_listener_router() {
        let table = crate::deprecation::Deprecations::parse(
            r#"{"operations": [{"method": "GET", "path": "/api/fixture-old/{id}", "operationId": "getFixtureOld",
                "sunset": "2027-06-30", "replacedBy": {"operationId": "getFixtureNew", "path": "/api/fixture-new/{id}"}}]}"#,
        )
        .unwrap();
        let state = Arc::new(HealthState::default());
        state.readiness.mark_ready();
        let routes = Routes::new()
            .get("/api/fixture-old/{id}", || async { "old" })
            .get("/api/fixture-new/{id}", || async { "new" });
        let router = listener_router(routes, None, Limits::default(), state, None, Some(Arc::new(table)));
        let call = |path: &'static str| {
            let router = router.clone();
            async move {
                router
                    .oneshot(Request::get(path).body(Body::empty()).unwrap())
                    .await
                    .unwrap()
            }
        };
        let old = call("/api/fixture-old/3").await;
        assert_eq!(old.status(), 200);
        assert_eq!(old.headers()["deprecation"], "true");
        assert_eq!(old.headers()["sunset"], "Wed, 30 Jun 2027 00:00:00 GMT");
        assert_eq!(
            old.headers()["link"],
            "</api/fixture-new/{id}>; rel=\"successor-version\""
        );
        for path in ["/api/fixture-new/3", health::HEALTH] {
            let other = call(path).await;
            assert!(other.headers().get("deprecation").is_none(), "{path}");
            assert!(other.headers().get("sunset").is_none(), "{path}");
        }
    }

    /// Spec p1/08 C4, R3: every service response carries the request id (the header's when
    /// valid), the fallback answers an unmatched path and the 405 fallback a wrong method, both
    /// inside the request-id layer; the handler sees the same id.
    #[tokio::test]
    async fn request_id_and_fallbacks() {
        use axum::http::Method;

        let state = Arc::new(HealthState::default());
        state.readiness.mark_ready();
        let routes = Routes::new()
            .get("/api/echo", |id: RequestId| async move { id.to_string() })
            .method_not_allowed_fallback(|| async { (axum::http::StatusCode::METHOD_NOT_ALLOWED, "custom 405") });
        let fallback = axum::routing::any(|| async { (axum::http::StatusCode::NOT_FOUND, "custom 404") });
        let router = listener_router(routes, Some(fallback), Limits::default(), state, None, None);
        let call = |method: Method, path: &'static str, id: Option<&'static str>| {
            let router = router.clone();
            async move {
                let mut request = Request::builder().method(method).uri(path);
                if let Some(id) = id {
                    request = request.header("x-request-id", id);
                }
                let response = router.oneshot(request.body(Body::empty()).unwrap()).await.unwrap();
                let status = response.status().as_u16();
                let header = response
                    .headers()
                    .get("x-request-id")
                    .map(|v| v.to_str().unwrap().to_owned());
                let body = axum::body::to_bytes(response.into_body(), 1 << 16).await.unwrap();
                (status, header, String::from_utf8(body.to_vec()).unwrap())
            }
        };

        let (status, header, body) = call(Method::GET, "/api/echo", Some("edge-1")).await;
        assert_eq!(
            (status, header.as_deref(), body.as_str()),
            (200, Some("edge-1"), "edge-1")
        );
        let (status, header, body) = call(Method::GET, "/api/echo", Some("bad id")).await;
        assert_eq!(status, 200);
        assert_eq!(header.as_deref(), Some(body.as_str()), "a new id, the same in both");
        assert_ne!(body, "bad id");
        let (status, header, body) = call(Method::GET, "/api/a/b/c", Some("edge-2")).await;
        assert_eq!(
            (status, header.as_deref(), body.as_str()),
            (404, Some("edge-2"), "custom 404")
        );
        let (status, header, body) = call(Method::POST, "/api/echo", Some("edge-3")).await;
        assert_eq!(
            (status, header.as_deref(), body.as_str()),
            (405, Some("edge-3"), "custom 405")
        );
        let (status, _, _) = call(Method::GET, health::LIVENESS, None).await;
        assert_eq!(status, 200, "health routes still answer");
    }

    /// kn-dev spec p5/17 C7: the completion line is a visible event with the status.
    #[tokio::test]
    async fn request_completion_line_is_visible() {
        #[derive(Clone, Default)]
        struct Fields(Arc<Mutex<Vec<(String, String)>>>);
        impl tracing::field::Visit for Fields {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0
                    .lock()
                    .unwrap()
                    .push((field.name().to_owned(), format!("{value:?}")));
            }
        }
        impl<S: Subscriber> Layer<S> for Fields {
            fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
                if event.metadata().target() == "kn_service::router" {
                    event.record(&mut self.clone());
                }
            }
        }
        let fields = Fields::default();
        let _guard = tracing::subscriber::set_default(tracing_subscriber::registry().with(fields.clone()));
        let state = Arc::new(HealthState::default());
        state.readiness.mark_ready();
        let router = listener_router(testing::routes(), None, Limits::default(), state, None, None);
        let response = router
            .oneshot(Request::get("/api/test?token=secret").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let fields = fields.0.lock().unwrap().clone();
        let names: Vec<&str> = fields.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            [
                "message",
                kn_telemetry::tenant::VISIBLE_FIELD,
                "http.response.status_code",
                "duration_ms"
            ]
        );
        assert!(fields.iter().all(|(_, v)| !v.contains("secret")));
        assert_eq!(fields[2].1, "200");
    }

    /// kn-dev spec p5/17 C3: a request the edge signed joins its `traceparent`; an unsigned one,
    /// or one signed with another key, starts a new trace.
    #[tokio::test]
    async fn traceparent_is_extracted_only_after_verification() {
        use opentelemetry::trace::{TraceContextExt as _, TracerProvider as _};
        use tracing_opentelemetry::OpenTelemetrySpanExt as _;

        let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder().build();
        let subscriber =
            tracing_subscriber::registry().with(tracing_opentelemetry::layer().with_tracer(provider.tracer("test")));
        let _guard = tracing::subscriber::set_default(subscriber);
        let signer = crate::assertion::testing::TestSigner::new();
        let routes = Routes::new().get("/api/trace", || async {
            Span::current().context().span().span_context().trace_id().to_string()
        });
        let state = Arc::new(HealthState::default());
        state.readiness.mark_ready();
        let router = listener_router(
            routes,
            None,
            Limits::default(),
            state,
            Some(Arc::new(signer.keys())),
            None,
        );
        const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
        let traceparent = format!("00-{TRACE}-00f067aa0ba902b7-01");
        let call = |assertion: Option<String>| {
            let router = router.clone();
            let traceparent = traceparent.clone();
            async move {
                let mut request = Request::get("/api/trace").header("traceparent", traceparent);
                if let Some(assertion) = assertion {
                    request = request.header("kn-assertion", assertion);
                }
                let response = router.oneshot(request.body(Body::empty()).unwrap()).await.unwrap();
                let body = axum::body::to_bytes(response.into_body(), 1 << 16).await.unwrap();
                String::from_utf8(body.to_vec()).unwrap()
            }
        };
        let tenant = uuid::Uuid::now_v7();
        let signed = signer.for_request("kn-core", tenant, None, "GET", "/api/trace");
        assert_eq!(call(Some(signed)).await, TRACE);
        assert_ne!(call(None).await, TRACE, "no assertion: a new trace");
        let foreign =
            crate::assertion::testing::TestSigner::new().for_request("kn-core", tenant, None, "GET", "/api/trace");
        assert_ne!(call(Some(foreign)).await, TRACE, "another key: a new trace");
    }
}
