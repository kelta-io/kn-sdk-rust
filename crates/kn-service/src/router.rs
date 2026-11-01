use std::sync::Arc;

use axum::Router;
use axum::extract::{DefaultBodyLimit, MatchedPath, Request};
use tower_http::trace::{DefaultOnResponse, TraceLayer};
use tracing::{Level, Span};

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
) -> Router {
    let router = services.into_router();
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
                .make_span_with(request_span)
                .on_response(DefaultOnResponse::new().level(Level::INFO)),
        )
        .layer(axum::middleware::from_fn(request_id::layer));
    traced.merge(health::routes().with_state(health).into_router())
}

/// A span named by method and route pattern, with the request id. The raw URI is left out: a
/// query string can carry a token.
fn request_span(request: &Request) -> Span {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or("unmatched", MatchedPath::as_str);
    let id = request.extensions().get::<RequestId>().map_or("", RequestId::as_str);
    tracing::info_span!(
        "http.request",
        http.request.method = %request.method(),
        http.route = route,
        request_id = id,
    )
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
        let router = listener_router(testing::routes(), None, Limits::default(), state);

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
        assert!(traced.iter().any(|e| e.starts_with("event tower_http")), "{traced:?}");

        for path in [health::HEALTH, health::LIVENESS, health::READINESS, health::INFO] {
            assert_eq!(call(path).await, 200, "{path}");
            assert_eq!(captured.take(), Vec::<String>::new(), "{path} was traced or logged");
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
        let router = listener_router(routes, Some(fallback), Limits::default(), state);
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
}
