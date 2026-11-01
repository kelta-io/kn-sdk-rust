use std::sync::Arc;

use axum::Router;
use axum::extract::{MatchedPath, Request};
use tower_http::trace::{DefaultOnResponse, TraceLayer};
use tracing::{Level, Span};

use crate::health::{self, HealthState};
use crate::routes::Routes;

/// The router one listener serves.
///
/// Request tracing and logging wrap the services' routes only. The health routes are merged in
/// after the layers, so probes are never traced, logged or counted (spec 01, R10). Later
/// per-request layers (tenant resolution, concurrency limits, request metrics) go on the
/// services' routes in the same place.
pub(crate) fn listener_router(services: Routes, health: Arc<HealthState>) -> Router {
    let traced = services.into_router().layer(
        TraceLayer::new_for_http()
            .make_span_with(request_span)
            .on_response(DefaultOnResponse::new().level(Level::INFO)),
    );
    traced.merge(health::routes().with_state(health).into_router())
}

/// A span named by method and route pattern. The raw URI is left out: a query string can carry
/// a token.
fn request_span(request: &Request) -> Span {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or("unmatched", MatchedPath::as_str);
    tracing::info_span!(
        "http.request",
        http.request.method = %request.method(),
        http.route = route,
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
        let router = listener_router(testing::routes(), state);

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
}
