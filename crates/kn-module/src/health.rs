//! Health (`GET /health`, kn-dev spec p4/10 C16; spec p4/04 C30). Healthy is `200` with
//! `status` exactly `ok`. A health call has no token: [`Call::platform`] is `None`.

use std::future::Future;
use std::sync::Arc;

use axum::response::Response;
use http::StatusCode;

use crate::answer;
use crate::call::{Call, CallContext, CallMeta};
use crate::endpoint::{Endpoint, Incoming};

/// A health handler's answer (kn-dev spec p4/10 C16).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Health {
    /// `200 {"status": "ok"}`.
    Ok,
    /// `503 {"status": "down"}`. The reason is logged at `warn`, never sent.
    Down(String),
}

impl crate::module::Builder {
    /// Registers the health handler (kn-dev spec p4/10 C16). Without one, every check is
    /// `200 {"status": "ok"}`.
    #[must_use]
    pub fn health<F, Fut>(mut self, handler: F) -> Self
    where
        F: Fn(Call<()>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Health> + Send + 'static,
    {
        let handler = Arc::new(handler);
        let endpoint: Endpoint = Arc::new(move |incoming: Incoming| {
            let handler = handler.clone();
            Box::pin(async move { health_call(incoming.ctx, &*handler).await })
        });
        if self.registry.health.is_some() {
            self.problems.push("health is registered twice".to_owned());
        } else {
            self.registry.health = Some(endpoint);
        }
        self
    }
}

/// C16's default: `200 {"status": "ok"}`.
pub(crate) fn default_endpoint() -> Endpoint {
    Arc::new(|_incoming| Box::pin(async { answer_of(Health::Ok) }))
}

async fn health_call<F, Fut>(ctx: Arc<CallContext>, handler: &F) -> Response
where
    F: Fn(Call<()>) -> Fut,
    Fut: Future<Output = Health>,
{
    answer_of(handler(Call::new(ctx, CallMeta::default(), ())).await)
}

fn answer_of(health: Health) -> Response {
    match health {
        Health::Ok => answer::json(StatusCode::OK, &serde_json::json!({ "status": "ok" })),
        Health::Down(reason) => {
            tracing::warn!(%reason, "health check: down");
            answer::json(
                StatusCode::SERVICE_UNAVAILABLE,
                &serde_json::json!({ "status": "down" }),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::json;

    use super::*;
    use crate::actions::test_support::{context, json};

    /// C16: the default is `200 ok`; `Down` is `503 down` and the reason is never sent.
    #[tokio::test]
    async fn default_ok_and_down_is_503_without_reason() {
        let ok = answer_of(Health::Ok);
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(json(ok).await, json!({"status": "ok"}));

        // A health call carries no token: no platform client.
        let ctx = context(json!({"sub": "0193f5a2-7000-7000-8000-000000000a01"}), None);
        let down = health_call(ctx, &|call: Call<()>| {
            assert!(call.platform().is_none());
            async { Health::Down("database secret-reason unreachable".into()) }
        })
        .await;
        assert_eq!(down.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(down.into_body(), usize::MAX).await.unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("secret-reason"));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            json!({"status": "down"})
        );
    }
}
