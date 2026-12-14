//! Lifecycle notices, `POST /lifecycle` (kn-dev spec p4/10 C22, spec p4/03 Annex C).
//!
//! The endpoint applies M13 itself, since `installed` introduces an install: `installed` may name
//! an install the store does not know; every other notice needs a known, non-removed install of
//! the call's tenant. A notice is applied only when its `sequence` is higher than the install's
//! `last_sequence`: the handler first, then [`InstallStore::apply`](crate::installs::InstallStore)
//! once it returned `Ok`. A notice at or below it is `204` without the handler.

use std::future::Future;
use std::sync::Arc;

use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use uuid::Uuid;

use crate::answer::{empty, retry_later};
use crate::call::{Call, CallContext, CallMeta};
use crate::endpoint::{BoxFuture, Endpoint};
use crate::installs::{InstallKey, InstallStore, Trust, install_key};

/// What a notice says happened (spec p4/03 Annex C).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LifecycleEvent {
    /// The install was created (carries a token).
    Installed,
    /// The install moved to another version (carries a token).
    Upgraded,
    /// The install was enabled (carries a token).
    Enabled,
    /// The install was disabled (no token).
    Disabled,
    /// The install was removed (no token); every later call for it is `401`.
    Uninstalled,
    /// An event this SDK does not know: applied as a sequence step only.
    #[serde(other)]
    Unknown,
}

impl LifecycleEvent {
    /// Whether the platform sends the principal token with this event.
    pub fn carries_token(self) -> bool {
        matches!(self, Self::Installed | Self::Upgraded | Self::Enabled)
    }
}

/// A lifecycle notice's body (`lifecycle-notice.v1`, spec p4/03 Annex C; kn-dev spec p4/10 C22).
/// Members this SDK does not know are ignored (C3).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LifecycleNotice {
    /// What happened.
    pub event: LifecycleEvent,
    /// The notice's id (also its `Idempotency-Key`).
    pub notice_id: Uuid,
    /// The install's notice sequence: 1 for the first, then one more per notice.
    pub sequence: i64,
    /// The install (the assertion's `sub`).
    pub install_id: Uuid,
    /// The install's tenant.
    pub tenant_id: Uuid,
    /// The module id.
    pub module_id: String,
    /// The version the notice is about (for `uninstalled`, the removed one).
    pub version: String,
    /// The version upgraded from, on `upgraded`.
    #[serde(default)]
    pub from_version: Option<String>,
    /// Whether the install is enabled as of the change.
    pub enabled: bool,
    /// On `uninstalled`: whether the admin asked to remove the install's data (informational).
    #[serde(default)]
    pub remove_data: Option<bool>,
}

/// A lifecycle handler's refusal (kn-dev spec p4/10 C22).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LifecycleError {
    /// Try again later: `503`, retried by the platform.
    #[error("retry the notice later")]
    Retry,
    /// Refused: `422`. An `installed` or `upgraded` install is left `failed` (spec p4/03 C22).
    #[error("the notice is refused")]
    Refuse,
}

type Handler = Arc<dyn Fn(Call<LifecycleNotice>) -> BoxFuture<'static, Result<(), LifecycleError>> + Send + Sync>;

impl crate::module::Builder {
    /// The lifecycle handler (kn-dev spec p4/10 C22): called once per new notice, before the
    /// install store applies it. `Ok` is `204`, [`LifecycleError::Retry`] `503`,
    /// [`LifecycleError::Refuse`] `422`. Without one, every notice is applied and answered `204`.
    pub fn on_lifecycle<F, Fut>(mut self, handler: F) -> Self
    where
        F: Fn(Call<LifecycleNotice>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), LifecycleError>> + Send + 'static,
    {
        if self.registry.lifecycle.is_some() {
            self.problems
                .push("the lifecycle handler is registered twice".to_owned());
            return self;
        }
        let handler: Handler = Arc::new(move |call| Box::pin(handler(call)));
        self.registry.lifecycle = Some(endpoint(Some(handler)));
        self
    }
}

/// The endpoint with no handler: every new notice is applied and answered `204` (C22).
pub(crate) fn default_endpoint() -> Endpoint {
    endpoint(None)
}

fn endpoint(handler: Option<Handler>) -> Endpoint {
    Arc::new(move |incoming| {
        let handler = handler.clone();
        Box::pin(async move {
            let crate::endpoint::Incoming { state, ctx, body, .. } = incoming;
            match &state.trust {
                Trust::Installs(store) => notice(store.as_ref(), ctx, &body, handler.as_ref()).await,
                // A native module has no installs and gets no notices (spec p4/07 C15).
                Trust::Native { .. } => empty(StatusCode::NOT_FOUND),
            }
        })
    })
}

/// One notice against `store` (C21's M13 for notices, then C22).
async fn notice(store: &dyn InstallStore, ctx: Arc<CallContext>, body: &[u8], handler: Option<&Handler>) -> Response {
    let Ok(notice) = serde_json::from_slice::<LifecycleNotice>(body) else {
        return empty(StatusCode::BAD_REQUEST);
    };
    let Some(key) = install_key(&ctx) else {
        return empty(StatusCode::UNAUTHORIZED);
    };
    let Some(tenant_id) = ctx.tenant_id else {
        return empty(StatusCode::UNAUTHORIZED);
    };
    // The claims are the authority (R3): a body about another install or tenant is not this call's.
    if notice.install_id != key.install_id || notice.tenant_id != tenant_id {
        return empty(StatusCode::BAD_REQUEST);
    }
    let known = match store.get(&key).await {
        Ok(known) => known,
        Err(error) => {
            tracing::warn!(%error, "install store unavailable");
            return retry_later();
        }
    };
    match &known {
        None if notice.event != LifecycleEvent::Installed => return empty(StatusCode::UNAUTHORIZED),
        Some(state) if state.removed || state.tenant_id != tenant_id => return empty(StatusCode::UNAUTHORIZED),
        Some(state) if notice.sequence <= state.last_sequence => return empty(StatusCode::NO_CONTENT),
        _ => {}
    }
    if let Some(handler) = handler {
        let ctx = if notice.event.carries_token() {
            ctx
        } else {
            without_token(&ctx)
        };
        match handler(Call::new(ctx, CallMeta::default(), notice.clone())).await {
            Ok(()) => {}
            Err(LifecycleError::Retry) => return retry_later(),
            Err(LifecycleError::Refuse) => return empty(StatusCode::UNPROCESSABLE_ENTITY),
        }
    }
    apply(store, &key, &notice).await
}

async fn apply(store: &dyn InstallStore, key: &InstallKey, notice: &LifecycleNotice) -> Response {
    match store.apply(key, notice).await {
        Ok(_) => empty(StatusCode::NO_CONTENT),
        Err(error) => {
            tracing::warn!(%error, "install store unavailable");
            retry_later()
        }
    }
}

/// `ctx` without the principal token: `disabled` and `uninstalled` carry none, so `platform()` is
/// `None` on them whatever arrived (C22).
fn without_token(ctx: &CallContext) -> Arc<CallContext> {
    Arc::new(CallContext {
        verified: ctx.verified.clone(),
        install_id: ctx.install_id,
        tenant_id: ctx.tenant_id,
        tenant_slug: ctx.tenant_slug.clone(),
        idempotency_key: ctx.idempotency_key.clone(),
        traceparent: ctx.traceparent.clone(),
        access_token: None,
        principal_token: None,
        assertion: ctx.assertion.clone(),
        received: ctx.received,
        api: ctx.api.clone(),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::Mutex;

    use kn_config::Secret;
    use kn_jose::verify::VerifiedCall;
    use serde_json::{Value, json};

    use super::*;
    use crate::installs::EphemeralInstallStore;

    pub(crate) const ISS: &str = "https://platform.test/api/modules";

    /// A verified context with `claims`, a token when `token`.
    pub(crate) fn ctx_with(claims: Value, token: bool) -> Arc<CallContext> {
        let Value::Object(claims) = claims else { unreachable!() };
        let verified = VerifiedCall {
            kid: "k".into(),
            claims,
        };
        Arc::new(CallContext {
            install_id: verified.install_id().and_then(|sub| Uuid::parse_str(sub).ok()),
            tenant_id: verified.tenant_id().and_then(|id| Uuid::parse_str(id).ok()),
            tenant_slug: verified.tenant_slug().map(str::to_owned),
            idempotency_key: None,
            traceparent: None,
            access_token: token.then(|| Secret::new("token".to_owned())),
            principal_token: None,
            assertion: Secret::new(String::new()),
            received: std::time::Instant::now(),
            api: Arc::new(
                crate::client::Api::new(&crate::config::ModuleConfig::new(
                    ISS,
                    crate::config::Audience::Base("https://module.test".into()),
                ))
                .unwrap(),
            ),
            verified,
        })
    }

    pub(crate) fn install_ctx(install: Uuid, tenant: Uuid, token: bool) -> Arc<CallContext> {
        ctx_with(
            json!({"iss": ISS, "sub": install.to_string(), "tenant_id": tenant.to_string(), "tenant_slug": "acme"}),
            token,
        )
    }

    fn body(event: &str, sequence: i64, install: Uuid, tenant: Uuid) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "event": event, "noticeId": Uuid::new_v4(), "sequence": sequence, "installId": install,
            "tenantId": tenant, "moduleId": "acc-example", "version": "1.0.0", "fromVersion": null,
            "enabled": event != "disabled", "removeData": null, "later": "ignored"
        }))
        .unwrap()
    }

    /// The events the handler saw, with whether `platform()` was there.
    type Seen = Arc<Mutex<Vec<(LifecycleEvent, i64, bool)>>>;

    fn recording(answer: Result<(), LifecycleError>) -> (Handler, Seen) {
        let seen: Seen = Arc::default();
        let log = seen.clone();
        let handler: Handler = Arc::new(move |call: Call<LifecycleNotice>| {
            let log = log.clone();
            Box::pin(async move {
                let notice = call.body();
                log.lock()
                    .unwrap()
                    .push((notice.event, notice.sequence, call.platform().is_some()));
                answer
            })
        });
        (handler, seen)
    }

    async fn send(
        store: &EphemeralInstallStore,
        handler: &Handler,
        event: &str,
        sequence: i64,
        install: Uuid,
        tenant: Uuid,
    ) -> StatusCode {
        let token = matches!(event, "installed" | "upgraded" | "enabled");
        let ctx = install_ctx(install, tenant, token);
        notice(store, ctx, &body(event, sequence, install, tenant), Some(handler))
            .await
            .status()
    }

    /// C22: applied in `sequence` order; a repeat or an older notice is `204` without the handler;
    /// an unknown install takes only `installed`; after `uninstalled`, the install is removed.
    #[tokio::test]
    async fn sequence_order_and_repeats() {
        let store = EphemeralInstallStore::new();
        let (handler, seen) = recording(Ok(()));
        let (install, tenant) = (Uuid::new_v4(), Uuid::new_v4());
        assert_eq!(
            send(&store, &handler, "disabled", 1, install, tenant).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            send(&store, &handler, "installed", 1, install, tenant).await,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            send(&store, &handler, "installed", 1, install, tenant).await,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            send(&store, &handler, "upgraded", 3, install, tenant).await,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            send(&store, &handler, "disabled", 2, install, tenant).await,
            StatusCode::NO_CONTENT
        );
        // Another tenant's call for the install is refused, even `installed`.
        assert_eq!(
            send(&store, &handler, "installed", 9, install, Uuid::new_v4()).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            send(&store, &handler, "uninstalled", 4, install, tenant).await,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            send(&store, &handler, "enabled", 5, install, tenant).await,
            StatusCode::UNAUTHORIZED
        );
        let events: Vec<_> = seen
            .lock()
            .unwrap()
            .iter()
            .map(|(event, seq, _)| (*event, *seq))
            .collect();
        assert_eq!(
            events,
            vec![
                (LifecycleEvent::Installed, 1),
                (LifecycleEvent::Upgraded, 3),
                (LifecycleEvent::Uninstalled, 4)
            ]
        );
        let key = InstallKey {
            iss: ISS.into(),
            install_id: install,
        };
        let state = store.get(&key).await.unwrap().unwrap();
        assert!(state.removed && !state.enabled);
        assert_eq!(state.last_sequence, 4);
        // A body naming another install than `sub` is refused.
        let ctx = install_ctx(install, tenant, true);
        let other = body("installed", 1, Uuid::new_v4(), tenant);
        assert_eq!(
            notice(&store, ctx, &other, None).await.status(),
            StatusCode::BAD_REQUEST
        );
    }

    /// C22: `Refuse` is `422` and `Retry` `503`; neither applies the notice, so it reaches the
    /// handler again.
    #[tokio::test]
    async fn refuse_is_422_and_retry_503() {
        let store = EphemeralInstallStore::new();
        let (install, tenant) = (Uuid::new_v4(), Uuid::new_v4());
        let (refuse, refused) = recording(Err(LifecycleError::Refuse));
        assert_eq!(
            send(&store, &refuse, "installed", 1, install, tenant).await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        let (retry, retried) = recording(Err(LifecycleError::Retry));
        let ctx = install_ctx(install, tenant, true);
        let answer = notice(&store, ctx, &body("installed", 1, install, tenant), Some(&retry)).await;
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(answer.headers().get(http::header::RETRY_AFTER).unwrap(), "1");
        assert_eq!(refused.lock().unwrap().len(), 1);
        assert_eq!(retried.lock().unwrap().len(), 1);
        let key = InstallKey {
            iss: ISS.into(),
            install_id: install,
        };
        assert_eq!(store.get(&key).await.unwrap(), None);
    }

    /// C22: `installed`, `upgraded` and `enabled` carry a token: `platform()` is there.
    #[tokio::test]
    async fn token_on_enabled() {
        let store = EphemeralInstallStore::new();
        let (handler, seen) = recording(Ok(()));
        let (install, tenant) = (Uuid::new_v4(), Uuid::new_v4());
        for (sequence, event) in [(1, "installed"), (2, "upgraded"), (3, "disabled"), (4, "enabled")] {
            assert_eq!(
                send(&store, &handler, event, sequence, install, tenant).await,
                StatusCode::NO_CONTENT
            );
        }
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen[3], (LifecycleEvent::Enabled, 4, true));
        assert!(seen[0].2 && seen[1].2);
    }

    /// C22: `disabled` and `uninstalled` carry none: `platform()` is `None`, even when a token
    /// arrived.
    #[tokio::test]
    async fn no_token_on_disabled_and_uninstalled() {
        let store = EphemeralInstallStore::new();
        let (handler, seen) = recording(Ok(()));
        let (install, tenant) = (Uuid::new_v4(), Uuid::new_v4());
        assert_eq!(
            send(&store, &handler, "installed", 1, install, tenant).await,
            StatusCode::NO_CONTENT
        );
        for (sequence, event) in [(2, "disabled"), (3, "uninstalled")] {
            let ctx = install_ctx(install, tenant, true);
            let answer = notice(&store, ctx, &body(event, sequence, install, tenant), Some(&handler)).await;
            assert_eq!(answer.status(), StatusCode::NO_CONTENT);
        }
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen[1], (LifecycleEvent::Disabled, 2, false));
        assert_eq!(seen[2], (LifecycleEvent::Uninstalled, 3, false));
    }
}
