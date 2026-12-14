//! What a handler is given (spec p4/10 → Handlers): the verified claims, the protocol headers the
//! assertion binds, the call's resolved settings (C25) and its typed body.

use std::sync::Arc;
use std::time::{Duration, Instant};

use kn_config::Secret;
use kn_jose::call::Caller;
use kn_jose::verify::VerifiedCall;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::client::{Api, PlatformClient};

/// One verified call, before its body is parsed. Built by the pipeline from the claims only (R3):
/// no field comes from an unsigned header but the ones M10 binds.
pub struct CallContext {
    /// The verified claims.
    pub(crate) verified: VerifiedCall,
    /// `sub` as a UUID: the install (`None` on a native module's own call, whose `sub` is its id;
    /// the install on an installed native call, kn-dev spec p5/14 C3).
    pub(crate) install_id: Option<Uuid>,
    /// `tenant_id` (`None` only on the platform-scope credential test).
    pub(crate) tenant_id: Option<Uuid>,
    /// `tenant_slug`.
    pub(crate) tenant_slug: Option<String>,
    /// `Idempotency-Key`, bound by `idk` (M10).
    pub(crate) idempotency_key: Option<String>,
    /// `traceparent`, passed on to the platform's API (information only).
    pub(crate) traceparent: Option<String>,
    /// `Kn-Access-Token`, bound by `ath` (M10). Never logged, never kept past the call.
    pub(crate) access_token: Option<Secret<String>>,
    /// `Kn-Principal-Token`, bound by `pth` (M10; kn-dev spec p5/01 C27): the install's principal
    /// token on an acting route that declares `principal`. Reached only through
    /// `RouteCall::principal()`; never logged, never kept past the call.
    pub(crate) principal_token: Option<Secret<String>>,
    /// The compact JWS of the verified call, as received (kn-dev spec p6/04 C6). Never logged.
    pub(crate) assertion: Secret<String>,
    /// When the request arrived.
    pub(crate) received: Instant,
    /// The platform's API, shared by every call.
    pub(crate) api: Arc<Api>,
}

impl CallContext {
    /// The install id (`sub`), on an `http` module's call and an installed native call.
    pub fn install_id(&self) -> Option<Uuid> {
        self.install_id
    }

    /// The tenant (`tenant_id`).
    pub fn tenant_id(&self) -> Option<Uuid> {
        self.tenant_id
    }

    /// The tenant's slug (`tenant_slug`).
    pub fn tenant_slug(&self) -> Option<&str> {
        self.tenant_slug.as_deref()
    }

    /// The `caller` claim: information only, never authority (spec p4/02 C8).
    pub fn caller(&self) -> Option<Caller> {
        self.verified.caller()
    }

    /// The verified claims.
    pub fn claims(&self) -> &VerifiedCall {
        &self.verified
    }

    /// `Idempotency-Key`.
    pub fn idempotency_key(&self) -> Option<&str> {
        self.idempotency_key.as_deref()
    }

    /// `traceparent`.
    pub fn traceparent(&self) -> Option<&str> {
        self.traceparent.as_deref()
    }

    /// The compact JWS core signed for this call, exactly as verified (kn-dev spec p6/04 C6): a
    /// native platform module forwards it to core's record-access check, which re-verifies it.
    /// A [`Secret`]: no `Debug`, `Display` or `Serialize`.
    pub fn assertion(&self) -> &Secret<String> {
        &self.assertion
    }

    /// `true` when the call carries a principal token.
    pub fn has_token(&self) -> bool {
        self.access_token.is_some()
    }
}

/// What the body of a call says besides its typed payload: the run, the settings, the deadline.
#[derive(Clone, Debug, Default)]
pub struct CallMeta {
    /// The resolved settings (`settings`, spec p4/04 C21): `{}` when the body has none.
    pub settings: Map<String, Value>,
    /// The body's `timeoutMs`: the platform's deadline for this call.
    pub timeout: Option<Duration>,
    /// An action's or a job's `runId`.
    pub run_id: Option<Uuid>,
    /// An action's `visitId` (spec p4/07 C20).
    pub visit_id: Option<Uuid>,
    /// An action's flow step (`runId`, `flowId`, `step`, `attempt`): `None` on a direct call
    /// (kn-dev spec p5/16 C2) and on every call that is not an action's.
    pub run: Option<RunRef>,
    /// `true` on a direct action call: a user called the action outside any flow (kn-dev spec
    /// p5/16 C2). `false` from a flow and on every call that is not an action's.
    pub direct: bool,
    /// An action call's `record` (kn-protocol `action-call.v1`): the record a record-triggered
    /// run is about, or the record a direct call names (kn-dev spec p5/16 C4; core checked the
    /// caller may read it). `None` when the body's `record` is `null` or absent.
    pub record: Option<RecordRef>,
}

impl CallMeta {
    /// The flow run this call is a step of: an action's `runId` from a flow, the default `run`
    /// of [`PlatformClient::publish`]. A job's `runId` names a job run, and a direct action call
    /// is in no run, so both are `None`: core's `module-events` refuses a `run` that is not one of
    /// the tenant's flow runs.
    pub fn flow_run(&self) -> Option<Uuid> {
        self.run.as_ref().map(|run| run.id)
    }
}

/// The record an action call names (kn-protocol `action-call.v1` `record`: `{type, id}`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordRef {
    /// The record's collection (`type`).
    pub collection: String,
    /// The record's id (`id`).
    pub id: String,
}

/// The flow step an action call runs for (kn-protocol `action-call.v1`: `runId`, `flowId`,
/// `step`, `attempt`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunRef {
    /// The run (`runId`).
    pub id: Uuid,
    /// The flow (`flowId`).
    pub flow_id: Uuid,
    /// The step's state name (`step`).
    pub step: String,
    /// The attempt, from 1.
    pub attempt: u32,
}

/// A call to a handler, with its typed body `B`.
pub struct Call<B> {
    ctx: Arc<CallContext>,
    meta: CallMeta,
    body: B,
}

/// Why typed settings could not be read (C25): the author's type disagrees with its own
/// `module-settings.json`, so the call is answered `500`.
#[derive(Debug, thiserror::Error)]
#[error("the settings do not match the handler's type: {0}")]
pub struct SettingsError(#[from] serde_json::Error);

impl<B> Call<B> {
    pub(crate) fn new(ctx: Arc<CallContext>, meta: CallMeta, body: B) -> Self {
        Self { ctx, meta, body }
    }

    /// The context: claims and headers.
    pub fn context(&self) -> &CallContext {
        &self.ctx
    }

    /// The install id (`sub`).
    pub fn install_id(&self) -> Option<Uuid> {
        self.ctx.install_id
    }

    /// The tenant id.
    pub fn tenant_id(&self) -> Option<Uuid> {
        self.ctx.tenant_id
    }

    /// The tenant slug.
    pub fn tenant_slug(&self) -> Option<&str> {
        self.ctx.tenant_slug()
    }

    /// The `caller` claim (information only).
    pub fn caller(&self) -> Option<Caller> {
        self.ctx.caller()
    }

    /// `Idempotency-Key`.
    pub fn idempotency_key(&self) -> Option<&str> {
        self.ctx.idempotency_key()
    }

    /// `traceparent`.
    pub fn traceparent(&self) -> Option<&str> {
        self.ctx.traceparent()
    }

    /// The run of an action or a job (`runId`).
    pub fn run_id(&self) -> Option<Uuid> {
        self.meta.run_id
    }

    /// An action's `visitId`.
    pub fn visit_id(&self) -> Option<Uuid> {
        self.meta.visit_id
    }

    /// An action's flow step; `None` on a direct call (kn-dev spec p5/16 C2).
    pub fn run(&self) -> Option<&RunRef> {
        self.meta.run.as_ref()
    }

    /// `true` on a direct action call (kn-dev spec p5/16 C2): the parameters and the record are
    /// the caller's choice, and the handler acts as the install's principal, whose reach can
    /// exceed the caller's. A direct action's handler authorizes every record its parameters name
    /// for the caller (`caller()`), or returns nothing the caller could not read.
    pub fn is_direct(&self) -> bool {
        self.meta.direct
    }

    /// An action call's `record`: the record a record-triggered run is about, or the record a
    /// direct call names (kn-dev spec p5/16 C4, p6/06 C6). On a direct call core checked that the
    /// caller may read it, and it is still the caller's choice: the handler checks its
    /// collection before acting on it. `None` on every other call.
    pub fn record(&self) -> Option<&RecordRef> {
        self.meta.record.as_ref()
    }

    /// The resolved settings (C25): never read from anywhere else.
    pub fn settings(&self) -> &Map<String, Value> {
        &self.meta.settings
    }

    /// The settings as `S`.
    ///
    /// # Errors
    /// A settings object `S` does not describe.
    pub fn settings_as<S: DeserializeOwned>(&self) -> Result<S, SettingsError> {
        Ok(serde_json::from_value(Value::Object(self.meta.settings.clone()))?)
    }

    /// The call's metadata.
    pub fn meta(&self) -> &CallMeta {
        &self.meta
    }

    /// The typed body.
    pub fn body(&self) -> &B {
        &self.body
    }

    /// The typed body, taken.
    pub fn into_body(self) -> B {
        self.body
    }

    /// When the platform stops waiting for this call: `received + timeoutMs`, if the body has one.
    pub fn deadline(&self) -> Option<Instant> {
        self.meta.timeout.map(|timeout| self.ctx.received + timeout)
    }

    /// A client of the platform's API as the install's principal, with this call's token (C24):
    /// `None` when the call carries none (health, `ws`, `disabled`, `uninstalled`, a native
    /// module's own call). An installed native call carries one (kn-dev spec p5/14 C3).
    pub fn platform(&self) -> Option<PlatformClient<'_>> {
        PlatformClient::for_call(&self.ctx, self.deadline(), self.meta.flow_run())
    }

    /// The client with the call's `Kn-Principal-Token` (kn-dev spec p5/01 C27), with
    /// `platform()`'s deadline: only [`crate::RouteCall::principal`] reaches it.
    pub(crate) fn principal_platform(&self) -> Option<PlatformClient<'_>> {
        PlatformClient::for_principal(&self.ctx, self.deadline())
    }
}

/// The time from `received` until `deadline_ms` (Unix epoch milliseconds, a route call's
/// `route.deadline`, kn-dev spec p5/14 C18), on this process's monotonic clock: the time already
/// spent since `received` plus what the wall clock leaves until the deadline (zero once past).
pub(crate) fn until_epoch_ms(deadline_ms: i64, received: Instant) -> Duration {
    let now_ms = jiff::Timestamp::now().as_millisecond();
    let left = u64::try_from(deadline_ms.saturating_sub(now_ms)).unwrap_or(0);
    received.elapsed() + Duration::from_millis(left)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde::Deserialize;
    use serde_json::json;

    use super::*;

    /// A job's `runId` is a job run, never the default `run` of an event; a flow action's is.
    #[test]
    fn only_a_flow_step_links_its_run() {
        let job = CallMeta {
            run_id: Some(Uuid::from_u128(1)),
            ..CallMeta::default()
        };
        assert_eq!(job.flow_run(), None);
        let step = CallMeta {
            run_id: Some(Uuid::from_u128(2)),
            run: Some(RunRef {
                id: Uuid::from_u128(2),
                flow_id: Uuid::from_u128(3),
                step: "Send".to_owned(),
                attempt: 1,
            }),
            ..CallMeta::default()
        };
        assert_eq!(step.flow_run(), Some(Uuid::from_u128(2)));
    }

    /// Kn-dev spec p5/14 C18: an epoch deadline is the time left on the monotonic clock, counted
    /// from when the call arrived; a past one is no time at all.
    #[test]
    fn epoch_deadline_from_received() {
        let received = Instant::now();
        let now_ms = jiff::Timestamp::now().as_millisecond();
        let ahead = until_epoch_ms(now_ms + 5_000, received);
        assert!(ahead <= Duration::from_millis(5_000) + received.elapsed(), "{ahead:?}");
        assert!(ahead >= Duration::from_millis(4_000), "{ahead:?}");
        assert!(until_epoch_ms(now_ms - 5_000, received) <= received.elapsed());
    }

    /// Kn-dev spec p6/04 C6: the handler sees the exact compact JWS core signed, and nothing
    /// prints it: the context's accessor is a `Secret` whose `Debug` is redacted.
    #[tokio::test]
    async fn assertion_is_kept_redacted() {
        use crate::testing::{CallOptions, TestPlatform};
        use std::sync::Mutex;

        let platform = TestPlatform::start_native("kn-files").await;
        struct Active;
        impl crate::installs::TenantCheck for Active {
            fn active(
                &self,
                _tenant: Uuid,
            ) -> futures::future::BoxFuture<'_, Result<bool, crate::installs::TenantCheckError>> {
                Box::pin(std::future::ready(Ok(true)))
            }
        }
        let mut config = platform.module_config();
        config.jwks = crate::config::Jwks::Url(platform.jwks_url());
        let version = crate::router::tests::version(
            json!({"id": "kn-files", "provides": [{"port": "kn-files.probe", "version": 1, "operations": [
                {"op": "ping", "runtime": "native"}
            ]}]}),
            None,
        );
        let seen: Arc<Mutex<Option<(String, String)>>> = Arc::default();
        let into = seen.clone();
        let (_sender, refresh) = crate::installs::KeyRefresh::channel();
        let module = crate::Module::builder(config, version)
            .tenant_check(Active)
            .key_refresh(refresh)
            .port_op(
                "kn-files.probe",
                "ping",
                move |call: Call<crate::ports::PortCall<Value>>| {
                    let into = into.clone();
                    async move {
                        let secret = call.context().assertion();
                        *into.lock().unwrap() = Some((secret.expose().clone(), format!("{secret:?}")));
                        Ok::<_, crate::ports::PortError>(json!({}))
                    }
                },
            )
            .build()
            .unwrap();
        let call = platform.port_call("kn-files.probe", "ping", json!({}), &CallOptions::default());
        let prepared = platform.prepare(&call).unwrap();
        let sent = prepared.headers[http::header::AUTHORIZATION]
            .to_str()
            .unwrap()
            .strip_prefix("Bearer ")
            .unwrap()
            .to_owned();
        let answer = platform.send_prepared(&module.router(), &prepared).await.unwrap();
        assert_eq!(answer.status, http::StatusCode::OK);
        let (kept, printed) = seen.lock().unwrap().clone().unwrap();
        assert_eq!(kept, sent);
        assert_eq!(kept.split('.').count(), 3);
        assert!(!printed.contains(&sent) && printed.contains("redacted"), "{printed}");
    }

    /// C25: the settings deserialize into the author's type; a mismatch is an error.
    #[test]
    fn settings_as_typed() {
        #[derive(Deserialize, PartialEq, Debug)]
        struct Settings {
            greeting: String,
        }
        let ctx = crate::testing::context_for_tests();
        let Value::Object(settings) = json!({"greeting": "hello"}) else {
            unreachable!()
        };
        let call = Call::new(
            ctx.clone(),
            CallMeta {
                settings,
                ..CallMeta::default()
            },
            (),
        );
        assert_eq!(
            call.settings_as::<Settings>().unwrap(),
            Settings {
                greeting: "hello".into()
            }
        );
        let Value::Object(other) = json!({"greeting": 1}) else {
            unreachable!()
        };
        let call = Call::new(
            ctx,
            CallMeta {
                settings: other,
                ..CallMeta::default()
            },
            (),
        );
        assert!(call.settings_as::<Settings>().is_err());
    }
}
