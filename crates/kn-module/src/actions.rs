//! Actions (`POST /actions/{key}`, kn-dev spec p4/10 C11; spec p4/04 C4, C5, C10, C11).
//!
//! A sync action answers `200 {"output": …}` or `200 {"error": {name, cause}}`. An async action
//! may answer `202` and finish its task later through a [`TaskHandle`] (C12), or answer at once like
//! a sync one, which settles the task.
//!
//! **Direct calls** (kn-dev spec p5/16 C1, C2). An action whose manifest entry sets `direct: true`
//! can also be called by a user outside any flow (`POST /api/module-action-calls`). Its handler is
//! the same; [`Call::is_direct`] is `true`, [`Call::run`] is `None`, and the `caller` claim is the
//! calling user, with `via` when a module made the call for the user with a delegated token. The
//! parameters and the record are the caller's choice, and the handler acts as the install's
//! principal, whose reach can exceed the caller's: a direct action's handler authorizes every
//! record its parameters name for the caller, or returns nothing the caller could not read. Core
//! checks only the caller's permission for the action and the call's named `record`.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::response::Response;
use http::StatusCode;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::answer;
use crate::call::{Call, CallContext, CallMeta, RecordRef, RunRef};
use crate::endpoint::{BoxFuture, Endpoint, Incoming};
use crate::task::{TaskHandle, TaskRef};

/// Why an action did not produce its output (kn-dev spec p4/10 C11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActionError {
    /// A business failure the flow may catch by `name`: `200 {"error": {name, cause}}`. `name`
    /// matches kn-protocol's error-name pattern and does not start `States.`, `Flow.`, `Port.` or
    /// `Module.`; a bad name is the author's bug (`500`).
    Business {
        /// One of the action's declared `errors`.
        name: String,
        /// What went wrong, for the flow (at most 2000 characters).
        cause: Option<String>,
    },
    /// The module cannot serve the call now: `503`. The task raises `Module.Unavailable`.
    Unavailable,
}

impl ActionError {
    /// A business failure named `name`, with `cause`.
    pub fn business(name: impl Into<String>, cause: impl Into<String>) -> Self {
        Self::Business {
            name: name.into(),
            cause: Some(cause.into()),
        }
    }
}

/// The work an async action runs after its `202` (kn-dev spec p4/10 C12): given the task's
/// handle, it completes or fails the task.
pub struct TaskWork(Box<dyn FnOnce(TaskHandle) -> BoxFuture<'static, ()> + Send>);

impl TaskWork {
    /// The work `f` runs with the task's handle.
    pub fn new<F, Fut>(f: F) -> Self
    where
        F: FnOnce(TaskHandle) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Self(Box::new(move |handle| Box::pin(f(handle))))
    }
}

/// An async action's answer (kn-dev spec p4/10 C11).
pub enum AsyncAnswer<O> {
    /// `202`: the SDK then runs the work with the task's handle (C12).
    Accepted(TaskWork),
    /// `200 {"output": O}` at once, which settles the task (spec p4/04 C11).
    Done(O),
}

impl<O> AsyncAnswer<O> {
    /// `202`, then `f` runs with the task's handle.
    pub fn accept<F, Fut>(f: F) -> Self
    where
        F: FnOnce(TaskHandle) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Self::Accepted(TaskWork::new(f))
    }
}

impl crate::module::Builder {
    /// Registers the handler of the sync action `key` (kn-dev spec p4/10 C11). `P` is read from
    /// the call's `parameters`; a body it does not describe is `400`.
    #[must_use]
    pub fn action<P, O, F, Fut>(self, key: impl Into<String>, handler: F) -> Self
    where
        P: DeserializeOwned + Send + 'static,
        O: Serialize + Send + 'static,
        F: Fn(Call<P>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<O, ActionError>> + Send + 'static,
    {
        let handler = Arc::new(handler);
        let endpoint: Endpoint = Arc::new(move |incoming: Incoming| {
            let handler = handler.clone();
            Box::pin(async move { sync_call(incoming.ctx, &incoming.body, &*handler).await })
        });
        self.register_action(key.into(), false, endpoint)
    }

    /// Registers the handler of the action `key` the manifest marks `async` (kn-dev spec p4/10
    /// C11, C12). A call without `task` is `400`, and no handler runs.
    #[must_use]
    pub fn async_action<P, O, F, Fut>(self, key: impl Into<String>, handler: F) -> Self
    where
        P: DeserializeOwned + Send + 'static,
        O: Serialize + Send + 'static,
        F: Fn(Call<P>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<AsyncAnswer<O>, ActionError>> + Send + 'static,
    {
        let handler = Arc::new(handler);
        let endpoint: Endpoint = Arc::new(move |incoming: Incoming| {
            let handler = handler.clone();
            Box::pin(async move { async_call(incoming.ctx, &incoming.body, &*handler).await })
        });
        self.register_action(key.into(), true, endpoint)
    }

    fn register_action(mut self, key: String, is_async: bool, endpoint: Endpoint) -> Self {
        match self.registry.actions.entry(key) {
            std::collections::btree_map::Entry::Occupied(entry) => {
                let key = entry.key();
                self.problems.push(format!("action `{key}` is registered twice"));
            }
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert((is_async, endpoint));
            }
        }
        self
    }
}

/// The members of an action call the SDK reads (kn-protocol `action-call.v1`). Lenient: an
/// unknown member is ignored (C3).
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct ActionBody {
    #[serde(default)]
    parameters: Option<Value>,
    #[serde(default)]
    settings: Option<Map<String, Value>>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    run_id: Option<Uuid>,
    #[serde(default)]
    flow_id: Option<Uuid>,
    #[serde(default)]
    step: Option<String>,
    #[serde(default)]
    attempt: Option<u32>,
    #[serde(default)]
    direct: bool,
    #[serde(default)]
    visit_id: Option<Uuid>,
    #[serde(default)]
    task: Option<TaskBody>,
    #[serde(default)]
    record: Option<RecordBody>,
}

/// `record`: `{type, id}` or `null`.
#[derive(serde::Deserialize)]
struct RecordBody {
    #[serde(rename = "type")]
    collection: String,
    id: String,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct TaskBody {
    id: Uuid,
    expires_at: String,
}

impl ActionBody {
    fn meta(&self) -> CallMeta {
        CallMeta {
            settings: self.settings.clone().unwrap_or_default(),
            timeout: self.timeout_ms.map(Duration::from_millis),
            run_id: self.run_id,
            visit_id: self.visit_id,
            run: self.run(),
            direct: self.direct,
            record: self.record.as_ref().map(|record| RecordRef {
                collection: record.collection.clone(),
                id: record.id.clone(),
            }),
        }
    }

    /// The flow step, when the body names one; a direct call names none (spec p5/16 C2).
    fn run(&self) -> Option<RunRef> {
        if self.direct {
            return None;
        }
        Some(RunRef {
            id: self.run_id?,
            flow_id: self.flow_id?,
            step: self.step.clone()?,
            attempt: self.attempt.unwrap_or(1),
        })
    }

    fn parameters<P: DeserializeOwned>(&mut self) -> Option<P> {
        let parameters = self.parameters.take().unwrap_or_else(|| Value::Object(Map::new()));
        serde_json::from_value(parameters).ok()
    }
}

/// A sync action's call: the body, the handler, the answer (C11).
async fn sync_call<P, O, F, Fut>(ctx: Arc<CallContext>, body: &[u8], handler: &F) -> Response
where
    P: DeserializeOwned,
    O: Serialize,
    F: Fn(Call<P>) -> Fut,
    Fut: Future<Output = Result<O, ActionError>>,
{
    let Ok(mut parsed) = serde_json::from_slice::<ActionBody>(body) else {
        return answer::empty(StatusCode::BAD_REQUEST);
    };
    let Some(parameters) = parsed.parameters::<P>() else {
        return answer::empty(StatusCode::BAD_REQUEST);
    };
    let call = Call::new(ctx, parsed.meta(), parameters);
    match handler(call).await {
        Ok(output) => output_answer(&output),
        Err(error) => error_answer(error, ErrorNames::Action),
    }
}

/// An async action's call (C11, C12): `task` and the call's token are required; `202` starts the
/// work on its own task.
async fn async_call<P, O, F, Fut>(ctx: Arc<CallContext>, body: &[u8], handler: &F) -> Response
where
    P: DeserializeOwned,
    O: Serialize,
    F: Fn(Call<P>) -> Fut,
    Fut: Future<Output = Result<AsyncAnswer<O>, ActionError>>,
{
    let Ok(mut parsed) = serde_json::from_slice::<ActionBody>(body) else {
        return answer::empty(StatusCode::BAD_REQUEST);
    };
    // The SDK never answers `202` to a call without `task` (C11).
    let Some(task) = parsed.task.take() else {
        return answer::empty(StatusCode::BAD_REQUEST);
    };
    let Ok(expires_at) = task.expires_at.parse::<jiff::Timestamp>() else {
        return answer::empty(StatusCode::BAD_REQUEST);
    };
    let (Some(token), Some(tenant_slug)) = (ctx.access_token.clone(), ctx.tenant_slug.clone()) else {
        return answer::empty(StatusCode::BAD_REQUEST);
    };
    let Some(parameters) = parsed.parameters::<P>() else {
        return answer::empty(StatusCode::BAD_REQUEST);
    };
    let api = ctx.api.clone();
    let traceparent = ctx.traceparent.clone();
    let call = Call::new(ctx, parsed.meta(), parameters);
    match handler(call).await {
        Ok(AsyncAnswer::Accepted(TaskWork(work))) => {
            crate::task::start(
                api,
                tenant_slug,
                traceparent,
                TaskRef {
                    id: task.id,
                    expires_at,
                },
                token,
                work,
            );
            answer::empty(StatusCode::ACCEPTED)
        }
        Ok(AsyncAnswer::Done(output)) => output_answer(&output),
        Err(error) => error_answer(error, ErrorNames::Action),
    }
}

/// Whose error-name pattern a business error follows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ErrorNames {
    /// kn-protocol `action-call.v1` `$defs/error`: dotted segments of letters and digits, cause
    /// at most 2000 characters.
    Action,
    /// kn-protocol `port-call.v1` `$defs/errorName`: at least two segments, each starting with an
    /// upper-case letter, cause at most 1000 characters.
    Port,
}

/// The prefixes the flow engine and the platform reserve (spec p4/04 C2, p4/07 C12).
const RESERVED_PREFIXES: [&str; 4] = ["States.", "Flow.", "Port.", "Module."];
const MAX_NAME: usize = 100;

impl ErrorNames {
    fn max_cause(self) -> usize {
        match self {
            Self::Action => 2000,
            Self::Port => 1000,
        }
    }

    /// `true` when `name` follows the pattern and names no reserved prefix.
    pub(crate) fn accepts(self, name: &str) -> bool {
        if name.is_empty() || name.len() > MAX_NAME || RESERVED_PREFIXES.iter().any(|p| name.starts_with(p)) {
            return false;
        }
        let segments: Vec<&str> = name.split('.').collect();
        if self == Self::Port && segments.len() < 2 {
            return false;
        }
        segments.iter().all(|segment| {
            let mut chars = segment.chars();
            let first_ok = match chars.next() {
                Some(first) if self == Self::Port => first.is_ascii_uppercase(),
                Some(first) => first.is_ascii_alphabetic(),
                None => false,
            };
            first_ok && chars.all(|c| c.is_ascii_alphanumeric())
        })
    }
}

/// `200 {"output": output}`; an output that is not a JSON object is the author's bug (`500`).
pub(crate) fn output_answer(output: &impl Serialize) -> Response {
    match serde_json::to_value(output) {
        Ok(Value::Object(output)) => answer::json(StatusCode::OK, &serde_json::json!({ "output": output })),
        Ok(_) => answer::author_bug("output", &"the output is not a JSON object"),
        Err(error) => answer::author_bug("output", &error),
    }
}

/// The answer of an [`ActionError`] (C11), or of a port operation's error (C15).
pub(crate) fn error_answer(error: ActionError, names: ErrorNames) -> Response {
    match error {
        ActionError::Unavailable => answer::retry_later(),
        ActionError::Business { name, cause } => business_answer(&name, cause.as_deref(), names),
    }
}

/// `200 {"error": {name, cause}}`, after checking `name` and `cause` against `names`.
pub(crate) fn business_answer(name: &str, cause: Option<&str>, names: ErrorNames) -> Response {
    if !names.accepts(name) {
        return answer::author_bug("error name", &"the name breaks the error-name pattern or is reserved");
    }
    if cause.is_some_and(|cause| cause.chars().count() > names.max_cause()) {
        return answer::author_bug("error cause", &"the cause is too long");
    }
    let mut error = Map::new();
    error.insert("name".to_owned(), Value::String(name.to_owned()));
    if let Some(cause) = cause {
        error.insert("cause".to_owned(), Value::String(cause.to_owned()));
    }
    answer::json(StatusCode::OK, &serde_json::json!({ "error": error }))
}

/// Helpers the endpoint tests of this crate's kinds share.
#[cfg(test)]
pub(crate) mod test_support {
    #![allow(clippy::unwrap_used)]

    use std::sync::Arc;
    use std::time::Instant;

    use axum::response::Response;
    use kn_config::Secret;
    use kn_jose::verify::VerifiedCall;
    use serde_json::Value;
    use uuid::Uuid;

    use crate::call::CallContext;

    /// A context with `claims` (an object) and `token` as its `Kn-Access-Token`.
    pub(crate) fn context(claims: Value, token: Option<&str>) -> Arc<CallContext> {
        let config = crate::config::ModuleConfig::new(
            "https://platform.example/api/modules",
            crate::config::Audience::Base("https://module.example".to_owned()),
        );
        let api = Arc::new(crate::client::Api::new(&config).unwrap());
        let Value::Object(claims) = claims else {
            panic!("claims are an object")
        };
        let verified = VerifiedCall {
            kid: "k1".to_owned(),
            claims,
        };
        Arc::new(CallContext {
            install_id: verified.install_id().and_then(|sub| Uuid::parse_str(sub).ok()),
            tenant_id: verified.tenant_id().and_then(|id| Uuid::parse_str(id).ok()),
            tenant_slug: verified.tenant_slug().map(str::to_owned),
            idempotency_key: Some("0193f5a2-7c1e-7b3a-9f10-2d4c5e6f7a8b".to_owned()),
            traceparent: None,
            access_token: token.map(|token| Secret::new(token.to_owned())),
            principal_token: None,
            assertion: Secret::new(String::new()),
            received: Instant::now(),
            api,
            verified,
        })
    }

    /// A context with `claims`, `token` as `Kn-Access-Token` and `principal` as
    /// `Kn-Principal-Token` (kn-dev spec p5/01 C27).
    pub(crate) fn context_with_principal(claims: Value, token: &str, principal: Option<&str>) -> Arc<CallContext> {
        let mut ctx = Arc::into_inner(context(claims, Some(token))).unwrap();
        ctx.principal_token = principal.map(|p| Secret::new(p.to_owned()));
        Arc::new(ctx)
    }

    /// An install's ordinary call: tenant claims and a token.
    pub(crate) fn install_context() -> Arc<CallContext> {
        context(
            serde_json::json!({
                "sub": "0193f5a2-7000-7000-8000-000000000a01",
                "tenant_id": "0193f5a2-7000-7000-8000-000000000001",
                "tenant_slug": "acme",
            }),
            Some("token"),
        )
    }

    /// The body of `response` as JSON (`Null` when empty).
    pub(crate) async fn json(response: Response) -> Value {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde::Deserialize;
    use serde_json::json;

    use super::test_support::{install_context, json};
    use super::*;

    #[derive(Deserialize)]
    struct Params {
        order: String,
    }

    fn body(value: Value) -> Vec<u8> {
        serde_json::to_vec(&value).unwrap()
    }

    fn call_body() -> Vec<u8> {
        body(json!({
            "callId": "0193f5a2-7c1e-7b3a-9f10-2d4c5e6f7a8b",
            "parameters": {"order": "A-17"},
            "settings": {"region": "eu"},
            "timeoutMs": 30000,
            "unknownMember": true,
        }))
    }

    /// C11: output, business error and unavailable, each in its own shape.
    #[tokio::test]
    async fn answer_shapes() {
        let ok = sync_call(install_context(), &call_body(), &|call: Call<Params>| {
            let order = call.body().order.clone();
            let region = call.settings().get("region").cloned();
            async move { Ok::<_, ActionError>(json!({"order": order, "region": region})) }
        })
        .await;
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(json(ok).await, json!({"output": {"order": "A-17", "region": "eu"}}));

        let not_object = sync_call(install_context(), &call_body(), &|_call: Call<Params>| async {
            Ok::<_, ActionError>(5)
        })
        .await;
        assert_eq!(not_object.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let business = sync_call(install_context(), &call_body(), &|_call: Call<Params>| async {
            Err::<Value, _>(ActionError::business("Orders.NotFound", "no such order"))
        })
        .await;
        assert_eq!(business.status(), StatusCode::OK);
        assert_eq!(
            json(business).await,
            json!({"error": {"name": "Orders.NotFound", "cause": "no such order"}})
        );

        let no_cause = sync_call(install_context(), &call_body(), &|_call: Call<Params>| async {
            Err::<Value, _>(ActionError::Business {
                name: "Busy".into(),
                cause: None,
            })
        })
        .await;
        assert_eq!(json(no_cause).await, json!({"error": {"name": "Busy"}}));

        let unavailable = sync_call(install_context(), &call_body(), &|_call: Call<Params>| async {
            Err::<Value, _>(ActionError::Unavailable)
        })
        .await;
        assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);

        // An async action that answers at once is a sync answer.
        let task_body = body(json!({
            "parameters": {"order": "A-17"},
            "task": {"id": "0193f5a2-9d00-7000-8000-000000000001", "expiresAt": "2026-11-12T18:00:00Z"},
        }));
        let done = async_call(install_context(), &task_body, &|_call: Call<Params>| async {
            Ok::<_, ActionError>(AsyncAnswer::Done(json!({"done": true})))
        })
        .await;
        assert_eq!(done.status(), StatusCode::OK);
        assert_eq!(json(done).await, json!({"output": {"done": true}}));
    }

    /// C11: a reserved or malformed error name, or a long cause, is the author's bug.
    #[tokio::test]
    async fn reserved_error_names_are_refused() {
        for name in [
            "States.TaskFailed",
            "Flow.Cancelled",
            "Port.Unavailable",
            "Module.Unavailable",
            "",
            "1Bad",
            "Bad..Name",
            "Bad.",
            "Bad-Name",
            &"A".repeat(101),
        ] {
            let name = name.to_owned();
            let response = sync_call(install_context(), &call_body(), &move |_call: Call<Params>| {
                let name = name.clone();
                async move { Err::<Value, _>(ActionError::Business { name, cause: None }) }
            })
            .await;
            assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        }
        assert!(ErrorNames::Action.accepts("Notify.unknownTemplate"));
        assert!(ErrorNames::Action.accepts("StatesX.Thing"));
        assert!(!ErrorNames::Port.accepts("Notify"));
        assert!(!ErrorNames::Port.accepts("notify.Unknown"));
        assert!(ErrorNames::Port.accepts("Notify.UnknownTemplate"));
        let long = sync_call(install_context(), &call_body(), &|_call: Call<Params>| async {
            Err::<Value, _>(ActionError::business("Too.Long", "x".repeat(2001)))
        })
        .await;
        assert_eq!(long.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// C11: an async action's call without `task` is `400` and runs no handler.
    #[tokio::test]
    async fn async_without_task_is_400() {
        let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = ran.clone();
        let response = async_call(install_context(), &call_body(), &move |_call: Call<Params>| {
            seen.store(true, std::sync::atomic::Ordering::SeqCst);
            async { Ok::<_, ActionError>(AsyncAnswer::<Value>::accept(|_handle| async {})) }
        })
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(!ran.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// kn-dev spec p6/06 C6: a direct call's `record` reaches the handler; `null` and an absent
    /// member are `None`.
    #[tokio::test]
    async fn direct_call_carries_its_record() {
        let seen = std::sync::Mutex::new(Vec::new());
        let handler = |call: Call<Params>| {
            seen.lock().unwrap().push(call.record().cloned());
            async { Ok::<_, ActionError>(json!({})) }
        };
        for record in [
            json!({"type": "kn_support_threads", "id": "0193f5a2-7c1e-7b3a-9f10-2d4c5e6f7a80"}),
            Value::Null,
        ] {
            let direct = body(json!({
                "direct": true,
                "attempt": 1,
                "record": record,
                "parameters": {"order": "A-17"},
            }));
            assert_eq!(
                sync_call(install_context(), &direct, &handler).await.status(),
                StatusCode::OK
            );
        }
        assert_eq!(
            sync_call(install_context(), &call_body(), &handler).await.status(),
            StatusCode::OK
        );
        assert_eq!(
            seen.lock().unwrap().clone(),
            vec![
                Some(RecordRef {
                    collection: "kn_support_threads".into(),
                    id: "0193f5a2-7c1e-7b3a-9f10-2d4c5e6f7a80".into(),
                }),
                None,
                None,
            ]
        );
    }

    /// kn-dev spec p5/16 C2: a direct call has no run, says it is direct and gives the caller's
    /// `via`; a flow's call has its run and is not direct.
    #[tokio::test]
    async fn direct_call_has_no_run() {
        let direct = body(json!({
            "callId": "2c8dddf1-0694-5467-bb50-1604cf530691",
            "visitId": "2c8dddf1-0694-5467-bb50-1604cf530691",
            "action": "summarize",
            "direct": true,
            "runId": null,
            "flowId": null,
            "step": null,
            "attempt": 1,
            "record": null,
            "parameters": {"order": "A-17"},
            "settings": {},
            "timeoutMs": 10000,
        }));
        let seen = std::sync::Mutex::new(None);
        let handler = |call: Call<Params>| {
            *seen.lock().unwrap() = Some((call.is_direct(), call.run().cloned(), call.run_id()));
            async { Ok::<_, ActionError>(json!({})) }
        };
        assert_eq!(
            sync_call(install_context(), &direct, &handler).await.status(),
            StatusCode::OK
        );
        assert_eq!(seen.lock().unwrap().take(), Some((true, None, None)));

        let run = uuid::Uuid::parse_str("0193f5a2-7c1e-7b3a-9f10-2d4c5e6f7a80").unwrap();
        let flow = uuid::Uuid::parse_str("0193f5a2-7c1e-7b3a-9f10-2d4c5e6f7a81").unwrap();
        let from_flow = body(json!({
            "direct": false,
            "runId": run,
            "flowId": flow,
            "step": "Summarize",
            "attempt": 2,
            "parameters": {"order": "A-17"},
        }));
        assert_eq!(
            sync_call(install_context(), &from_flow, &handler).await.status(),
            StatusCode::OK
        );
        assert_eq!(
            seen.lock().unwrap().take(),
            Some((
                false,
                Some(RunRef {
                    id: run,
                    flow_id: flow,
                    step: "Summarize".into(),
                    attempt: 2
                }),
                Some(run)
            ))
        );

        let caller: kn_jose::call::Caller = serde_json::from_value(json!({
            "sub": "019a7a10-0000-7000-8000-0000000004a1",
            "user_type": "INTERNAL",
            "via": {"type": "module", "userId": "019a7a10-0000-7000-8000-0000000003a1"},
        }))
        .unwrap();
        assert_eq!(
            caller.via,
            Some(kn_jose::call::CallerVia {
                kind: kn_jose::call::VIA_MODULE.into(),
                user_id: "019a7a10-0000-7000-8000-0000000003a1".into()
            })
        );
    }

    /// C11: parameters `P` does not describe, or a body that is not JSON, are `400`.
    #[tokio::test]
    async fn parameters_that_do_not_deserialize_are_400() {
        let handler = |_call: Call<Params>| async { Ok::<_, ActionError>(json!({})) };
        let wrong = body(json!({"parameters": {"order": 17}}));
        assert_eq!(
            sync_call(install_context(), &wrong, &handler).await.status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            sync_call(install_context(), b"not json", &handler).await.status(),
            StatusCode::BAD_REQUEST
        );
        let missing = body(json!({"settings": {}}));
        assert_eq!(
            sync_call(install_context(), &missing, &handler).await.status(),
            StatusCode::BAD_REQUEST
        );
    }
}
