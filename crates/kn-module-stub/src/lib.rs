//! The conformance stub (kn-dev spec p4/10 C33, C34): `conformance-stub`, a tenant module on
//! `kn-module` with one of every capability. The platform's black-box cases install it by URL and
//! `kn-conformance` runs every check against it.
//!
//! Every handler that has a principal token first writes one `conformance_stub_calls` record as the
//! install's principal (`kind` the endpoint, `key`, `idempotencyKey`, `detail` what it saw, never a
//! token), so an observer reads through the platform's API what the stub was called with (C33).
//! The kinds are `lifecycle`, `action`, `task`, `job`, `event`, `port` and `route`. A call without a
//! token (health, `ws`, the `disabled` and `uninstalled` notices) records nothing.
//!
//! Two versions (C34): the main one at `/.well-known/kn-module.json`, packed with the module's
//! base URL, and the wasm-only `conformance-stub-wasm` at `/wasm/kn-module.json`, packed without
//! one. Its `wasmComponents` are spec p4/11's conformance stub
//! (`version-wasm/wasm/`: the component `kn-extension-stub.wasm` and the bundle `stub.js`), bound
//! as two hooks and a validator on `conformance_stub_wasm_items`; `kn-conformance`'s
//! `version.wasm-components` checks them.

use std::future::Future;
use std::path::PathBuf;

use aws_lc_rs::hmac;
use axum::Router;
use axum::extract::ws::{Message, WebSocket};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use http::StatusCode;
use kn_module::actions::{ActionError, AsyncAnswer};
use kn_module::client::{PortOutcome, RunLink};
use kn_module::events::{Change, Delivery, DeliveryError, Event};
use kn_module::installs::FileInstallStore;
use kn_module::jobs::JobError;
use kn_module::lifecycle::{LifecycleError, LifecycleEvent, LifecycleNotice};
use kn_module::pack::{PackError, Packed};
use kn_module::ports::{PortCall, PortError};
use kn_module::routes::{RouteAnswer, RouteCall, RouteHeaders, SseEvent};
use kn_module::task::TaskHandle;
use kn_module::{BuildError, Builder, Call, ClientError, Module, ModuleConfig, PlatformClient, VersionFiles};
use serde_json::{Map, Value, json};

/// The module id (C33).
pub const MODULE_ID: &str = "conformance-stub";
/// The wasm-only version's module id (C34).
pub const WASM_MODULE_ID: &str = "conformance-stub-wasm";
/// The collection every handler records its call in (C33).
pub const CALLS: &str = "conformance_stub_calls";
/// The collection whose record events the `records` subscription gets (C33).
pub const ITEMS: &str = "conformance_stub_items";
/// The event type `publish` publishes and `pings` subscribes to (C33).
pub const PINGED: &str = "conformance-stub.pinged";
/// The port `notify` calls (C33).
pub const NOTIFY_PORT: &str = "kn-notify.send";
/// The provided port (C33).
pub const ECHO_PORT: &str = "conformance-stub.echo";
/// The provided connector port (kn-dev spec p10/16 R4, R37): a module-backed connector's `call`.
pub const CONNECTOR_PORT: &str = "conformance-stub.connector";
/// The credential `hook` reads per call (C33).
pub const HOOK_CREDENTIAL: &str = "hook-secret";
/// The header `hook` verifies: `sha256=<hex HMAC-SHA256 of the raw body>` (C33).
pub const SIGNATURE_HEADER: &str = "stub-signature";
/// The `socket` route's subprotocol (C33).
pub const SOCKET_PROTOCOL: &str = "conformance-stub.v1";
/// Where the stub keeps its installs in its image: a volume, so a restart forgets none (C33, C21).
pub const STATE_DIR: &str = "/var/lib/kn-module-stub";
/// The path prefix the wasm-only version is served under (C34).
pub const WASM_PREFIX: &str = "/wasm";

/// The main version's sources, embedded (C33): `version/` beside this crate's manifest.
const MAIN_FILES: &[(&str, &[u8])] = &[
    ("kn-module.src.json", include_bytes!("../version/kn-module.src.json")),
    (
        "package/package.json",
        include_bytes!("../version/package/package.json"),
    ),
    (
        "package/module-routes.json",
        include_bytes!("../version/package/module-routes.json"),
    ),
    (
        "package/module-settings.json",
        include_bytes!("../version/package/module-settings.json"),
    ),
    (
        "package/records/collections.json",
        include_bytes!("../version/package/records/collections.json"),
    ),
    (
        "package/records/credential-types.json",
        include_bytes!("../version/package/records/credential-types.json"),
    ),
    (
        "package/records/event-types.json",
        include_bytes!("../version/package/records/event-types.json"),
    ),
    (
        "package/records/fields.json",
        include_bytes!("../version/package/records/fields.json"),
    ),
    (
        "package/records/flow-tools.json",
        include_bytes!("../version/package/records/flow-tools.json"),
    ),
    (
        "package/records/job-types.json",
        include_bytes!("../version/package/records/job-types.json"),
    ),
];

/// The wasm-only version's sources, embedded (C34): `version-wasm/`.
const WASM_FILES: &[(&str, &[u8])] = &[
    (
        "kn-module.src.json",
        include_bytes!("../version-wasm/kn-module.src.json"),
    ),
    (
        "package/package.json",
        include_bytes!("../version-wasm/package/package.json"),
    ),
    (
        "package/records/collections.json",
        include_bytes!("../version-wasm/package/records/collections.json"),
    ),
    (
        "package/records/fields.json",
        include_bytes!("../version-wasm/package/records/fields.json"),
    ),
    // Kn-dev spec p4/11 → The conformance stub: the stub component (this repo's
    // `crates/kn-extension/stub`, as `scripts/build-wasm-guests.sh` builds it) and the stub bundle
    // (kn-sdk-web `packages/extension/stub/stub.js`), vendored as built.
    (
        "wasm/kn-extension-stub.wasm",
        include_bytes!("../version-wasm/wasm/kn-extension-stub.wasm"),
    ),
    ("wasm/stub.js", include_bytes!("../version-wasm/wasm/stub.js")),
];

/// The main version's sources (C33).
pub fn main_version() -> VersionFiles {
    VersionFiles::from_files(MAIN_FILES.iter().copied())
}

/// The wasm-only version's sources (C34).
pub fn wasm_version() -> VersionFiles {
    VersionFiles::from_files(WASM_FILES.iter().copied())
}

/// The wasm-only version, packed with no `baseUrl` (C34).
///
/// # Errors
/// The embedded version does not pack (a bug of this crate).
pub fn pack_wasm() -> Result<Packed, PackError> {
    kn_module::pack::pack(&wasm_version(), None)
}

/// Why the stub does not start.
#[derive(Debug)]
pub enum StartError {
    /// The install store's directory cannot be used.
    Store(std::io::Error),
    /// The module does not build (C5).
    Build(BuildError),
    /// The wasm-only version does not pack (C34).
    Wasm(PackError),
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(error) => write!(f, "the install store does not open: {error}"),
            Self::Build(error) => write!(f, "{error}"),
            Self::Wasm(error) => write!(f, "the wasm-only version does not pack: {error}"),
        }
    }
}

impl std::error::Error for StartError {}

/// The stub: the module and the wasm-only version it serves beside it.
pub struct Stub {
    /// The built module (main version).
    pub module: Module,
    /// The wasm-only version (C34).
    pub wasm: Packed,
}

impl Stub {
    /// Builds the stub with its installs kept below `state_dir` (C33: [`STATE_DIR`] in the image).
    ///
    /// # Errors
    /// [`StartError`].
    pub fn new(config: ModuleConfig, state_dir: impl Into<PathBuf>) -> Result<Self, StartError> {
        let store = FileInstallStore::new(state_dir).map_err(StartError::Store)?;
        let module = builder(config)
            .install_store(store)
            .build()
            .map_err(StartError::Build)?;
        let wasm = pack_wasm().map_err(StartError::Wasm)?;
        Ok(Self { module, wasm })
    }

    /// The router: `/wasm/kn-module.json` and its package document (C34) in front of the module's
    /// router (C7, C9).
    pub fn router(&self) -> Router {
        wasm_router(self.wasm.clone()).merge(self.module.router())
    }

    /// Binds `listen` and `probe_listen` and serves the stub until `shutdown` ends.
    ///
    /// # Errors
    /// A listener does not bind, or serving fails.
    pub async fn serve(
        &self,
        config: &ModuleConfig,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> std::io::Result<()> {
        let listen = tokio::net::TcpListener::bind(config.listen).await?;
        let probe = tokio::net::TcpListener::bind(config.probe_listen).await?;
        let token = tokio_util::sync::CancellationToken::new();
        let stop = token.clone();
        tokio::spawn(async move {
            shutdown.await;
            stop.cancel();
        });
        let probes = {
            let token = token.clone();
            axum::serve(probe, self.module.probe_router())
                .with_graceful_shutdown(async move { token.cancelled().await })
        };
        let main = axum::serve(listen, self.router()).with_graceful_shutdown(async move { token.cancelled().await });
        let (main, probes) = tokio::join!(main, probes);
        main.and(probes)
    }
}

/// `GET`/`HEAD` of the wasm-only version's manifest and package document (C34), unauthenticated
/// like the main version's (C7).
pub fn wasm_router(wasm: Packed) -> Router {
    // Every version file, relative to the wasm manifest: the manifest, the package document and
    // the `wasm/` files its `wasmComponents` pin (kn-module serves them, spec p4/11).
    Router::new().route(
        &format!("{WASM_PREFIX}/{{*path}}"),
        get(move |axum::extract::Path(path): axum::extract::Path<String>| {
            let wasm = wasm.clone();
            async move { served(wasm.serve(&format!("/{path}"), false)) }
        }),
    )
}

fn served(response: Option<Response>) -> Response {
    response.unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

/// The builder with every handler of C33 registered: the caller adds the install store.
pub fn builder(config: ModuleConfig) -> Builder {
    Module::builder(config, main_version())
        .on_lifecycle(lifecycle)
        .action("echo", echo)
        .action("fail", fail)
        .async_action("slow", slow)
        .action("publish", publish)
        .action("notify", notify)
        .job("tick", tick)
        .subscription("records", records)
        .subscription("pings", pings)
        .port_op(ECHO_PORT, "echo", port_echo)
        .port_op(CONNECTOR_PORT, "call", connector_call)
        .port_op(CONNECTOR_PORT, "effects", connector_effects)
        .route("hello", hello)
        .sse("stream", stream)
        .ws("socket", [SOCKET_PROTOCOL], socket)
        .route("own", own)
        .route("hook", hook)
}

// ---------------------------------------------------------------------------------------------
// The record each handler writes (C33)
// ---------------------------------------------------------------------------------------------

/// Writes one `conformance_stub_calls` record as the call's principal.
async fn record(
    platform: &PlatformClient<'_>,
    kind: &str,
    key: &str,
    idempotency_key: Option<&str>,
    detail: Value,
) -> Result<(), ClientError> {
    let document = json!({
        "data": {
            "type": CALLS,
            "attributes": {
                "kind": kind,
                "key": key,
                "idempotencyKey": idempotency_key,
                "detail": detail,
            }
        }
    });
    platform.create(CALLS, &document).await.map(drop).inspect_err(|error| {
        tracing::warn!(kind, key, %error, "the stub could not record its call");
    })
}

/// Records `call` when it carries a token: `Ok(false)` when it carries none.
async fn record_call<B>(call: &Call<B>, kind: &str, key: &str, detail: Value) -> Result<bool, ClientError> {
    match call.platform() {
        Some(platform) => record(&platform, kind, key, call.idempotency_key(), detail)
            .await
            .map(|()| true),
        None => Ok(false),
    }
}

fn caller_of<B>(call: &Call<B>) -> Value {
    call.caller()
        .and_then(|caller| serde_json::to_value(caller).ok())
        .unwrap_or(Value::Null)
}

fn run_of<B>(call: &Call<B>) -> Value {
    call.run_id().map_or(Value::Null, |run| Value::String(run.to_string()))
}

/// `{runId, parameters, settings, caller}`: what an action saw.
fn action_detail(call: &Call<Value>) -> Value {
    json!({
        "runId": run_of(call),
        "parameters": parameters(call.body()),
        "settings": call.settings(),
        "caller": caller_of(call),
    })
}

/// The call's parameters, `{}` when it has none.
fn parameters(body: &Value) -> Value {
    match body {
        Value::Null => Value::Object(Map::new()),
        other => other.clone(),
    }
}

// ---------------------------------------------------------------------------------------------
// Lifecycle (C22)
// ---------------------------------------------------------------------------------------------

/// `installed`, `upgraded` and `enabled` carry a token: each records `{installId, sequence,
/// enabled}` (`kind` `lifecycle`, `key` the event). `disabled` and `uninstalled` record nothing.
async fn lifecycle(call: Call<LifecycleNotice>) -> Result<(), LifecycleError> {
    let notice = call.body();
    let event = match notice.event {
        LifecycleEvent::Installed => "installed",
        LifecycleEvent::Upgraded => "upgraded",
        LifecycleEvent::Enabled => "enabled",
        LifecycleEvent::Disabled => "disabled",
        LifecycleEvent::Uninstalled => "uninstalled",
        LifecycleEvent::Unknown => "unknown",
    };
    let detail = json!({
        "installId": notice.install_id.to_string(),
        "sequence": notice.sequence,
        "enabled": notice.enabled,
    });
    record_call(&call, "lifecycle", event, detail)
        .await
        .map(drop)
        .map_err(|_| LifecycleError::Retry)
}

// ---------------------------------------------------------------------------------------------
// Actions (C11, C12)
// ---------------------------------------------------------------------------------------------

/// `{"echo": parameters, "settings": settings}`.
async fn echo(call: Call<Value>) -> Result<Value, ActionError> {
    record_call(&call, "action", "echo", action_detail(&call))
        .await
        .map_err(|_| ActionError::Unavailable)?;
    Ok(json!({"echo": parameters(call.body()), "settings": call.settings()}))
}

/// The business error `Stub.Failed`.
async fn fail(call: Call<Value>) -> Result<Value, ActionError> {
    record_call(&call, "action", "fail", action_detail(&call))
        .await
        .map_err(|_| ActionError::Unavailable)?;
    Err(ActionError::business(
        "Stub.Failed",
        "the stub's fail action always fails",
    ))
}

/// `202`; the task heartbeats once, records `{runId, heartbeat: true}` (`kind` `task`) and completes
/// with `{"done": true}`.
async fn slow(call: Call<Value>) -> Result<AsyncAnswer<Value>, ActionError> {
    record_call(&call, "action", "slow", action_detail(&call))
        .await
        .map_err(|_| ActionError::Unavailable)?;
    let run = run_of(&call);
    let idempotency_key = call.idempotency_key().map(str::to_owned);
    Ok(AsyncAnswer::accept(move |task| slow_task(task, run, idempotency_key)))
}

async fn slow_task(task: TaskHandle, run: Value, idempotency_key: Option<String>) {
    let beat = task.platform().heartbeat_task(task.id()).await;
    if let Err(error) = beat {
        tracing::warn!(%error, "the slow action's heartbeat failed");
        return drop(task.fail("Stub.Failed", Some("the heartbeat failed")).await);
    }
    let detail = json!({"runId": run, "heartbeat": true});
    let recorded = record(&task.platform(), "task", "slow", idempotency_key.as_deref(), detail).await;
    if recorded.is_err() {
        return drop(
            task.fail("Stub.Failed", Some("the task could not record its heartbeat"))
                .await,
        );
    }
    if let Err(error) = task.complete(&json!({"done": true})).await {
        tracing::warn!(%error, "the slow action's task did not complete");
    }
}

/// Publishes `conformance-stub.pinged` linked to the call's run, records `{runId, publishedRun,
/// eventId}` and answers `{eventId}`.
async fn publish(call: Call<Value>) -> Result<Value, ActionError> {
    let Some(platform) = call.platform() else {
        return Err(ActionError::Unavailable);
    };
    let run = call.run_id();
    let payload = match run {
        Some(run) => json!({"runId": run.to_string()}),
        None => json!({}),
    };
    let event = kn_module::client::Event::new(PINGED, payload).run(RunLink::Call);
    let event_id = platform.publish(event).await.map_err(|error| {
        tracing::warn!(%error, "the stub could not publish");
        ActionError::Unavailable
    })?;
    let detail = json!({
        "runId": run_of(&call),
        "publishedRun": run_of(&call),
        "eventId": event_id.to_string(),
    });
    record(&platform, "action", "publish", call.idempotency_key(), detail)
        .await
        .map_err(|_| ActionError::Unavailable)?;
    Ok(json!({"eventId": event_id.to_string()}))
}

/// Calls the port `kn-notify.send` with the parameters and answers its `output`; a named error of
/// the port is the action's business error of that name.
async fn notify(call: Call<Value>) -> Result<Value, ActionError> {
    let Some(platform) = call.platform() else {
        return Err(ActionError::Unavailable);
    };
    record(
        &platform,
        "action",
        "notify",
        call.idempotency_key(),
        action_detail(&call),
    )
    .await
    .map_err(|_| ActionError::Unavailable)?;
    let result = platform
        .port_call(NOTIFY_PORT, "send", &parameters(call.body()))
        .await
        .map_err(|error| {
            tracing::warn!(%error, "the stub's port call failed");
            ActionError::Unavailable
        })?;
    match result.outcome {
        PortOutcome::Output(output) => Ok(Value::Object(output)),
        PortOutcome::Error { name, cause } => Err(ActionError::Business { name, cause }),
    }
}

// ---------------------------------------------------------------------------------------------
// Job (C13), subscriptions (C14), port (C15)
// ---------------------------------------------------------------------------------------------

/// Records `{parameters}` with the run's `Idempotency-Key`; answers `{}`.
async fn tick(call: Call<Value>) -> Result<Value, JobError> {
    let detail = json!({"runId": run_of(&call), "parameters": parameters(call.body()), "settings": call.settings()});
    record_call(&call, "job", "tick", detail)
        .await
        .map_err(|_| JobError::Transient)?;
    Ok(json!({}))
}

/// Records `{recordId, change}` of a record event.
async fn records(call: Call<Delivery>) -> Result<(), DeliveryError> {
    let detail = match &call.body().event {
        Event::Record(event) => json!({
            "eventId": event.id.to_string(),
            "recordId": event.record.id,
            "change": match event.change {
                Change::Created => "created",
                Change::Updated => "updated",
                Change::Deleted => "deleted",
            },
        }),
        Event::Catalog(event) => json!({"eventId": event.id.to_string(), "eventType": event.event_type}),
    };
    record_call(&call, "event", "records", detail)
        .await
        .map(drop)
        .map_err(|_| DeliveryError::Retry)
}

/// Records `{eventId, eventType, payload}` of a `conformance-stub.pinged` event.
async fn pings(call: Call<Delivery>) -> Result<(), DeliveryError> {
    let detail = match &call.body().event {
        Event::Catalog(event) => json!({
            "eventId": event.id.to_string(),
            "eventType": event.event_type,
            "payload": event.payload,
        }),
        Event::Record(event) => json!({"eventId": event.id.to_string(), "eventType": event.event_type}),
    };
    record_call(&call, "event", "pings", detail)
        .await
        .map(drop)
        .map_err(|_| DeliveryError::Retry)
}

/// `conformance-stub.echo` v1 `echo`: answers its input. Records `{port, version, caller}` (the
/// input is the caller's, so it is not kept) when the call carries a token.
async fn port_echo(call: Call<PortCall<Value>>) -> Result<Value, PortError> {
    let port_call = call.body();
    let detail = json!({
        "port": ECHO_PORT,
        "version": port_call.version,
        "caller": {
            "module": port_call.caller.module,
            "tier": port_call.caller.tier,
            "tenantModule": port_call.caller.tenant_module.map(|id| id.to_string()),
        },
    });
    record_call(&call, "port", "echo", detail)
        .await
        .map_err(|_| PortError::Unavailable)?;
    Ok(parameters(&call.body().input))
}

/// The stub's fake vendor (kn-dev spec p10/16 R37): per idempotency key, the input it saw and how
/// many effects it performed. In memory, as the stub's install store is the only state it keeps.
#[derive(Default)]
struct Vendor {
    seen: std::collections::HashMap<String, (Value, Value)>,
    effects: std::collections::HashMap<String, u64>,
}

static VENDOR: std::sync::LazyLock<std::sync::Mutex<Vendor>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(Vendor::default()));

fn vendor() -> std::sync::MutexGuard<'static, Vendor> {
    VENDOR.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

fn connector_error(name: &str, cause: &str) -> PortError {
    PortError::business(name, cause)
}

/// `conformance-stub.connector` v1 `call` (spec p10/16 R4): the envelope is validated, the
/// operation `charge` performs one effect per idempotency key, a repeat answers the stored answer,
/// another input under a used key is `Connector.IdempotencyConflict`. The input members
/// `delayMs` (the vendor's latency: past `timeoutMs` the stub answers `Connector.Timeout` inside
/// it), `fail` (an error whose cause is static text, with the credential read) and `callback`
/// (the module reports an inbound event through `connector-inbound`, R23) steer the kit's checks.
async fn connector_call(call: Call<PortCall<Value>>) -> Result<Value, PortError> {
    record_call(&call, "port", "connector", json!({"port": CONNECTOR_PORT}))
        .await
        .map_err(|_| PortError::Unavailable)?;
    let envelope = &call.body().input;
    let operation = envelope.get("operation").and_then(Value::as_str);
    let key = envelope
        .get("idempotencyKey")
        .and_then(Value::as_str)
        .filter(|key| !key.is_empty() && key.len() <= 200);
    let request = envelope
        .get("requestId")
        .and_then(Value::as_str)
        .filter(|id| is_uuid(id));
    let input = envelope.get("input").filter(|input| input.is_object());
    let timeout_ms = envelope.get("timeoutMs").and_then(Value::as_u64);
    let (Some(operation), Some(key), Some(_request), Some(input)) = (operation, key, request, input) else {
        return Err(connector_error("Connector.InputInvalid", "the envelope is not valid"));
    };
    if operation != "charge" {
        return Err(connector_error("Connector.InputInvalid", "unknown operation"));
    }
    if let Some(delay) = input.get("delayMs").and_then(Value::as_u64) {
        let timeout = timeout_ms.unwrap_or(30_000);
        if delay >= timeout {
            tokio::time::sleep(std::time::Duration::from_millis(timeout / 2)).await;
            return Err(connector_error(
                "Connector.Timeout",
                "the vendor did not answer in time",
            ));
        }
        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
    }
    if input.get("fail").and_then(Value::as_bool) == Some(true) {
        // The credential is read, as a module that calls its vendor would; nothing of it is said.
        if let Some(platform) = call.platform() {
            let _ = platform.read_credential(HOOK_CREDENTIAL, Some("connector")).await;
        }
        return Err(connector_error("Connector.Rejected", "the vendor refused the call"));
    }
    let answer = {
        let mut state = vendor();
        if let Some((first, answer)) = state.seen.get(key) {
            if first != input {
                return Err(connector_error(
                    "Connector.IdempotencyConflict",
                    "the key was used with another input",
                ));
            }
            answer.clone()
        } else {
            let reference = format!("stub-{key}");
            let answer =
                json!({"status": "PENDING", "output": {"chargeId": reference}, "externalReference": reference});
            state.seen.insert(key.to_owned(), (input.clone(), answer.clone()));
            *state.effects.entry(key.to_owned()).or_default() += 1;
            answer
        }
    };
    if input.get("callback").and_then(Value::as_bool) == Some(true)
        && let Some(platform) = call.platform()
    {
        let connector = call
            .settings()
            .get("connector")
            .and_then(Value::as_str)
            .unwrap_or("conformance-stub")
            .to_owned();
        let document = json!({"data": {"type": "connector-inbound", "attributes": {
            "connector": connector,
            "reference": answer["externalReference"],
            "status": "SUCCEEDED",
            "eventId": format!("event-{key}"),
            "output": {"chargeId": answer["externalReference"]},
        }}});
        platform
            .create("connector-inbound", &document)
            .await
            .map_err(|_| PortError::Unavailable)?;
    }
    Ok(answer)
}

/// `conformance-stub.connector` v1 `effects`: `{"count": n}`, the effects performed under the
/// input's `idempotencyKey` (a test observer, spec p10/16 R37's "counted by the stand-in").
async fn connector_effects(call: Call<PortCall<Value>>) -> Result<Value, PortError> {
    let key = call.body().input.get("idempotencyKey").and_then(Value::as_str);
    let count = key.map_or(0, |key| vendor().effects.get(key).copied().unwrap_or(0));
    Ok(json!({"count": count}))
}

// ---------------------------------------------------------------------------------------------
// Routes (C17–C19)
// ---------------------------------------------------------------------------------------------

/// Records a route call when it carries a token: `Some` is the answer to send instead (`503`).
async fn record_route(call: &RouteCall, key: &str, detail: Value) -> Option<RouteAnswer> {
    let platform = call.platform()?;
    let idempotency_key = call.context().idempotency_key();
    record(&platform, "route", key, idempotency_key, detail)
        .await
        .err()
        .map(|_| RouteAnswer::empty(StatusCode::SERVICE_UNAVAILABLE))
}

fn route_caller(call: &RouteCall) -> Value {
    call.caller()
        .and_then(|caller| serde_json::to_value(caller).ok())
        .unwrap_or(Value::Null)
}

/// `200` JSON `{query, caller, route}`: the raw query, the `caller` claim and the `route` claim.
async fn hello(call: RouteCall) -> RouteAnswer {
    let answer = json!({
        "query": call.query(),
        "caller": route_caller(&call),
        "route": serde_json::to_value(call.route()).unwrap_or(Value::Null),
    });
    if let Some(refused) = record_route(&call, "hello", answer.clone()).await {
        return refused;
    }
    RouteAnswer::json(StatusCode::OK, &answer)
}

/// An acting route that declares `principal` (kn-dev spec p5/01 C22, C27): records the call with
/// the install's principal token (`RouteCall::principal()`, its own state), never with the
/// caller's delegated token, and answers `{caller, route, principal}`. `401` when the call has no
/// principal client, which the router already refuses.
async fn own(call: RouteCall) -> RouteAnswer {
    let answer = json!({
        "caller": route_caller(&call),
        "route": serde_json::to_value(call.route()).unwrap_or(Value::Null),
        "principal": call.principal().is_some(),
    });
    let Some(principal) = call.principal() else {
        return RouteAnswer::empty(StatusCode::UNAUTHORIZED);
    };
    let idempotency_key = call.context().idempotency_key();
    if record(&principal, "route", "own", idempotency_key, answer.clone())
        .await
        .is_err()
    {
        return RouteAnswer::empty(StatusCode::SERVICE_UNAVAILABLE);
    }
    RouteAnswer::json(StatusCode::OK, &answer)
}

/// `data: 1`, `data: 2`, `data: 3`, then the stream ends.
async fn stream(call: RouteCall) -> Result<futures::stream::Iter<std::array::IntoIter<SseEvent, 3>>, Box<RouteAnswer>> {
    let detail = json!({"query": call.query(), "caller": route_caller(&call), "lastEventId": call.last_event_id()});
    if let Some(refused) = record_route(&call, "stream", detail).await {
        return Err(Box::new(refused));
    }
    Ok(futures::stream::iter([
        SseEvent::data("1"),
        SseEvent::data("2"),
        SseEvent::data("3"),
    ]))
}

/// Echoes every text and binary message until the caller closes (no token: nothing recorded).
async fn socket(_call: RouteCall, mut socket: WebSocket) {
    while let Some(Ok(message)) = socket.recv().await {
        let echo = match message {
            Message::Text(_) | Message::Binary(_) => message,
            Message::Close(_) => break,
            Message::Ping(_) | Message::Pong(_) => continue,
        };
        if socket.send(echo).await.is_err() {
            break;
        }
    }
}

/// `204` when `Stub-Signature` is `sha256=<hex HMAC-SHA256 of the raw body>` with the secret `key`
/// of the credential `hook-secret`, read through the API on this call; `400` otherwise.
async fn hook(call: RouteCall) -> RouteAnswer {
    let signature = match call.headers() {
        RouteHeaders::Untrusted(headers) => headers
            .get(SIGNATURE_HEADER)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned),
        RouteHeaders::Allowed(_) => None,
    };
    let detail = json!({"bodyBytes": call.body().len(), "signed": signature.is_some()});
    if let Some(refused) = record_route(&call, "hook", detail).await {
        return refused;
    }
    let Some(expected) = signature.as_deref().and_then(signature_bytes) else {
        return RouteAnswer::empty(StatusCode::BAD_REQUEST);
    };
    let Some(platform) = call.platform() else {
        return RouteAnswer::empty(StatusCode::SERVICE_UNAVAILABLE);
    };
    #[derive(serde::Deserialize)]
    struct HookSecret {
        key: String,
    }
    let secret = match platform
        .read_credential_as::<HookSecret>(HOOK_CREDENTIAL, Some("verify-hook-signature"))
        .await
    {
        Ok(secret) => secret,
        Err(error) if error.is_transient() => return RouteAnswer::empty(StatusCode::SERVICE_UNAVAILABLE),
        Err(error) => {
            tracing::warn!(%error, "the hook credential could not be read");
            return RouteAnswer::empty(StatusCode::BAD_REQUEST);
        }
    };
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.expose().key.as_bytes());
    match hmac::verify(&key, call.body(), &expected) {
        Ok(()) => RouteAnswer::empty(StatusCode::NO_CONTENT),
        Err(_) => RouteAnswer::empty(StatusCode::BAD_REQUEST),
    }
}

/// The 32 bytes of `sha256=<64 hex digits>`, or `None`.
fn signature_bytes(header: &str) -> Option<Vec<u8>> {
    let hex = header.trim().strip_prefix("sha256=")?;
    if hex.len() != 64 {
        return None;
    }
    let digit = |c: u8| (c as char).to_digit(16).and_then(|d| u8::try_from(d).ok());
    hex.as_bytes()
        .chunks(2)
        .map(|pair| Some(digit(pair[0])? << 4 | digit(pair[1])?))
        .collect()
}

#[cfg(test)]
mod tests;
