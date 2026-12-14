//! The request pipeline (C7–C9, C20, R10) and the probe router (C8).

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::Request;
use axum::response::Response;
use axum::routing::get;
use http::{HeaderMap, Method, StatusCode, header};
use http_body_util_compat::read_capped;
use kn_config::Secret;
use kn_jose::Intervals;
use kn_jose::verify::{CallError, CallRequest};
use uuid::Uuid;

use crate::answer::{empty, retry_later};
use crate::call::CallContext;
use crate::endpoint::{Endpoint, Incoming, Kind, Target};
use crate::module::State;

/// `Kn-Access-Token`.
pub(crate) const ACCESS_TOKEN: &str = "kn-access-token";
/// The install's principal token on an acting route that declares `principal`, bound by `pth`
/// (kn-dev spec p5/01 C25, C27).
pub(crate) const PRINCIPAL_TOKEN: &str = "kn-principal-token";
/// `Idempotency-Key`.
pub(crate) const IDEMPOTENCY_KEY: &str = "idempotency-key";

pub(crate) fn router(state: Arc<State>) -> Router {
    Router::new().fallback(move |request: Request| {
        let state = state.clone();
        async move { handle(state, request).await }
    })
}

pub(crate) fn probe_router(state: Arc<State>) -> Router {
    Router::new().route("/livez", get(|| async { StatusCode::OK })).route(
        "/readyz",
        get(move || {
            let state = state.clone();
            async move {
                if state.ready.load(Ordering::Acquire) || state.keys.is_loaded() {
                    StatusCode::OK
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                }
            }
        }),
    )
}

/// R10: one line per request, never the query, a header or the body.
///
/// Each call has the span `module.call`. It is entered only once the call's checks pass: then the
/// call's `traceparent` is its parent, the verified tenant is its tenant and, on a route call, the
/// caller's `sub` is `kn.user.id` (kn-dev spec p5/17 C4). A refused call's span has neither.
async fn handle(state: Arc<State>, request: Request) -> Response {
    let started = Instant::now();
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let span = tracing::info_span!(
        "module.call",
        otel.kind = "server",
        http.request.method = %method,
        kn.user.id = tracing::field::Empty,
        http.response.status_code = tracing::field::Empty,
    );
    let response = pipeline(&state, request, &span).await;
    let status = response.status().as_u16();
    span.record("http.response.status_code", status);
    span.in_scope(|| {
        tracing::info!(
            method = %method,
            path = %path,
            status,
            ms = started.elapsed().as_millis() as u64,
            "request"
        );
    });
    response
}

/// C4: the span of a call whose checks passed.
fn stamp(span: &tracing::Span, ctx: &CallContext, target: &Target) {
    if let Some(traceparent) = ctx.traceparent() {
        kn_telemetry::set_remote_parent(span, traceparent, None);
    }
    // Kn-dev spec p9/06 R62: a route call's `caller.nid` is the node the call works at.
    let node = (*target == Target::Route)
        .then(|| ctx.caller().and_then(|caller| caller.node()))
        .flatten();
    match (ctx.tenant_id(), node) {
        (Some(tenant), Some(node)) => kn_telemetry::tenant::record_node(span, tenant, node),
        (Some(tenant), None) => kn_telemetry::tenant::record(span, tenant),
        (None, _) => {}
    }
    if *target == Target::Route
        && let Some(caller) = ctx.caller()
        && let Ok(user) = Uuid::parse_str(&caller.sub)
    {
        span.record("kn.user.id", tracing::field::display(user));
    }
}

async fn pipeline(state: &Arc<State>, request: Request, span: &tracing::Span) -> Response {
    use tracing::Instrument as _;
    let (parts, body) = request.into_parts();
    // C7: the version files, with no assertion.
    if matches!(parts.method, Method::GET | Method::HEAD)
        && let Some(response) = state.packed.serve(parts.uri.path(), parts.method == Method::HEAD)
    {
        return response;
    }
    // C9 (1): a path the router serves, else 404 with no body, no verification.
    let Some(target) = Target::parse(&parts.method, parts.uri.path()) else {
        return empty(StatusCode::NOT_FOUND);
    };
    let Some(endpoint) = served(state, &target) else {
        return empty(StatusCode::NOT_FOUND);
    };
    // C9 (2), C20: the body up to the endpoint's cap, before anything is parsed.
    let cap = cap(state, target.kind());
    let body = match read_capped(body, cap).await {
        Ok(body) => body,
        Err(Capped::TooLarge) => return empty(StatusCode::PAYLOAD_TOO_LARGE),
        Err(Capped::Failed) => return empty(StatusCode::BAD_REQUEST),
    };
    // C9 (3): M1–M12 and M14.
    let verified = match verify(state, &parts, &body).await {
        Ok(verified) => verified,
        Err(CallError::Refused(refusal)) => {
            tracing::debug!(check = refusal.check.name(), "call refused");
            return empty(StatusCode::UNAUTHORIZED);
        }
        Err(CallError::Unavailable) => return retry_later(),
    };
    state.ready.store(true, Ordering::Release);
    let ctx = Arc::new(context(state, &parts.headers, verified));
    // C9 (4): M13 (the lifecycle endpoint applies it itself: `installed` introduces an install).
    if target != Target::Lifecycle
        && let Err(status) = crate::installs::admit(&state.trust, &ctx, &target).await
    {
        return status_answer(status);
    }
    stamp(span, &ctx, &target);
    let incoming = Incoming {
        state: state.clone(),
        ctx: ctx.clone(),
        parts,
        body,
    };
    // C23: once per `Idempotency-Key` for the kinds that carry one.
    let response = if idempotent(target.kind()) {
        crate::idempotency::once(
            state.answers.as_ref(),
            &state.config.issuer,
            &target,
            incoming,
            endpoint,
        )
        .instrument(span.clone())
        .await
    } else {
        endpoint(incoming).instrument(span.clone()).await
    };
    if answers_capped(target.kind()) {
        crate::answer::capped(response, cap).await
    } else {
        response
    }
}

fn status_answer(status: StatusCode) -> Response {
    if status == StatusCode::SERVICE_UNAVAILABLE {
        retry_later()
    } else {
        empty(status)
    }
}

/// The endpoint of `target`, or `None` when nothing serves it (C9 (1)). Health and lifecycle are
/// always served, with their defaults (C16, C22).
fn served(state: &State, target: &Target) -> Option<Endpoint> {
    let registry = &state.registry;
    match target {
        Target::Lifecycle => Some(
            registry
                .lifecycle
                .clone()
                .unwrap_or_else(crate::lifecycle::default_endpoint),
        ),
        Target::Health => Some(registry.health.clone().unwrap_or_else(crate::health::default_endpoint)),
        Target::Action(key) => registry.actions.get(key).map(|(_, endpoint)| endpoint.clone()),
        Target::Job(key) => registry.jobs.get(key).cloned(),
        Target::Delivery(key) => registry.subscriptions.get(key).cloned(),
        Target::Port(port, op) => registry.ports.get(&(port.clone(), op.clone())).cloned(),
        Target::Route => (!registry.routes.is_empty()).then(crate::routes::dispatcher),
        Target::CredentialTest(kind) => registry.credential_tests.get(kind).cloned(),
    }
}

/// C20: the cap of an endpoint kind; for routes, the largest `maxBodyBytes` (the route itself is
/// known only from the verified claim, which then checks its own cap).
pub(crate) fn cap(state: &State, kind: Kind) -> usize {
    let caps = &state.config;
    match kind {
        Kind::Lifecycle => caps.max_notice_bytes,
        Kind::Health => caps.max_notice_bytes,
        Kind::Action | Kind::Job | Kind::CredentialTest => caps.max_call_bytes,
        Kind::Port => caps.max_port_bytes,
        Kind::Delivery => caps.max_delivery_bytes,
        Kind::Route => state
            .route_caps
            .as_ref()
            .and_then(|file| file.routes.iter().map(|route| route.max_body_bytes).max())
            .map_or(0, |max| usize::try_from(max).unwrap_or(usize::MAX)),
    }
}

fn idempotent(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::Lifecycle | Kind::Action | Kind::Job | Kind::Delivery | Kind::Port
    )
}

fn answers_capped(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::Lifecycle | Kind::Action | Kind::Job | Kind::Delivery | Kind::Port | Kind::CredentialTest
    )
}

/// The URL M9 compares: the base URL joined with the raw path and query as received (C9).
fn received_url(state: &State, parts: &http::request::Parts) -> String {
    let path = parts.uri.path();
    kn_jose::call::request_url(&state.config.audience.base(), path, parts.uri.query())
}

async fn verify(
    state: &State,
    parts: &http::request::Parts,
    body: &[u8],
) -> Result<kn_jose::verify::VerifiedCall, CallError> {
    let header = |name: &str| parts.headers.get(name).and_then(|value| value.to_str().ok());
    let url = received_url(state, parts);
    let request = CallRequest {
        method: parts.method.as_str(),
        url: &url,
        authorization: header(header::AUTHORIZATION.as_str()),
        content_type: header(header::CONTENT_TYPE.as_str()),
        idempotency_key: header(IDEMPOTENCY_KEY),
        access_token: header(ACCESS_TOKEN),
        principal_token: header(PRINCIPAL_TOKEN),
        body,
    };
    let now = now();
    state
        .verifier
        .verify(&request, &state.keys, Intervals::MODULE, now, state.replay.as_ref())
        .await
}

/// The time M7 checks against (Unix seconds). A test may fix it for the current task (the
/// vectors' `now`); a build without tests reads the clock only.
fn now() -> i64 {
    #[cfg(test)]
    if let Ok(now) = tests::NOW.try_with(|now| *now) {
        return now;
    }
    jiff::Timestamp::now().as_second()
}

fn context(state: &State, headers: &HeaderMap, verified: kn_jose::verify::VerifiedCall) -> CallContext {
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    CallContext {
        install_id: verified.install_id().and_then(|sub| Uuid::parse_str(sub).ok()),
        tenant_id: verified.tenant_id().and_then(|id| Uuid::parse_str(id).ok()),
        tenant_slug: verified.tenant_slug().map(str::to_owned),
        idempotency_key: header(IDEMPOTENCY_KEY),
        traceparent: header("traceparent"),
        access_token: header(ACCESS_TOKEN).map(Secret::new),
        // Bound by `pth` (M10); reached only through `RouteCall::principal()` (kn-dev spec p5/01 C27).
        principal_token: header(PRINCIPAL_TOKEN).map(Secret::new),
        // M1 admitted exactly this credential; it is kept only for `assertion()` (kn-dev spec
        // p6/04 C6).
        assertion: Secret::new(
            header(http::header::AUTHORIZATION.as_str())
                .and_then(|value| value.strip_prefix("Bearer ").map(str::to_owned))
                .unwrap_or_default(),
        ),
        received: Instant::now(),
        api: state.api.clone(),
        verified,
    }
}

/// Why a body was not read.
pub(crate) enum Capped {
    TooLarge,
    Failed,
}

mod http_body_util_compat {
    use axum::body::Body;
    use bytes::{Bytes, BytesMut};
    use futures::StreamExt;

    use super::Capped;

    /// Reads `body` up to `cap` bytes: more is [`Capped::TooLarge`], read no further.
    pub(crate) async fn read_capped(body: Body, cap: usize) -> Result<Bytes, Capped> {
        let mut stream = body.into_data_stream();
        let mut buffer = BytesMut::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| Capped::Failed)?;
            if buffer.len() + chunk.len() > cap {
                return Err(Capped::TooLarge);
            }
            buffer.extend_from_slice(&chunk);
        }
        Ok(buffer.freeze())
    }
}

// The in-flight limiter (kn-dev spec p8/21 R11): a module bounds the route calls it runs at once,
// per process and per caller, with the bounds it keeps in a watch its `ConfigChanged` handler
// updates (rule 3). The handler takes a slot ([`crate::routes::RouteCall::admit`]) once it knows
// the call needs one, and the slot lives as long as the answer ([`Slot::hold`]).

/// The bounds of an [`InFlight`] limiter. `None` is no bound.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InFlightLimits {
    /// The most slots held at once in this process, across every caller.
    pub per_process: Option<usize>,
    /// The most slots one caller (tenant and `caller.sub`) holds or waits for at once, when the
    /// call names no bound of its own ([`crate::routes::RouteCall::admit`]).
    pub per_caller: Option<usize>,
    /// How long a call over [`InFlightLimits::per_process`] waits for a slot before it is refused.
    pub wait: Duration,
}

/// Why a call got no slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Busy {
    /// The caller already holds (or waits for) its bound: answered at once, `429`.
    Caller,
    /// No process slot freed within the wait: `503`.
    Process,
}

impl Busy {
    /// The answer's status: `429` for the caller's bound, `503` for the process's.
    pub fn status(self) -> StatusCode {
        match self {
            Self::Caller => StatusCode::TOO_MANY_REQUESTS,
            Self::Process => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

/// Who a per-caller bound counts: the verified tenant and the caller's `sub`.
type CallerKey = (Uuid, String);

#[derive(Default)]
struct Held {
    process: usize,
    callers: std::collections::HashMap<CallerKey, usize>,
}

struct Limiter {
    limits: tokio::sync::watch::Receiver<InFlightLimits>,
    held: std::sync::Mutex<Held>,
    freed: tokio::sync::Notify,
}

impl Limiter {
    fn held(&self) -> std::sync::MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// A module's in-flight limiter (kn-dev spec p8/21 R11), registered with
/// [`crate::Builder::in_flight`]. Its bounds are only ever the watch's current value: the module
/// keeps the sender and changes it in its `ConfigChanged` handler. Clones share the slots.
#[derive(Clone)]
pub struct InFlight(Arc<Limiter>);

impl std::fmt::Debug for InFlight {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InFlight")
            .field("limits", &*self.0.limits.borrow())
            .field("in_flight", &self.in_flight())
            .finish()
    }
}

impl InFlight {
    /// A limiter whose bounds are `limits`' current value.
    pub fn new(limits: tokio::sync::watch::Receiver<InFlightLimits>) -> Self {
        Self(Arc::new(Limiter {
            limits,
            held: std::sync::Mutex::new(Held::default()),
            freed: tokio::sync::Notify::new(),
        }))
    }

    /// The bounds in force.
    pub fn limits(&self) -> InFlightLimits {
        *self.0.limits.borrow()
    }

    /// The process slots held now (a gauge).
    pub fn in_flight(&self) -> usize {
        self.0.held().process
    }

    /// A slot for `caller` (`None`: no per-caller bound applies), bounded per caller by
    /// `per_caller`, else the limits' own. Over the caller's bound it is [`Busy::Caller`] at once;
    /// over the process's it waits up to [`InFlightLimits::wait`], counted against the caller's
    /// bound while it waits, then [`Busy::Process`].
    ///
    /// # Errors
    /// [`Busy`]: no slot is held.
    pub async fn acquire(&self, caller: Option<(Uuid, String)>, per_caller: Option<usize>) -> Result<Slot, Busy> {
        let limits = self.limits();
        let per_caller = per_caller.or(limits.per_caller);
        let caller = match (caller, per_caller) {
            (Some(key), Some(bound)) => {
                let mut held = self.0.held();
                let count = held.callers.entry(key.clone()).or_default();
                if *count >= bound {
                    if *count == 0 {
                        held.callers.remove(&key);
                    }
                    return Err(Busy::Caller);
                }
                *count += 1;
                Some(key)
            }
            _ => None,
        };
        // From here a drop (a refusal, or the caller gone while waiting) gives the caller's
        // count back.
        let mut slot = Slot {
            limiter: Some(self.0.clone()),
            caller,
            process: false,
        };
        let deadline = tokio::time::Instant::now() + limits.wait;
        let mut changes = self.0.limits.clone();
        changes.borrow_and_update();
        loop {
            let freed = self.0.freed.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();
            {
                let bound = changes.borrow_and_update().per_process;
                let mut held = self.0.held();
                if bound.is_none_or(|bound| held.process < bound) {
                    held.process += 1;
                    slot.process = true;
                    return Ok(slot);
                }
            }
            let woke = tokio::time::timeout_at(deadline, async {
                tokio::select! {
                    () = &mut freed => {}
                    changed = changes.changed() => {
                        if changed.is_err() {
                            // The sender is gone: the bounds stay as they are.
                            std::future::pending::<()>().await;
                        }
                    }
                }
            })
            .await;
            if woke.is_err() {
                return Err(Busy::Process);
            }
        }
    }
}

/// One held slot: released when dropped. Move it into the answer with [`Slot::hold`] so it is
/// released when the answer's stream ends or the client goes away (kn-dev spec p8/21 R8).
#[must_use = "a slot is released when dropped"]
pub struct Slot {
    limiter: Option<Arc<Limiter>>,
    caller: Option<CallerKey>,
    process: bool,
}

impl std::fmt::Debug for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Slot")
            .field("process", &self.process)
            .finish_non_exhaustive()
    }
}

impl Slot {
    /// A slot of no limiter: holds nothing (a module that configured none).
    pub fn unbounded() -> Self {
        Self {
            limiter: None,
            caller: None,
            process: false,
        }
    }

    /// `events`, holding this slot until they end or are dropped.
    pub fn hold<S>(self, events: S) -> impl futures::Stream<Item = S::Item> + Send + use<S>
    where
        S: futures::Stream + Send,
    {
        use futures::StreamExt as _;
        let mut slot = Some(self);
        events.chain(futures::stream::poll_fn(move |_| -> std::task::Poll<Option<S::Item>> {
            drop(slot.take());
            std::task::Poll::Ready(None)
        }))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let Some(limiter) = self.limiter.take() else {
            return;
        };
        {
            let mut held = limiter.held();
            if self.process {
                held.process = held.process.saturating_sub(1);
            }
            if let Some(key) = self.caller.take()
                && let Some(count) = held.callers.get_mut(&key)
            {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    held.callers.remove(&key);
                }
            }
        }
        limiter.freed.notify_waiters();
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::Mutex;

    use axum::body::Body;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use bytes::Bytes;
    use futures::StreamExt as _;
    use http::{HeaderName, HeaderValue};
    use kn_jose::verify::MemoryReplayGuard;
    use serde_json::{Value, json};
    use tower::ServiceExt as _;

    use super::*;
    use crate::actions::ActionError;
    use crate::config::{Audience, Jwks, ModuleConfig};
    use crate::installs::{
        EphemeralInstallStore, InstallKey, InstallStore, InstallStoreError, KeyRefresh, TenantCheck,
    };
    use crate::module::{Builder, Module};
    use crate::pack::VersionFiles;
    use crate::routes::RouteAnswer;
    use crate::testing::{CallOptions, Fault, SignedCall, TestPlatform};

    tokio::task_local! {
        /// The time [`now`] answers inside a test's scope.
        pub(crate) static NOW: i64;
    }

    const BASE: &str = "https://modules.example.com/acme";

    /// Version files of the module `acme-example`: its manifest with `extra` members, and a
    /// `module-routes.json` when `routes` is given.
    pub(crate) fn version(extra: Value, routes: Option<Value>) -> VersionFiles {
        let mut source = json!({
            "protocolVersion": 2,
            "id": "acme-example",
            "version": "1.0.0",
            "name": "Example",
            "tier": "tenant",
            "package": {"path": "kn-package.json"}
        });
        for (key, value) in extra.as_object().unwrap() {
            source[key] = value.clone();
        }
        let mut files = vec![
            (
                "kn-module.src.json".to_owned(),
                serde_json::to_vec_pretty(&source).unwrap(),
            ),
            (
                "package/package.json".to_owned(),
                serde_json::to_vec_pretty(&json!({"formatVersion": 1, "id": "acme-example", "settingNamespaces": []}))
                    .unwrap(),
            ),
        ];
        if let Some(routes) = routes {
            files.push((
                "package/module-routes.json".to_owned(),
                serde_json::to_vec_pretty(&routes).unwrap(),
            ));
        }
        VersionFiles::from_files(files)
    }

    /// One action `echo`, answering its parameters.
    fn echo_version() -> VersionFiles {
        version(json!({"actions": [{"key": "echo"}]}), None)
    }

    fn with_echo(builder: Builder) -> Builder {
        builder.action("echo", |call: crate::Call<Value>| async move {
            Ok::<_, ActionError>(call.into_body())
        })
    }

    /// An install store tests can also seed.
    #[derive(Clone, Default)]
    struct Seeded(Arc<EphemeralInstallStore>);

    impl InstallStore for Seeded {
        fn get<'a>(
            &'a self,
            key: &'a InstallKey,
        ) -> crate::endpoint::BoxFuture<'a, Result<Option<crate::installs::InstallState>, InstallStoreError>> {
            self.0.get(key)
        }

        fn apply<'a>(
            &'a self,
            key: &'a InstallKey,
            notice: &'a crate::lifecycle::LifecycleNotice,
        ) -> crate::endpoint::BoxFuture<'a, Result<crate::installs::Applied, InstallStoreError>> {
            self.0.apply(key, notice)
        }

        fn is_ephemeral(&self) -> bool {
            true
        }
    }

    impl Seeded {
        async fn introduce(&self, iss: &str, install: &str, tenant: &str) {
            let notice = serde_json::from_value(json!({
                "event": "installed", "noticeId": Uuid::new_v4(), "sequence": 1, "installId": install,
                "tenantId": tenant, "moduleId": "acme-example", "version": "1.0.0", "fromVersion": null,
                "enabled": true, "removeData": null
            }))
            .unwrap();
            let key = InstallKey {
                iss: iss.to_owned(),
                install_id: Uuid::parse_str(install).unwrap(),
            };
            self.0.apply(&key, &notice).await.unwrap();
        }
    }

    fn build(config: ModuleConfig, version: VersionFiles, register: impl FnOnce(Builder) -> Builder) -> Module {
        register(Module::builder(config, version).install_store(EphemeralInstallStore::new()))
            .build()
            .unwrap()
    }

    async fn send(router: &Router, request: http::Request<Body>) -> (StatusCode, HeaderMap, Bytes) {
        let response = router.clone().oneshot(request).await.unwrap();
        let (parts, body) = response.into_parts();
        (
            parts.status,
            parts.headers,
            axum::body::to_bytes(body, usize::MAX).await.unwrap(),
        )
    }

    fn unsigned(method: Method, path: &str, body: impl Into<Body>) -> http::Request<Body> {
        let mut request = http::Request::new(body.into());
        *request.method_mut() = method;
        *request.uri_mut() = path.parse().unwrap();
        request
    }

    /// Captures the `tracing` output of the current thread (a current-thread test runtime).
    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl Captured {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }

        fn install(&self) -> tracing::subscriber::DefaultGuard {
            let subscriber = tracing_subscriber::fmt()
                .with_writer(self.clone())
                .with_max_level(tracing::Level::DEBUG)
                .with_ansi(false)
                .finish();
            tracing::subscriber::set_default(subscriber)
        }
    }

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// R11, C7: the version files answer without an assertion; every other path needs one.
    #[tokio::test]
    async fn version_files_are_the_only_unsigned_paths() {
        let platform = TestPlatform::start(BASE).await;
        let module = build(platform.module_config(), echo_version(), with_echo);
        let router = module.router();
        for path in ["/.well-known/kn-module.json", "/kn-module.json", "/kn-package.json"] {
            let (status, headers, body) = send(&router, unsigned(Method::GET, path, Body::empty())).await;
            assert_eq!(status, StatusCode::OK, "{path}");
            assert_eq!(headers[header::CACHE_CONTROL], "no-cache", "{path}");
            let expected = if path == "/kn-package.json" {
                module.packed().package_bytes()
            } else {
                module.packed().manifest_bytes()
            };
            assert_eq!(body.as_ref(), expected, "{path}");
            let (status, _, body) = send(&router, unsigned(Method::HEAD, path, Body::empty())).await;
            assert_eq!((status, body.len()), (StatusCode::OK, 0), "HEAD {path}");
        }
        // The packed manifest names the base the module verifies against.
        assert_eq!(module.packed().manifest()["baseUrl"], BASE);
        for (method, path) in [
            (Method::GET, "/health"),
            (Method::POST, "/lifecycle"),
            (Method::POST, "/actions/echo"),
        ] {
            let (status, _, body) = send(&router, unsigned(method.clone(), path, Body::empty())).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
            assert!(body.is_empty());
        }
        // A version file is not served for another method, and no other path is unsigned.
        let (status, _, _) = send(&router, unsigned(Method::POST, "/kn-module.json", Body::empty())).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _, _) = send(&router, unsigned(Method::GET, "/ui/nothing.js", Body::empty())).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // Signed, health answers.
        platform.install(&router).await.unwrap();
        assert_eq!(platform.health(&router).await.unwrap().status, StatusCode::OK);
    }

    /// C8: the probe router answers `/livez` and `/readyz` only; ready once the keys loaded.
    #[tokio::test]
    async fn probe_router_serves_only_probes() {
        let platform = TestPlatform::start(BASE).await;
        let module = build(platform.module_config(), echo_version(), with_echo);
        let probes = module.probe_router();
        let get = |path: &str| unsigned(Method::GET, path, Body::empty());
        assert_eq!(send(&probes, get("/livez")).await.0, StatusCode::OK);
        assert_eq!(send(&probes, get("/readyz")).await.0, StatusCode::SERVICE_UNAVAILABLE);
        for path in ["/health", "/kn-module.json", "/lifecycle", "/"] {
            assert_eq!(send(&probes, get(path)).await.0, StatusCode::NOT_FOUND, "{path}");
        }
        assert_ne!(
            send(&probes, unsigned(Method::POST, "/livez", Body::empty())).await.0,
            StatusCode::OK
        );
        // The first verified call makes the module ready.
        platform.install(&module.router()).await.unwrap();
        assert_eq!(send(&probes, get("/readyz")).await.0, StatusCode::OK);
    }

    /// C9: the router serves the base URL's path at its root, and M9 binds the base URL.
    #[tokio::test]
    async fn mounted_at_the_base_path() {
        let platform = TestPlatform::start(BASE).await;
        let router = build(platform.module_config(), echo_version(), with_echo).router();
        assert_eq!(platform.install(&router).await.unwrap().status, StatusCode::NO_CONTENT);
        let health = platform.prepare(&platform.health_call()).unwrap();
        assert_eq!(health.claims.htu, format!("{BASE}/health"));
        assert_eq!(
            platform.send_prepared(&router, &health).await.unwrap().status,
            StatusCode::OK
        );
        // Mounted without the strip, every call is 404.
        let mut unstripped = platform.prepare(&platform.health_call()).unwrap();
        unstripped.path = "/acme/health".to_owned();
        assert_eq!(
            platform.send_prepared(&router, &unstripped).await.unwrap().status,
            StatusCode::NOT_FOUND
        );
        // The call signed for the stripped path but sent to another below the base: M9.
        let mut elsewhere = platform.prepare(&platform.health_call()).unwrap();
        elsewhere.path = "/health/".to_owned();
        assert_eq!(
            platform.send_prepared(&router, &elsewhere).await.unwrap().status,
            StatusCode::NOT_FOUND
        );
        let call = platform.action_call("echo", json!({"a": 1}), &CallOptions::default());
        let mut moved = platform.prepare(&call.query("x=1")).unwrap();
        moved.query = Some("x=2".to_owned());
        assert_eq!(
            platform.send_prepared(&router, &moved).await.unwrap().status,
            StatusCode::UNAUTHORIZED
        );
    }

    /// kn-protocol's `module-call-vectors.json`, as kn-jose vendors it.
    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../kn-jose/tests/fixtures/module-call-vectors.json")).unwrap()
    }

    /// The routes the vectors call (their `route` claims' keys).
    fn vector_routes() -> Value {
        json!({"formatVersion": 1, "routes": [
            {"key": "root", "path": "/", "methods": ["GET"], "auth": "required", "permission": "API_ACCESS"},
            {"key": "plans", "path": "/plans", "methods": ["GET"], "auth": "required", "permission": "API_ACCESS"},
            {"key": "live", "path": "/live", "methods": ["GET"], "auth": "required", "permission": "API_ACCESS", "kind": "ws"},
            {"key": "stripe-webhook", "path": "/webhooks/stripe", "methods": ["POST"], "auth": "public"},
            {"key": "checkout-sessions", "path": "/checkout-sessions", "methods": ["POST"], "auth": "required",
                "permission": "API_ACCESS", "answer": {"kind": "redirect", "hosts": ["checkout.example.com"]}},
            {"key": "portal-sessions", "path": "/portal-sessions", "methods": ["POST"], "auth": "required",
                "permission": "API_ACCESS"},
            // Kn-dev spec p5/01 C22: an acting route that declares `principal`.
            {"key": "checkout", "path": "/checkout", "methods": ["POST"], "auth": "required",
                "permission": "ACC__CHECKOUT", "actsFor": "caller", "principal": true}
        ]})
    }

    struct Active;

    impl TenantCheck for Active {
        fn active(&self, _tenant_id: Uuid) -> crate::endpoint::BoxFuture<'_, Result<bool, String>> {
            Box::pin(std::future::ready(Ok(true)))
        }
    }

    /// The module a vector is verified by: its audience, the vectors' issuer, the platform's JWKS
    /// serving the vectors' set, the vector's `seen` jtis, and every vector's install known.
    async fn vector_module(platform: &TestPlatform, vectors: &Value, vector: &Value) -> Module {
        let audience = vector.get("audience").unwrap_or(&vectors["audience"]).as_str().unwrap();
        let issuer = vectors["issuer"].as_str().unwrap();
        let guard = MemoryReplayGuard::default();
        for jti in vector["seen"].as_array().unwrap() {
            use kn_jose::verify::ReplayGuard as _;
            guard.admit(jti.as_str().unwrap(), i64::MAX, 0).await.unwrap();
        }
        let native = kn_jose::call::native_module_id(audience);
        let mut config = ModuleConfig::new(
            issuer,
            match native {
                Some(id) => Audience::Native(id.to_owned()),
                None => Audience::Base(audience.to_owned()),
            },
        );
        config.jwks = Jwks::Url(platform.jwks_url());
        if native.is_some() {
            let (_sender, refresh) = KeyRefresh::channel();
            return Module::builder(config, version(json!({}), None))
                .tenant_check(Active)
                .key_refresh(refresh)
                .replay_guard(guard)
                .build()
                .unwrap();
        }
        let store = Seeded::default();
        for vector in vectors["vectors"].as_array().unwrap() {
            if let Some(claims) = vector_claims(vector)
                && let (Some(sub), Some(tenant)) = (
                    claims.get("sub").and_then(Value::as_str),
                    claims.get("tenant_id").and_then(Value::as_str),
                )
                && Uuid::parse_str(sub).is_ok()
            {
                store.introduce(issuer, sub, tenant).await;
            }
        }
        let ok = |_: crate::routes::RouteCall| async { RouteAnswer::empty(StatusCode::NO_CONTENT) };
        Module::builder(config, version(json!({}), Some(vector_routes())))
            .install_store(store)
            .replay_guard(guard)
            .route("root", ok)
            .route("plans", ok)
            .route("stripe-webhook", ok)
            .route("checkout-sessions", ok)
            .route("portal-sessions", ok)
            .route("checkout", ok)
            .ws("live", ["kn.test"], |_, _| async {})
            .build()
            .unwrap()
    }

    fn vector_claims(vector: &Value) -> Option<serde_json::Map<String, Value>> {
        let token = vector["request"]["headers"]["authorization"]
            .as_str()?
            .strip_prefix("Bearer ")?;
        kn_jose::jws::decode(token, kn_jose::call::MAX_ASSERTION_BYTES)
            .ok()
            .map(|decoded| decoded.claims)
    }

    /// The vector's request as the router receives it: the path and query below the base it was
    /// sent to (the module's audience or the native base).
    fn vector_request(vectors: &Value, vector: &Value) -> http::Request<Body> {
        let url = vector["request"]["url"].as_str().unwrap();
        let below = [
            vectors["audience"].as_str().unwrap(),
            vectors["native"]["base"].as_str().unwrap(),
        ]
        .into_iter()
        .find_map(|base| url.strip_prefix(base))
        .unwrap();
        let mut request = unsigned(
            vector["request"]["method"].as_str().unwrap().parse().unwrap(),
            below,
            STANDARD.decode(vector["request"]["body"].as_str().unwrap()).unwrap(),
        );
        for (name, value) in vector["request"]["headers"].as_object().unwrap() {
            request.headers_mut().insert(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value.as_str().unwrap()).unwrap(),
            );
        }
        request
    }

    /// R1, C9: every vector through the router's verification (its URL, its keys, its replay
    /// guard), and through the whole router where an `http` module serves the path: `401`
    /// (with the vector's check), `503`, or admitted.
    #[tokio::test]
    async fn module_call_vectors() {
        let vectors = vectors();
        let platform = TestPlatform::start(BASE).await;
        platform.set_jwks_document(Some(vectors["jwks"].clone()));
        let (mut admitted, mut refused, mut routed) = (0, 0, 0);
        for vector in vectors["vectors"].as_array().unwrap() {
            let name = vector["name"].as_str().unwrap();
            let now = vector["now"].as_i64().unwrap();
            let expected = &vector["expect"];
            let (parts, body) = vector_request(&vectors, vector).into_parts();
            let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
            let module = vector_module(&platform, &vectors, vector).await;
            let verdict = NOW.scope(now, verify(&module.state, &parts, &body)).await;
            if expected["ok"].as_bool().unwrap() {
                assert!(verdict.is_ok(), "{name}: {verdict:?}");
                admitted += 1;
            } else {
                match verdict {
                    Err(CallError::Refused(refusal)) => {
                        assert_eq!(refusal.check.name(), expected["check"].as_str().unwrap(), "{name}");
                    }
                    other => panic!("{name}: {other:?}"),
                }
                refused += 1;
            }
            // The whole pipeline, where the http module serves the path.
            let served = Target::parse(&parts.method, parts.uri.path())
                .is_some_and(|target| served(&module.state, &target).is_some());
            if served && !module.state.verifier.is_native() {
                let module = vector_module(&platform, &vectors, vector).await;
                let request = vector_request(&vectors, vector);
                let response = NOW.scope(now, module.router().oneshot(request)).await.unwrap();
                let status = response.status();
                if expected["ok"].as_bool().unwrap() {
                    assert!(
                        ![
                            StatusCode::UNAUTHORIZED,
                            StatusCode::SERVICE_UNAVAILABLE,
                            StatusCode::NOT_FOUND
                        ]
                        .contains(&status),
                        "{name}: {status}"
                    );
                } else {
                    assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}");
                }
                routed += 1;
            }
        }
        assert!(
            admitted >= 10 && refused >= 30,
            "{admitted} admitted, {refused} refused"
        );
        assert!(routed >= 8, "{routed} through the whole router");
        // The keys unavailable: an admitted vector is 503 with Retry-After, never 401.
        let vector = &vectors["vectors"][1];
        assert_eq!(vector["request"]["method"], "GET");
        platform.set_jwks_down(true);
        let module = vector_module(&platform, &vectors, vector).await;
        let response = NOW
            .scope(
                vector["now"].as_i64().unwrap(),
                module.router().oneshot(vector_request(&vectors, vector)),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[header::RETRY_AFTER], "1");
    }

    /// C9 (1): a path nothing serves is 404, signed or not, and costs no JWKS fetch.
    #[tokio::test]
    async fn unserved_path_is_404_without_a_jwks_fetch() {
        let platform = TestPlatform::start(BASE).await;
        let router = build(platform.module_config(), echo_version(), with_echo).router();
        let options = CallOptions::default();
        for call in [
            platform.action_call("nope", json!({}), &options),
            platform.job_call("nope", json!({}), &options),
            platform.delivery_call(
                "nope",
                TestPlatform::catalog_event("acme-example.x", json!({})),
                &options,
            ),
            platform.port_call("acme-example.p", "op", json!({}), &options),
            platform.route_call("r", Method::GET, "/r", None, &options),
            SignedCall::new(Method::POST, "/credential-tests/smtp").json(&json!({})),
            SignedCall::new(Method::GET, "/nope"),
            SignedCall::new(Method::GET, "/actions/echo"),
            SignedCall::new(Method::POST, "/actions/echo/more"),
        ] {
            let answer = platform.send(&router, &call).await.unwrap();
            assert_eq!(
                answer.status,
                StatusCode::NOT_FOUND,
                "{} {}",
                call.method(),
                call.path()
            );
            assert!(answer.body.is_empty());
        }
        assert_eq!(platform.jwks_fetches(), 0);
    }

    /// C9 (2), C20: a body over its cap is 413 before the assertion is read.
    #[tokio::test]
    async fn body_over_the_cap_is_413_before_verification() {
        let platform = TestPlatform::start(BASE).await;
        let mut config = platform.module_config();
        config.max_call_bytes = 1024;
        let router = build(config, echo_version(), with_echo).router();
        let big = Bytes::from(vec![b'x'; 1025]);
        let unsigned_big = unsigned(Method::POST, "/actions/echo", big.clone());
        assert_eq!(send(&router, unsigned_big).await.0, StatusCode::PAYLOAD_TOO_LARGE);
        let signed = SignedCall::new(Method::POST, "/actions/echo")
            .body(big, "application/json")
            .token(true);
        assert_eq!(
            platform.send(&router, &signed).await.unwrap().status,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(platform.jwks_fetches(), 0);
    }

    /// R10, C9: a `401` is logged with the failing check's name, never a value.
    #[tokio::test]
    async fn refusal_logs_the_check_never_a_value() {
        let platform = TestPlatform::start(BASE).await;
        let router = build(platform.module_config(), echo_version(), with_echo).router();
        platform.install(&router).await.unwrap();
        let captured = Captured::default();
        let _guard = captured.install();
        let options = CallOptions {
            idempotency_key: Some("idk-secret-value".to_owned()),
            fault: Fault::TamperBody,
            ..CallOptions::default()
        };
        let call = platform.action_call("echo", json!({"p": "param-secret-value"}), &options);
        let prepared = platform.prepare(&call).unwrap();
        let answer = platform.send_prepared(&router, &prepared).await.unwrap();
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
        let log = captured.text();
        assert!(log.contains("call refused") && log.contains("check=\"M10\""), "{log}");
        let token = prepared.token.unwrap();
        let assertion = prepared.headers[header::AUTHORIZATION].to_str().unwrap()[7..].to_owned();
        for secret in [
            token.as_str(),
            assertion.as_str(),
            prepared.claims.jti.as_str(),
            &prepared.claims.sub,
            prepared.claims.tenant_slug.as_deref().unwrap(),
            "idk-secret-value",
            "param-secret-value",
        ] {
            assert!(!log.contains(secret), "the log has {secret}: {log}");
        }
    }

    /// R10: the access log line has the method, the path and the status: never the query, a
    /// header or the body.
    #[tokio::test]
    async fn access_log_has_no_query_header_or_body() {
        let platform = TestPlatform::start(BASE).await;
        let router = build(platform.module_config(), echo_version(), with_echo).router();
        platform.install(&router).await.unwrap();
        let captured = Captured::default();
        let _guard = captured.install();
        let options = CallOptions {
            headers: vec![(
                HeaderName::from_static("traceparent"),
                HeaderValue::from_static("00-trace-secret-value-01"),
            )],
            ..CallOptions::default()
        };
        let call = platform
            .action_call("echo", json!({"p": "body-secret-value"}), &options)
            .query("q=query-secret-value");
        let prepared = platform.prepare(&call).unwrap();
        let answer = platform.send_prepared(&router, &prepared).await.unwrap();
        assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
        let log = captured.text();
        let line = log.lines().find(|line| line.contains(" request")).unwrap();
        assert!(line.contains("method=POST") && line.contains("path=/actions/echo") && line.contains("status=200"));
        assert!(line.contains("ms="));
        let token = prepared.token.unwrap();
        for secret in [
            "query-secret-value",
            "body-secret-value",
            "trace-secret-value",
            token.as_str(),
            prepared.claims.jti.as_str(),
            "Bearer",
        ] {
            assert!(!log.contains(secret), "the log has {secret}: {log}");
        }
    }

    /// Each access line's tenant, as kn-telemetry sees it.
    #[derive(Clone, Default)]
    struct Tenants(Arc<std::sync::Mutex<Vec<Option<Uuid>>>>);

    impl<S> tracing_subscriber::Layer<S> for Tenants
    where
        S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    {
        fn on_event(&self, event: &tracing::Event<'_>, ctx: tracing_subscriber::layer::Context<'_, S>) {
            if event.metadata().target() == "kn_module::router" {
                let tenant = ctx
                    .event_span(event)
                    .and_then(|span| kn_telemetry::tenant::of_span_ref(&span));
                self.0.lock().unwrap().push(tenant);
            }
        }
    }

    fn tenant_routes(platform: &TestPlatform) -> Module {
        let routes = json!({"formatVersion": 1, "routes": [
            {"key": "who", "path": "/who", "methods": ["GET"], "auth": "required", "permission": "API_ACCESS"}
        ]});
        Module::builder(platform.module_config(), version(json!({}), Some(routes)))
            .install_store(EphemeralInstallStore::new())
            .route("who", |_: crate::routes::RouteCall| async {
                let tenant = kn_telemetry::tenant::current(&tracing::Span::current());
                RouteAnswer::json(StatusCode::OK, &json!({"tenant": tenant}))
            })
            .build()
            .unwrap()
    }

    fn limits(per_process: Option<usize>, per_caller: Option<usize>, wait_ms: u64) -> InFlightLimits {
        InFlightLimits {
            per_process,
            per_caller,
            wait: Duration::from_millis(wait_ms),
        }
    }

    fn caller(n: u8) -> Option<(Uuid, String)> {
        Some((Uuid::from_u128(1), format!("user-{n}")))
    }

    /// A module whose `GET /limited` route admits through `limiter` with `per_caller`.
    fn limited_routes(platform: &TestPlatform, limiter: Option<InFlight>, per_caller: Option<usize>) -> Module {
        let routes = json!({"formatVersion": 1, "routes": [
            {"key": "limited", "path": "/limited", "methods": ["GET"], "auth": "required", "permission": "API_ACCESS"}
        ]});
        let mut builder = Module::builder(platform.module_config(), version(json!({}), Some(routes)))
            .install_store(EphemeralInstallStore::new());
        if let Some(limiter) = limiter {
            builder = builder.in_flight(limiter);
        }
        builder
            .route("limited", move |call: crate::routes::RouteCall| async move {
                match call
                    .admit(per_caller, |busy| json!({"refused": format!("{busy:?}")}))
                    .await
                {
                    Ok(_slot) => RouteAnswer::json(StatusCode::OK, &json!({"admitted": true})),
                    Err(answer) => *answer,
                }
            })
            .build()
            .unwrap()
    }

    /// Kn-dev spec p8/21 R11: a caller over its bound is refused at once; a call over the process
    /// bound waits, takes a slot freed in time, else is refused; a slot is released when the
    /// answer it holds ends or is dropped. Through the router the refusal is the module's body
    /// with the status of its reason and `Retry-After: 1`.
    #[tokio::test(start_paused = true)]
    async fn limiter_bounds_per_process_and_per_caller() {
        let (_sender, receiver) = tokio::sync::watch::channel(limits(Some(2), Some(1), 1_000));
        let limiter = InFlight::new(receiver);
        let first = limiter.acquire(caller(1), None).await.unwrap();
        assert_eq!(limiter.acquire(caller(1), None).await.unwrap_err(), Busy::Caller);
        // The call's own bound wins over the limiter's.
        let second_of_one = limiter.acquire(caller(1), Some(2)).await.unwrap();
        assert_eq!(limiter.in_flight(), 2);
        // The process is full: a third caller waits the whole wait, then is refused.
        let started = tokio::time::Instant::now();
        assert_eq!(limiter.acquire(caller(3), None).await.unwrap_err(), Busy::Process);
        assert_eq!(started.elapsed(), Duration::from_secs(1));
        // A waiter counts against its caller's bound while it waits.
        let waiting = tokio::spawn({
            let limiter = limiter.clone();
            async move { limiter.acquire(caller(4), None).await }
        });
        tokio::task::yield_now().await;
        assert_eq!(limiter.acquire(caller(4), None).await.unwrap_err(), Busy::Caller);
        // A slot held by an answer is released when the answer ends: the waiter gets it.
        let mut held = Box::pin(first.hold(futures::stream::iter([1, 2])));
        assert_eq!(held.next().await, Some(1));
        assert_eq!(held.next().await, Some(2));
        assert_eq!(held.next().await, None);
        let fourth = waiting.await.unwrap().unwrap();
        assert_eq!(limiter.in_flight(), 2);
        // A dropped answer releases its slot too.
        let dropped = second_of_one.hold(futures::stream::pending::<()>());
        drop(dropped);
        assert_eq!(limiter.in_flight(), 1);
        drop(fourth);
        assert_eq!(limiter.in_flight(), 0);
        assert!(limiter.0.held().callers.is_empty());
        // A call with no caller (a public route) has no per-caller bound.
        let (_a, _b) = (
            limiter.acquire(None, None).await.unwrap(),
            limiter.acquire(None, None).await.unwrap(),
        );
    }

    #[tokio::test]
    async fn limiter_refuses_through_the_router() {
        let platform = TestPlatform::start(BASE).await;
        for (bounds, per_caller, status, reason) in [
            (
                limits(Some(8), Some(0), 0),
                None,
                StatusCode::TOO_MANY_REQUESTS,
                "Caller",
            ),
            (
                limits(Some(0), None, 0),
                None,
                StatusCode::SERVICE_UNAVAILABLE,
                "Process",
            ),
            (limits(Some(8), Some(0), 0), Some(1), StatusCode::OK, ""),
        ] {
            let (_sender, receiver) = tokio::sync::watch::channel(bounds);
            let router = limited_routes(&platform, Some(InFlight::new(receiver)), per_caller).router();
            platform.install(&router).await.unwrap();
            let options = CallOptions {
                caller: Some(kn_jose::call::Caller {
                    sub: "0193f5a2-7000-7000-8000-0000000000c1".to_owned(),
                    user_type: "INTERNAL".to_owned(),
                    source: None,
                    via: None,
                    nid: None,
                    aid: None,
                }),
                ..CallOptions::default()
            };
            let call = platform.route_call("limited", Method::GET, "/limited", None, &options);
            let answer = platform.send(&router, &call).await.unwrap();
            assert_eq!(answer.status, status, "{:?}", answer.body);
            let body: Value = serde_json::from_slice(&answer.body).unwrap();
            if status == StatusCode::OK {
                assert_eq!(body, json!({"admitted": true}));
            } else {
                assert_eq!(answer.headers[header::RETRY_AFTER], "1");
                assert_eq!(body, json!({"refused": reason}));
            }
        }
    }

    /// Kn-dev spec p8/21 R11: a module that configures no limiter admits every call, as before.
    #[tokio::test]
    async fn no_limiter_configured_is_unchanged() {
        let platform = TestPlatform::start(BASE).await;
        let router = limited_routes(&platform, None, Some(0)).router();
        platform.install(&router).await.unwrap();
        for _ in 0..3 {
            let call = platform.route_call("limited", Method::GET, "/limited", None, &CallOptions::default());
            let answer = platform.send(&router, &call).await.unwrap();
            assert_eq!(answer.status, StatusCode::OK);
            assert!(answer.headers.get(header::RETRY_AFTER).is_none());
        }
        let mut held = Box::pin(Slot::unbounded().hold(futures::stream::iter(["a"])));
        assert_eq!(held.next().await, Some("a"));
        assert_eq!(held.next().await, None);
    }

    /// Kn-dev spec p8/21 R11, rule 3: the bounds are the watch's current value only; a raised
    /// bound admits a waiting call at once.
    #[tokio::test(start_paused = true)]
    async fn limits_change_only_through_the_watch() {
        let (sender, receiver) = tokio::sync::watch::channel(limits(Some(1), None, 0));
        let limiter = InFlight::new(receiver);
        let _one = limiter.acquire(caller(1), None).await.unwrap();
        assert_eq!(limiter.acquire(caller(2), None).await.unwrap_err(), Busy::Process);
        sender.send(limits(Some(2), None, 0)).unwrap();
        assert_eq!(limiter.limits().per_process, Some(2));
        let _two = limiter.acquire(caller(2), None).await.unwrap();
        sender.send(limits(Some(2), None, 60_000)).unwrap();
        let waiting = tokio::spawn({
            let limiter = limiter.clone();
            async move { limiter.acquire(caller(3), None).await }
        });
        tokio::task::yield_now().await;
        let started = tokio::time::Instant::now();
        sender.send(limits(Some(3), None, 60_000)).unwrap();
        let _three = waiting.await.unwrap().unwrap();
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(limiter.in_flight(), 3);
    }

    /// kn-dev spec p5/17 C4: once a route call's checks pass, its span carries the verified tenant.
    #[tokio::test]
    async fn route_call_span_carries_the_verified_tenant() {
        use tracing_subscriber::layer::SubscriberExt as _;
        let tenants = Tenants::default();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::registry()
                .with(kn_telemetry::tenant::TenantLayer::for_tests())
                .with(tenants.clone()),
        );
        let platform = TestPlatform::start(BASE).await;
        let router = tenant_routes(&platform).router();
        platform.install(&router).await.unwrap();
        let call = platform.route_call("who", Method::GET, "/who", None, &CallOptions::default());
        let answer = platform.send(&router, &call).await.unwrap();
        assert_eq!(answer.status, StatusCode::OK);
        let body: Value = serde_json::from_slice(&answer.body).unwrap();
        assert_eq!(body["tenant"], json!(platform.tenant_id().to_string()));
        let lines = tenants.0.lock().unwrap().clone();
        assert!(lines.contains(&Some(platform.tenant_id())), "{lines:?}");
    }

    /// kn-dev spec p5/17 C4: a refused call's span carries no tenant.
    #[tokio::test]
    async fn failed_check_stamps_nothing() {
        use tracing_subscriber::layer::SubscriberExt as _;
        let tenants = Tenants::default();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::registry()
                .with(kn_telemetry::tenant::TenantLayer::for_tests())
                .with(tenants.clone()),
        );
        let platform = TestPlatform::start(BASE).await;
        let router = tenant_routes(&platform).router();
        let unsigned_call = unsigned(Method::GET, "/routes/who", Vec::new());
        assert_eq!(send(&router, unsigned_call).await.0, StatusCode::UNAUTHORIZED);
        let lines = tenants.0.lock().unwrap().clone();
        assert!(!lines.is_empty() && lines.iter().all(Option::is_none), "{lines:?}");
    }

    /// C20: each endpoint kind's cap, with the defaults: the largest the platform sends.
    #[tokio::test]
    async fn caps_per_endpoint() {
        let platform = TestPlatform::start(BASE).await;
        let routes = json!({"formatVersion": 1, "routes": [
            {"key": "small", "path": "/small", "methods": ["POST"], "auth": "required", "permission": "API_ACCESS", "maxBodyBytes": 8192},
            {"key": "big", "path": "/big", "methods": ["POST"], "auth": "public", "maxBodyBytes": 524288}
        ]});
        let ok = |_: crate::routes::RouteCall| async { RouteAnswer::empty(StatusCode::NO_CONTENT) };
        let module = Module::builder(platform.module_config(), version(json!({}), Some(routes)))
            .install_store(EphemeralInstallStore::new())
            .route("small", ok)
            .route("big", ok)
            .build()
            .unwrap();
        let state = &module.state;
        assert_eq!(cap(state, Kind::Lifecycle), 16 * 1024);
        assert_eq!(cap(state, Kind::Health), 16 * 1024);
        assert_eq!(cap(state, Kind::Action), 5 * 1024 * 1024);
        assert_eq!(cap(state, Kind::Job), 5 * 1024 * 1024);
        assert_eq!(cap(state, Kind::CredentialTest), 5 * 1024 * 1024);
        assert_eq!(cap(state, Kind::Port), 5 * 1024 * 1024);
        assert_eq!(cap(state, Kind::Delivery), 2 * 1024 * 1024);
        assert_eq!(cap(state, Kind::Route), 524_288);
        // A route body over the largest route cap is refused before verification.
        let router = module.router();
        let over = unsigned(Method::POST, "/routes/big", vec![0_u8; 524_289]);
        assert_eq!(send(&router, over).await.0, StatusCode::PAYLOAD_TOO_LARGE);
        let at = unsigned(Method::POST, "/routes/big", vec![0_u8; 524_288]);
        assert_eq!(send(&router, at).await.0, StatusCode::UNAUTHORIZED);
        // A signed route call over its own route's cap, under the largest, is refused too.
        let call = platform.route_call(
            "small",
            Method::POST,
            "/small",
            Some((Bytes::from(vec![b'x'; 8193]), "application/octet-stream")),
            &CallOptions::default(),
        );
        platform.install(&router).await.unwrap();
        assert_eq!(
            platform.send(&router, &call).await.unwrap().status,
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }

    /// C20: the caps are the configuration's.
    #[tokio::test]
    async fn caps_follow_the_config() {
        let platform = TestPlatform::start(BASE).await;
        let mut config = platform.module_config();
        config.max_notice_bytes = 100;
        config.max_call_bytes = 200;
        config.max_port_bytes = 300;
        config.max_delivery_bytes = 400;
        let manifest = json!({
            "actions": [{"key": "echo"}],
            "jobs": [{"key": "sweep"}],
            "subscriptions": [{"key": "done", "eventTypes": ["acme-example.done"]}],
            "provides": [{"port": "acme-example.lookup", "version": 1, "operations": [{"op": "find"}]}]
        });
        let module = Module::builder(config, version(manifest, None))
            .install_store(EphemeralInstallStore::new())
            .action("echo", |call: crate::Call<Value>| async move {
                Ok::<_, ActionError>(call.into_body())
            })
            .job("sweep", |_: crate::Call<Value>| async {
                Ok::<_, crate::jobs::JobError>(json!({}))
            })
            .subscription("done", |_| async { Ok(()) })
            .port_op(
                "acme-example.lookup",
                "find",
                |_: crate::Call<crate::ports::PortCall<Value>>| async { Ok::<_, crate::ports::PortError>(json!({})) },
            )
            .build()
            .unwrap();
        let router = module.router();
        for (path, cap) in [
            ("/lifecycle", 100),
            ("/actions/echo", 200),
            ("/jobs/sweep", 200),
            ("/ports/acme-example.lookup/find", 300),
            ("/events/done", 400),
        ] {
            let over = unsigned(Method::POST, path, vec![b' '; cap + 1]);
            assert_eq!(send(&router, over).await.0, StatusCode::PAYLOAD_TOO_LARGE, "{path}");
            let at = unsigned(Method::POST, path, vec![b' '; cap]);
            assert_eq!(send(&router, at).await.0, StatusCode::UNAUTHORIZED, "{path}");
        }
        assert_eq!(platform.jwks_fetches(), 0);
    }

    /// C20: an answer over the configured cap is the author's bug: `500`.
    #[tokio::test]
    async fn answer_over_the_configured_cap_is_500() {
        let platform = TestPlatform::start(BASE).await;
        let mut config = platform.module_config();
        config.max_call_bytes = 2048;
        // The answer holds the parameters four times.
        let router = build(config, echo_version(), |builder| {
            builder.action("echo", |call: crate::Call<Value>| async move {
                let p = call.into_body();
                Ok::<_, ActionError>(json!({"a": p, "b": p, "c": p, "d": p}))
            })
        })
        .router();
        platform.install(&router).await.unwrap();
        let options = CallOptions::default();
        let small = platform
            .call_action(&router, "echo", json!({"blob": "x"}), &options)
            .await
            .unwrap();
        assert_eq!(small.status, StatusCode::OK);
        // The call is under the cap; its answer is not.
        let big = platform
            .call_action(&router, "echo", json!({"blob": "x".repeat(1000)}), &options)
            .await
            .unwrap();
        assert_eq!(big.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(big.body.is_empty());
    }

    /// R2, C4 (kn-dev spec p4/10 §6 names it `verify::tests`): a JWKS override changes where the
    /// keys come from, never which issuer is trusted.
    #[tokio::test]
    async fn iss_is_checked_with_a_jwks_override() {
        let platform = TestPlatform::start(BASE).await;
        let mut config = platform.module_config();
        config.jwks = Jwks::Url(format!("{}?override", platform.jwks_url()));
        let router = build(config, echo_version(), with_echo).router();
        assert_eq!(platform.install(&router).await.unwrap().status, StatusCode::NO_CONTENT);
        assert!(platform.jwks_fetches() >= 1);
        let call = |fault| {
            platform.action_call(
                "echo",
                json!({}),
                &CallOptions {
                    fault,
                    ..CallOptions::default()
                },
            )
        };
        assert_eq!(
            platform.send(&router, &call(Fault::None)).await.unwrap().status,
            StatusCode::OK
        );
        assert_eq!(
            platform.send(&router, &call(Fault::OtherIssuer)).await.unwrap().status,
            StatusCode::UNAUTHORIZED
        );
        let captured = Captured::default();
        let _guard = captured.install();
        assert_eq!(
            platform.send(&router, &call(Fault::OtherIssuer)).await.unwrap().status,
            StatusCode::UNAUTHORIZED
        );
        assert!(captured.text().contains("check=\"M5\""));
    }

    /// C10 (kn-dev spec p4/10 §6 names it `verify::tests`): a replay guard at its bound with no
    /// expired entry answers `503` with `Retry-After`, never forgets an unexpired `jti`.
    #[tokio::test]
    async fn a_full_replay_guard_answers_503() {
        let platform = TestPlatform::start(BASE).await;
        let module = with_echo(
            Module::builder(platform.module_config(), echo_version())
                .install_store(EphemeralInstallStore::new())
                .replay_guard(MemoryReplayGuard::new(1)),
        )
        .build()
        .unwrap();
        let router = module.router();
        assert_eq!(platform.install(&router).await.unwrap().status, StatusCode::NO_CONTENT);
        let answer = platform.health(&router).await.unwrap();
        assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(answer.headers[header::RETRY_AFTER], "1");
    }
}
