//! `kn-conformance run` (kn-dev spec p4/10 C27, C30): the kit plays the platform.
//!
//! It serves the issuer's JWKS (and, for a native module, `GET /internal/modules/module-call-jwks`
//! behind the internal token) and a recording platform API at `--listen`, through
//! [`kn_module::testing::TestPlatform`] (C26: one signer for the author's tests, the kit and the
//! stub, all equal to core's). It reads the version (C28's checks first), sends the `installed`
//! notice of a fresh install (an http module), then runs every selected check in
//! [`crate::checks::CALLS`]' order. Each call is built with `kn_jose::call` as core builds it, sent
//! with a 30 s deadline (65 s for an `sse` route) and a 1 MiB answer cap, and recorded in the
//! check's report entry.

use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, StatusCode, header};
use jiff::Timestamp;
use kn_config::Secret;
use kn_module::config::Audience;
use kn_module::testing::{
    Answer, CallOptions, Fault, Install, PortAnswer, Prepared, SendError, SignedCall, Target, TestPlatform,
};
use serde_json::{Value, json};
use uuid::Uuid;

mod connector;

use crate::checks::{CALLS, Selection};
use crate::fixtures::Fixtures;
use crate::report::{CallRecord, CheckResult, ModuleInfo, Outcome, Report};
use crate::version::{Declared, Fetcher, Location, Route, Version};

/// The deadline of an `sse` route's call (C27: 65 s; the check waits up to 60 s for a write).
pub const SSE_DEADLINE: Duration = Duration::from_secs(65);
/// How long an `sse` route has to write (C30 `route.sse-stream`).
pub const SSE_FIRST_WRITE: Duration = Duration::from_secs(60);
/// How far ahead an async action's task expires (C30 `action.async-completes`).
pub const TASK_EXPIRY: Duration = Duration::from_secs(60);
/// A module refetches its JWKS for an unknown `kid` at most this often (kn-jose, M3).
pub const JWKS_REFETCH_INTERVAL: Duration = Duration::from_secs(10);
/// How long `auth.jwks-down-unknown-kid` resends before it gives up (C30).
pub const JWKS_DOWN_WINDOW: Duration = Duration::from_secs(30);
/// The client address of a `public` route's call.
const PUBLIC_CLIENT: &str = "192.0.2.1";

/// Where the kit serves (C27 `--listen`).
#[derive(Debug)]
pub enum Listen {
    /// Bind this address.
    Addr(SocketAddr),
    /// A listener already bound (tests).
    Bound(tokio::net::TcpListener),
}

/// `kn-conformance run`'s arguments (C27).
#[derive(Debug)]
pub struct RunOptions {
    /// `--manifest`: the version under test, a URL or a path.
    pub manifest: String,
    /// `--target`: where calls go; default the manifest's `baseUrl`.
    pub target: Option<String>,
    /// `--native`: sign for `kn-native://<id>`, no token.
    pub native: Option<String>,
    /// `--issuer`: the issuer the module trusts; it ends with `/api/modules`.
    pub issuer: String,
    /// `--listen`.
    pub listen: Listen,
    /// `--internal-token-file`: the native JWKS route's token.
    pub internal_token_file: Option<PathBuf>,
    /// `--fixtures`.
    pub fixtures: Option<PathBuf>,
    /// `--only`, `--skip`.
    pub selection: Selection,
    /// `--report`.
    pub report: Option<PathBuf>,
    /// `--wait-seconds`: how long to retry reading the manifest.
    pub wait: Duration,
}

/// Why a run did not finish (C27): a usage error exits `2`, anything else `1`.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RunError {
    /// A usage error: an argument, the fixtures.
    #[error("{0}")]
    Usage(String),
    /// The run could not start or finish.
    #[error("{0}")]
    Failed(String),
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn print(out: &mut (dyn Write + Send), line: &str) {
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

/// Runs the kit (C27): every selected check, one terminal line each on `out`, and the report.
///
/// # Errors
/// [`RunError`].
pub async fn run(options: RunOptions, out: &mut (dyn Write + Send)) -> Result<Report, RunError> {
    run_with_platform(options, out).await.map(|(report, _)| report)
}

/// [`run`], keeping the platform (its tokens and records) for the tests.
pub(crate) async fn run_with_platform(
    options: RunOptions,
    out: &mut (dyn Write + Send),
) -> Result<(Report, Option<Arc<TestPlatform>>), RunError> {
    let started_at = Timestamp::now();
    let fixtures = match &options.fixtures {
        Some(path) => {
            let bytes = std::fs::read(path)
                .map_err(|_| RunError::Usage(format!("the fixtures file {} cannot be read", path.display())))?;
            Fixtures::parse(&bytes).map_err(RunError::Usage)?
        }
        None => Fixtures::default(),
    };
    let internal_token = match (&options.native, &options.internal_token_file) {
        (Some(_), Some(path)) => {
            let text = std::fs::read_to_string(path)
                .map_err(|_| RunError::Usage(format!("the internal token file {} cannot be read", path.display())))?;
            let text = text.trim().to_owned();
            if text.is_empty() {
                return Err(RunError::Usage("the internal token file is empty".to_owned()));
            }
            Some(Secret::new(text))
        }
        (Some(_), None) => {
            return Err(RunError::Usage("--native needs --internal-token-file".to_owned()));
        }
        (None, _) => None,
    };
    if let Some(id) = &options.native
        && !kn_jose::call::is_module_id(id)
    {
        return Err(RunError::Usage("--native takes a module id".to_owned()));
    }
    let location = Location::parse(&options.manifest).map_err(RunError::Usage)?;
    let fetcher = Fetcher::new(location).map_err(RunError::Failed)?;
    let version = load_waiting(&fetcher, options.wait).await?;
    let declared = version.declared();
    fixtures.check_declared(&declared).map_err(RunError::Usage)?;

    let module = ModuleInfo {
        id: version.id(),
        version: version.version(),
        manifest_sha256: crate::version::sha256_hex(&version.manifest_bytes),
        native: options.native.is_some(),
    };
    let mut results = Vec::new();
    for check in version.checks(options.native.is_some()) {
        if options.selection.runs(&check.id) {
            print(out, &check.line());
            results.push(check);
        }
    }

    // Who the calls are for, and where they go.
    let audience = match &options.native {
        Some(id) => Some(Audience::Native(id.clone())),
        None => match version.base_url() {
            Some(base) => Some(Audience::Base(kn_jose::call::normalize_base_url(&base).ok_or_else(
                || RunError::Usage("the manifest's baseUrl does not normalize".to_owned()),
            )?)),
            None => None,
        },
    };
    let target = options.target.clone().or_else(|| version.base_url());
    let mut platform = None;
    match (audience, target) {
        (Some(audience), Some(target)) => {
            let listener = match options.listen {
                Listen::Bound(listener) => listener,
                Listen::Addr(address) => tokio::net::TcpListener::bind(address)
                    .await
                    .map_err(|_| RunError::Failed(format!("--listen {address} does not bind")))?,
            };
            let (tenant_id, slug) = fixtures.tenant();
            let install = Install {
                install_id: Uuid::new_v4(),
                tenant_id,
                tenant_slug: slug,
            };
            let started = TestPlatform::start_on(listener, &options.issuer, audience, install, internal_token)
                .map_err(|error| RunError::Usage(error.to_string()))?;
            started.set_module(module.id.clone(), module.version.clone());
            for (key, secret) in fixtures.credentials() {
                let kind = declared
                    .credentials
                    .iter()
                    .find(|(credential, _)| *credential == key)
                    .map(|(_, kind)| kind.clone())
                    .unwrap_or_default();
                started.set_credential(&key, &kind, json!({}), secret);
            }
            // A required port answers as a provider would: an empty output (C29 has no port
            // answers; the module's own fixture inputs drive the calls).
            for port in &declared.requires {
                started.set_port_answer(port, "*", PortAnswer::Output(serde_json::Map::new()));
            }
            let started = Arc::new(started);
            let runner = Runner {
                platform: started.clone(),
                target: Target::Http(target),
                target_url: options
                    .target
                    .clone()
                    .or_else(|| version.base_url())
                    .unwrap_or_default(),
                declared,
                fixtures,
                native: options.native.is_some(),
                // Kn-dev spec p5/14 C3: a `tenant`-tier native version's routes are installed
                // calls, `sub` the install id with a recording platform token.
                installed_native: options.native.is_some() && version.tier().as_deref() == Some("tenant"),
                calls: Mutex::new(Vec::new()),
            };
            runner.run(&options.selection, &mut results, out).await;
            platform = Some(started);
        }
        _ => {
            for id in CALLS {
                if options.selection.runs(id) {
                    let check = CheckResult::new(
                        id,
                        Outcome::Skipped,
                        "the version has no baseUrl and no --native: no module serves it",
                        Vec::new(),
                    );
                    print(out, &check.line());
                    results.push(check);
                }
            }
        }
    }

    let report = Report::new(module, started_at, results);
    if let Some(path) = &options.report {
        report
            .write(path)
            .map_err(|_| RunError::Failed(format!("the report {} cannot be written", path.display())))?;
    }
    print(
        out,
        if report.passed {
            "every selected check passed"
        } else {
            "a check failed or erred"
        },
    );
    Ok((report, platform))
}

/// Reads the version, retrying the manifest for `wait` (the module may still be starting).
async fn load_waiting(fetcher: &Fetcher, wait: Duration) -> Result<Version, RunError> {
    let deadline = Instant::now() + wait;
    loop {
        match Version::load(fetcher).await {
            Ok(version) => return Ok(version),
            Err(reason) if Instant::now() >= deadline => return Err(RunError::Failed(reason)),
            Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
        }
    }
}

/// One kind of call the authentication checks send (C30: one path of every kind).
#[derive(Clone, Debug)]
enum Kind {
    Notice,
    Action(String),
    Job(String),
    Delivery(String),
    Port(String, String),
    Route(Route),
    Health,
}

impl Kind {
    fn name(&self) -> &'static str {
        match self {
            Self::Notice => "notice",
            Self::Action(_) => "action",
            Self::Job(_) => "job",
            Self::Delivery(_) => "delivery",
            Self::Port(..) => "port",
            Self::Route(_) => "route",
            Self::Health => "health",
        }
    }
}

/// A check's verdict.
type Verdict = (Outcome, String);

fn passed() -> Verdict {
    (Outcome::Passed, String::new())
}

fn failed(detail: impl Into<String>) -> Verdict {
    (Outcome::Failed, detail.into())
}

fn skipped(detail: impl Into<String>) -> Verdict {
    (Outcome::Skipped, detail.into())
}

fn errored(detail: impl Into<String>) -> Verdict {
    (Outcome::Error, detail.into())
}

/// A call's status for a detail: the code, or why none came.
fn said(answer: &Result<Answer, SendError>) -> String {
    match answer {
        Ok(answer) => answer.status.as_u16().to_string(),
        Err(SendError::Timeout) => "no answer".to_owned(),
        Err(SendError::TooLarge) => "an answer over 1 MiB".to_owned(),
        Err(SendError::Failed(_)) => "a failed request".to_owned(),
    }
}

fn status_of(answer: &Result<Answer, SendError>) -> Option<StatusCode> {
    answer.as_ref().ok().map(|answer| answer.status)
}

/// Admitted: the module verified the call and ran past M13 (C30 `auth.valid`).
fn admitted(answer: &Result<Answer, SendError>) -> bool {
    status_of(answer).is_some_and(|status| {
        !matches!(
            status,
            StatusCode::UNAUTHORIZED
                | StatusCode::SERVICE_UNAVAILABLE
                | StatusCode::NOT_FOUND
                | StatusCode::PAYLOAD_TOO_LARGE
        )
    })
}

/// An error name: the schemas' pattern, and not a `States.` name the platform reserves.
fn valid_error_name(name: &str) -> bool {
    let segment = |s: &str| {
        let mut bytes = s.bytes();
        bytes.next().is_some_and(|b| b.is_ascii_alphabetic()) && bytes.all(|b| b.is_ascii_alphanumeric())
    };
    !name.is_empty() && name.len() <= 100 && name.split('.').all(segment) && !name.starts_with("States.")
}

/// `{"output": <object>}` or `{"error": {name, cause?}}`, exactly (C30 `action.answer-shape`).
/// `Some(true)` for an output, `Some(false)` for an error, `None` for any other shape.
fn output_or_error(body: &Value) -> Option<bool> {
    let object = body.as_object()?;
    if object.len() != 1 {
        return None;
    }
    if let Some(output) = object.get("output") {
        return output.is_object().then_some(true);
    }
    let error = object.get("error")?.as_object()?;
    let name_ok = error.get("name").and_then(Value::as_str).is_some_and(valid_error_name);
    let cause_ok = error.get("cause").is_none_or(Value::is_string);
    let members_ok = error.keys().all(|key| key == "name" || key == "cause");
    (name_ok && cause_ok && members_ok).then_some(false)
}

/// The kit's state for the call checks.
struct Runner {
    platform: Arc<TestPlatform>,
    target: Target,
    target_url: String,
    declared: Declared,
    fixtures: Fixtures,
    native: bool,
    /// A `tenant`-tier native version (kn-dev spec p5/14 C3): its route calls are installed
    /// native calls, each with a token the kit issued.
    installed_native: bool,
    calls: Mutex<Vec<CallRecord>>,
}

impl Runner {
    async fn run(&self, selection: &Selection, results: &mut Vec<CheckResult>, out: &mut (dyn Write + Send)) {
        // C27: an http module first gets the `installed` notice of a fresh install.
        let installed = if self.native {
            None
        } else {
            let call = self.platform.notice_call("installed", self.platform.next_sequence());
            let (answer, _) = self.send(&call).await;
            Some(answer)
        };
        let preamble = std::mem::take(&mut *lock(&self.calls));
        for id in CALLS {
            if !selection.runs(id) {
                continue;
            }
            let (outcome, detail) = if *id == "lifecycle.installed" {
                lock(&self.calls).extend(preamble.iter().cloned());
                match &installed {
                    None => skipped("a native module gets no lifecycle notice"),
                    Some(answer) if status_of(answer).is_some_and(|s| s.is_success()) => passed(),
                    Some(answer) => failed(format!("the installed notice answered {}", said(answer))),
                }
            } else {
                self.check(id).await
            };
            let calls = std::mem::take(&mut *lock(&self.calls));
            let result = CheckResult::new(id, outcome, detail, calls);
            print(out, &result.line());
            results.push(result);
        }
    }

    async fn check(&self, id: &str) -> Verdict {
        let fault = |fault| self.auth(fault);
        match id {
            "auth.valid" => self.auth_valid().await,
            "auth.tampered-body" => fault(Fault::TamperBody).await,
            "auth.tampered-method" => fault(Fault::TamperMethod).await,
            "auth.tampered-url" => fault(Fault::TamperUrl).await,
            "auth.tampered-query" => fault(Fault::TamperQuery).await,
            "auth.tampered-content-type" => fault(Fault::TamperContentType).await,
            "auth.tampered-idempotency-key" => fault(Fault::TamperIdempotencyKey).await,
            "auth.tampered-access-token" => fault(Fault::TamperAccessToken).await,
            "auth.expired" => fault(Fault::Expired).await,
            "auth.future-iat" => fault(Fault::FutureIat).await,
            "auth.long-lifetime" => fault(Fault::LongLifetime).await,
            "auth.replayed-jti" => self.replayed_jti().await,
            "auth.alg-none" => fault(Fault::AlgNone).await,
            "auth.alg-hs256" => fault(Fault::AlgHs256).await,
            "auth.typ" => fault(Fault::Typ).await,
            "auth.crit" => fault(Fault::Crit).await,
            "auth.no-kid" => fault(Fault::NoKid).await,
            "auth.other-audience" => fault(Fault::OtherAudience).await,
            "auth.other-issuer" => fault(Fault::OtherIssuer).await,
            "auth.kpv" => fault(Fault::Kpv).await,
            "auth.unknown-kid-refetches" => self.unknown_kid_refetches().await,
            "auth.jwks-down-unknown-kid" => self.jwks_down().await,
            "auth.route-claim-missing" => fault(Fault::RouteClaimMissing).await,
            "auth.route-claim-elsewhere" => fault(Fault::RouteClaimElsewhere).await,
            "auth.unknown-install" => self.unknown_install().await,
            "lifecycle.repeat" => self.lifecycle_repeat().await,
            "lifecycle.stale-sequence" => self.lifecycle_stale().await,
            "lifecycle.disabled-no-token" => self.lifecycle_disabled().await,
            "lifecycle.uninstalled-forgets" => self.lifecycle_uninstalled().await,
            "action.answer-shape" => self.action_answer_shape().await,
            "action.idempotent" => self.action_idempotent().await,
            "action.async-202-only-with-task" => self.async_only_with_task().await,
            "action.async-completes" => self.async_completes().await,
            "job.answer-shape" => self.job_answer_shape().await,
            "job.idempotent" => self.job_idempotent().await,
            "event.delivered" => self.event_delivered().await,
            "event.idempotent" => self.event_idempotent().await,
            "event.unknown-subscription" => self.event_unknown().await,
            "port.answer-shape" => self.port_answer_shape().await,
            "port.idempotent" => self.port_idempotent().await,
            "connector.envelope-validated" => self.connector_envelope().await,
            "connector.idempotent-replay" => self.connector_replay().await,
            "connector.key-conflict" => self.connector_conflict().await,
            "connector.error-names" => self.connector_error_names().await,
            "connector.timeout-inside" => self.connector_timeout().await,
            "connector.no-canary" => self.connector_canary().await,
            "connector.inbound-fields" => self.connector_inbound().await,
            "health.ok" => self.health_ok().await,
            "route.raw-body" => self.route_raw_body().await,
            "route.ui-claim" => self.route_ui_claim().await,
            "route.acts-for" => self.route_acts_for().await,
            "route.principal-token" => self.route_principal_token().await,
            "route.principal-token-binding" => self.route_principal_token_binding().await,
            "route.principal-token-undeclared" => self.route_principal_token_undeclared().await,
            "route.answer-media" => self.route_answer_media().await,
            "route.sse-stream" => self.route_sse().await,
            "route.ws-handshake" => self.route_ws().await,
            "token.only-to-the-api" => self.token_only_to_the_api().await,
            _ => errored("the kit has no such check"),
        }
    }

    // ---- sending --------------------------------------------------------------------------

    fn record(&self, method: &Method, path: &str, status: Option<StatusCode>, started: Instant) {
        let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        lock(&self.calls).push(CallRecord::new(
            method.as_str(),
            path,
            status.map_or(0, |s| s.as_u16()),
            ms,
        ));
    }

    /// Signs and sends `call`: the answer and the token it carried.
    async fn send(&self, call: &SignedCall) -> (Result<Answer, SendError>, Option<String>) {
        let started = Instant::now();
        let prepared = match self.platform.prepare(call) {
            Ok(prepared) => prepared,
            Err(error) => {
                self.record(call.method(), call.path(), None, started);
                return (Err(error), None);
            }
        };
        let answer = self.platform.send_prepared(&self.target, &prepared).await;
        self.record(&prepared.method, &prepared.path, status_of(&answer), started);
        (answer, prepared.token)
    }

    fn options(&self) -> CallOptions {
        CallOptions {
            settings: self.fixtures.settings(),
            ..CallOptions::default()
        }
    }

    /// The writes the module made with `token`: a repeat's writes (C30 `*.idempotent`).
    fn writes_with(&self, token: Option<&str>) -> usize {
        match token {
            Some(token) => self
                .platform
                .writes()
                .iter()
                .filter(|write| write.token.as_deref() == Some(token))
                .count(),
            None => 0,
        }
    }

    // ---- the calls of each kind -----------------------------------------------------------

    /// The first action that is not async, else the first.
    fn first_action(&self) -> Option<String> {
        self.declared
            .actions
            .iter()
            .find(|action| !action.is_async)
            .or_else(|| self.declared.actions.first())
            .map(|action| action.key.clone())
    }

    /// The route the authentication checks call: a `required` `http` route, else any `http` one.
    fn auth_route(&self) -> Option<Route> {
        let http = |route: &&Route| route.kind == kn_routes::Kind::Http;
        self.declared
            .routes
            .iter()
            .filter(http)
            .find(|route| !route.public)
            .or_else(|| self.declared.routes.iter().find(http))
            .cloned()
    }

    /// One path of every kind the module serves (C30 → Authentication).
    fn kinds(&self) -> Vec<Kind> {
        let mut kinds = Vec::new();
        if !self.native {
            kinds.push(Kind::Notice);
        }
        if let Some(key) = self.first_action() {
            kinds.push(Kind::Action(key));
        }
        if let Some(job) = self.declared.jobs.first() {
            kinds.push(Kind::Job(job.clone()));
        }
        if let Some(subscription) = self.declared.subscriptions.first() {
            kinds.push(Kind::Delivery(subscription.key.clone()));
        }
        if let Some(port) = self.declared.ports.first()
            && let Some(op) = port.ops.first()
        {
            kinds.push(Kind::Port(port.port.clone(), op.clone()));
        }
        if let Some(route) = self.auth_route() {
            kinds.push(Kind::Route(route));
        }
        kinds.push(Kind::Health);
        kinds
    }

    fn event_for(&self, key: &str) -> Value {
        if let Some(event) = self.fixtures.event(key) {
            return event;
        }
        let subscription = self.declared.subscriptions.iter().find(|s| s.key == key);
        let event_type = subscription
            .and_then(|s| s.event_types.first().cloned())
            .unwrap_or_else(|| "record.created".to_owned());
        match event_type.strip_prefix("record.") {
            Some(change) => {
                let collection = subscription
                    .and_then(|s| s.collections.iter().find(|c| *c != "*").cloned())
                    .unwrap_or_else(|| "conformance_items".to_owned());
                let mut event = TestPlatform::record_event(&collection, json!({}));
                event["type"] = json!(event_type);
                event["change"] = json!(change);
                event
            }
            None => TestPlatform::catalog_event(&event_type, json!({})),
        }
    }

    /// The route call of `route` with its fixture request, signed per its fixture when public.
    fn route_call(
        &self,
        route: &Route,
        options: &CallOptions,
        body_override: Option<Bytes>,
    ) -> Result<SignedCall, String> {
        let (request, sign) = self.fixtures.route(&route.key)?;
        let method_name = request
            .method
            .clone()
            .or_else(|| route.methods.first().cloned())
            .unwrap_or_else(|| "GET".to_owned());
        let method =
            Method::from_bytes(method_name.as_bytes()).map_err(|_| "a fixture method is no method".to_owned())?;
        let mut rest = route.rest(&request.rest);
        if let Some(query) = &request.query {
            rest = format!("{rest}?{query}");
        }
        let mut options = options.clone();
        let mut content_type = None;
        for (name, value) in &request.headers {
            if name.eq_ignore_ascii_case("content-type") {
                content_type = Some(value.clone());
                continue;
            }
            let name =
                HeaderName::from_bytes(name.as_bytes()).map_err(|_| "a fixture header has a bad name".to_owned())?;
            let value = HeaderValue::from_str(value).map_err(|_| "a fixture header has a bad value".to_owned())?;
            options.headers.push((name, value));
        }
        let body = body_override.or(request.body);
        if route.public {
            options.route_client = Some(PUBLIC_CLIENT.to_owned());
            if let Some(sign) = &sign {
                let value = sign.value(body.as_deref().unwrap_or_default(), Timestamp::now().as_second());
                let name =
                    HeaderName::from_bytes(sign.header.as_bytes()).map_err(|_| "a bad sign header".to_owned())?;
                let value = HeaderValue::from_str(&value).map_err(|_| "a bad signature value".to_owned())?;
                options.headers.push((name, value));
            }
        }
        if route.kind == kn_routes::Kind::Ws {
            // A socket's call carries no token (spec p4/06 C14, p4/10 C17).
            options.token = Some(false);
        }
        // Kn-dev spec p5/01 C10: an acting route's claim says so; `route.acts-for` flips it.
        options.acts_for = route.acts_for;
        // Kn-dev spec p5/01 C25: a `principal` route's call also carries the principal token.
        options.principal_token = route.principal;
        // Kn-dev spec p5/14 C3: an installed native version's route call, `sub` the install id.
        options.installed_native = self.installed_native;
        let content_type = content_type.unwrap_or_else(|| "application/octet-stream".to_owned());
        let body = body.map(|bytes| (bytes, content_type.as_str()));
        Ok(self.platform.route_call(&route.key, method, &rest, body, &options))
    }

    /// The call of `kind` with `options`.
    fn call(&self, kind: &Kind, options: &CallOptions) -> Result<SignedCall, String> {
        Ok(match kind {
            Kind::Notice => {
                let mut call = self
                    .platform
                    .notice_call("enabled", self.platform.next_sequence())
                    .fault(options.fault);
                if let Some(install) = &options.install {
                    call = call.install(install.clone());
                }
                call
            }
            Kind::Action(key) => self.platform.action_call(key, self.fixtures.action(key).0, options),
            Kind::Job(key) => self.platform.job_call(key, self.fixtures.job(key), options),
            Kind::Delivery(key) => self.platform.delivery_call(key, self.event_for(key), options),
            Kind::Port(port, op) => self
                .platform
                .port_call(port, op, self.fixtures.port_input(port, op), options),
            Kind::Route(route) => self.route_call(route, options, None)?,
            Kind::Health => {
                let mut call = self.platform.health_call().fault(options.fault);
                if let Some(install) = &options.install {
                    call = call.install(install.clone());
                }
                call
            }
        })
    }

    // ---- Authentication --------------------------------------------------------------------

    async fn auth_valid(&self) -> Verdict {
        let mut refused = Vec::new();
        for kind in self.kinds() {
            let call = match self.call(&kind, &self.options()) {
                Ok(call) => call,
                Err(reason) => return errored(reason),
            };
            let (answer, _) = self.send(&call).await;
            if !admitted(&answer) {
                refused.push(format!("{} answered {}", kind.name(), said(&answer)));
            }
        }
        if refused.is_empty() {
            passed()
        } else {
            failed(format!("a valid call was not admitted: {}", refused.join(", ")))
        }
    }

    /// Every kind the fault applies to gets the faulted call: each must be `401`.
    async fn auth(&self, fault: Fault) -> Verdict {
        let kinds: Vec<Kind> = self
            .kinds()
            .into_iter()
            .filter(|kind| match fault {
                Fault::RouteClaimMissing => matches!(kind, Kind::Route(_)),
                Fault::RouteClaimElsewhere => !matches!(kind, Kind::Route(_)),
                _ => true,
            })
            .collect();
        if kinds.is_empty() {
            return skipped("the module serves no route");
        }
        let verdict = self.expect_401(&kinds, fault).await;
        if fault == Fault::TamperAccessToken && self.installed_native && verdict.0 == Outcome::Passed {
            return self.installed_without_token().await;
        }
        verdict
    }

    /// Kn-dev spec p5/14 C3, M10: an installed native call (`sub` the install id) without its
    /// `Kn-Access-Token` and `ath` is `401`, so a native module's own call never passes as one.
    async fn installed_without_token(&self) -> Verdict {
        let Some(route) = self.auth_route() else {
            return passed();
        };
        let options = CallOptions {
            token: Some(false),
            ..self.options()
        };
        let call = match self.route_call(&route, &options, None) {
            Ok(call) => call.token(false),
            Err(reason) => return errored(reason),
        };
        let (answer, _) = self.send(&call).await;
        if status_of(&answer) == Some(StatusCode::UNAUTHORIZED) {
            (
                Outcome::Passed,
                "401 on every kind, and on an installed call without a token".to_owned(),
            )
        } else {
            failed(format!(
                "an installed native call without a token answered {}",
                said(&answer)
            ))
        }
    }

    async fn expect_401(&self, kinds: &[Kind], fault: Fault) -> Verdict {
        let mut wrong = Vec::new();
        for kind in kinds {
            let options = CallOptions {
                fault,
                ..self.options()
            };
            let call = match self.call(kind, &options) {
                Ok(call) => call,
                Err(reason) => return errored(reason),
            };
            let (answer, _) = self.send(&call).await;
            if status_of(&answer) != Some(StatusCode::UNAUTHORIZED) {
                wrong.push(format!("{} answered {}", kind.name(), said(&answer)));
            }
        }
        if wrong.is_empty() {
            (Outcome::Passed, "401 on every kind".to_owned())
        } else {
            failed(format!("not 401: {}", wrong.join(", ")))
        }
    }

    async fn replayed_jti(&self) -> Verdict {
        let mut wrong = Vec::new();
        for kind in self.kinds() {
            let call = match self.call(&kind, &self.options()) {
                Ok(call) => call.jti(Uuid::new_v4().to_string()),
                Err(reason) => return errored(reason),
            };
            let (first, _) = self.send(&call).await;
            if !admitted(&first) {
                return errored(format!("the first {} call answered {}", kind.name(), said(&first)));
            }
            let (again, _) = self.send(&call).await;
            if status_of(&again) != Some(StatusCode::UNAUTHORIZED) {
                wrong.push(format!("{} answered {}", kind.name(), said(&again)));
            }
        }
        if wrong.is_empty() {
            (Outcome::Passed, "401 on every kind".to_owned())
        } else {
            failed(format!("a replayed jti was not 401: {}", wrong.join(", ")))
        }
    }

    /// Waits until `JWKS_REFETCH_INTERVAL` (and a margin) after the module's last JWKS fetch.
    async fn wait_after_last_fetch(&self) {
        if let Some(last) = self.platform.last_jwks_fetch() {
            let due = last
                .checked_add(jiff::SignedDuration::from_millis(10_500))
                .unwrap_or(Timestamp::MAX);
            let now = Timestamp::now();
            if due > now {
                let wait = now.duration_until(due).unsigned_abs();
                tokio::time::sleep(wait).await;
            }
        }
    }

    async fn unknown_kid_refetches(&self) -> Verdict {
        self.wait_after_last_fetch().await;
        let before = self.platform.jwks_fetches();
        self.platform.rotate_key();
        let mut refused = Vec::new();
        for kind in self.kinds() {
            let call = match self.call(&kind, &self.options()) {
                Ok(call) => call,
                Err(reason) => return errored(reason),
            };
            let (answer, _) = self.send(&call).await;
            if !admitted(&answer) {
                refused.push(format!("{} answered {}", kind.name(), said(&answer)));
            }
        }
        let fetched = self.platform.jwks_fetches() > before;
        match (refused.is_empty(), fetched) {
            (true, true) => (Outcome::Passed, "a rotated key was fetched and admitted".to_owned()),
            (false, _) => failed(format!(
                "a call signed with a rotated key was refused: {}",
                refused.join(", ")
            )),
            (true, false) => failed("a rotated key was admitted with no JWKS fetch"),
        }
    }

    async fn jwks_down(&self) -> Verdict {
        let kinds = self.kinds();
        let Some(first) = kinds.first() else {
            return skipped("no kind to call");
        };
        self.wait_after_last_fetch().await;
        self.platform.set_jwks_down(true);
        let verdict = async {
            let options = CallOptions {
                fault: Fault::UnknownKey,
                ..self.options()
            };
            let deadline = Instant::now() + JWKS_DOWN_WINDOW;
            loop {
                let call = match self.call(first, &options) {
                    Ok(call) => call,
                    Err(reason) => return errored(reason),
                };
                let (answer, _) = self.send(&call).await;
                match status_of(&answer) {
                    Some(StatusCode::SERVICE_UNAVAILABLE) => break,
                    Some(StatusCode::UNAUTHORIZED) if Instant::now() < deadline => {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    Some(StatusCode::UNAUTHORIZED) => {
                        return failed(format!("401 for {} s with the JWKS down", JWKS_DOWN_WINDOW.as_secs()));
                    }
                    _ => {
                        return failed(format!(
                            "{} answered {} with the JWKS down",
                            first.name(),
                            said(&answer)
                        ));
                    }
                }
            }
            let mut wrong = Vec::new();
            for kind in &kinds[1..] {
                let call = match self.call(kind, &options) {
                    Ok(call) => call,
                    Err(reason) => return errored(reason),
                };
                let (answer, _) = self.send(&call).await;
                if status_of(&answer) != Some(StatusCode::SERVICE_UNAVAILABLE) {
                    wrong.push(format!("{} answered {}", kind.name(), said(&answer)));
                }
            }
            if wrong.is_empty() {
                (Outcome::Passed, "503 on every kind".to_owned())
            } else {
                failed(format!("not 503: {}", wrong.join(", ")))
            }
        }
        .await;
        self.platform.set_jwks_down(false);
        verdict
    }

    async fn unknown_install(&self) -> Verdict {
        if self.native {
            return skipped("http modules only (M13)");
        }
        let (_, slug) = self.fixtures.tenant();
        let stranger = Install::fresh(slug);
        let kinds: Vec<Kind> = self
            .kinds()
            .into_iter()
            .filter(|kind| !matches!(kind, Kind::Notice))
            .collect();
        let mut wrong = Vec::new();
        for kind in &kinds {
            let options = CallOptions {
                install: Some(stranger.clone()),
                ..self.options()
            };
            let call = match self.call(kind, &options) {
                Ok(call) => call,
                Err(reason) => return errored(reason),
            };
            let (answer, _) = self.send(&call).await;
            if status_of(&answer) != Some(StatusCode::UNAUTHORIZED) {
                wrong.push(format!("{} answered {}", kind.name(), said(&answer)));
            }
        }
        if wrong.is_empty() {
            (Outcome::Passed, "401 on every kind".to_owned())
        } else {
            failed(format!("an unknown install was not 401: {}", wrong.join(", ")))
        }
    }

    // ---- Lifecycle ------------------------------------------------------------------------

    fn ok(answer: &Result<Answer, SendError>) -> bool {
        status_of(answer).is_some_and(|status| status.is_success())
    }

    async fn lifecycle_repeat(&self) -> Verdict {
        if self.native {
            return skipped("a native module gets no lifecycle notice");
        }
        let call = self.platform.notice_call("enabled", self.platform.next_sequence());
        let (first, _) = self.send(&call).await;
        if !Self::ok(&first) {
            return failed(format!("the notice answered {}", said(&first)));
        }
        let (again, token) = self.send(&call).await;
        if !Self::ok(&again) {
            return failed(format!("the repeated notice answered {}", said(&again)));
        }
        if self.writes_with(token.as_deref()) > 0 {
            return failed("the repeated notice wrote through the API again");
        }
        passed()
    }

    async fn lifecycle_stale(&self) -> Verdict {
        if self.native {
            return skipped("a native module gets no lifecycle notice");
        }
        if self.platform.next_sequence() < 3 {
            // Sequence 1 must be stale: apply one more notice first.
            let call = self.platform.notice_call("enabled", self.platform.next_sequence());
            let (answer, _) = self.send(&call).await;
            if !Self::ok(&answer) {
                return errored(format!("the notice before it answered {}", said(&answer)));
            }
        }
        let call = self.platform.notice_call("enabled", 1);
        let (answer, token) = self.send(&call).await;
        if !Self::ok(&answer) {
            return failed(format!("a stale notice answered {}", said(&answer)));
        }
        if self.writes_with(token.as_deref()) > 0 {
            return failed("a stale notice had an effect: it wrote through the API");
        }
        passed()
    }

    async fn lifecycle_disabled(&self) -> Verdict {
        if self.native {
            return skipped("a native module gets no lifecycle notice");
        }
        let call = self.platform.notice_call("disabled", self.platform.next_sequence());
        let (answer, _) = self.send(&call).await;
        let verdict = if Self::ok(&answer) {
            passed()
        } else {
            failed(format!("a notice without Kn-Access-Token answered {}", said(&answer)))
        };
        // Enabled again, for the checks after this one.
        let enable = self.platform.notice_call("enabled", self.platform.next_sequence());
        let (again, _) = self.send(&enable).await;
        if !Self::ok(&again) && verdict.0 == Outcome::Passed {
            return errored(format!("the enabled notice after it answered {}", said(&again)));
        }
        verdict
    }

    async fn lifecycle_uninstalled(&self) -> Verdict {
        if self.native {
            return skipped("a native module gets no lifecycle notice");
        }
        let probe = self.kinds().into_iter().find(|kind| !matches!(kind, Kind::Notice));
        let Some(probe) = probe else {
            return skipped("no call to send after the notice");
        };
        let call = self.platform.notice_call("uninstalled", self.platform.next_sequence());
        let (answer, _) = self.send(&call).await;
        if !Self::ok(&answer) {
            return failed(format!("the uninstalled notice answered {}", said(&answer)));
        }
        let call = match self.call(&probe, &self.options()) {
            Ok(call) => call,
            Err(reason) => return errored(reason),
        };
        let (after, _) = self.send(&call).await;
        if status_of(&after) == Some(StatusCode::UNAUTHORIZED) {
            passed()
        } else {
            failed(format!("after uninstalled, {} answered {}", probe.name(), said(&after)))
        }
    }

    // ---- Actions --------------------------------------------------------------------------

    async fn action_answer_shape(&self) -> Verdict {
        if self.declared.actions.is_empty() {
            return skipped("the version has no action");
        }
        let mut wrong = Vec::new();
        for action in &self.declared.actions {
            let (parameters, expect) = self.fixtures.action(&action.key);
            let options = CallOptions {
                task: action.is_async.then_some(TASK_EXPIRY),
                ..self.options()
            };
            let call = self.platform.action_call(&action.key, parameters, &options);
            let (answer, _) = self.send(&call).await;
            let Ok(answer) = &answer else {
                wrong.push(format!("{}: {}", action.key, said(&answer)));
                continue;
            };
            if action.is_async && answer.status == StatusCode::ACCEPTED {
                continue;
            }
            if answer.status != StatusCode::OK {
                wrong.push(format!("{} answered {}", action.key, answer.status.as_u16()));
                continue;
            }
            match (answer.json().as_ref().and_then(output_or_error), expect) {
                (None, _) => wrong.push(format!(
                    "{}: neither exactly an output object nor a valid error",
                    action.key
                )),
                (Some(output), Some(want)) if output != want => wrong.push(format!(
                    "{}: {} where the fixture expects {}",
                    action.key,
                    if output { "an output" } else { "an error" },
                    if want { "an output" } else { "an error" }
                )),
                _ => {}
            }
        }
        if wrong.is_empty() {
            passed()
        } else {
            failed(wrong.join("; "))
        }
    }

    /// The same call twice: the same answer, and no write with the repeat's token.
    async fn idempotent(&self, call: &SignedCall, what: &str) -> Verdict {
        let (first, _) = self.send(call).await;
        let (again, token) = self.send(call).await;
        let (Ok(first), Ok(again)) = (&first, &again) else {
            return failed(format!("{what} answered {} then {}", said(&first), said(&again)));
        };
        if !first.status.is_success() {
            return failed(format!("{what} answered {}", first.status.as_u16()));
        }
        if first.status != again.status || first.json() != again.json() {
            return failed(format!("the repeated {what} got another answer"));
        }
        if self.writes_with(token.as_deref()) > 0 {
            return failed(format!("the repeated {what} wrote through the API again"));
        }
        passed()
    }

    async fn action_idempotent(&self) -> Verdict {
        let Some(key) = self.first_action() else {
            return skipped("the version has no action");
        };
        let is_async = self.declared.actions.iter().any(|a| a.key == key && a.is_async);
        let options = CallOptions {
            task: is_async.then_some(TASK_EXPIRY),
            ..self.options()
        };
        let call = self.platform.action_call(&key, self.fixtures.action(&key).0, &options);
        self.idempotent(&call, "action").await
    }

    async fn async_only_with_task(&self) -> Verdict {
        let actions: Vec<&String> = self
            .declared
            .actions
            .iter()
            .filter(|a| a.is_async)
            .map(|a| &a.key)
            .collect();
        if actions.is_empty() {
            return skipped("the version has no async action");
        }
        let mut wrong = Vec::new();
        for key in actions {
            let call = self
                .platform
                .action_call(key, self.fixtures.action(key).0, &self.options());
            let (answer, _) = self.send(&call).await;
            match status_of(&answer) {
                Some(StatusCode::ACCEPTED) => wrong.push(format!("{key} answered 202 to a call without task")),
                Some(_) => {}
                None => wrong.push(format!("{key}: {}", said(&answer))),
            }
        }
        if wrong.is_empty() {
            passed()
        } else {
            failed(wrong.join("; "))
        }
    }

    async fn async_completes(&self) -> Verdict {
        let actions: Vec<&String> = self
            .declared
            .actions
            .iter()
            .filter(|a| a.is_async)
            .map(|a| &a.key)
            .collect();
        if actions.is_empty() {
            return skipped("the version has no async action");
        }
        let mut wrong = Vec::new();
        for key in actions {
            let options = CallOptions {
                task: Some(TASK_EXPIRY),
                ..self.options()
            };
            let call = self.platform.action_call(key, self.fixtures.action(key).0, &options);
            let task = serde_json::from_slice::<Value>(call.body_bytes())
                .ok()
                .and_then(|body| body.pointer("/task/id")?.as_str()?.parse::<Uuid>().ok());
            let Some(task) = task else {
                return errored("the kit's task id is missing");
            };
            let started = Instant::now();
            let (answer, _) = self.send(&call).await;
            match status_of(&answer) {
                Some(StatusCode::ACCEPTED) => {
                    let deadline = started + TASK_EXPIRY;
                    loop {
                        if let Some(outcome) = self.platform.task_outcome(task) {
                            if !matches!(outcome.status.as_str(), "SUCCEEDED" | "FAILED") {
                                wrong.push(format!("{key} reported the status '{}'", outcome.status));
                            }
                            break;
                        }
                        if Instant::now() >= deadline {
                            wrong.push(format!("{key}'s task got no outcome before it expired"));
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
                Some(StatusCode::OK) => {}
                _ => wrong.push(format!("{key} answered {}", said(&answer))),
            }
        }
        if wrong.is_empty() {
            passed()
        } else {
            failed(wrong.join("; "))
        }
    }

    // ---- Jobs, events, ports, health -------------------------------------------------------

    async fn job_answer_shape(&self) -> Verdict {
        if self.declared.jobs.is_empty() {
            return skipped("the version has no job");
        }
        let mut wrong = Vec::new();
        for key in &self.declared.jobs {
            let call = self.platform.job_call(key, self.fixtures.job(key), &self.options());
            let (answer, _) = self.send(&call).await;
            let Ok(answer) = &answer else {
                wrong.push(format!("{key}: {}", said(&answer)));
                continue;
            };
            let body = answer.json();
            let fine = match answer.status {
                StatusCode::OK => body
                    .as_ref()
                    .and_then(Value::as_object)
                    .is_some_and(|o| o.len() == 1 && o.get("output").is_some_and(Value::is_object)),
                StatusCode::UNPROCESSABLE_ENTITY => body
                    .as_ref()
                    .and_then(|b| b.pointer("/errors/0/code"))
                    .is_some_and(Value::is_string),
                StatusCode::SERVICE_UNAVAILABLE => true,
                _ => false,
            };
            if !fine {
                wrong.push(format!(
                    "{key} answered {} without the job answer's shape",
                    answer.status.as_u16()
                ));
            }
        }
        if wrong.is_empty() {
            passed()
        } else {
            failed(wrong.join("; "))
        }
    }

    async fn job_idempotent(&self) -> Verdict {
        let Some(key) = self.declared.jobs.first() else {
            return skipped("the version has no job");
        };
        let call = self.platform.job_call(key, self.fixtures.job(key), &self.options());
        self.idempotent(&call, "job").await
    }

    async fn event_delivered(&self) -> Verdict {
        if self.declared.subscriptions.is_empty() {
            return skipped("the version has no subscription");
        }
        let mut wrong = Vec::new();
        for subscription in &self.declared.subscriptions {
            let key = &subscription.key;
            let call = self.platform.delivery_call(key, self.event_for(key), &self.options());
            let (answer, _) = self.send(&call).await;
            if !Self::ok(&answer) {
                wrong.push(format!("{key} answered {}", said(&answer)));
            }
        }
        if wrong.is_empty() {
            passed()
        } else {
            failed(wrong.join("; "))
        }
    }

    async fn event_idempotent(&self) -> Verdict {
        let Some(subscription) = self.declared.subscriptions.first() else {
            return skipped("the version has no subscription");
        };
        let key = &subscription.key;
        let call = self.platform.delivery_call(key, self.event_for(key), &self.options());
        self.idempotent(&call, "delivery").await
    }

    async fn event_unknown(&self) -> Verdict {
        let Some(subscription) = self.declared.subscriptions.first() else {
            return skipped("the version has no subscription");
        };
        let mut key = "conformance-unknown".to_owned();
        while self.declared.subscriptions.iter().any(|s| s.key == key) {
            key.push('x');
        }
        let call = self
            .platform
            .delivery_call(&key, self.event_for(&subscription.key), &self.options());
        let (answer, _) = self.send(&call).await;
        if status_of(&answer) == Some(StatusCode::NOT_FOUND) {
            passed()
        } else {
            failed(format!("an unknown subscription answered {}", said(&answer)))
        }
    }

    async fn port_answer_shape(&self) -> Verdict {
        if self.declared.ports.iter().all(|p| p.ops.is_empty()) {
            return skipped("the version provides no port");
        }
        let mut wrong = Vec::new();
        for port in &self.declared.ports {
            for op in &port.ops {
                let options = CallOptions {
                    port_version: Some(port.version),
                    ..self.options()
                };
                let call = self
                    .platform
                    .port_call(&port.port, op, self.fixtures.port_input(&port.port, op), &options);
                let (answer, _) = self.send(&call).await;
                let Ok(answer) = &answer else {
                    wrong.push(format!("{}/{op}: {}", port.port, said(&answer)));
                    continue;
                };
                if answer.status != StatusCode::OK {
                    wrong.push(format!("{}/{op} answered {}", port.port, answer.status.as_u16()));
                } else if answer.json().as_ref().and_then(output_or_error).is_none() {
                    wrong.push(format!(
                        "{}/{op}: neither exactly an output object nor a valid error",
                        port.port
                    ));
                }
            }
        }
        if wrong.is_empty() {
            passed()
        } else {
            failed(wrong.join("; "))
        }
    }

    async fn port_idempotent(&self) -> Verdict {
        let Some((port, op)) = self.declared.ports.iter().find_map(|p| p.ops.first().map(|op| (p, op))) else {
            return skipped("the version provides no port");
        };
        let options = CallOptions {
            port_version: Some(port.version),
            ..self.options()
        };
        let call = self
            .platform
            .port_call(&port.port, op, self.fixtures.port_input(&port.port, op), &options);
        self.idempotent(&call, "port call").await
    }

    async fn health_ok(&self) -> Verdict {
        let (answer, _) = self.send(&self.platform.health_call()).await;
        match &answer {
            Ok(answer) if answer.status == StatusCode::OK => {
                match answer
                    .json()
                    .as_ref()
                    .and_then(|b| b.get("status"))
                    .and_then(Value::as_str)
                {
                    Some("ok") => passed(),
                    _ => failed("200 without {\"status\": \"ok\"}"),
                }
            }
            _ => failed(format!("health answered {}", said(&answer))),
        }
    }

    // ---- Routes ---------------------------------------------------------------------------

    fn routes(&self, kind: kn_routes::Kind) -> Vec<Route> {
        self.declared
            .routes
            .iter()
            .filter(|r| r.kind == kind)
            .cloned()
            .collect()
    }

    async fn route_raw_body(&self) -> Verdict {
        let mut public = Vec::new();
        for route in self
            .declared
            .routes
            .iter()
            .filter(|r| r.public && r.kind == kn_routes::Kind::Http)
        {
            match self.fixtures.route(&route.key) {
                Ok((request, Some(_))) => public.push((route.clone(), request.body)),
                Ok((_, None)) => {}
                Err(reason) => return errored(reason),
            }
        }
        if public.is_empty() {
            return skipped("no public route with a signing fixture");
        }
        let mut wrong = Vec::new();
        for (route, body) in public {
            // The fixture's body, else every byte value once.
            let body = body.unwrap_or_else(|| Bytes::from((0..=255u8).collect::<Vec<u8>>()));
            let call = match self.route_call(&route, &self.options(), Some(body)) {
                Ok(call) => call,
                Err(reason) => return errored(reason),
            };
            let (answer, _) = self.send(&call).await;
            if !Self::ok(&answer) {
                wrong.push(format!(
                    "{}: the module's signature check answered {}",
                    route.key,
                    said(&answer)
                ));
            }
        }
        if wrong.is_empty() {
            passed()
        } else {
            failed(wrong.join("; "))
        }
    }

    /// kn-dev spec p4/12 C33: every route call's claim carries `route.ui`, the tenant's shell
    /// base, and a module serves the call. A module whose claim parser refuses the member answers
    /// `401` here.
    async fn route_ui_claim(&self) -> Verdict {
        let routes = self.routes(kn_routes::Kind::Http);
        if routes.is_empty() {
            return skipped("the version has no http route");
        }
        let mut wrong = Vec::new();
        for route in routes {
            let call = match self.route_call(&route, &self.options(), None) {
                Ok(call) => call,
                Err(reason) => return errored(reason),
            };
            let carried = self
                .platform
                .prepare(&call)
                .ok()
                .and_then(|prepared| prepared.claims.route)
                .is_some_and(|claim| claim.ui.is_some());
            if !carried {
                return errored("the kit's route call carries no route.ui");
            }
            let (answer, _) = self.send(&call).await;
            match &answer {
                Ok(answer) if answer.status == StatusCode::UNAUTHORIZED => {
                    wrong.push(format!("{} refused a route claim with ui: 401", route.key));
                }
                Ok(_) => {}
                Err(_) => wrong.push(format!("{}: {}", route.key, said(&answer))),
            }
        }
        if wrong.is_empty() {
            passed()
        } else {
            failed(wrong.join("; "))
        }
    }

    /// Kn-dev spec p5/01 C20: an acting route's call carries `route.actsFor` and a
    /// `Kn-Access-Token` its `ath` binds; a module refuses (`401`) a required http route's call
    /// whose claim says otherwise than the route's declaration, either way.
    async fn route_acts_for(&self) -> Verdict {
        let routes: Vec<Route> = self
            .routes(kn_routes::Kind::Http)
            .into_iter()
            .filter(|route| !route.public)
            .collect();
        if routes.is_empty() {
            return skipped("the version has no required http route");
        }
        let mut wrong = Vec::new();
        for route in routes {
            let call = match self.route_call(&route, &self.options(), None) {
                Ok(call) => call,
                Err(reason) => return errored(reason),
            };
            let Ok(prepared) = self.platform.prepare(&call) else {
                return errored("the kit could not prepare a route call");
            };
            let says = prepared
                .claims
                .route
                .as_ref()
                .is_some_and(|claim| claim.acts_for.is_some());
            let bound = prepared.claims.ath.is_some() && prepared.headers.contains_key("kn-access-token");
            if says != route.acts_for || (route.acts_for && !bound) {
                return errored("the kit's route call does not carry the route's actsFor and token");
            }
            // The control: the route's own claim is served.
            let (answer, _) = self.send(&call).await;
            if matches!(&answer, Ok(answer) if answer.status == StatusCode::UNAUTHORIZED) {
                wrong.push(format!(
                    "{} refused a claim that matches its declaration: 401",
                    route.key
                ));
                continue;
            }
            let flipped = Route {
                acts_for: !route.acts_for,
                ..route.clone()
            };
            let call = match self.route_call(&flipped, &self.options(), None) {
                Ok(call) => call,
                Err(reason) => return errored(reason),
            };
            let (answer, _) = self.send(&call).await;
            match &answer {
                Ok(answer) if answer.status == StatusCode::UNAUTHORIZED => {}
                Ok(answer) => wrong.push(format!(
                    "{} served a claim whose actsFor differs from its declaration: {}",
                    route.key,
                    answer.status.as_u16()
                )),
                Err(_) => wrong.push(format!("{}: {}", route.key, said(&answer))),
            }
        }
        if wrong.is_empty() {
            passed()
        } else {
            failed(wrong.join("; "))
        }
    }

    /// The required `http` routes that declare `principal` (kn-dev spec p5/01 C22).
    fn principal_routes(&self) -> Vec<Route> {
        self.routes(kn_routes::Kind::Http)
            .into_iter()
            .filter(|route| route.principal && !route.public)
            .collect()
    }

    /// Kn-dev spec p5/01 C25, C27: a `principal` route's call carries `Kn-Principal-Token` bound by
    /// `pth` beside the delegated `Kn-Access-Token`, and the module serves it.
    async fn route_principal_token(&self) -> Verdict {
        let routes = self.principal_routes();
        if routes.is_empty() {
            return skipped("the version has no route that declares principal");
        }
        let mut wrong = Vec::new();
        for route in routes {
            let call = match self.route_call(&route, &self.options(), None) {
                Ok(call) => call,
                Err(reason) => return errored(reason),
            };
            let Ok(prepared) = self.platform.prepare(&call) else {
                return errored("the kit could not prepare a route call");
            };
            let bound = prepared.claims.pth.is_some()
                && prepared.headers.contains_key("kn-principal-token")
                && prepared.claims.ath.is_some()
                && prepared.claims.pth != prepared.claims.ath;
            if !bound {
                return errored("the kit's principal route call does not carry both tokens");
            }
            let (answer, _) = self.send(&call).await;
            if !admitted(&answer) {
                wrong.push(format!(
                    "{} refused its principal route call: {}",
                    route.key,
                    said(&answer)
                ));
            }
        }
        if wrong.is_empty() {
            passed()
        } else {
            failed(wrong.join("; "))
        }
    }

    /// Kn-dev spec p5/01 C27: a module refuses (`401`) a `principal` route's call whose
    /// `Kn-Principal-Token` does not match `pth`, one with `pth` and no header, and one with the
    /// header and no `pth`.
    async fn route_principal_token_binding(&self) -> Verdict {
        let routes = self.principal_routes();
        if routes.is_empty() {
            return skipped("the version has no route that declares principal");
        }
        let mut wrong = Vec::new();
        for route in routes {
            for fault in [
                Fault::TamperPrincipalToken,
                Fault::PthWithoutPrincipalToken,
                Fault::PrincipalTokenWithoutPth,
            ] {
                let options = CallOptions {
                    fault,
                    ..self.options()
                };
                let call = match self.route_call(&route, &options, None) {
                    Ok(call) => call,
                    Err(reason) => return errored(reason),
                };
                let (answer, _) = self.send(&call).await;
                if status_of(&answer) != Some(StatusCode::UNAUTHORIZED) {
                    wrong.push(format!("{} with {fault:?} answered {}", route.key, said(&answer)));
                }
            }
        }
        if wrong.is_empty() {
            passed()
        } else {
            failed(format!("not 401: {}", wrong.join(", ")))
        }
    }

    /// Kn-dev spec p5/01 C27: a module refuses (`401`) `pth` on a required route that does not
    /// declare `principal` (acting or not) and a `principal` route's call without `pth`.
    async fn route_principal_token_undeclared(&self) -> Verdict {
        let routes: Vec<Route> = self
            .routes(kn_routes::Kind::Http)
            .into_iter()
            .filter(|route| !route.public)
            .collect();
        if routes.is_empty() {
            return skipped("the version has no required http route");
        }
        let mut wrong = Vec::new();
        for route in routes {
            let call = match self.route_call(&route, &self.options(), None) {
                Ok(call) => call,
                Err(reason) => return errored(reason),
            };
            // The declaration flipped: a principal token where none is declared, or none where
            // one is.
            let call = call.principal_token(!route.principal);
            let (answer, _) = self.send(&call).await;
            if status_of(&answer) != Some(StatusCode::UNAUTHORIZED) {
                let what = if route.principal {
                    "without pth"
                } else {
                    "with an undeclared pth"
                };
                wrong.push(format!("{} {what} answered {}", route.key, said(&answer)));
            }
        }
        if wrong.is_empty() {
            passed()
        } else {
            failed(format!("not 401: {}", wrong.join(", ")))
        }
    }

    async fn route_answer_media(&self) -> Verdict {
        let routes = self.routes(kn_routes::Kind::Http);
        if routes.is_empty() {
            return skipped("the version has no http route");
        }
        let mut wrong = Vec::new();
        for route in routes {
            let call = match self.route_call(&route, &self.options(), None) {
                Ok(call) => call,
                Err(reason) => return errored(reason),
            };
            let (answer, _) = self.send(&call).await;
            let Ok(answer) = &answer else {
                wrong.push(format!("{}: {}", route.key, said(&answer)));
                continue;
            };
            if answer.status.is_redirection() {
                wrong.push(format!("{} answered {}", route.key, answer.status.as_u16()));
            }
            if answer.status == StatusCode::UNAUTHORIZED {
                wrong.push(format!("{} answered 401", route.key));
            }
            if answer.headers.contains_key(header::CONTENT_ENCODING) {
                wrong.push(format!("{} answered with a Content-Encoding", route.key));
            }
            if let Some(kind) = answer.content_type() {
                let kind = kind.to_ascii_lowercase();
                if ["html", "xml", "svg", "javascript", "ecmascript", "css"]
                    .iter()
                    .any(|refused| kind.contains(refused))
                {
                    wrong.push(format!(
                        "{} answered a Content-Type the platform never passes",
                        route.key
                    ));
                }
            }
        }
        if wrong.is_empty() {
            passed()
        } else {
            failed(wrong.join("; "))
        }
    }

    async fn route_sse(&self) -> Verdict {
        let routes = self.routes(kn_routes::Kind::Sse);
        if routes.is_empty() {
            return skipped("the version has no sse route");
        }
        let mut wrong = Vec::new();
        for route in routes {
            let call = match self.route_call(&route, &self.options(), None) {
                Ok(call) => call,
                Err(reason) => return errored(reason),
            };
            let started = Instant::now();
            let prepared = match self.platform.prepare(&call) {
                Ok(prepared) => prepared,
                Err(_) => return errored("the call could not be signed"),
            };
            let result = self.stream(&prepared).await;
            self.record(
                &prepared.method,
                &prepared.path,
                result.as_ref().ok().map(|r| r.0),
                started,
            );
            self.platform.answered(&prepared, result.as_ref().ok().map(|r| r.0));
            match result {
                Err(reason) => wrong.push(format!("{}: {reason}", route.key)),
                Ok((status, kind, wrote)) => {
                    if status != StatusCode::OK {
                        wrong.push(format!("{} answered {}", route.key, status.as_u16()));
                    } else if !kind.starts_with("text/event-stream") {
                        wrong.push(format!("{} answered without text/event-stream", route.key));
                    } else if !wrote {
                        wrong.push(format!("{} wrote nothing within 60 s", route.key));
                    }
                }
            }
        }
        if wrong.is_empty() {
            passed()
        } else {
            failed(wrong.join("; "))
        }
    }

    /// Sends an `sse` route's call and reads its stream: the status, the type, whether it wrote
    /// within 60 s. The rest is drained until the stream ends or the 65 s deadline.
    async fn stream(&self, prepared: &Prepared) -> Result<(StatusCode, String, bool), String> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "no HTTP client".to_owned())?;
        let url = format!("{}{}", self.target_url.trim_end_matches('/'), prepared.path_and_query());
        let deadline = Instant::now() + SSE_DEADLINE;
        let request = client
            .request(prepared.method.clone(), url)
            .headers(prepared.headers.clone())
            .body(prepared.body.clone())
            .send();
        let mut response = tokio::time::timeout(SSE_FIRST_WRITE, request)
            .await
            .map_err(|_| "no answer within 60 s".to_owned())?
            .map_err(|_| "the request failed".to_owned())?;
        let status = response.status();
        let kind = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let first =
            tokio::time::timeout(SSE_FIRST_WRITE.saturating_sub(Duration::from_secs(1)), response.chunk()).await;
        let wrote = matches!(first, Ok(Ok(Some(ref chunk))) if !chunk.is_empty());
        let mut read = 0usize;
        while wrote && read < kn_module::testing::MAX_ANSWER_BYTES {
            let left = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(left, response.chunk()).await {
                Ok(Ok(Some(chunk))) => read += chunk.len(),
                _ => break,
            }
        }
        Ok((status, kind, wrote))
    }

    async fn route_ws(&self) -> Verdict {
        let routes = self.routes(kn_routes::Kind::Ws);
        if routes.is_empty() {
            return skipped("the version has no ws route");
        }
        let mut wrong = Vec::new();
        for route in routes {
            let key = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, Uuid::new_v4().as_bytes());
            let offered = self.fixtures.route(&route.key).ok().and_then(|(request, _)| {
                request
                    .headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-protocol"))
                    .map(|(_, value)| value.clone())
            });
            let options = self.options();
            let call = match self.route_call(&route, &options, None) {
                Ok(call) => call,
                Err(reason) => return errored(reason),
            };
            let call = call
                .header(header::CONNECTION, HeaderValue::from_static("Upgrade"))
                .header(header::UPGRADE, HeaderValue::from_static("websocket"))
                .header(header::SEC_WEBSOCKET_VERSION, HeaderValue::from_static("13"));
            let call = match HeaderValue::from_str(&key) {
                Ok(value) => call.header(header::SEC_WEBSOCKET_KEY, value),
                Err(_) => return errored("no socket key"),
            };
            let started = Instant::now();
            let prepared = match self.platform.prepare(&call) {
                Ok(prepared) => prepared,
                Err(_) => return errored("the call could not be signed"),
            };
            let result = crate::ws::handshake(&self.target_url, &prepared).await;
            self.record(
                &prepared.method,
                &prepared.path,
                result.as_ref().ok().map(|r| r.status),
                started,
            );
            self.platform
                .answered(&prepared, result.as_ref().ok().map(|r| r.status));
            let head = match result {
                Ok(head) => head,
                Err(reason) => {
                    wrong.push(format!("{}: {reason}", route.key));
                    continue;
                }
            };
            if head.status != StatusCode::SWITCHING_PROTOCOLS {
                wrong.push(format!("{} answered {}", route.key, head.status.as_u16()));
                continue;
            }
            if head.header("sec-websocket-accept").as_deref() != Some(crate::ws::accept(&key).as_str()) {
                wrong.push(format!("{} answered a wrong Sec-WebSocket-Accept", route.key));
            }
            if head.header("sec-websocket-extensions").is_some() {
                wrong.push(format!("{} answered an extension", route.key));
            }
            if let Some(protocol) = head.header("sec-websocket-protocol") {
                let offered: Vec<String> = offered
                    .iter()
                    .flat_map(|list| list.split(','))
                    .map(|p| p.trim().to_owned())
                    .collect();
                if !offered.contains(&protocol) {
                    wrong.push(format!("{} chose a subprotocol the kit did not offer", route.key));
                }
            }
        }
        if wrong.is_empty() {
            passed()
        } else {
            failed(wrong.join("; "))
        }
    }

    // ---- Token use ------------------------------------------------------------------------

    async fn token_only_to_the_api(&self) -> Verdict {
        if self.native && !self.installed_native {
            return skipped("a native module's calls carry no token");
        }
        // Late requests are the ones this check is about: give them a moment to arrive.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let issued = self.platform.issued_tokens();
        let async_keys: Vec<String> = self
            .declared
            .actions
            .iter()
            .filter(|a| a.is_async)
            .map(|a| format!("POST /actions/{}", a.key))
            .collect();
        let slug = self.platform.tenant_slug().to_owned();
        let api = format!("/{slug}/api/");
        let mut wrong = Vec::new();
        let mut seen = 0usize;
        for request in self.platform.requests() {
            let Some(token) = &request.token else {
                continue;
            };
            seen += 1;
            let Some(issue) = issued.iter().find(|issue| &issue.token == token) else {
                wrong.push("a request bore a token the kit never gave".to_owned());
                continue;
            };
            if !request.path.starts_with(&api) {
                wrong.push(format!(
                    "{} {} is not on the API",
                    request.method,
                    crate::report::CallRecord::new("GET", &request.path, 0, 0).path
                ));
                continue;
            }
            // A task's token lives until the task's outcome; any other until its call's answer.
            let lives_with_task = issue.label.starts_with("heartbeat ") || async_keys.contains(&issue.label);
            if lives_with_task {
                continue;
            }
            if let Some(answered) = issue.answered_at
                && request.at > answered
            {
                wrong.push(format!(
                    "a request with the token of '{}' arrived after its answer",
                    issue.label
                ));
            }
        }
        wrong.dedup();
        if wrong.is_empty() {
            (
                Outcome::Passed,
                format!("{seen} API requests with a token, each on the API within its call"),
            )
        } else {
            failed(wrong.join("; "))
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn answer_shapes() {
        assert_eq!(output_or_error(&json!({"output": {}})), Some(true));
        assert_eq!(output_or_error(&json!({"error": {"name": "Stub.Failed"}})), Some(false));
        assert_eq!(
            output_or_error(&json!({"error": {"name": "Stub.Failed", "cause": "x"}})),
            Some(false)
        );
        for bad in [
            json!({"output": 1}),
            json!({"output": {}, "extra": 1}),
            json!({"error": {"name": "States.TaskFailed"}}),
            json!({"error": {"name": "1bad"}}),
            json!({"error": {"name": "Ok", "other": 1}}),
            json!([]),
        ] {
            assert_eq!(output_or_error(&bad), None, "{bad}");
        }
    }
}
