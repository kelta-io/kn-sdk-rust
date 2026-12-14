//! The in-process platform stand-in (kn-dev spec p4/10 C26), behind the `testing` feature.
//!
//! [`TestPlatform`] plays the platform for a module's own tests and for the conformance kit
//! (`kn-conformance`, C27), which reuses it: it signs calls with a fresh key exactly as core does
//! ([`kn_jose::call::CallClaims::bind`]), serves the issuer's JWKS, and records every request the
//! module makes to the platform's API, answering it from an in-memory store (records by
//! collection, credentials, tasks, events and port answers the test sets).
//!
//! Enable the feature in `[dev-dependencies]` only. A build of `kn-module` with it outside tests
//! is not refused, but never ship one: it holds a signing key in memory and answers any call.
//!
//! A call is described by a [`SignedCall`] and signed when it is sent, so sending the same
//! [`SignedCall`] twice repeats its body and `Idempotency-Key` with a fresh `jti` and a fresh
//! token, as the platform's retry does. A [`Fault`] breaks one thing the module must check (C30's
//! `auth.*` list). A call goes to a [`Target`]: a [`axum::Router`] in process (no socket) or a
//! module's URL.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use bytes::{Bytes, BytesMut};
use futures::StreamExt;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use jiff::Timestamp;
use kn_config::Secret;
use kn_jose::call::{CALL_TYP, CallClaims, CallSubject, Caller, OutgoingCall, RouteClaim, request_url};
use kn_jose::jwk::{JWK_SET_MEDIA_TYPE, KeySet, PublicKey};
use kn_jose::jws::SigningKey;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::config::{Audience, ConfigError, ModuleConfig};

/// The largest answer [`TestPlatform::send`] reads (C27: 1 MiB).
pub const MAX_ANSWER_BYTES: usize = 1024 * 1024;

/// The deadline of one call [`TestPlatform::send`] makes (C27: 30 s).
pub const CALL_DEADLINE: Duration = Duration::from_secs(30);

/// The tenant slug of a fresh [`TestPlatform`]'s install (C26).
pub const DEFAULT_TENANT_SLUG: &str = "conformance";

/// The module id a notice names until [`TestPlatform::set_module`] (C26).
pub const DEFAULT_MODULE_ID: &str = "acme-example";

/// The version a notice names until [`TestPlatform::set_module`] (C26).
pub const DEFAULT_MODULE_VERSION: &str = "1.0.0";

/// The lifetime of an assertion the platform signs, unless a call overrides it.
pub const DEFAULT_LIFETIME_SECONDS: i64 = 30;

/// The path of the issuer's JWKS below the platform's address (spec p4/02 M3).
pub const JWKS_PATH: &str = "/api/modules/.well-known/jwks.json";

/// The path of the native JWKS route below the platform's address (spec p4/07 C18).
pub const INTERNAL_JWKS_PATH: &str = "/internal/modules/module-call-jwks";

/// The JSON:API media type the platform's API answers with.
const JSON_API: &str = "application/vnd.api+json";

/// The default page size of a list (`page[size]`).
const DEFAULT_PAGE_SIZE: usize = 20;

/// The largest request body the recording API reads.
const MAX_API_BODY_BYTES: usize = 8 * 1024 * 1024;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn now_seconds() -> i64 {
    Timestamp::now().as_second()
}

fn timestamp_in(duration: Duration) -> Timestamp {
    let seconds = i64::try_from(duration.as_secs()).unwrap_or(i64::MAX / 2);
    Timestamp::from_second(now_seconds().saturating_add(seconds)).unwrap_or(Timestamp::MAX)
}

/// One thing a call breaks, applied when it is signed (C30's `auth.*` checks). Each one makes a
/// module that checks M1–M14 answer `401`, except [`Fault::UnknownKey`] while the JWKS is down
/// (`503`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Fault {
    /// Nothing: a valid call (`auth.valid`).
    #[default]
    None,
    /// The body is changed after signing (`auth.tampered-body`, M10).
    TamperBody,
    /// The signed method is not the one sent (`auth.tampered-method`, M8).
    TamperMethod,
    /// The signed path is not the one sent (`auth.tampered-url`, M9).
    TamperUrl,
    /// A query member is added after signing (`auth.tampered-query`, M9).
    TamperQuery,
    /// `Content-Type` is changed after signing (`auth.tampered-content-type`, M10).
    TamperContentType,
    /// `Idempotency-Key` is changed (or added) after signing (`auth.tampered-idempotency-key`, M10).
    TamperIdempotencyKey,
    /// `Kn-Access-Token` is changed (or added) after signing (`auth.tampered-access-token`, M10).
    TamperAccessToken,
    /// `exp` is in the past, beyond the skew (`auth.expired`, M7).
    Expired,
    /// `iat` is in the future, beyond the skew (`auth.future-iat`, M7).
    FutureIat,
    /// `exp − iat` is over 60 s (`auth.long-lifetime`, M7).
    LongLifetime,
    /// `alg: none` with no signature (`auth.alg-none`, M2).
    AlgNone,
    /// `alg: HS256` (`auth.alg-hs256`, M2).
    AlgHs256,
    /// `typ: JWT` (`auth.typ`, M2).
    Typ,
    /// A `crit` header (`auth.crit`, M2).
    Crit,
    /// No `kid` header (`auth.no-kid`, M2).
    NoKid,
    /// `aud` names another module (`auth.other-audience`, M6).
    OtherAudience,
    /// `iss` names another platform (`auth.other-issuer`, M5).
    OtherIssuer,
    /// `kpv: 1` (`auth.kpv`, M11).
    Kpv,
    /// A route call without its `route` claim (`auth.route-claim-missing`, M14).
    RouteClaimMissing,
    /// A `route` claim on a call off `/routes` (`auth.route-claim-elsewhere`, M14).
    RouteClaimElsewhere,
    /// Signed with a key the JWKS does not list (`auth.jwks-down-unknown-kid`, M3).
    UnknownKey,
    /// `Kn-Principal-Token` is changed after signing (`route.principal-token-binding`, M10;
    /// kn-dev spec p5/01 C27).
    TamperPrincipalToken,
    /// `Kn-Principal-Token` sent without its `pth` (`route.principal-token-binding`, M10).
    PrincipalTokenWithoutPth,
    /// `pth` signed without its `Kn-Principal-Token` (`route.principal-token-binding`, M10).
    PthWithoutPrincipalToken,
}

/// Which `Kn-Access-Token` a call carries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
enum TokenChoice {
    /// None.
    #[default]
    None,
    /// A fresh one, issued when the call is signed ([`TestPlatform::issue_token`]).
    Fresh,
    /// This one.
    Given(String),
}

/// Who a call is for: an install and its tenant (C26).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Install {
    /// The install id (`sub`).
    pub install_id: Uuid,
    /// The tenant (`tenant_id`).
    pub tenant_id: Uuid,
    /// The tenant's slug (`tenant_slug`).
    pub tenant_slug: String,
}

impl Install {
    /// A fresh install of a fresh tenant slugged `tenant_slug`.
    pub fn fresh(tenant_slug: impl Into<String>) -> Self {
        Self {
            install_id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            tenant_slug: tenant_slug.into(),
        }
    }
}

/// One platform call, described (C26): signed by [`TestPlatform::prepare`] when it is sent, with
/// the claims core binds ([`CallClaims::bind`]) and then its [`Fault`].
#[derive(Clone, Debug)]
pub struct SignedCall {
    method: Method,
    path: String,
    query: Option<String>,
    body: Bytes,
    content_type: Option<String>,
    idempotency_key: Option<String>,
    token: TokenChoice,
    principal_token: TokenChoice,
    caller: Option<Caller>,
    route: Option<RouteClaim>,
    iat: Option<i64>,
    lifetime: i64,
    jti: Option<String>,
    fault: Fault,
    install: Option<Install>,
    platform_scope: bool,
    installed_native: bool,
    headers: Vec<(HeaderName, HeaderValue)>,
}

impl SignedCall {
    /// `method path` (below the module's base URL, starting with `/`), no body, no token.
    pub fn new(method: Method, path: impl Into<String>) -> Self {
        Self {
            method,
            path: path.into(),
            query: None,
            body: Bytes::new(),
            content_type: None,
            idempotency_key: None,
            token: TokenChoice::None,
            principal_token: TokenChoice::None,
            caller: None,
            route: None,
            iat: None,
            lifetime: DEFAULT_LIFETIME_SECONDS,
            jti: None,
            fault: Fault::None,
            install: None,
            platform_scope: false,
            installed_native: false,
            headers: Vec::new(),
        }
    }

    /// The raw query, without `?`, sent and signed byte for byte (M9).
    #[must_use]
    pub fn query(mut self, query: impl Into<String>) -> Self {
        self.query = Some(query.into());
        self
    }

    /// `value` as the body, `Content-Type: application/json`.
    #[must_use]
    pub fn json(self, value: &Value) -> Self {
        self.body(serde_json::to_vec(value).unwrap_or_default(), "application/json")
    }

    /// `bytes` as the body, with `content_type`.
    #[must_use]
    pub fn body(mut self, bytes: impl Into<Bytes>, content_type: impl Into<String>) -> Self {
        self.body = bytes.into();
        self.content_type = Some(content_type.into());
        self
    }

    /// `bytes` as the body with no `Content-Type` (a body cap test, a raw route).
    #[must_use]
    pub fn raw_body(mut self, bytes: impl Into<Bytes>) -> Self {
        self.body = bytes.into();
        self
    }

    /// `Idempotency-Key`.
    #[must_use]
    pub fn idempotency_key(mut self, key: impl Into<String>) -> Self {
        self.idempotency_key = Some(key.into());
        self
    }

    /// With a fresh `Kn-Access-Token` per send when `with`, else none.
    #[must_use]
    pub fn token(mut self, with: bool) -> Self {
        self.token = if with { TokenChoice::Fresh } else { TokenChoice::None };
        self
    }

    /// With a fresh `Kn-Principal-Token` per send when `with` (bound by `pth`, kn-dev spec p5/01
    /// C25): the install's principal token on an acting route that declares `principal`.
    #[must_use]
    pub fn principal_token(mut self, with: bool) -> Self {
        self.principal_token = if with { TokenChoice::Fresh } else { TokenChoice::None };
        self
    }

    /// This `Kn-Principal-Token` (bound by `pth`).
    #[must_use]
    pub fn principal_access_token(mut self, token: impl Into<String>) -> Self {
        self.principal_token = TokenChoice::Given(token.into());
        self
    }

    /// This `Kn-Access-Token` (bound by `ath`).
    #[must_use]
    pub fn access_token(mut self, token: impl Into<String>) -> Self {
        self.token = TokenChoice::Given(token.into());
        self
    }

    /// The `caller` claim.
    #[must_use]
    pub fn caller(mut self, caller: Caller) -> Self {
        self.caller = Some(caller);
        self
    }

    /// The `route` claim (a route call, M14).
    #[must_use]
    pub fn route(mut self, route: RouteClaim) -> Self {
        self.route = Some(route);
        self
    }

    /// `iat` (Unix seconds) instead of the time of signing.
    #[must_use]
    pub fn iat(mut self, iat: i64) -> Self {
        self.iat = Some(iat);
        self
    }

    /// `exp − iat`.
    #[must_use]
    pub fn lifetime(mut self, seconds: i64) -> Self {
        self.lifetime = seconds;
        self
    }

    /// This `jti` instead of a fresh UUID per send (`auth.replayed-jti`).
    #[must_use]
    pub fn jti(mut self, jti: impl Into<String>) -> Self {
        self.jti = Some(jti.into());
        self
    }

    /// The fault applied when the call is signed.
    #[must_use]
    pub fn fault(mut self, fault: Fault) -> Self {
        self.fault = fault;
        self
    }

    /// For `install` instead of the platform's own (`auth.unknown-install`).
    #[must_use]
    pub fn install(mut self, install: Install) -> Self {
        self.install = Some(install);
        self
    }

    /// The platform-scope credential test of a native module ([`CallClaims::bind_platform`]).
    #[must_use]
    pub fn platform_scope(mut self) -> Self {
        self.platform_scope = true;
        self
    }

    /// On a native platform ([`TestPlatform::start_native`]): an installed native version's call
    /// (kn-dev spec p5/14 C2, C3), whose `sub` is the install id instead of the module id. Give it
    /// a token ([`SignedCall::token`], [`SignedCall::access_token`]), as core does; without one a
    /// native module refuses it (M10). No effect on an `http` platform, whose `sub` is always the
    /// install id.
    #[must_use]
    pub fn installed_native(mut self) -> Self {
        self.installed_native = true;
        self
    }

    /// One more header, unsigned (`traceparent`, a route's own headers, a socket's upgrade).
    #[must_use]
    pub fn header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.push((name, value));
        self
    }

    /// The method.
    pub fn method(&self) -> &Method {
        &self.method
    }

    /// The path below the base URL.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The body.
    pub fn body_bytes(&self) -> &Bytes {
        &self.body
    }

    /// `Idempotency-Key`.
    pub fn key(&self) -> Option<&str> {
        self.idempotency_key.as_deref()
    }
}

/// A signed call, ready to send (C26): the request as the module receives it, and the claims it
/// was signed with.
#[derive(Debug)]
pub struct Prepared {
    /// The method sent.
    pub method: Method,
    /// The path sent, below the base URL.
    pub path: String,
    /// The query sent, without `?`.
    pub query: Option<String>,
    /// The headers sent: `Authorization`, the bound headers and the call's own.
    pub headers: HeaderMap,
    /// The body sent.
    pub body: Bytes,
    /// The claims signed (before a header fault).
    pub claims: CallClaims,
    /// The `Kn-Access-Token` sent, if any.
    pub token: Option<String>,
    /// The `Kn-Principal-Token` issued for the call, if any (kn-dev spec p5/01 C25).
    pub principal_token: Option<String>,
}

impl Prepared {
    /// `path?query`, as sent.
    pub fn path_and_query(&self) -> String {
        match &self.query {
            Some(query) => format!("{}?{query}", self.path),
            None => self.path.clone(),
        }
    }

    /// The request for a router mounted at the base URL's path (C9).
    pub fn request(&self) -> http::Request<Body> {
        let mut request = http::Request::new(Body::from(self.body.clone()));
        *request.method_mut() = self.method.clone();
        *request.uri_mut() = self.path_and_query().parse().unwrap_or_default();
        *request.headers_mut() = self.headers.clone();
        request
    }
}

/// Where calls go (C26, C27).
#[derive(Clone, Debug)]
pub enum Target {
    /// A module router, called in process: no socket.
    Router(Router),
    /// A module at this URL (its base path's root, C9), over HTTP: the kit's target.
    Http(String),
}

impl From<Router> for Target {
    fn from(router: Router) -> Self {
        Self::Router(router)
    }
}

impl From<&Router> for Target {
    fn from(router: &Router) -> Self {
        Self::Router(router.clone())
    }
}

impl From<&Target> for Target {
    fn from(target: &Target) -> Self {
        target.clone()
    }
}

/// A module's answer to one call (C26).
#[derive(Clone, Debug)]
pub struct Answer {
    /// The status.
    pub status: StatusCode,
    /// The headers.
    pub headers: HeaderMap,
    /// The body, at most [`MAX_ANSWER_BYTES`].
    pub body: Bytes,
}

impl Answer {
    /// The body as JSON, if it is.
    pub fn json(&self) -> Option<Value> {
        serde_json::from_slice(&self.body).ok()
    }

    /// The `Content-Type`.
    pub fn content_type(&self) -> Option<&str> {
        self.headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
    }
}

/// Why [`TestPlatform::start_on`] cannot start: the kit's own text, never a value.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the platform does not start: {0}")]
pub struct StartError(pub String);

/// Why a call got no answer (C27).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SendError {
    /// No answer within [`CALL_DEADLINE`].
    #[error("no answer within {} s", CALL_DEADLINE.as_secs())]
    Timeout,
    /// The answer is over [`MAX_ANSWER_BYTES`].
    #[error("the answer is over {MAX_ANSWER_BYTES} bytes")]
    TooLarge,
    /// The call could not be signed or sent.
    #[error("the call failed: {0}")]
    Failed(String),
}

/// How a test call is built (C26): each kind's defaults, overridden here.
#[derive(Clone, Debug, Default)]
pub struct CallOptions {
    /// The call's `settings`: in the body of an action, a job and a delivery, and in a route
    /// call's signed claim (`route.settings`; an empty object sends no member).
    pub settings: Map<String, Value>,
    /// `Idempotency-Key` instead of the kind's default (the call id, run id, delivery id).
    pub idempotency_key: Option<String>,
    /// Whether the call carries a fresh token; `None` for the kind's default.
    pub token: Option<bool>,
    /// `timeoutMs` instead of the kind's default.
    pub timeout_ms: Option<u64>,
    /// The `caller` claim.
    pub caller: Option<Caller>,
    /// An action's `task`, expiring this far ahead (an `async` action, spec p4/04 C10).
    pub task: Option<Duration>,
    /// The fault applied at signing.
    pub fault: Fault,
    /// Another install than the platform's.
    pub install: Option<Install>,
    /// A port call's `version` (default 1).
    pub port_version: Option<i64>,
    /// A route call's client address: makes it a `public` route's call.
    pub route_client: Option<String>,
    /// A route call's `route.ui` (kn-dev spec p4/12 C33) instead of the default,
    /// `{api base}/{tenant slug}`.
    pub route_ui: Option<String>,
    /// `true`: a route call's claim has no `ui` (a platform older than spec p4/12).
    pub omit_route_ui: bool,
    /// `true`: a route call's claim says `actsFor: "caller"` (kn-dev spec p5/01 C10), and its
    /// token stands for the caller's delegated token.
    pub acts_for: bool,
    /// `true`: a route call also carries a fresh `Kn-Principal-Token` bound by `pth`, the
    /// install's principal token on an acting route that declares `principal` (kn-dev spec p5/01
    /// C25, C27).
    pub principal_token: bool,
    /// A route call's `route.deadline` (kn-dev spec p5/14 C18): the absolute deadline in Unix
    /// epoch milliseconds. `None` sends no member.
    pub route_deadline: Option<i64>,
    /// On a native platform: an installed native version's call (kn-dev spec p5/14 C2, C3,
    /// [`SignedCall::installed_native`]), `sub` the install id and carrying a fresh token by the
    /// kind's default, as an `http` install's call does. Without it a native platform's call is
    /// the module's own: `sub` the module id and never a token.
    pub installed_native: bool,
    /// An action call is a direct call (kn-dev spec p5/16 C2): `direct: true`, `runId`, `flowId`
    /// and `step` `null`, `visitId` the `callId`.
    pub direct: bool,
    /// An action call's `record` (`{type, id}`): `(collection, id)`. `None` sends `null`.
    pub record: Option<(String, String)>,
    /// More headers, unsigned.
    pub headers: Vec<(HeaderName, HeaderValue)>,
}

/// One request the module made to the platform's API (C26), as received.
#[derive(Clone, Debug)]
pub struct ApiRequest {
    /// The method.
    pub method: Method,
    /// The path below the API base, `/{slug}/api/…`.
    pub path: String,
    /// The query, without `?`.
    pub query: Option<String>,
    /// The bearer token it carried. A test platform's token, kept in plain text.
    pub token: Option<String>,
    /// The body.
    pub body: Bytes,
    /// When it arrived.
    pub at: Timestamp,
}

impl ApiRequest {
    /// The body as JSON, if it is.
    pub fn json(&self) -> Option<Value> {
        serde_json::from_slice(&self.body).ok()
    }

    /// `true` for a request that writes (`POST`, `PATCH`, `PUT`, `DELETE`).
    pub fn is_write(&self) -> bool {
        matches!(self.method, Method::POST | Method::PATCH | Method::PUT | Method::DELETE)
    }
}

/// A token the platform handed out (C26), with the call or heartbeat it went with.
#[derive(Clone, Debug)]
pub struct IssuedToken {
    /// The token. A test platform's token, kept in plain text.
    pub token: String,
    /// What it went with: `METHOD path` of a call, `heartbeat <task>` of a heartbeat.
    pub label: String,
    /// When it was issued.
    pub issued_at: Timestamp,
    /// When the call it went with was answered.
    pub answered_at: Option<Timestamp>,
}

/// One call the platform sent (C26).
#[derive(Clone, Debug)]
pub struct SentCall {
    /// The method sent.
    pub method: Method,
    /// `path?query` sent.
    pub path: String,
    /// The token it carried.
    pub token: Option<String>,
    /// When it was sent.
    pub at: Timestamp,
    /// The answer's status, when there was one.
    pub status: Option<StatusCode>,
}

/// A task's outcome, as the module reported it (`PATCH /api/module-tasks/{id}`).
#[derive(Clone, Debug)]
pub struct TaskOutcome {
    /// `SUCCEEDED` or `FAILED`.
    pub status: String,
    /// The output of a `SUCCEEDED` task.
    pub output: Option<Value>,
    /// The error of a `FAILED` task.
    pub error: Option<Value>,
    /// When it arrived.
    pub at: Timestamp,
}

#[derive(Clone, Debug)]
struct Task {
    expires_at: Timestamp,
    outcome: Option<TaskOutcome>,
    heartbeats: usize,
}

/// What `POST /api/port-calls` answers for one port operation (C26).
#[derive(Clone, Debug)]
pub enum PortAnswer {
    /// `outcome: output`.
    Output(Map<String, Value>),
    /// `outcome: error`.
    Error {
        /// The error's name.
        name: String,
        /// Its cause.
        cause: Option<String>,
    },
    /// An error answer: `status` with one error of `code`.
    Refused {
        /// The status.
        status: StatusCode,
        /// The error's code.
        code: String,
    },
}

#[derive(Clone, Debug)]
struct Credential {
    credential_type: String,
    properties: Value,
    secret: Value,
}

#[derive(Default)]
struct Store {
    requests: Vec<ApiRequest>,
    issued: Vec<IssuedToken>,
    sent: Vec<SentCall>,
    collections: BTreeMap<String, Vec<Value>>,
    unique: BTreeSet<(String, String)>,
    credentials: BTreeMap<String, Credential>,
    port_answers: BTreeMap<(String, String), PortAnswer>,
    port_calls: Vec<Value>,
    events: Vec<Value>,
    tasks: BTreeMap<Uuid, Task>,
    /// Module quotas (kn-dev spec p6/08 C16): key → (limit, used); an undeclared key is `404`.
    quotas: BTreeMap<String, (Option<i64>, i64)>,
}

struct Keys {
    current: Arc<SigningKey>,
    published: Vec<PublicKey>,
}

struct Shared {
    /// The API base: `{origin}{prefix}` (`http://127.0.0.1:<port>`, or the kit's issuer less
    /// `/api/modules`).
    origin: String,
    /// The API base's path, `""` or `/<segments>`: stripped from every request's path.
    prefix: String,
    last_jwks_fetch: Mutex<Option<Timestamp>>,
    keys: Mutex<Keys>,
    jwks_document: Mutex<Option<Value>>,
    jwks_fetches: AtomicUsize,
    jwks_down: AtomicBool,
    internal_token: Secret<String>,
    token_lifetime: Mutex<Duration>,
    store: Mutex<Store>,
}

/// The in-process platform (kn-dev spec p4/10 C26): a signer, a JWKS and a recording API on
/// `127.0.0.1:<port>`, for one module and one install.
pub struct TestPlatform {
    shared: Arc<Shared>,
    issuer: String,
    audience: Audience,
    install: Install,
    module: Mutex<(String, String)>,
    sequence: AtomicI64,
    http: reqwest::Client,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for TestPlatform {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl std::fmt::Debug for TestPlatform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestPlatform")
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .finish_non_exhaustive()
    }
}

impl TestPlatform {
    /// A platform for the `http` module at `module_base_url` (normalized as C9 says), serving on
    /// `127.0.0.1:0`, with one fresh install of the tenant [`DEFAULT_TENANT_SLUG`].
    ///
    /// # Panics
    /// The base URL does not normalize, a key cannot be generated, or the listener does not
    /// bind: a test that cannot start.
    #[allow(clippy::expect_used)]
    pub async fn start(module_base_url: &str) -> Self {
        let base = kn_jose::call::normalize_base_url(module_base_url).expect("the module base URL normalizes (C9)");
        Self::start_for(Audience::Base(base)).await
    }

    /// A platform for the native module `module_id` (spec p4/07 C15): calls signed for
    /// `kn-native://<id>`, with `sub` the module id and never a token, except an installed native
    /// version's call ([`SignedCall::installed_native`], [`CallOptions::installed_native`], kn-dev
    /// spec p5/14 C3): `sub` the install id, with a token.
    ///
    /// # Panics
    /// As [`TestPlatform::start`].
    #[allow(clippy::expect_used)]
    pub async fn start_native(module_id: &str) -> Self {
        assert!(kn_jose::call::is_module_id(module_id), "a module id");
        Self::start_for(Audience::Native(module_id.to_owned())).await
    }

    #[allow(clippy::expect_used)]
    async fn start_for(audience: Audience) -> Self {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("the test platform binds 127.0.0.1:0");
        let address = listener.local_addr().expect("a bound address");
        Self::start_on(
            listener,
            &format!("http://{address}/api/modules"),
            audience,
            Install::fresh(DEFAULT_TENANT_SLUG),
            None,
        )
        .expect("the test platform starts")
    }

    /// A platform serving on `listener` for the issuer `issuer`, which must end with
    /// `/api/modules` (the conformance kit's `--listen` and `--issuer`, C27): the issuer's host
    /// may differ from the listener's address (`http://kit:9000/api/modules` on `0.0.0.0:9000`).
    /// The API base is the issuer less `/api/modules`, and its path, if any, is stripped from
    /// every request. Calls name `install`; the native JWKS route requires `internal_token`, a
    /// fresh one when `None`. Must run inside a Tokio runtime.
    ///
    /// # Errors
    /// The issuer is not an `http(s)` URL ending with `/api/modules`, or a key cannot be
    /// generated.
    pub fn start_on(
        listener: tokio::net::TcpListener,
        issuer: &str,
        audience: Audience,
        install: Install,
        internal_token: Option<Secret<String>>,
    ) -> Result<Self, StartError> {
        let url = url::Url::parse(issuer).map_err(|_| StartError("the issuer is not a URL".to_owned()))?;
        let path = url.path().trim_end_matches('/');
        let Some(prefix) = path.strip_suffix("/api/modules") else {
            return Err(StartError(
                "the issuer's path does not end with /api/modules".to_owned(),
            ));
        };
        if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() || url.query().is_some() {
            return Err(StartError(
                "the issuer is not an http(s) URL without a query".to_owned(),
            ));
        }
        let origin = url.origin().ascii_serialization();
        let (key, _) = SigningKey::generate().map_err(|_| StartError("no signing key".to_owned()))?;
        let shared = Arc::new(Shared {
            origin: format!("{origin}{prefix}"),
            prefix: prefix.to_owned(),
            last_jwks_fetch: Mutex::new(None),
            keys: Mutex::new(Keys {
                published: vec![key.public_key().clone()],
                current: Arc::new(key),
            }),
            jwks_document: Mutex::new(None),
            jwks_fetches: AtomicUsize::new(0),
            jwks_down: AtomicBool::new(false),
            internal_token: internal_token
                .unwrap_or_else(|| Secret::new(format!("kn-test-internal.{}", Uuid::new_v4().simple()))),
            token_lifetime: Mutex::new(Duration::from_secs(300)),
            store: Mutex::new(Store::default()),
        });
        let app = {
            let shared = shared.clone();
            Router::new().fallback(move |request: Request| {
                let shared = shared.clone();
                async move { serve(&shared, request).await }
            })
        };
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(CALL_DEADLINE)
            .build()
            .map_err(|_| StartError("no HTTP client".to_owned()))?;
        Ok(Self {
            issuer: format!("{}/api/modules", shared.origin),
            shared,
            audience,
            install,
            module: Mutex::new((DEFAULT_MODULE_ID.to_owned(), DEFAULT_MODULE_VERSION.to_owned())),
            sequence: AtomicI64::new(0),
            http,
            server,
        })
    }

    /// `http://127.0.0.1:<port>/api/modules` (or [`TestPlatform::start_on`]'s issuer): the issuer
    /// the module trusts.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// `http://127.0.0.1:<port>` (or the issuer less `/api/modules`): the API base
    /// (`{api_base}/{slug}/api/…`).
    pub fn api_base(&self) -> String {
        self.shared.origin.clone()
    }

    /// The issuer's JWKS URL.
    pub fn jwks_url(&self) -> String {
        format!("{}{JWKS_PATH}", self.api_base())
    }

    /// The native JWKS route's URL (behind [`TestPlatform::internal_token`]).
    pub fn internal_jwks_url(&self) -> String {
        format!("{}{INTERNAL_JWKS_PATH}", self.api_base())
    }

    /// The internal token the native JWKS route requires.
    pub fn internal_token(&self) -> &Secret<String> {
        &self.shared.internal_token
    }

    /// The audience calls are signed for: the module's base URL or native base.
    pub fn audience(&self) -> &Audience {
        &self.audience
    }

    /// The platform's install.
    pub fn install_identity(&self) -> &Install {
        &self.install
    }

    /// The install id.
    pub fn install_id(&self) -> Uuid {
        self.install.install_id
    }

    /// The install's tenant.
    pub fn tenant_id(&self) -> Uuid {
        self.install.tenant_id
    }

    /// The install's tenant slug.
    pub fn tenant_slug(&self) -> &str {
        &self.install.tenant_slug
    }

    /// The module id and version the notices name.
    pub fn set_module(&self, module_id: impl Into<String>, version: impl Into<String>) {
        *lock(&self.module) = (module_id.into(), version.into());
    }

    /// The configuration of the module under test (C4): this issuer, `Audience::Base` of the
    /// module's base URL, every other value its default. The issuer is `http`, so the derived
    /// `api_base` is too.
    pub fn module_config(&self) -> ModuleConfig {
        ModuleConfig::new(self.issuer.clone(), self.audience.clone())
    }

    /// The configuration of the native module `module_id` (C4, spec p4/07 C18), read as
    /// `ModuleConfig::from_vars` reads it: the internal JWKS route and the internal token, which
    /// this writes to `token_file` (mode `0600` on Unix).
    ///
    /// # Errors
    /// The token file cannot be written, or the values are refused.
    pub fn native_config(&self, module_id: &str, token_file: &Path) -> Result<ModuleConfig, ConfigError> {
        use crate::config::{ISSUER_VAR, JWKS_TOKEN_FILE_VAR, JWKS_URL_VAR, NATIVE_ID_VAR};
        write_private(token_file, self.shared.internal_token.expose()).map_err(|_| ConfigError {
            variable: JWKS_TOKEN_FILE_VAR.to_owned(),
            reason: "cannot be written".to_owned(),
        })?;
        ModuleConfig::from_vars([
            (ISSUER_VAR.to_owned(), self.issuer.clone()),
            (NATIVE_ID_VAR.to_owned(), module_id.to_owned()),
            (JWKS_URL_VAR.to_owned(), self.internal_jwks_url()),
            (JWKS_TOKEN_FILE_VAR.to_owned(), token_file.display().to_string()),
        ])
    }

    // ---- keys -------------------------------------------------------------------------------

    /// The current signing key's `kid`.
    pub fn kid(&self) -> String {
        lock(&self.shared.keys).current.kid().to_owned()
    }

    /// Publishes a new key and signs with it from now on (`auth.unknown-kid-refetches`). The
    /// old keys stay published. Returns the new `kid`.
    ///
    /// # Panics
    /// A key cannot be generated.
    #[allow(clippy::expect_used)]
    pub fn rotate_key(&self) -> String {
        let (key, _) = SigningKey::generate().expect("a fresh key");
        let kid = key.kid().to_owned();
        let mut keys = lock(&self.shared.keys);
        keys.published.insert(0, key.public_key().clone());
        keys.current = Arc::new(key);
        kid
    }

    /// Serves `document` as the JWKS instead of the platform's keys (a fixed vector's set);
    /// `None` serves the keys again.
    pub fn set_jwks_document(&self, document: Option<Value>) {
        *lock(&self.shared.jwks_document) = document;
    }

    /// Answers every JWKS fetch `500` while `down` (`auth.jwks-down-unknown-kid`).
    pub fn set_jwks_down(&self, down: bool) {
        self.shared.jwks_down.store(down, Ordering::SeqCst);
    }

    /// When the last JWKS fetch arrived, on either route (`auth.jwks-down-unknown-kid` waits
    /// 10 s after it, C30).
    pub fn last_jwks_fetch(&self) -> Option<Timestamp> {
        *lock(&self.shared.last_jwks_fetch)
    }

    /// How many JWKS fetches arrived, on both routes.
    pub fn jwks_fetches(&self) -> usize {
        self.shared.jwks_fetches.load(Ordering::SeqCst)
    }

    // ---- tokens -----------------------------------------------------------------------------

    /// A new distinct token the platform's API accepts, recorded with `label`.
    pub fn issue_token(&self, label: impl Into<String>) -> String {
        issue(&self.shared, label.into())
    }

    /// Every token handed out, in order.
    pub fn issued_tokens(&self) -> Vec<IssuedToken> {
        lock(&self.shared.store).issued.clone()
    }

    /// The lifetime a heartbeat's token is given (`accessTokenExpiresAt`, default 300 s).
    pub fn set_token_lifetime(&self, lifetime: Duration) {
        *lock(&self.shared.token_lifetime) = lifetime;
    }

    // ---- the recording API ------------------------------------------------------------------

    /// Every request the module made to the platform's API, in order.
    pub fn requests(&self) -> Vec<ApiRequest> {
        lock(&self.shared.store).requests.clone()
    }

    /// The writes among [`TestPlatform::requests`].
    pub fn writes(&self) -> Vec<ApiRequest> {
        self.requests().into_iter().filter(ApiRequest::is_write).collect()
    }

    /// Every call the platform sent, in order.
    pub fn sent(&self) -> Vec<SentCall> {
        lock(&self.shared.store).sent.clone()
    }

    /// Stores `resource` (`{id, attributes, …}`) in `collection`, replacing one with its id. A
    /// resource with neither `meta.etag` nor `attributes.updatedAt` gets a fresh `meta.etag`.
    pub fn put_record(&self, collection: &str, mut resource: Value) {
        if resource.get("id").is_none() {
            resource["id"] = Value::String(Uuid::new_v4().to_string());
        }
        resource["type"] = Value::String(collection.to_owned());
        if resource.pointer("/meta/etag").is_none() && resource.pointer("/attributes/updatedAt").is_none() {
            stamp(&mut resource);
        }
        let mut store = lock(&self.shared.store);
        let records = store.collections.entry(collection.to_owned()).or_default();
        let id = resource["id"].clone();
        records.retain(|record| record["id"] != id);
        records.push(resource);
    }

    /// Declares `field` of `collection` unique: a create or an update that would give two
    /// records one value of it answers `409 UNIQUE_VIOLATION`, as the platform does for a unique
    /// field (spec p2/05). `field` is an attribute or a to-one relationship (compared by its
    /// `data.id`); a record without a value never collides.
    pub fn set_unique(&self, collection: &str, field: &str) {
        lock(&self.shared.store)
            .unique
            .insert((collection.to_owned(), field.to_owned()));
    }

    /// The resource objects of `collection`, in order.
    pub fn records(&self, collection: &str) -> Vec<Value> {
        lock(&self.shared.store)
            .collections
            .get(collection)
            .cloned()
            .unwrap_or_default()
    }

    /// The credential `key` that `POST /api/module-credential-reads` answers with.
    pub fn set_credential(&self, key: &str, credential_type: &str, properties: Value, secret: Value) {
        lock(&self.shared.store).credentials.insert(
            key.to_owned(),
            Credential {
                credential_type: credential_type.to_owned(),
                properties,
                secret,
            },
        );
    }

    /// What `POST /api/port-calls` answers for `port`/`op`; `op` `"*"` answers every operation of
    /// `port` that has no answer of its own.
    pub fn set_port_answer(&self, port: &str, op: &str, answer: PortAnswer) {
        lock(&self.shared.store)
            .port_answers
            .insert((port.to_owned(), op.to_owned()), answer);
    }

    /// The `attributes` of every port call the module made.
    pub fn port_calls(&self) -> Vec<Value> {
        lock(&self.shared.store).port_calls.clone()
    }

    /// Declares the module quota `key` with `limit` (`None`: no limit) and `used` so far this
    /// period: `POST /api/module-quota-consumptions` consumes it as the platform does (kn-dev spec
    /// p6/08 C16), all or nothing, `409 QUOTA_EXCEEDED` with `meta.limit` and `meta.used` past it.
    pub fn set_quota(&self, key: &str, limit: Option<i64>, used: i64) {
        lock(&self.shared.store).quotas.insert(key.to_owned(), (limit, used));
    }

    /// The usage of the module quota `key` this period, when declared.
    pub fn quota_used(&self, key: &str) -> Option<i64> {
        lock(&self.shared.store).quotas.get(key).map(|(_, used)| *used)
    }

    /// Every distinct event the module published (`data` of `POST /api/module-events`).
    pub fn events(&self) -> Vec<Value> {
        lock(&self.shared.store).events.clone()
    }

    /// A task the module may heartbeat and complete, expiring at `expires_at`.
    pub fn add_task(&self, id: Uuid, expires_at: Timestamp) {
        lock(&self.shared.store).tasks.insert(
            id,
            Task {
                expires_at,
                outcome: None,
                heartbeats: 0,
            },
        );
    }

    /// The outcome the module reported for task `id`.
    pub fn task_outcome(&self, id: Uuid) -> Option<TaskOutcome> {
        lock(&self.shared.store)
            .tasks
            .get(&id)
            .and_then(|task| task.outcome.clone())
    }

    /// How many heartbeats task `id` received.
    pub fn task_heartbeats(&self, id: Uuid) -> usize {
        lock(&self.shared.store)
            .tasks
            .get(&id)
            .map_or(0, |task| task.heartbeats)
    }

    // ---- signing and sending ----------------------------------------------------------------

    /// Signs `call` now, as core does (C26): [`CallClaims::bind`] (or `bind_platform`), then its
    /// fault.
    ///
    /// # Errors
    /// A platform-scope call that is not a native credential test, or a key that cannot sign.
    pub fn prepare(&self, call: &SignedCall) -> Result<Prepared, SendError> {
        let now = now_seconds();
        let (mut iat, mut lifetime) = (call.iat.unwrap_or(now), call.lifetime);
        match call.fault {
            Fault::Expired => (iat, lifetime) = (now - 120, 30),
            Fault::FutureIat => iat = now + 120,
            Fault::LongLifetime => lifetime = 120,
            _ => {}
        }
        let token = match &call.token {
            TokenChoice::None => None,
            TokenChoice::Fresh => Some(self.issue_token(format!("{} {}", call.method, call.path))),
            TokenChoice::Given(token) => Some(token.clone()),
        };
        let principal_token = match &call.principal_token {
            TokenChoice::None => None,
            TokenChoice::Fresh => Some(self.issue_token(format!("principal {} {}", call.method, call.path))),
            TokenChoice::Given(token) => Some(token.clone()),
        };
        let base = self.audience.base();
        let jti = call.jti.clone().unwrap_or_else(|| Uuid::new_v4().to_string());
        let outgoing = OutgoingCall {
            method: call.method.as_str(),
            base_url: &base,
            path: &call.path,
            query: call.query.as_deref(),
            body: &call.body,
            content_type: call.content_type.as_deref(),
            idempotency_key: call.idempotency_key.as_deref(),
            access_token: token.as_deref(),
            principal_token: principal_token.as_deref(),
        };
        let mut claims = if call.platform_scope {
            CallClaims::bind_platform(&self.issuer, &outgoing, iat, lifetime, jti)
                .map_err(|error| SendError::Failed(error.to_string()))?
        } else {
            let install = call.install.as_ref().unwrap_or(&self.install);
            let install_id = install.install_id.to_string();
            let tenant_id = install.tenant_id.to_string();
            let sub = match &self.audience {
                Audience::Native(module_id) if !call.installed_native => module_id.as_str(),
                _ => install_id.as_str(),
            };
            let subject = CallSubject {
                issuer: &self.issuer,
                install_id: sub,
                tenant_id: &tenant_id,
                tenant_slug: &install.tenant_slug,
                caller: call.caller.clone(),
                route: call.route.clone(),
            };
            CallClaims::bind(subject, &outgoing, iat, lifetime, jti)
        };
        match call.fault {
            Fault::OtherAudience => claims.aud = "https://other-module.example".to_owned(),
            Fault::OtherIssuer => claims.iss = "https://other-platform.example/api/modules".to_owned(),
            Fault::Kpv => claims.kpv = 1,
            Fault::RouteClaimMissing => claims.route = None,
            Fault::PrincipalTokenWithoutPth => claims.pth = None,
            Fault::RouteClaimElsewhere if claims.route.is_none() => {
                claims.route = Some(RouteClaim {
                    key: "elsewhere".to_owned(),
                    url: format!("{}/{}/modules/elsewhere", self.api_base(), self.install.tenant_slug),
                    client: None,
                    ui: None,
                    settings: None,
                    acts_for: None,
                    deadline: None,
                });
            }
            Fault::TamperMethod => {
                claims.htm = if call.method == Method::PATCH { "PUT" } else { "PATCH" }.to_owned();
            }
            Fault::TamperUrl => {
                claims.htu = request_url(&base, &format!("{}-tampered", call.path), call.query.as_deref());
            }
            _ => {}
        }
        let assertion = self.sign(&claims, call.fault)?;

        let mut body = call.body.clone();
        let mut query = call.query.clone();
        let mut content_type = call.content_type.clone();
        let mut idempotency_key = call.idempotency_key.clone();
        let mut sent_token = token.clone();
        let mut sent_principal = principal_token.clone();
        match call.fault {
            Fault::TamperBody => {
                let mut bytes = BytesMut::from(&body[..]);
                bytes.extend_from_slice(b" ");
                body = bytes.freeze();
            }
            Fault::TamperQuery => {
                query = Some(match query {
                    Some(query) if !query.is_empty() => format!("{query}&tampered=1"),
                    _ => "tampered=1".to_owned(),
                });
            }
            Fault::TamperContentType => content_type = Some("text/plain".to_owned()),
            Fault::TamperIdempotencyKey => {
                idempotency_key = Some(format!("{}-tampered", idempotency_key.unwrap_or_default()));
            }
            Fault::TamperAccessToken => {
                sent_token = Some(format!("{}-tampered", sent_token.unwrap_or_default()));
            }
            Fault::TamperPrincipalToken => {
                sent_principal = Some(format!("{}-tampered", sent_principal.unwrap_or_default()));
            }
            Fault::PthWithoutPrincipalToken => sent_principal = None,
            _ => {}
        }
        let mut headers = HeaderMap::new();
        let value =
            |text: &str| HeaderValue::from_str(text).map_err(|_| SendError::Failed("not a header value".to_owned()));
        headers.insert(header::AUTHORIZATION, value(&format!("Bearer {assertion}"))?);
        if let Some(content_type) = &content_type {
            headers.insert(header::CONTENT_TYPE, value(content_type)?);
        }
        if let Some(key) = &idempotency_key {
            headers.insert(crate::router::IDEMPOTENCY_KEY, value(key)?);
        }
        if let Some(token) = &sent_token {
            headers.insert(crate::router::ACCESS_TOKEN, value(token)?);
        }
        if let Some(token) = &sent_principal {
            headers.insert(crate::router::PRINCIPAL_TOKEN, value(token)?);
        }
        for (name, value) in &call.headers {
            headers.append(name.clone(), value.clone());
        }
        Ok(Prepared {
            method: call.method.clone(),
            path: call.path.clone(),
            query,
            headers,
            body,
            claims,
            token,
            principal_token,
        })
    }

    /// The compact JWS of `claims`, broken by `fault` when it is a header or key fault.
    fn sign(&self, claims: &CallClaims, fault: Fault) -> Result<String, SendError> {
        let failed = |error: kn_jose::jws::KeyError| SendError::Failed(error.to_string());
        let key = lock(&self.shared.keys).current.clone();
        let mut header = json!({"alg": kn_jose::jws::ES256, "kid": key.kid(), "typ": CALL_TYP});
        match fault {
            Fault::UnknownKey => {
                let (other, _) = SigningKey::generate().map_err(failed)?;
                return claims.sign(&other).map_err(failed);
            }
            Fault::AlgNone => header["alg"] = json!("none"),
            Fault::AlgHs256 => header["alg"] = json!("HS256"),
            Fault::Typ => header["typ"] = json!("JWT"),
            Fault::Crit => header["crit"] = json!(["exp"]),
            Fault::NoKid => {
                if let Some(object) = header.as_object_mut() {
                    object.remove("kid");
                }
            }
            _ => return claims.sign(&key).map_err(failed),
        }
        let header = serde_json::to_vec(&header).map_err(|error| SendError::Failed(error.to_string()))?;
        let claims = serde_json::to_vec(claims).map_err(|error| SendError::Failed(error.to_string()))?;
        let input = format!("{}.{}", kn_jose::b64url(header), kn_jose::b64url(claims));
        let signature = match fault {
            Fault::AlgNone => Vec::new(),
            Fault::AlgHs256 => kn_jose::sha256_b64url(input.as_bytes()).into_bytes(),
            _ => key.sign_bytes(input.as_bytes()).map_err(failed)?,
        };
        Ok(format!("{input}.{}", kn_jose::b64url(signature)))
    }

    /// Signs `call` and sends it to `target`: the answer, at most [`MAX_ANSWER_BYTES`], within
    /// [`CALL_DEADLINE`], with no redirect followed.
    ///
    /// # Errors
    /// [`SendError`].
    pub async fn send(&self, target: impl Into<Target>, call: &SignedCall) -> Result<Answer, SendError> {
        let prepared = self.prepare(call)?;
        self.send_prepared(target, &prepared).await
    }

    /// Sends a call [`TestPlatform::prepare`] signed.
    ///
    /// # Errors
    /// [`SendError`].
    pub async fn send_prepared(&self, target: impl Into<Target>, prepared: &Prepared) -> Result<Answer, SendError> {
        let at = Timestamp::now();
        let answer = match target.into() {
            Target::Router(router) => send_router(router, prepared).await,
            Target::Http(base) => self.send_http(&base, prepared).await,
        };
        let answered = Timestamp::now();
        let mut store = lock(&self.shared.store);
        store.sent.push(SentCall {
            method: prepared.method.clone(),
            path: prepared.path_and_query(),
            token: prepared.token.clone(),
            at,
            status: answer.as_ref().ok().map(|answer| answer.status),
        });
        if let Some(token) = &prepared.token
            && let Some(issued) = store.issued.iter_mut().find(|issued| &issued.token == token)
        {
            issued.answered_at = Some(answered);
        }
        answer
    }

    /// Records a call the caller sent itself (a stream, a socket handshake) as
    /// [`TestPlatform::send_prepared`] records its own: the sent call, and its token's answer time.
    pub fn answered(&self, prepared: &Prepared, status: Option<StatusCode>) {
        let at = Timestamp::now();
        let mut store = lock(&self.shared.store);
        store.sent.push(SentCall {
            method: prepared.method.clone(),
            path: prepared.path_and_query(),
            token: prepared.token.clone(),
            at,
            status,
        });
        if let Some(token) = &prepared.token
            && let Some(issued) = store.issued.iter_mut().find(|issued| &issued.token == token)
        {
            issued.answered_at = Some(at);
        }
    }

    async fn send_http(&self, base: &str, prepared: &Prepared) -> Result<Answer, SendError> {
        let url = format!("{}{}", base.trim_end_matches('/'), prepared.path_and_query());
        let request = self
            .http
            .request(prepared.method.clone(), url)
            .headers(prepared.headers.clone())
            .body(prepared.body.clone());
        let mut response = request.send().await.map_err(|error| {
            if error.is_timeout() {
                SendError::Timeout
            } else {
                SendError::Failed("the request failed".to_owned())
            }
        })?;
        let status = response.status();
        let headers = response.headers().clone();
        let mut body = BytesMut::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if body.len() + chunk.len() > MAX_ANSWER_BYTES {
                        return Err(SendError::TooLarge);
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(error) if error.is_timeout() => return Err(SendError::Timeout),
                Err(_) => return Err(SendError::Failed("the answer failed".to_owned())),
            }
        }
        Ok(Answer {
            status,
            headers,
            body: body.freeze(),
        })
    }

    // ---- calls of each kind -----------------------------------------------------------------

    fn with_options(&self, call: SignedCall, options: &CallOptions, token_default: bool) -> SignedCall {
        // A native module's own call never carries a token; an installed native call does, as an
        // `http` install's call (kn-dev spec p5/14 C3).
        let native = matches!(self.audience, Audience::Native(_)) && !options.installed_native;
        let mut call = call
            .fault(options.fault)
            .token(!native && options.token.unwrap_or(token_default));
        if options.installed_native {
            call = call.installed_native();
        }
        if options.principal_token {
            call = call.principal_token(true);
        }
        if let Some(key) = &options.idempotency_key {
            call = call.idempotency_key(key.clone());
        }
        if let Some(caller) = &options.caller {
            call = call.caller(caller.clone());
        }
        if let Some(install) = &options.install {
            call = call.install(install.clone());
        }
        for (name, value) in &options.headers {
            call = call.header(name.clone(), value.clone());
        }
        call
    }

    /// The next notice sequence: one more than any sent.
    pub fn next_sequence(&self) -> i64 {
        self.sequence.load(Ordering::SeqCst) + 1
    }

    /// The notice `event` (`lifecycle-notice.v1`, spec p4/03 Annex C) with `sequence`, its
    /// `Idempotency-Key` its `noticeId`, and a token on `installed`, `upgraded` and `enabled`.
    pub fn notice_call(&self, event: &str, sequence: i64) -> SignedCall {
        self.sequence.fetch_max(sequence, Ordering::SeqCst);
        let (module_id, version) = lock(&self.module).clone();
        let notice_id = Uuid::new_v4();
        let body = json!({
            "event": event,
            "noticeId": notice_id,
            "sequence": sequence,
            "installId": self.install.install_id,
            "tenantId": self.install.tenant_id,
            "moduleId": module_id,
            "version": version,
            "fromVersion": if event == "upgraded" { json!("0.9.0") } else { Value::Null },
            "enabled": matches!(event, "installed" | "upgraded" | "enabled"),
            "removeData": if event == "uninstalled" { json!(false) } else { Value::Null },
        });
        let carries_token = matches!(event, "installed" | "upgraded" | "enabled");
        SignedCall::new(Method::POST, "/lifecycle")
            .json(&body)
            .idempotency_key(notice_id.to_string())
            .token(carries_token)
    }

    /// Sends the `installed` notice for the platform's install at the next sequence (C26).
    ///
    /// # Errors
    /// [`SendError`].
    pub async fn install(&self, target: impl Into<Target>) -> Result<Answer, SendError> {
        self.notice(target, "installed", self.next_sequence()).await
    }

    /// Sends the notice `event` with `sequence` (C26).
    ///
    /// # Errors
    /// [`SendError`].
    pub async fn notice(&self, target: impl Into<Target>, event: &str, sequence: i64) -> Result<Answer, SendError> {
        let call = self.notice_call(event, sequence);
        self.send(target, &call).await
    }

    /// The call of the action `key` (`action-call.v1`) with `parameters`: its `Idempotency-Key`
    /// the `callId`, a token, and `task` when `options.task` is set (which the API then knows).
    pub fn action_call(&self, key: &str, parameters: Value, options: &CallOptions) -> SignedCall {
        let call_id = Uuid::new_v4();
        let record = options
            .record
            .as_ref()
            .map_or(Value::Null, |(collection, id)| json!({"type": collection, "id": id}));
        let mut body = json!({
            "callId": call_id,
            "visitId": Uuid::new_v4(),
            "action": key,
            "runId": Uuid::new_v4(),
            "flowId": Uuid::new_v4(),
            "step": "Step",
            "attempt": 1,
            "record": record,
            "parameters": parameters,
            "settings": options.settings,
            "timeoutMs": options.timeout_ms.unwrap_or(30_000),
        });
        if options.direct {
            body["direct"] = json!(true);
            body["visitId"] = json!(call_id);
            for member in ["runId", "flowId", "step"] {
                body[member] = Value::Null;
            }
        }
        if let Some(expires_in) = options.task {
            let id = Uuid::new_v4();
            let expires_at = timestamp_in(expires_in);
            self.add_task(id, expires_at);
            body["task"] = json!({"id": id, "expiresAt": expires_at.to_string()});
        }
        let call = SignedCall::new(Method::POST, format!("/actions/{key}"))
            .json(&body)
            .idempotency_key(call_id.to_string());
        self.with_options(call, options, true)
    }

    /// Calls the action `key` (C26).
    ///
    /// # Errors
    /// [`SendError`].
    pub async fn call_action(
        &self,
        target: impl Into<Target>,
        key: &str,
        parameters: Value,
        options: &CallOptions,
    ) -> Result<Answer, SendError> {
        let call = self.action_call(key, parameters, options);
        self.send(target, &call).await
    }

    /// The call of the job `key` (`job-call.v1`): its `Idempotency-Key` the `runId`, a token.
    pub fn job_call(&self, key: &str, parameters: Value, options: &CallOptions) -> SignedCall {
        let run_id = Uuid::new_v4();
        let body = json!({
            "runId": run_id,
            "job": key,
            "dueAt": Timestamp::now().to_string(),
            "attempt": 1,
            "parameters": parameters,
            "settings": options.settings,
            "timeoutMs": options.timeout_ms.unwrap_or(30_000),
        });
        let call = SignedCall::new(Method::POST, format!("/jobs/{key}"))
            .json(&body)
            .idempotency_key(run_id.to_string());
        self.with_options(call, options, true)
    }

    /// Calls the job `key` (C26).
    ///
    /// # Errors
    /// [`SendError`].
    pub async fn call_job(
        &self,
        target: impl Into<Target>,
        key: &str,
        parameters: Value,
        options: &CallOptions,
    ) -> Result<Answer, SendError> {
        let call = self.job_call(key, parameters, options);
        self.send(target, &call).await
    }

    /// The delivery of `event` (a record or catalog event, `event-delivery.v1`) to the
    /// subscription `key`: its `Idempotency-Key` the `deliveryId`, a token.
    pub fn delivery_call(&self, key: &str, mut event: Value, options: &CallOptions) -> SignedCall {
        let delivery_id = Uuid::new_v4();
        // Kn-dev spec p9/06 R40: every event names its node; one that names none is about the
        // tenant's root, whose id is the tenant's.
        if let Some(members) = event.as_object_mut() {
            members.entry("orgNodeId").or_insert_with(|| json!(self.tenant_id()));
        }
        let body = json!({
            "deliveryId": delivery_id,
            "subscription": key,
            "attempt": 1,
            "event": event,
            "settings": options.settings,
            "timeoutMs": options.timeout_ms.unwrap_or(10_000),
        });
        let call = SignedCall::new(Method::POST, format!("/events/{key}"))
            .json(&body)
            .idempotency_key(delivery_id.to_string());
        self.with_options(call, options, true)
    }

    /// Delivers `event` to the subscription `key` (C26).
    ///
    /// # Errors
    /// [`SendError`].
    pub async fn deliver(
        &self,
        target: impl Into<Target>,
        key: &str,
        event: Value,
        options: &CallOptions,
    ) -> Result<Answer, SendError> {
        let call = self.delivery_call(key, event, options);
        self.send(target, &call).await
    }

    /// A catalog event of `event_type` with `payload`, for [`TestPlatform::deliver`].
    pub fn catalog_event(event_type: &str, payload: Value) -> Value {
        json!({
            "id": Uuid::new_v4(),
            "type": event_type,
            "occurredAt": Timestamp::now().to_string(),
            "userId": null,
            "payload": payload,
        })
    }

    /// A `record.created` event of a record of `collection` with `attributes`.
    pub fn record_event(collection: &str, attributes: Value) -> Value {
        json!({
            "id": Uuid::new_v4(),
            "type": "record.created",
            "occurredAt": Timestamp::now().to_string(),
            "userId": null,
            "record": {"type": collection, "id": Uuid::new_v4().to_string(), "attributes": attributes, "references": {}},
            "change": "created",
            "changedFields": [],
            "previous": null,
            "payloadOmitted": false,
        })
    }

    /// The call of `port`/`op` (`port-call.v1`) with `input`, from a tenant module: its
    /// `Idempotency-Key` the `callId`, a token (none on a native module), and the `caller` claim
    /// core's broker signs for an install (kn-dev spec p4/07 C7: the calling install's `SERVICE`
    /// principal, `source` [`kn_jose::call::SOURCE_PORT`]) unless `options.caller` names another.
    pub fn port_call(&self, port: &str, op: &str, input: Value, options: &CallOptions) -> SignedCall {
        let call_id = Uuid::new_v4();
        let body = json!({
            "callId": call_id,
            "port": port,
            "version": options.port_version.unwrap_or(1),
            "op": op,
            "input": input,
            "caller": {"module": "acme-caller", "tier": "tenant", "tenantModule": Uuid::new_v4()},
            "timeoutMs": options.timeout_ms.unwrap_or(10_000),
        });
        let call = SignedCall::new(Method::POST, format!("/ports/{port}/{op}"))
            .json(&body)
            .idempotency_key(call_id.to_string());
        let call = self.with_options(call, options, true);
        if options.caller.is_some() {
            call
        } else {
            call.caller(Caller {
                sub: Uuid::new_v4().to_string(),
                user_type: "SERVICE".to_owned(),
                source: Some(kn_jose::call::SOURCE_PORT.to_owned()),
                via: None,
                nid: None,
                aid: None,
            })
        }
    }

    /// Calls `port`/`op` (C26).
    ///
    /// # Errors
    /// [`SendError`].
    pub async fn call_port(
        &self,
        target: impl Into<Target>,
        port: &str,
        op: &str,
        input: Value,
        options: &CallOptions,
    ) -> Result<Answer, SendError> {
        let call = self.port_call(port, op, input, options);
        self.send(target, &call).await
    }

    /// The route call of the route `key` (spec p4/06 C14): `method /routes{rest}` (`rest` may
    /// carry `?query`), the `route` claim with the public URL, and a token: every route call
    /// carries the principal token, a `public` route's (`options.route_client`) too, unless
    /// `options.token` is `Some(false)`.
    pub fn route_call(
        &self,
        key: &str,
        method: Method,
        rest: &str,
        body: Option<(Bytes, &str)>,
        options: &CallOptions,
    ) -> SignedCall {
        let (path, query) = match rest.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (rest, None),
        };
        let (module_id, _) = lock(&self.module).clone();
        let route = RouteClaim {
            key: key.to_owned(),
            url: format!(
                "{}/{}/modules/{module_id}{rest}",
                self.api_base(),
                self.install.tenant_slug
            ),
            client: options.route_client.clone(),
            ui: (!options.omit_route_ui).then(|| {
                options
                    .route_ui
                    .clone()
                    .unwrap_or_else(|| format!("{}/{}", self.api_base(), self.install.tenant_slug))
            }),
            settings: (!options.settings.is_empty()).then(|| options.settings.clone()),
            acts_for: options.acts_for.then_some(kn_jose::call::ActsFor::Caller),
            deadline: options.route_deadline,
        };
        let mut call = SignedCall::new(method, format!("/routes{path}")).route(route);
        if let Some(query) = query {
            call = call.query(query);
        }
        if let Some((bytes, content_type)) = body {
            call = call.body(bytes, content_type);
        }
        self.with_options(call, options, true)
    }

    /// Calls the route `key` (C26).
    ///
    /// # Errors
    /// [`SendError`].
    pub async fn call_route(
        &self,
        target: impl Into<Target>,
        key: &str,
        method: Method,
        rest: &str,
        body: Option<(Bytes, &str)>,
        options: &CallOptions,
    ) -> Result<Answer, SendError> {
        let call = self.route_call(key, method, rest, body, options);
        self.send(target, &call).await
    }

    /// The health call: `GET /health`, no token (spec p4/04 C30).
    pub fn health_call(&self) -> SignedCall {
        SignedCall::new(Method::GET, "/health")
    }

    /// Calls `GET /health` (C26).
    ///
    /// # Errors
    /// [`SendError`].
    pub async fn health(&self, target: impl Into<Target>) -> Result<Answer, SendError> {
        self.send(target, &self.health_call()).await
    }
}

fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()
}

fn issue(shared: &Shared, label: String) -> String {
    let token = format!("kn-test-token.{}", Uuid::new_v4().simple());
    lock(&shared.store).issued.push(IssuedToken {
        token: token.clone(),
        label,
        issued_at: Timestamp::now(),
        answered_at: None,
    });
    token
}

async fn send_router(router: Router, prepared: &Prepared) -> Result<Answer, SendError> {
    use tower::ServiceExt as _;
    let exchange = async {
        let response = router
            .oneshot(prepared.request())
            .await
            .map_err(|error| SendError::Failed(error.to_string()))?;
        let (parts, body) = response.into_parts();
        let mut stream = body.into_data_stream();
        let mut bytes = BytesMut::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| SendError::Failed("the answer failed".to_owned()))?;
            if bytes.len() + chunk.len() > MAX_ANSWER_BYTES {
                return Err(SendError::TooLarge);
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(Answer {
            status: parts.status,
            headers: parts.headers,
            body: bytes.freeze(),
        })
    };
    tokio::time::timeout(CALL_DEADLINE, exchange)
        .await
        .map_err(|_| SendError::Timeout)?
}

// ---- the platform's side --------------------------------------------------------------------

fn document(status: StatusCode, value: &Value) -> Response {
    let mut response = Response::new(Body::from(serde_json::to_vec(value).unwrap_or_default()));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(JSON_API));
    response
}

fn error(status: StatusCode, code: &str) -> Response {
    document(
        status,
        &json!({"errors": [{"status": status.as_u16().to_string(), "code": code}]}),
    )
}

fn empty(status: StatusCode) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}

async fn serve(shared: &Shared, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let Some(path) = parts
        .uri
        .path()
        .strip_prefix(shared.prefix.as_str())
        .filter(|path| path.starts_with('/'))
        .map(str::to_owned)
    else {
        return empty(StatusCode::NOT_FOUND);
    };
    if parts.method == Method::GET && path == JWKS_PATH {
        return jwks(shared);
    }
    if parts.method == Method::GET && path == INTERNAL_JWKS_PATH {
        let expected = format!("Bearer {}", shared.internal_token.expose());
        let given = parts.headers.get(header::AUTHORIZATION).map(HeaderValue::as_bytes);
        if !given.is_some_and(|given| kn_jose::same_bytes(given, expected.as_bytes())) {
            return empty(StatusCode::UNAUTHORIZED);
        }
        return jwks(shared);
    }
    let segments: Vec<String> = path
        .trim_start_matches('/')
        .split('/')
        .map(|segment| {
            percent_encoding::percent_decode_str(segment)
                .decode_utf8_lossy()
                .into_owned()
        })
        .collect();
    let (Some(slug), Some("api")) = (segments.first(), segments.get(1).map(String::as_str)) else {
        return empty(StatusCode::NOT_FOUND);
    };
    let Ok(body) = axum::body::to_bytes(body, MAX_API_BODY_BYTES).await else {
        return empty(StatusCode::PAYLOAD_TOO_LARGE);
    };
    let token = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::to_owned);
    let query = parts.uri.query().map(str::to_owned);
    let mut store = lock(&shared.store);
    store.requests.push(ApiRequest {
        method: parts.method.clone(),
        path: path.clone(),
        query: query.clone(),
        token: token.clone(),
        body: body.clone(),
        at: Timestamp::now(),
    });
    if !token
        .as_deref()
        .is_some_and(|token| store.issued.iter().any(|issued| issued.token == token))
    {
        return error(StatusCode::UNAUTHORIZED, "UNAUTHENTICATED");
    }
    let rest: Vec<&str> = segments[2..].iter().map(String::as_str).collect();
    let input: Value = if body.is_empty() {
        Value::Null
    } else {
        match serde_json::from_slice(&body) {
            Ok(value) => value,
            Err(_) => return error(StatusCode::BAD_REQUEST, "INVALID_DOCUMENT"),
        }
    };
    let origin = shared.origin.clone();
    let lifetime = *lock(&shared.token_lifetime);
    match (&parts.method, rest.as_slice()) {
        (&Method::POST, ["module-credential-reads"]) => credential_read(&store, &input),
        (&Method::POST, ["module-events"]) => module_event(&mut store, &input),
        (&Method::POST, ["port-calls"]) => port_call(&mut store, &input),
        (&Method::POST, ["module-quota-consumptions"]) => quota_consume(&mut store, &input),
        (&Method::PATCH, ["module-tasks", id]) => task_outcome(&mut store, id, &input),
        (&Method::POST, ["module-task-heartbeats"]) => {
            let answer = heartbeat(&mut store, &input);
            match answer {
                Ok((task, expires_at)) => {
                    drop(store);
                    let token = issue(shared, format!("heartbeat {task}"));
                    document(
                        StatusCode::CREATED,
                        &json!({"data": {
                            "type": "module-task-heartbeats",
                            "id": Uuid::new_v4(),
                            "attributes": {
                                "accessToken": token,
                                "accessTokenExpiresAt": timestamp_in(lifetime).to_string(),
                                "taskExpiresAt": expires_at.to_string(),
                            },
                            "relationships": {"task": {"data": {"type": "module-tasks", "id": task}}}
                        }}),
                    )
                }
                Err((status, code)) => error(status, code),
            }
        }
        (&Method::GET, [collection]) => list(&store, &origin, slug, collection, query.as_deref()),
        (&Method::POST, [collection]) => create(&mut store, collection, &input),
        (&Method::GET, [collection, id]) => match find(&store, collection, id) {
            Some(record) => document(StatusCode::OK, &json!({"data": record})),
            None => error(StatusCode::NOT_FOUND, "NOT_FOUND"),
        },
        (&Method::PATCH, [collection, id]) => {
            let if_match = parts
                .headers
                .get(header::IF_MATCH)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            update(&mut store, collection, id, &input, if_match.as_deref())
        }
        (&Method::DELETE, [collection, id]) => {
            let records = store.collections.entry((*collection).to_owned()).or_default();
            let before = records.len();
            records.retain(|record| record["id"].as_str() != Some(id));
            if records.len() < before {
                empty(StatusCode::NO_CONTENT)
            } else {
                error(StatusCode::NOT_FOUND, "NOT_FOUND")
            }
        }
        _ => error(StatusCode::NOT_FOUND, "NOT_FOUND"),
    }
}

fn jwks(shared: &Shared) -> Response {
    shared.jwks_fetches.fetch_add(1, Ordering::SeqCst);
    *lock(&shared.last_jwks_fetch) = Some(Timestamp::now());
    if shared.jwks_down.load(Ordering::SeqCst) {
        return empty(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let document = lock(&shared.jwks_document).clone().unwrap_or_else(|| {
        let keys = lock(&shared.keys).published.clone();
        serde_json::to_value(KeySet::new(keys).document()).unwrap_or(Value::Null)
    });
    let mut response = Response::new(Body::from(serde_json::to_vec(&document).unwrap_or_default()));
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(JWK_SET_MEDIA_TYPE));
    response
}

fn attributes(input: &Value) -> Map<String, Value> {
    input
        .pointer("/data/attributes")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

fn credential_read(store: &Store, input: &Value) -> Response {
    let attributes = attributes(input);
    let Some(key) = attributes.get("key").and_then(Value::as_str) else {
        return error(StatusCode::UNPROCESSABLE_ENTITY, "INVALID_DOCUMENT");
    };
    match store.credentials.get(key) {
        Some(credential) => document(
            StatusCode::OK,
            &json!({"data": {"type": "module-credential-reads", "id": Uuid::new_v4(), "attributes": {
                "key": key,
                "credentialType": credential.credential_type,
                "properties": credential.properties,
                "secret": credential.secret,
            }}}),
        ),
        None => error(StatusCode::NOT_FOUND, "NOT_FOUND"),
    }
}

fn module_event(store: &mut Store, input: &Value) -> Response {
    let Some(data) = input.get("data").filter(|data| data.is_object()) else {
        return error(StatusCode::UNPROCESSABLE_ENTITY, "INVALID_DOCUMENT");
    };
    let id = data
        .get("id")
        .and_then(Value::as_str)
        .map_or_else(|| Uuid::new_v4().to_string(), str::to_owned);
    let known = store
        .events
        .iter()
        .any(|event| event.get("id").and_then(Value::as_str) == Some(id.as_str()));
    if !known {
        let mut data = data.clone();
        data["id"] = Value::String(id.clone());
        store.events.push(data);
    }
    let status = if known { StatusCode::OK } else { StatusCode::CREATED };
    document(status, &json!({"data": {"type": "module-events", "id": id}}))
}

fn quota_consume(store: &mut Store, input: &Value) -> Response {
    let attributes = attributes(input);
    let key = attributes.get("quota").and_then(Value::as_str).unwrap_or("").to_owned();
    let Some(amount) = attributes
        .get("amount")
        .and_then(Value::as_i64)
        .filter(|a| (1..=100_000).contains(a))
    else {
        return error(StatusCode::BAD_REQUEST, "maxValue");
    };
    let Some((limit, used)) = store.quotas.get_mut(&key) else {
        return error(StatusCode::NOT_FOUND, "NOT_FOUND");
    };
    if let Some(limit) = *limit
        && *used + amount > limit
    {
        return document(
            StatusCode::CONFLICT,
            &json!({"errors": [{"status": "409", "code": "QUOTA_EXCEEDED", "title": "Quota exceeded",
                "meta": {"quota": key, "limit": limit, "used": *used, "kind": "tenant"}}]}),
        );
    }
    *used += amount;
    let start = Timestamp::now()
        .to_zoned(jiff::tz::TimeZone::UTC)
        .date()
        .to_zoned(jiff::tz::TimeZone::UTC)
        .map(|z| z.timestamp())
        .unwrap_or_else(|_| Timestamp::now());
    let end = start.checked_add(jiff::SignedDuration::from_hours(24)).unwrap_or(start);
    document(
        StatusCode::CREATED,
        &json!({"data": {"type": "module-quota-consumptions", "id": Uuid::new_v4(), "attributes": {
            "quota": key, "amount": amount, "used": *used, "limit": *limit,
            "periodStart": start.to_string(), "periodEnd": end.to_string(),
        }}}),
    )
}

fn port_call(store: &mut Store, input: &Value) -> Response {
    let attributes = attributes(input);
    let text = |name: &str| attributes.get(name).and_then(Value::as_str).unwrap_or("").to_owned();
    let (port, op) = (text("port"), text("op"));
    store.port_calls.push(Value::Object(attributes));
    let answer = store
        .port_answers
        .get(&(port.clone(), op.clone()))
        .or_else(|| store.port_answers.get(&(port.clone(), "*".to_owned())));
    let outcome = match answer {
        Some(PortAnswer::Output(output)) => json!({"outcome": "output", "output": output}),
        Some(PortAnswer::Error { name, cause }) => json!({"outcome": "error", "error": {"name": name, "cause": cause}}),
        Some(PortAnswer::Refused { status, code }) => return error(*status, code),
        None => return error(StatusCode::NOT_FOUND, "NOT_FOUND"),
    };
    let mut attributes = json!({"port": port, "op": op, "provider": "test-provider", "version": 1, "durationMs": 0});
    if let (Some(target), Some(source)) = (attributes.as_object_mut(), outcome.as_object()) {
        target.extend(source.clone());
    }
    document(
        StatusCode::OK,
        &json!({"data": {"type": "port-calls", "id": Uuid::new_v4(), "attributes": attributes}}),
    )
}

fn task_outcome(store: &mut Store, id: &str, input: &Value) -> Response {
    let Some(task) = Uuid::parse_str(id).ok().and_then(|id| store.tasks.get_mut(&id)) else {
        return error(StatusCode::NOT_FOUND, "NOT_FOUND");
    };
    if task.outcome.is_some() || task.expires_at <= Timestamp::now() {
        return error(StatusCode::CONFLICT, crate::client::MODULE_TASK_FINAL);
    }
    let attributes = attributes(input);
    let Some(status) = attributes.get("status").and_then(Value::as_str) else {
        return error(StatusCode::UNPROCESSABLE_ENTITY, "INVALID_DOCUMENT");
    };
    task.outcome = Some(TaskOutcome {
        status: status.to_owned(),
        output: attributes.get("output").cloned(),
        error: attributes.get("error").cloned(),
        at: Timestamp::now(),
    });
    document(
        StatusCode::OK,
        &json!({"data": {"type": "module-tasks", "id": id, "attributes": {"status": status}}}),
    )
}

fn heartbeat(store: &mut Store, input: &Value) -> Result<(Uuid, Timestamp), (StatusCode, &'static str)> {
    let id = input
        .pointer("/data/relationships/task/data/id")
        .and_then(Value::as_str)
        .and_then(|id| Uuid::parse_str(id).ok());
    let Some((id, task)) = id.and_then(|id| store.tasks.get_mut(&id).map(|task| (id, task))) else {
        return Err((StatusCode::NOT_FOUND, "NOT_FOUND"));
    };
    if task.outcome.is_some() || task.expires_at <= Timestamp::now() {
        return Err((StatusCode::CONFLICT, crate::client::MODULE_TASK_FINAL));
    }
    task.heartbeats += 1;
    Ok((id, task.expires_at))
}

fn find<'a>(store: &'a Store, collection: &str, id: &str) -> Option<&'a Value> {
    store
        .collections
        .get(collection)?
        .iter()
        .find(|record| record["id"].as_str() == Some(id))
}

fn create(store: &mut Store, collection: &str, input: &Value) -> Response {
    let Some(data) = input.get("data").and_then(Value::as_object) else {
        return error(StatusCode::UNPROCESSABLE_ENTITY, "INVALID_DOCUMENT");
    };
    let id = data
        .get("id")
        .and_then(Value::as_str)
        .map_or_else(|| Uuid::new_v4().to_string(), str::to_owned);
    if find(store, collection, &id).is_some() {
        return error(StatusCode::CONFLICT, "CONFLICT");
    }
    let mut record = json!({
        "type": collection,
        "id": id,
        "attributes": data.get("attributes").cloned().unwrap_or_else(|| json!({})),
    });
    if let Some(relationships) = data.get("relationships") {
        record["relationships"] = relationships.clone();
    }
    if violates_unique(store, collection, &record) {
        return error(StatusCode::CONFLICT, "UNIQUE_VIOLATION");
    }
    stamp(&mut record);
    store
        .collections
        .entry(collection.to_owned())
        .or_default()
        .push(record.clone());
    document(StatusCode::CREATED, &json!({"data": record}))
}

/// A record's value of `field`, as a filter and a unique field read it: the attribute, else a
/// to-one relationship's `data.id` (a lookup is a relationship on a real record).
fn field_value<'a>(record: &'a Value, field: &str) -> Option<&'a Value> {
    record
        .get("attributes")
        .and_then(|attributes| attributes.get(field))
        .or_else(|| {
            record.pointer(&format!(
                "/relationships/{}/data/id",
                field.replace('~', "~0").replace('/', "~1")
            ))
        })
        .filter(|value| !value.is_null())
}

/// `true` when `value` (absent for null) passes `filter[…][op]=operand`.
fn filter_holds(value: Option<&Value>, op: &str, operand: &str) -> bool {
    let equals = |value: &Value, operand: &str| match value {
        Value::String(text) => text == operand,
        other => operand.parse::<Value>().is_ok_and(|parsed| parsed == *other),
    };
    let order = |value: &Value| match value {
        Value::Number(number) => number
            .as_f64()
            .zip(operand.parse::<f64>().ok())
            .and_then(|(have, want)| have.partial_cmp(&want)),
        Value::String(text) => Some(text.as_str().cmp(operand)),
        _ => None,
    };
    match (op, value) {
        ("isnull", value) => value.is_none() == (operand == "true"),
        ("neq", None) => true,
        (_, None) => false,
        ("eq", Some(value)) => equals(value, operand),
        ("neq", Some(value)) => !equals(value, operand),
        ("in", Some(value)) => operand.split(',').any(|item| equals(value, item)),
        ("gt", Some(value)) => order(value).is_some_and(std::cmp::Ordering::is_gt),
        ("gte", Some(value)) => order(value).is_some_and(std::cmp::Ordering::is_ge),
        ("lt", Some(value)) => order(value).is_some_and(std::cmp::Ordering::is_lt),
        ("lte", Some(value)) => order(value).is_some_and(std::cmp::Ordering::is_le),
        _ => false,
    }
}

/// `true` when another record of `collection` holds `record`'s value of a unique field.
fn violates_unique(store: &Store, collection: &str, record: &Value) -> bool {
    store
        .unique
        .iter()
        .filter(|(of, _)| of == collection)
        .any(|(_, field)| {
            field_value(record, field).is_some_and(|value| {
                store
                    .collections
                    .get(collection)
                    .into_iter()
                    .flatten()
                    .any(|other| other["id"] != record["id"] && field_value(other, field) == Some(value))
            })
        })
}

/// A fresh `meta.etag` on a stored record: every write changes it, as the platform's `ETag` does
/// (kn-dev spec p6/02 C21).
fn stamp(record: &mut Value) {
    record["meta"] = json!({"etag": format!("\"{}\"", Uuid::new_v4())});
}

fn update(store: &mut Store, collection: &str, id: &str, input: &Value, if_match: Option<&str>) -> Response {
    let Some(current) = find(store, collection, id) else {
        return error(StatusCode::NOT_FOUND, "NOT_FOUND");
    };
    // A conditional write applies only while the record's tag is the one named.
    if let Some(tag) = if_match
        && crate::client::etag_of(current).as_deref() != Some(tag)
    {
        return error(StatusCode::CONFLICT, "STALE_WRITE");
    }
    // Attributes and relationships merge member by member, as a JSON:API update does.
    let mut changed = current.clone();
    for member in ["attributes", "relationships"] {
        let Some(changes) = input.pointer(&format!("/data/{member}")).and_then(Value::as_object) else {
            continue;
        };
        if !changed[member].is_object() {
            changed[member] = json!({});
        }
        if let Some(held) = changed[member].as_object_mut() {
            held.extend(changes.clone());
        }
    }
    if violates_unique(store, collection, &changed) {
        return error(StatusCode::CONFLICT, "UNIQUE_VIOLATION");
    }
    stamp(&mut changed);
    if let Some(record) = store
        .collections
        .get_mut(collection)
        .and_then(|records| records.iter_mut().find(|record| record["id"].as_str() == Some(id)))
    {
        *record = changed.clone();
    }
    document(StatusCode::OK, &json!({"data": changed}))
}

/// `GET /{slug}/api/{collection}`: `filter[field]=value` and `filter[field][op]=value` on an
/// attribute or a to-one relationship's id, with `op` one of `eq`, `neq`, `in` (comma-separated),
/// `isnull` (`true` or `false`), `gt`, `gte`, `lt` and `lte` (numbers by value, anything else as
/// text; any other operator is `400 INVALID_QUERY`), `page[size]` and `page[number]`,
/// `links.next` absolute on the platform's origin. Records keep their creation order.
fn list(store: &Store, origin: &str, slug: &str, collection: &str, query: Option<&str>) -> Response {
    let pairs: Vec<(String, String)> = url::form_urlencoded::parse(query.unwrap_or("").as_bytes())
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();
    let number = |name: &str, default: usize| {
        pairs
            .iter()
            .find(|(key, _)| key == name)
            .and_then(|(_, value)| value.parse::<usize>().ok())
            .filter(|value| *value > 0)
            .unwrap_or(default)
    };
    let size = number("page[size]", DEFAULT_PAGE_SIZE);
    let page = number("page[number]", 1);
    let filters: Vec<(&str, &str)> = pairs
        .iter()
        .filter_map(|(key, value)| {
            key.strip_prefix("filter[")
                .and_then(|rest| rest.strip_suffix(']'))
                .map(|field| (field, value.as_str()))
        })
        .collect();
    let mut checks: Vec<(&str, &str, &str)> = Vec::with_capacity(filters.len());
    for (key, value) in filters {
        let (field, op) = key.split_once("][").unwrap_or((key, "eq"));
        if !matches!(op, "eq" | "neq" | "in" | "isnull" | "gt" | "gte" | "lt" | "lte") {
            return error(StatusCode::BAD_REQUEST, "INVALID_QUERY");
        }
        if op == "isnull" && !matches!(value, "true" | "false") {
            return error(StatusCode::BAD_REQUEST, "INVALID_QUERY");
        }
        checks.push((field, op, value));
    }
    let matching: Vec<&Value> = store
        .collections
        .get(collection)
        .into_iter()
        .flatten()
        .filter(|record| {
            checks
                .iter()
                .all(|(field, op, value)| filter_holds(field_value(record, field), op, value))
        })
        .collect();
    let start = (page - 1).saturating_mul(size);
    let data: Vec<&Value> = matching.iter().skip(start).take(size).copied().collect();
    let mut links = Map::new();
    if start.saturating_add(size) < matching.len() {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        for (key, value) in pairs.iter().filter(|(key, _)| key != "page[number]") {
            serializer.append_pair(key, value);
        }
        serializer.append_pair("page[number]", &(page + 1).to_string());
        links.insert(
            "next".to_owned(),
            Value::String(format!("{origin}/{slug}/api/{collection}?{}", serializer.finish())),
        );
    }
    document(StatusCode::OK, &json!({"data": data, "links": links}))
}

/// A call context for unit tests: an install's claims, a token, no network (C25).
#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) fn context_for_tests() -> Arc<crate::call::CallContext> {
    let Value::Object(claims) = json!({
        "iss": "https://platform.test/api/modules",
        "sub": "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0806",
        "tenant_id": "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0701",
        "tenant_slug": "acme",
        "jti": "j",
    }) else {
        unreachable!()
    };
    let verified = kn_jose::verify::VerifiedCall {
        kid: "k".into(),
        claims,
    };
    let config = ModuleConfig::new(
        "https://platform.test/api/modules",
        Audience::Base("https://module.test".into()),
    );
    Arc::new(crate::call::CallContext {
        install_id: verified.install_id().and_then(|sub| Uuid::parse_str(sub).ok()),
        tenant_id: verified.tenant_id().and_then(|id| Uuid::parse_str(id).ok()),
        tenant_slug: verified.tenant_slug().map(str::to_owned),
        idempotency_key: Some("key".to_owned()),
        traceparent: None,
        access_token: Some(Secret::new("token".to_owned())),
        principal_token: None,
        assertion: Secret::new(String::new()),
        received: std::time::Instant::now(),
        api: Arc::new(crate::client::Api::new(&config).unwrap()),
        verified,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    use super::*;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../kn-jose/tests/fixtures/module-call-vectors.json")).unwrap()
    }

    fn decoded_claims(prepared: &Prepared) -> (Map<String, Value>, CallClaims) {
        let authorization = prepared.headers[header::AUTHORIZATION].to_str().unwrap();
        let token = authorization.strip_prefix("Bearer ").unwrap();
        let decoded = kn_jose::jws::decode(token, kn_jose::call::MAX_ASSERTION_BYTES).unwrap();
        let claims = serde_json::from_value(Value::Object(decoded.claims)).unwrap();
        (decoded.header, claims)
    }

    /// Phase 5 gate diagnostic 2: kn-notify's port refuses a call without the `caller` claim
    /// core's broker signs (kn-dev spec p4/07 C7). The kit's port call signs one, `SERVICE` with
    /// `source: "port"`, and keeps a caller the options name.
    #[tokio::test]
    async fn a_port_call_signs_the_brokers_caller_claim() {
        let platform = TestPlatform::start("https://modules.example.com/example/api").await;
        let call = platform.port_call("acme.port", "op", json!({}), &CallOptions::default());
        let (_, claims) = decoded_claims(&platform.prepare(&call).unwrap());
        let caller = claims.caller.unwrap();
        assert_eq!(
            (caller.user_type.as_str(), caller.source.as_deref()),
            ("SERVICE", Some(kn_jose::call::SOURCE_PORT))
        );
        assert!(Uuid::parse_str(&caller.sub).is_ok());
        let system = Caller {
            sub: "kn-identity".to_owned(),
            user_type: kn_jose::call::USER_TYPE_SYSTEM.to_owned(),
            source: Some(kn_jose::call::SOURCE_PORT.to_owned()),
            via: None,
            nid: None,
            aid: None,
        };
        let options = CallOptions {
            caller: Some(system.clone()),
            ..CallOptions::default()
        };
        let call = platform.port_call("acme.port", "op", json!({}), &options);
        let (_, claims) = decoded_claims(&platform.prepare(&call).unwrap());
        assert_eq!(claims.caller, Some(system));
    }

    /// R9, C26: what the platform signs equals what core binds for the same inputs, and the
    /// vectors' admitted shapes rebuild from `kn_jose::call` the same way.
    #[tokio::test]
    async fn signed_calls_equal_core_claims() {
        let base = "https://modules.example.com/example/api";
        let platform = TestPlatform::start(base).await;
        let caller = Caller {
            sub: Uuid::new_v4().to_string(),
            user_type: "INTERNAL".to_owned(),
            source: None,
            via: None,
            nid: None,
            aid: None,
        };
        let call = SignedCall::new(Method::POST, "/actions/echo")
            .query("b=2&a=1")
            .json(&json!({"parameters": {}}))
            .idempotency_key("k-1")
            .token(true)
            .caller(caller.clone())
            .iat(1_000)
            .jti("jti-1");
        let prepared = platform.prepare(&call).unwrap();
        let token = prepared.token.clone().unwrap();
        let install = platform.install_identity();
        let (install_id, tenant_id) = (install.install_id.to_string(), install.tenant_id.to_string());
        let expected = CallClaims::bind(
            CallSubject {
                issuer: platform.issuer(),
                install_id: &install_id,
                tenant_id: &tenant_id,
                tenant_slug: DEFAULT_TENANT_SLUG,
                caller: Some(caller),
                route: None,
            },
            &OutgoingCall {
                method: "POST",
                base_url: base,
                path: "/actions/echo",
                query: Some("b=2&a=1"),
                body: &prepared.body,
                content_type: Some("application/json"),
                idempotency_key: Some("k-1"),
                access_token: Some(&token),
                principal_token: None,
            },
            1_000,
            DEFAULT_LIFETIME_SECONDS,
            "jti-1".to_owned(),
        );
        let (jose, signed) = decoded_claims(&prepared);
        assert_eq!(signed, expected);
        assert_eq!(prepared.claims, expected);
        assert_eq!(jose["typ"], CALL_TYP);
        assert_eq!(jose["kid"], platform.kid());
        assert_eq!(jose.len(), 3);
        // The signature verifies with the published key.
        let authorization = prepared.headers[header::AUTHORIZATION].to_str().unwrap();
        let decoded = kn_jose::jws::decode(&authorization[7..], kn_jose::call::MAX_ASSERTION_BYTES).unwrap();
        let published = reqwest::get(platform.jwks_url()).await.unwrap().bytes().await.unwrap();
        let keys = KeySet::parse(&published).unwrap();
        assert!(decoded.verifies_with(keys.get(&platform.kid()).unwrap()));
        assert_eq!(platform.jwks_fetches(), 1);
        // The token went with the call and is recorded.
        assert_eq!(platform.issued_tokens()[0].token, token);
        assert_eq!(prepared.headers[crate::router::ACCESS_TOKEN], token.as_str());

        // Every admitted http vector of kn-protocol rebuilds from the same binding, with its own
        // inputs: the platform's signer and the vectors' agree on the claims core signs.
        let vectors = vectors();
        let audience = vectors["audience"].as_str().unwrap();
        let mut rebuilt = 0;
        for vector in vectors["vectors"].as_array().unwrap() {
            let url = vector["request"]["url"].as_str().unwrap();
            if !vector["expect"]["ok"].as_bool().unwrap() || !url.starts_with(audience) {
                continue;
            }
            let headers = &vector["request"]["headers"];
            let authorization = headers["authorization"].as_str().unwrap();
            let decoded = kn_jose::jws::decode(&authorization[7..], kn_jose::call::MAX_ASSERTION_BYTES).unwrap();
            let signed: CallClaims = serde_json::from_value(Value::Object(decoded.claims)).unwrap();
            let body = STANDARD.decode(vector["request"]["body"].as_str().unwrap()).unwrap();
            let below = url.strip_prefix(audience).unwrap();
            let (path, query) = match below.split_once('?') {
                Some((path, query)) => (path, Some(query)),
                None => (below, None),
            };
            let bound = CallClaims::bind(
                CallSubject {
                    issuer: &signed.iss,
                    install_id: &signed.sub,
                    tenant_id: signed.tenant_id.as_deref().unwrap(),
                    tenant_slug: signed.tenant_slug.as_deref().unwrap(),
                    caller: signed.caller.clone(),
                    route: signed.route.clone(),
                },
                &OutgoingCall {
                    method: vector["request"]["method"].as_str().unwrap(),
                    base_url: audience,
                    path,
                    query,
                    body: &body,
                    content_type: headers["content-type"].as_str(),
                    idempotency_key: headers["idempotency-key"].as_str(),
                    access_token: headers["kn-access-token"].as_str(),
                    principal_token: headers["kn-principal-token"].as_str(),
                },
                signed.iat,
                signed.exp - signed.iat,
                signed.jti.clone(),
            );
            assert_eq!(bound, signed, "{}", vector["name"]);
            rebuilt += 1;
        }
        assert!(rebuilt >= 5, "the vectors' admitted http calls");
    }

    /// A native platform signs for `kn-native://<id>`, `sub` the module id, never a token; the
    /// platform-scope call is core's `bind_platform`.
    #[tokio::test]
    async fn native_calls_bind_the_native_base() {
        let platform = TestPlatform::start_native("kn-notify").await;
        let call = platform.port_call("kn-notify.send", "send", json!({}), &CallOptions::default());
        let prepared = platform.prepare(&call).unwrap();
        assert_eq!(prepared.claims.aud, "kn-native://kn-notify");
        assert_eq!(prepared.claims.sub, "kn-notify");
        assert!(prepared.token.is_none() && prepared.claims.ath.is_none());
        let test = SignedCall::new(Method::POST, "/credential-tests/smtp-login")
            .json(&json!({}))
            .platform_scope();
        let prepared = platform.prepare(&test).unwrap();
        assert_eq!(prepared.claims.scope.as_deref(), Some("platform"));
        assert!(prepared.claims.tenant_id.is_none());
    }

    /// kn-dev spec p4/12 C33: a route call's claim names the tenant's shell base, by default
    /// `{api base}/{slug}`; the options replace it or leave it out.
    #[tokio::test]
    async fn route_calls_carry_the_ui_base() {
        let platform = TestPlatform::start("https://module.test").await;
        let ui = |options: &CallOptions| {
            let call = platform.route_call("checkout", Method::POST, "/checkout?x=1", None, options);
            platform.prepare(&call).unwrap().claims.route.unwrap().ui
        };
        assert_eq!(
            ui(&CallOptions::default()),
            Some(format!("{}/{DEFAULT_TENANT_SLUG}", platform.api_base()))
        );
        let given = CallOptions {
            route_ui: Some("https://app.example/acme".to_owned()),
            ..CallOptions::default()
        };
        assert_eq!(ui(&given).as_deref(), Some("https://app.example/acme"));
        let none = CallOptions {
            omit_route_ui: true,
            route_ui: Some("https://app.example/acme".to_owned()),
            ..CallOptions::default()
        };
        assert_eq!(ui(&none), None);

        // The options' settings are the claim's `route.settings`; none: no member.
        let settings = |options: &CallOptions| {
            let call = platform.route_call("checkout", Method::POST, "/checkout", None, options);
            platform.prepare(&call).unwrap().claims.route.unwrap().settings
        };
        assert_eq!(settings(&CallOptions::default()), None);
        let Value::Object(given) = json!({"successPath": "/m/acc/done"}) else {
            unreachable!()
        };
        let with = CallOptions {
            settings: given.clone(),
            ..CallOptions::default()
        };
        assert_eq!(settings(&with), Some(given));
    }

    /// The faults break exactly what they name.
    #[tokio::test]
    async fn faults_break_what_they_name() {
        let platform = TestPlatform::start("https://module.test").await;
        let call = SignedCall::new(Method::POST, "/actions/echo")
            .json(&json!({}))
            .idempotency_key("k")
            .token(true);
        let with = |fault| platform.prepare(&call.clone().fault(fault)).unwrap();
        let valid = with(Fault::None);
        assert_eq!(with(Fault::TamperBody).body.len(), valid.body.len() + 1);
        assert_eq!(with(Fault::TamperMethod).claims.htm, "PATCH");
        assert!(with(Fault::TamperUrl).claims.htu.ends_with("-tampered"));
        assert_eq!(with(Fault::TamperQuery).query.as_deref(), Some("tampered=1"));
        assert_eq!(
            with(Fault::TamperContentType).headers[header::CONTENT_TYPE],
            "text/plain"
        );
        assert_eq!(
            with(Fault::TamperIdempotencyKey).headers["idempotency-key"],
            "k-tampered"
        );
        let tampered = with(Fault::TamperAccessToken);
        assert_ne!(
            tampered.headers[crate::router::ACCESS_TOKEN].to_str().unwrap(),
            tampered.token.as_deref().unwrap()
        );
        let expired = with(Fault::Expired).claims;
        assert!(expired.exp < now_seconds() - 30);
        assert!(with(Fault::FutureIat).claims.iat > now_seconds() + 30);
        let long = with(Fault::LongLifetime).claims;
        assert!(long.exp - long.iat > 60);
        assert_eq!(with(Fault::Kpv).claims.kpv, 1);
        assert_ne!(with(Fault::OtherAudience).claims.aud, valid.claims.aud);
        assert_ne!(with(Fault::OtherIssuer).claims.iss, valid.claims.iss);
        assert!(with(Fault::RouteClaimElsewhere).claims.route.is_some());
        for (fault, member, value) in [
            (Fault::AlgNone, "alg", json!("none")),
            (Fault::AlgHs256, "alg", json!("HS256")),
            (Fault::Typ, "typ", json!("JWT")),
            (Fault::Crit, "crit", json!(["exp"])),
        ] {
            assert_eq!(decoded_claims(&with(fault)).0[member], value, "{fault:?}");
        }
        assert!(decoded_claims(&with(Fault::NoKid)).0.get("kid").is_none());
        assert_ne!(decoded_claims(&with(Fault::UnknownKey)).0["kid"], json!(platform.kid()));
        // A rotated key signs from then on; the old one stays published.
        let old = platform.kid();
        let new = platform.rotate_key();
        assert_ne!(old, new);
        assert_eq!(decoded_claims(&with(Fault::None)).0["kid"], json!(new));
    }

    /// The recording API answers what the module's client sends, and only to issued tokens.
    #[tokio::test]
    async fn the_api_answers_the_client() {
        let platform = TestPlatform::start("https://module.test").await;
        let ctx = |token: String| {
            let mut config = platform.module_config();
            config.api_timeout = Duration::from_secs(5);
            let Value::Object(claims) = json!({"tenant_slug": DEFAULT_TENANT_SLUG}) else {
                unreachable!()
            };
            Arc::new(crate::call::CallContext {
                install_id: None,
                tenant_id: None,
                tenant_slug: Some(DEFAULT_TENANT_SLUG.to_owned()),
                idempotency_key: Some("key-1".to_owned()),
                traceparent: None,
                access_token: Some(Secret::new(token)),
                principal_token: None,
                assertion: Secret::new(String::new()),
                received: std::time::Instant::now(),
                api: Arc::new(crate::client::Api::new(&config).unwrap()),
                verified: kn_jose::verify::VerifiedCall {
                    kid: "k".into(),
                    claims,
                },
            })
        };
        let token = platform.issue_token("test");
        let call = crate::call::Call::new(ctx(token.clone()), crate::call::CallMeta::default(), ());
        let client = call.platform().unwrap();
        for n in 0..25 {
            client
                .create(
                    "notes",
                    &json!({"data": {"type": "notes", "attributes": {"n": n, "kind": "a"}}}),
                )
                .await
                .unwrap();
        }
        let all = client
            .list("notes", &crate::client::Query::new().filter("kind", "a").page_size(10))
            .await
            .unwrap();
        assert_eq!(all.len(), 25);
        let first = all[0]["id"].as_str().unwrap().to_owned();
        client
            .update(
                "notes",
                &first,
                &json!({"data": {"type": "notes", "id": first, "attributes": {"kind": "b"}}}),
            )
            .await
            .unwrap();
        assert_eq!(
            client.get("notes", &first).await.unwrap()["data"]["attributes"]["kind"],
            "b"
        );
        client.delete("notes", &first).await.unwrap();
        assert_eq!(platform.records("notes").len(), 24);

        // A conditional write applies only while the record's tag is the one read.
        let second = all[1]["id"].as_str().unwrap().to_owned();
        let read = client.get("notes", &second).await.unwrap();
        let tag = crate::client::etag_of(&read["data"]).unwrap();
        let change = json!({"data": {"type": "notes", "id": second, "attributes": {"kind": "c"}}});
        client.update_if_match("notes", &second, &tag, &change).await.unwrap();
        assert!(matches!(
            client.update_if_match("notes", &second, &tag, &change).await,
            Err(crate::client::ClientError::Stale)
        ));

        platform.set_credential("gateway", "api-key", json!({}), json!({"apiKey": "sk-1"}));
        let secret = client.read_credential("gateway", None).await.unwrap();
        assert_eq!(secret.expose()["apiKey"], "sk-1");
        platform.set_credential(
            "bucket",
            "s3-key",
            json!({"region": "eu-west-1"}),
            json!({"key": "k-1"}),
        );
        let read = client.read_credential_full("bucket", None).await.unwrap();
        assert_eq!(read.properties["region"], "eu-west-1");
        assert_eq!(read.secret.expose()["key"], "k-1");
        assert!(!format!("{read:?}").contains("k-1"));

        // Kn-dev spec p6/08 C16: a consume within the limit counts; past it is a refusal that
        // consumed nothing; an undeclared quota is `404`.
        platform.set_quota("emails-per-day", Some(10), 0);
        let usage = client.consume_quota("emails-per-day", 7).await.unwrap();
        assert_eq!((usage.used, usage.limit, usage.amount), (7, Some(10), 7));
        let refused = client.consume_quota("emails-per-day", 5).await.unwrap_err();
        let refusal = crate::client::QuotaRefusal::of(&refused).unwrap();
        assert_eq!((refusal.limit, refusal.used, refusal.left()), (10, 7, 3));
        assert_eq!(platform.quota_used("emails-per-day"), Some(7));
        let unknown = client.consume_quota("other", 1).await.unwrap_err();
        assert_eq!(unknown.status(), Some(http::StatusCode::NOT_FOUND));
        assert!(crate::client::QuotaRefusal::of(&unknown).is_none());

        let id = client
            .publish_event("acme-example.done", &json!({"a": 1}))
            .await
            .unwrap();
        assert_eq!(platform.events()[0]["id"], id.to_string());

        let mut output = Map::new();
        output.insert("ok".into(), json!(true));
        platform.set_port_answer("kn-notify.send", "send", PortAnswer::Output(output.clone()));
        let result = client.port_call("kn-notify.send", "send", &json!({})).await.unwrap();
        assert_eq!(result.outcome, crate::client::PortOutcome::Output(output));

        let task = Uuid::new_v4();
        platform.add_task(task, timestamp_in(Duration::from_secs(60)));
        let beat = client.heartbeat_task(task).await.unwrap();
        assert!(
            platform
                .issued_tokens()
                .iter()
                .any(|t| &t.token == beat.access_token.expose())
        );
        client.complete_task(task, &json!({"done": true})).await.unwrap();
        assert_eq!(platform.task_outcome(task).unwrap().status, "SUCCEEDED");
        assert!(
            client
                .complete_task(task, &json!({}))
                .await
                .unwrap_err()
                .is_task_final()
        );

        // A lookup is a relationship on a real record: both filter forms match its id, an update
        // merges relationships, and any other operator is refused.
        let (ada, bob) = (Uuid::new_v4().to_string(), Uuid::new_v4().to_string());
        let owned = |user: &str, code: &str| {
            json!({"data": {"type": "subs", "attributes": {"code": code},
                "relationships": {"user": {"data": {"type": "users", "id": user}}}}})
        };
        let first = client.create("subs", &owned(&ada, "one")).await.unwrap();
        let first = first["data"]["id"].as_str().unwrap().to_owned();
        client.create("subs", &owned(&bob, "two")).await.unwrap();
        let query = crate::client::Query::new;
        let by_user = client.list("subs", &query().filter("user", &ada)).await.unwrap();
        assert_eq!(by_user.len(), 1);
        assert_eq!(by_user[0]["id"], first.as_str());
        assert_eq!(
            client
                .list("subs", &query().filter_op("user", "eq", &bob))
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            client
                .list("subs", &query().filter_op("code", "eq", "two"))
                .await
                .unwrap()
                .len(),
            1
        );
        let count = |query: crate::client::Query| {
            let client = &client;
            async move { client.list("subs", &query).await.unwrap().len() }
        };
        assert_eq!(count(query().filter_op("code", "neq", "two")).await, 1);
        assert_eq!(count(query().filter_op("code", "in", "one,two,three")).await, 2);
        assert_eq!(count(query().filter_op("code", "gte", "three")).await, 1);
        assert_eq!(count(query().filter_op("code", "lt", "two")).await, 1);
        assert_eq!(count(query().filter_op("plan", "isnull", "true")).await, 2);
        assert_eq!(count(query().filter_op("plan", "isnull", "false")).await, 0);
        assert_eq!(
            client
                .list("subs", &query().filter_op("code", "contains", "t"))
                .await
                .unwrap_err()
                .code(),
            Some("INVALID_QUERY")
        );
        let plan = Uuid::new_v4().to_string();
        client
            .update(
                "subs",
                &first,
                &json!({"data": {"type": "subs", "id": first,
                    "relationships": {"plan": {"data": {"type": "plans", "id": plan}}}}}),
            )
            .await
            .unwrap();
        let merged = &client.get("subs", &first).await.unwrap()["data"];
        assert_eq!(merged["relationships"]["plan"]["data"]["id"], plan.as_str());
        assert_eq!(merged["relationships"]["user"]["data"]["id"], ada.as_str());
        assert_eq!(merged["attributes"]["code"], "one");
        assert_eq!(
            client.list("subs", &query().filter("plan", &plan)).await.unwrap().len(),
            1
        );

        // A field declared unique: a second holder is `409 UNIQUE_VIOLATION`, on create and on
        // update, for an attribute and for a lookup; a record's own value never collides.
        platform.set_unique("subs", "code");
        platform.set_unique("subs", "user");
        for taken in [owned(&Uuid::new_v4().to_string(), "one"), owned(&ada, "three")] {
            assert_eq!(
                client.create("subs", &taken).await.unwrap_err().code(),
                Some("UNIQUE_VIOLATION")
            );
        }
        assert_eq!(platform.records("subs").len(), 2);
        let rename = |code: &str| json!({"data": {"type": "subs", "id": first, "attributes": {"code": code}}});
        assert_eq!(
            client.update("subs", &first, &rename("two")).await.unwrap_err().code(),
            Some("UNIQUE_VIOLATION")
        );
        client.update("subs", &first, &rename("one")).await.unwrap();
        client.update("subs", &first, &rename("four")).await.unwrap();
        client
            .create("subs", &json!({"data": {"type": "subs", "attributes": {}}}))
            .await
            .unwrap();
        client
            .create("subs", &json!({"data": {"type": "subs", "attributes": {}}}))
            .await
            .unwrap();

        // Every request was recorded with its token, on `/{slug}/api/…`.
        let requests = platform.requests();
        assert!(
            requests
                .iter()
                .all(|request| request.token.as_deref() == Some(token.as_str()))
        );
        assert!(
            requests
                .iter()
                .all(|request| request.path.starts_with(&format!("/{DEFAULT_TENANT_SLUG}/api/")))
        );
        // A token the platform never issued is refused.
        let stranger = crate::call::Call::new(ctx("forged".into()), crate::call::CallMeta::default(), ());
        let error = stranger.platform().unwrap().get("notes", "x").await.unwrap_err();
        assert!(matches!(error, crate::client::ClientError::Api { status, .. } if status == StatusCode::UNAUTHORIZED));
    }

    /// The native JWKS route needs the internal token; a down JWKS answers 500.
    #[tokio::test]
    async fn jwks_routes_count_and_fail_on_demand() {
        let platform = TestPlatform::start_native("kn-notify").await;
        let http = reqwest::Client::new();
        let status = http.get(platform.internal_jwks_url()).send().await.unwrap().status();
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let authorized = http
            .get(platform.internal_jwks_url())
            .bearer_auth(platform.internal_token().expose())
            .send()
            .await
            .unwrap();
        assert_eq!(authorized.status(), StatusCode::OK);
        assert_eq!(platform.jwks_fetches(), 1);
        platform.set_jwks_down(true);
        let down = http.get(platform.jwks_url()).send().await.unwrap().status();
        assert_eq!(down, StatusCode::INTERNAL_SERVER_ERROR);
        let dir = std::env::temp_dir().join(format!("kn-module-testing-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = platform.native_config("kn-notify", &dir.join("token")).unwrap();
        assert_eq!(config.audience, Audience::Native("kn-notify".into()));
        assert!(
            matches!(&config.jwks, crate::config::Jwks::Internal { url, token } if *url == platform.internal_jwks_url() && token.expose() == platform.internal_token().expose())
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
