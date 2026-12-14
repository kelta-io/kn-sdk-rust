//! Routes (`{method} /routes{rest}`, kn-dev spec p4/10 C17–C19; spec p4/06 C14–C16, C18, C19).
//!
//! The route is the one the signed `route.key` claim names, never one matched from the path
//! again. A route call's body, query and headers are its caller's input: on a `public` route,
//! anyone's (R3).

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::FromRequestParts;
use axum::extract::ws::{WebSocket, WebSocketUpgrade};
use axum::response::Response;
use bytes::Bytes;
use futures::{Stream, StreamExt};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use kn_jose::call::{Caller, ROUTES_PATH, RouteClaim};
use kn_routes::module::{Access, ModuleRoutesFile};

use crate::answer;
use crate::call::{Call, CallContext, CallMeta};
use crate::client::PlatformClient;
use crate::endpoint::{Endpoint, Incoming};

/// A route's kind (`module-routes.json` `kind`, kn-dev spec p4/10 C5, C17).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteKind {
    /// A request and its answer.
    Http,
    /// Server-sent events (C18).
    Sse,
    /// A WebSocket (C19).
    Ws,
}

impl RouteKind {
    pub(crate) fn of(route: &kn_routes::module::ModuleRoute) -> Self {
        match route.kind {
            kn_routes::Kind::Sse => Self::Sse,
            kn_routes::Kind::Ws => Self::Ws,
            _ => Self::Http,
        }
    }
}

impl fmt::Display for RouteKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Http => "http",
            Self::Sse => "sse",
            Self::Ws => "ws",
        })
    }
}

/// The headers of a route call (kn-dev spec p4/10 C17).
#[derive(Clone, Debug)]
pub enum RouteHeaders {
    /// A `required` route: only the headers spec p4/06 C14 forwards, typed.
    Allowed(AllowedHeaders),
    /// A `public` route: every header the caller sent that core forwards, untrusted (R3).
    Untrusted(UntrustedHeaders),
}

/// The headers core forwards on a `required` route (spec p4/06 C14, kn-dev spec p4/10 C17).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AllowedHeaders {
    /// `Content-Type`.
    pub content_type: Option<String>,
    /// `Accept`.
    pub accept: Option<String>,
    /// `Accept-Language`.
    pub accept_language: Option<String>,
    /// `If-Match`.
    pub if_match: Option<String>,
    /// `Idempotency-Key` (the caller's; C23 does not apply to routes).
    pub idempotency_key: Option<String>,
    /// `Last-Event-ID`.
    pub last_event_id: Option<String>,
    /// The route's declared `requestHeaders` the caller sent (kn-dev spec p5/14 C4), lower-case
    /// name and value: core forwards one only when it occurs once, within its bounds.
    pub declared: Vec<(String, String)>,
}

/// The headers [`AllowedHeaders`] names in a field of its own.
const NAMED_HEADERS: [&str; 6] = [
    "content-type",
    "accept",
    "accept-language",
    "if-match",
    "idempotency-key",
    "last-event-id",
];

impl AllowedHeaders {
    /// The value of the declared request header `name` (any case), when the caller sent it.
    pub fn declared(&self, name: &str) -> Option<&str> {
        self.declared
            .iter()
            .find(|(declared, _)| declared.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// A `public` route's headers: anyone's input (kn-dev spec p4/10 C17, R3). Its `Debug` prints the
/// names only, so a provider's signature never reaches a log line by a `{:?}`.
#[derive(Clone, Default)]
pub struct UntrustedHeaders(HeaderMap);

impl UntrustedHeaders {
    /// The first value of `name`.
    pub fn get(&self, name: impl http::header::AsHeaderName) -> Option<&HeaderValue> {
        self.0.get(name)
    }

    /// Every value of `name`.
    pub fn get_all(&self, name: impl http::header::AsHeaderName) -> impl Iterator<Item = &HeaderValue> {
        self.0.get_all(name).into_iter()
    }

    /// The header names.
    pub fn names(&self) -> impl Iterator<Item = &HeaderName> {
        self.0.keys()
    }

    /// The headers.
    pub fn as_map(&self) -> &HeaderMap {
        &self.0
    }
}

impl fmt::Debug for UntrustedHeaders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("UntrustedHeaders")
            .field(&self.0.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// The headers a module never shows a public route's handler: the platform call's own (its
/// assertion, token and trace) and hop-by-hop framing.
fn platform_or_hop_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "authorization"
            | "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "upgrade"
            | "te"
            | "trailer"
            | "traceparent"
            | "tracestate"
            | "accept-encoding"
    ) || name.as_str().starts_with("kn-")
}

/// One route call (kn-dev spec p4/10 C17).
pub struct RouteCall {
    call: Call<()>,
    kind: RouteKind,
    public: bool,
    method: Method,
    rest: String,
    query: Option<String>,
    body: Bytes,
    route: RouteClaim,
    headers: RouteHeaders,
    in_flight: Option<crate::router::InFlight>,
    /// The route declares `principal` (kn-dev spec p5/01 C22); the router admitted the call only
    /// with a verified `Kn-Principal-Token` then, and only without one otherwise (C27).
    principal: bool,
}

impl RouteCall {
    fn new(input: &RouteInput, kind: RouteKind) -> Self {
        let parts = &input.parts;
        let path = parts.uri.path();
        let rest = path.strip_prefix(ROUTES_PATH).unwrap_or(path).to_owned();
        let headers = if input.public {
            let mut map = HeaderMap::new();
            for (name, value) in &parts.headers {
                if !platform_or_hop_header(name) {
                    map.append(name.clone(), value.clone());
                }
            }
            RouteHeaders::Untrusted(UntrustedHeaders(map))
        } else {
            let text = |name: &str| {
                parts
                    .headers
                    .get(name)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned)
            };
            RouteHeaders::Allowed(AllowedHeaders {
                content_type: text("content-type"),
                accept: text("accept"),
                accept_language: text("accept-language"),
                if_match: text("if-match"),
                idempotency_key: text("idempotency-key"),
                last_event_id: text("last-event-id"),
                declared: parts
                    .headers
                    .iter()
                    .filter(|(name, _)| !platform_or_hop_header(name) && !NAMED_HEADERS.contains(&name.as_str()))
                    .filter_map(|(name, value)| {
                        value
                            .to_str()
                            .ok()
                            .map(|value| (name.as_str().to_owned(), value.to_owned()))
                    })
                    .collect(),
            })
        };
        // Kn-dev spec p5/14 C18: a claim's `route.deadline` (the call's start in core plus the
        // route's `timeoutMs`) bounds the call, and so its platform client, with the route's own.
        let signed = input
            .route
            .deadline
            .map(|deadline| crate::call::until_epoch_ms(deadline, input.ctx.received));
        let timeout = match (input.timeout, signed) {
            (Some(declared), Some(signed)) => Some(declared.min(signed)),
            (declared, signed) => declared.or(signed),
        };
        let meta = CallMeta {
            timeout,
            // A route call's settings are the signed claim's, never the body's (the caller's).
            settings: input.route.settings.clone().unwrap_or_default(),
            ..CallMeta::default()
        };
        Self {
            call: Call::new(input.ctx.clone(), meta, ()),
            kind,
            public: input.public,
            method: parts.method.clone(),
            rest,
            query: parts.uri.query().map(str::to_owned),
            body: input.body.clone(),
            route: input.route.clone(),
            headers,
            in_flight: input.in_flight.clone(),
            principal: input.principal,
        }
    }

    /// A slot of the module's in-flight limiter (kn-dev spec p8/21 R11) for this call's caller
    /// (its verified tenant and `caller.sub`; a public call has no per-caller bound), bounded per
    /// caller by `per_caller` when given, else by the limiter's own bound. Take it once the call
    /// is known to need one, and keep it with [`crate::Slot::hold`] for as long as the answer
    /// runs. A module without a limiter always gets [`crate::Slot::unbounded`].
    ///
    /// # Errors
    /// The refusal: [`crate::Busy::status`] (`429` or `503`), `Retry-After: 1`, and the JSON body
    /// `refuse` makes for that reason.
    pub async fn admit(
        &self,
        per_caller: Option<usize>,
        refuse: impl FnOnce(crate::Busy) -> serde_json::Value,
    ) -> Result<crate::Slot, Box<RouteAnswer>> {
        let Some(limiter) = &self.in_flight else {
            return Ok(crate::Slot::unbounded());
        };
        let caller = match (self.context().tenant_id(), self.caller()) {
            (Some(tenant), Some(caller)) => Some((tenant, caller.sub)),
            _ => None,
        };
        limiter.acquire(caller, per_caller).await.map_err(|busy| {
            Box::new(
                RouteAnswer::json(busy.status(), &refuse(busy))
                    .header(header::RETRY_AFTER, HeaderValue::from_static("1")),
            )
        })
    }

    /// The request's method.
    pub fn method(&self) -> &Method {
        &self.method
    }

    /// The path below `/routes`, raw (not percent-decoded): `""` for the route prefix itself.
    pub fn rest(&self) -> &str {
        &self.rest
    }

    /// The raw query, without its `?`.
    pub fn query(&self) -> Option<&str> {
        self.query.as_deref()
    }

    /// The query, decoded as `application/x-www-form-urlencoded` pairs.
    pub fn query_pairs(&self) -> Vec<(String, String)> {
        self.query
            .as_deref()
            .map(|query| url::form_urlencoded::parse(query.as_bytes()).into_owned().collect())
            .unwrap_or_default()
    }

    /// The body's bytes as the caller sent them, never decoded.
    pub fn body(&self) -> &Bytes {
        &self.body
    }

    /// `true` when the signed `route` claim says `actsFor: "caller"` (kn-dev spec p5/01 C20): the
    /// call's token, and so [`RouteCall::platform`], is the caller's delegated token, bounded by
    /// the caller's own access and the install's delegated grants, never the principal's. The
    /// router refuses (`401`) a call whose claim disagrees with the route's declaration.
    pub fn acts_for(&self) -> bool {
        self.route.acts_for.is_some()
    }

    /// The signed `route` claim: `{key, url, client, ui}`.
    pub fn route(&self) -> &RouteClaim {
        &self.route
    }

    /// The tenant's shell base from the signed claim (`route.ui`, kn-dev spec p4/12 C33): the
    /// origin and slug the caller's browser has the shell on. A return URL is built from it and
    /// a path of the module's own, never from anything the caller sent. `None` from a platform
    /// that does not send it.
    pub fn ui(&self) -> Option<&str> {
        self.route.ui.as_deref()
    }

    /// The install's resolved settings, from the signed claim (`route.settings`, kn-dev spec
    /// p4/12): `{}` when the claim has none. Never read from the body, the query or a header.
    pub fn settings(&self) -> &serde_json::Map<String, serde_json::Value> {
        self.call.settings()
    }

    /// The settings as `S`, as an action's call gives them (spec p4/10 C25).
    ///
    /// # Errors
    /// A settings object `S` does not describe.
    pub fn settings_as<S: serde::de::DeserializeOwned>(&self) -> Result<S, crate::call::SettingsError> {
        self.call.settings_as()
    }

    /// The signed-in caller on a `required` route; `None` on a `public` one.
    pub fn caller(&self) -> Option<Caller> {
        if self.public { None } else { self.call.caller() }
    }

    /// `true` on a `public` route.
    pub fn is_public(&self) -> bool {
        self.public
    }

    /// The headers: typed on a `required` route, [`UntrustedHeaders`] on a `public` one.
    pub fn headers(&self) -> &RouteHeaders {
        &self.headers
    }

    /// `Last-Event-ID`, for an `sse` route's reconnect (C18).
    pub fn last_event_id(&self) -> Option<&str> {
        match &self.headers {
            RouteHeaders::Allowed(allowed) => allowed.last_event_id.as_deref(),
            RouteHeaders::Untrusted(untrusted) => untrusted.get("last-event-id").and_then(|v| v.to_str().ok()),
        }
    }

    /// The claims and protocol headers.
    pub fn context(&self) -> &CallContext {
        self.call.context()
    }

    /// The tenant's slug.
    pub fn tenant_slug(&self) -> Option<&str> {
        self.call.tenant_slug()
    }

    /// When this call's time is up (kn-dev spec p5/14 C18): the signed `route.deadline` when the
    /// claim carries one, else the route's `timeoutMs` from when the call arrived, whichever is
    /// sooner. A module stops its work there; [`RouteCall::platform`]'s requests already end by it.
    pub fn deadline(&self) -> Option<std::time::Instant> {
        self.call.deadline()
    }

    /// A client of the platform's API with this call's token (C24): `Some` on `http` and `sse`
    /// calls, `None` on `ws` (a socket carries no token, spec p4/06 C19). On an acting route
    /// ([`RouteCall::acts_for`]) the token is the caller's delegated token, for its own lifetime,
    /// never the stream's.
    pub fn platform(&self) -> Option<PlatformClient<'_>> {
        if self.kind == RouteKind::Ws {
            None
        } else {
            self.call.platform()
        }
    }

    /// A second client of the platform's API with the **install's principal token** (kn-dev spec
    /// p5/01 C22–C27): `Some` exactly on a route that declares `principal: true` whose call
    /// carries the verified `Kn-Principal-Token` (the router refused every other combination);
    /// `None` everywhere else. [`RouteCall::platform`] stays the caller's delegated token.
    ///
    /// This client reaches what the install's principal reaches, across the whole tenant, whoever
    /// the caller is: the platform does not narrow it. Use it only for the module's own state
    /// (C26): filter every row read through it to the caller (`caller().sub`) or the caller's node
    /// (`caller().node()`) before answering, acting or deciding on it, never answer the caller
    /// with a row the filter did not pass, and read or write the caller's data through
    /// [`RouteCall::platform`] only. Its deadline is `platform()`'s; like every
    /// [`PlatformClient`] it borrows the call, so it cannot outlive the handler, and its token is
    /// a [`kn_config::Secret`], never logged.
    ///
    /// ```
    /// fn borrow(call: &kn_module::routes::RouteCall) -> Option<kn_module::PlatformClient<'_>> {
    ///     call.principal()
    /// }
    /// ```
    ///
    /// The client cannot outlive the call (`principal_client_cannot_outlive_the_call`):
    ///
    /// ```compile_fail
    /// fn keep(call: &kn_module::routes::RouteCall) -> Option<kn_module::PlatformClient<'static>> {
    ///     call.principal()
    /// }
    /// ```
    pub fn principal(&self) -> Option<PlatformClient<'_>> {
        if !self.principal || self.kind != RouteKind::Http {
            None
        } else {
            self.call.principal_platform()
        }
    }

    /// `true` when the route declares `principal` (kn-dev spec p5/01 C22).
    pub fn has_principal(&self) -> bool {
        self.principal
    }
}

/// An `http` route's answer (kn-dev spec p4/10 C17). The SDK refuses, as the author's bug
/// (`500`), a `1xx` or `3xx`, a media type spec p4/06 C16 never passes (HTML, XML, SVG,
/// JavaScript, CSS, and `text/event-stream` off an `sse` route), and any `Content-Encoding`.
///
/// The body is bytes ([`RouteAnswer::new`]) or, on a route whose `responseMode` is `stream`
/// (kn-dev spec p4/16), a stream of a declared length ([`RouteAnswer::stream`]).
#[derive(Clone, Debug)]
pub struct RouteAnswer {
    /// The status.
    pub status: StatusCode,
    /// `Content-Type`: required with a non-empty body.
    pub content_type: Option<String>,
    /// The body; empty for a streamed answer.
    pub body: Bytes,
    /// `Content-Disposition` (core forces `attachment` on most types, keeping `filename`).
    pub content_disposition: Option<String>,
    /// Other headers: core passes on only `Content-Language` and `Retry-After`.
    pub headers: HeaderMap,
    /// The streamed body, when [`RouteAnswer::stream`] made the answer.
    stream: Option<RouteStream>,
}

/// The body of a streamed answer and its declared length. It is sent once: a clone of the answer
/// shares it, and the second send finds it taken.
#[derive(Clone)]
struct RouteStream {
    length: u64,
    body: Arc<std::sync::Mutex<Option<StreamBody>>>,
}

type StreamBody = std::pin::Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static>>;

impl fmt::Debug for RouteStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouteStream")
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

/// `body` cut to exactly `length` bytes: a body that yields more, or ends with fewer, ends with an
/// error instead, so the connection aborts and the caller sees a failed transfer, never a short
/// or long file (kn-dev spec p4/16).
fn exact_length(body: StreamBody, length: u64) -> impl Stream<Item = Result<Bytes, std::io::Error>> + Send {
    let state = Some((body, 0u64));
    futures::stream::unfold(state, move |state| async move {
        let (mut body, sent) = state?;
        match body.next().await {
            Some(Ok(chunk)) => {
                let total = sent.saturating_add(chunk.len() as u64);
                if total > length {
                    tracing::error!(declared = length, "a streamed route answer overran its Content-Length");
                    let error = std::io::Error::other("the body is longer than its Content-Length");
                    Some((Err(error), None))
                } else {
                    Some((Ok(chunk), Some((body, total))))
                }
            }
            Some(Err(error)) => Some((Err(error), None)),
            None if sent < length => {
                tracing::error!(
                    declared = length,
                    sent,
                    "a streamed route answer ended before its Content-Length"
                );
                let error = std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "the body is shorter than its Content-Length",
                );
                Some((Err(error), None))
            }
            None => None,
        }
    })
}

impl RouteAnswer {
    /// `status` with `body` as `content_type`.
    pub fn new(status: StatusCode, content_type: impl Into<String>, body: impl Into<Bytes>) -> Self {
        Self {
            status,
            content_type: Some(content_type.into()),
            body: body.into(),
            content_disposition: None,
            headers: HeaderMap::new(),
            stream: None,
        }
    }

    /// `status` with `body` streamed as `content_type` (kn-dev spec p4/16), for a route whose
    /// `responseMode` is `stream`: sent with `Content-Length: content_length` and never collected.
    /// A body that yields more or fewer bytes ends with an error, which aborts the connection.
    /// The same type and encoding rules hold as for [`RouteAnswer::new`].
    pub fn stream<S>(status: StatusCode, content_type: impl Into<String>, content_length: u64, body: S) -> Self
    where
        S: Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static,
    {
        Self {
            status,
            content_type: Some(content_type.into()),
            body: Bytes::new(),
            content_disposition: None,
            headers: HeaderMap::new(),
            stream: Some(RouteStream {
                length: content_length,
                body: Arc::new(std::sync::Mutex::new(Some(Box::pin(body)))),
            }),
        }
    }

    /// The answer with one more header: `Content-Disposition` sets
    /// [`RouteAnswer::content_disposition`], any other name is appended to
    /// [`RouteAnswer::headers`] (core passes on only `Content-Language` and `Retry-After`).
    #[must_use]
    pub fn header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        if name == header::CONTENT_DISPOSITION {
            self.content_disposition = value.to_str().ok().map(str::to_owned);
        } else {
            self.headers.append(name, value);
        }
        self
    }

    /// `status` with no body.
    pub fn empty(status: StatusCode) -> Self {
        Self {
            status,
            content_type: None,
            body: Bytes::new(),
            content_disposition: None,
            headers: HeaderMap::new(),
            stream: None,
        }
    }

    /// `status` with `value` as `application/json`; a value that does not serialize is `500`.
    pub fn json(status: StatusCode, value: &impl serde::Serialize) -> Self {
        match serde_json::to_vec(value) {
            Ok(bytes) => Self::new(status, "application/json", bytes),
            Err(error) => {
                tracing::error!(%error, "route answer does not serialize");
                Self::empty(StatusCode::INTERNAL_SERVER_ERROR)
            }
        }
    }

    /// This answer as a response, or why the protocol refuses it.
    fn into_response(self, sse: bool) -> Result<Response, &'static str> {
        if self.status.is_informational() || self.status.is_redirection() {
            return Err("a 1xx or 3xx status");
        }
        if self.headers.contains_key(header::CONTENT_ENCODING) {
            return Err("a Content-Encoding");
        }
        for name in [
            header::CONTENT_TYPE,
            header::CONTENT_DISPOSITION,
            header::CONTENT_LENGTH,
            header::TRANSFER_ENCODING,
        ] {
            if self.headers.contains_key(&name) {
                return Err("a framing or content header among the other headers");
            }
        }
        if !self.body.is_empty() && self.content_type.is_none() {
            return Err("a body without a Content-Type");
        }
        let mut length = None;
        let body = match self.stream {
            None => Body::from(self.body),
            Some(stream) => {
                if sse {
                    return Err("a streamed answer off an http route");
                }
                if !self.body.is_empty() {
                    return Err("a streamed answer with a bytes body too");
                }
                if self.content_type.is_none() {
                    return Err("a streamed body without a Content-Type");
                }
                if matches!(self.status, StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT) {
                    return Err("a streamed body on a status that has none");
                }
                let taken = stream
                    .body
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                    .ok_or("a streamed answer sent twice")?;
                length = Some(stream.length);
                Body::from_stream(exact_length(taken, stream.length))
            }
        };
        let mut response = Response::new(body);
        if let Some(length) = length {
            response
                .headers_mut()
                .insert(header::CONTENT_LENGTH, HeaderValue::from(length));
        }
        *response.status_mut() = self.status;
        if let Some(content_type) = self.content_type {
            let essence = essence(&content_type);
            if refused_media_type(&essence) || (essence == EVENT_STREAM && !sse) {
                return Err("a media type spec p4/06 C16 refuses");
            }
            let value =
                HeaderValue::from_str(&content_type).map_err(|_| "a Content-Type that is not a header value")?;
            response.headers_mut().insert(header::CONTENT_TYPE, value);
        }
        if let Some(disposition) = self.content_disposition {
            let value =
                HeaderValue::from_str(&disposition).map_err(|_| "a Content-Disposition that is not a header value")?;
            response.headers_mut().insert(header::CONTENT_DISPOSITION, value);
        }
        for (name, value) in self.headers {
            if let Some(name) = name {
                response.headers_mut().append(name, value);
            }
        }
        Ok(response)
    }
}

const EVENT_STREAM: &str = "text/event-stream";

/// A media type's essence: type and subtype, lower case, parameters dropped.
fn essence(content_type: &str) -> String {
    content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
}

/// Spec p4/06 C16: HTML, XHTML, SVG, every `xml` type, every `javascript` type and CSS.
fn refused_media_type(essence: &str) -> bool {
    let subtype = essence.split_once('/').map_or(essence, |(_, subtype)| subtype);
    essence == "text/html"
        || essence == "text/css"
        || subtype == "xml"
        || subtype.ends_with("+xml")
        || subtype.contains("javascript")
        || subtype.contains("ecmascript")
}

/// One server-sent event (kn-dev spec p4/10 C18).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SseEvent {
    /// `id`: the client's `Last-Event-ID` on a reconnect.
    pub id: Option<String>,
    /// `event`: the event's name.
    pub event: Option<String>,
    /// `data`: each line its own `data:` line.
    pub data: String,
    /// `retry`: the client's reconnect delay.
    pub retry: Option<Duration>,
}

impl SseEvent {
    /// An event with `data` only.
    pub fn data(data: impl Into<String>) -> Self {
        Self {
            data: data.into(),
            ..Self::default()
        }
    }

    /// The event on the wire. A line break in `id` or `event` is dropped, so no field can start
    /// another.
    fn encode(&self) -> Bytes {
        let one_line = |value: &str| {
            value
                .chars()
                .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
                .collect::<String>()
        };
        let mut out = String::new();
        if let Some(id) = &self.id {
            out.push_str("id: ");
            out.push_str(&one_line(id));
            out.push('\n');
        }
        if let Some(event) = &self.event {
            out.push_str("event: ");
            out.push_str(&one_line(event));
            out.push('\n');
        }
        if let Some(retry) = self.retry {
            out.push_str(&format!("retry: {}\n", retry.as_millis()));
        }
        let data = self.data.replace("\r\n", "\n").replace('\r', "\n");
        for line in data.split('\n') {
            out.push_str("data: ");
            out.push_str(line);
            out.push('\n');
        }
        out.push('\n');
        Bytes::from(out)
    }
}

/// The comment line written after `sse_keepalive` without an event (C18).
const KEEP_ALIVE: &[u8] = b": keep-alive\n\n";

/// `events` on the wire, with a keep-alive comment after each `keepalive` without one (C18).
fn with_keepalive<S>(events: S, keepalive: Duration) -> impl Stream<Item = Result<Bytes, Infallible>> + Send
where
    S: Stream<Item = SseEvent> + Send + 'static,
{
    futures::stream::unfold(Box::pin(events), move |mut events| async move {
        match tokio::time::timeout(keepalive, events.next()).await {
            Ok(Some(event)) => Some((Ok(event.encode()), events)),
            Ok(None) => None,
            Err(_) => Some((Ok(Bytes::from_static(KEEP_ALIVE)), events)),
        }
    })
}

impl crate::module::Builder {
    /// Registers the handler of the `http` route `key` (kn-dev spec p4/10 C17).
    #[must_use]
    pub fn route<F, Fut>(self, key: impl Into<String>, handler: F) -> Self
    where
        F: Fn(RouteCall) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = RouteAnswer> + Send + 'static,
    {
        let handler = Arc::new(handler);
        let endpoint: Endpoint = Arc::new(move |incoming: Incoming| {
            let handler = handler.clone();
            Box::pin(async move {
                match RouteInput::of(incoming) {
                    Some(input) => http_call(input, &*handler).await,
                    None => answer::empty(StatusCode::NOT_FOUND),
                }
            })
        });
        self.register_route(key.into(), RouteKind::Http, endpoint)
    }

    /// Registers the handler of the `sse` route `key` (kn-dev spec p4/10 C18). The handler's
    /// stream is the response; an `Err` answer (boxed: a stream is the common case) is sent as an
    /// `http` route's.
    #[must_use]
    pub fn sse<F, Fut, S>(self, key: impl Into<String>, handler: F) -> Self
    where
        F: Fn(RouteCall) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<S, Box<RouteAnswer>>> + Send + 'static,
        S: Stream<Item = SseEvent> + Send + 'static,
    {
        let handler = Arc::new(handler);
        let endpoint: Endpoint = Arc::new(move |incoming: Incoming| {
            let handler = handler.clone();
            Box::pin(async move {
                match RouteInput::of(incoming) {
                    Some(input) => sse_call(input, &*handler).await,
                    None => answer::empty(StatusCode::NOT_FOUND),
                }
            })
        });
        self.register_route(key.into(), RouteKind::Sse, endpoint)
    }

    /// Registers the handler of the `ws` route `key` (kn-dev spec p4/10 C19): the SDK completes
    /// the handshake, selecting the first of `protocols` the caller offered, with no extension.
    #[must_use]
    pub fn ws<F, Fut, P>(self, key: impl Into<String>, protocols: P, handler: F) -> Self
    where
        P: IntoIterator,
        P::Item: Into<String>,
        F: Fn(RouteCall, WebSocket) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let protocols: Arc<[String]> = protocols.into_iter().map(Into::into).collect();
        let handler = Arc::new(handler);
        let endpoint: Endpoint = Arc::new(move |incoming: Incoming| {
            let handler = handler.clone();
            let protocols = protocols.clone();
            Box::pin(async move {
                match RouteInput::of(incoming) {
                    Some(input) => ws_call(input, &protocols, handler).await,
                    None => answer::empty(StatusCode::NOT_FOUND),
                }
            })
        });
        self.register_route(key.into(), RouteKind::Ws, endpoint)
    }

    fn register_route(mut self, key: String, kind: RouteKind, endpoint: Endpoint) -> Self {
        match self.registry.routes.entry(key) {
            std::collections::btree_map::Entry::Occupied(entry) => {
                let key = entry.key();
                self.problems.push(format!("route `{key}` is registered twice"));
            }
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert((kind, endpoint));
            }
        }
        self
    }
}

/// What a route endpoint reads of a verified request.
struct RouteInput {
    ctx: Arc<CallContext>,
    parts: http::request::Parts,
    body: Bytes,
    route: RouteClaim,
    public: bool,
    /// The declaration's `principal` (kn-dev spec p5/01 C22).
    principal: bool,
    timeout: Option<Duration>,
    keepalive: Duration,
    in_flight: Option<crate::router::InFlight>,
}

impl RouteInput {
    /// The input of `incoming`, with its route's declaration; `None` when the claim names no
    /// declared route.
    fn of(incoming: Incoming) -> Option<Self> {
        let route = incoming.ctx.verified.route()?;
        let declared = incoming
            .state
            .route_caps
            .as_ref()?
            .routes
            .iter()
            .find(|declared| declared.key == route.key)?;
        let public = declared.access == Access::Public;
        let principal = declared.principal;
        let timeout = Some(Duration::from_millis(declared.timeout_ms));
        Some(Self {
            keepalive: incoming.state.config.sse_keepalive,
            in_flight: incoming.state.in_flight.clone(),
            ctx: incoming.ctx,
            parts: incoming.parts,
            body: incoming.body,
            route,
            public,
            principal,
            timeout,
        })
    }
}

/// C17: the route endpoint the signed `route.key` claim names, after its own `maxBodyBytes`.
/// No claim, a key with no handler or no declaration is `404`; a claim whose `actsFor` differs
/// from the declaration's is `401` (kn-dev spec p5/01 C20: the module never mistakes which token
/// it holds), and so is one whose `pth` presence differs from the declaration's `principal`, either
/// way (C27); a larger body is `413`.
fn pick<T: Clone>(
    routes: &BTreeMap<String, (RouteKind, T)>,
    caps: Option<&ModuleRoutesFile>,
    claim: Option<Claimed<'_>>,
    body_len: usize,
) -> Result<T, StatusCode> {
    let Claimed { key, acts_for, pth } = claim.ok_or(StatusCode::NOT_FOUND)?;
    let (_, endpoint) = routes.get(key).ok_or(StatusCode::NOT_FOUND)?;
    let declared = caps
        .and_then(|file| file.routes.iter().find(|route| route.key == key))
        .ok_or(StatusCode::NOT_FOUND)?;
    if declared.acts_for != acts_for || declared.principal != pth {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if u64::try_from(body_len).unwrap_or(u64::MAX) > declared.max_body_bytes {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    Ok(endpoint.clone())
}

/// What the verified claims say of a route call: the `route.key`, whether `route.actsFor` is
/// present, and whether `pth` is (kn-dev spec p5/01 C27).
#[derive(Clone, Copy, Debug)]
struct Claimed<'a> {
    key: &'a str,
    acts_for: bool,
    pth: bool,
}

/// The one endpoint the router serves `/routes{rest}` with (C17): it dispatches by the claim.
pub(crate) fn dispatcher() -> Endpoint {
    Arc::new(|incoming: Incoming| {
        Box::pin(async move {
            let claim = incoming
                .ctx
                .verified
                .route()
                .map(|route| (route.key, route.acts_for.is_some()));
            let pth = incoming.ctx.verified.claims.contains_key("pth");
            let picked = pick(
                &incoming.state.registry.routes,
                incoming.state.route_caps.as_ref(),
                claim.as_ref().map(|(key, acts_for)| Claimed {
                    key: key.as_str(),
                    acts_for: *acts_for,
                    pth,
                }),
                incoming.body.len(),
            );
            match picked {
                Ok(endpoint) => endpoint(incoming).await,
                Err(status) => answer::empty(status),
            }
        })
    })
}

async fn http_call<F, Fut>(input: RouteInput, handler: &F) -> Response
where
    F: Fn(RouteCall) -> Fut,
    Fut: Future<Output = RouteAnswer>,
{
    let call = RouteCall::new(&input, RouteKind::Http);
    match handler(call).await.into_response(false) {
        Ok(response) => response,
        Err(reason) => answer::author_bug("route answer", &reason),
    }
}

async fn sse_call<F, Fut, S>(input: RouteInput, handler: &F) -> Response
where
    F: Fn(RouteCall) -> Fut,
    Fut: Future<Output = Result<S, Box<RouteAnswer>>>,
    S: Stream<Item = SseEvent> + Send + 'static,
{
    let call = RouteCall::new(&input, RouteKind::Sse);
    match handler(call).await {
        Ok(events) => {
            let mut response = Response::new(Body::from_stream(with_keepalive(events, input.keepalive)));
            response
                .headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static(EVENT_STREAM));
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
            response
        }
        Err(answer) => match plain_sse_answer(*answer) {
            Ok(response) => response,
            Err(reason) => answer::author_bug("route answer", &reason),
        },
    }
}

/// An `sse` handler's plain answer (kn-dev spec p5/14 C8, amending spec p4/10 C17–C18): a
/// non-`2xx` with any body, or `202 Accepted` with an empty body and `Content-Type:
/// text/event-stream` (spec p4/06 C16: an `sse` route's `2xx` is an event stream). Any other
/// `2xx` must be the stream itself.
fn plain_sse_answer(answer: RouteAnswer) -> Result<Response, &'static str> {
    if answer.status.is_success() {
        let accepted = answer.status == StatusCode::ACCEPTED
            && answer.body.is_empty()
            && answer.content_type.as_deref().map(essence).as_deref() == Some(EVENT_STREAM);
        if !accepted {
            return Err("a 2xx plain answer of an sse route other than an empty 202 text/event-stream");
        }
        return answer.into_response(true);
    }
    answer.into_response(false)
}

async fn ws_call<F, Fut>(input: RouteInput, protocols: &[String], handler: Arc<F>) -> Response
where
    F: Fn(RouteCall, WebSocket) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let mut input = input;
    if input.parts.method != Method::GET {
        return answer::empty(StatusCode::BAD_REQUEST);
    }
    let Ok(upgrade) = WebSocketUpgrade::from_request_parts(&mut input.parts, &()).await else {
        return answer::empty(StatusCode::BAD_REQUEST);
    };
    // axum's selection is the first of the module's protocols the caller offered; it never
    // negotiates an extension.
    let upgrade = upgrade.protocols(protocols.to_vec());
    let call = RouteCall::new(&input, RouteKind::Ws);
    upgrade.on_upgrade(move |socket| async move { handler(call, socket).await })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use tokio::time::Instant;

    use kn_routes::module::ModuleRoute;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::actions::test_support::context;

    fn c(key: &str, acts_for: bool) -> Claimed<'_> {
        Claimed {
            key,
            acts_for,
            pth: false,
        }
    }

    fn declared(key: &str, kind: kn_routes::Kind, access: Access, max_body_bytes: u64) -> ModuleRoute {
        ModuleRoute {
            key: key.to_owned(),
            path: "/".to_owned(),
            methods: Vec::new(),
            access,
            kind,
            acts_for: false,
            oauth_resource: false,
            principal: false,
            delegated_callers: false,
            request_headers: Vec::new(),
            timeout_ms: 10_000,
            max_body_bytes,
            answer: None,
            response_mode: kn_routes::module::ResponseMode::Buffered,
            tree: None,
        }
    }

    fn route_claims(key: &str, public: bool) -> serde_json::Value {
        let mut claims = json!({
            "sub": "0193f5a2-7000-7000-8000-000000000a01",
            "tenant_id": "0193f5a2-7000-7000-8000-000000000001",
            "tenant_slug": "acme",
            "route": {"key": key, "url": "https://platform.example/acme/modules/acc/x"},
        });
        if !public {
            claims["caller"] = json!({"sub": "0193f5a2-7000-7000-8000-0000000000c1", "user_type": "INTERNAL"});
        }
        claims
    }

    fn request(method: Method, uri: &str, headers: &[(&str, &str)]) -> http::request::Parts {
        let mut builder = http::Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(()).unwrap().into_parts().0
    }

    fn input(parts: http::request::Parts, body: &[u8], public: bool, token: Option<&str>) -> RouteInput {
        let claims = route_claims("hook", public);
        let ctx = context(claims, token);
        let route = ctx.verified.route().unwrap();
        RouteInput {
            ctx,
            parts,
            body: Bytes::copy_from_slice(body),
            route,
            public,
            timeout: Some(Duration::from_secs(10)),
            keepalive: Duration::from_secs(30),
            in_flight: None,
            principal: false,
        }
    }

    /// C17: the claim's key picks the handler; no claim or an unknown key is `404`; the route's
    /// own `maxBodyBytes` is `413`.
    #[test]
    fn dispatch_by_the_route_claim() {
        let mut routes = BTreeMap::new();
        routes.insert("small".to_owned(), (RouteKind::Http, "small endpoint"));
        routes.insert("large".to_owned(), (RouteKind::Http, "large endpoint"));
        let caps = ModuleRoutesFile {
            routes: vec![
                declared("small", kn_routes::Kind::Http, Access::Public, 4),
                declared("large", kn_routes::Kind::Http, Access::Public, 1024),
            ],
        };
        assert_eq!(
            pick(&routes, Some(&caps), Some(c("large", false)), 10),
            Ok("large endpoint")
        );
        assert_eq!(
            pick(&routes, Some(&caps), Some(c("small", false)), 4),
            Ok("small endpoint")
        );
        assert_eq!(
            pick(&routes, Some(&caps), Some(c("small", false)), 5),
            Err(StatusCode::PAYLOAD_TOO_LARGE)
        );
        assert_eq!(
            pick(&routes, Some(&caps), Some(c("other", false)), 0),
            Err(StatusCode::NOT_FOUND)
        );
        assert_eq!(pick(&routes, Some(&caps), None, 0), Err(StatusCode::NOT_FOUND));
        assert_eq!(
            pick(&routes, None, Some(c("large", false)), 0),
            Err(StatusCode::NOT_FOUND)
        );
    }

    /// C17, R3: a public route's headers are untrusted and their `Debug` names only; a required
    /// route's are the allowlist, typed, with the caller.
    #[tokio::test]
    async fn public_headers_are_untrusted_and_debug_prints_names() {
        let parts = request(
            Method::POST,
            "/routes/hook?a=1",
            &[
                ("stripe-signature", "t=1,v1=topsecretsignature"),
                ("authorization", "Bearer assertion-value"),
                ("kn-access-token", "token-value"),
                ("content-type", "application/json"),
            ],
        );
        let call = RouteCall::new(&input(parts, b"{}", true, Some("token")), RouteKind::Http);
        assert!(call.caller().is_none());
        let RouteHeaders::Untrusted(headers) = call.headers() else {
            panic!("untrusted")
        };
        assert_eq!(headers.get("stripe-signature").unwrap(), "t=1,v1=topsecretsignature");
        assert!(headers.get("authorization").is_none());
        assert!(headers.get("kn-access-token").is_none());
        let debug = format!("{headers:?}");
        assert!(debug.contains("stripe-signature"));
        assert!(!debug.contains("topsecretsignature"));

        let parts = request(
            Method::GET,
            "/routes/items",
            &[("accept", "text/csv"), ("x-other", "dropped"), ("last-event-id", "7")],
        );
        let call = RouteCall::new(&input(parts, b"", false, Some("token")), RouteKind::Http);
        assert_eq!(call.caller().unwrap().user_type, "INTERNAL");
        let RouteHeaders::Allowed(allowed) = call.headers() else {
            panic!("allowed")
        };
        assert_eq!(allowed.accept.as_deref(), Some("text/csv"));
        assert_eq!(call.last_event_id(), Some("7"));
    }

    async fn sse_plain_status(answer: RouteAnswer) -> (StatusCode, Option<HeaderValue>, Bytes) {
        let parts = request(Method::POST, "/routes/x", &[]);
        let answer = Arc::new(std::sync::Mutex::new(Some(answer)));
        let response = sse_call(input(parts, b"", false, Some("token")), &move |_call| {
            let answer = answer.lock().unwrap().take().unwrap();
            async move { Err::<futures::stream::Empty<SseEvent>, _>(Box::new(answer)) }
        })
        .await;
        let status = response.status();
        let content_type = response.headers().get(header::CONTENT_TYPE).cloned();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, content_type, body)
    }

    /// Kn-dev spec p5/14 C8: an `sse` handler may answer plainly with a non-`2xx` and any body.
    #[tokio::test]
    async fn sse_handler_may_answer_plain() {
        let (status, content_type, body) =
            sse_plain_status(RouteAnswer::new(StatusCode::BAD_REQUEST, "application/json", "{}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(content_type.unwrap(), "application/json");
        assert_eq!(&body[..], b"{}");
        let (status, ..) = sse_plain_status(RouteAnswer::empty(StatusCode::METHOD_NOT_ALLOWED)).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    }

    /// Kn-dev spec p5/14 C8: a plain `2xx` of an `sse` handler is only `202` with an empty body
    /// and `text/event-stream`.
    #[tokio::test]
    async fn plain_2xx_from_sse_needs_202_and_empty_body() {
        let accepted = RouteAnswer {
            content_type: Some("text/event-stream".to_owned()),
            ..RouteAnswer::empty(StatusCode::ACCEPTED)
        };
        let (status, content_type, body) = sse_plain_status(accepted).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(content_type.unwrap(), "text/event-stream");
        assert!(body.is_empty());
        for refused in [
            RouteAnswer::empty(StatusCode::ACCEPTED),
            RouteAnswer::new(StatusCode::ACCEPTED, "text/event-stream", "data: x\n\n"),
            RouteAnswer::new(StatusCode::OK, "text/event-stream", ""),
            RouteAnswer::new(StatusCode::OK, "application/json", "{}"),
        ] {
            assert_eq!(sse_plain_status(refused).await.0, StatusCode::INTERNAL_SERVER_ERROR);
        }
    }

    async fn streamed(answer: RouteAnswer) -> Response {
        let parts = request(Method::GET, "/routes/x", &[]);
        let answer = Arc::new(std::sync::Mutex::new(Some(answer)));
        http_call(input(parts, b"", false, Some("token")), &move |_call| {
            let answer = answer.lock().unwrap().take().unwrap();
            async move { answer }
        })
        .await
    }

    fn chunks(parts: &[&'static [u8]]) -> impl Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static {
        futures::stream::iter(parts.iter().map(|p| Ok(Bytes::from_static(p))).collect::<Vec<_>>())
    }

    /// Kn-dev spec p4/16: a streamed answer is sent with its `Content-Length` and never collected;
    /// `.header` keeps working; the type and encoding rules hold.
    #[tokio::test]
    async fn stream_answer_sends_its_length() {
        let answer = RouteAnswer::stream(StatusCode::OK, "application/octet-stream", 6, chunks(&[b"abc", b"def"]))
            .header(
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("attachment; filename=\"a.bin\""),
            )
            .header(header::CONTENT_LANGUAGE, HeaderValue::from_static("en"));
        assert_eq!(
            answer.content_disposition.as_deref(),
            Some("attachment; filename=\"a.bin\"")
        );
        let response = streamed(answer).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_LENGTH], "6");
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/octet-stream");
        assert_eq!(
            response.headers()[header::CONTENT_DISPOSITION],
            "attachment; filename=\"a.bin\""
        );
        assert_eq!(response.headers()[header::CONTENT_LANGUAGE], "en");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&body[..], b"abcdef");

        // The same rules as a bytes answer.
        for content_type in ["text/html", "text/event-stream", "image/svg+xml"] {
            let answer = RouteAnswer::stream(StatusCode::OK, content_type, 1, chunks(&[b"x"]));
            assert_eq!(
                streamed(answer).await.status(),
                StatusCode::INTERNAL_SERVER_ERROR,
                "{content_type}"
            );
        }
        let encoded = RouteAnswer::stream(StatusCode::OK, "application/octet-stream", 1, chunks(&[b"x"]))
            .header(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        assert_eq!(streamed(encoded).await.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let framed = RouteAnswer::stream(StatusCode::OK, "application/octet-stream", 1, chunks(&[b"x"]))
            .header(header::CONTENT_LENGTH, HeaderValue::from_static("1"));
        assert_eq!(streamed(framed).await.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let none = RouteAnswer::stream(StatusCode::NO_CONTENT, "application/octet-stream", 0, chunks(&[]));
        assert_eq!(streamed(none).await.status(), StatusCode::INTERNAL_SERVER_ERROR);
        // A clone shares the one body: the second send is refused.
        let answer = RouteAnswer::stream(StatusCode::OK, "application/octet-stream", 1, chunks(&[b"x"]));
        let copy = answer.clone();
        assert_eq!(streamed(answer).await.status(), StatusCode::OK);
        assert_eq!(streamed(copy).await.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// Kn-dev spec p4/16: a body longer or shorter than its declared length ends with an error,
    /// never a clean short end; an error of the body passes on.
    #[tokio::test]
    async fn stream_answer_aborts_on_a_wrong_length() {
        for (declared, parts) in [
            (5, &[b"abc".as_slice(), b"def".as_slice()][..]),
            (7, &[b"abc".as_slice(), b"def".as_slice()][..]),
            (2, &[b"abc".as_slice()][..]),
            (1, &[][..]),
        ] {
            let body = futures::stream::iter(parts.iter().map(|p| Ok(Bytes::copy_from_slice(p))).collect::<Vec<_>>());
            let response = streamed(RouteAnswer::stream(
                StatusCode::OK,
                "application/octet-stream",
                declared,
                body,
            ))
            .await;
            assert_eq!(response.status(), StatusCode::OK);
            let mut body = response.into_body().into_data_stream();
            let mut sent = 0u64;
            let mut failed = false;
            while let Some(chunk) = body.next().await {
                match chunk {
                    Ok(chunk) => sent += chunk.len() as u64,
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            }
            assert!(failed, "{declared}: ended cleanly");
            assert!(sent <= declared, "{declared}: sent {sent}");
        }
        let broken = futures::stream::iter([Ok(Bytes::from_static(b"ab")), Err(std::io::Error::other("store gone"))]);
        let response = streamed(RouteAnswer::stream(
            StatusCode::OK,
            "application/octet-stream",
            4,
            broken,
        ))
        .await;
        assert!(axum::body::to_bytes(response.into_body(), usize::MAX).await.is_err());
    }

    /// C17: `1xx`, `3xx`, refused media types and any `Content-Encoding` are the author's bug.
    #[tokio::test]
    async fn refused_answer_types_and_encodings() {
        let answer_status = |answer: RouteAnswer| async move {
            let parts = request(Method::GET, "/routes/x", &[]);
            let answer = Arc::new(std::sync::Mutex::new(Some(answer)));
            http_call(input(parts, b"", false, Some("token")), &move |_call| {
                let answer = answer.lock().unwrap().take().unwrap();
                async move { answer }
            })
            .await
            .status()
        };
        for content_type in [
            "text/html; charset=utf-8",
            "application/xhtml+xml",
            "image/svg+xml",
            "application/xml",
            "text/xml",
            "application/atom+xml",
            "text/javascript",
            "application/javascript",
            "application/x-javascript",
            "TEXT/CSS",
            "text/event-stream",
        ] {
            assert_eq!(
                answer_status(RouteAnswer::new(StatusCode::OK, content_type, "x")).await,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{content_type}"
            );
        }
        for status in [StatusCode::CONTINUE, StatusCode::FOUND, StatusCode::MOVED_PERMANENTLY] {
            assert_eq!(
                answer_status(RouteAnswer::empty(status)).await,
                StatusCode::INTERNAL_SERVER_ERROR
            );
        }
        let mut encoded = RouteAnswer::new(StatusCode::OK, "text/plain", "x");
        encoded
            .headers
            .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        assert_eq!(answer_status(encoded).await, StatusCode::INTERNAL_SERVER_ERROR);
        let untyped = RouteAnswer {
            content_type: None,
            ..RouteAnswer::new(StatusCode::OK, "text/plain", "body")
        };
        assert_eq!(answer_status(untyped).await, StatusCode::INTERNAL_SERVER_ERROR);

        for ok in ["text/csv", "application/json", "application/pdf", "image/png"] {
            assert_eq!(
                answer_status(RouteAnswer::new(StatusCode::OK, ok, "x")).await,
                StatusCode::OK,
                "{ok}"
            );
        }
        assert_eq!(
            answer_status(RouteAnswer::empty(StatusCode::NOT_FOUND)).await,
            StatusCode::NOT_FOUND
        );
    }

    /// C17: the body reaches the handler byte for byte, with the raw rest and query.
    #[tokio::test]
    async fn raw_body_reaches_the_handler() {
        let bytes: Vec<u8> = vec![0xff, 0x00, 0xfe, b'\r', b'\n', 0x80];
        let parts = request(Method::POST, "/routes/a%2Fb/c?x=1%202&y=%E2%9C%93", &[]);
        let seen = Arc::new(std::sync::Mutex::new(None));
        let keep = seen.clone();
        let response = http_call(input(parts, &bytes, true, Some("token")), &move |call: RouteCall| {
            *keep.lock().unwrap() = Some((
                call.body().clone(),
                call.rest().to_owned(),
                call.query().map(str::to_owned),
                call.query_pairs(),
                call.method().clone(),
            ));
            async { RouteAnswer::new(StatusCode::OK, "application/octet-stream", vec![1u8, 2, 3]) }
        })
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let (body, rest, query, pairs, method) = seen.lock().unwrap().take().unwrap();
        assert_eq!(&body[..], &bytes[..]);
        assert_eq!(rest, "/a%2Fb/c");
        assert_eq!(query.as_deref(), Some("x=1%202&y=%E2%9C%93"));
        assert_eq!(
            pairs,
            vec![
                ("x".to_owned(), "1 2".to_owned()),
                ("y".to_owned(), "\u{2713}".to_owned())
            ]
        );
        assert_eq!(method, Method::POST);
        let answered = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&answered[..], &[1, 2, 3]);
    }

    /// kn-dev spec p4/12 C33: the signed claim's `ui` reaches the handler, and a claim without it
    /// (an older platform) is still a route call.
    #[test]
    fn route_ui_exposed() {
        let call = |ui: Option<&str>| {
            let mut claims = route_claims("hook", false);
            if let Some(ui) = ui {
                claims["route"]["ui"] = json!(ui);
            }
            let ctx = context(claims, Some("token"));
            let route = ctx.verified.route().unwrap();
            let input = RouteInput {
                ctx,
                parts: request(Method::POST, "/routes/hook", &[]),
                body: Bytes::new(),
                route,
                public: false,
                timeout: Some(Duration::from_secs(10)),
                keepalive: Duration::from_secs(30),
                in_flight: None,
                principal: false,
            };
            RouteCall::new(&input, RouteKind::Http)
        };
        let with = call(Some("https://app.example/acme"));
        assert_eq!(with.ui(), Some("https://app.example/acme"));
        assert_eq!(with.route().ui.as_deref(), Some("https://app.example/acme"));
        assert_eq!(with.route().key, "hook");
        assert_eq!(call(None).ui(), None);
    }

    /// kn-dev spec p4/12: a route call's settings are the signed claim's `route.settings`, typed
    /// as an action's are; without the member they are `{}`, and a body cannot set them.
    #[test]
    fn route_settings_from_the_claim() {
        #[derive(serde::Deserialize, Debug, PartialEq)]
        #[serde(rename_all = "camelCase")]
        struct Settings {
            success_path: String,
        }
        let call = |settings: Option<serde_json::Value>, body: &[u8]| {
            let mut claims = route_claims("hook", false);
            if let Some(settings) = settings {
                claims["route"]["settings"] = settings;
            }
            let ctx = context(claims, Some("token"));
            let route = ctx.verified.route().unwrap();
            let input = RouteInput {
                ctx,
                parts: request(Method::POST, "/routes/hook", &[("content-type", "application/json")]),
                body: Bytes::copy_from_slice(body),
                route,
                public: false,
                timeout: Some(Duration::from_secs(10)),
                keepalive: Duration::from_secs(30),
                in_flight: None,
                principal: false,
            };
            RouteCall::new(&input, RouteKind::Http)
        };
        let with = call(Some(json!({"successPath": "/m/acc/done"})), b"{}");
        assert_eq!(with.settings()["successPath"], "/m/acc/done");
        assert_eq!(
            with.settings_as::<Settings>().unwrap(),
            Settings {
                success_path: "/m/acc/done".to_owned()
            }
        );
        // No member: `{}`, whatever the caller's body says, and the typed read fails as an
        // action's does.
        let without = call(None, br#"{"settings": {"successPath": "/evil"}}"#);
        assert!(without.settings().is_empty());
        assert!(without.settings_as::<Settings>().is_err());
        assert!(
            call(Some(json!({"successPath": 7})), b"")
                .settings_as::<Settings>()
                .is_err()
        );
    }

    /// Kn-dev spec p5/01 C20: an acting route's call says so, and its platform client is the
    /// call's token, which the platform made the caller's delegated token.
    #[test]
    fn acts_for_gives_the_delegated_platform_client() {
        let parts = || request(Method::POST, "/routes/mcp", &[]);
        let acting = |acts: bool, kind| {
            let mut claims = route_claims("hook", false);
            if acts {
                claims["route"]["actsFor"] = json!("caller");
            }
            let ctx = context(claims, Some("delegated-token"));
            let route = ctx.verified.route().unwrap();
            RouteCall::new(
                &RouteInput {
                    ctx,
                    parts: parts(),
                    body: Bytes::new(),
                    route,
                    public: false,
                    timeout: Some(Duration::from_secs(10)),
                    keepalive: Duration::from_secs(30),
                    in_flight: None,
                    principal: false,
                },
                kind,
            )
        };
        for kind in [RouteKind::Http, RouteKind::Sse] {
            let call = acting(true, kind);
            assert!(call.acts_for(), "{kind}");
            assert!(call.platform().is_some(), "{kind}");
            assert!(!acting(false, kind).acts_for(), "{kind}");
        }
    }

    /// Kn-dev spec p5/01 C20: a claim whose `actsFor` differs from the declaration is `401`,
    /// both ways.
    #[test]
    fn acts_for_claim_must_match_the_declaration() {
        let mut routes = BTreeMap::new();
        routes.insert("acting".to_owned(), (RouteKind::Http, "acting endpoint"));
        routes.insert("own".to_owned(), (RouteKind::Http, "own endpoint"));
        let mut acting = declared(
            "acting",
            kn_routes::Kind::Http,
            Access::Required {
                permission: "ACC__USE".into(),
            },
            1024,
        );
        acting.acts_for = true;
        let caps = ModuleRoutesFile {
            routes: vec![
                acting,
                declared(
                    "own",
                    kn_routes::Kind::Http,
                    Access::Required {
                        permission: "ACC__USE".into(),
                    },
                    1024,
                ),
            ],
        };
        assert_eq!(
            pick(&routes, Some(&caps), Some(c("acting", true)), 0),
            Ok("acting endpoint")
        );
        assert_eq!(pick(&routes, Some(&caps), Some(c("own", false)), 0), Ok("own endpoint"));
        assert_eq!(
            pick(&routes, Some(&caps), Some(c("acting", false)), 0),
            Err(StatusCode::UNAUTHORIZED)
        );
        assert_eq!(
            pick(&routes, Some(&caps), Some(c("own", true)), 0),
            Err(StatusCode::UNAUTHORIZED)
        );
    }

    /// Kn-dev spec p5/01 C27: an acting route call whose route declares `principal`, with the two
    /// tokens as the router admitted them.
    fn principal_call(declared: bool, principal: Option<&str>, kind: RouteKind) -> RouteCall {
        let mut claims = route_claims("checkout", false);
        claims["route"]["actsFor"] = json!("caller");
        if principal.is_some() {
            claims["pth"] = json!("pth");
        }
        let ctx = crate::actions::test_support::context_with_principal(claims, "delegated-token", principal);
        let route = ctx.verified.route().unwrap();
        RouteCall::new(
            &RouteInput {
                ctx,
                parts: request(Method::POST, "/routes/checkout", &[]),
                body: Bytes::new(),
                route,
                public: false,
                principal: declared,
                timeout: Some(Duration::from_secs(10)),
                keepalive: Duration::from_secs(30),
                in_flight: None,
            },
            kind,
        )
    }

    /// Kn-dev spec p5/01 C27: `principal()` is a second client with the principal token.
    #[test]
    fn principal_gives_a_separate_client() {
        let call = principal_call(true, Some("principal-token"), RouteKind::Http);
        assert!(call.has_principal());
        assert_eq!(call.principal().unwrap().bearer(), "principal-token");
        assert_eq!(call.platform().unwrap().bearer(), "delegated-token");
        // Its deadline is `platform()`'s.
        assert_eq!(call.principal().unwrap().deadline, call.platform().unwrap().deadline);
    }

    /// Kn-dev spec p5/01 C27: the principal token is a `Secret`: never in a `Debug`.
    #[test]
    fn the_principal_token_is_kept_redacted() {
        let call = principal_call(true, Some("principal-token-xyz"), RouteKind::Http);
        let kept = call.context().principal_token.as_ref().unwrap();
        assert!(!format!("{kept:?}").contains("principal-token-xyz"));
        assert_eq!(kept.expose(), "principal-token-xyz");
    }

    /// Kn-dev spec p5/01 C27: on a principal route `platform()` is still the delegated token.
    #[test]
    fn platform_stays_the_delegated_token_on_a_principal_route() {
        let call = principal_call(true, Some("principal-token"), RouteKind::Http);
        assert!(call.acts_for());
        assert_eq!(call.platform().unwrap().bearer(), "delegated-token");
        assert_ne!(call.platform().unwrap().bearer(), call.principal().unwrap().bearer());
    }

    /// Kn-dev spec p5/01 C27: no declaration, no principal client, even with a token; and an
    /// `sse` or `ws` kind never has one.
    #[test]
    fn principal_is_none_without_the_declaration() {
        assert!(
            principal_call(false, Some("principal-token"), RouteKind::Http)
                .principal()
                .is_none()
        );
        assert!(principal_call(false, None, RouteKind::Http).principal().is_none());
        assert!(principal_call(true, None, RouteKind::Http).principal().is_none());
        assert!(
            principal_call(true, Some("principal-token"), RouteKind::Sse)
                .principal()
                .is_none()
        );
        assert!(
            principal_call(true, Some("principal-token"), RouteKind::Ws)
                .principal()
                .is_none()
        );
    }

    /// Kn-dev spec p5/01 C27: a call whose `pth` presence differs from the route's `principal`
    /// declaration is `401`, both ways.
    #[test]
    fn pth_must_match_the_declaration() {
        let mut routes = BTreeMap::new();
        routes.insert("checkout".to_owned(), (RouteKind::Http, "checkout endpoint"));
        routes.insert("plans".to_owned(), (RouteKind::Http, "plans endpoint"));
        let access = || Access::Required {
            permission: "ACC__USE".into(),
        };
        let mut checkout = declared("checkout", kn_routes::Kind::Http, access(), 1024);
        checkout.acts_for = true;
        checkout.principal = true;
        let mut plans = declared("plans", kn_routes::Kind::Http, access(), 1024);
        plans.acts_for = true;
        let caps = ModuleRoutesFile {
            routes: vec![checkout, plans],
        };
        let claimed = |key, acts_for, pth| Some(Claimed { key, acts_for, pth });
        assert_eq!(
            pick(&routes, Some(&caps), claimed("checkout", true, true), 0),
            Ok("checkout endpoint")
        );
        assert_eq!(
            pick(&routes, Some(&caps), claimed("plans", true, false), 0),
            Ok("plans endpoint")
        );
        // A principal route's call without `pth`.
        assert_eq!(
            pick(&routes, Some(&caps), claimed("checkout", true, false), 0),
            Err(StatusCode::UNAUTHORIZED)
        );
        // `pth` on an acting route that does not declare it.
        assert_eq!(
            pick(&routes, Some(&caps), claimed("plans", true, true), 0),
            Err(StatusCode::UNAUTHORIZED)
        );
    }

    /// C17, C19: a `ws` call has no platform client even with a token; `http` and `sse` do.
    #[test]
    fn ws_calls_have_no_platform_client() {
        let parts = || request(Method::GET, "/routes/socket", &[]);
        let ws = RouteCall::new(&input(parts(), b"", false, Some("token")), RouteKind::Ws);
        assert!(ws.platform().is_none());
        let http = RouteCall::new(&input(parts(), b"", false, Some("token")), RouteKind::Http);
        assert!(http.platform().is_some());
        let sse = RouteCall::new(&input(parts(), b"", false, Some("token")), RouteKind::Sse);
        assert!(sse.platform().is_some());
    }

    /// C18: events as they arrive, then `: keep-alive` after `sse_keepalive` without one, well
    /// inside the platform's stream idle window (spec p4/06 C18).
    #[tokio::test(start_paused = true)]
    async fn sse_keepalive_inside_the_idle_window() {
        let keepalive = Duration::from_secs(30);
        let (sender, receiver) = futures::channel::mpsc::unbounded::<SseEvent>();
        let parts = request(Method::GET, "/routes/feed", &[("last-event-id", "41")]);
        let mut route_input = input(parts, b"", false, Some("token"));
        route_input.keepalive = keepalive;
        let last = Arc::new(std::sync::Mutex::new(None));
        let keep = last.clone();
        let receiver = std::sync::Mutex::new(Some(receiver));
        let response = sse_call(route_input, &move |call: RouteCall| {
            *keep.lock().unwrap() = call.last_event_id().map(str::to_owned);
            let receiver = receiver.lock().unwrap().take().unwrap();
            async move { Ok::<_, Box<RouteAnswer>>(receiver) }
        })
        .await;
        assert_eq!(last.lock().unwrap().as_deref(), Some("41"));
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get(header::CONTENT_TYPE).unwrap(), EVENT_STREAM);
        let mut frames = response.into_body().into_data_stream();

        sender
            .unbounded_send(SseEvent {
                id: Some("42\nevent: forged".into()),
                event: Some("tick".into()),
                data: "one\ntwo".into(),
                retry: Some(Duration::from_millis(1500)),
            })
            .unwrap();
        let first = frames.next().await.unwrap().unwrap();
        assert_eq!(
            &first[..],
            b"id: 42event: forged\nevent: tick\nretry: 1500\ndata: one\ndata: two\n\n"
        );

        let started = Instant::now();
        let comment = frames.next().await.unwrap().unwrap();
        let waited = started.elapsed();
        assert_eq!(&comment[..], KEEP_ALIVE);
        assert!(
            waited >= keepalive && waited < keepalive + Duration::from_secs(1),
            "{waited:?}"
        );
        // Spec p4/06 C18's stream idle timeout (default 300 s) is far above the keep-alive.
        assert!(keepalive < Duration::from_millis(300_000));

        sender.unbounded_send(SseEvent::data("three")).unwrap();
        assert_eq!(&frames.next().await.unwrap().unwrap()[..], b"data: three\n\n");
        drop(sender);
        assert!(frames.next().await.is_none());
    }

    async fn handshake(method: &str, extra: &str, protocols: &'static [&'static str]) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = axum::Router::new().fallback(move |request: axum::extract::Request| async move {
            let (parts, _body) = request.into_parts();
            let protocols: Vec<String> = protocols.iter().map(|p| (*p).to_owned()).collect();
            let handler = Arc::new(|_call: RouteCall, socket: WebSocket| async move { drop(socket) });
            ws_call(input(parts, b"", false, None), &protocols, handler).await
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let request = format!(
            "{method} /routes/socket HTTP/1.1\r\nHost: module.example\r\n{extra}Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if stream.read(&mut byte).await.unwrap() == 0 {
                break;
            }
            head.push(byte[0]);
        }
        String::from_utf8(head).unwrap().to_ascii_lowercase()
    }

    /// C19: the first of the module's protocols the caller offered, never an unoffered one, and
    /// no extension; a non-`GET` or a request without the upgrade headers is `400`.
    #[tokio::test]
    async fn ws_picks_only_an_offered_subprotocol_and_no_extension() {
        let upgrade = "Connection: Upgrade\r\nUpgrade: websocket\r\n";
        let offered = format!(
            "{upgrade}Sec-WebSocket-Protocol: other, chat.v1, chat.v2\r\nSec-WebSocket-Extensions: permessage-deflate\r\n"
        );
        let head = handshake("GET", &offered, &["chat.v2", "chat.v1"]).await;
        assert!(head.starts_with("http/1.1 101"), "{head}");
        assert!(
            head.contains("sec-websocket-accept: s3pplmbitxaq9kygzzhzrbk+xoo="),
            "{head}"
        );
        assert!(head.contains("sec-websocket-protocol: chat.v2\r\n"), "{head}");
        assert!(!head.contains("sec-websocket-extensions"), "{head}");

        let unoffered = format!("{upgrade}Sec-WebSocket-Protocol: graphql-ws\r\n");
        let head = handshake("GET", &unoffered, &["chat.v2"]).await;
        assert!(head.starts_with("http/1.1 101"), "{head}");
        assert!(!head.contains("sec-websocket-protocol"), "{head}");

        let head = handshake("POST", upgrade, &["chat.v2"]).await;
        assert!(head.starts_with("http/1.1 400"), "{head}");
        let head = handshake("GET", "", &["chat.v2"]).await;
        assert!(head.starts_with("http/1.1 400"), "{head}");
    }
}
