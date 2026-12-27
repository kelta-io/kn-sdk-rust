//! The platform client (kn-dev spec p4/10 C24): the platform's public API as the install's
//! principal, with the call's token (or a task's, C12).
//!
//! A [`PlatformClient`] borrows the call it came from, so the token is never kept past the call
//! (spec p4/02 M13). It sends the token only to `api_base`'s origin, below `{tenant_slug}/`
//! (`/api/…`, with [`PlatformClient::request_path`] the issuer base, kn-dev spec p8/06 R18, and
//! with [`PlatformClient::module_get`] and [`PlatformClient::module_bytes`] another module's
//! route, `GET` only, kn-dev spec p8/05 C9),
//! follows no redirect, reads at most [`MAX_ANSWER_BYTES`] of an answer, and gives up at the least of
//! `api_timeout` and the call's remaining time (a task's client: the task's `expiresAt`).

use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use bytes::Bytes;
use futures::future::BoxFuture;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use jiff::Timestamp;
use kn_config::Secret;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use url::Url;
use uuid::Uuid;

use crate::call::CallContext;
use crate::config::ModuleConfig;

/// The most bytes of an answer the client reads (C24).
pub const MAX_ANSWER_BYTES: usize = 8 * 1024 * 1024;

/// The JSON:API media type, sent as `Accept` and `Content-Type`.
pub const JSON_API: &str = "application/vnd.api+json";

/// The media type of an atomic request and its answer (kn-dev spec p10/02 R1).
pub const ATOMIC_MEDIA: &str = "application/vnd.api+json; ext=\"https://jsonapi.org/ext/atomic\"";

/// The code of a `409` on a conditional write whose `If-Match` is no longer the record's `ETag`
/// (kn-dev spec p1/08 R30): [`ClientError::Stale`].
pub const STALE_WRITE: &str = "STALE_WRITE";

/// The code of a `409` on a task that is no longer `PENDING` (spec p4/04 C12, C14).
pub const MODULE_TASK_FINAL: &str = "MODULE_TASK_FINAL";

/// The namespace of a default event id (C24): the UUIDv5, in the URL namespace, of kn-protocol's
/// `module-event.v1` schema id.
pub const EVENT_ID_NAMESPACE: Uuid = Uuid::from_u128(0xd7ba_17b9_e0b9_56ef_97cd_45d2_f31b_724b);

/// The most pages [`PlatformClient::list`] follows.
const MAX_PAGES: usize = 10_000;

/// A default event id (C24): the UUIDv5 in [`EVENT_ID_NAMESPACE`] of the call's
/// `Idempotency-Key` and the event type, each followed by a newline, so a retried call publishes
/// the same event id and the platform dedupes it (spec p4/05 C22).
pub fn event_id(idempotency_key: &str, event_type: &str) -> Uuid {
    Uuid::new_v5(
        &EVENT_ID_NAMESPACE,
        format!("{idempotency_key}\n{event_type}\n").as_bytes(),
    )
}

/// The `ETag` of a resource the platform answered (kn-dev spec p6/02 C21), for
/// [`PlatformClient::update_if_match`]: its `meta.etag` when the answer carries one, else the
/// record API's `ETag` rule (kn-dev spec p1/08 R29) applied to `attributes.updatedAt`: `"` +
/// base64url without padding of the served `updatedAt` + `"`. `None` when the resource has
/// neither.
pub fn etag_of(resource: &Value) -> Option<String> {
    if let Some(tag) = resource.pointer("/meta/etag").and_then(Value::as_str) {
        return Some(tag.to_owned());
    }
    let updated_at = resource.pointer("/attributes/updatedAt").and_then(Value::as_str)?;
    Some(format!(
        "\"{}\"",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(updated_at)
    ))
}

/// One request, as the transport sends it. No `Debug`: the headers carry the token.
pub(crate) struct Outbound {
    pub(crate) method: Method,
    pub(crate) url: Url,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Option<Vec<u8>>,
    pub(crate) timeout: Duration,
    /// The most bytes of the answer read: [`MAX_ANSWER_BYTES`], or less for
    /// [`PlatformClient::module_bytes`] (kn-dev spec p8/05 C5).
    pub(crate) max_body: usize,
}

/// One answer: the status and at most [`MAX_ANSWER_BYTES`] of body.
pub(crate) struct Inbound {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Bytes,
}

/// The `2xx` answer of [`PlatformClient::module_bytes`] (kn-dev spec p8/05 C5): its bytes and its
/// `Content-Type` exactly as the platform sent it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleBytes {
    /// `Content-Type`, as sent; `None` without one.
    pub content_type: Option<String>,
    /// The body, at most the call's bound.
    pub body: Bytes,
}

/// One answer of [`PlatformClient::request_answer`] (kn-dev spec p8/08 R15a): the status, the
/// three headers a UI core's answer admits, and the body, whatever the status.
#[derive(Clone, Debug, PartialEq)]
pub struct Answer {
    /// The status, `2xx` or not.
    pub status: StatusCode,
    /// `ETag`.
    pub etag: Option<String>,
    /// `Location`.
    pub location: Option<String>,
    /// `Content-Type`.
    pub content_type: Option<String>,
    /// The body parsed as JSON; `None` when it is empty or not JSON.
    pub body: Option<Value>,
}

/// Sends a request within its timeout, following no redirect and capping the answer.
pub(crate) trait Transport: Send + Sync {
    fn send(&self, request: Outbound) -> BoxFuture<'static, Result<Inbound, ClientError>>;
}

/// The reqwest transport.
struct Http(reqwest::Client);

impl Transport for Http {
    fn send(&self, request: Outbound) -> BoxFuture<'static, Result<Inbound, ClientError>> {
        let client = self.0.clone();
        Box::pin(async move {
            let timeout = request.timeout;
            tokio::time::timeout(timeout, exchange(client, request))
                .await
                .map_err(|_| ClientError::Timeout)?
        })
    }
}

async fn exchange(client: reqwest::Client, request: Outbound) -> Result<Inbound, ClientError> {
    let mut builder = client.request(request.method, request.url).headers(request.headers);
    if let Some(body) = request.body {
        builder = builder.body(body);
    }
    let max_body = request.max_body.min(MAX_ANSWER_BYTES);
    let mut response = builder.send().await.map_err(transport_error)?;
    let status = response.status();
    let headers = response.headers().clone();
    if response.content_length().is_some_and(|length| length > max_body as u64) {
        return Err(ClientError::TooLarge);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(transport_error)? {
        if body.len() + chunk.len() > max_body {
            return Err(ClientError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Inbound {
        status,
        headers,
        body: Bytes::from(body),
    })
}

fn transport_error(error: reqwest::Error) -> ClientError {
    if error.is_timeout() {
        ClientError::Timeout
    } else {
        ClientError::Transport(error.without_url().to_string())
    }
}

/// The platform's API, shared by every call (C24): `api_base`, `api_timeout` and one HTTP client
/// that follows no redirect.
pub struct Api {
    base: String,
    timeout: Duration,
    transport: Arc<dyn Transport>,
}

impl std::fmt::Debug for Api {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Api")
            .field("base", &self.base)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl Api {
    pub(crate) fn new(config: &ModuleConfig) -> Result<Self, ClientError> {
        Url::parse(&config.api_base).map_err(|_| ClientError::Request("api_base is not a URL".into()))?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .build()
            .map_err(|_| ClientError::Request("the HTTP client cannot be built".into()))?;
        Ok(Self {
            base: config.api_base.trim_end_matches('/').to_owned(),
            timeout: config.api_timeout,
            transport: Arc::new(Http(client)),
        })
    }

    /// An API over another transport (tests).
    #[cfg(test)]
    pub(crate) fn with_transport(base: &str, timeout: Duration, transport: Arc<dyn Transport>) -> Self {
        Self {
            base: base.trim_end_matches('/').to_owned(),
            timeout,
            transport,
        }
    }

    /// `api_base`.
    pub fn base(&self) -> &str {
        &self.base
    }

    /// `api_timeout`.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }
}

/// The token a client sends: the call's, borrowed, or a copy of a task's current one.
enum Token<'a> {
    Call(&'a Secret<String>),
    Task(Secret<String>),
}

impl Token<'_> {
    fn expose(&self) -> &str {
        match self {
            Self::Call(token) => token.expose(),
            Self::Task(token) => token.expose(),
        }
    }
}

/// A client of the platform's API bound to one call's token (C24).
///
/// It borrows the call, so it cannot outlive the handler and the token is never kept past the
/// call (spec p4/02 M13):
///
/// ```
/// # use kn_module::{Call, PlatformClient};
/// fn client(call: &Call<()>) -> Option<PlatformClient<'_>> {
///     call.platform()
/// }
/// ```
///
/// Keeping it past the call does not compile:
///
/// ```compile_fail
/// # use kn_module::{Call, PlatformClient};
/// fn keep(call: Call<()>) -> PlatformClient<'static> {
///     call.platform().unwrap()
/// }
/// ```
///
/// The token is a [`Secret`]: the client has no `Debug`, and nothing it returns carries the
/// token.
pub struct PlatformClient<'a> {
    api: &'a Api,
    token: Token<'a>,
    tenant_slug: &'a str,
    traceparent: Option<&'a str>,
    pub(crate) deadline: Option<tokio::time::Instant>,
    idempotency_key: Option<&'a str>,
    run_id: Option<Uuid>,
}

impl<'call> PlatformClient<'call> {
    /// The client of a call: `None` when the call carries no token or no tenant. `deadline` is
    /// when the platform stops waiting for the call; `run` is an action's `runId` (the default
    /// `run` of [`PlatformClient::publish`]).
    pub(crate) fn for_call(ctx: &'call Arc<CallContext>, deadline: Option<Instant>, run: Option<Uuid>) -> Option<Self> {
        let token = ctx.access_token.as_ref()?;
        let tenant_slug = ctx.tenant_slug.as_deref()?;
        Some(Self {
            api: &ctx.api,
            token: Token::Call(token),
            tenant_slug,
            traceparent: ctx.traceparent.as_deref(),
            deadline: deadline.map(tokio::time::Instant::from_std),
            idempotency_key: ctx.idempotency_key.as_deref(),
            run_id: run,
        })
    }

    /// The token this client sends (tests only).
    #[cfg(test)]
    pub(crate) fn bearer(&self) -> &str {
        self.token.expose()
    }

    /// The principal client of an acting route call that declares `principal` (kn-dev spec p5/01
    /// C27): the call's `Kn-Principal-Token`, bound by `pth`; `None` when the call carries none.
    pub(crate) fn for_principal(ctx: &'call Arc<CallContext>, deadline: Option<Instant>) -> Option<Self> {
        let token = ctx.principal_token.as_ref()?;
        let tenant_slug = ctx.tenant_slug.as_deref()?;
        Some(Self {
            api: &ctx.api,
            token: Token::Call(token),
            tenant_slug,
            traceparent: ctx.traceparent.as_deref(),
            deadline: deadline.map(tokio::time::Instant::from_std),
            idempotency_key: ctx.idempotency_key.as_deref(),
            run_id: None,
        })
    }

    /// A task's client (C12): its current token, and the task's `expiresAt` as the deadline.
    pub(crate) fn for_task(
        api: &'call Api,
        tenant_slug: &'call str,
        token: Secret<String>,
        deadline: tokio::time::Instant,
        traceparent: Option<&'call str>,
    ) -> Self {
        Self {
            api,
            token: Token::Task(token),
            tenant_slug,
            traceparent,
            deadline: Some(deadline),
            idempotency_key: None,
            run_id: None,
        }
    }
}

impl PlatformClient<'_> {
    /// The deadline of the next request: the least of `api_timeout` and the time left before the
    /// call's (or the task's) deadline.
    pub fn timeout(&self) -> Duration {
        match self.deadline {
            Some(deadline) => self
                .api
                .timeout
                .min(deadline.saturating_duration_since(tokio::time::Instant::now())),
            None => self.api.timeout,
        }
    }

    /// `{api_base}/{tenant_slug}/api/{segments…}`, each segment percent-encoded.
    fn url(&self, segments: &[&str]) -> Result<Url, ClientError> {
        let mut url = Url::parse(&self.api.base).map_err(|_| ClientError::Request("api_base is not a URL".into()))?;
        url.path_segments_mut()
            .map_err(|()| ClientError::Request("api_base cannot have a path".into()))?
            .pop_if_empty()
            .push(self.tenant_slug)
            .push("api")
            .extend(segments);
        Ok(url)
    }

    fn origin(&self) -> Result<url::Origin, ClientError> {
        Url::parse(&self.api.base)
            .map(|url| url.origin())
            .map_err(|_| ClientError::Request("api_base is not a URL".into()))
    }

    async fn send(&self, method: Method, url: Url, body: Option<Vec<u8>>) -> Result<Inbound, ClientError> {
        self.send_if(method, url, body, None).await
    }

    /// [`Self::send`] with an optional `If-Match` (kn-dev spec p6/02 C21).
    async fn send_if(
        &self,
        method: Method,
        url: Url,
        body: Option<Vec<u8>>,
        if_match: Option<&str>,
    ) -> Result<Inbound, ClientError> {
        let inbound = self.exchange(method, url, body, if_match).await?;
        if inbound.status.is_success() {
            Ok(inbound)
        } else {
            Err(api_error(&inbound))
        }
    }

    /// One request with the token, `Accept`, `traceparent` and an optional `If-Match`, whatever
    /// the answer's status. The caller sets no other header.
    async fn exchange(
        &self,
        method: Method,
        url: Url,
        body: Option<Vec<u8>>,
        if_match: Option<&str>,
    ) -> Result<Inbound, ClientError> {
        self.exchange_with(method, url, body, if_match, JSON_API, MAX_ANSWER_BYTES)
            .await
    }

    /// [`Self::exchange`] with its `Accept` and the most bytes of the answer read.
    async fn exchange_with(
        &self,
        method: Method,
        url: Url,
        body: Option<Vec<u8>>,
        if_match: Option<&str>,
        accept: &'static str,
        max_body: usize,
    ) -> Result<Inbound, ClientError> {
        self.exchange_full(method, url, body, if_match, accept, max_body, JSON_API, None)
            .await
    }

    /// [`Self::exchange_with`] with the body's `Content-Type` and an `Idempotency-Key`.
    #[allow(clippy::too_many_arguments)]
    async fn exchange_full(
        &self,
        method: Method,
        url: Url,
        body: Option<Vec<u8>>,
        if_match: Option<&str>,
        accept: &'static str,
        max_body: usize,
        content_type: &'static str,
        key: Option<&str>,
    ) -> Result<Inbound, ClientError> {
        let timeout = self.timeout();
        if timeout.is_zero() {
            return Err(ClientError::Timeout);
        }
        let mut headers = HeaderMap::new();
        let mut authorization = HeaderValue::from_str(&format!("Bearer {}", self.token.expose()))
            .map_err(|_| ClientError::Request("the token is not a header value".into()))?;
        authorization.set_sensitive(true);
        headers.insert(http::header::AUTHORIZATION, authorization);
        headers.insert(http::header::ACCEPT, HeaderValue::from_static(accept));
        if body.is_some() {
            headers.insert(http::header::CONTENT_TYPE, HeaderValue::from_static(content_type));
        }
        if let Some(key) = key {
            let value = HeaderValue::from_str(key)
                .map_err(|_| ClientError::Request("the idempotency key is not a header value".into()))?;
            headers.insert("idempotency-key", value);
        }
        if let Some(value) = self.traceparent.and_then(|value| HeaderValue::from_str(value).ok()) {
            headers.insert("traceparent", value);
        }
        if let Some(tag) = if_match {
            let value = HeaderValue::from_str(tag)
                .map_err(|_| ClientError::Request("the ETag is not a header value".into()))?;
            headers.insert(http::header::IF_MATCH, value);
        }
        self.api
            .transport
            .send(Outbound {
                method,
                url,
                headers,
                body,
                timeout,
                max_body,
            })
            .await
    }

    async fn document(&self, method: Method, url: Url, body: Option<Vec<u8>>) -> Result<Value, ClientError> {
        let inbound = self.send(method, url, body).await?;
        if inbound.body.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&inbound.body).map_err(|_| ClientError::Answer("the answer is not JSON".into()))
    }

    /// `method` of `/api/{segments…}` with `query` (pairs appended in order) and an optional
    /// JSON:API `body`: the answer's document, [`Value::Null`] for an empty `2xx` (kn-dev spec
    /// p5/14 C13). One request: no page is followed.
    ///
    /// # Errors
    /// [`ClientError`].
    pub async fn request(
        &self,
        method: Method,
        segments: &[&str],
        query: &[(String, String)],
        body: Option<&Value>,
    ) -> Result<Value, ClientError> {
        let mut url = self.url(segments)?;
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        let body = body
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|_| ClientError::Request("the body is not JSON".into()))?;
        self.document(method, url, body).await
    }

    /// `method` of `{api_base}/{tenant_slug}{path}` with `query` and an optional JSON:API `body`:
    /// the answer's document, [`Value::Null`] for an empty `2xx` (kn-dev spec p8/06 R18). Unlike
    /// [`Self::request`] it reaches the whole tenant base, not only `/api/`: kn-identity's
    /// JSON:API routes live on the issuer base (`/{slug}/connected-app-grants`).
    ///
    /// `path` is the part after the slug, already percent-encoded (`/connected-app-grants`,
    /// `/api/contacts/c-1`). It is refused before any request ([`ClientError::Request`]) unless it
    /// is absolute (one leading `/`), every segment is non-empty and none is `.` or `..` (also
    /// percent-encoded, `%2e`), no segment holds an encoded `/` or `\` (`%2F`, `%5C`), it has no
    /// `\`, `?`, `#` or control character, and it does not begin with `/modules/` (no module route
    /// is open to delegated use, p8/06 R7). The token goes only to `api_base`'s origin, and no
    /// redirect is followed (C24).
    ///
    /// # Errors
    /// [`ClientError`].
    pub async fn request_path(
        &self,
        method: Method,
        path: &str,
        query: &[(String, String)],
        body: Option<&Value>,
    ) -> Result<Value, ClientError> {
        let mut url = self.slug_url(path)?;
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        let body = body
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|_| ClientError::Request("the body is not JSON".into()))?;
        self.document(method, url, body).await
    }

    /// `GET {api_base}/{tenant_slug}/modules/{module}{path}` with `query`: the answer's JSON:API
    /// document (kn-dev spec p8/05 C5, C9; p8/06 R7, R18). The one way a module reaches another
    /// module's route with the call's token, and only with `GET`: the platform admits a delegated
    /// token on the `GET` of a `delegatedCallers` route its install consented to, and never
    /// forwards it. `module` is a module id; `path` is below the module's prefix, already
    /// percent-encoded, and meets [`Self::request_path`]'s rules (`""` or absolute, no dot
    /// segment, no encoded separator, no `\`, `?`, `#` or control character). Anything else is
    /// refused before any request ([`ClientError::Request`]). Which modules and routes a caller
    /// may name is the caller's to decide (kn-mcp names only the operations its contract lists).
    ///
    /// # Errors
    /// [`ClientError`].
    pub async fn module_get(&self, module: &str, path: &str, query: &[(String, String)]) -> Result<Value, ClientError> {
        let url = self.module_url(module, path, query)?;
        self.document(Method::GET, url, None).await
    }

    /// [`Self::module_get`] of a route whose `2xx` answer is not JSON (a file's bytes, kn-dev spec
    /// p8/05 C5): the bytes and the answer's `Content-Type` exactly. It sends `Accept: */*`,
    /// refuses a `Content-Length` over `max_bytes` before it reads the body, and stops reading at
    /// `max_bytes` ([`ClientError::TooLarge`] either way). A non-`2xx` answer is
    /// [`ClientError::Api`], as for every call.
    ///
    /// # Errors
    /// [`ClientError`].
    pub async fn module_bytes(
        &self,
        module: &str,
        path: &str,
        query: &[(String, String)],
        max_bytes: usize,
    ) -> Result<ModuleBytes, ClientError> {
        let url = self.module_url(module, path, query)?;
        let inbound = self
            .exchange_with(Method::GET, url, None, None, "*/*", max_bytes)
            .await?;
        if !inbound.status.is_success() {
            return Err(api_error(&inbound));
        }
        let content_type = inbound
            .headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        Ok(ModuleBytes {
            content_type,
            body: inbound.body,
        })
    }

    /// `{api_base}/{tenant_slug}/modules/{module}{path}?{query}`, checked as [`Self::module_get`]
    /// says.
    fn module_url(&self, module: &str, path: &str, query: &[(String, String)]) -> Result<Url, ClientError> {
        if !kn_jose::call::is_module_id(module) {
            return Err(ClientError::Request("the module is not a module id".into()));
        }
        if !path.is_empty() {
            check_segments(path)?;
        }
        let mut url = Url::parse(&self.api.base).map_err(|_| ClientError::Request("api_base is not a URL".into()))?;
        url.path_segments_mut()
            .map_err(|()| ClientError::Request("api_base cannot have a path".into()))?
            .pop_if_empty()
            .push(self.tenant_slug)
            .push("modules")
            .push(module);
        let prefix = url.path().to_owned();
        url.set_path(&format!("{prefix}{path}"));
        if url.origin() != self.origin()? || !url.path().starts_with(&prefix) {
            return Err(ClientError::Request("the path leaves the module's prefix".into()));
        }
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        Ok(url)
    }

    /// `{api_base}/{tenant_slug}{path}` for a `path` that [`check_slug_path`] accepts, on
    /// `api_base`'s origin and below the slug.
    fn slug_url(&self, path: &str) -> Result<Url, ClientError> {
        check_slug_path(path)?;
        let mut url = Url::parse(&self.api.base).map_err(|_| ClientError::Request("api_base is not a URL".into()))?;
        url.path_segments_mut()
            .map_err(|()| ClientError::Request("api_base cannot have a path".into()))?
            .pop_if_empty()
            .push(self.tenant_slug);
        let prefix = format!("{}/", url.path());
        url.set_path(&format!("{}{path}", url.path()));
        if url.origin() != self.origin()? || !url.path().starts_with(&prefix) {
            return Err(ClientError::Request("the path leaves the tenant base".into()));
        }
        Ok(url)
    }

    /// `method` of `/api/{segments…}` with `query`, as [`Self::request`] sends it (the same
    /// confinement, timeout and token), answering the status, `ETag`, `Location`, `Content-Type`
    /// and the body for every status (kn-dev spec p8/08 R15, R15a): a `4xx` or `5xx` is an
    /// [`Answer`], not [`ClientError::Api`]. It takes no header: the client sets them all.
    ///
    /// # Errors
    /// [`ClientError`] when there is no answer (timeout, transport, the answer cap).
    pub async fn request_answer(
        &self,
        method: Method,
        segments: &[&str],
        query: &[(String, String)],
    ) -> Result<Answer, ClientError> {
        let mut url = self.url(segments)?;
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        let inbound = self.exchange(method, url, None, None).await?;
        let header = |name: http::header::HeaderName| {
            inbound
                .headers
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        };
        Ok(Answer {
            status: inbound.status,
            etag: header(http::header::ETAG),
            location: header(http::header::LOCATION),
            content_type: header(http::header::CONTENT_TYPE),
            body: if inbound.body.is_empty() {
                None
            } else {
                serde_json::from_slice(&inbound.body).ok()
            },
        })
    }

    /// `GET /api/{collection}/{id}`: the answer's document.
    ///
    /// # Errors
    /// [`ClientError`].
    pub async fn get(&self, collection: &str, id: &str) -> Result<Value, ClientError> {
        self.get_with(collection, id, &Query::default()).await
    }

    /// `GET /api/{collection}/{id}` with sparse fieldsets and `include` from `query`.
    ///
    /// # Errors
    /// [`ClientError`].
    pub async fn get_with(&self, collection: &str, id: &str, query: &Query) -> Result<Value, ClientError> {
        let mut url = self.url(&[collection, id])?;
        query.apply(&mut url, false);
        self.document(Method::GET, url, None).await
    }

    /// `GET /api/{collection}` with `query`'s filters, sort, fieldsets and page size: every
    /// resource object of every page, following `links.next` only to the platform's origin, up
    /// to `query`'s limit.
    ///
    /// # Errors
    /// [`ClientError`]; [`ClientError::Link`] for a `next` link to another origin.
    pub async fn list(&self, collection: &str, query: &Query) -> Result<Vec<Value>, ClientError> {
        let origin = self.origin()?;
        let mut url = self.url(&[collection])?;
        query.apply(&mut url, true);
        let mut resources = Vec::new();
        for _ in 0..MAX_PAGES {
            let document = self.document(Method::GET, url.clone(), None).await?;
            match document.get("data") {
                Some(Value::Array(data)) => resources.extend(data.iter().cloned()),
                _ => return Err(ClientError::Answer("a page has no data array".into())),
            }
            if let Some(limit) = query.limit
                && resources.len() >= limit
            {
                resources.truncate(limit);
                return Ok(resources);
            }
            let Some(next) = document.pointer("/links/next").and_then(Value::as_str) else {
                return Ok(resources);
            };
            let next = url
                .join(next)
                .map_err(|_| ClientError::Answer("links.next is not a URL".into()))?;
            if next.origin() != origin {
                return Err(ClientError::Link);
            }
            url = next;
        }
        Err(ClientError::Answer(format!("more than {MAX_PAGES} pages")))
    }

    /// `POST /api/{collection}` with a JSON:API document: the answer's document.
    ///
    /// # Errors
    /// [`ClientError`].
    pub async fn create<T: Serialize + ?Sized>(&self, collection: &str, document: &T) -> Result<Value, ClientError> {
        let url = self.url(&[collection])?;
        self.document(Method::POST, url, Some(to_bytes(document)?)).await
    }

    /// `PATCH /api/{collection}/{id}` with a JSON:API document: the answer's document.
    ///
    /// # Errors
    /// [`ClientError`].
    pub async fn update<T: Serialize + ?Sized>(
        &self,
        collection: &str,
        id: &str,
        document: &T,
    ) -> Result<Value, ClientError> {
        let url = self.url(&[collection, id])?;
        self.document(Method::PATCH, url, Some(to_bytes(document)?)).await
    }

    /// `PATCH /api/{collection}/{id}` with `If-Match: {etag}` (kn-dev spec p6/02 C21): the
    /// answer's document. The write applies only while the record's `ETag` is still `etag`
    /// (kn-dev spec p1/08 R30); [`etag_of`] reads it from a resource the module read.
    ///
    /// # Errors
    /// [`ClientError::Stale`] for `409 STALE_WRITE` (another writer changed the record: read it
    /// again and recompute); any other [`ClientError`].
    pub async fn update_if_match<T: Serialize + ?Sized>(
        &self,
        collection: &str,
        id: &str,
        etag: &str,
        document: &T,
    ) -> Result<Value, ClientError> {
        let url = self.url(&[collection, id])?;
        let inbound = match self
            .send_if(Method::PATCH, url, Some(to_bytes(document)?), Some(etag))
            .await
        {
            Err(error) if error.code() == Some(STALE_WRITE) && error.status() == Some(StatusCode::CONFLICT) => {
                return Err(ClientError::Stale);
            }
            other => other?,
        };
        if inbound.body.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&inbound.body).map_err(|_| ClientError::Answer("the answer is not JSON".into()))
    }

    /// `DELETE /api/{collection}/{id}`.
    ///
    /// # Errors
    /// [`ClientError`].
    pub async fn delete(&self, collection: &str, id: &str) -> Result<(), ClientError> {
        let url = self.url(&[collection, id])?;
        self.send(Method::DELETE, url, None).await.map(drop)
    }

    /// `POST /api/module-credential-reads` (spec p4/04 C24): the credential's secret, an object
    /// shaped by its type's `secretSchema`. `purpose` is for the audit event.
    ///
    /// # Errors
    /// [`ClientError`]; [`ClientError::Answer`] when the secret is not an object (never with its
    /// value).
    pub async fn read_credential(
        &self,
        key: &str,
        purpose: Option<&str>,
    ) -> Result<Secret<Map<String, Value>>, ClientError> {
        self.read_credential_full(key, purpose).await.map(|read| read.secret)
    }

    /// [`PlatformClient::read_credential`] with the credential's non-secret `properties` too
    /// (kn-dev spec p6/05 C20): a key's rotation deadline, the endpoint a key is bound to.
    ///
    /// # Errors
    /// As [`PlatformClient::read_credential`]; [`ClientError::Answer`] when the properties are not
    /// an object.
    pub async fn read_credential_full(&self, key: &str, purpose: Option<&str>) -> Result<CredentialRead, ClientError> {
        let mut attributes = Map::new();
        attributes.insert("key".into(), Value::String(key.to_owned()));
        if let Some(purpose) = purpose {
            attributes.insert("purpose".into(), Value::String(purpose.to_owned()));
        }
        let body = json!({"data": {"type": "module-credential-reads", "attributes": attributes}});
        let url = self.url(&["module-credential-reads"])?;
        let inbound = self.send(Method::POST, url, Some(to_bytes(&body)?)).await?;
        let mut document: Value = serde_json::from_slice(&inbound.body)
            .map_err(|_| ClientError::Answer("the credential read is not JSON".into()))?;
        let secret = match document.pointer_mut("/data/attributes/secret").map(Value::take) {
            Some(Value::Object(secret)) => Secret::new(secret),
            _ => return Err(ClientError::Answer("the credential's secret is not an object".into())),
        };
        let properties = match document.pointer_mut("/data/attributes/properties").map(Value::take) {
            Some(Value::Object(properties)) => properties,
            None | Some(Value::Null) => Map::new(),
            Some(_) => {
                return Err(ClientError::Answer(
                    "the credential's properties are not an object".into(),
                ));
            }
        };
        Ok(CredentialRead { properties, secret })
    }

    /// [`PlatformClient::read_credential`], deserialized into `T`.
    ///
    /// # Errors
    /// As [`PlatformClient::read_credential`]; [`ClientError::Answer`] when `T` does not describe
    /// the secret (never with its value).
    pub async fn read_credential_as<T: DeserializeOwned>(
        &self,
        key: &str,
        purpose: Option<&str>,
    ) -> Result<Secret<T>, ClientError> {
        let secret = self.read_credential(key, purpose).await?;
        serde_json::from_value(Value::Object(secret.expose().clone()))
            .map(Secret::new)
            .map_err(|_| ClientError::Answer("the credential's secret does not match the type".into()))
    }

    /// `POST /api/module-events` (spec p4/05 C22) with the defaults of [`Event::new`].
    ///
    /// # Errors
    /// [`ClientError`].
    pub async fn publish_event<T: Serialize + ?Sized>(
        &self,
        event_type: &str,
        payload: &T,
    ) -> Result<Uuid, ClientError> {
        let payload =
            serde_json::to_value(payload).map_err(|_| ClientError::Request("the payload is not JSON".into()))?;
        self.publish(Event::new(event_type, payload)).await
    }

    /// `POST /api/module-events` (spec p4/05 C22, C23; kn-dev spec p9/06 R48: at the node
    /// [`Event::org_node`] names, else the root): the event's id. Without [`Event::id`],
    /// `data.id` is [`event_id`] of the call's `Idempotency-Key` and the event type (none on a
    /// task's client: the platform then makes one); the `run` relationship is the call's `runId`
    /// unless the event names another or none.
    ///
    /// # Errors
    /// [`ClientError`].
    pub async fn publish(&self, event: Event) -> Result<Uuid, ClientError> {
        let id = event
            .id
            .or_else(|| self.idempotency_key.map(|key| event_id(key, &event.event_type)));
        let run = match event.run {
            RunLink::Call => self.run_id,
            RunLink::Run(run) => Some(run),
            RunLink::None => None,
        };
        let mut attributes = Map::new();
        attributes.insert("eventType".into(), Value::String(event.event_type));
        attributes.insert("payload".into(), event.payload);
        if let Some(at) = event.occurred_at {
            attributes.insert("occurredAt".into(), Value::String(at.to_string()));
        }
        let mut data = Map::new();
        data.insert("type".into(), Value::String("module-events".into()));
        if let Some(id) = id {
            data.insert("id".into(), Value::String(id.to_string()));
        }
        data.insert("attributes".into(), Value::Object(attributes));
        let mut relationships = Map::new();
        if let Some(run) = run {
            relationships.insert(
                "run".into(),
                json!({"data": {"type": "flow-runs", "id": run.to_string()}}),
            );
        }
        if let Some(node) = event.org_node {
            relationships.insert(
                "orgNode".into(),
                json!({"data": {"type": "org-nodes", "id": node.to_string()}}),
            );
        }
        if !relationships.is_empty() {
            data.insert("relationships".into(), Value::Object(relationships));
        }
        let body = json!({ "data": data });
        let url = self.url(&["module-events"])?;
        let document = self.document(Method::POST, url, Some(to_bytes(&body)?)).await?;
        document
            .pointer("/data/id")
            .and_then(Value::as_str)
            .and_then(|text| Uuid::parse_str(text).ok())
            .or(id)
            .ok_or_else(|| ClientError::Answer("the event has no id".into()))
    }

    /// `POST /api/operations` (kn-dev spec p10/02 R26): `operations` (JSON:API Atomic Operations,
    /// `{"op": "add" | "update" | "remove", "ref"?, "data"?}`) in one transaction as the call's
    /// principal, all or nothing. The call's `Idempotency-Key`, when it has one, is the request's,
    /// so a retried call replays the stored answer instead of writing again. Returns each
    /// operation's `atomic:results` entry in order.
    ///
    /// A refusal is [`ClientError::Api`] carrying every error object; each has
    /// `source.pointer` `/atomic:operations/<i>/…` and `meta.operation` `<i>`, so
    /// [`AtomicRefusal::of`] maps them back to the operation that caused them.
    ///
    /// # Errors
    /// [`ClientError`].
    pub async fn transaction(&self, operations: &[Value]) -> Result<Vec<Value>, ClientError> {
        let body = json!({ "atomic:operations": operations });
        let url = self.url(&["operations"])?;
        let bytes = to_bytes(&body)?;
        let inbound = self
            .exchange_full(
                Method::POST,
                url,
                Some(bytes),
                None,
                ATOMIC_MEDIA,
                MAX_ANSWER_BYTES,
                ATOMIC_MEDIA,
                self.idempotency_key,
            )
            .await?;
        if !inbound.status.is_success() {
            return Err(api_error(&inbound));
        }
        let document: Value =
            serde_json::from_slice(&inbound.body).map_err(|_| ClientError::Answer("the answer is not JSON".into()))?;
        document
            .get("atomic:results")
            .and_then(Value::as_array)
            .cloned()
            .ok_or_else(|| ClientError::Answer("the answer has no atomic:results".into()))
    }

    /// `POST /api/module-quota-consumptions` (kn-dev spec p6/08 C16): consumes `amount` of the
    /// module's quota `key`, all or nothing. Past the limit it is [`ClientError::Api`] `409
    /// QUOTA_EXCEEDED`, whose error's `meta.limit` and `meta.used` tell what is left
    /// ([`QuotaRefusal::of`]).
    ///
    /// # Errors
    /// [`ClientError`].
    pub async fn consume_quota(&self, key: &str, amount: u32) -> Result<QuotaUsage, ClientError> {
        let body = json!({
            "data": {"type": "module-quota-consumptions", "attributes": {"quota": key, "amount": amount}}
        });
        let url = self.url(&["module-quota-consumptions"])?;
        let document = self.document(Method::POST, url, Some(to_bytes(&body)?)).await?;
        let attributes = document
            .pointer("/data/attributes")
            .cloned()
            .ok_or_else(|| ClientError::Answer("the consumption has no attributes".into()))?;
        serde_json::from_value(attributes)
            .map_err(|_| ClientError::Answer("the consumption's attributes are not a quota usage".into()))
    }

    /// `POST /api/port-calls` (spec p4/07 C8) with the call's `Idempotency-Key`.
    ///
    /// # Errors
    /// [`ClientError`]; [`ClientError::Request`] when `input` is not an object.
    pub async fn port_call<T: Serialize + ?Sized>(
        &self,
        port: &str,
        op: &str,
        input: &T,
    ) -> Result<PortResult, ClientError> {
        self.port_call_with(PortCall::new(port, op, object(input, "the input")?))
            .await
    }

    /// `POST /api/port-calls` (spec p4/07 C8, C11): `idempotencyKey` is the call's
    /// `Idempotency-Key` unless `call` sets one.
    ///
    /// # Errors
    /// [`ClientError`].
    pub async fn port_call_with(&self, call: PortCall) -> Result<PortResult, ClientError> {
        let mut attributes = Map::new();
        attributes.insert("port".into(), Value::String(call.port));
        attributes.insert("op".into(), Value::String(call.op));
        attributes.insert("input".into(), Value::Object(call.input));
        if let Some(key) = call.idempotency_key.or_else(|| self.idempotency_key.map(str::to_owned)) {
            attributes.insert("idempotencyKey".into(), Value::String(key));
        }
        if let Some(timeout) = call.timeout_ms {
            attributes.insert("timeoutMs".into(), Value::from(timeout));
        }
        let body = json!({"data": {"type": "port-calls", "attributes": attributes}});
        let url = self.url(&["port-calls"])?;
        let document = self.document(Method::POST, url, Some(to_bytes(&body)?)).await?;
        PortResult::from_document(document)
    }

    /// `PATCH /api/module-tasks/{id}` with `{status: "SUCCEEDED", output}` (spec p4/04 C12).
    ///
    /// # Errors
    /// [`ClientError`]; [`ClientError::is_task_final`] when the task is no longer `PENDING`.
    pub async fn complete_task<T: Serialize + ?Sized>(&self, task: Uuid, output: &T) -> Result<(), ClientError> {
        let body = succeeded(task, object(output, "the output")?);
        self.patch_task(task, &body).await
    }

    /// `PATCH /api/module-tasks/{id}` with `{status: "FAILED", error: {name, cause?}}` (spec
    /// p4/04 C12).
    ///
    /// # Errors
    /// [`ClientError`]; [`ClientError::is_task_final`] when the task is no longer `PENDING`.
    pub async fn fail_task(&self, task: Uuid, name: &str, cause: Option<&str>) -> Result<(), ClientError> {
        self.patch_task(task, &failed(task, name, cause)).await
    }

    /// Sends one outcome body (C12 retries it unchanged).
    pub(crate) async fn patch_task(&self, task: Uuid, body: &Value) -> Result<(), ClientError> {
        let url = self.url(&["module-tasks", &task.to_string()])?;
        self.send(Method::PATCH, url, Some(to_bytes(body)?)).await.map(drop)
    }

    /// `POST /api/module-task-heartbeats` (spec p4/04 C14): a fresh token for the task.
    ///
    /// # Errors
    /// [`ClientError`]; [`ClientError::is_task_final`] when the task is no longer `PENDING`.
    pub async fn heartbeat_task(&self, task: Uuid) -> Result<Heartbeat, ClientError> {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Attributes {
            access_token: String,
            access_token_expires_at: Timestamp,
            task_expires_at: Timestamp,
        }
        #[derive(serde::Deserialize)]
        struct Data {
            attributes: Attributes,
        }
        #[derive(serde::Deserialize)]
        struct Document {
            data: Data,
        }
        let body = json!({
            "data": {
                "type": "module-task-heartbeats",
                "relationships": {"task": {"data": {"type": "module-tasks", "id": task.to_string()}}}
            }
        });
        let url = self.url(&["module-task-heartbeats"])?;
        let inbound = self.send(Method::POST, url, Some(to_bytes(&body)?)).await?;
        let document: Document = serde_json::from_slice(&inbound.body)
            .map_err(|_| ClientError::Answer("the heartbeat answer does not match module-task-heartbeat.v1".into()))?;
        let attributes = document.data.attributes;
        Ok(Heartbeat {
            access_token: Secret::new(attributes.access_token),
            access_token_expires_at: attributes.access_token_expires_at,
            task_expires_at: attributes.task_expires_at,
        })
    }
}

/// The `SUCCEEDED` outcome body of `module-task.v1` `$defs/update`.
pub(crate) fn succeeded(task: Uuid, output: Map<String, Value>) -> Value {
    json!({"data": {"type": "module-tasks", "id": task.to_string(), "attributes": {"status": "SUCCEEDED", "output": output}}})
}

/// The `FAILED` outcome body of `module-task.v1` `$defs/update`.
pub(crate) fn failed(task: Uuid, name: &str, cause: Option<&str>) -> Value {
    let mut error = Map::new();
    error.insert("name".into(), Value::String(name.to_owned()));
    if let Some(cause) = cause {
        error.insert("cause".into(), Value::String(cause.to_owned()));
    }
    json!({"data": {"type": "module-tasks", "id": task.to_string(), "attributes": {"status": "FAILED", "error": error}}})
}

/// A serializable value that must be a JSON object.
pub(crate) fn object<T: Serialize + ?Sized>(value: &T, what: &str) -> Result<Map<String, Value>, ClientError> {
    match serde_json::to_value(value) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(ClientError::Request(format!("{what} is not a JSON object"))),
    }
}

/// The rules a [`PlatformClient::request_path`] path meets before any request (kn-dev spec p8/06
/// R18): [`check_segments`], and no module route (only [`PlatformClient::module_get`] and
/// [`PlatformClient::module_bytes`] reach one, `GET` only, kn-dev spec p8/05 C9).
fn check_slug_path(path: &str) -> Result<(), ClientError> {
    check_segments(path)?;
    if path.strip_prefix('/').and_then(|rest| rest.split('/').next()) == Some("modules") {
        return Err(ClientError::Request("the path is refused: a module route".into()));
    }
    Ok(())
}

/// An absolute path whose every segment is non-empty, not `.` or `..` (also percent-encoded), and
/// holds no encoded `/` or `\`, with no `\`, `?`, `#` or control character.
fn check_segments(path: &str) -> Result<(), ClientError> {
    let refuse = |why: &str| Err(ClientError::Request(format!("the path is refused: {why}")));
    let Some(rest) = path.strip_prefix('/') else {
        return refuse("not absolute");
    };
    if path.chars().any(|c| c.is_control() || matches!(c, '\\' | '?' | '#')) {
        return refuse("a backslash, query, fragment or control character");
    }
    for segment in rest.split('/') {
        let decoded = percent_encoding::percent_decode_str(segment).decode_utf8_lossy();
        if segment.is_empty() {
            return refuse("an empty segment");
        }
        if decoded == "." || decoded == ".." {
            return refuse("a dot segment");
        }
        if decoded.contains(['/', '\\']) || decoded.chars().any(char::is_control) {
            return refuse("an encoded separator or control character");
        }
    }
    Ok(())
}

fn to_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, ClientError> {
    serde_json::to_vec(value).map_err(|_| ClientError::Request("the body is not JSON".into()))
}

fn api_error(inbound: &Inbound) -> ClientError {
    let errors = serde_json::from_slice::<Value>(&inbound.body)
        .ok()
        .and_then(|mut document| match document.get_mut("errors").map(Value::take) {
            Some(Value::Array(errors)) => Some(errors),
            _ => None,
        })
        .unwrap_or_default();
    ClientError::Api {
        status: inbound.status,
        errors,
    }
}

/// A list's or a read's query (C24): JSON:API filters, sort, sparse fieldsets, `include` and the
/// page size, plus how many resources [`PlatformClient::list`] collects at most.
#[derive(Clone, Debug, Default)]
pub struct Query {
    /// `filter[…]=value` pairs; the key is what goes between the outer brackets.
    pub filters: Vec<(String, String)>,
    /// `sort`: fields, `-` first for descending.
    pub sort: Vec<String>,
    /// `fields[type]=a,b`.
    pub fields: Vec<(String, Vec<String>)>,
    /// `include`.
    pub include: Vec<String>,
    /// `page[size]`.
    pub page_size: Option<u32>,
    /// The most resources a list collects.
    pub limit: Option<usize>,
}

impl Query {
    /// An empty query.
    pub fn new() -> Self {
        Self::default()
    }

    /// `filter[field]=value`.
    pub fn filter(mut self, field: &str, value: &str) -> Self {
        self.filters.push((field.to_owned(), value.to_owned()));
        self
    }

    /// `filter[field][op]=value` (spec p2/40's operators).
    pub fn filter_op(mut self, field: &str, op: &str, value: &str) -> Self {
        self.filters.push((format!("{field}][{op}"), value.to_owned()));
        self
    }

    /// Adds a `sort` field (`-field` for descending).
    pub fn sort(mut self, field: &str) -> Self {
        self.sort.push(field.to_owned());
        self
    }

    /// `fields[resource_type]=…`.
    pub fn fields(mut self, resource_type: &str, fields: &[&str]) -> Self {
        self.fields.push((
            resource_type.to_owned(),
            fields.iter().map(|field| (*field).to_owned()).collect(),
        ));
        self
    }

    /// Adds an `include` path.
    pub fn include(mut self, path: &str) -> Self {
        self.include.push(path.to_owned());
        self
    }

    /// `page[size]`.
    pub fn page_size(mut self, size: u32) -> Self {
        self.page_size = Some(size);
        self
    }

    /// The most resources a list collects.
    pub fn limit(mut self, limit: usize) -> Self {
        self.limit = Some(limit);
        self
    }

    fn apply(&self, url: &mut Url, list: bool) {
        let mut pairs = url.query_pairs_mut();
        if list {
            for (key, value) in &self.filters {
                pairs.append_pair(&format!("filter[{key}]"), value);
            }
            if !self.sort.is_empty() {
                pairs.append_pair("sort", &self.sort.join(","));
            }
            if let Some(size) = self.page_size {
                pairs.append_pair("page[size]", &size.to_string());
            }
        }
        for (resource_type, fields) in &self.fields {
            pairs.append_pair(&format!("fields[{resource_type}]"), &fields.join(","));
        }
        if !self.include.is_empty() {
            pairs.append_pair("include", &self.include.join(","));
        }
        drop(pairs);
        if url.query() == Some("") {
            url.set_query(None);
        }
    }
}

/// Which flow run an event names (spec p4/05 C23).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RunLink {
    /// The flow run of the call, when it is a flow action's step (`CallMeta::flow_run`).
    #[default]
    Call,
    /// This run.
    Run(Uuid),
    /// No run.
    None,
}

/// An event to publish (spec p4/05 C22).
#[derive(Clone, Debug)]
pub struct Event {
    event_type: String,
    payload: Value,
    id: Option<Uuid>,
    occurred_at: Option<Timestamp>,
    run: RunLink,
    org_node: Option<Uuid>,
}

impl Event {
    /// An event of `event_type` with `payload`: the default id and run (C24), `occurredAt` the
    /// platform's now.
    pub fn new(event_type: &str, payload: Value) -> Self {
        Self {
            event_type: event_type.to_owned(),
            payload,
            id: None,
            occurred_at: None,
            run: RunLink::Call,
            org_node: None,
        }
    }

    /// The node the event is about, sent as the `orgNode` relationship (kn-dev spec p9/06 R47,
    /// R48); `None`, the default, is the tenant's root.
    pub fn org_node(mut self, node: Option<Uuid>) -> Self {
        self.org_node = node;
        self
    }

    /// The event's id, instead of the default.
    pub fn id(mut self, id: Uuid) -> Self {
        self.id = Some(id);
        self
    }

    /// When it happened.
    pub fn occurred_at(mut self, at: Timestamp) -> Self {
        self.occurred_at = Some(at);
        self
    }

    /// The run it names.
    pub fn run(mut self, run: RunLink) -> Self {
        self.run = run;
        self
    }
}

/// A port call to make (spec p4/07 C8).
#[derive(Clone, Debug)]
pub struct PortCall {
    port: String,
    op: String,
    input: Map<String, Value>,
    idempotency_key: Option<String>,
    timeout_ms: Option<u32>,
}

impl PortCall {
    /// A call of `port`'s `op` with `input`, keyed by the call's `Idempotency-Key`.
    pub fn new(port: &str, op: &str, input: Map<String, Value>) -> Self {
        Self {
            port: port.to_owned(),
            op: op.to_owned(),
            input,
            idempotency_key: None,
            timeout_ms: None,
        }
    }

    /// The `idempotencyKey`, instead of the call's.
    pub fn idempotency_key(mut self, key: &str) -> Self {
        self.idempotency_key = Some(key.to_owned());
        self
    }

    /// `timeoutMs` (100–30000).
    pub fn timeout_ms(mut self, timeout: u32) -> Self {
        self.timeout_ms = Some(timeout);
        self
    }
}

/// A port call's outcome (kn-protocol `port-calls.v1` `$defs/result`).
#[derive(Clone, Debug, PartialEq)]
pub struct PortResult {
    /// The call's `callId`.
    pub call_id: Uuid,
    /// The providing module.
    pub provider: String,
    /// The version the call required.
    pub version: u32,
    /// The provider's `output` or named error.
    pub outcome: PortOutcome,
    /// How long the provider took.
    pub duration_ms: u64,
}

/// The provider's answer to a port call.
#[derive(Clone, Debug, PartialEq)]
pub enum PortOutcome {
    /// `outcome: output`.
    Output(Map<String, Value>),
    /// `outcome: error`: a business error the caller handles.
    Error {
        /// The error's name.
        name: String,
        /// Its cause.
        cause: Option<String>,
    },
}

impl PortResult {
    fn from_document(document: Value) -> Result<Self, ClientError> {
        #[derive(serde::Deserialize)]
        struct PortError {
            name: String,
            cause: Option<String>,
        }
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Attributes {
            provider: String,
            version: u32,
            outcome: String,
            output: Option<Map<String, Value>>,
            error: Option<PortError>,
            duration_ms: u64,
        }
        #[derive(serde::Deserialize)]
        struct Data {
            id: Uuid,
            attributes: Attributes,
        }
        #[derive(serde::Deserialize)]
        struct Document {
            data: Data,
        }
        let bad = || ClientError::Answer("the port call answer does not match port-calls.v1".into());
        let document: Document = serde_json::from_value(document).map_err(|_| bad())?;
        let attributes = document.data.attributes;
        let outcome = match (attributes.outcome.as_str(), attributes.output, attributes.error) {
            ("output", Some(output), _) => PortOutcome::Output(output),
            ("error", _, Some(error)) => PortOutcome::Error {
                name: error.name,
                cause: error.cause,
            },
            _ => return Err(bad()),
        };
        Ok(Self {
            call_id: document.data.id,
            provider: attributes.provider,
            version: attributes.version,
            outcome,
            duration_ms: attributes.duration_ms,
        })
    }
}

/// A heartbeat's answer (spec p4/04 C14).
#[derive(Clone, Debug)]
pub struct Heartbeat {
    /// The install's current principal token.
    pub access_token: Secret<String>,
    /// When that token expires.
    pub access_token_expires_at: Timestamp,
    /// When the task expires (never extended).
    pub task_expires_at: Timestamp,
}

/// A credential read (spec p4/04 C24): the credential's non-secret properties and its secret.
/// The secret has no `Debug` or `Serialize`; the struct's `Debug` shows the properties only.
pub struct CredentialRead {
    /// The credential's non-secret properties, as its type's `propertiesSchema` shapes them.
    pub properties: Map<String, Value>,
    /// The credential's secret.
    pub secret: Secret<Map<String, Value>>,
}

impl std::fmt::Debug for CredentialRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialRead")
            .field("properties", &self.properties)
            .finish_non_exhaustive()
    }
}

/// A module quota's usage after a consume (kn-dev spec p6/08 C16).
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuotaUsage {
    /// The quota key.
    pub quota: String,
    /// The amount consumed.
    pub amount: i64,
    /// The period's usage after the consume.
    pub used: i64,
    /// The tenant's limit; `None` is no limit.
    pub limit: Option<i64>,
    /// The period's start.
    pub period_start: Timestamp,
    /// The period's end, exclusive.
    pub period_end: Timestamp,
}

/// One error of a refused [`PlatformClient::transaction`], mapped to the operation that caused it
/// (kn-dev spec p10/02 R13, R26).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtomicRefusal {
    /// The index of the operation in the request.
    pub operation: usize,
    /// The error's `code`.
    pub code: String,
    /// The pointer inside the operation (`/data/attributes/name`), without the
    /// `/atomic:operations/<i>` prefix; empty for an error about the operation as a whole.
    pub pointer: String,
    /// The error's `meta.lid`, when the operation names one.
    pub lid: Option<String>,
}

impl AtomicRefusal {
    /// The refusals `error` carries: one per error object that names an operation; none for any
    /// other error (a `503` or a limit error of the request as a whole).
    pub fn of(error: &ClientError) -> Vec<Self> {
        let ClientError::Api { errors, .. } = error else {
            return Vec::new();
        };
        errors
            .iter()
            .filter_map(|object| {
                let pointer = object.pointer("/source/pointer")?.as_str()?;
                let rest = pointer.strip_prefix("/atomic:operations/")?;
                let (index, inside) = rest.split_once('/').unwrap_or((rest, ""));
                Some(Self {
                    operation: index.parse().ok()?,
                    code: object.get("code")?.as_str()?.to_owned(),
                    pointer: if inside.is_empty() {
                        String::new()
                    } else {
                        format!("/{inside}")
                    },
                    lid: object.pointer("/meta/lid").and_then(Value::as_str).map(str::to_owned),
                })
            })
            .collect()
    }
}

/// A `409 QUOTA_EXCEEDED` answer of [`PlatformClient::consume_quota`]: nothing was consumed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuotaRefusal {
    /// The limit.
    pub limit: i64,
    /// The period's usage.
    pub used: i64,
}

impl QuotaRefusal {
    /// The refusal `error` carries, when it is `409 QUOTA_EXCEEDED`.
    pub fn of(error: &ClientError) -> Option<Self> {
        let ClientError::Api { status, errors } = error else {
            return None;
        };
        if *status != StatusCode::CONFLICT || error.code() != Some("QUOTA_EXCEEDED") {
            return None;
        }
        let meta = errors.iter().find_map(|e| e.get("meta"))?;
        Some(Self {
            limit: meta.get("limit")?.as_i64()?,
            used: meta.get("used")?.as_i64()?,
        })
    }

    /// What is left of the period: `limit - used`, at least 0.
    pub fn left(&self) -> i64 {
        (self.limit - self.used).max(0)
    }
}

/// A failed API call (C24). No variant carries the token or a body's secret.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The platform answered an error (a `3xx` too: no redirect is followed), with its JSON:API
    /// error objects.
    #[error("the platform answered {status}")]
    Api {
        /// The status.
        status: StatusCode,
        /// The answer's `errors`, empty when it had none.
        errors: Vec<Value>,
    },
    /// The deadline passed.
    #[error("the platform did not answer in time")]
    Timeout,
    /// The answer is over [`MAX_ANSWER_BYTES`].
    #[error("the platform's answer is over {MAX_ANSWER_BYTES} bytes")]
    TooLarge,
    /// The connection failed.
    #[error("the request failed: {0}")]
    Transport(String),
    /// The answer is not what the contract says.
    #[error("the platform's answer is not what was expected: {0}")]
    Answer(String),
    /// A pagination link leaves the platform's origin.
    #[error("a pagination link leaves the platform's origin")]
    Link,
    /// The request could not be built.
    #[error("the request cannot be built: {0}")]
    Request(String),
    /// `409 STALE_WRITE` on [`PlatformClient::update_if_match`]: the record changed since its
    /// `ETag` was read (kn-dev spec p6/02 C21).
    #[error("the record changed since it was read")]
    Stale,
}

impl ClientError {
    /// `true` for `408`, `425`, `429`, a `5xx`, a timeout and a failed connection: the same call
    /// may succeed later (C24).
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Api { status, .. } => matches!(status.as_u16(), 408 | 425 | 429) || status.is_server_error(),
            Self::Timeout | Self::Transport(_) => true,
            Self::TooLarge | Self::Answer(_) | Self::Link | Self::Request(_) | Self::Stale => false,
        }
    }

    /// The status of an [`ClientError::Api`] answer (`409` for [`ClientError::Stale`]).
    pub fn status(&self) -> Option<StatusCode> {
        match self {
            Self::Api { status, .. } => Some(*status),
            Self::Stale => Some(StatusCode::CONFLICT),
            _ => None,
        }
    }

    /// The first error object's `code`.
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Api { errors, .. } => errors
                .iter()
                .find_map(|error| error.get("code").and_then(Value::as_str)),
            _ => None,
        }
    }

    /// `409 MODULE_TASK_FINAL`: the task is no longer `PENDING` (spec p4/04 C12, C14).
    pub fn is_task_final(&self) -> bool {
        matches!(self, Self::Api { status, .. } if *status == StatusCode::CONFLICT)
            && self.code() == Some(MODULE_TASK_FINAL)
    }
}

/// An in-process transport for tests: answers with a function of each request and records it.
#[cfg(test)]
pub(crate) mod fake {
    #![allow(clippy::unwrap_used)]

    use std::sync::Mutex;

    use super::*;

    /// One request as the fake saw it.
    #[derive(Clone, Debug)]
    pub(crate) struct Seen {
        pub(crate) method: Method,
        pub(crate) path: String,
        pub(crate) authorization: Option<String>,
        pub(crate) if_match: Option<String>,
        pub(crate) idempotency_key: Option<String>,
        pub(crate) content_type: Option<String>,
        pub(crate) body: Value,
        pub(crate) timeout: Duration,
        pub(crate) at: tokio::time::Instant,
    }

    type Answer = Box<dyn Fn(&Seen) -> Result<(u16, Value), ClientError> + Send + Sync>;

    pub(crate) struct Fake {
        answer: Answer,
        pub(crate) seen: Mutex<Vec<Seen>>,
    }

    impl Fake {
        pub(crate) fn new(
            answer: impl Fn(&Seen) -> Result<(u16, Value), ClientError> + Send + Sync + 'static,
        ) -> Arc<Self> {
            Arc::new(Self {
                answer: Box::new(answer),
                seen: Mutex::new(Vec::new()),
            })
        }

        pub(crate) fn seen(&self) -> Vec<Seen> {
            self.seen.lock().unwrap().clone()
        }
    }

    impl Transport for Fake {
        fn send(&self, request: Outbound) -> BoxFuture<'static, Result<Inbound, ClientError>> {
            let seen = Seen {
                method: request.method,
                path: request.url.path().to_owned(),
                authorization: request
                    .headers
                    .get(http::header::AUTHORIZATION)
                    .map(|value| value.to_str().unwrap().to_owned()),
                if_match: request
                    .headers
                    .get(http::header::IF_MATCH)
                    .map(|value| value.to_str().unwrap().to_owned()),
                idempotency_key: request
                    .headers
                    .get("idempotency-key")
                    .map(|value| value.to_str().unwrap().to_owned()),
                content_type: request
                    .headers
                    .get(http::header::CONTENT_TYPE)
                    .map(|value| value.to_str().unwrap().to_owned()),
                body: request
                    .body
                    .map_or(Value::Null, |body| serde_json::from_slice(&body).unwrap()),
                timeout: request.timeout,
                at: tokio::time::Instant::now(),
            };
            let answer = (self.answer)(&seen);
            self.seen.lock().unwrap().push(seen);
            Box::pin(async move {
                let (status, body) = answer?;
                Ok(Inbound {
                    status: StatusCode::from_u16(status).unwrap(),
                    headers: HeaderMap::new(),
                    body: if body.is_null() {
                        Bytes::new()
                    } else {
                        Bytes::from(serde_json::to_vec(&body).unwrap())
                    },
                })
            })
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::Mutex;

    use axum::Router;
    use axum::body::Bytes as Body;
    use axum::http::{HeaderMap as Headers, Uri};
    use axum::response::IntoResponse;
    use kn_jose::verify::VerifiedCall;

    use super::fake::Fake;
    use super::*;
    use crate::call::{Call, CallMeta};
    use crate::config::Audience;

    /// A call context with the given token, slug and `Idempotency-Key`.
    fn test_context(
        api: Arc<Api>,
        token: Option<&str>,
        slug: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> Arc<CallContext> {
        Arc::new(CallContext {
            verified: VerifiedCall {
                kid: "kid".into(),
                claims: Map::new(),
            },
            install_id: Some(Uuid::nil()),
            tenant_id: Some(Uuid::nil()),
            tenant_slug: slug.map(str::to_owned),
            idempotency_key: idempotency_key.map(str::to_owned),
            traceparent: Some("00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01".into()),
            access_token: token.map(|token| Secret::new(token.to_owned())),
            principal_token: None,
            assertion: Secret::new(String::new()),
            received: Instant::now(),
            api,
        })
    }

    #[derive(Clone, Debug)]
    struct Request {
        method: String,
        uri: String,
        headers: Headers,
        body: Value,
    }

    type Requests = Arc<Mutex<Vec<Request>>>;
    type Handler = Arc<dyn Fn(&Request) -> axum::response::Response + Send + Sync>;

    /// A local platform stand-in on 127.0.0.1 that records every request.
    async fn serve(handler: Handler) -> (String, Requests) {
        let requests = Requests::default();
        let app = Router::new().fallback({
            let requests = requests.clone();
            move |method: http::Method, uri: Uri, headers: Headers, body: Body| {
                let requests = requests.clone();
                let handler = handler.clone();
                async move {
                    let request = Request {
                        method: method.to_string(),
                        uri: uri.to_string(),
                        headers,
                        body: serde_json::from_slice(&body).unwrap_or(Value::Null),
                    };
                    requests.lock().unwrap().push(request.clone());
                    handler(&request)
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{address}"), requests)
    }

    fn api(base: &str) -> Arc<Api> {
        let mut config = ModuleConfig::new(
            format!("{base}/api/modules"),
            Audience::Base("https://m.example".into()),
        );
        config.api_timeout = Duration::from_secs(5);
        Arc::new(Api::new(&config).unwrap())
    }

    fn jsonapi(status: u16, body: Value) -> axum::response::Response {
        (
            StatusCode::from_u16(status).unwrap(),
            [(http::header::CONTENT_TYPE, JSON_API)],
            body.to_string(),
        )
            .into_response()
    }

    /// C24: the client borrows the call (the `compile_fail` doc test on [`PlatformClient`] shows
    /// it cannot be kept past it); a call without a token or a tenant has none.
    #[test]
    fn client_cannot_outlive_the_call() {
        let api = Arc::new(Api::with_transport(
            "https://kelta.example",
            Duration::from_secs(1),
            Fake::new(|_| Ok((200, Value::Null))),
        ));
        let with = Call::new(
            test_context(api.clone(), Some("t"), Some("acme"), None),
            CallMeta::default(),
            (),
        );
        assert!(with.platform().is_some());
        let without = Call::new(
            test_context(api.clone(), None, Some("acme"), None),
            CallMeta::default(),
            (),
        );
        assert!(without.platform().is_none());
        let no_tenant = Call::new(test_context(api, Some("t"), None, None), CallMeta::default(), ());
        assert!(no_tenant.platform().is_none());
    }

    /// Kn-dev spec p6/02 C21: `update_if_match` is a `PATCH` with `If-Match` set to the tag.
    #[tokio::test]
    async fn update_if_match_sends_the_header() {
        let fake = Fake::new(|_| Ok((200, json!({"data": {"type": "slots", "id": "1"}}))));
        let api = Arc::new(Api::with_transport(
            "https://kelta.example",
            Duration::from_secs(10),
            fake.clone(),
        ));
        let ctx = test_context(api, Some("t"), Some("acme"), None);
        let client = PlatformClient::for_call(&ctx, None, None).unwrap();
        let document = json!({"data": {"type": "slots", "id": "1", "attributes": {"status": "open"}}});
        let answer = client
            .update_if_match("slots", "1", "\"dGFn\"", &document)
            .await
            .unwrap();
        assert_eq!(answer["data"]["id"], "1");
        client.update("slots", "1", &document).await.unwrap();
        let seen = fake.seen();
        assert_eq!(seen[0].method, Method::PATCH);
        assert_eq!(seen[0].path, "/acme/api/slots/1");
        assert_eq!(seen[0].if_match.as_deref(), Some("\"dGFn\""));
        assert_eq!(seen[0].body, document);
        assert_eq!(seen[1].if_match, None, "a plain update sends no If-Match");
    }

    /// Kn-dev spec p6/02 C21: `409 STALE_WRITE` is [`ClientError::Stale`], not transient; any
    /// other `409` stays an API error.
    #[tokio::test]
    async fn stale_write_is_client_error_stale() {
        let fake = Fake::new(|seen| {
            let code = if seen.path.ends_with("/1") {
                STALE_WRITE
            } else {
                "UNIQUE_VIOLATION"
            };
            Ok((409, json!({"errors": [{"status": "409", "code": code}]})))
        });
        let api = Arc::new(Api::with_transport(
            "https://kelta.example",
            Duration::from_secs(10),
            fake,
        ));
        let ctx = test_context(api, Some("t"), Some("acme"), None);
        let client = PlatformClient::for_call(&ctx, None, None).unwrap();
        let stale = client
            .update_if_match("slots", "1", "\"a\"", &json!({}))
            .await
            .unwrap_err();
        assert!(matches!(stale, ClientError::Stale), "{stale:?}");
        assert!(!stale.is_transient());
        assert_eq!(stale.status(), Some(StatusCode::CONFLICT));
        let other = client
            .update_if_match("slots", "2", "\"a\"", &json!({}))
            .await
            .unwrap_err();
        assert!(matches!(other, ClientError::Api { .. }), "{other:?}");
        assert_eq!(other.code(), Some("UNIQUE_VIOLATION"));
    }

    /// Kn-dev spec p6/02 C21: `etag_of` takes `meta.etag`, else derives spec p1/08 R29's tag
    /// from `updatedAt`.
    #[test]
    fn etag_of_reads_meta_or_derives_from_updated_at() {
        assert_eq!(
            etag_of(&json!({"meta": {"etag": "\"x\""}, "attributes": {"updatedAt": "y"}})).as_deref(),
            Some("\"x\"")
        );
        assert_eq!(
            etag_of(&json!({"attributes": {"updatedAt": "2026-03-01T10:00:00.123456Z"}})).as_deref(),
            Some("\"MjAyNi0wMy0wMVQxMDowMDowMC4xMjM0NTZa\"")
        );
        assert_eq!(etag_of(&json!({"attributes": {}})), None);
    }

    /// C24: the deadline is the least of `api_timeout` and the call's remaining time.
    #[tokio::test]
    async fn deadline_is_the_least() {
        let fake = Fake::new(|_| Ok((200, json!({"data": null}))));
        let fake_api = Arc::new(Api::with_transport(
            "https://kelta.example",
            Duration::from_secs(10),
            fake.clone(),
        ));
        let ctx = test_context(fake_api, Some("t"), Some("acme"), None);
        let none = PlatformClient::for_call(&ctx, None, None).unwrap();
        assert_eq!(none.timeout(), Duration::from_secs(10));
        let short = PlatformClient::for_call(&ctx, Some(Instant::now() + Duration::from_secs(2)), None).unwrap();
        assert!(short.timeout() <= Duration::from_secs(2) && short.timeout() > Duration::from_secs(1));
        let long = PlatformClient::for_call(&ctx, Some(Instant::now() + Duration::from_secs(60)), None).unwrap();
        assert_eq!(long.timeout(), Duration::from_secs(10));
        short.get("orders", "1").await.unwrap();
        assert!(fake.seen()[0].timeout <= Duration::from_secs(2));
        let past = PlatformClient::for_call(&ctx, Some(Instant::now()), None).unwrap();
        assert!(matches!(past.get("orders", "1").await, Err(ClientError::Timeout)));
        assert_eq!(fake.seen().len(), 1, "a call past its deadline sends nothing");

        let app = Router::new().fallback(|| async {
            tokio::time::sleep(Duration::from_secs(3)).await;
            "{}"
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let ctx = test_context(api(&slow), Some("t"), Some("acme"), None);
        let client = PlatformClient::for_call(&ctx, Some(Instant::now() + Duration::from_millis(200)), None).unwrap();
        let started = Instant::now();
        assert!(matches!(client.get("orders", "1").await, Err(ClientError::Timeout)));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    /// C24: the secret is a `Secret` object: never printed, never in an error.
    #[tokio::test]
    async fn credential_secret_is_a_secret_object() {
        let (base, requests) = serve(Arc::new(|request| {
            let key = request
                .body
                .pointer("/data/attributes/key")
                .and_then(Value::as_str)
                .unwrap_or("");
            let secret = match key {
                "stripe" => json!({"apiKey": "sk-very-secret"}),
                _ => json!("sk-flat-secret"),
            };
            jsonapi(
                201,
                json!({"data": {"type": "module-credential-reads", "id": Uuid::nil().to_string(), "attributes": {
                    "key": key, "credentialType": "api-key", "properties": {}, "secret": secret}}}),
            )
        }))
        .await;
        let ctx = test_context(api(&base), Some("t"), Some("acme"), None);
        let client = ctx_client(&ctx);
        let secret = client.read_credential("stripe", Some("checkout")).await.unwrap();
        assert_eq!(secret.expose().get("apiKey"), Some(&json!("sk-very-secret")));
        assert!(!format!("{secret:?}").contains("sk-very-secret"));
        {
            let requests = requests.lock().unwrap();
            assert_eq!(requests[0].uri, "/acme/api/module-credential-reads");
            assert_eq!(
                requests[0].body,
                json!({"data": {"type": "module-credential-reads", "attributes": {"key": "stripe", "purpose": "checkout"}}})
            );
        }

        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Stripe {
            api_key: String,
        }
        let typed = client.read_credential_as::<Stripe>("stripe", None).await.unwrap();
        assert_eq!(typed.expose().api_key, "sk-very-secret");
        assert!(!format!("{typed:?}").contains("sk-very-secret"));

        #[derive(Debug, serde::Deserialize)]
        #[allow(dead_code)]
        struct Wrong {
            token: u32,
        }
        let wrong = client.read_credential_as::<Wrong>("stripe", None).await.unwrap_err();
        assert!(!format!("{wrong} {wrong:?}").contains("sk-very-secret"));
        let flat = client.read_credential("flat", None).await.unwrap_err();
        assert!(matches!(flat, ClientError::Answer(_)));
        assert!(!format!("{flat} {flat:?}").contains("sk-flat-secret"));
    }

    fn ctx_client(ctx: &Arc<CallContext>) -> PlatformClient<'_> {
        PlatformClient::for_call(ctx, None, Some(Uuid::from_u128(7))).unwrap()
    }

    /// C24: a redirect is an answer, not followed; an answer over 8 MiB is refused.
    #[tokio::test]
    async fn no_redirect_and_answer_cap() {
        let (base, requests) = serve(Arc::new(|request| {
            if request.uri.contains("redirect") {
                (
                    StatusCode::FOUND,
                    [(http::header::LOCATION, "/acme/api/orders/elsewhere")],
                )
                    .into_response()
            } else if request.uri.contains("big") {
                vec![b' '; MAX_ANSWER_BYTES + 1].into_response()
            } else {
                jsonapi(200, json!({"data": null}))
            }
        }))
        .await;
        let ctx = test_context(api(&base), Some("t"), Some("acme"), None);
        let client = ctx_client(&ctx);
        let redirect = client.get("orders", "redirect").await.unwrap_err();
        assert!(matches!(redirect, ClientError::Api { status, .. } if status == StatusCode::FOUND));
        assert!(!redirect.is_transient());
        assert!(matches!(client.get("orders", "big").await, Err(ClientError::TooLarge)));
        let uris: Vec<String> = requests
            .lock()
            .unwrap()
            .iter()
            .map(|request| request.uri.clone())
            .collect();
        assert_eq!(uris, ["/acme/api/orders/redirect", "/acme/api/orders/big"]);
    }

    /// Kn-dev spec p8/08 R15a: `request_answer` answers the status and exactly `ETag`,
    /// `Location` and `Content-Type`, with the parsed body; the client sets the token and
    /// `Accept` itself.
    #[tokio::test]
    async fn request_answer_returns_status_and_headers() {
        let (base, requests) = serve(Arc::new(|_| {
            (
                StatusCode::OK,
                [
                    (http::header::CONTENT_TYPE, JSON_API),
                    (http::header::ETAG, "\"dGFn\""),
                    (http::header::LOCATION, "/acme/api/orders/1"),
                    (http::header::CACHE_CONTROL, "no-store"),
                ],
                json!({"data": {"type": "orders", "id": "1"}}).to_string(),
            )
                .into_response()
        }))
        .await;
        let ctx = test_context(api(&base), Some("t"), Some("acme"), None);
        let client = ctx_client(&ctx);
        let answer = client
            .request_answer(
                Method::GET,
                &["orders", "1"],
                &[("fields[orders]".into(), "name".into())],
            )
            .await
            .unwrap();
        assert_eq!(
            answer,
            Answer {
                status: StatusCode::OK,
                etag: Some("\"dGFn\"".into()),
                location: Some("/acme/api/orders/1".into()),
                content_type: Some(JSON_API.into()),
                body: Some(json!({"data": {"type": "orders", "id": "1"}})),
            }
        );
        let seen = requests.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].uri, "/acme/api/orders/1?fields%5Borders%5D=name");
        assert_eq!(seen[0].headers.get("authorization").unwrap(), "Bearer t");
        assert_eq!(seen[0].headers.get("accept").unwrap(), JSON_API);
    }

    /// Kn-dev spec p8/08 R15a: `request`'s confinement holds: the path is under
    /// `/{slug}/api/`, each segment is encoded once, and a redirect is answered, never followed.
    #[tokio::test]
    async fn request_answer_keeps_request_confinement() {
        let (base, requests) = serve(Arc::new(|request| {
            if request.uri.contains("redirect") {
                (StatusCode::FOUND, [(http::header::LOCATION, "/elsewhere")]).into_response()
            } else {
                jsonapi(200, json!({"data": null}))
            }
        }))
        .await;
        let ctx = test_context(api(&base), Some("t"), Some("acme"), None);
        let client = ctx_client(&ctx);
        let encoded = client
            .request_answer(Method::GET, &["orders", "a/b ?#"], &[])
            .await
            .unwrap();
        assert_eq!(encoded.status, StatusCode::OK);
        let redirect = client
            .request_answer(Method::GET, &["orders", "redirect"], &[])
            .await
            .unwrap();
        assert_eq!(redirect.status, StatusCode::FOUND);
        assert_eq!(redirect.location.as_deref(), Some("/elsewhere"));
        assert_eq!(redirect.body, None);
        let uris: Vec<String> = requests.lock().unwrap().iter().map(|r| r.uri.clone()).collect();
        assert_eq!(uris, ["/acme/api/orders/a%2Fb%20%3F%23", "/acme/api/orders/redirect"]);
    }

    /// Kn-dev spec p8/08 R15a: a `4xx` is an [`Answer`] with its status and body, unlike
    /// `request`'s [`ClientError::Api`]; a call past its deadline is still an error.
    #[tokio::test]
    async fn request_answer_returns_a_non_2xx_answer() {
        let (base, _) = serve(Arc::new(|_| {
            jsonapi(404, json!({"errors": [{"status": "404", "code": "NOT_FOUND"}]}))
        }))
        .await;
        let ctx = test_context(api(&base), Some("t"), Some("acme"), None);
        let client = ctx_client(&ctx);
        let answer = client.request_answer(Method::GET, &["orders", "9"], &[]).await.unwrap();
        assert_eq!(answer.status, StatusCode::NOT_FOUND);
        assert_eq!(
            answer.body,
            Some(json!({"errors": [{"status": "404", "code": "NOT_FOUND"}]}))
        );
        assert!(matches!(
            client.request(Method::GET, &["orders", "9"], &[], None).await,
            Err(ClientError::Api { status, .. }) if status == StatusCode::NOT_FOUND
        ));
    }

    /// C24: the token is never in a `Debug` or an error; it goes only as `Authorization`, with
    /// the JSON:API media types and `traceparent`.
    #[tokio::test]
    async fn token_is_never_debug_printed() {
        let (base, requests) = serve(Arc::new(|_| {
            jsonapi(
                403,
                json!({"errors": [{"status": "403", "code": "FORBIDDEN", "title": "Forbidden"}]}),
            )
        }))
        .await;
        let ctx = test_context(api(&base), Some("principal-token-xyz"), Some("acme"), None);
        let client = ctx_client(&ctx);
        let error = client
            .create("orders", &json!({"data": {"type": "orders"}}))
            .await
            .unwrap_err();
        assert_eq!(error.code(), Some("FORBIDDEN"));
        assert!(!format!("{error} {error:?}").contains("principal-token-xyz"));
        assert!(!format!("{:?}", ctx.api).contains("principal-token-xyz"));
        assert!(!format!("{:?}", ctx.access_token).contains("principal-token-xyz"));
        let requests = requests.lock().unwrap();
        let headers = &requests[0].headers;
        assert_eq!(headers[http::header::AUTHORIZATION], "Bearer principal-token-xyz");
        assert_eq!(headers[http::header::ACCEPT], JSON_API);
        assert_eq!(headers[http::header::CONTENT_TYPE], JSON_API);
        assert_eq!(
            headers["traceparent"],
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
        );
        assert_eq!(requests[0].method, "POST");
        assert_eq!(requests[0].uri, "/acme/api/orders");
    }

    /// C24: an event's id defaults to the UUIDv5 of the call's key and the type, its run to the
    /// call's `runId`; the author overrides either.
    #[tokio::test]
    async fn publish_defaults_id_and_run() {
        let fake = Fake::new(|seen| {
            let id = seen
                .body
                .pointer("/data/id")
                .cloned()
                .unwrap_or(json!(Uuid::now_v7().to_string()));
            Ok((
                201,
                json!({"data": {"type": "module-events", "id": id, "attributes": {"eventType": "acc.paid", "occurredAt": "2026-11-12T10:00:01Z"}}}),
            ))
        });
        let api = Arc::new(Api::with_transport(
            "https://kelta.example",
            Duration::from_secs(1),
            fake.clone(),
        ));
        let ctx = test_context(api, Some("t"), Some("acme"), Some("call-1"));
        let client = ctx_client(&ctx);
        let id = client
            .publish_event("acc.paid", &json!({"invoice": "INV-17"}))
            .await
            .unwrap();
        assert_eq!(id, event_id("call-1", "acc.paid"));
        assert_eq!(id, Uuid::new_v5(&EVENT_ID_NAMESPACE, b"call-1\nacc.paid\n"));
        assert_eq!(
            EVENT_ID_NAMESPACE,
            Uuid::new_v5(
                &Uuid::NAMESPACE_URL,
                b"https://schemas.kelta.io/kn-protocol/schemas/modules/module-event.v1.schema.json"
            )
        );
        let seen = fake.seen();
        assert_eq!(seen[0].path, "/acme/api/module-events");
        assert_eq!(
            seen[0].body,
            json!({"data": {"type": "module-events", "id": id.to_string(),
                "attributes": {"eventType": "acc.paid", "payload": {"invoice": "INV-17"}},
                "relationships": {"run": {"data": {"type": "flow-runs", "id": Uuid::from_u128(7).to_string()}}}}})
        );
        assert_ne!(event_id("call-1", "acc.other"), id);

        let own = Uuid::from_u128(42);
        let at: Timestamp = "2026-11-12T10:00:00Z".parse().unwrap();
        client
            .publish(
                Event::new("acc.paid", json!({}))
                    .id(own)
                    .occurred_at(at)
                    .run(RunLink::None),
            )
            .await
            .unwrap();
        let other_run = Uuid::from_u128(9);
        client
            .publish(Event::new("acc.paid", json!({})).run(RunLink::Run(other_run)))
            .await
            .unwrap();
        let seen = fake.seen();
        assert_eq!(seen[1].body.pointer("/data/id"), Some(&json!(own.to_string())));
        assert_eq!(
            seen[1].body.pointer("/data/attributes/occurredAt"),
            Some(&json!("2026-11-12T10:00:00Z"))
        );
        assert_eq!(seen[1].body.pointer("/data/relationships"), None);
        assert_eq!(
            seen[2].body.pointer("/data/relationships/run/data/id"),
            Some(&json!(other_run.to_string()))
        );
        // Kn-dev spec p9/06 R48: a named node is the `orgNode` relationship.
        let node = Uuid::from_u128(11);
        client
            .publish(
                Event::new("acc.paid", json!({}))
                    .run(RunLink::None)
                    .org_node(Some(node)),
            )
            .await
            .unwrap();
        let seen = fake.seen();
        assert_eq!(
            seen[3].body.pointer("/data/relationships"),
            Some(&json!({"orgNode": {"data": {"type": "org-nodes", "id": node.to_string()}}}))
        );
    }

    /// C24: a port call's `idempotencyKey` defaults to the call's `Idempotency-Key`.
    #[tokio::test]
    async fn port_call_defaults_idempotency_key() {
        let fake = Fake::new(|_| {
            Ok((
                201,
                json!({"data": {"type": "port-calls", "id": Uuid::from_u128(3).to_string(), "attributes": {
                "port": "acc-crm.lookup", "op": "find", "version": 1, "provider": "acc-crm",
                "outcome": "output", "output": {"customerId": "C-9"}, "error": null, "durationMs": 87}}}),
            ))
        });
        let api = Arc::new(Api::with_transport(
            "https://kelta.example",
            Duration::from_secs(1),
            fake.clone(),
        ));
        let ctx = test_context(api, Some("t"), Some("acme"), Some("call-1"));
        let client = ctx_client(&ctx);
        let result = client
            .port_call("acc-crm.lookup", "find", &json!({"email": "ada@example.com"}))
            .await
            .unwrap();
        assert_eq!(result.call_id, Uuid::from_u128(3));
        assert_eq!(result.provider, "acc-crm");
        assert_eq!(
            result.outcome,
            PortOutcome::Output(object(&json!({"customerId": "C-9"}), "x").unwrap())
        );
        client
            .port_call_with(
                PortCall::new("acc-crm.lookup", "find", Map::new())
                    .idempotency_key("order-17")
                    .timeout_ms(500),
            )
            .await
            .unwrap();
        let seen = fake.seen();
        assert_eq!(seen[0].path, "/acme/api/port-calls");
        assert_eq!(
            seen[0].body,
            json!({"data": {"type": "port-calls", "attributes": {
                "port": "acc-crm.lookup", "op": "find", "input": {"email": "ada@example.com"}, "idempotencyKey": "call-1"}}})
        );
        assert_eq!(
            seen[1].body.pointer("/data/attributes/idempotencyKey"),
            Some(&json!("order-17"))
        );
        assert_eq!(seen[1].body.pointer("/data/attributes/timeoutMs"), Some(&json!(500)));
        assert!(client.port_call("acc-crm.lookup", "find", &json!([1])).await.is_err());
    }

    /// Kn-dev spec p10/02 R26: a transaction posts the extension document with the call's
    /// `Idempotency-Key`, and a refusal maps back to its operations by pointer.
    #[tokio::test]
    async fn transaction_helper_sets_the_key_from_the_call_id() {
        let fake = Fake::new(|seen| {
            if seen.body.pointer("/atomic:operations/1/data/attributes/name") == Some(&json!("bad")) {
                return Ok((
                    400,
                    json!({"errors": [{"status": "400", "code": "required", "source": {"pointer":
                        "/atomic:operations/1/data/attributes/name"}, "meta": {"operation": 1, "lid": "b"}}]}),
                ));
            }
            Ok((
                200,
                json!({"atomic:results": [{"data": {"type": "orders", "id": "1"}}, {}], "meta": {"operations": 2}}),
            ))
        });
        let api = Arc::new(Api::with_transport(
            "https://kelta.example",
            Duration::from_secs(1),
            fake.clone(),
        ));
        let ctx = test_context(api, Some("t"), Some("acme"), Some("call-9"));
        let client = ctx_client(&ctx);
        let results = client
            .transaction(&[
                json!({"op": "add", "data": {"type": "orders", "lid": "a", "attributes": {"name": "x"}}}),
                json!({"op": "remove", "ref": {"type": "orders", "id": "7"}}),
            ])
            .await
            .unwrap();
        assert_eq!(results.len(), 2);
        let seen = fake.seen();
        assert_eq!(seen[0].path, "/acme/api/operations");
        assert_eq!(seen[0].idempotency_key.as_deref(), Some("call-9"));
        assert_eq!(seen[0].content_type.as_deref(), Some(ATOMIC_MEDIA));
        assert_eq!(seen[0].body["atomic:operations"].as_array().map(Vec::len), Some(2));
        let refused = client
            .transaction(&[
                json!({"op": "add", "data": {"type": "orders", "attributes": {"name": "ok"}}}),
                json!({"op": "add", "data": {"type": "orders", "lid": "b", "attributes": {"name": "bad"}}}),
            ])
            .await
            .unwrap_err();
        assert_eq!(
            AtomicRefusal::of(&refused),
            vec![AtomicRefusal {
                operation: 1,
                code: "required".into(),
                pointer: "/data/attributes/name".into(),
                lid: Some("b".into()),
            }]
        );
    }

    fn refused(result: Result<Value, ClientError>) -> bool {
        matches!(result, Err(ClientError::Request(_)))
    }

    /// p8/06 R18: the delegated token goes only to `api_base`'s origin; a path that names
    /// another host (absolute URL, scheme-relative, backslash) is refused before any request.
    #[tokio::test]
    async fn token_only_to_the_api_base_origin() {
        let (base, requests) = serve(Arc::new(|_| jsonapi(200, json!({"data": []})))).await;
        let ctx = test_context(api(&base), Some("t-delegated"), Some("acme"), None);
        let client = ctx_client(&ctx);
        for path in [
            "https://evil.example/acme/connected-app-grants",
            "evil.example/connected-app-grants",
            "//evil.example/connected-app-grants",
            "/\\evil.example/connected-app-grants",
            "\\\\evil.example/x",
            "/connected-app-grants?x=1",
            "/connected-app-grants#x",
            "",
        ] {
            assert!(
                refused(client.request_path(Method::GET, path, &[], None).await),
                "{path}"
            );
        }
        assert!(requests.lock().unwrap().is_empty(), "nothing was sent");
        client
            .request_path(Method::GET, "/connected-app-grants", &[], None)
            .await
            .unwrap();
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].headers.get(http::header::AUTHORIZATION).unwrap(),
            "Bearer t-delegated"
        );
        let host = base.strip_prefix("http://").unwrap();
        assert_eq!(requests[0].headers.get(http::header::HOST).unwrap(), host);
    }

    /// p8/06 R18: a `.` or `..` segment, plain or percent-encoded, and an encoded `/` or `\` are
    /// refused before any request.
    #[tokio::test]
    async fn no_dot_segments() {
        let (base, requests) = serve(Arc::new(|_| jsonapi(200, json!({"data": null})))).await;
        let ctx = test_context(api(&base), Some("t"), Some("acme"), None);
        let client = ctx_client(&ctx);
        for path in [
            "/../other/api/contacts",
            "/api/../../other",
            "/./connected-app-grants",
            "/api/contacts/..",
            "/%2e%2e/other",
            "/%2E%2E/other",
            "/.%2e/other",
            "/%2e/connected-app-grants",
            "/api/contacts%2F..%2F..%2Fother",
            "/api/contacts%2f1",
            "/api/contacts%5C1",
            "/api/contacts%5c1",
            "/api//contacts",
            "/",
            "/api/contacts/",
            "/api/contacts\n",
            "/api/contacts%00",
        ] {
            assert!(
                refused(client.request_path(Method::GET, path, &[], None).await),
                "{path}"
            );
        }
        assert!(requests.lock().unwrap().is_empty(), "nothing was sent");
    }

    /// p8/06 R18: a path under `/{slug}/` reaches the issuer base as well as `/api/`, with its
    /// query; the platform's redirect is an answer, never followed (C24).
    #[tokio::test]
    async fn issuer_paths_reach_the_slug() {
        let (base, requests) = serve(Arc::new(|request| {
            if request.uri.contains("moved") {
                (StatusCode::FOUND, [(http::header::LOCATION, "https://evil.example/")]).into_response()
            } else {
                jsonapi(200, json!({"data": []}))
            }
        }))
        .await;
        let ctx = test_context(api(&base), Some("t"), Some("acme"), None);
        let client = ctx_client(&ctx);
        client
            .request_path(
                Method::GET,
                "/connected-app-grants",
                &[("filter[clientId]".into(), "c 1".into())],
                None,
            )
            .await
            .unwrap();
        client
            .request_path(Method::GET, "/user-delivery-work/op-1", &[], None)
            .await
            .unwrap();
        client
            .request_path(Method::GET, "/api/contacts/c%201", &[], None)
            .await
            .unwrap();
        let moved = client.request_path(Method::GET, "/moved", &[], None).await.unwrap_err();
        assert!(matches!(moved, ClientError::Api { status, .. } if status == StatusCode::FOUND));
        let uris: Vec<String> = requests.lock().unwrap().iter().map(|r| r.uri.clone()).collect();
        assert_eq!(
            uris,
            [
                "/acme/connected-app-grants?filter%5BclientId%5D=c+1",
                "/acme/user-delivery-work/op-1",
                "/acme/api/contacts/c%201",
                "/acme/moved",
            ]
        );
    }

    /// p8/06 R18: `request_path` never reaches a module route; only `module_get` and
    /// `module_bytes` do, `GET` only (R7, p8/05 C9). Every `/{slug}/modules/…` path is refused
    /// before any request.
    #[tokio::test]
    async fn unlisted_module_path_refused() {
        let (base, requests) = serve(Arc::new(|_| jsonapi(200, json!({"data": null})))).await;
        let ctx = test_context(api(&base), Some("t"), Some("acme"), None);
        let client = ctx_client(&ctx);
        for path in ["/modules/acc-crm/routes/x", "/modules", "/modules/"] {
            assert!(
                refused(client.request_path(Method::POST, path, &[], None).await),
                "{path}"
            );
        }
        assert!(requests.lock().unwrap().is_empty(), "nothing was sent");
        client
            .request_path(Method::GET, "/api/modules-catalog", &[], None)
            .await
            .unwrap();
    }

    /// p8/05 C9, p8/06 R7: `module_get` sends `GET` with the call's token to
    /// `/{slug}/modules/{module}{path}` on the API origin, with its query.
    #[tokio::test]
    async fn module_route_needs_get() {
        let (base, requests) = serve(Arc::new(|_| jsonapi(200, json!({"data": []})))).await;
        let ctx = test_context(api(&base), Some("t-delegated"), Some("acme"), None);
        let client = ctx_client(&ctx);
        let answer = client
            .module_get(
                "kn-files",
                "/attachments",
                &[("filter[record]".into(), "contacts/c 1".into())],
            )
            .await
            .unwrap();
        assert_eq!(answer, json!({"data": []}));
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, "GET");
        assert_eq!(
            requests[0].uri,
            "/acme/modules/kn-files/attachments?filter%5Brecord%5D=contacts%2Fc+1"
        );
        assert_eq!(
            requests[0].headers.get(http::header::AUTHORIZATION).unwrap(),
            "Bearer t-delegated"
        );
    }

    /// p8/05 C9: no other method reaches a module route, and a module id or path that breaks the
    /// rules is refused before any request.
    #[tokio::test]
    async fn module_route_refuses_other_methods() {
        let (base, requests) = serve(Arc::new(|_| jsonapi(200, json!({"data": null})))).await;
        let ctx = test_context(api(&base), Some("t"), Some("acme"), None);
        let client = ctx_client(&ctx);
        for method in [Method::POST, Method::PATCH, Method::PUT, Method::DELETE] {
            assert!(
                refused(
                    client
                        .request_path(method.clone(), "/modules/kn-files/attachments", &[], None)
                        .await
                ),
                "{method}"
            );
        }
        for (module, path) in [
            ("Kn-Files", "/attachments"),
            ("kn-files/../core", "/attachments"),
            ("", "/attachments"),
            ("kn-files", "attachments"),
            ("kn-files", "/../../api/contacts"),
            ("kn-files", "/%2e%2e/x"),
            ("kn-files", "/a%2Fb"),
            ("kn-files", "//evil.example/x"),
            ("kn-files", "/a?b"),
            ("kn-files", "/a#b"),
            ("kn-files", "/a/"),
        ] {
            assert!(refused(client.module_get(module, path, &[]).await), "{module} {path}");
        }
        assert!(requests.lock().unwrap().is_empty(), "nothing was sent");
    }

    fn bytes_answer(body: &'static [u8], content_type: &'static str) -> axum::response::Response {
        (StatusCode::OK, [(http::header::CONTENT_TYPE, content_type)], body).into_response()
    }

    /// p8/05 C5: a `Content-Length` over the bound is refused before the body is read.
    #[tokio::test]
    async fn bytes_refuses_a_long_content_length() {
        let (base, _) = serve(Arc::new(|_| bytes_answer(&[7; 64], "image/png"))).await;
        let ctx = test_context(api(&base), Some("t"), Some("acme"), None);
        let client = ctx_client(&ctx);
        let long = client
            .module_bytes("kn-files", "/attachments/a1/content", &[], 63)
            .await;
        assert!(matches!(long, Err(ClientError::TooLarge)), "{long:?}");
        let fits = client
            .module_bytes("kn-files", "/attachments/a1/content", &[], 64)
            .await
            .unwrap();
        assert_eq!(fits.body.len(), 64);
    }

    /// p8/05 C5: an answer without a `Content-Length` stops at the bound.
    #[tokio::test]
    async fn bytes_stops_at_the_bound() {
        let (base, _) = serve(Arc::new(|_| {
            let chunks =
                futures::stream::iter((0..8).map(|_| Ok::<_, std::io::Error>(bytes::Bytes::from_static(&[1; 32]))));
            (
                StatusCode::OK,
                [(http::header::CONTENT_TYPE, "application/octet-stream")],
                axum::body::Body::from_stream(chunks),
            )
                .into_response()
        }))
        .await;
        let ctx = test_context(api(&base), Some("t"), Some("acme"), None);
        let client = ctx_client(&ctx);
        let stopped = client
            .module_bytes("kn-files", "/attachments/a1/content", &[], 100)
            .await;
        assert!(matches!(stopped, Err(ClientError::TooLarge)), "{stopped:?}");
        let all = client
            .module_bytes("kn-files", "/attachments/a1/content", &[], 256)
            .await
            .unwrap();
        assert_eq!(all.body.len(), 256);
    }

    /// p8/05 C5: the bytes come back with the answer's `Content-Type` exactly, `Accept: */*`
    /// sent; an error answer is an API error.
    #[tokio::test]
    async fn bytes_keeps_content_type() {
        let (base, requests) = serve(Arc::new(|request| {
            if request.uri.ends_with("/missing/content") {
                jsonapi(404, json!({"errors": [{"status": "404", "code": "not_found"}]}))
            } else {
                bytes_answer(b"%PDF-1.7", "application/pdf; name=\"a b.pdf\"")
            }
        }))
        .await;
        let ctx = test_context(api(&base), Some("t"), Some("acme"), None);
        let client = ctx_client(&ctx);
        let file = client
            .module_bytes("kn-files", "/attachments/a1/content", &[], 1024)
            .await
            .unwrap();
        assert_eq!(file.content_type.as_deref(), Some("application/pdf; name=\"a b.pdf\""));
        assert_eq!(&file.body[..], b"%PDF-1.7");
        let missing = client
            .module_bytes("kn-files", "/attachments/missing/content", &[], 1024)
            .await;
        assert!(matches!(missing, Err(ClientError::Api { status, .. }) if status == StatusCode::NOT_FOUND));
        let requests = requests.lock().unwrap();
        assert_eq!(requests[0].headers.get(http::header::ACCEPT).unwrap(), "*/*");
        assert_eq!(requests[0].uri, "/acme/modules/kn-files/attachments/a1/content");
    }

    /// C24: a list follows `links.next` on the platform's origin and refuses another origin.
    #[tokio::test]
    async fn next_link_only_to_the_same_origin() {
        let (base, requests) = serve(Arc::new(|request| {
            if request.uri.contains("page%5Bnumber%5D=2") {
                jsonapi(200, json!({"data": [{"type": "orders", "id": "2"}], "links": {"next": "https://evil.example/acme/api/orders?page%5Bnumber%5D=3"}}))
            } else {
                jsonapi(200, json!({"data": [{"type": "orders", "id": "1"}], "links": {"next": "/acme/api/orders?page%5Bnumber%5D=2"}}))
            }
        }))
        .await;
        let ctx = test_context(api(&base), Some("t"), Some("acme"), None);
        let client = ctx_client(&ctx);
        let query = Query::new()
            .filter("status", "open")
            .filter_op("total", "gt", "10")
            .sort("-createdAt")
            .fields("orders", &["status", "total"])
            .page_size(1);
        assert!(matches!(client.list("orders", &query).await, Err(ClientError::Link)));
        let limited = client.list("orders", &query.clone().limit(2)).await.unwrap();
        assert_eq!(limited.len(), 2);
        let requests = requests.lock().unwrap();
        assert_eq!(
            requests[0].uri,
            "/acme/api/orders?filter%5Bstatus%5D=open&filter%5Btotal%5D%5Bgt%5D=10&sort=-createdAt&page%5Bsize%5D=1&fields%5Borders%5D=status%2Ctotal"
        );
        assert_eq!(requests[1].uri, "/acme/api/orders?page%5Bnumber%5D=2");
        assert_eq!(requests.len(), 4, "the other origin was never called");
    }

    /// Every credential-read purpose written in the workspace's sources matches
    /// `module-credential-read.v1`'s pattern (`^[A-Za-z0-9_.:-]{1,64}$`): core refuses any other
    /// with `400 INVALID_PAYLOAD`, as the Phase 4 gate found with the stub's hook route.
    #[test]
    fn every_purpose_literal_matches_the_schema() {
        use std::str::FromStr;

        use crate::protocol::generated::module_credential_read::CreateDataAttributesPurpose;

        fn sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    sources(&path, out);
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    out.push(path);
                }
            }
        }
        fn literal(rest: &str) -> &str {
            &rest[..rest.find('"').unwrap()]
        }

        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let mut files = Vec::new();
        sources(crates, &mut files);
        let mut found = Vec::new();
        for file in files {
            let text = std::fs::read_to_string(&file).unwrap();
            for (at, _) in text.match_indices(".read_credential") {
                let call = &text[at..];
                let call = &call[..call.find(';').unwrap_or(call.len())];
                if let Some(start) = call.find("Some(\"") {
                    found.push((file.clone(), literal(&call[start + 6..]).to_owned()));
                }
            }
            for (at, needle) in text.match_indices("\"purpose\": \"") {
                found.push((file.clone(), literal(&text[at + needle.len()..]).to_owned()));
            }
        }
        let purposes: Vec<&str> = found.iter().map(|(_, purpose)| purpose.as_str()).collect();
        assert!(
            purposes.contains(&"verify-hook-signature"),
            "the stub's purpose was found: {purposes:?}"
        );
        assert!(
            purposes.contains(&"checkout"),
            "this module's test purpose was found: {purposes:?}"
        );
        for (file, purpose) in &found {
            assert!(
                CreateDataAttributesPurpose::from_str(purpose).is_ok(),
                "{}: purpose {purpose:?} does not match module-credential-read.v1",
                file.display()
            );
        }
        assert!(CreateDataAttributesPurpose::from_str("verify the hook route's signature").is_err());
    }
}
