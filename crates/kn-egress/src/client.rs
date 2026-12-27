//! The guarded client: one lookup, checked addresses only, no proxy, no redirect, verified TLS,
//! enforced timeouts and a response cap. Three sends share the guard: a buffered one, a streamed
//! one and an HTTP/1.1 upgrade (kn-dev spec p4/06 C14).

use std::error::Error as _;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use futures::future::BoxFuture;
use futures::{Stream, StreamExt};
use http::header::{AUTHORIZATION, HeaderName, HeaderValue};
use http::{HeaderMap, Method, StatusCode};
use kn_config::Secret;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use url::{Host, Url};

use crate::Roots;
use crate::policy::{Blocked, Policy, Target};

/// How a host's addresses are found. [`SystemLookup`] in services; tests answer as they need.
pub trait Lookup: Send + Sync + 'static {
    /// The addresses of `host`. Called once per call.
    fn lookup(&self, host: String, port: u16) -> BoxFuture<'static, std::io::Result<Vec<IpAddr>>>;
}

/// The system resolver (`getaddrinfo` on tokio's blocking pool).
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemLookup;

impl Lookup for SystemLookup {
    fn lookup(&self, host: String, port: u16) -> BoxFuture<'static, std::io::Result<Vec<IpAddr>>> {
        Box::pin(async move {
            Ok(tokio::net::lookup_host((host.as_str(), port))
                .await?
                .map(|a| a.ip())
                .collect())
        })
    }
}

/// A call's limits (rule 8): the TCP and TLS connect, the whole call (lookup, connect, answer and
/// body), and the most body bytes read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Connecting, the TLS handshake included.
    pub connect: Duration,
    /// The whole call.
    pub total: Duration,
    /// The most body bytes read; more is [`EgressError::TooLarge`].
    pub max_body: usize,
}

/// One outbound request.
#[derive(Clone)]
pub struct Request {
    method: Method,
    url: Url,
    headers: HeaderMap,
    body: Option<Bytes>,
    /// Query pairs that carry a secret (kn-dev spec p6/10 C18): joined into the URL only when the
    /// request is handed to the HTTP client, never shown.
    secret_query: Vec<(String, Secret<String>)>,
    private_path: bool,
}

impl fmt::Debug for Request {
    // Header values may hold a credential: only their names are shown. The query may hold one
    // too (an API key sent as a query parameter): only scheme, host, port and path are shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("scheme", &self.url.scheme())
            .field("host", &self.url.host_str())
            .field("port", &self.url.port_or_known_default())
            .field(
                "path",
                &if self.private_path {
                    "[redacted]"
                } else {
                    self.url.path()
                },
            )
            .field("headers", &self.headers.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl Request {
    /// A request without headers or body.
    pub fn new(method: Method, url: Url) -> Self {
        Self {
            method,
            url,
            headers: HeaderMap::new(),
            body: None,
            secret_query: Vec::new(),
            private_path: false,
        }
    }

    /// Mark the destination path as sensitive (for capability URLs, including Web Push).
    /// Debug still reports the method and origin but never the path or query.
    pub fn private_path(mut self) -> Self {
        self.private_path = true;
        self
    }

    /// A `GET`.
    pub fn get(url: Url) -> Self {
        Self::new(Method::GET, url)
    }

    /// Adds a header.
    pub fn header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.append(name, value);
        self
    }

    /// `Authorization: Bearer <token>`, marked sensitive so no layer records it. A token that is
    /// not a valid header value is refused without saying why.
    pub fn bearer(self, token: &str) -> Result<Self, EgressError> {
        let mut value = HeaderValue::try_from(format!("Bearer {token}")).map_err(|_| EgressError::Request)?;
        value.set_sensitive(true);
        Ok(self.header(AUTHORIZATION, value))
    }

    /// Adds a header whose value is a secret, marked sensitive so no layer records it (kn-dev spec
    /// p6/10 C18). A value that is not a valid header value is refused without saying why.
    pub fn secret_header(self, name: HeaderName, value: &Secret<String>) -> Result<Self, EgressError> {
        let mut value = HeaderValue::try_from(value.expose().as_str()).map_err(|_| EgressError::Request)?;
        value.set_sensitive(true);
        Ok(self.header(name, value))
    }

    /// Appends a query parameter whose value is a secret (kn-dev spec p6/10 C18). It is held as a
    /// [`Secret`] and joined into the URL only when the request is sent, after every pair already
    /// in the URL; `Debug` and every error leave it out.
    #[must_use]
    pub fn query_pair_secret(mut self, name: &str, value: Secret<String>) -> Self {
        self.secret_query.push((name.to_owned(), value));
        self
    }

    /// The method.
    pub fn method(&self) -> &Method {
        &self.method
    }

    /// The URL, without the secret query pairs.
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// The headers; a secret one is marked sensitive.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// The names of the secret query pairs, in order.
    pub fn secret_query_names(&self) -> impl Iterator<Item = &str> {
        self.secret_query.iter().map(|(name, _)| name.as_str())
    }

    /// The body.
    pub fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = Some(body.into());
        self
    }
}

/// The destination's answer, whatever its status: a `3xx` is an answer, not followed.
#[derive(Debug, Clone)]
pub struct Response {
    /// The status.
    pub status: StatusCode,
    /// The headers.
    pub headers: HeaderMap,
    /// The body, at most [`Limits::max_body`] bytes. Untrusted: it may echo the request's secret.
    pub body: Bytes,
}

/// The response head only. The untrusted body is dropped without being read, and the header
/// values are not included in Debug because the provider could echo a credential.
pub struct ResponseHead {
    /// The status.
    pub status: StatusCode,
    /// Response headers; potentially sensitive/untrusted.
    pub headers: HeaderMap,
}
impl fmt::Debug for ResponseHead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseHead")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// Why a call failed. No variant holds the URL, a header or the destination's text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EgressError {
    /// The guard refused the destination.
    #[error("destination blocked: {0}")]
    Blocked(Blocked),
    /// No address, or no connection.
    #[error("the destination is unreachable")]
    Unreachable,
    /// Past a limit of [`Limits`].
    #[error("the call timed out")]
    Timeout,
    /// The TLS handshake or the certificate failed.
    #[error("TLS failed")]
    Tls,
    /// A body over [`Limits::max_body`].
    #[error("the answer is too large")]
    TooLarge,
    /// Not HTTP the client can read.
    #[error("the answer is not readable HTTP")]
    Protocol,
    /// The request could not be built (a header value).
    #[error("the request is malformed")]
    Request,
}

impl EgressError {
    /// The credential-test code (kn-protocol `credential-test.v1` `$defs/code`).
    pub fn code(&self) -> &'static str {
        match self {
            Self::Blocked(_) => "DESTINATION_BLOCKED",
            Self::Unreachable => "UNREACHABLE",
            Self::Timeout => "TIMEOUT",
            Self::Tls => "TLS_FAILED",
            Self::TooLarge | Self::Protocol | Self::Request => "UNEXPECTED_ANSWER",
        }
    }
}

/// The guarded client of one process: its TLS roots and its resolver.
#[derive(Clone)]
pub struct Egress {
    tls: rustls::ClientConfig,
    lookup: Arc<dyn Lookup>,
}

impl fmt::Debug for Egress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Egress").finish_non_exhaustive()
    }
}

impl Egress {
    /// A client trusting `roots`, resolving with [`SystemLookup`].
    pub fn new(roots: &Roots) -> Result<Self, rustls::Error> {
        Ok(Self {
            tls: roots.client_config()?,
            lookup: Arc::new(SystemLookup),
        })
    }

    /// The same client with another resolver.
    pub fn with_lookup(mut self, lookup: impl Lookup) -> Self {
        self.lookup = Arc::new(lookup);
        self
    }

    /// The resolver, for the TCP connector.
    pub(crate) fn resolver(&self) -> &dyn Lookup {
        self.lookup.as_ref()
    }

    /// Send a guarded request and return only the response head, bounded by connect and total
    /// deadlines. The provider's body is dropped immediately without polling it, regardless of
    /// its announced length. Uses the same checked DNS/TLS/no-redirect client as other sends.
    pub async fn send_head(
        &self,
        policy: &Policy,
        request: Request,
        connect: Duration,
        total: Duration,
    ) -> Result<ResponseHead, EgressError> {
        tokio::time::timeout(total, async {
            let client = self.client(policy, &request.url, connect, Some(total), false).await?;
            let answer = outbound(&client, request).send().await.map_err(classify)?;
            Ok(ResponseHead {
                status: answer.status(),
                headers: answer.headers().clone(),
            })
        })
        .await
        .map_err(|_| EgressError::Timeout)?
    }

    /// Sends `request` if `policy` allows its destination, within `limits`.
    pub async fn send(&self, policy: &Policy, request: Request, limits: Limits) -> Result<Response, EgressError> {
        tokio::time::timeout(limits.total, self.send_checked(policy, request, limits))
            .await
            .map_err(|_| EgressError::Timeout)?
    }

    async fn send_checked(&self, policy: &Policy, request: Request, limits: Limits) -> Result<Response, EgressError> {
        let client = self
            .client(policy, &request.url, limits.connect, Some(limits.total), false)
            .await?;
        let answer = outbound(&client, request).send().await.map_err(classify)?;
        if answer.content_length().is_some_and(|n| n > limits.max_body as u64) {
            return Err(EgressError::TooLarge);
        }
        let status = answer.status();
        let headers = answer.headers().clone();
        let mut body = BytesMut::new();
        let mut stream = answer.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(classify)?;
            if body.len() + chunk.len() > limits.max_body {
                return Err(EgressError::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Response {
            status,
            headers,
            body: body.freeze(),
        })
    }

    /// Sends `request` if `policy` allows its destination and answers as soon as the response
    /// head is read, within [`StreamLimits::head`]. The body is not buffered: [`Streamed::body`]
    /// yields it chunk by chunk under the idle timeout, the whole-call deadline and the byte cap.
    /// The guard is [`Egress::send`]'s: one lookup, the checked addresses only, no proxy, no
    /// redirect, no pooled connection. A `Content-Length` over the cap is
    /// [`EgressError::TooLarge`] before any byte is passed on.
    pub async fn send_streaming(
        &self,
        policy: &Policy,
        request: Request,
        limits: StreamLimits,
    ) -> Result<Streamed, EgressError> {
        let started = tokio::time::Instant::now();
        let answer = tokio::time::timeout(limits.head_deadline(), async {
            let client = self.client(policy, &request.url, limits.connect, None, false).await?;
            outbound(&client, request).send().await.map_err(classify)
        })
        .await
        .map_err(|_| EgressError::Timeout)??;
        streamed(answer, limits, started)
    }

    /// Sends an HTTP/1.1 upgrade request (a WebSocket handshake) under the same guard and
    /// address pinning as [`Egress::send`], within [`StreamLimits::head`]. Its TLS handshake
    /// offers only `http/1.1` by ALPN, so a destination that also offers `h2` agrees on HTTP/1.1.
    /// The caller writes the handshake's headers (`Connection`, `Upgrade`, `Sec-WebSocket-*`)
    /// and checks the answer's:
    /// a `101` gives its raw response headers and the connection's bytes
    /// ([`Upgrade::Switched`]), and nothing here reads `Sec-WebSocket-Accept`, a subprotocol or
    /// an extension. Any other status is an ordinary answer ([`Upgrade::Answered`]), streamed
    /// under `limits`. The URL keeps the `https` scheme: `wss` is refused like any other.
    pub async fn upgrade(
        &self,
        policy: &Policy,
        request: Request,
        limits: StreamLimits,
    ) -> Result<Upgrade, EgressError> {
        let started = tokio::time::Instant::now();
        tokio::time::timeout(limits.head_deadline(), async {
            let client = self.client(policy, &request.url, limits.connect, None, true).await?;
            let answer = outbound(&client, request).send().await.map_err(classify)?;
            if answer.status() != StatusCode::SWITCHING_PROTOCOLS {
                return streamed(answer, limits, started).map(Upgrade::Answered);
            }
            let headers = answer.headers().clone();
            let io = answer.upgrade().await.map_err(|_| EgressError::Protocol)?;
            Ok(Upgrade::Switched(Upgraded {
                headers,
                io: UpgradedIo(io),
            }))
        })
        .await
        .map_err(|_| EgressError::Timeout)?
    }

    /// Resolve and validate a destination without connecting. This is a preflight only: a
    /// subsequent send performs a fresh guarded lookup and pins its own checked addresses.
    pub async fn validate_destination(&self, policy: &Policy, url: &Url, timeout: Duration) -> Result<(), EgressError> {
        tokio::time::timeout(timeout, self.checked_destination(policy, url))
            .await
            .map_err(|_| EgressError::Timeout)??;
        Ok(())
    }

    async fn checked_destination(&self, policy: &Policy, url: &Url) -> Result<(Target, Vec<SocketAddr>), EgressError> {
        let target = policy.target(url).map_err(EgressError::Blocked)?;
        let addresses = match &target.host {
            Host::Ipv4(ip) => vec![IpAddr::V4(*ip)],
            Host::Ipv6(ip) => vec![IpAddr::V6(*ip)],
            Host::Domain(domain) => self
                .lookup
                .lookup(domain.clone(), target.port)
                .await
                .map_err(|_| EgressError::Unreachable)?,
        };
        if addresses.is_empty() {
            return Err(EgressError::Unreachable);
        }
        if !target.listed && !addresses.iter().all(|ip| policy.address_allowed(*ip)) {
            return Err(EgressError::Blocked(Blocked::Address));
        }
        let checked = addresses.iter().map(|ip| SocketAddr::new(*ip, target.port)).collect();
        Ok((target, checked))
    }

    /// The guard, shared by every send: the policy's verdict on the URL, one lookup, every
    /// address checked, and a client that can connect only to the checked addresses.
    async fn client(
        &self,
        policy: &Policy,
        url: &Url,
        connect: Duration,
        total: Option<Duration>,
        http1_only: bool,
    ) -> Result<reqwest::Client, EgressError> {
        let (target, checked) = self.checked_destination(policy, url).await?;

        // A preconfigured TLS config reaches the connection as it is: reqwest sets no ALPN on
        // it. An upgrade offers `http/1.1` alone, so a destination that also speaks `h2` agrees
        // on the one protocol a WebSocket handshake runs on (kn-dev spec p4/06 C19); every other
        // call offers none and speaks HTTP/1.1.
        let mut tls = self.tls.clone();
        if http1_only {
            tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        }
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .https_only(true)
            .connect_timeout(connect)
            .pool_max_idle_per_host(0)
            .tls_backend_preconfigured(tls)
            .dns_resolver(Arc::new(NoLookup));
        if let Some(total) = total {
            builder = builder.timeout(total);
        }
        if http1_only {
            builder = builder.http1_only();
        }
        if let Host::Domain(domain) = &target.host {
            builder = builder.resolve_to_addrs(domain, &checked);
        }
        builder.build().map_err(|_| EgressError::Request)
    }
}

/// The request as the HTTP client takes it: the secret query pairs are joined into the URL here,
/// and the joined URL lives only inside the built request, which the send drops.
fn outbound(client: &reqwest::Client, request: Request) -> reqwest::RequestBuilder {
    let Request {
        method,
        mut url,
        headers,
        body,
        secret_query,
        private_path: _,
    } = request;
    if !secret_query.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for (name, value) in &secret_query {
            pairs.append_pair(name, value.expose());
        }
    }
    drop(secret_query);
    let mut outbound = client.request(method, url).headers(headers);
    if let Some(body) = body {
        outbound = outbound.body(body);
    }
    outbound
}

/// A streamed call's limits (rule 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamLimits {
    /// Connecting, the TLS handshake included.
    pub connect: Duration,
    /// The lookup, the connection, the request and the response head (the status line and the
    /// headers; a `101` and its upgrade for [`Egress::upgrade`]).
    pub head: Duration,
    /// The longest wait for the next body chunk; past it the body ends with
    /// [`EgressError::Timeout`].
    pub idle: Duration,
    /// The whole call, from its start to the body's last byte; `None` for a stream that only
    /// `idle` and its reader bound. Past it the body ends with [`EgressError::Timeout`].
    pub total: Option<Duration>,
    /// The most body bytes passed on, counted while streaming; a chunk that would pass it is
    /// dropped and the body ends with [`EgressError::TooLarge`].
    pub max_body: u64,
}

impl StreamLimits {
    /// The head's deadline: `head`, or `total` when that is shorter.
    fn head_deadline(&self) -> Duration {
        self.total.map_or(self.head, |total| total.min(self.head))
    }
}

/// A streamed answer, whatever its status: a `3xx` is an answer, not followed.
#[derive(Debug)]
pub struct Streamed {
    /// The status.
    pub status: StatusCode,
    /// The headers.
    pub headers: HeaderMap,
    /// The body. Untrusted: it may echo the request's secret.
    pub body: BodyStream,
}

/// A streamed answer's body: each chunk as the destination sends it, never buffered here. It ends
/// with one `Err` when a limit of [`StreamLimits`] is passed or the connection fails; dropping it
/// closes the connection. It is fused: polled after its end, it yields `None` again.
pub struct BodyStream {
    inner: futures::stream::Fuse<Chunks>,
}

/// The unfused chunk stream behind a [`BodyStream`].
type Chunks = Pin<Box<dyn Stream<Item = Result<Bytes, EgressError>> + Send>>;

impl BodyStream {
    /// A body of `bytes` already read: one chunk, then its end (an empty body yields none). For a
    /// caller that read an answer whole to check it before passing it on (kn-dev spec p5/01).
    pub fn buffered(bytes: Bytes) -> Self {
        let chunk = (!bytes.is_empty()).then_some(Ok(bytes));
        Self {
            inner: (Box::pin(futures::stream::iter(chunk)) as Chunks).fuse(),
        }
    }
}

impl fmt::Debug for BodyStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BodyStream").finish_non_exhaustive()
    }
}

impl Stream for BodyStream {
    type Item = Result<Bytes, EgressError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.inner).poll_next(cx)
    }
}

impl futures::stream::FusedStream for BodyStream {
    fn is_terminated(&self) -> bool {
        self.inner.is_terminated()
    }
}

/// What the destination answered an upgrade request.
#[derive(Debug)]
pub enum Upgrade {
    /// `101 Switching Protocols`: the connection is the caller's.
    Switched(Upgraded),
    /// Any other status: an ordinary answer.
    Answered(Streamed),
}

/// An upgraded connection.
#[derive(Debug)]
pub struct Upgraded {
    /// The `101` response's headers, as received: the caller checks them.
    pub headers: HeaderMap,
    /// The connection's bytes after the response head, both ways.
    pub io: UpgradedIo,
}

/// The bytes of an upgraded connection: the pinned, TLS-verified connection the handshake used.
pub struct UpgradedIo(reqwest::Upgraded);

impl fmt::Debug for UpgradedIo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpgradedIo").finish_non_exhaustive()
    }
}

impl AsyncRead for UpgradedIo {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for UpgradedIo {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// The head of `answer` and its body under `limits` (`idle`, `total` from `started`, `max_body`),
/// as [`Egress::send_streaming`] answers it, for a caller that sent the request on its own
/// client: a native module's route call (kn-dev spec p5/14 C2), whose address is the operator's
/// and never a tenant's. A `Content-Length` over the cap is [`EgressError::TooLarge`].
///
/// # Errors
/// [`EgressError::TooLarge`].
pub fn streamed_answer(
    answer: reqwest::Response,
    limits: StreamLimits,
    started: tokio::time::Instant,
) -> Result<Streamed, EgressError> {
    streamed(answer, limits, started)
}

/// The head of `answer` and its body under `limits`, for a call that began at `started`.
fn streamed(
    answer: reqwest::Response,
    limits: StreamLimits,
    started: tokio::time::Instant,
) -> Result<Streamed, EgressError> {
    if answer.content_length().is_some_and(|n| n > limits.max_body) {
        return Err(EgressError::TooLarge);
    }
    let status = answer.status();
    let headers = answer.headers().clone();
    let deadline = limits.total.map(|total| started + total);
    let chunks = answer.bytes_stream();
    // State: the chunks, the bytes passed on, and whether the body has ended.
    let inner = futures::stream::unfold(
        (Box::pin(chunks), 0u64, false),
        move |(mut chunks, sent, ended)| async move {
            if ended {
                return None;
            }
            let idle = tokio::time::Instant::now() + limits.idle;
            let wait = deadline.map_or(idle, |deadline| deadline.min(idle));
            let item = match tokio::time::timeout_at(wait, chunks.next()).await {
                Err(_) => Err(EgressError::Timeout),
                Ok(None) => return None,
                Ok(Some(Err(error))) => Err(classify(error)),
                Ok(Some(Ok(chunk))) => match sent.checked_add(chunk.len() as u64) {
                    Some(total) if total <= limits.max_body => return Some((Ok(chunk), (chunks, total, false))),
                    _ => Err(EgressError::TooLarge),
                },
            };
            Some((item, (chunks, sent, true)))
        },
    );
    Ok(Streamed {
        status,
        headers,
        body: BodyStream {
            inner: (Box::pin(inner) as Chunks).fuse(),
        },
    })
}

/// The client's resolver for every name but the checked one: no second lookup, ever.
struct NoLookup;

impl reqwest::dns::Resolve for NoLookup {
    fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async { Err::<reqwest::dns::Addrs, _>("kn-egress resolves each host once".into()) })
    }
}

fn classify(error: reqwest::Error) -> EgressError {
    if error.is_timeout() {
        return EgressError::Timeout;
    }
    let mut source = error.source();
    while let Some(cause) = source {
        if is_tls(cause) {
            return EgressError::Tls;
        }
        source = cause.source();
    }
    if error.is_connect() {
        EgressError::Unreachable
    } else {
        EgressError::Protocol
    }
}

/// A rustls error, or an `io::Error` wrapping one at any depth: `io::Error::source` skips the
/// error it wraps, so the chain alone never reaches it.
fn is_tls(mut cause: &(dyn std::error::Error + 'static)) -> bool {
    loop {
        if cause.downcast_ref::<rustls::Error>().is_some() {
            return true;
        }
        match cause.downcast_ref::<std::io::Error>().and_then(|io| io.get_ref()) {
            Some(inner) => cause = inner,
            None => return false,
        }
    }
}
