//! The guarded client: one lookup, checked addresses only, no proxy, no redirect, verified TLS,
//! enforced timeouts and a response cap.

use std::error::Error as _;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use futures::StreamExt;
use futures::future::BoxFuture;
use http::header::{AUTHORIZATION, HeaderName, HeaderValue};
use http::{HeaderMap, Method, StatusCode};
use url::{Host, Url};

use crate::Roots;
use crate::policy::{Blocked, Policy};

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
}

impl fmt::Debug for Request {
    // Header values may hold a credential: only their names are shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("url", &self.url.as_str())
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
        }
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

    /// Sends `request` if `policy` allows its destination, within `limits`.
    pub async fn send(&self, policy: &Policy, request: Request, limits: Limits) -> Result<Response, EgressError> {
        tokio::time::timeout(limits.total, self.send_checked(policy, request, limits))
            .await
            .map_err(|_| EgressError::Timeout)?
    }

    async fn send_checked(&self, policy: &Policy, request: Request, limits: Limits) -> Result<Response, EgressError> {
        let target = policy.target(&request.url).map_err(EgressError::Blocked)?;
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
        let checked: Vec<SocketAddr> = addresses.iter().map(|ip| SocketAddr::new(*ip, target.port)).collect();

        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .https_only(true)
            .connect_timeout(limits.connect)
            .timeout(limits.total)
            .pool_max_idle_per_host(0)
            .tls_backend_preconfigured(self.tls.clone())
            .dns_resolver(Arc::new(NoLookup));
        if let Host::Domain(domain) = &target.host {
            builder = builder.resolve_to_addrs(domain, &checked);
        }
        let client = builder.build().map_err(|_| EgressError::Request)?;

        let mut outbound = client.request(request.method, request.url).headers(request.headers);
        if let Some(body) = request.body {
            outbound = outbound.body(body);
        }
        let answer = outbound.send().await.map_err(classify)?;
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
