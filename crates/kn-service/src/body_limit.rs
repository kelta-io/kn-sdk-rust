//! The request body limit (spec p1/10 → Limits, X13). axum's fixed default (2 MiB) is off on
//! every service route. Instead the body is bounded by a limit the service reads for each request
//! ([`BodyLimit`]; core reads `edge.request.max-body-bytes`, the edge's own setting), so the hop
//! behind the edge never refuses a body the edge accepted, and there is no second knob.
//!
//! A body over the limit is answered by the service's [`Service::payload_too_large`] handler
//! (core: the `PAYLOAD_TOO_LARGE` envelope; a process without one answers a bare `413`): at once
//! when `Content-Length` is over the limit, else as soon as a streamed (chunked) body passes it,
//! whatever the route's handler then answered. The handler takes [`PayloadTooLarge`] to name the
//! limit.
//!
//! [`Service::payload_too_large`]: crate::Service::payload_too_large

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{FromRequestParts, Request, State};
use axum::handler::Handler;
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http_body::{Frame, SizeHint};
use kn_config::Live;

use crate::BoxFuture;

/// The default limit, the seeded default of `edge.request.max-body-bytes` (10 MiB): what a
/// process uses when no service gives a [`BodyLimit`].
pub const MAX_BODY_BYTES: u64 = 10 * 1024 * 1024;

/// Reads a request's limit from its head.
type ReadLimit = dyn Fn(&Parts) -> BoxFuture<u64> + Send + Sync;

/// The most bytes a request body may have, read for each request from its head.
#[derive(Clone)]
pub struct BodyLimit(Arc<ReadLimit>);

impl BodyLimit {
    /// The limit `read` gives for a request's head (core: the tenant's effective value of a
    /// setting). It runs on the request's path before the body is read, so it must answer from
    /// memory or a cache, never wait long.
    pub fn per_request<F, Fut>(read: F) -> Self
    where
        F: Fn(&Parts) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = u64> + Send + 'static,
    {
        Self(Arc::new(move |parts| Box::pin(read(parts))))
    }

    /// The limit of a request with this head.
    pub async fn of(&self, parts: &Parts) -> u64 {
        (self.0)(parts).await
    }
}

impl From<Live<u64>> for BodyLimit {
    fn from(live: Live<u64>) -> Self {
        Self::per_request(move |_| std::future::ready(live.get()))
    }
}

impl From<u64> for BodyLimit {
    fn from(max: u64) -> Self {
        Self::from(Live::fixed(max))
    }
}

impl Default for BodyLimit {
    fn default() -> Self {
        MAX_BODY_BYTES.into()
    }
}

impl fmt::Debug for BodyLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BodyLimit(..)")
    }
}

/// What the answer to a body over the limit gets as an extractor: the limit it passed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayloadTooLarge {
    /// The limit, in bytes.
    pub max_bytes: u64,
}

impl<S: Send + Sync> FromRequestParts<S> for PayloadTooLarge {
    /// Only the body-limit layer calls the answer, and it always sets the limit.
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<PayloadTooLarge>()
            .copied()
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)
    }
}

/// Answers a request whose body is over the limit.
type Answer = dyn Fn(Request) -> BoxFuture<Response> + Send + Sync;

/// A service's answer to a body over the limit ([`crate::Service::payload_too_large`]).
#[derive(Clone)]
pub(crate) struct TooLargeAnswer(Arc<Answer>);

impl TooLargeAnswer {
    pub(crate) fn new<H, T>(handler: H) -> Self
    where
        H: Handler<T, ()>,
        T: 'static,
    {
        Self(Arc::new(move |request| Box::pin(handler.clone().call(request, ()))))
    }
}

impl fmt::Debug for TooLargeAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TooLargeAnswer(..)")
    }
}

/// The layer's state: the process's limit and answer (the first service's).
#[derive(Clone, Debug, Default)]
pub(crate) struct Limits {
    pub(crate) limit: BodyLimit,
    pub(crate) answer: Option<TooLargeAnswer>,
}

impl Limits {
    async fn too_large(&self, mut parts: Parts, max_bytes: u64) -> Response {
        parts.extensions.insert(PayloadTooLarge { max_bytes });
        match &self.answer {
            Some(answer) => (answer.0)(Request::from_parts(parts, Body::empty())).await,
            None => StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        }
    }
}

/// The layer: refuses a declared length over the limit before the route runs, and bounds a body
/// without one; a bounded body that passed the limit replaces the route's answer.
pub(crate) async fn layer(State(limits): State<Arc<Limits>>, request: Request, next: Next) -> Response {
    let (parts, body) = request.into_parts();
    let max_bytes = limits.limit.of(&parts).await;
    if content_length(&parts.headers).is_some_and(|declared| declared > max_bytes) {
        return limits.too_large(parts, max_bytes).await;
    }
    if body.is_end_stream() {
        return next.run(Request::from_parts(parts, body)).await;
    }
    let head = copy_head(&parts);
    let tripped = Arc::new(AtomicBool::new(false));
    let bounded = Body::new(Bounded {
        inner: body,
        remaining: max_bytes,
        tripped: tripped.clone(),
    });
    let response = next.run(Request::from_parts(parts, bounded)).await;
    if tripped.load(Ordering::Acquire) {
        return limits.too_large(head, max_bytes).await;
    }
    response
}

fn content_length(headers: &HeaderMap) -> Option<u64> {
    headers.get(header::CONTENT_LENGTH)?.to_str().ok()?.trim().parse().ok()
}

/// The head of a request, for the answer after the route consumed the request.
fn copy_head(parts: &Parts) -> Parts {
    let mut request = Request::new(());
    *request.method_mut() = parts.method.clone();
    *request.uri_mut() = parts.uri.clone();
    *request.version_mut() = parts.version;
    *request.headers_mut() = parts.headers.clone();
    *request.extensions_mut() = parts.extensions.clone();
    request.into_parts().0
}

/// The error a bounded body ends with once it passes the limit.
#[derive(Debug)]
struct OverLimit;

impl fmt::Display for OverLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the request body is over the limit")
    }
}

impl std::error::Error for OverLimit {}

/// A body that fails, and says so through `tripped`, once its data passes `remaining` bytes.
struct Bounded {
    inner: Body,
    remaining: u64,
    tripped: Arc<AtomicBool>,
}

impl HttpBody for Bounded {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let this = self.get_mut();
        if this.tripped.load(Ordering::Acquire) {
            return Poll::Ready(None);
        }
        let frame = match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => frame,
            other => return other,
        };
        if let Some(data) = frame.data_ref() {
            let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
            if len > this.remaining {
                this.tripped.store(true, Ordering::Release);
                return Poll::Ready(Some(Err(axum::Error::new(OverLimit))));
            }
            this.remaining -= len;
        }
        Poll::Ready(Some(Ok(frame)))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::atomic::AtomicU64;

    use axum::Router;
    use axum::http::Method;
    use futures::stream;
    use tower::ServiceExt as _;

    use super::*;
    use crate::health::HealthState;
    use crate::request_id::{REQUEST_ID_HEADER, RequestId};
    use crate::router::listener_router;
    use crate::routes::Routes;

    /// `POST /api/upload` answers the number of bytes it read, and counts its calls.
    fn upload_routes(calls: Arc<AtomicU64>) -> Routes {
        Routes::new().post("/api/upload", move |body: Bytes| {
            let calls = calls.clone();
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                body.len().to_string()
            }
        })
    }

    fn answer() -> TooLargeAnswer {
        TooLargeAnswer::new(|id: RequestId, too_large: PayloadTooLarge| async move {
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("over {} for {id}", too_large.max_bytes),
            )
        })
    }

    fn app(limit: BodyLimit, answer: Option<TooLargeAnswer>, calls: Arc<AtomicU64>) -> Router {
        let health = Arc::new(HealthState::default());
        health.readiness.mark_ready();
        listener_router(upload_routes(calls), None, Limits { limit, answer }, health, None, None)
    }

    async fn send(router: &Router, body: Body, length: Option<usize>) -> (StatusCode, Option<String>, String) {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/api/upload")
            .header(REQUEST_ID_HEADER, "req-1");
        if let Some(length) = length {
            request = request.header(header::CONTENT_LENGTH, length);
        }
        let response = router.clone().oneshot(request.body(body).unwrap()).await.unwrap();
        let status = response.status();
        let id = response
            .headers()
            .get(REQUEST_ID_HEADER)
            .map(|v| v.to_str().unwrap().to_owned());
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 16).await.unwrap();
        (status, id, String::from_utf8(bytes.to_vec()).unwrap())
    }

    /// A body of `chunks` chunks of `size` bytes with no length: what a chunked request is.
    fn streamed(chunks: usize, size: usize) -> Body {
        let parts = (0..chunks).map(move |_| Ok::<_, std::io::Error>(Bytes::from(vec![b'x'; size])));
        Body::from_stream(stream::iter(parts))
    }

    /// Spec p1/10 X13: axum's 2 MiB default is off; a body up to the limit reaches the route.
    #[tokio::test]
    async fn axum_default_limit_is_off() {
        let calls = Arc::new(AtomicU64::new(0));
        let router = app(BodyLimit::default(), Some(answer()), calls.clone());
        let three_mb = 3 * 1024 * 1024;
        let (status, _, body) = send(&router, Body::from(vec![b'x'; three_mb]), Some(three_mb)).await;
        assert_eq!((status, body), (StatusCode::OK, three_mb.to_string()));
        let (status, _, body) = send(&router, streamed(3, 1024 * 1024), None).await;
        assert_eq!((status, body), (StatusCode::OK, three_mb.to_string()));
        let ten_mib = usize::try_from(MAX_BODY_BYTES).unwrap();
        let (status, _, body) = send(&router, streamed(10, 1024 * 1024), None).await;
        assert_eq!(
            (status, body),
            (StatusCode::OK, ten_mib.to_string()),
            "exactly the limit"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    /// A declared length over the limit is the service's answer at once: the route never runs,
    /// and the answer carries the request id and the limit.
    #[tokio::test]
    async fn declared_length_over_the_limit_is_answered_before_the_route() {
        let calls = Arc::new(AtomicU64::new(0));
        let router = app(10.into(), Some(answer()), calls.clone());
        let (status, id, body) = send(&router, Body::from("0123456789A"), Some(11)).await;
        assert_eq!(
            (status, id.as_deref(), body.as_str()),
            (StatusCode::PAYLOAD_TOO_LARGE, Some("req-1"), "over 10 for req-1")
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let (status, _, body) = send(&router, Body::from("0123456789"), Some(10)).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "10"));
    }

    /// A streamed (chunked) body that passes the limit is the service's answer, whatever the
    /// route answered to its failed read.
    #[tokio::test]
    async fn streamed_body_over_the_limit_is_the_services_answer() {
        let calls = Arc::new(AtomicU64::new(0));
        let router = app(25.into(), Some(answer()), calls.clone());
        let (status, id, body) = send(&router, streamed(3, 10), None).await;
        assert_eq!(
            (status, id.as_deref(), body.as_str()),
            (StatusCode::PAYLOAD_TOO_LARGE, Some("req-1"), "over 25 for req-1")
        );
        let (status, _, body) = send(&router, streamed(2, 10), None).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "20"));
    }

    /// The limit is read for each request: a live value and a per-request one.
    #[tokio::test]
    async fn limit_is_read_for_each_request() {
        let calls = Arc::new(AtomicU64::new(0));
        let max = Arc::new(AtomicU64::new(5));
        let source = max.clone();
        let router = app(
            Live::from_fn(move || source.load(Ordering::SeqCst)).into(),
            Some(answer()),
            calls.clone(),
        );
        let (status, _, _) = send(&router, Body::from("123456"), Some(6)).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        max.store(6, Ordering::SeqCst);
        let (status, _, body) = send(&router, Body::from("123456"), Some(6)).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "6"));

        let by_path = BodyLimit::per_request(|parts: &Parts| {
            let max = if parts.uri.path() == "/api/upload" { 3 } else { 100 };
            async move { max }
        });
        let router = app(by_path, Some(answer()), calls.clone());
        let (status, _, body) = send(&router, Body::from("1234"), Some(4)).await;
        assert_eq!(
            (status, body.as_str()),
            (StatusCode::PAYLOAD_TOO_LARGE, "over 3 for req-1")
        );
    }

    /// Without a service answer the process answers a bare `413`.
    #[tokio::test]
    async fn without_an_answer_the_413_is_bare() {
        let calls = Arc::new(AtomicU64::new(0));
        let router = app(4.into(), None, calls);
        let (status, id, body) = send(&router, streamed(1, 5), None).await;
        assert_eq!(
            (status, id.as_deref(), body.as_str()),
            (StatusCode::PAYLOAD_TOO_LARGE, Some("req-1"), "")
        );
    }

    /// Over a real connection: a chunked body over the limit gets the answer (what the edge
    /// forwards, spec p1/10 → Limits).
    #[tokio::test]
    async fn chunked_request_over_a_socket() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let calls = Arc::new(AtomicU64::new(0));
        let service = crate::Service::new("limit-test", upload_routes(calls))
            .body_limit(16)
            .payload_too_large(|too_large: PayloadTooLarge| async move {
                (StatusCode::PAYLOAD_TOO_LARGE, format!("over {}", too_large.max_bytes))
            });
        let process = crate::testing::TestProcess::start(service, crate::testing::timings()).await;
        let mut socket = tokio::net::TcpStream::connect(process.address()).await.unwrap();
        socket
            .write_all(
                b"POST /api/upload HTTP/1.1\r\nHost: test\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n",
            )
            .await
            .unwrap();
        for _ in 0..3 {
            socket.write_all(b"a\r\n0123456789\r\n").await.unwrap();
        }
        socket.write_all(b"0\r\n\r\n").await.unwrap();
        let mut answer = Vec::new();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), socket.read_to_end(&mut answer)).await;
        let answer = String::from_utf8_lossy(&answer);
        assert!(answer.starts_with("HTTP/1.1 413"), "{answer}");
        assert!(answer.ends_with("over 16"), "{answer}");
        process.stop().await;
    }
}
