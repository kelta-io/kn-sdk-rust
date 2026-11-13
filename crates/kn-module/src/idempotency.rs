//! Idempotency on `Idempotency-Key` (kn-dev spec p4/10 C23).
//!
//! Per `(iss, install, endpoint path, Idempotency-Key)` the cache keeps the `2xx` answer the
//! module gave, with the SHA-256 of the request body. A repeat with the same bytes gets that answer
//! without the handler; the same key with other bytes is `422`. A refusal (`4xx`) or a `5xx` is
//! never stored, so a dead letter replayed after a fix reaches the handler again. A repeat while
//! the first is in flight on this replica waits for it, at most until its own deadline (the body's
//! `timeoutMs`, else 30 s), then answers `503` with `Retry-After: 1`.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::Duration;

use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use http::{HeaderMap, StatusCode};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use crate::answer::{author_bug, error_document, retry_later};
use crate::endpoint::{BoxFuture, Endpoint, Incoming, Target};

/// How long a call without `timeoutMs` waits for a duplicate in flight (C23).
pub const DEFAULT_WAIT: Duration = Duration::from_secs(30);

/// The JSON:API error code of a reused key with other bytes (C23).
pub const KEY_REUSED: &str = "IDEMPOTENCY_KEY_REUSED";

/// What one answer is remembered under (kn-dev spec p4/10 C23).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AnswerKey {
    /// The issuer (`iss`).
    pub iss: String,
    /// The install (`sub`: an install id, or a native module's id).
    pub install: String,
    /// The endpoint's path below the base path.
    pub path: String,
    /// The call's `Idempotency-Key`.
    pub idempotency_key: String,
}

impl AnswerKey {
    fn size(&self) -> usize {
        self.iss.len() + self.install.len() + self.path.len() + self.idempotency_key.len()
    }
}

/// A remembered `2xx` answer and the digest of the request that produced it (C23).
#[derive(Clone, Debug)]
pub struct StoredAnswer {
    /// The SHA-256 of the request body.
    pub digest: [u8; 32],
    /// The answer's status (always `2xx`).
    pub status: StatusCode,
    /// The answer's headers.
    pub headers: HeaderMap,
    /// The answer's body.
    pub body: Bytes,
}

impl StoredAnswer {
    fn size(&self) -> usize {
        let headers: usize = self
            .headers
            .iter()
            .map(|(name, value)| name.as_str().len() + value.len())
            .sum();
        // A fixed allowance for the entry itself.
        128 + headers + self.body.len()
    }

    fn response(&self) -> Response {
        let mut response = Response::new(Body::from(self.body.clone()));
        *response.status_mut() = self.status;
        *response.headers_mut() = self.headers.clone();
        response
    }
}

/// What the cache says about a call's key (C23).
pub enum Claim {
    /// The key is now this call's: run the handler, then [`AnswerCache::finish`].
    Run,
    /// The key has an answer for these bytes: replay it.
    Stored(StoredAnswer),
    /// The key was used with other bytes: `422`.
    Reused,
    /// The key is in flight on this replica: the future ends when that call finishes. Claim again
    /// after it.
    InFlight(BoxFuture<'static, ()>),
}

/// Where answers are remembered (kn-dev spec p4/10 C23). [`MemoryAnswerCache`] is the default.
pub trait AnswerCache: Send + Sync {
    /// Claims `key` for a call whose body has `digest`.
    fn claim<'a>(&'a self, key: &'a AnswerKey, digest: [u8; 32]) -> BoxFuture<'a, Claim>;

    /// Ends the claim [`Claim::Run`] gave: `Some` stores a `2xx` answer, `None` forgets the key.
    /// It never awaits, so it also runs when the call is dropped mid-handler.
    fn finish(&self, key: &AnswerKey, answer: Option<StoredAnswer>);
}

enum Entry {
    InFlight {
        digest: [u8; 32],
        /// Dropped when the entry is finished: every waiter's receiver then ends.
        _done: tokio::sync::watch::Sender<()>,
        waiting: tokio::sync::watch::Receiver<()>,
    },
    Stored {
        answer: StoredAnswer,
        expires: Instant,
        size: usize,
        generation: u64,
    },
}

#[derive(Default)]
struct Inner {
    entries: HashMap<AnswerKey, Entry>,
    /// Stored entries, oldest first, with the generation each was stored at.
    order: VecDeque<(AnswerKey, u64)>,
    bytes: usize,
    generation: u64,
}

impl Inner {
    fn remove_stored(&mut self, key: &AnswerKey) {
        if let Some(Entry::Stored { size, .. }) = self.entries.get(key) {
            self.bytes -= *size;
            self.entries.remove(key);
        }
    }

    fn evict_until(&mut self, limit: usize) {
        while self.bytes > limit {
            let Some((key, generation)) = self.order.pop_front() else {
                break;
            };
            if matches!(self.entries.get(&key), Some(Entry::Stored { generation: current, .. }) if *current == generation)
            {
                self.remove_stored(&key);
            }
        }
    }
}

/// The default answer cache (kn-dev spec p4/10 C23): in memory, bounded by `bytes` (oldest first),
/// each answer kept for `ttl`. A restart forgets it, which lets one repeat run again: the window
/// M12 already accepts.
pub struct MemoryAnswerCache {
    capacity: usize,
    ttl: Duration,
    inner: Mutex<Inner>,
}

impl MemoryAnswerCache {
    /// A cache of at most `bytes` of answers, each kept for `ttl`.
    pub fn new(bytes: usize, ttl: Duration) -> Self {
        Self {
            capacity: bytes,
            ttl,
            inner: Mutex::new(Inner::default()),
        }
    }

    fn locked(&self) -> std::sync::MutexGuard<'_, Inner> {
        match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// The bytes the stored answers take.
    pub fn bytes(&self) -> usize {
        self.locked().bytes
    }
}

impl AnswerCache for MemoryAnswerCache {
    fn claim<'a>(&'a self, key: &'a AnswerKey, digest: [u8; 32]) -> BoxFuture<'a, Claim> {
        let mut inner = self.locked();
        let now = Instant::now();
        if matches!(inner.entries.get(key), Some(Entry::Stored { expires, .. }) if *expires <= now) {
            inner.remove_stored(key);
        }
        let claim = match inner.entries.get(key) {
            Some(Entry::Stored { answer, .. }) if answer.digest == digest => Claim::Stored(answer.clone()),
            Some(Entry::Stored { .. }) => Claim::Reused,
            Some(Entry::InFlight { digest: first, .. }) if *first != digest => Claim::Reused,
            Some(Entry::InFlight { waiting, .. }) => {
                let mut waiting = waiting.clone();
                Claim::InFlight(Box::pin(async move {
                    // Ends when the first call finishes and drops the sender.
                    while waiting.changed().await.is_ok() {}
                }))
            }
            None => {
                let (done, waiting) = tokio::sync::watch::channel(());
                inner.entries.insert(
                    key.clone(),
                    Entry::InFlight {
                        digest,
                        _done: done,
                        waiting,
                    },
                );
                Claim::Run
            }
        };
        Box::pin(std::future::ready(claim))
    }

    fn finish(&self, key: &AnswerKey, answer: Option<StoredAnswer>) {
        let mut inner = self.locked();
        if matches!(inner.entries.get(key), Some(Entry::InFlight { .. })) {
            inner.entries.remove(key);
        }
        let Some(answer) = answer else { return };
        let size = answer.size() + key.size();
        if size > self.capacity {
            return;
        }
        inner.remove_stored(key);
        inner.generation += 1;
        let generation = inner.generation;
        inner.entries.insert(
            key.clone(),
            Entry::Stored {
                answer,
                expires: Instant::now() + self.ttl,
                size,
                generation,
            },
        );
        inner.order.push_back((key.clone(), generation));
        inner.bytes += size;
        inner.evict_until(self.capacity);
    }
}

/// The call's body member C23 reads: `timeoutMs`, leniently.
#[derive(Deserialize)]
struct Timeout {
    #[serde(rename = "timeoutMs")]
    timeout_ms: Option<u64>,
}

/// How long a call waits for a duplicate in flight: the body's `timeoutMs`, else [`DEFAULT_WAIT`].
pub(crate) fn wait_of(body: &[u8]) -> Duration {
    serde_json::from_slice::<Timeout>(body)
        .ok()
        .and_then(|timeout| timeout.timeout_ms)
        .map_or(DEFAULT_WAIT, Duration::from_millis)
}

/// Runs `endpoint` on `incoming` once per `Idempotency-Key` (kn-dev spec p4/10 C23). A call
/// without one just runs.
pub(crate) async fn once(
    cache: &dyn AnswerCache,
    iss: &str,
    target: &Target,
    incoming: Incoming,
    endpoint: Endpoint,
) -> Response {
    let Some(idempotency_key) = incoming.ctx.idempotency_key.clone() else {
        return endpoint(incoming).await;
    };
    let key = AnswerKey {
        iss: iss.to_owned(),
        install: incoming.ctx.verified.install_id().unwrap_or_default().to_owned(),
        path: incoming.parts.uri.path().to_owned(),
        idempotency_key,
    };
    let digest: [u8; 32] = Sha256::digest(&incoming.body).into();
    let received = Instant::from_std(incoming.ctx.received);
    let deadline = received + wait_of(&incoming.body);
    let cap = crate::router::cap(&incoming.state, target.kind());
    run_once(cache, &key, digest, deadline, cap, move || endpoint(incoming)).await
}

/// Forgets an in-flight key if the call is dropped before it finishes.
struct Release<'a> {
    cache: &'a dyn AnswerCache,
    key: &'a AnswerKey,
    armed: bool,
}

impl Drop for Release<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.cache.finish(self.key, None);
        }
    }
}

/// C23's decision for one call: `key` and `digest` name it, `deadline` bounds its wait for a
/// duplicate in flight, `cap` bounds the answer it buffers, `run` is the handler.
pub(crate) async fn run_once<F, Fut>(
    cache: &dyn AnswerCache,
    key: &AnswerKey,
    digest: [u8; 32],
    deadline: Instant,
    cap: usize,
    run: F,
) -> Response
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Response>,
{
    loop {
        match cache.claim(key, digest).await {
            Claim::Stored(answer) => return answer.response(),
            Claim::Reused => {
                return error_document(StatusCode::UNPROCESSABLE_ENTITY, KEY_REUSED, "Idempotency-Key reused");
            }
            Claim::InFlight(first) => {
                if tokio::time::timeout_at(deadline, first).await.is_err() {
                    return retry_later();
                }
            }
            Claim::Run => break,
        }
    }
    let mut release = Release {
        cache,
        key,
        armed: true,
    };
    let response = run().await;
    if !response.status().is_success() {
        return response;
    }
    let (parts, body) = response.into_parts();
    let body = match axum::body::to_bytes(body, cap).await {
        Ok(body) => body,
        Err(error) => return author_bug("answer over the configured cap", &error),
    };
    release.armed = false;
    cache.finish(
        key,
        Some(StoredAnswer {
            digest,
            status: parts.status,
            headers: parts.headers.clone(),
            body: body.clone(),
        }),
    );
    Response::from_parts(parts, Body::from(body))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::answer::{empty, json};

    fn key(idempotency_key: &str) -> AnswerKey {
        AnswerKey {
            iss: "https://platform.test/api/modules".into(),
            install: "0193f5b0-0000-7000-8000-000000000001".into(),
            path: "/actions/echo".into(),
            idempotency_key: idempotency_key.into(),
        }
    }

    fn digest(body: &[u8]) -> [u8; 32] {
        Sha256::digest(body).into()
    }

    fn later() -> Instant {
        Instant::now() + DEFAULT_WAIT
    }

    async fn text(response: Response) -> (StatusCode, Bytes) {
        let status = response.status();
        (
            status,
            axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap(),
        )
    }

    /// A handler that counts its runs and answers `status` with the run's number.
    fn counted(runs: &Arc<AtomicUsize>, status: StatusCode) -> impl FnOnce() -> BoxFuture<'static, Response> {
        let runs = runs.clone();
        move || {
            Box::pin(async move {
                let n = runs.fetch_add(1, Ordering::SeqCst) + 1;
                json(status, &serde_json::json!({ "run": n }))
            })
        }
    }

    /// C23: a repeat with the same bytes gets the first answer, without the handler.
    #[tokio::test]
    async fn a_repeat_replays_the_answer() {
        let cache = MemoryAnswerCache::new(1 << 20, Duration::from_secs(60));
        let runs = Arc::new(AtomicUsize::new(0));
        let k = key("a");
        let first = run_once(&cache, &k, digest(b"x"), later(), 1024, counted(&runs, StatusCode::OK)).await;
        let second = run_once(&cache, &k, digest(b"x"), later(), 1024, counted(&runs, StatusCode::OK)).await;
        assert_eq!(
            second.headers().get(http::header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        assert_eq!(text(first).await, text(second).await);
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        // Another key runs.
        run_once(
            &cache,
            &key("b"),
            digest(b"x"),
            later(),
            1024,
            counted(&runs, StatusCode::OK),
        )
        .await;
        assert_eq!(runs.load(Ordering::SeqCst), 2);
    }

    /// C23: a duplicate in flight waits for the first; past its own deadline it is `503`.
    #[tokio::test(start_paused = true)]
    async fn in_flight_duplicate_waits_until_its_deadline_then_503() {
        let cache = Arc::new(MemoryAnswerCache::new(1 << 20, Duration::from_secs(60)));
        let k = key("a");
        let (release, gate) = tokio::sync::oneshot::channel::<()>();
        let first = {
            let (cache, k) = (cache.clone(), k.clone());
            tokio::spawn(async move {
                run_once(cache.as_ref(), &k, digest(b"x"), later(), 1024, move || async move {
                    gate.await.unwrap();
                    json(StatusCode::OK, &serde_json::json!({ "first": true }))
                })
                .await
                .status()
            })
        };
        tokio::task::yield_now().await;
        let ran = Arc::new(AtomicUsize::new(0));
        let short = Instant::now() + Duration::from_secs(5);
        let late = run_once(
            cache.as_ref(),
            &k,
            digest(b"x"),
            short,
            1024,
            counted(&ran, StatusCode::OK),
        )
        .await;
        assert_eq!(late.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(late.headers().get(http::header::RETRY_AFTER).unwrap(), "1");
        // A duplicate that waits long enough gets the first call's answer.
        let waiting = {
            let (cache, k, ran) = (cache.clone(), k.clone(), ran.clone());
            tokio::spawn(async move {
                text(
                    run_once(
                        cache.as_ref(),
                        &k,
                        digest(b"x"),
                        later(),
                        1024,
                        counted(&ran, StatusCode::OK),
                    )
                    .await,
                )
                .await
            })
        };
        tokio::task::yield_now().await;
        release.send(()).unwrap();
        assert_eq!(first.await.unwrap(), StatusCode::OK);
        let (status, body) = waiting.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&body[..], br#"{"first":true}"#);
        assert_eq!(ran.load(Ordering::SeqCst), 0);
        assert_eq!(wait_of(br#"{"timeoutMs": 1500}"#), Duration::from_millis(1500));
        assert_eq!(wait_of(br#"{"timeoutMs": "x"}"#), DEFAULT_WAIT);
        assert_eq!(wait_of(b"not json"), DEFAULT_WAIT);
    }

    /// C23: a `4xx` or `5xx` is never stored; a `2xx` is.
    #[tokio::test]
    async fn only_2xx_answers_are_stored() {
        let cache = MemoryAnswerCache::new(1 << 20, Duration::from_secs(60));
        let runs = Arc::new(AtomicUsize::new(0));
        let k = key("a");
        for status in [StatusCode::SERVICE_UNAVAILABLE, StatusCode::BAD_REQUEST] {
            let answer = run_once(&cache, &k, digest(b"x"), later(), 1024, counted(&runs, status)).await;
            assert_eq!(answer.status(), status);
        }
        assert_eq!(cache.bytes(), 0);
        let answer = run_once(&cache, &k, digest(b"x"), later(), 1024, || async {
            empty(StatusCode::NO_CONTENT)
        })
        .await;
        assert_eq!(answer.status(), StatusCode::NO_CONTENT);
        let replay = run_once(&cache, &k, digest(b"x"), later(), 1024, counted(&runs, StatusCode::OK)).await;
        assert_eq!(replay.status(), StatusCode::NO_CONTENT);
        assert_eq!(runs.load(Ordering::SeqCst), 2);
    }

    /// C23: a dead letter (`422`) replayed with the same delivery id after the author's fix
    /// reaches the handler again.
    #[tokio::test]
    async fn a_replayed_dead_letter_runs_the_handler_again() {
        let cache = MemoryAnswerCache::new(1 << 20, Duration::from_secs(60));
        let runs = Arc::new(AtomicUsize::new(0));
        let k = key("delivery-1");
        let refused = run_once(
            &cache,
            &k,
            digest(b"e"),
            later(),
            1024,
            counted(&runs, StatusCode::UNPROCESSABLE_ENTITY),
        )
        .await;
        assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let fixed = run_once(&cache, &k, digest(b"e"), later(), 1024, || async {
            empty(StatusCode::NO_CONTENT)
        })
        .await;
        assert_eq!(fixed.status(), StatusCode::NO_CONTENT);
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        // A handler dropped mid-call frees the key too.
        let dropped_key = key("dropped");
        let dropped = run_once(&cache, &dropped_key, digest(b"e"), later(), 1024, || {
            std::future::pending::<Response>()
        });
        assert!(tokio::time::timeout(Duration::from_millis(10), dropped).await.is_err());
        let again = run_once(
            &cache,
            &key("dropped"),
            digest(b"e"),
            later(),
            1024,
            counted(&runs, StatusCode::OK),
        )
        .await;
        assert_eq!(again.status(), StatusCode::OK);
    }

    /// C23: the same key with other bytes is `422` and runs no handler.
    #[tokio::test]
    async fn same_key_other_body_is_422() {
        let cache = MemoryAnswerCache::new(1 << 20, Duration::from_secs(60));
        let runs = Arc::new(AtomicUsize::new(0));
        let k = key("a");
        run_once(&cache, &k, digest(b"x"), later(), 1024, counted(&runs, StatusCode::OK)).await;
        let reused = run_once(&cache, &k, digest(b"y"), later(), 1024, counted(&runs, StatusCode::OK)).await;
        assert_eq!(
            reused.headers().get(http::header::CONTENT_TYPE).unwrap(),
            "application/vnd.api+json"
        );
        let (status, body) = text(reused).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        let document: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(document["errors"][0]["code"], KEY_REUSED);
        assert_eq!(document["errors"][0]["detail"], "Idempotency-Key reused");
        assert_eq!(runs.load(Ordering::SeqCst), 1);
    }

    /// C23: the cache keeps at most its bytes, dropping the oldest answer first; an answer expires
    /// after the ttl.
    #[tokio::test(start_paused = true)]
    async fn bounded_oldest_first() {
        let body = vec![b'x'; 300];
        let answer = |body: &Vec<u8>| {
            let body = body.clone();
            move || async move { crate::answer::bytes_as(StatusCode::OK, "application/json", body) }
        };
        let cache = MemoryAnswerCache::new(1500, Duration::from_secs(60));
        for name in ["a", "b", "c"] {
            run_once(&cache, &key(name), digest(b"x"), later(), 1024, answer(&body)).await;
        }
        assert!(cache.bytes() <= 1500);
        let runs = Arc::new(AtomicUsize::new(0));
        // `a` was dropped: it runs again; `c` is still stored.
        run_once(
            &cache,
            &key("c"),
            digest(b"x"),
            later(),
            1024,
            counted(&runs, StatusCode::OK),
        )
        .await;
        assert_eq!(runs.load(Ordering::SeqCst), 0);
        run_once(
            &cache,
            &key("a"),
            digest(b"x"),
            later(),
            1024,
            counted(&runs, StatusCode::OK),
        )
        .await;
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        // An answer larger than the cache is never stored.
        let huge = vec![b'x'; 2000];
        run_once(&cache, &key("huge"), digest(b"x"), later(), 4096, answer(&huge)).await;
        run_once(
            &cache,
            &key("huge"),
            digest(b"x"),
            later(),
            4096,
            counted(&runs, StatusCode::OK),
        )
        .await;
        assert_eq!(runs.load(Ordering::SeqCst), 2);
        // Past the ttl, `c` runs again.
        tokio::time::advance(Duration::from_secs(61)).await;
        run_once(
            &cache,
            &key("c"),
            digest(b"x"),
            later(),
            1024,
            counted(&runs, StatusCode::OK),
        )
        .await;
        assert_eq!(runs.load(Ordering::SeqCst), 3);
    }
}
