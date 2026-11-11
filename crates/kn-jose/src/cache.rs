//! The JWKS cache of spec p1/10 → Keys, for ES256 key sets (spec p4/02: M3 for modules, C20 (4)
//! for kn-identity's copy of core's grant keys).
//!
//! - A set older than its staleness interval ([`Intervals::refresh`], or the answer's `max-age`
//!   when shorter) is refreshed before a lookup uses it; a caller may also refresh on a timer or
//!   on a `ConfigChanged` delivery ([`JwksCache::refresh`]).
//! - An unknown `kid` starts one refresh at most every [`Intervals::min_refresh`], and lookups
//!   that arrive meanwhile wait for that same refresh, whatever `kid` each asked for.
//! - A failed or invalid fetch keeps the old set. While the last attempt failed, an unknown `kid`
//!   is [`KeyLookup::Unavailable`] (`503`), else [`KeyLookup::Unknown`] (`401`).
//! - A successful fetch replaces the whole set, so a `kid` the answer no longer lists is dropped.
//!
//! The source enforces the fetch's deadline, redirect rule and size cap ([`KeySource`]); the
//! cache refuses a body over [`crate::jwk::MAX_JWKS_BYTES`] whatever the source did.

use std::future::Future;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::time::Instant;

use crate::jwk::{JwkError, KeySet, PublicKey};

/// The longest a module keeps a set, whatever its `max-age` (M3: 1 h).
pub const MAX_STALENESS: Duration = Duration::from_secs(3600);

/// One fetched JWK set body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fetched {
    /// The body bytes, read with the source's cap.
    pub body: Vec<u8>,
    /// The answer's `Cache-Control: max-age`, when it had one.
    pub max_age: Option<Duration>,
}

/// Why a fetch gave no body.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("JWKS fetch failed: {0}")]
pub struct FetchError(pub String);

/// Where a cache's set comes from. Every implementation enforces a deadline, follows no
/// redirect and caps the body at [`crate::jwk::MAX_JWKS_BYTES`] (M3, C20 (4)).
pub trait KeySource: Send + Sync {
    /// Fetches the set once.
    fn fetch(&self) -> impl Future<Output = Result<Fetched, FetchError>> + Send;
}

/// The cache's two intervals, read per lookup so a runtime setting applies at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Intervals {
    /// How old a set may be before a lookup refreshes it (capped by the answer's `max-age`).
    pub refresh: Duration,
    /// The least time between two refreshes an unknown `kid` starts.
    pub min_refresh: Duration,
}

impl Intervals {
    /// M3's intervals for a module: at most 1 h old, an unknown `kid` refetches at most every
    /// 10 s.
    pub const MODULE: Self = Self {
        refresh: MAX_STALENESS,
        min_refresh: Duration::from_secs(10),
    };
}

/// The answer to a `kid` lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyLookup {
    /// The key.
    Found(PublicKey),
    /// Unknown after a successful refresh: `401`.
    Unknown,
    /// Unknown while the last attempt failed, or before any set loaded: `503`.
    Unavailable,
}

/// Why a refresh failed. The old set is kept.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RefreshError {
    /// The source failed.
    #[error(transparent)]
    Fetch(#[from] FetchError),
    /// The body is not a usable set.
    #[error(transparent)]
    Set(#[from] JwkError),
}

#[derive(Clone, Debug)]
struct Loaded {
    set: Arc<KeySet>,
    at: Instant,
    max_age: Option<Duration>,
}

impl Loaded {
    fn stale(&self, refresh: Duration) -> bool {
        let limit = self.max_age.map_or(refresh, |age| age.min(refresh)).min(MAX_STALENESS);
        self.at.elapsed() >= limit
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Attempt {
    /// When an unknown `kid` last started a refresh (the minimum interval's clock).
    unknown_kid_at: Option<Instant>,
    /// When a stale set last started a refresh.
    stale_at: Option<Instant>,
    /// Whether the last attempt of any kind succeeded.
    ok: bool,
}

/// A JWKS cache over one source.
pub struct JwksCache<S> {
    source: S,
    loaded: RwLock<Option<Loaded>>,
    attempt: tokio::sync::Mutex<Attempt>,
}

impl<S> std::fmt::Debug for JwksCache<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwksCache")
            .field("keys", &self.set().map(|set| set.len()))
            .finish_non_exhaustive()
    }
}

impl<S> JwksCache<S> {
    /// An empty cache over `source`.
    pub fn new(source: S) -> Self {
        Self {
            source,
            loaded: RwLock::new(None),
            attempt: tokio::sync::Mutex::new(Attempt::default()),
        }
    }

    /// The source.
    pub fn source(&self) -> &S {
        &self.source
    }

    /// The loaded set, if any.
    pub fn set(&self) -> Option<Arc<KeySet>> {
        self.read().map(|loaded| loaded.set)
    }

    /// Whether a usable set was loaded.
    pub fn is_loaded(&self) -> bool {
        self.read().is_some()
    }

    fn read(&self) -> Option<Loaded> {
        match self.loaded.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn store(&self, loaded: Loaded) {
        match self.loaded.write() {
            Ok(mut guard) => *guard = Some(loaded),
            Err(poisoned) => *poisoned.into_inner() = Some(loaded),
        }
    }

    fn current(&self, kid: &str) -> Option<PublicKey> {
        self.read().and_then(|loaded| loaded.set.get(kid).cloned())
    }
}

impl<S: KeySource> JwksCache<S> {
    async fn fetch(&self) -> Result<(), RefreshError> {
        let result = match self.source.fetch().await {
            Ok(fetched) => KeySet::parse(&fetched.body)
                .map(|set| (set, fetched.max_age))
                .map_err(RefreshError::from),
            Err(error) => Err(RefreshError::from(error)),
        };
        match result {
            Ok((set, max_age)) => {
                self.store(Loaded {
                    set: Arc::new(set),
                    at: Instant::now(),
                    max_age,
                });
                Ok(())
            }
            Err(error) => {
                tracing::warn!(%error, "JWKS refresh failed; the current keys are kept");
                Err(error)
            }
        }
    }

    async fn attempt(&self, attempt: &mut Attempt) -> Result<(), RefreshError> {
        let result = self.fetch().await;
        attempt.ok = result.is_ok();
        result
    }

    /// One refresh now: the startup load, a backstop timer, or a `ConfigChanged` delivery. A
    /// success replaces the set (dropping any `kid` it no longer lists); a failure keeps it.
    pub async fn refresh(&self) -> Result<(), RefreshError> {
        let mut attempt = self.attempt.lock().await;
        self.attempt(&mut attempt).await
    }

    /// The key named `kid`. A stale set is refreshed first, by one lookup while the others wait;
    /// an unknown `kid` refreshes once unless an unknown `kid` started a refresh within
    /// `intervals.min_refresh`.
    pub async fn key(&self, kid: &str, intervals: Intervals) -> KeyLookup {
        let fresh = self.read().is_some_and(|loaded| !loaded.stale(intervals.refresh));
        if fresh && let Some(key) = self.current(kid) {
            return KeyLookup::Found(key);
        }
        let mut attempt = self.attempt.lock().await;
        let loaded = self.read();
        let stale = loaded.as_ref().is_none_or(|l| l.stale(intervals.refresh));
        // A stale set refreshes once per waiting crowd: the lookups queued behind the first see
        // a fresh set (or a recent failed attempt) and use what is there.
        let stale_recent = attempt.stale_at.is_some_and(|at| at.elapsed() < intervals.min_refresh);
        let refreshed = stale && !stale_recent;
        if refreshed {
            attempt.stale_at = Some(Instant::now());
            // The outcome is in `attempt`; the error is logged.
            let _ = self.attempt(&mut attempt).await;
        }
        if let Some(key) = self.current(kid) {
            return KeyLookup::Found(key);
        }
        let unknown_recent = attempt
            .unknown_kid_at
            .is_some_and(|at| at.elapsed() < intervals.min_refresh);
        if refreshed {
            // That refresh was this unknown `kid`'s one.
            attempt.unknown_kid_at = Some(Instant::now());
        } else if !unknown_recent {
            attempt.unknown_kid_at = Some(Instant::now());
            let _ = self.attempt(&mut attempt).await;
            if let Some(key) = self.current(kid) {
                return KeyLookup::Found(key);
            }
        }
        if attempt.ok && self.is_loaded() {
            KeyLookup::Unknown
        } else {
            KeyLookup::Unavailable
        }
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// A source that answers what it was last given, counts its fetches and can be slow.
    #[derive(Debug, Default)]
    pub(crate) struct FakeSource {
        pub(crate) answer: Mutex<Option<Result<Fetched, FetchError>>>,
        pub(crate) fetches: AtomicUsize,
        pub(crate) delay: Mutex<Duration>,
    }

    impl FakeSource {
        pub(crate) fn serving(body: &[u8]) -> Self {
            let source = Self::default();
            source.serve(body);
            source
        }

        pub(crate) fn serve(&self, body: &[u8]) {
            *self.answer.lock().unwrap_or_else(|p| p.into_inner()) = Some(Ok(Fetched {
                body: body.to_vec(),
                max_age: None,
            }));
        }

        pub(crate) fn fail(&self) {
            *self.answer.lock().unwrap_or_else(|p| p.into_inner()) = Some(Err(FetchError("unreachable".to_owned())));
        }

        pub(crate) fn fetches(&self) -> usize {
            self.fetches.load(Ordering::SeqCst)
        }
    }

    impl KeySource for FakeSource {
        async fn fetch(&self) -> Result<Fetched, FetchError> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            let delay = *self.delay.lock().unwrap_or_else(|p| p.into_inner());
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            self.answer
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
                .unwrap_or_else(|| Err(FetchError("no answer".to_owned())))
        }
    }

    impl KeySource for Arc<FakeSource> {
        fn fetch(&self) -> impl Future<Output = Result<Fetched, FetchError>> + Send {
            self.as_ref().fetch()
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::json;

    use super::testing::FakeSource;
    use super::*;
    use crate::jws::SigningKey;

    fn body(keys: &[&SigningKey]) -> Vec<u8> {
        let set = KeySet::new(keys.iter().map(|k| k.public_key().clone()).collect());
        serde_json::to_vec(&set.document()).unwrap()
    }

    const INTERVALS: Intervals = Intervals {
        refresh: Duration::from_secs(300),
        min_refresh: Duration::from_secs(10),
    };

    #[tokio::test(start_paused = true)]
    async fn a_stale_set_is_refreshed_and_a_dropped_kid_is_gone() {
        let (a, _) = SigningKey::generate().unwrap();
        let (b, _) = SigningKey::generate().unwrap();
        let source = Arc::new(FakeSource::serving(&body(&[&a, &b])));
        let cache = JwksCache::new(source.clone());
        cache.refresh().await.unwrap();
        assert!(matches!(cache.key(a.kid(), INTERVALS).await, KeyLookup::Found(_)));
        assert_eq!(source.fetches(), 1);
        // The next answer no longer lists `a`.
        source.serve(&body(&[&b]));
        tokio::time::advance(Duration::from_secs(301)).await;
        assert_eq!(cache.key(a.kid(), INTERVALS).await, KeyLookup::Unknown);
        assert!(matches!(cache.key(b.kid(), INTERVALS).await, KeyLookup::Found(_)));
        // The stale refresh was also the unknown kid's one.
        assert_eq!(source.fetches(), 2);
        // The minimum interval holds for the next unknown kid, then admits one more refresh.
        assert_eq!(cache.key("other", INTERVALS).await, KeyLookup::Unknown);
        assert_eq!(source.fetches(), 2);
        tokio::time::advance(Duration::from_secs(10)).await;
        assert_eq!(cache.key("other", INTERVALS).await, KeyLookup::Unknown);
        assert_eq!(source.fetches(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn max_age_shortens_the_staleness_interval() {
        let (a, _) = SigningKey::generate().unwrap();
        let source = Arc::new(FakeSource::default());
        *source.answer.lock().unwrap() = Some(Ok(Fetched {
            body: body(&[&a]),
            max_age: Some(Duration::from_secs(60)),
        }));
        let cache = JwksCache::new(source.clone());
        cache.refresh().await.unwrap();
        tokio::time::advance(Duration::from_secs(61)).await;
        assert!(matches!(cache.key(a.kid(), INTERVALS).await, KeyLookup::Found(_)));
        assert_eq!(source.fetches(), 2);
    }

    #[tokio::test]
    async fn a_body_that_is_no_set_keeps_the_old_set() {
        let (a, _) = SigningKey::generate().unwrap();
        let source = Arc::new(FakeSource::serving(&body(&[&a])));
        let cache = JwksCache::new(source.clone());
        cache.refresh().await.unwrap();
        source.serve(&serde_json::to_vec(&json!({"keys": []})).unwrap());
        assert_eq!(cache.refresh().await, Err(RefreshError::Set(JwkError::NoUsableKey)));
        assert!(matches!(cache.key(a.kid(), INTERVALS).await, KeyLookup::Found(_)));
    }

    #[tokio::test]
    async fn nothing_loaded_is_unavailable() {
        let source = Arc::new(FakeSource::default());
        source.fail();
        let cache = JwksCache::new(source);
        assert_eq!(cache.key("k", INTERVALS).await, KeyLookup::Unavailable);
    }
}
