//! Revocation markers (spec p1/09b → Revocation reaches the edge; spec p1/10 → Revocation view).
//!
//! A marker is a key in the KV bucket `KN_REVOCATIONS` ([`kn_nats::buckets::KN_REVOCATIONS`]):
//! `j.<jti>` for a revoked access token, `pat.<sha256>` for a revoked PAT. Its value is
//! [`Marker`] (`kn-protocol` `schemas/internal/revocation-marker.v1.schema.json`). The outbox
//! relay writes markers; the edge reads them through one [`RevocationView`].
//!
//! Writers enqueue a marker on their own outbox in the revoking transaction with
//! [`enqueue_access_revoked`] (spec p1/09b → The revoke procedure) or [`enqueue_pat_revoked`]
//! (spec p2/01 → Lifecycle): the marker outlives its
//! token by 120 s ([`kn_nats::buckets::REVOCATION_MARGIN`]), and its `Nats-TTL` is
//! [`marker_ttl`]: whole seconds, rounded up, at least one, at most the bucket's `max_age`.
//!
//! The view replays the last value of every key, then applies live changes. It recreates its
//! watch from the last revision on any error and on every NATS reconnect (spike h run 1). An
//! entry lives until its `expiresAtMs`, or `revokedAtMs` plus the bucket's `max_age` if that is
//! earlier, on the edge's clock: a delete that arrives earlier (the server's TTL delete marker
//! when the writer's clock runs ahead) does not end it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_nats::jetstream::kv::{self, Operation};
use futures::StreamExt as _;
use kn_nats::Nats;
use kn_nats::buckets::KN_REVOCATIONS;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

mod writer;

pub use writer::{
    TTL_HEADER, access_marker, access_revoked_message, enqueue_access_revoked, enqueue_pat_revoked, marker_ttl,
    pat_id_revoked_message, pat_revoked_message, sha256_hex,
};

/// The value of a marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Marker {
    /// When the credential was revoked, epoch milliseconds.
    pub revoked_at_ms: i64,
    /// When the marker stops mattering (the credential's expiry plus the margin), epoch ms.
    pub expires_at_ms: i64,
}

/// The key of a revoked access token: `j.<jti>`.
pub fn jwt_key(jti: &str) -> String {
    format!("j.{jti}")
}

/// The key of a revoked PAT: `pat.<sha256 hex>`.
pub fn pat_key(sha256_hex: &str) -> String {
    format!("pat.{sha256_hex}")
}

/// The key of a revoked PAT by its id: `pid.<id>` (kn-dev spec p5/01 C15). A delegated token
/// names its PAT source by id, so the edge checks this key, written beside `pat.<sha256>`.
pub fn pat_id_key(id: &str) -> String {
    format!("pid.{id}")
}

/// `true` when `id` can follow `j.`, `pat.` or `pid.` in a key: NATS KV key characters without `.`, so
/// one id is one token.
pub fn is_key_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'=' | b'/'))
}

/// What can go wrong opening the view.
#[derive(Debug, thiserror::Error)]
pub enum RevocationError {
    /// The bucket is missing or unreachable; `kn migrate` provisions it.
    #[error("bucket {bucket}: {message}; run `kn migrate` (provision-streams) if it is missing")]
    Bucket {
        /// The bucket name.
        bucket: &'static str,
        /// What the server or the client said.
        message: String,
    },
    /// The watch failed.
    #[error("watch of {bucket}: {message}")]
    Watch {
        /// The bucket name.
        bucket: &'static str,
        /// What the server or the client said.
        message: String,
    },
}

/// Epoch milliseconds now.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[derive(Debug)]
struct Inner {
    /// Key → the moment the entry ends, epoch ms.
    entries: RwLock<HashMap<String, i64>>,
    max_age_ms: i64,
    /// The highest revision applied.
    revision: AtomicU64,
    /// When the view last confirmed it is current with the bucket.
    confirmed: RwLock<Instant>,
}

/// The edge's in-memory copy of `KN_REVOCATIONS`. Cheap to clone; every clone is the same view.
#[derive(Clone, Debug)]
pub struct RevocationView {
    inner: Arc<Inner>,
}

impl Default for RevocationView {
    fn default() -> Self {
        Self::new()
    }
}

impl RevocationView {
    /// An empty view of [`KN_REVOCATIONS`].
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                entries: RwLock::new(HashMap::new()),
                max_age_ms: i64::try_from(KN_REVOCATIONS.max_age.as_millis()).unwrap_or(i64::MAX),
                revision: AtomicU64::new(0),
                confirmed: RwLock::new(Instant::now()),
            }),
        }
    }

    /// `true` when `key` holds a live marker at `now_ms`.
    pub fn is_revoked(&self, key: &str, now_ms: i64) -> bool {
        self.read_entries().get(key).is_some_and(|until| *until > now_ms)
    }

    /// Entries held, live or not yet swept.
    pub fn len(&self) -> usize {
        self.read_entries().len()
    }

    /// `true` when the view holds no entry.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Time since the view last confirmed it is current with the bucket (a delivered change, or
    /// a probe that found no newer revision): the gauge
    /// `kn_edge_revocation_view_staleness_seconds` and `edge.revocation.max-stale-seconds`.
    pub fn staleness(&self) -> Duration {
        self.inner
            .confirmed
            .read()
            .map(|t| t.elapsed())
            .unwrap_or(Duration::MAX)
    }

    /// Applies one KV entry. A put adds or replaces the key; a delete or purge never ends an
    /// entry before its own end (spec p1/10 X-finding 3). A value that is not a [`Marker`] is
    /// logged and skipped.
    pub fn apply(&self, key: &str, operation: Operation, value: &[u8], revision: u64, now_ms: i64) {
        self.inner.revision.fetch_max(revision, Ordering::AcqRel);
        self.confirm();
        if operation != Operation::Put {
            return;
        }
        let marker: Marker = match serde_json::from_slice(value) {
            Ok(marker) => marker,
            Err(e) => {
                tracing::warn!(bucket = KN_REVOCATIONS.name, error = %e, "skipping a marker that is not valid");
                return;
            }
        };
        let until = marker
            .expires_at_ms
            .min(marker.revoked_at_ms.saturating_add(self.inner.max_age_ms));
        if until <= now_ms {
            return;
        }
        let mut entries = self.write_entries();
        let slot = entries.entry(key.to_owned()).or_insert(until);
        *slot = (*slot).max(until);
    }

    /// Drops the entries that ended before `now_ms`.
    pub fn sweep(&self, now_ms: i64) {
        self.write_entries().retain(|_, until| *until > now_ms);
    }

    /// The highest revision applied.
    pub fn revision(&self) -> u64 {
        self.inner.revision.load(Ordering::Acquire)
    }

    fn confirm(&self) {
        if let Ok(mut t) = self.inner.confirmed.write() {
            *t = Instant::now();
        }
    }

    fn read_entries(&self) -> std::sync::RwLockReadGuard<'_, HashMap<String, i64>> {
        self.inner
            .entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write_entries(&self) -> std::sync::RwLockWriteGuard<'_, HashMap<String, i64>> {
        self.inner
            .entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Opens the bucket and replays it up to its last revision at the time the watch started
    /// (startup task 6 of spec p1/10). Returns the [`Follower`] that keeps the view current;
    /// run it as a background task. Fails when the bucket is missing; the startup task retries.
    pub async fn replay(&self, nats: &Nats) -> Result<Follower, RevocationError> {
        let store = open(nats).await?;
        let mut stream = store.stream_info().await?;
        let last = stream.state.last_sequence;
        let messages = stream.state.messages;
        let mut watch = store.watch(None).await?;
        if messages > 0 && self.revision() < last {
            while let Some(entry) = watch.next().await {
                let entry = entry.map_err(|e| watch_error(&e))?;
                self.apply(&entry.key, entry.operation, &entry.value, entry.revision, now_ms());
                if entry.delta == 0 || entry.revision >= last {
                    break;
                }
            }
        }
        self.confirm();
        stream = store.stream_info().await?;
        tracing::info!(
            bucket = KN_REVOCATIONS.name,
            entries = self.len(),
            revision = self.revision(),
            last = stream.state.last_sequence,
            "revocation view replayed"
        );
        Ok(Follower {
            view: self.clone(),
            store,
            watch,
        })
    }
}

/// Keeps a [`RevocationView`] current after its replay.
pub struct Follower {
    view: RevocationView,
    store: Store,
    watch: kv::Watch,
}

impl std::fmt::Debug for Follower {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Follower")
            .field("revision", &self.view.revision())
            .finish_non_exhaustive()
    }
}

/// How often the follower probes the bucket's last revision and sweeps ended entries.
const PROBE_EVERY: Duration = Duration::from_secs(2);
/// The wait before recreating a failed watch.
const RETRY_AFTER: Duration = Duration::from_secs(1);

impl Follower {
    /// Applies live changes until `cancel`. Recreates the watch from the last revision + 1 on
    /// any error and on every NATS reconnect, and probes the bucket every 2 s to confirm the view
    /// is current. Never returns an error: the view keeps what it holds while NATS is down.
    pub async fn run(self, nats: Nats, cancel: CancellationToken) {
        let Follower { view, mut store, watch } = self;
        let mut watch = Some(watch);
        let mut connects = nats.connects();
        connects.mark_unchanged();
        let mut probe = tokio::time::interval(PROBE_EVERY);
        probe.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let Some(current) = watch.as_mut() else {
                tokio::select! {
                    () = cancel.cancelled() => return,
                    () = tokio::time::sleep(RETRY_AFTER) => {}
                }
                match reopen(&nats, &view).await {
                    Ok((s, w)) => {
                        store = s;
                        watch = Some(w);
                    }
                    Err(e) => tracing::warn!(error = %e, "cannot recreate the revocation watch; retrying"),
                }
                continue;
            };
            tokio::select! {
                () = cancel.cancelled() => return,
                changed = connects.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    tracing::info!("NATS reconnected; recreating the revocation watch");
                    watch = None;
                }
                next = current.next() => match next {
                    Some(Ok(entry)) => view.apply(&entry.key, entry.operation, &entry.value, entry.revision, now_ms()),
                    Some(Err(e)) => {
                        tracing::warn!(error = %e, "revocation watch failed; recreating it");
                        watch = None;
                    }
                    None => {
                        tracing::warn!("revocation watch ended; recreating it");
                        watch = None;
                    }
                },
                _ = probe.tick() => {
                    view.sweep(now_ms());
                    if let Ok(Ok(info)) = tokio::time::timeout(PROBE_EVERY, store.stream_info()).await
                        && info.state.last_sequence <= view.revision()
                    {
                        view.confirm();
                    }
                }
            }
        }
    }
}

async fn reopen(nats: &Nats, view: &RevocationView) -> Result<(Store, kv::Watch), RevocationError> {
    let store = open(nats).await?;
    let watch = store.watch(Some(view.revision().saturating_add(1))).await?;
    Ok((store, watch))
}

/// The bucket store with the calls the view makes.
struct Store {
    kv: kv::Store,
    js: async_nats::jetstream::Context,
}

impl Store {
    async fn stream_info(&self) -> Result<async_nats::jetstream::stream::Info, RevocationError> {
        let mut stream = self
            .js
            .get_stream(KN_REVOCATIONS.stream_name())
            .await
            .map_err(|e| bucket_error(&e))?;
        stream.info().await.cloned().map_err(|e| bucket_error(&e))
    }

    /// `None`: the last value of every key, then live changes. `Some(rev)`: every change from
    /// `rev` on.
    async fn watch(&self, from: Option<u64>) -> Result<kv::Watch, RevocationError> {
        match from {
            None => self.kv.watch_with_history(">").await,
            Some(rev) => self.kv.watch_from_revision(">", rev).await,
        }
        .map_err(|e| watch_error(&e))
    }
}

async fn open(nats: &Nats) -> Result<Store, RevocationError> {
    let js = nats.jetstream().clone();
    let kv = js
        .get_key_value(KN_REVOCATIONS.name)
        .await
        .map_err(|e| bucket_error(&e))?;
    Ok(Store { kv, js })
}

fn bucket_error(e: &dyn std::fmt::Display) -> RevocationError {
    RevocationError::Bucket {
        bucket: KN_REVOCATIONS.name,
        message: e.to_string(),
    }
}

fn watch_error(e: &dyn std::fmt::Display) -> RevocationError {
    RevocationError::Watch {
        bucket: KN_REVOCATIONS.name,
        message: e.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marker(revoked: i64, expires: i64) -> Vec<u8> {
        serde_json::to_vec(&Marker {
            revoked_at_ms: revoked,
            expires_at_ms: expires,
        })
        .unwrap_or_default()
    }

    #[test]
    fn keys_follow_the_grammar() {
        assert_eq!(jwt_key("abc"), "j.abc");
        assert_eq!(pat_key("00ff"), "pat.00ff");
        assert!(is_key_id("0192f0c4-7b1a-7c3e-9a7d-3c1f2e4d5a6b"));
        assert!(!is_key_id("a.b"));
        assert!(!is_key_id(""));
        assert!(!is_key_id("a b"));
    }

    #[test]
    fn pat_id_key() {
        // Kn-dev spec p5/01 C15: `pid.<id>`, one key token.
        let id = "0192f0c4-7b1a-7c3e-9a7d-3c1f2e4d5a6b";
        assert_eq!(super::pat_id_key(id), format!("pid.{id}"));
        assert!(is_key_id(id));
        assert_ne!(super::pat_id_key(id), pat_key(id));
    }

    #[test]
    fn marker_body_is_the_protocol_shape() {
        let body = marker(1, 2);
        assert_eq!(String::from_utf8_lossy(&body), r#"{"revokedAtMs":1,"expiresAtMs":2}"#);
        assert!(serde_json::from_str::<Marker>(r#"{"revokedAtMs":1}"#).is_err());
    }

    #[test]
    fn entry_lives_until_expires_at() {
        let view = RevocationView::new();
        view.apply("j.a", Operation::Put, &marker(1_000, 5_000), 1, 2_000);
        assert!(view.is_revoked("j.a", 4_999));
        assert!(!view.is_revoked("j.a", 5_000));
        assert!(!view.is_revoked("j.b", 2_000));
        view.sweep(5_000);
        assert!(view.is_empty());
    }

    #[test]
    fn early_delete_keeps_the_entry_until_expires_at() {
        let view = RevocationView::new();
        view.apply("j.a", Operation::Put, &marker(1_000, 5_000), 1, 2_000);
        view.apply("j.a", Operation::Delete, &[], 2, 3_000);
        view.apply("j.a", Operation::Purge, &[], 3, 3_000);
        assert!(view.is_revoked("j.a", 4_000));
        assert_eq!(view.revision(), 3);
    }

    #[test]
    fn bucket_max_age_bounds_an_entry() {
        let view = RevocationView::new();
        let max_age = i64::try_from(KN_REVOCATIONS.max_age.as_millis()).unwrap_or(i64::MAX);
        view.apply("j.a", Operation::Put, &marker(0, i64::MAX), 1, 0);
        assert!(view.is_revoked("j.a", max_age - 1));
        assert!(!view.is_revoked("j.a", max_age));
    }

    #[test]
    fn ended_and_invalid_markers_are_skipped() {
        let view = RevocationView::new();
        view.apply("j.a", Operation::Put, &marker(1, 2), 1, 10);
        view.apply("j.b", Operation::Put, b"not json", 2, 10);
        assert!(view.is_empty());
        assert_eq!(view.revision(), 2);
    }
}
