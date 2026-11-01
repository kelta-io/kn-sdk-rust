//! KV bucket declarations and their provisioning (spec p1/05 → Streams contract; spec p1/10 →
//! Revocation view). Like a stream, a bucket is declared in code; `kn-core migrate` creates or
//! updates it ([`provision`]) and `serve` only checks it ([`check`]).
//!
//! A bucket's values are fixed in code, not settings: `KN_REVOCATIONS`'s `max_age` is derived
//! from the longest access-token lifetime, and a shorter one would revive a revoked token
//! (spec p1/09b → Revocation reaches the edge).

use std::time::Duration;

use async_nats::jetstream::kv;
use async_nats::jetstream::stream::{self, DiscardPolicy, StorageType};

use crate::connection::Nats;
use crate::error::{NatsError, Result};
use crate::streams::Provisioned;

/// The longest access-token lifetime kn-identity allows (`accessTokenTtlSeconds` ≤ 86400, spec
/// p1/09a), which is also the edge's JWT check 8a (`exp − iat` ≤ 86400, spec p1/10).
pub const MAX_ACCESS_TOKEN_LIFETIME: Duration = Duration::from_secs(86_400);

/// How long a revocation marker outlives its token's `exp` (spec p1/09b Q16). The edge's clock
/// skew (`edge.jwt.clock-skew-seconds`, at most 60) stays inside it.
pub const REVOCATION_MARGIN: Duration = Duration::from_secs(120);

/// One KV bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvDecl {
    /// The bucket name; its stream is `KV_<name>`.
    pub name: &'static str,
    /// The longest any entry lives.
    pub max_age: Duration,
    /// Values kept per key.
    pub history: i64,
    /// `Some(ttl)`: per-key TTL (`Nats-TTL`, NATS ≥ 2.11) is allowed, and an expired key leaves a
    /// delete marker that lives `ttl`, so a watcher sees the key end.
    pub limit_markers: Option<Duration>,
}

/// Revocation markers (`j.<jti>`, `pat.<sha256>`): written by the outbox relay, read by the
/// edge. `max_age` = [`MAX_ACCESS_TOKEN_LIFETIME`] + [`REVOCATION_MARGIN`] = 86520 s.
pub const KN_REVOCATIONS: KvDecl = KvDecl {
    name: "KN_REVOCATIONS",
    max_age: Duration::from_secs(MAX_ACCESS_TOKEN_LIFETIME.as_secs() + REVOCATION_MARGIN.as_secs()),
    history: 1,
    limit_markers: Some(REVOCATION_MARGIN),
};

/// Every bucket `kn-core migrate` provisions.
pub const CORE_BUCKETS: [KvDecl; 1] = [KN_REVOCATIONS];

impl KvDecl {
    /// The bucket's stream name.
    pub fn stream_name(&self) -> String {
        format!("KV_{}", self.name)
    }

    /// The client config. No size or count limit, discard `new` (set by the client for every
    /// bucket): no burst can evict a live entry; the TTLs bound the size. The server's duplicate
    /// window default (2 min) applies.
    pub fn config(&self) -> kv::Config {
        kv::Config {
            bucket: self.name.to_owned(),
            history: self.history,
            max_age: self.max_age,
            max_bytes: -1,
            max_value_size: -1,
            storage: StorageType::File,
            limit_markers: self.limit_markers,
            ..Default::default()
        }
    }

    fn matches(&self, existing: &stream::Config) -> bool {
        existing.max_age == self.max_age
            && existing.max_messages_per_subject == self.history
            && existing.allow_message_ttl == self.limit_markers.is_some()
            && existing.subject_delete_marker_ttl == self.limit_markers
            && existing.discard == DiscardPolicy::New
    }
}

/// Creates every missing bucket and sets the others back to their declared values (a lower
/// `max_age` on the server is never kept). A bucket whose storage differs fails, naming both
/// values; the others are still provisioned, and every failure is reported in one error.
pub async fn provision(nats: &Nats, decls: &[KvDecl]) -> Result<Vec<Provisioned>> {
    let mut done = Vec::new();
    let mut failures = Vec::new();
    for decl in decls {
        match provision_one(nats, decl).await {
            Ok(outcome) => done.push(outcome),
            Err(e) => failures.push(e.to_string()),
        }
    }
    if failures.is_empty() {
        Ok(done)
    } else {
        Err(NatsError::Stream(failures.join("; ")))
    }
}

async fn provision_one(nats: &Nats, decl: &KvDecl) -> Result<Provisioned> {
    let js = nats.jetstream();
    let stream_name = decl.stream_name();
    let existing = match js.get_stream(&stream_name).await {
        Ok(mut stream) => Some(
            stream
                .info()
                .await
                .map_err(|e| NatsError::Stream(format!("bucket {}: {e}", decl.name)))?
                .config
                .clone(),
        ),
        Err(e) if is_not_found(&e) => None,
        Err(e) => return Err(NatsError::Stream(format!("bucket {}: {e}", decl.name))),
    };
    let Some(existing) = existing else {
        js.create_key_value(decl.config())
            .await
            .map_err(|e| NatsError::Stream(format!("create bucket {}: {e}", decl.name)))?;
        return Ok(Provisioned::Created(decl.name.to_owned()));
    };
    if existing.storage != StorageType::File {
        return Err(NatsError::Stream(format!(
            "bucket {}: storage is {:?}, declared File; delete and recreate it to change this",
            decl.name, existing.storage
        )));
    }
    if decl.matches(&existing) {
        return Ok(Provisioned::Unchanged(decl.name.to_owned()));
    }
    js.update_key_value(decl.config())
        .await
        .map_err(|e| NatsError::Stream(format!("update bucket {}: {e}", decl.name)))?;
    Ok(Provisioned::Updated(decl.name.to_owned()))
}

fn is_not_found(error: &async_nats::jetstream::context::GetStreamError) -> bool {
    matches!(
        error.kind(),
        async_nats::jetstream::context::GetStreamErrorKind::JetStream(e)
            if e.error_code() == async_nats::jetstream::ErrorCode::STREAM_NOT_FOUND
    )
}

/// `serve`'s startup check: every declared bucket exists with its declared values. It creates
/// nothing; a missing or different bucket names `migrate_command`.
pub async fn check(nats: &Nats, decls: &[KvDecl], migrate_command: &str) -> Result<()> {
    let mut problems = Vec::new();
    for decl in decls {
        match nats.jetstream().get_stream(decl.stream_name()).await {
            Ok(mut stream) => match stream.info().await {
                Ok(info) if decl.matches(&info.config) => {}
                Ok(_) => problems.push(format!("bucket {} differs from its declaration", decl.name)),
                Err(e) => problems.push(format!("bucket {}: {e}", decl.name)),
            },
            Err(e) => problems.push(format!("bucket {}: {e}", decl.name)),
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(NatsError::Stream(format!(
            "{}; run `{migrate_command}` (provision-streams)",
            problems.join("; ")
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kn_revocations_is_declared_with_per_key_ttl() {
        let config = KN_REVOCATIONS.config();
        assert_eq!(config.bucket, "KN_REVOCATIONS");
        assert_eq!(config.history, 1);
        assert_eq!(config.storage, StorageType::File);
        assert_eq!(config.max_bytes, -1);
        assert_eq!(config.limit_markers, Some(Duration::from_secs(120)));
        // The bucket outlives the longest token by the marker margin, so it never cuts a marker
        // short (spec p1/09b finding 3; the edge's JWT check 8a).
        assert_eq!(config.max_age, Duration::from_secs(86_520));
        assert_eq!(KN_REVOCATIONS.max_age, MAX_ACCESS_TOKEN_LIFETIME + REVOCATION_MARGIN);
        assert_eq!(KN_REVOCATIONS.stream_name(), "KV_KN_REVOCATIONS");
    }
}
