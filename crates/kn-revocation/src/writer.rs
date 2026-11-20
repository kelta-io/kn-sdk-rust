//! The writer side: a revoked access token's marker as one outbox message (spec p1/09b → The
//! revoke procedure, step 3; kn-protocol `asyncapi/internal.v1.yaml` → `revocationMarker`).
//!
//! Only an outbox relay writes `KN_REVOCATIONS`. A revoking service enqueues the marker in the
//! `TenantTx` that revokes the token, on its own outbox, and its relay publishes it after the
//! commit: a rolled-back transaction leaves no marker, and a crash between commit and publish
//! loses none (spec p1/05 C1).
//!
//! The marker of a token whose `exp` is `E`, revoked at the database's `now()` `N`:
//!
//! - subject `$KV.KN_REVOCATIONS.j.<jti>`, partition key `(KN_REVOCATIONS, j.<jti>)`;
//! - body [`Marker`] `{"revokedAtMs": N, "expiresAtMs": E + 120 s}`;
//! - header `Nats-TTL: <ttl>s`, `ttl` = max(1, ceil(E + 120 s − N)) whole seconds, at most the
//!   bucket's `max_age`. The server refuses `0s` and a negative TTL, and the relay would retry
//!   such a row for ever; a TTL above `max_age` would outlive nothing, since the bucket's age
//!   ends the key first.
//!
//! `N` is the revoking transaction's `now()`, the clock its "still live" filter used, never the
//! process clock.
//!
//! A revoked personal access token (spec p2/01 → Lifecycle) gets the same marker with its
//! `expiresAt` as `E`, under `$KV.KN_REVOCATIONS.pat.<sha256>` ([`pat_revoked_message`]): the
//! lower-case hex SHA-256 of the whole token. A PAT may live for years, so its `Nats-TTL` is
//! usually the bucket's `max_age`; after that the edge's lookup finds the row revoked.

use std::time::Duration;

use kn_db::TenantTx;
use kn_nats::buckets::{KN_REVOCATIONS, REVOCATION_MARGIN};
use kn_outbox::{Headers, Outbox, OutboxError, OutboxMessage, PartitionKey, PendingReceipt, Subject};
use uuid::Uuid;

use crate::{Marker, jwt_key, pat_key};

/// The header that gives a KV key its own TTL (NATS ≥ 2.11, `allow_msg_ttl`).
pub const TTL_HEADER: &str = "Nats-TTL";

/// [`REVOCATION_MARGIN`] in milliseconds.
fn margin_ms() -> i64 {
    i64::try_from(REVOCATION_MARGIN.as_millis()).unwrap_or(i64::MAX)
}

/// The marker of an access token that expires at `expires_at_ms`, revoked at `now_ms` (epoch
/// milliseconds, the database clock).
pub fn access_marker(expires_at_ms: i64, now_ms: i64) -> Marker {
    Marker {
        revoked_at_ms: now_ms,
        expires_at_ms: expires_at_ms.saturating_add(margin_ms()),
    }
}

/// The marker's TTL: max(1, ceil(`expires_at_ms` + margin − `now_ms`)) whole seconds, capped at
/// the bucket's `max_age`.
pub fn marker_ttl(expires_at_ms: i64, now_ms: i64) -> Duration {
    let remaining_ms = expires_at_ms.saturating_add(margin_ms()).saturating_sub(now_ms);
    let seconds = remaining_ms.saturating_add(999).div_euclid(1000).max(1);
    let seconds = u64::try_from(seconds).unwrap_or(1);
    Duration::from_secs(seconds.min(KN_REVOCATIONS.max_age.as_secs()))
}

/// The outbox message that marks the access token `jti` revoked.
///
/// # Errors
///
/// None in practice: the subject and the header are built from a UUID and an integer; the
/// `Result` carries kn-outbox's own subject and header validation.
pub fn access_revoked_message(jti: Uuid, expires_at_ms: i64, now_ms: i64) -> Result<OutboxMessage, OutboxError> {
    marker_message(&jwt_key(&jti.hyphenated().to_string()), expires_at_ms, now_ms)
}

/// The marker message for `key` (`j.<jti>` or `pat.<sha256>`).
fn marker_message(key: &str, expires_at_ms: i64, now_ms: i64) -> Result<OutboxMessage, OutboxError> {
    let subject = Subject::new(format!("$KV.{}.{key}", KN_REVOCATIONS.name))?;
    let marker = access_marker(expires_at_ms, now_ms);
    // Two integers: written out, so there is no serializer error to carry.
    let body = format!(
        r#"{{"revokedAtMs":{},"expiresAtMs":{}}}"#,
        marker.revoked_at_ms, marker.expires_at_ms
    );
    let mut headers = Headers::new();
    headers.insert(TTL_HEADER, format!("{}s", marker_ttl(expires_at_ms, now_ms).as_secs()))?;
    Ok(OutboxMessage::new(subject, body, PartitionKey::new([KN_REVOCATIONS.name, key])).with_headers(headers))
}

/// Enqueues the marker of the access token `jti` (expiring at `expires_at_ms`) in `tx`, on
/// `outbox`. `now_ms` is `tx`'s own `now()` in epoch milliseconds. Commit with
/// `outbox.commit(tx, pending)`.
///
/// # Errors
///
/// What [`Outbox::enqueue`] returns: the insert failed, or the outbox's partitions are not
/// loaded.
pub async fn enqueue_access_revoked(
    outbox: &Outbox,
    tx: &mut TenantTx<'_>,
    jti: Uuid,
    expires_at_ms: i64,
    now_ms: i64,
) -> Result<PendingReceipt, OutboxError> {
    outbox
        .enqueue(tx, access_revoked_message(jti, expires_at_ms, now_ms)?)
        .await
}

/// The lower-case hex form of a SHA-256 digest: the `<sha256>` of a `pat.<sha256>` key.
pub fn sha256_hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

/// The outbox message that marks a PAT revoked (spec p2/01 → Lifecycle). `token_hash` is the
/// SHA-256 of the whole token; `expires_at_ms` its `expiresAt` and `now_ms` the revoking
/// transaction's `now()`, both epoch milliseconds. The body and the TTL follow the access-token
/// rule ([`access_marker`], [`marker_ttl`]).
///
/// # Errors
///
/// None in practice: the subject is built from 64 hex digits; the `Result` carries kn-outbox's
/// own subject and header validation.
pub fn pat_revoked_message(
    token_hash: &[u8; 32],
    expires_at_ms: i64,
    now_ms: i64,
) -> Result<OutboxMessage, OutboxError> {
    let key = pat_key(&sha256_hex(token_hash));
    marker_message(&key, expires_at_ms, now_ms)
}

/// The outbox message that marks a PAT revoked by its id, `pid.<id>` (kn-dev spec p5/01 C15).
/// Every path that writes [`pat_revoked_message`] writes this one too, in the same transaction
/// and with the same expiry, so a delegated token minted from the PAT ends with it.
///
/// # Errors
///
/// None in practice: the subject is built from a UUID; the `Result` carries kn-outbox's own
/// subject and header validation.
pub fn pat_id_revoked_message(id: Uuid, expires_at_ms: i64, now_ms: i64) -> Result<OutboxMessage, OutboxError> {
    let key = crate::pat_id_key(&id.to_string());
    marker_message(&key, expires_at_ms, now_ms)
}

/// Enqueues the marker of a revoked PAT in `tx`, on `outbox` (see [`pat_revoked_message`]).
/// Commit with `outbox.commit(tx, pending)`.
///
/// # Errors
///
/// What [`Outbox::enqueue`] returns: the insert failed, or the outbox's partitions are not
/// loaded.
pub async fn enqueue_pat_revoked(
    outbox: &Outbox,
    tx: &mut TenantTx<'_>,
    token_hash: &[u8; 32],
    expires_at_ms: i64,
    now_ms: i64,
) -> Result<PendingReceipt, OutboxError> {
    outbox
        .enqueue(tx, pat_revoked_message(token_hash, expires_at_ms, now_ms)?)
        .await
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use kn_nats::buckets::MAX_ACCESS_TOKEN_LIFETIME;

    use super::*;

    const NOW: i64 = 1_793_577_600_000;

    #[test]
    fn ttl_is_at_least_one_second() {
        let margin = margin_ms();
        // Long expired, exactly at the end of the margin, and 1 ms before it.
        assert_eq!(marker_ttl(NOW - margin - 3_600_000, NOW), Duration::from_secs(1));
        assert_eq!(marker_ttl(NOW - margin, NOW), Duration::from_secs(1));
        assert_eq!(marker_ttl(NOW - margin + 1, NOW), Duration::from_secs(1));
        // Rounded up to whole seconds, never down.
        assert_eq!(marker_ttl(NOW - margin + 1_001, NOW), Duration::from_secs(2));
        assert_eq!(marker_ttl(NOW, NOW), Duration::from_secs(120));
        assert_eq!(marker_ttl(NOW + 1, NOW), Duration::from_secs(121));
        assert_eq!(marker_ttl(i64::MIN, NOW), Duration::from_secs(1));
    }

    #[test]
    fn max_age_covers_the_longest_access_token() {
        // A token issued now with the longest lifetime 09a allows: its marker lives exactly as
        // long as the bucket keeps any key, so the bucket never cuts a marker short.
        let longest = i64::try_from(MAX_ACCESS_TOKEN_LIFETIME.as_millis()).unwrap();
        let ttl = marker_ttl(NOW + longest, NOW);
        assert_eq!(ttl, KN_REVOCATIONS.max_age);
        assert_eq!(ttl, MAX_ACCESS_TOKEN_LIFETIME + REVOCATION_MARGIN);
        assert_eq!(ttl, Duration::from_secs(86_520));
        // Anything longer is capped at the bucket's age, which ends the key first anyway.
        assert_eq!(marker_ttl(NOW + 10 * longest, NOW), KN_REVOCATIONS.max_age);
    }

    #[test]
    fn message_is_the_protocol_shape() {
        let jti = Uuid::parse_str("0192f0c4-1e5b-7a5e-9a51-3d0c7c1d2e3f").unwrap();
        let msg = access_revoked_message(jti, NOW + 3_600_000, NOW).unwrap();
        assert_eq!(
            msg.subject.as_str(),
            "$KV.KN_REVOCATIONS.j.0192f0c4-1e5b-7a5e-9a51-3d0c7c1d2e3f"
        );
        let body: serde_json::Value = serde_json::from_slice(&msg.payload).unwrap();
        assert_eq!(
            body,
            serde_json::json!({"revokedAtMs": NOW, "expiresAtMs": NOW + 3_600_000 + 120_000})
        );
        let headers: Vec<(&str, &str)> = msg.headers.iter().collect();
        assert_eq!(headers, [("Nats-TTL", "3720s")]);
        assert_eq!(
            msg.key,
            PartitionKey::new(["KN_REVOCATIONS", "j.0192f0c4-1e5b-7a5e-9a51-3d0c7c1d2e3f"])
        );
    }

    #[test]
    fn pat_marker_ttl_and_body() {
        // spec p2/01 C6: `pat.<sha256>`, the access-token body and TTL with the PAT's expiresAt.
        let mut hash = [0_u8; 32];
        hash[0] = 0xab;
        hash[31] = 0x0f;
        let hex = sha256_hex(&hash);
        assert_eq!(hex.len(), 64);
        assert!(hex.starts_with("ab00") && hex.ends_with("000f"));

        // Expires in an hour: the TTL is the hour plus the margin.
        let msg = pat_revoked_message(&hash, NOW + 3_600_000, NOW).unwrap();
        assert_eq!(msg.subject.as_str(), format!("$KV.KN_REVOCATIONS.pat.{hex}"));
        let body: serde_json::Value = serde_json::from_slice(&msg.payload).unwrap();
        assert_eq!(
            body,
            serde_json::json!({"revokedAtMs": NOW, "expiresAtMs": NOW + 3_600_000 + 120_000})
        );
        let headers: Vec<(&str, &str)> = msg.headers.iter().collect();
        assert_eq!(headers, [("Nats-TTL", "3720s")]);
        let key = format!("pat.{hex}");
        assert_eq!(msg.key, PartitionKey::new(["KN_REVOCATIONS", key.as_str()]));

        // A token that lives a year: capped at the bucket's max_age.
        let year = pat_revoked_message(&hash, NOW + 365 * 86_400_000, NOW).unwrap();
        let headers: Vec<(&str, &str)> = year.headers.iter().collect();
        assert_eq!(headers, [("Nats-TTL", "86520s")]);
        // An expired token revoked now: at least one second.
        let expired = pat_revoked_message(&hash, NOW - 3_600_000, NOW).unwrap();
        let headers: Vec<(&str, &str)> = expired.headers.iter().collect();
        assert_eq!(headers, [("Nats-TTL", "1s")]);
        assert!(crate::is_key_id(&hex));
    }
}
