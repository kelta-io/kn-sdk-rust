use std::collections::BTreeMap;
use std::fmt;

use bytes::Bytes;
use kn_db::TenantId;
use uuid::Uuid;

use crate::error::{OutboxError, Result};
use crate::headers::RELAY_SET;

/// A NATS subject an outbox row is published to: dot-separated tokens, each non-empty, with no
/// whitespace and no wildcard (`*`, `>`).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Subject(String);

impl Subject {
    /// Checks and wraps `subject`.
    pub fn new(subject: impl Into<String>) -> Result<Self> {
        let subject = subject.into();
        let refuse = |reason| {
            Err(OutboxError::InvalidSubject {
                subject: subject.clone(),
                reason,
            })
        };
        if subject.is_empty() {
            return refuse("empty");
        }
        for token in subject.split('.') {
            if token.is_empty() {
                return refuse("empty token");
            }
            if token == "*" || token == ">" {
                return refuse("wildcard token");
            }
            if token.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return refuse("whitespace or control character");
            }
        }
        Ok(Self(subject))
    }

    /// The subject text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

/// The headers an emitter stores with a message (`traceparent`, `tracestate`,
/// `Kelta-Message-Key`). The relay adds `Nats-Msg-Id`, `X-Tenant-Id`, `X-Org-Node-Id` and
/// `Kelta-Outbox-Seq`; those names are refused here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Headers(BTreeMap<String, String>);

impl Headers {
    /// No headers.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets `name` to `value`, replacing an earlier value.
    pub fn insert(&mut self, name: impl Into<String>, value: impl Into<String>) -> Result<()> {
        let name = name.into();
        let value = value.into();
        let refuse = |reason| {
            Err(OutboxError::InvalidHeader {
                name: name.clone(),
                reason,
            })
        };
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_graphic() && c != ':') {
            return refuse("names are printable ASCII without ':'");
        }
        if RELAY_SET.iter().any(|set| set.eq_ignore_ascii_case(&name)) {
            return refuse("the relay sets this header");
        }
        if value.chars().any(|c| c == '\r' || c == '\n') {
            return refuse("value contains a line break");
        }
        self.0.insert(name, value);
        Ok(())
    }

    /// The headers, by name.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    /// `true` when there are none.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The stored form: a JSON object of strings.
    pub(crate) fn to_json(&self) -> String {
        let map: serde_json::Map<String, serde_json::Value> = self
            .0
            .iter()
            .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
            .collect();
        serde_json::Value::Object(map).to_string()
    }

    /// Reads the stored form back. Non-string values (never written) are skipped.
    pub(crate) fn from_json(text: &str) -> Self {
        let map = match serde_json::from_str::<serde_json::Value>(text) {
            Ok(serde_json::Value::Object(map)) => map,
            _ => serde_json::Map::new(),
        };
        Self(
            map.into_iter()
                .filter_map(|(k, v)| match v {
                    serde_json::Value::String(v) => Some((k, v)),
                    _ => None,
                })
                .collect(),
        )
    }
}

/// The value hashed to choose a message's partition. Messages with one key are published in
/// commit order. The key's parts are joined by `0x1f` and hashed with 64-bit FNV-1a, which is
/// the same in every process and Rust version (spec p1/05 → Partition).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PartitionKey(u64);

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
const SEPARATOR: u8 = 0x1f;

impl PartitionKey {
    /// The key of `parts`, for example `(tenant, collection, recordId)`.
    pub fn new<I, P>(parts: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: AsRef<[u8]>,
    {
        let mut hash = FNV_OFFSET;
        let mut step = |byte: u8| {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(FNV_PRIME);
        };
        for (i, part) in parts.into_iter().enumerate() {
            if i > 0 {
                step(SEPARATOR);
            }
            for byte in part.as_ref() {
                step(*byte);
            }
        }
        Self(hash)
    }

    /// The 64-bit FNV-1a hash.
    pub fn hash(&self) -> u64 {
        self.0
    }

    /// The partition among `count`.
    pub fn partition(&self, count: u16) -> i16 {
        let count = u64::from(count.max(1));
        // count <= i16::MAX (Outbox::load checks), so the remainder fits.
        i16::try_from(self.0 % count).unwrap_or(0)
    }
}

impl fmt::Debug for PartitionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PartitionKey({:#018x})", self.0)
    }
}

/// One message to publish: the stream subject, the stored headers, the body bytes (an
/// envelope, or no envelope for `kv` and `flow-publish`), the partition key and the message id.
#[derive(Clone, Debug)]
pub struct OutboxMessage {
    /// Sent as `Nats-Msg-Id`: the envelope's `eventId`, or a UUIDv7 made at enqueue for a
    /// message without an envelope.
    pub id: Uuid,
    /// The subject.
    pub subject: Subject,
    /// Stored headers.
    pub headers: Headers,
    /// The body, published unchanged.
    pub payload: Bytes,
    /// Chooses the partition.
    pub key: PartitionKey,
    /// The org node a tenant message is about (kn-dev spec p9/06 R37): the envelope's
    /// `orgNodeId`, stored with the row and published as `X-Org-Node-Id`. `None`: the tenant's
    /// root. Ignored on a platform event.
    pub org_node: Option<Uuid>,
}

impl OutboxMessage {
    /// A message with a new UUIDv7 id and no headers.
    pub fn new(subject: Subject, payload: impl Into<Bytes>, key: PartitionKey) -> Self {
        Self {
            id: Uuid::now_v7(),
            subject,
            headers: Headers::new(),
            payload: payload.into(),
            key,
            org_node: None,
        }
    }

    /// The same message about `node` (an envelope's `orgNodeId`); `None`: the tenant's root.
    #[must_use]
    pub fn with_org_node(self, node: Option<Uuid>) -> Self {
        Self { org_node: node, ..self }
    }

    /// The same message with `id` (an envelope's `eventId`).
    #[must_use]
    pub fn with_id(self, id: Uuid) -> Self {
        Self { id, ..self }
    }

    /// The same message with `headers`.
    #[must_use]
    pub fn with_headers(self, headers: Headers) -> Self {
        Self { headers, ..self }
    }
}

/// Whose event a [`kn_db::PlatformTx`] enqueues (spec p1/05 C25, C27).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventScope {
    /// A tenant event: stored in `outbox` with this tenant, published with `X-Tenant-Id`.
    Tenant(TenantId),
    /// A platform event: stored in `platform_outbox`, published with no tenant.
    Platform,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn partition_is_stable_fnv1a() {
        // Published FNV-1a 64 test vectors for one-part keys.
        assert_eq!(PartitionKey::new([b""]).hash(), 0xcbf2_9ce4_8422_2325);
        assert_eq!(PartitionKey::new([b"a"]).hash(), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(PartitionKey::new([b"foobar"]).hash(), 0x8594_4171_f739_67e8);
        // Parts are joined by 0x1f.
        assert_eq!(
            PartitionKey::new(["a", "b"]).hash(),
            PartitionKey::new([b"a\x1fb"]).hash()
        );
        assert_ne!(PartitionKey::new(["ab", "c"]), PartitionKey::new(["a", "bc"]));
        // Golden partitions of a (tenant, collection, recordId) key: these never change, or two
        // releases would put one record into two partitions.
        let tenant = "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0a00";
        let golden: Vec<i16> = ["r1", "r2", "r3", "r4"]
            .iter()
            .map(|record| PartitionKey::new([tenant, "orders", record]).partition(16))
            .collect();
        assert_eq!(golden, GOLDEN_PARTITIONS);
        // Roughly uniform over 16 partitions.
        let mut counts = [0u32; 16];
        for i in 0..16_000 {
            let record = format!("rec-{i}");
            let p = PartitionKey::new([tenant, "orders", record.as_str()]).partition(16);
            counts[usize::try_from(p).unwrap()] += 1;
        }
        assert!(counts.iter().all(|c| (800..1200).contains(c)), "{counts:?}");
    }

    const GOLDEN_PARTITIONS: [i16; 4] = [9, 0, 3, 2];

    #[test]
    fn subjects_are_checked() {
        assert!(Subject::new("kelta.record.changed.t.orders").is_ok());
        assert!(Subject::new("$KV.revoked.abc").is_ok());
        for bad in ["", "a..b", ".a", "a.", "a.*.b", "a.>", "a b", "a\tb"] {
            assert!(Subject::new(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn headers_refuse_relay_names_and_line_breaks() {
        let mut headers = Headers::new();
        headers.insert("traceparent", "00-abc-def-01").unwrap();
        for name in [
            "Nats-Msg-Id",
            "x-tenant-id",
            "X-Org-Node-Id",
            "Kelta-Outbox-Seq",
            "",
            "a:b",
            "a b",
        ] {
            assert!(headers.insert(name, "v").is_err(), "{name:?}");
        }
        assert!(headers.insert("tracestate", "a\r\nb").is_err());
        let stored = headers.to_json();
        assert_eq!(stored, r#"{"traceparent":"00-abc-def-01"}"#);
        assert_eq!(Headers::from_json(&stored), headers);
    }
}
