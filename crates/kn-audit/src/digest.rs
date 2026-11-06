use sha2::{Digest as _, Sha256};

const PREFIX: &[u8] = b"kn-audit-digest-v1";

/// An audit digest: SHA-256 over the provenance headers and the body bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    /// The digest's bytes, as stored.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// From stored bytes; `None` unless 32.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        bytes.try_into().ok().map(Self)
    }

    /// Lower-case hex, as lookups carry it.
    pub fn hex(&self) -> String {
        use std::fmt::Write as _;
        self.0.iter().fold(String::with_capacity(64), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
    }
}

/// The digest of one event (`kn-protocol` `asyncapi/internal.v1.yaml`, `auditEvent`): the prefix,
/// then a NUL and each of the producer, the schema version and the platform actor (empty when
/// absent), then a NUL and the body.
pub fn digest(producer: &str, schema_version: &str, platform_actor: Option<&str>, body: &[u8]) -> Digest {
    let mut hash = Sha256::new();
    hash.update(PREFIX);
    for value in [producer, schema_version, platform_actor.unwrap_or("")] {
        hash.update([0]);
        hash.update(value.as_bytes());
    }
    hash.update([0]);
    hash.update(body);
    Digest(hash.finalize().into())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn digest_matches_the_protocol_golden_bytes() {
        let golden: serde_json::Value =
            serde_json::from_str(include_str!("../tests/golden/audit-digest.golden.json")).unwrap();
        assert_eq!(golden["prefix"].as_str().unwrap().as_bytes(), PREFIX);
        let cases = golden["cases"].as_array().unwrap();
        assert!(cases.len() >= 4);
        for case in cases {
            let name = case["example"].as_str().unwrap();
            let body = std::fs::read(format!("{}/tests/golden/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap();
            let body = body.strip_suffix(b"\n").unwrap();
            let found = digest(
                case["producer"].as_str().unwrap(),
                case["schemaVersion"].as_str().unwrap(),
                case["platformActor"].as_str(),
                body,
            );
            assert_eq!(found.hex(), case["digest"].as_str().unwrap(), "{name}");
        }
    }
}
