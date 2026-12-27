//! A sealed block's hash (kn-dev spec p10/19 R25): the bytes the sealer signs and every verifier
//! recomputes.

use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::merkle::Hash;

/// The domain prefix of a block hash.
pub const BLOCK_PREFIX: &str = "kn-audit-block-v1";

/// What a block's hash covers.
#[derive(Clone, Copy, Debug)]
pub struct Header<'a> {
    /// The tenant; the nil UUID on the platform chain.
    pub tenant_id: Uuid,
    /// The retention class.
    pub class: &'a str,
    /// The number in the chain, from 1.
    pub block_no: u64,
    /// The previous block's hash: 32 zero bytes for block 1, or the anchor's hash.
    pub prev_hash: Hash,
    /// The Merkle root of the block's leaves.
    pub root: Hash,
    /// The number of leaves.
    pub leaf_count: u64,
    /// When it was sealed, microseconds since the epoch.
    pub sealed_at_micros: i64,
    /// The key that signs it.
    pub signer_kid: &'a str,
}

impl Header<'_> {
    /// `SHA-256("kn-audit-block-v1" ‖ 0x00 ‖ tenantId ‖ class ‖ 0x00 ‖ block_no ‖ prev_hash ‖
    /// root ‖ leaf_count ‖ sealed_at(µs) ‖ signer_kid)`, the numbers big-endian.
    pub fn hash(&self) -> Hash {
        let mut hasher = Sha256::new();
        hasher.update(BLOCK_PREFIX.as_bytes());
        hasher.update([0x00]);
        hasher.update(self.tenant_id.as_bytes());
        hasher.update(self.class.as_bytes());
        hasher.update([0x00]);
        hasher.update(self.block_no.to_be_bytes());
        hasher.update(self.prev_hash);
        hasher.update(self.root);
        hasher.update(self.leaf_count.to_be_bytes());
        hasher.update(self.sealed_at_micros.to_be_bytes());
        hasher.update(self.signer_kid.as_bytes());
        hasher.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> Header<'static> {
        Header {
            tenant_id: Uuid::from_u128(1),
            class: "default",
            block_no: 1,
            prev_hash: [0; 32],
            root: [9; 32],
            leaf_count: 3,
            sealed_at_micros: 1_700_000_000_000_000,
            signer_kid: "kid",
        }
    }

    #[test]
    fn every_member_is_hashed() {
        let base = header().hash();
        assert_ne!(
            Header {
                class: "touch",
                ..header()
            }
            .hash(),
            base
        );
        assert_ne!(
            Header {
                block_no: 2,
                ..header()
            }
            .hash(),
            base
        );
        assert_ne!(
            Header {
                prev_hash: [1; 32],
                ..header()
            }
            .hash(),
            base
        );
        assert_ne!(
            Header {
                root: [8; 32],
                ..header()
            }
            .hash(),
            base
        );
        assert_ne!(
            Header {
                leaf_count: 4,
                ..header()
            }
            .hash(),
            base
        );
        assert_ne!(
            Header {
                sealed_at_micros: 1,
                ..header()
            }
            .hash(),
            base
        );
        assert_ne!(
            Header {
                signer_kid: "k2",
                ..header()
            }
            .hash(),
            base
        );
        assert_ne!(
            Header {
                tenant_id: Uuid::from_u128(2),
                ..header()
            }
            .hash(),
            base
        );
    }
}
