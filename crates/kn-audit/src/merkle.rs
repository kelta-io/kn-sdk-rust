//! The Merkle root of a block's leaves (kn-dev spec p10/19 R25): RFC 6962 hashing, the domain
//! prefix `0x00` for a leaf and `0x01` for a node, over the stored 32-byte `leaf` values.

use sha2::{Digest as _, Sha256};

/// A SHA-256 value.
pub type Hash = [u8; 32];

fn leaf_hash(leaf: &Hash) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(leaf);
    hasher.finalize().into()
}

fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// The RFC 6962 Merkle tree hash of `leaves`, in order. The empty list hashes the empty string
/// (a block has at least one leaf, so no sealed block holds it).
pub fn root(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => Sha256::digest([]).into(),
        1 => leaf_hash(&leaves[0]),
        n => {
            // The largest power of two strictly below n.
            let split = 1usize << (usize::BITS - 1 - (n - 1).leading_zeros());
            node_hash(&root(&leaves[..split]), &root(&leaves[split..]))
        }
    }
}

#[cfg(test)]
mod tests {
    use sha2::Sha256;

    use super::*;

    fn h(byte: u8) -> Hash {
        [byte; 32]
    }

    /// RFC 6962 §2.1: a tree of one leaf is its leaf hash; three leaves fold as ((0,1),2); five as
    /// ((0..4),4) with the split at the largest power of two below the count.
    #[test]
    fn rfc6962_roots() {
        assert_eq!(root(&[h(1)]), leaf_hash(&h(1)));
        let two = node_hash(&leaf_hash(&h(1)), &leaf_hash(&h(2)));
        assert_eq!(root(&[h(1), h(2)]), two);
        assert_eq!(root(&[h(1), h(2), h(3)]), node_hash(&two, &leaf_hash(&h(3))));
        let four = node_hash(&two, &node_hash(&leaf_hash(&h(3)), &leaf_hash(&h(4))));
        assert_eq!(root(&[h(1), h(2), h(3), h(4)]), four);
        assert_eq!(
            root(&[h(1), h(2), h(3), h(4), h(5)]),
            node_hash(&four, &leaf_hash(&h(5)))
        );
        // Seven: (0..4) and (4..7) = ((4,5),6).
        let seven = node_hash(
            &four,
            &node_hash(&node_hash(&leaf_hash(&h(5)), &leaf_hash(&h(6))), &leaf_hash(&h(7))),
        );
        assert_eq!(root(&[h(1), h(2), h(3), h(4), h(5), h(6), h(7)]), seven);
        assert_eq!(root(&[]), <Hash>::from(Sha256::digest([])));
    }

    #[test]
    fn order_and_content_matter() {
        assert_ne!(root(&[h(1), h(2)]), root(&[h(2), h(1)]));
        assert_ne!(root(&[h(1), h(2)]), root(&[h(1), h(3)]));
    }
}
