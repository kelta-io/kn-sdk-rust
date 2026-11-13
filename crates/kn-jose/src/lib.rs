//! JWS for the calls the platform signs (kn-dev spec p4/02, p4/07). A security path (CODEOWNERS).
//!
//! - [`jwk`]: a P-256 public key, its RFC 7638 thumbprint, and JWK sets (RFC 7517): the
//!   document core serves and the usable keys a verifier keeps from one (M3).
//! - [`jws`]: the signing key (`aws-lc-rs`, PKCS#8 only as a [`kn_config::Secret`]), compact
//!   signing, decoding and the ES256 header checks that run before any key lookup.
//! - [`cache`]: the JWKS cache of spec p1/10 → Keys: a staleness interval, an unknown `kid`
//!   refreshing at most once per minimum interval and single-flight, a failed fetch keeping the
//!   old set, and [`cache::KeyLookup::Unavailable`] (`503`) while a `kid` is unknown and the last
//!   fetch failed.
//! - [`call`]: the module-call assertion's claims, base-URL normalization (C9) and signing; a
//!   native module's base `kn-native://<id>` and the platform-scope credential test (kn-dev spec
//!   p4/07 C15).
//! - [`verify`]: a module's checks M1–M14 of a call, in order (kn-protocol
//!   `module/openapi.yaml` → Authenticating the platform), for an `http` or a native module.
//! - [`grant`]: core's principal grant request (C20): claims, signing, and the header and
//!   signature checks kn-identity runs before its own.
//! - [`system_call`]: the `Kn-System-Call` a system module signs for core's
//!   `POST /internal/port-calls` (kn-dev spec p4/07 C9): RS256 with kn-identity's access-token
//!   ring, built by kn-identity and checked by core (S1–S9).
//!
//! Every module-call and grant signature is `ES256` with a fixed 64-byte `r‖s`; a system call's
//! is `RS256`. Any other `alg`, `none` included, fails before a key is looked up. No key comes from a token (`jku`, `jwk`, `x5u` and `x5c` are
//! ignored); `crit` is refused.

pub mod cache;
pub mod call;
pub mod grant;
pub mod jwk;
pub mod jws;
pub mod system_call;
pub mod verify;

pub use cache::{Intervals, JwksCache, KeyLookup, KeySource};
pub use jwk::{KeySet, PublicKey};
pub use jws::SigningKey;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// base64url without padding (RFC 7515 §2).
pub fn b64url(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The base64url (unpadded) SHA-256 of `bytes`: `body_sha256`, `ath` and RFC 7638 thumbprints.
pub fn sha256_b64url(bytes: impl AsRef<[u8]>) -> String {
    b64url(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes.as_ref()))
}

/// Constant-time equality of two byte strings (M10).
pub fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_empty_string_hashes_as_c10_says() {
        assert_eq!(sha256_b64url(b""), "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU");
        assert!(same_bytes(b"abc", b"abc"));
        assert!(!same_bytes(b"abc", b"abd"));
        assert!(!same_bytes(b"abc", b"ab"));
    }
}
