//! P-256 public keys as JWKs (RFC 7517, RFC 7518 §6.2), their RFC 7638 thumbprint, and JWK
//! sets: the document core serves (kn-protocol `schemas/modules/module-jwks.v1.schema.json`) and
//! the usable keys a verifier keeps from one (M3).

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::sha256_b64url;

/// The largest JWK set a verifier reads (M3: 64 KiB).
pub const MAX_JWKS_BYTES: usize = 64 * 1024;

/// The most keys one ring publishes (`next`, `current`, `previous`).
pub const MAX_RING_KEYS: usize = 3;

/// The media type of a JWK set (RFC 7517 §8.5).
pub const JWK_SET_MEDIA_TYPE: &str = "application/jwk-set+json";

const COORDINATE: usize = 32;

/// A P-256 public key and its `kid`.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    /// The uncompressed SEC1 point `0x04 ‖ x ‖ y`.
    point: Vec<u8>,
    kid: String,
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublicKey").field("kid", &self.kid).finish()
    }
}

/// Why a public key or a JWK set was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum JwkError {
    /// Not an uncompressed P-256 point.
    #[error("not an uncompressed P-256 point")]
    NotAPoint,
    /// The body is over [`MAX_JWKS_BYTES`].
    #[error("the key set is over {MAX_JWKS_BYTES} bytes")]
    TooLarge,
    /// The body is not `{"keys": [...]}`.
    #[error("the body is not a key set")]
    NotAKeySet,
    /// No key of the set is usable.
    #[error("the key set has no usable key")]
    NoUsableKey,
}

impl PublicKey {
    /// The key of an uncompressed SEC1 point, its `kid` the RFC 7638 thumbprint.
    pub fn from_point(point: &[u8]) -> Result<Self, JwkError> {
        if point.len() != 1 + 2 * COORDINATE || point[0] != 0x04 {
            return Err(JwkError::NotAPoint);
        }
        let mut key = Self {
            point: point.to_vec(),
            kid: String::new(),
        };
        key.kid = key.thumbprint();
        Ok(key)
    }

    /// A usable key of a JWK set (M3): `kty` `EC`, `crv` `P-256`, `use` `sig` or absent, `alg`
    /// `ES256` or absent, a non-empty `kid`, and 32-byte coordinates. Anything else is `None`, and
    /// the set ignores it. The `kid` is kept as the set names it.
    pub fn from_jwk(jwk: &Value) -> Option<Self> {
        let field = |name: &str| jwk.get(name).and_then(Value::as_str);
        if field("kty") != Some("EC") || field("crv") != Some("P-256") {
            return None;
        }
        if jwk.get("use").is_some() && field("use") != Some("sig") {
            return None;
        }
        if jwk.get("alg").is_some() && field("alg") != Some("ES256") {
            return None;
        }
        let kid = field("kid").filter(|kid| !kid.is_empty())?;
        let x = URL_SAFE_NO_PAD.decode(field("x")?).ok()?;
        let y = URL_SAFE_NO_PAD.decode(field("y")?).ok()?;
        if x.len() != COORDINATE || y.len() != COORDINATE {
            return None;
        }
        let mut point = Vec::with_capacity(1 + 2 * COORDINATE);
        point.push(0x04);
        point.extend_from_slice(&x);
        point.extend_from_slice(&y);
        Some(Self {
            point,
            kid: kid.to_owned(),
        })
    }

    /// The `kid`.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The `x` coordinate, base64url.
    pub fn x(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.point[1..=COORDINATE])
    }

    /// The `y` coordinate, base64url.
    pub fn y(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.point[1 + COORDINATE..])
    }

    /// The RFC 7638 thumbprint: the base64url SHA-256 of
    /// `{"crv":"P-256","kty":"EC","x":…,"y":…}`, members in that order and no whitespace.
    pub fn thumbprint(&self) -> String {
        sha256_b64url(format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            self.x(),
            self.y()
        ))
    }

    /// The public JWK as core publishes it: exactly `kty`, `crv`, `x`, `y`, `kid`, `use` and
    /// `alg` (C6).
    pub fn jwk(&self) -> Jwk {
        Jwk {
            kty: "EC".to_owned(),
            crv: "P-256".to_owned(),
            x: self.x(),
            y: self.y(),
            kid: self.kid.clone(),
            r#use: "sig".to_owned(),
            alg: "ES256".to_owned(),
        }
    }

    /// `true` when `signature` (the fixed 64-byte `r‖s`) is this key's ES256 signature of
    /// `message`.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        signature.len() == 2 * COORDINATE
            && UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &self.point)
                .verify(message, signature)
                .is_ok()
    }
}

/// A public JWK, members in the order core writes them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Jwk {
    /// `EC`.
    pub kty: String,
    /// `P-256`.
    pub crv: String,
    /// The `x` coordinate, base64url.
    pub x: String,
    /// The `y` coordinate, base64url.
    pub y: String,
    /// The RFC 7638 thumbprint.
    pub kid: String,
    /// `sig`.
    pub r#use: String,
    /// `ES256`.
    pub alg: String,
}

/// The usable keys of one JWK set, in the set's order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeySet {
    keys: Vec<PublicKey>,
}

impl KeySet {
    /// A set of `keys`, in that order (core's ring: `next`, `current`, `previous`).
    pub fn new(keys: Vec<PublicKey>) -> Self {
        Self { keys }
    }

    /// The usable keys of a JWK set body of at most [`MAX_JWKS_BYTES`]. Unusable keys are
    /// ignored (M3); a set with none is refused, so a cache keeps the set it has.
    pub fn parse(body: &[u8]) -> Result<Self, JwkError> {
        if body.len() > MAX_JWKS_BYTES {
            return Err(JwkError::TooLarge);
        }
        let value: Value = serde_json::from_slice(body).map_err(|_| JwkError::NotAKeySet)?;
        Self::from_value(&value)
    }

    /// The usable keys of a parsed JWK set.
    pub fn from_value(body: &Value) -> Result<Self, JwkError> {
        let keys = body.get("keys").and_then(Value::as_array).ok_or(JwkError::NotAKeySet)?;
        let keys: Vec<PublicKey> = keys.iter().filter_map(PublicKey::from_jwk).collect();
        if keys.is_empty() {
            return Err(JwkError::NoUsableKey);
        }
        Ok(Self { keys })
    }

    /// The first key named `kid`.
    pub fn get(&self, kid: &str) -> Option<&PublicKey> {
        self.keys.iter().find(|key| key.kid == kid)
    }

    /// The keys, in order.
    pub fn keys(&self) -> &[PublicKey] {
        &self.keys
    }

    /// The number of usable keys.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// `true` when the set has no key.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The JWK set document `{"keys": [...]}`, each key as [`PublicKey::jwk`] writes it.
    pub fn document(&self) -> JwkSet {
        JwkSet {
            keys: self.keys.iter().map(PublicKey::jwk).collect(),
        }
    }
}

/// A JWK set document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwkSet {
    /// The keys.
    pub keys: Vec<Jwk>,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::json;

    use super::*;

    const X: &str = "xJGlFhjZOaaAg21H7FlL003hbMehVnjWd1fSbtfMHko";
    const Y: &str = "xQDIMl7xcRmiIjUr4IL9898xjVt9-fYozsVDek_a-As";

    fn vector_key() -> Value {
        json!({"kty": "EC", "crv": "P-256", "x": X, "y": Y, "kid": "k", "use": "sig", "alg": "ES256"})
    }

    #[test]
    fn the_thumbprint_is_rfc_7638s() {
        let key = PublicKey::from_jwk(&vector_key()).unwrap();
        // kn-protocol schemas/modules/module-call-vectors.json → jwks.keys[0].kid.
        assert_eq!(key.thumbprint(), "hIzU1g2VbNjwTnw6mqpYy2YWmOmXNfhyxCA0UQN2THo");
        let mut point = vec![0x04];
        point.extend(URL_SAFE_NO_PAD.decode(X).unwrap());
        point.extend(URL_SAFE_NO_PAD.decode(Y).unwrap());
        let derived = PublicKey::from_point(&point).unwrap();
        assert_eq!(derived.kid(), key.thumbprint());
        assert_eq!((derived.x(), derived.y()), (X.to_owned(), Y.to_owned()));
    }

    #[test]
    fn the_published_jwk_has_exactly_the_seven_members() {
        let key = PublicKey::from_jwk(&vector_key()).unwrap();
        let jwk = serde_json::to_value(key.jwk()).unwrap();
        let mut members: Vec<&String> = jwk.as_object().unwrap().keys().collect();
        members.sort();
        assert_eq!(members, ["alg", "crv", "kid", "kty", "use", "x", "y"]);
        assert_eq!(jwk["kid"], "k");
        assert!(jwk.get("d").is_none());
    }

    #[test]
    fn unusable_keys_are_ignored() {
        let with = |field: &str, value: Value| {
            let mut key = vector_key();
            key[field] = value;
            key
        };
        let set = json!({"keys": [
            with("use", json!("enc")),
            with("alg", json!("ES384")),
            with("kty", json!("RSA")),
            with("crv", json!("P-384")),
            with("x", json!("AAAA")),
            with("kid", json!("")),
            with("kid", json!("good")),
        ]});
        let parsed = KeySet::from_value(&set).unwrap();
        assert_eq!(parsed.len(), 1);
        assert!(parsed.get("good").is_some());
        let mut bare = vector_key();
        bare.as_object_mut().unwrap().remove("use");
        bare.as_object_mut().unwrap().remove("alg");
        assert_eq!(KeySet::from_value(&json!({"keys": [bare]})).unwrap().len(), 1);
        assert_eq!(
            KeySet::from_value(&json!({"keys": [with("use", json!("enc"))]})),
            Err(JwkError::NoUsableKey)
        );
        assert_eq!(KeySet::parse(b"[]"), Err(JwkError::NotAKeySet));
        assert_eq!(KeySet::parse(b"not json"), Err(JwkError::NotAKeySet));
    }

    #[test]
    fn a_set_over_64_kib_is_refused_before_it_is_parsed() {
        let body = vec![b' '; MAX_JWKS_BYTES + 1];
        assert_eq!(KeySet::parse(&body), Err(JwkError::TooLarge));
    }

    #[test]
    fn a_point_must_be_uncompressed_p256() {
        assert_eq!(PublicKey::from_point(&[0x04; 64]), Err(JwkError::NotAPoint));
        assert_eq!(PublicKey::from_point(&[0x02; 65]), Err(JwkError::NotAPoint));
    }
}
