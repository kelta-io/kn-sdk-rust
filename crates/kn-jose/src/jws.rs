//! Compact ES256 JWS (RFC 7515): the signing key, signing, decoding, and the header checks that
//! run before any key lookup.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use kn_config::Secret;
use serde::Serialize;
use serde_json::{Map, Value};

use crate::b64url;
use crate::jwk::PublicKey;

/// The one algorithm.
pub const ES256: &str = "ES256";

/// A P-256 signing key. Its private half is never serialized, displayed or logged: it is read
/// only from a sealed PKCS#8 document held as a [`Secret`], and `Debug` prints the `kid`.
pub struct SigningKey {
    pair: EcdsaKeyPair,
    public: PublicKey,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("kid", &self.public.kid())
            .finish_non_exhaustive()
    }
}

/// Why a key could not be made, read or used.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// Key generation failed.
    #[error("the key could not be generated")]
    Generate,
    /// The document is not a P-256 PKCS#8 private key.
    #[error("the document is not a P-256 PKCS#8 private key")]
    NotAKey,
    /// Signing failed.
    #[error("signing failed")]
    Sign,
    /// The claims could not be serialized.
    #[error("the claims are not a JSON object")]
    Claims,
}

impl SigningKey {
    /// A new random key, and its PKCS#8 v1 document to seal (C1: `EcdsaKeyPair::generate_pkcs8`).
    pub fn generate() -> Result<(Self, Secret<Vec<u8>>), KeyError> {
        let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .map_err(|_| KeyError::Generate)?;
        let der = Secret::new(document.as_ref().to_vec());
        let key = Self::from_pkcs8(&der)?;
        Ok((key, der))
    }

    /// The key of a PKCS#8 document. The public JWK and the `kid` are derived from it, so a
    /// caller compares them with what it stored (C1: a mismatch is refused).
    pub fn from_pkcs8(der: &Secret<Vec<u8>>) -> Result<Self, KeyError> {
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der.expose()).map_err(|_| KeyError::NotAKey)?;
        let public = PublicKey::from_point(pair.public_key().as_ref()).map_err(|_| KeyError::NotAKey)?;
        Ok(Self { pair, public })
    }

    /// The public half, its `kid` the RFC 7638 thumbprint.
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// The `kid`.
    pub fn kid(&self) -> &str {
        self.public.kid()
    }

    /// The fixed 64-byte `r‖s` signature of `message`.
    pub fn sign_bytes(&self, message: &[u8]) -> Result<Vec<u8>, KeyError> {
        self.pair
            .sign(&SystemRandom::new(), message)
            .map(|signature| signature.as_ref().to_vec())
            .map_err(|_| KeyError::Sign)
    }

    /// A compact JWS of `claims` with the header `{"alg":"ES256","kid":…,"typ":typ}` and nothing
    /// else (no `jku`, `jwk`, `x5u`, `x5c` or `crit`).
    pub fn sign<C: Serialize>(&self, typ: &str, claims: &C) -> Result<String, KeyError> {
        #[derive(Serialize)]
        struct Header<'a> {
            alg: &'static str,
            kid: &'a str,
            typ: &'a str,
        }
        let header = Header {
            alg: ES256,
            kid: self.kid(),
            typ,
        };
        let header = serde_json::to_vec(&header).map_err(|_| KeyError::Claims)?;
        let claims = serde_json::to_value(claims).map_err(|_| KeyError::Claims)?;
        if !claims.is_object() {
            return Err(KeyError::Claims);
        }
        let claims = serde_json::to_vec(&claims).map_err(|_| KeyError::Claims)?;
        let input = format!("{}.{}", b64url(header), b64url(claims));
        let signature = self.sign_bytes(input.as_bytes())?;
        Ok(format!("{input}.{}", b64url(signature)))
    }
}

/// A decoded compact JWS. The signature is not checked yet.
#[derive(Clone, Debug)]
pub struct Decoded {
    /// The JOSE header.
    pub header: Map<String, Value>,
    /// The claims.
    pub claims: Map<String, Value>,
    input_len: usize,
    token: String,
    signature: Vec<u8>,
}

impl Decoded {
    /// The signing input `header.claims`, as received.
    pub fn signing_input(&self) -> &[u8] {
        &self.token.as_bytes()[..self.input_len]
    }

    /// The signature bytes.
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    /// `true` when `key` verifies the signature.
    pub fn verifies_with(&self, key: &PublicKey) -> bool {
        key.verify(self.signing_input(), &self.signature)
    }
}

/// Why a token is not a compact JWS.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// Over the caller's size limit.
    #[error("the token is over the size limit")]
    TooLarge,
    /// Not three base64url parts whose first two are JSON objects.
    #[error("the token is not a compact JWS")]
    Malformed,
}

fn part(text: &str) -> Option<Vec<u8>> {
    if !text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    URL_SAFE_NO_PAD.decode(text).ok()
}

fn object(bytes: &[u8]) -> Option<Map<String, Value>> {
    match serde_json::from_slice::<Value>(bytes).ok()? {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

/// Decodes a compact JWS of at most `max_bytes` bytes.
pub fn decode(token: &str, max_bytes: usize) -> Result<Decoded, DecodeError> {
    if token.len() > max_bytes {
        return Err(DecodeError::TooLarge);
    }
    let mut parts = token.split('.');
    let (Some(header), Some(claims), Some(signature), None) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(DecodeError::Malformed);
    };
    let input_len = header.len() + 1 + claims.len();
    let header = part(header).and_then(|b| object(&b));
    let claims = part(claims).and_then(|b| object(&b));
    let signature = part(signature);
    match (header, claims, signature) {
        (Some(header), Some(claims), Some(signature)) => Ok(Decoded {
            header,
            claims,
            input_len,
            token: token.to_owned(),
            signature,
        }),
        _ => Err(DecodeError::Malformed),
    }
}

/// Why a JOSE header is refused, before any key lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HeaderError {
    /// `typ` is absent or another type.
    #[error("typ")]
    Typ,
    /// `alg` is not the expected one, `ES256` unless stated (`none` and `HS256` included).
    #[error("alg")]
    Alg,
    /// `crit` is present.
    #[error("crit")]
    Crit,
    /// `kid` is absent or empty.
    #[error("kid missing")]
    Kid,
}

/// The header checks, in order: `typ` equals `expected_typ` (case-insensitive, RFC 8725 §3.11),
/// `alg` is `ES256`, no `crit`, and a non-empty `kid`, which is returned. `jku`, `jwk`, `x5u` and
/// `x5c` are ignored.
pub fn check_header<'a>(header: &'a Map<String, Value>, expected_typ: &str) -> Result<&'a str, HeaderError> {
    check_header_alg(header, expected_typ, ES256)
}

/// [`check_header`] for another algorithm: `alg` must equal `expected_alg` exactly (the system
/// call's `RS256`, kn-dev spec p4/07 C9). Every check still runs before any key lookup.
pub fn check_header_alg<'a>(
    header: &'a Map<String, Value>,
    expected_typ: &str,
    expected_alg: &str,
) -> Result<&'a str, HeaderError> {
    let typ = header.get("typ").and_then(Value::as_str);
    if !typ.is_some_and(|typ| typ.eq_ignore_ascii_case(expected_typ)) {
        return Err(HeaderError::Typ);
    }
    if header.get("alg").and_then(Value::as_str) != Some(expected_alg) {
        return Err(HeaderError::Alg);
    }
    if header.contains_key("crit") {
        return Err(HeaderError::Crit);
    }
    header
        .get("kid")
        .and_then(Value::as_str)
        .filter(|kid| !kid.is_empty())
        .ok_or(HeaderError::Kid)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::json;

    use super::*;

    #[test]
    fn a_generated_key_signs_what_its_public_half_verifies() {
        let (key, der) = SigningKey::generate().unwrap();
        let again = SigningKey::from_pkcs8(&der).unwrap();
        assert_eq!(again.kid(), key.kid());
        assert_eq!(key.kid(), key.public_key().thumbprint());
        let token = key.sign("test+jwt", &json!({"a": 1})).unwrap();
        let decoded = decode(&token, 8192).unwrap();
        assert_eq!(
            Value::Object(decoded.header.clone()),
            json!({"alg": "ES256", "kid": key.kid(), "typ": "test+jwt"})
        );
        assert_eq!(decoded.claims["a"], 1);
        assert_eq!(decoded.signature().len(), 64);
        assert!(decoded.verifies_with(key.public_key()));
        let (other, _) = SigningKey::generate().unwrap();
        assert!(!decoded.verifies_with(other.public_key()));
    }

    #[test]
    fn the_private_key_never_prints() {
        let (key, der) = SigningKey::generate().unwrap();
        let printed = format!("{key:?} {der:?}");
        assert!(printed.contains(key.kid()));
        assert!(printed.contains("<redacted>"));
        assert!(!printed.contains(&b64url(der.expose())));
    }

    #[test]
    fn another_curve_or_garbage_is_not_a_key() {
        assert_eq!(
            SigningKey::from_pkcs8(&Secret::new(vec![1, 2, 3])).unwrap_err(),
            KeyError::NotAKey
        );
        let p384 = EcdsaKeyPair::generate_pkcs8(
            &aws_lc_rs::signature::ECDSA_P384_SHA384_FIXED_SIGNING,
            &SystemRandom::new(),
        )
        .unwrap();
        assert_eq!(
            SigningKey::from_pkcs8(&Secret::new(p384.as_ref().to_vec())).unwrap_err(),
            KeyError::NotAKey
        );
    }

    #[test]
    fn decode_refuses_what_is_not_a_compact_jws() {
        assert_eq!(decode("a.b", 100).unwrap_err(), DecodeError::Malformed);
        assert_eq!(decode("a.b.c.d", 100).unwrap_err(), DecodeError::Malformed);
        assert_eq!(decode("e30.e30.a+b", 100).unwrap_err(), DecodeError::Malformed);
        assert_eq!(decode("W10.e30.", 100).unwrap_err(), DecodeError::Malformed);
        assert_eq!(decode(&"a".repeat(101), 100).unwrap_err(), DecodeError::TooLarge);
        assert!(decode("e30.e30.", 100).is_ok());
    }

    #[test]
    fn header_checks_run_in_order() {
        let header = |value: Value| value.as_object().unwrap().clone();
        let ok = header(json!({"typ": "X+JWT", "alg": "ES256", "kid": "k", "jku": "https://a"}));
        assert_eq!(check_header(&ok, "x+jwt"), Ok("k"));
        let cases = [
            (json!({"alg": "none", "kid": "k"}), HeaderError::Typ),
            (json!({"typ": "JWT", "alg": "ES256", "kid": "k"}), HeaderError::Typ),
            (json!({"typ": "x+jwt", "alg": "none", "kid": "k"}), HeaderError::Alg),
            (json!({"typ": "x+jwt", "alg": "HS256"}), HeaderError::Alg),
            (
                json!({"typ": "x+jwt", "alg": "ES256", "crit": ["exp"], "kid": "k"}),
                HeaderError::Crit,
            ),
            (json!({"typ": "x+jwt", "alg": "ES256", "kid": ""}), HeaderError::Kid),
            (json!({"typ": "x+jwt", "alg": "ES256"}), HeaderError::Kid),
        ];
        for (value, error) in cases {
            assert_eq!(check_header(&header(value.clone()), "x+jwt"), Err(error), "{value}");
        }
    }
}
