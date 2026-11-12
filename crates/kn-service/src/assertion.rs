//! The `Kn-Assertion` verifier (spec p1/06 → Caller identity contract, C22).
//!
//! The edge signs a short-lived ES256 JWT for every request it forwards and sends it in the
//! header `Kn-Assertion`. A service learns its caller only from it: never from `X-User-*` or
//! any other identity-like header, and a missing assertion never means "internal".
//!
//! [`Verifier::verify`] checks, in this order, and refuses with the first failure (every
//! [`AssertionError`] answers `401 UNAUTHORIZED`):
//!
//! 1. the header is present once;
//! 2. it is a compact JWS (three base64url parts) whose header names `alg` `ES256` and a `kid`;
//! 3. the `kid` is one of the listed keys ([`AssertionKeys`], from `KN_ASSERTION_PUBLIC_KEYS`);
//! 4. the signature (raw `r || s`, 64 bytes) verifies over `header.payload`;
//! 5. `iss` is [`ISSUER`];
//! 6. `aud` is the service's own name, as a single string;
//! 7. `exp` is at most [`MAX_LIFETIME_SECS`] after `iat`;
//! 8. `exp` has not passed, allowing [`CLOCK_SKEW_SECS`];
//! 9. `iat` is not in the future, allowing [`CLOCK_SKEW_SECS`];
//! 10. `tid` is a UUID;
//! 11. `sub` (a UUID) and `amr` (`oidc`, `pat` or `service`) are both present or both absent;
//! 12. `htm` is the request method;
//! 13. `htu` is the request's path and query, exactly (spec p1/10 X12).
//!
//! Key rotation: list the new public key in every service's `KN_ASSERTION_PUBLIC_KEYS`, then
//! switch the edge's signing key, then remove the old public key. The `kid` is the RFC 7638
//! thumbprint of the public key ([`thumbprint`]), so the edge and the services agree on it
//! without configuring it.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::{HeaderMap, Method, Uri};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey as _;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

/// The request header that carries the assertion (lower case, as `http` stores names).
pub const HEADER: &str = "kn-assertion";

/// The only accepted `iss`.
pub const ISSUER: &str = "kn-edge";

/// The longest accepted `exp - iat`, in seconds.
pub const MAX_LIFETIME_SECS: i64 = 60;

/// The clock skew allowed on `exp` and `iat`, in seconds.
pub const CLOCK_SKEW_SECS: i64 = 5;

/// Longer header values are refused before any decoding.
const MAX_TOKEN_BYTES: usize = 8 * 1024;

/// How the caller signed in, from the `amr` claim.
///
/// A rule that limits `pat` limits `service` too: write it as `amr != Some(Amr::Oidc)`, never
/// `amr == Some(Amr::Pat)` (kn-dev spec p4/02 C18).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Amr {
    /// An OIDC session.
    Oidc,
    /// A personal access token.
    Pat,
    /// A module's service principal token (kn-dev spec p4/02 C23): kn-identity's access token
    /// with `auth_method` `service`.
    Service,
}

impl Amr {
    /// The claim value: `oidc`, `pat` or `service`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oidc => "oidc",
            Self::Pat => "pat",
            Self::Service => "service",
        }
    }

    /// The method a claim value names.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "oidc" => Some(Self::Oidc),
            "pat" => Some(Self::Pat),
            "service" => Some(Self::Service),
            _ => None,
        }
    }
}

/// A verified assertion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assertion {
    /// `tid`: the tenant the edge resolved. The caller compares it with the URL's tenant.
    pub tenant: Uuid,
    /// `sub`: the user id; `None` for an anonymous request.
    pub subject: Option<Uuid>,
    /// `amr`: present exactly when `subject` is.
    pub amr: Option<Amr>,
    /// `iat`, Unix seconds.
    pub issued_at: i64,
    /// `exp`, Unix seconds.
    pub expires_at: i64,
    /// `cexp` and `cjti`: the access token behind a `ws` route's handshake (spec p2/02 E10).
    /// Only with `amr` `oidc`; `None` on every other request.
    pub credential: Option<Credential>,
    /// `cip`: the client address the edge resolved (spec p2/11 C16); `None` when it resolved
    /// none. The only address audit and admission may use: `X-Forwarded-For` is outside the
    /// signature.
    pub client_ip: Option<IpAddr>,
}

/// The access token a `ws` handshake was authenticated with, as the edge saw it (spec p2/02
/// E10): the service ends the socket at `expires_at` and when the revocation view holds
/// `j.<jti>`. The token itself never reaches a service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    /// `cexp`: the access token's `exp`, Unix seconds.
    pub expires_at: i64,
    /// `cjti`: the access token's `jti`.
    pub jti: String,
}

/// Why an assertion was refused. Every variant answers `401 UNAUTHORIZED`; none prints the token.
#[derive(Debug, thiserror::Error)]
pub enum AssertionError {
    /// No `Kn-Assertion` header, or more than one.
    #[error("missing assertion")]
    Missing,
    /// Not a well-formed ES256 compact JWS, or a claim is missing or has the wrong type.
    #[error("malformed assertion: {0}")]
    Malformed(&'static str),
    /// The `kid` names no listed key.
    #[error("assertion signed by an unknown key")]
    UnknownKey,
    /// The signature does not verify.
    #[error("bad assertion signature")]
    BadSignature,
    /// `iss` is not [`ISSUER`].
    #[error("wrong assertion issuer")]
    WrongIssuer,
    /// `aud` is not this service.
    #[error("wrong assertion audience")]
    WrongAudience,
    /// `exp` passed more than [`CLOCK_SKEW_SECS`] ago.
    #[error("assertion expired")]
    Expired,
    /// `exp` is more than [`MAX_LIFETIME_SECS`] after `iat`.
    #[error("assertion lifetime too long")]
    LifetimeTooLong,
    /// `iat` is more than [`CLOCK_SKEW_SECS`] in the future.
    #[error("assertion not yet valid")]
    NotYetValid,
    /// `htm` is not the request method.
    #[error("assertion method does not match the request")]
    MethodMismatch,
    /// `htu` is not the request's path and query.
    #[error("assertion target does not match the request")]
    TargetMismatch,
    /// A configured public key is not usable (from [`AssertionKeys::from_pems`]).
    #[error("bad assertion key: {0}")]
    BadKey(String),
}

/// The public keys an assertion may be signed with, each under its RFC 7638 `kid`.
#[derive(Clone)]
pub struct AssertionKeys {
    keys: Vec<(String, VerifyingKey)>,
}

impl AssertionKeys {
    /// Parses one SPKI `PUBLIC KEY` PEM block per item; each must hold a P-256 key. A key listed
    /// twice is kept once. An empty list, or any block that is not a P-256 public key, is
    /// refused, naming the block by number (from 1).
    pub fn from_pems<I, S>(pems: I) -> Result<Self, AssertionError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut keys: Vec<(String, VerifyingKey)> = Vec::new();
        for (index, pem) in pems.into_iter().enumerate() {
            let public = p256::PublicKey::from_public_key_pem(pem.as_ref().trim()).map_err(|_| {
                AssertionError::BadKey(format!(
                    "key {} is not a P-256 public key (SPKI PUBLIC KEY PEM)",
                    index + 1
                ))
            })?;
            let kid = thumbprint(&public);
            if !keys.iter().any(|(listed, _)| *listed == kid) {
                keys.push((kid, VerifyingKey::from(public)));
            }
        }
        if keys.is_empty() {
            return Err(AssertionError::BadKey("no public keys listed".to_owned()));
        }
        Ok(Self { keys })
    }

    /// The `kid` of every listed key, in listing order.
    pub fn kids(&self) -> Vec<&str> {
        self.keys.iter().map(|(kid, _)| kid.as_str()).collect()
    }

    fn get(&self, kid: &str) -> Option<&VerifyingKey> {
        self.keys.iter().find(|(listed, _)| listed == kid).map(|(_, key)| key)
    }
}

impl fmt::Debug for AssertionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssertionKeys").field("kids", &self.kids()).finish()
    }
}

/// The RFC 7638 JWK thumbprint of a P-256 public key: SHA-256 over
/// `{"crv":"P-256","kty":"EC","x":…,"y":…}`, base64url without padding.
pub fn thumbprint(key: &p256::PublicKey) -> String {
    let point = VerifyingKey::from(key).to_sec1_point(false);
    // An uncompressed point of a valid public key always has both coordinates.
    let (x, y) = match (point.x(), point.y()) {
        (Some(x), Some(y)) => (URL_SAFE_NO_PAD.encode(x), URL_SAFE_NO_PAD.encode(y)),
        _ => unreachable!("an uncompressed P-256 point has x and y"),
    };
    let jwk = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    URL_SAFE_NO_PAD.encode(Sha256::digest(jwk.as_bytes()))
}

/// Verifies `Kn-Assertion` for one service (the audience). Cheap to clone.
#[derive(Clone)]
pub struct Verifier {
    keys: Arc<AssertionKeys>,
    audience: Arc<str>,
}

impl Verifier {
    /// A verifier that accepts assertions signed by `keys` and addressed to `audience` (the
    /// service's own name, e.g. `kn-core`).
    pub fn new(keys: AssertionKeys, audience: impl Into<String>) -> Self {
        Self {
            keys: Arc::new(keys),
            audience: Arc::from(audience.into()),
        }
    }

    /// Verifies the request's assertion against the system clock. `uri` is the URI the client
    /// sent: under a nested axum router, pass `OriginalUri`, not the stripped one.
    pub fn verify(&self, headers: &HeaderMap, method: &Method, uri: &Uri) -> Result<Assertion, AssertionError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        self.verify_at(headers, method, uri, now)
    }

    /// [`Verifier::verify`] at a given time, in Unix seconds.
    pub fn verify_at(
        &self,
        headers: &HeaderMap,
        method: &Method,
        uri: &Uri,
        now_unix: i64,
    ) -> Result<Assertion, AssertionError> {
        // 1. Exactly one header value.
        let mut values = headers.get_all(HEADER).iter();
        let (Some(value), None) = (values.next(), values.next()) else {
            return Err(AssertionError::Missing);
        };
        let token = value.to_str().map_err(|_| AssertionError::Malformed("not ASCII"))?;
        if token.len() > MAX_TOKEN_BYTES {
            return Err(AssertionError::Malformed("too long"));
        }

        // 2. Compact JWS, ES256, with a kid.
        let mut parts = token.split('.');
        let (Some(header_b64), Some(payload_b64), Some(signature_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(AssertionError::Malformed("not a compact JWS"));
        };
        let header_json = decode_part(header_b64)?;
        let payload_json = decode_part(payload_b64)?;
        let signature_bytes = decode_part(signature_b64)?;
        let header: JoseHeader = serde_json::from_slice(&header_json)
            .map_err(|_| AssertionError::Malformed("header is not a JOSE header"))?;
        if header.alg != "ES256" {
            return Err(AssertionError::Malformed("alg is not ES256"));
        }
        if header.crit.is_some() {
            return Err(AssertionError::Malformed("crit is not supported"));
        }
        let kid = header
            .kid
            .filter(|kid| !kid.is_empty())
            .ok_or(AssertionError::Malformed("no kid"))?;

        // 3. A listed key.
        let key = self.keys.get(&kid).ok_or(AssertionError::UnknownKey)?;

        // 4. The signature over `header.payload`.
        let signature = Signature::from_slice(&signature_bytes).map_err(|_| AssertionError::BadSignature)?;
        let signing_input = &token[..header_b64.len() + 1 + payload_b64.len()];
        key.verify(signing_input.as_bytes(), &signature)
            .map_err(|_| AssertionError::BadSignature)?;

        let claims: Claims = serde_json::from_slice(&payload_json)
            .map_err(|_| AssertionError::Malformed("claims are not of the expected types"))?;

        // 5. Issuer. 6. Audience, as one string.
        if claims.iss.as_deref() != Some(ISSUER) {
            return Err(AssertionError::WrongIssuer);
        }
        match &claims.aud {
            Some(serde_json::Value::String(aud)) if **aud == *self.audience => {}
            _ => return Err(AssertionError::WrongAudience),
        }

        // 7. Lifetime. 8. Expiry. 9. Issued in the past.
        let (Some(iat), Some(exp)) = (claims.iat, claims.exp) else {
            return Err(AssertionError::Malformed("iat and exp are required"));
        };
        if exp < iat {
            return Err(AssertionError::Malformed("exp is before iat"));
        }
        if exp.saturating_sub(iat) > MAX_LIFETIME_SECS {
            return Err(AssertionError::LifetimeTooLong);
        }
        if now_unix > exp.saturating_add(CLOCK_SKEW_SECS) {
            return Err(AssertionError::Expired);
        }
        if iat > now_unix.saturating_add(CLOCK_SKEW_SECS) {
            return Err(AssertionError::NotYetValid);
        }

        // 10. Tenant. 11. Subject and amr together.
        let tenant = claims
            .tid
            .as_deref()
            .and_then(|tid| Uuid::try_parse(tid).ok())
            .ok_or(AssertionError::Malformed("tid is not a UUID"))?;
        let (subject, amr) = match (claims.sub.as_deref(), claims.amr.as_deref()) {
            (None, None) => (None, None),
            (Some(sub), Some(amr)) => {
                let sub = Uuid::try_parse(sub).map_err(|_| AssertionError::Malformed("sub is not a UUID"))?;
                let amr = Amr::parse(amr).ok_or(AssertionError::Malformed("amr is not oidc, pat or service"))?;
                (Some(sub), Some(amr))
            }
            _ => return Err(AssertionError::Malformed("sub and amr go together")),
        };

        // 12. Method. 13. Path and query, exactly.
        if claims.htm.as_deref() != Some(method.as_str()) {
            return Err(AssertionError::MethodMismatch);
        }
        let target = uri.path_and_query().map_or_else(|| uri.path(), |pq| pq.as_str());
        if claims.htu.as_deref() != Some(target) {
            return Err(AssertionError::TargetMismatch);
        }

        // 14. The credential claims, together and only with amr oidc (spec p2/02 E10).
        let credential = match (claims.cexp, claims.cjti) {
            (None, None) => None,
            (Some(expires_at), Some(jti)) => {
                if amr != Some(Amr::Oidc) {
                    return Err(AssertionError::Malformed("cexp and cjti need amr oidc"));
                }
                if expires_at < 0 || jti.is_empty() || jti.len() > 128 {
                    return Err(AssertionError::Malformed("cexp or cjti is out of range"));
                }
                Some(Credential { expires_at, jti })
            }
            _ => return Err(AssertionError::Malformed("cexp and cjti go together")),
        };

        // 15. The client address, when the edge resolved one (spec p2/11 C16).
        let client_ip = match claims.cip.as_deref().map(str::parse::<IpAddr>) {
            None => None,
            Some(Ok(address)) => Some(address),
            Some(Err(_)) => return Err(AssertionError::Malformed("cip is not an address")),
        };

        Ok(Assertion {
            tenant,
            subject,
            amr,
            issued_at: iat,
            expires_at: exp,
            credential,
            client_ip,
        })
    }
}

impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier")
            .field("audience", &self.audience)
            .field("kids", &self.keys.kids())
            .finish()
    }
}

#[derive(Deserialize)]
struct JoseHeader {
    alg: String,
    kid: Option<String>,
    crit: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct Claims {
    iss: Option<String>,
    aud: Option<serde_json::Value>,
    iat: Option<i64>,
    exp: Option<i64>,
    tid: Option<String>,
    sub: Option<String>,
    amr: Option<String>,
    htm: Option<String>,
    htu: Option<String>,
    cexp: Option<i64>,
    cjti: Option<String>,
    cip: Option<String>,
}

fn decode_part(part: &str) -> Result<Vec<u8>, AssertionError> {
    URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|_| AssertionError::Malformed("a part is not base64url"))
}

/// A signer for tests that need a caller before the edge signs (spec p1/06: tests before slice
/// 10). List [`TestSigner::public_key_pem`] in `KN_ASSERTION_PUBLIC_KEYS`, or pass
/// [`TestSigner::keys`] to [`Verifier::new`].
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use std::time::{SystemTime, UNIX_EPOCH};

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};
    use p256::elliptic_curve::Generate as _;
    use p256::pkcs8::{EncodePublicKey as _, LineEnding};
    use serde_json::json;
    use uuid::Uuid;

    use super::{Amr, AssertionKeys, ISSUER, thumbprint};

    /// Signs assertions with a random P-256 key.
    pub struct TestSigner {
        key: SigningKey,
        kid: String,
    }

    impl Default for TestSigner {
        fn default() -> Self {
            Self::new()
        }
    }

    impl TestSigner {
        /// A signer with a fresh random key.
        pub fn new() -> Self {
            let key = SigningKey::generate();
            let kid = thumbprint(&p256::PublicKey::from(key.verifying_key()));
            Self { key, kid }
        }

        /// The public key as an SPKI `PUBLIC KEY` PEM block, for `KN_ASSERTION_PUBLIC_KEYS`.
        #[allow(clippy::expect_used, reason = "encoding a valid P-256 key cannot fail")]
        pub fn public_key_pem(&self) -> String {
            p256::PublicKey::from(self.key.verifying_key())
                .to_public_key_pem(LineEnding::LF)
                .expect("a P-256 public key encodes as PEM")
        }

        /// This signer's key alone, for [`super::Verifier::new`].
        pub fn keys(&self) -> AssertionKeys {
            AssertionKeys {
                keys: vec![(self.kid.clone(), *self.key.verifying_key())],
            }
        }

        /// The `kid` this signer puts in its JWS headers.
        pub fn kid(&self) -> String {
            self.kid.clone()
        }

        /// An ES256 compact JWS of `claims`, with the header `{alg: ES256, typ: JWT, kid}`.
        pub fn sign_claims(&self, claims: &serde_json::Value) -> String {
            self.sign_with_kid(&self.kid, claims)
        }

        /// Like [`TestSigner::sign_claims`], with another `kid` in the header.
        pub fn sign_with_kid(&self, kid: &str, claims: &serde_json::Value) -> String {
            let header = json!({ "alg": "ES256", "typ": "JWT", "kid": kid });
            let signing_input = format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(header.to_string()),
                URL_SAFE_NO_PAD.encode(claims.to_string())
            );
            let signature: Signature = self.key.sign(signing_input.as_bytes());
            format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
        }

        /// A valid assertion for one request: issued now, expiring in 30 s, `amr` `oidc` when
        /// there is a subject.
        pub fn for_request(
            &self,
            aud: &str,
            tenant: Uuid,
            subject: Option<Uuid>,
            method: &str,
            path_and_query: &str,
        ) -> String {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            let mut claims = json!({
                "iss": ISSUER,
                "aud": aud,
                "iat": now,
                "exp": now + 30,
                "tid": tenant.to_string(),
                "htm": method,
                "htu": path_and_query,
            });
            if let (Some(subject), Some(object)) = (subject, claims.as_object_mut()) {
                object.insert("sub".to_owned(), json!(subject.to_string()));
                object.insert("amr".to_owned(), json!("oidc"));
            }
            self.sign_claims(&claims)
        }

        /// [`TestSigner::for_request`] for `subject` signed in by `amr` (`pat` or `service`
        /// callers in a consumer's tests).
        pub fn for_request_as(
            &self,
            aud: &str,
            tenant: Uuid,
            subject: Uuid,
            amr: Amr,
            method: &str,
            path_and_query: &str,
        ) -> String {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            self.sign_claims(&json!({
                "iss": ISSUER,
                "aud": aud,
                "iat": now,
                "exp": now + 30,
                "tid": tenant.to_string(),
                "sub": subject.to_string(),
                "amr": amr.as_str(),
                "htm": method,
                "htu": path_and_query,
            }))
        }

        /// [`TestSigner::for_request`] from the client address `client_ip`, the claim `cip`
        /// (spec p2/11 C16).
        pub fn for_request_from(
            &self,
            aud: &str,
            tenant: Uuid,
            subject: Option<Uuid>,
            method: &str,
            path_and_query: &str,
            client_ip: &str,
        ) -> String {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            let mut claims = json!({
                "iss": ISSUER,
                "aud": aud,
                "iat": now,
                "exp": now + 30,
                "tid": tenant.to_string(),
                "htm": method,
                "htu": path_and_query,
                "cip": client_ip,
            });
            if let (Some(subject), Some(object)) = (subject, claims.as_object_mut()) {
                object.insert("sub".to_owned(), json!(subject.to_string()));
                object.insert("amr".to_owned(), json!("oidc"));
            }
            self.sign_claims(&claims)
        }

        /// A valid assertion for a `ws` handshake (spec p2/02 E10): [`TestSigner::for_request`]
        /// for a `GET` by `subject`, with `cexp` and `cjti`.
        pub fn for_socket(
            &self,
            aud: &str,
            tenant: Uuid,
            subject: Uuid,
            path_and_query: &str,
            credential_expires_at: i64,
            credential_jti: &str,
        ) -> String {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            self.sign_claims(&json!({
                "iss": ISSUER,
                "aud": aud,
                "iat": now,
                "exp": now + 30,
                "tid": tenant.to_string(),
                "sub": subject.to_string(),
                "amr": "oidc",
                "htm": "GET",
                "htu": path_and_query,
                "cexp": credential_expires_at,
                "cjti": credential_jti,
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use http::HeaderValue;
    use serde_json::{Value, json};

    use super::testing::TestSigner;
    use super::*;

    const AUD: &str = "kn-core";
    const NOW: i64 = 1_800_000_000;
    const PATH: &str = "/acme/api/accounts?page%5Bsize%5D=10";

    fn tenant() -> Uuid {
        Uuid::parse_str("0190f0c4-0000-7000-8000-000000000001").unwrap()
    }

    fn user() -> Uuid {
        Uuid::parse_str("0190f0c4-0000-7000-8000-000000000002").unwrap()
    }

    fn claims() -> Value {
        json!({
            "iss": ISSUER,
            "aud": AUD,
            "iat": NOW,
            "exp": NOW + 30,
            "tid": tenant().to_string(),
            "sub": user().to_string(),
            "amr": "pat",
            "htm": "GET",
            "htu": PATH,
        })
    }

    fn with(mut claims: Value, key: &str, value: Value) -> Value {
        claims.as_object_mut().unwrap().insert(key.to_owned(), value);
        claims
    }

    fn without(mut claims: Value, key: &str) -> Value {
        claims.as_object_mut().unwrap().remove(key);
        claims
    }

    fn headers(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(HEADER, HeaderValue::from_str(token).unwrap());
        headers
    }

    fn verify_at(verifier: &Verifier, token: &str, now: i64) -> Result<Assertion, AssertionError> {
        verifier.verify_at(&headers(token), &Method::GET, &PATH.parse().unwrap(), now)
    }

    fn setup() -> (TestSigner, Verifier) {
        let signer = TestSigner::new();
        let verifier = Verifier::new(signer.keys(), AUD);
        (signer, verifier)
    }

    #[test]
    fn a_valid_assertion_is_accepted() {
        let (signer, verifier) = setup();
        let assertion = verify_at(&verifier, &signer.sign_claims(&claims()), NOW).unwrap();
        assert_eq!(
            assertion,
            Assertion {
                tenant: tenant(),
                subject: Some(user()),
                amr: Some(Amr::Pat),
                issued_at: NOW,
                expires_at: NOW + 30,
                credential: None,
                client_ip: None,
            }
        );
    }

    #[test]
    fn cip_is_read_from_the_signed_claims() {
        let (signer, verifier) = setup();
        let read = |claims: Value| verify_at(&verifier, &signer.sign_claims(&claims), NOW);
        assert_eq!(
            read(with(claims(), "cip", json!("203.0.113.7"))).unwrap().client_ip,
            Some("203.0.113.7".parse().unwrap())
        );
        assert_eq!(
            read(with(claims(), "cip", json!("2001:db8::1"))).unwrap().client_ip,
            Some("2001:db8::1".parse().unwrap())
        );
        assert_eq!(read(claims()).unwrap().client_ip, None);
        assert!(matches!(
            read(with(claims(), "cip", json!("not-an-address"))),
            Err(AssertionError::Malformed(_))
        ));
    }

    #[test]
    fn accepts_cexp_and_cjti() {
        let (signer, verifier) = setup();
        let claims = with(
            with(with(claims(), "amr", json!("oidc")), "cexp", json!(NOW + 600)),
            "cjti",
            json!("j-1"),
        );
        let assertion = verify_at(&verifier, &signer.sign_claims(&claims), NOW).unwrap();
        assert_eq!(
            assertion.credential,
            Some(Credential {
                expires_at: NOW + 600,
                jti: "j-1".to_owned(),
            })
        );
    }

    #[test]
    fn credential_claims_go_together_and_need_oidc() {
        let (signer, verifier) = setup();
        let oidc = with(claims(), "amr", json!("oidc"));
        for claims in [
            with(oidc.clone(), "cexp", json!(NOW + 600)),
            with(oidc.clone(), "cjti", json!("j-1")),
            with(with(oidc.clone(), "cexp", json!(NOW + 600)), "cjti", json!("")),
            with(with(oidc, "cexp", json!(-1)), "cjti", json!("j-1")),
            with(with(claims(), "cexp", json!(NOW + 600)), "cjti", json!("j-1")),
        ] {
            let err = verify_at(&verifier, &signer.sign_claims(&claims), NOW).unwrap_err();
            assert!(matches!(err, AssertionError::Malformed(_)), "{claims}: {err:?}");
        }
    }

    #[test]
    fn for_socket_signs_the_credential_claims() {
        let (signer, verifier) = setup();
        let token = signer.for_socket(AUD, tenant(), user(), "/acme/ws/realtime", 4_000_000_000, "j-2");
        let mut headers = HeaderMap::new();
        headers.insert(HEADER, HeaderValue::from_str(&token).unwrap());
        let assertion = verifier
            .verify(&headers, &Method::GET, &"/acme/ws/realtime".parse().unwrap())
            .unwrap();
        assert_eq!(assertion.credential.map(|c| c.jti), Some("j-2".to_owned()));
    }

    #[test]
    fn amr_service_round_trips() {
        let (signer, verifier) = setup();
        let assertion = verify_at(
            &verifier,
            &signer.sign_claims(&with(claims(), "amr", json!("service"))),
            NOW,
        )
        .unwrap();
        assert_eq!(assertion.amr, Some(Amr::Service));
        // Like a PAT, a service caller carries no credential claims (spec p2/02 E10).
        let with_credential = with(
            with(with(claims(), "amr", json!("service")), "cexp", json!(NOW + 600)),
            "cjti",
            json!("j-1"),
        );
        assert!(matches!(
            verify_at(&verifier, &signer.sign_claims(&with_credential), NOW),
            Err(AssertionError::Malformed(_))
        ));
        for amr in [Amr::Oidc, Amr::Pat, Amr::Service] {
            assert_eq!(Amr::parse(amr.as_str()), Some(amr));
        }
        assert_eq!(Amr::parse("Service"), None);
        let token = signer.for_request_as(AUD, tenant(), user(), Amr::Service, "GET", PATH);
        let assertion = verifier
            .verify(&headers(&token), &Method::GET, &PATH.parse().unwrap())
            .unwrap();
        assert_eq!(assertion.amr, Some(Amr::Service));
    }

    #[test]
    fn an_anonymous_assertion_has_no_subject() {
        let (signer, verifier) = setup();
        let token = signer.sign_claims(&without(without(claims(), "sub"), "amr"));
        let assertion = verify_at(&verifier, &token, NOW).unwrap();
        assert_eq!((assertion.subject, assertion.amr), (None, None));
    }

    #[test]
    fn for_request_signs_a_valid_assertion_now() {
        let (signer, verifier) = setup();
        let token = signer.for_request(AUD, tenant(), Some(user()), "POST", "/acme/api/x?a=1");
        let mut headers = HeaderMap::new();
        headers.insert(HEADER, HeaderValue::from_str(&token).unwrap());
        let assertion = verifier
            .verify(&headers, &Method::POST, &"/acme/api/x?a=1".parse().unwrap())
            .unwrap();
        assert_eq!(assertion.subject, Some(user()));
        assert_eq!(assertion.amr, Some(Amr::Oidc));
        assert_eq!(assertion.expires_at - assertion.issued_at, 30);
    }

    #[test]
    fn missing_assertion_is_401() {
        let (signer, verifier) = setup();
        let err = verifier
            .verify_at(&HeaderMap::new(), &Method::GET, &PATH.parse().unwrap(), NOW)
            .unwrap_err();
        assert!(matches!(err, AssertionError::Missing), "{err:?}");

        let token = signer.sign_claims(&claims());
        let mut twice = headers(&token);
        twice.append(HEADER, HeaderValue::from_str(&token).unwrap());
        let err = verifier
            .verify_at(&twice, &Method::GET, &PATH.parse().unwrap(), NOW)
            .unwrap_err();
        assert!(matches!(err, AssertionError::Missing), "{err:?}");
    }

    #[test]
    fn malformed_tokens_are_401() {
        let (signer, verifier) = setup();
        let good = signer.sign_claims(&claims());
        let parts: Vec<&str> = good.split('.').collect();
        let es384 = format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(json!({"alg": "ES384", "kid": signer.kid()}).to_string()),
            parts[1],
            parts[2]
        );
        let no_kid = format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(json!({"alg": "ES256"}).to_string()),
            parts[1],
            parts[2]
        );
        let none = format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(json!({"alg": "none", "kid": signer.kid()}).to_string()),
            parts[1]
        );
        for token in [
            "",
            "abc",
            "a.b",
            "a.b.c.d",
            &format!("{}.{}", parts[0], parts[1]),
            &format!("{}=.{}.{}", parts[0], parts[1], parts[2]),
            &es384,
            &no_kid,
            &none,
            &"a".repeat(MAX_TOKEN_BYTES + 1),
        ] {
            let err = verify_at(&verifier, token, NOW).unwrap_err();
            assert!(matches!(err, AssertionError::Malformed(_)), "{token}: {err:?}");
        }
    }

    #[test]
    fn wrong_aud_is_401() {
        let (signer, verifier) = setup();
        for aud in [json!("kn-identity"), json!([AUD]), json!(null)] {
            let token = signer.sign_claims(&with(claims(), "aud", aud.clone()));
            let err = verify_at(&verifier, &token, NOW).unwrap_err();
            assert!(matches!(err, AssertionError::WrongAudience), "{aud}: {err:?}");
        }
        let token = signer.sign_claims(&without(claims(), "aud"));
        let err = verify_at(&verifier, &token, NOW).unwrap_err();
        assert!(matches!(err, AssertionError::WrongAudience), "{err:?}");
    }

    #[test]
    fn wrong_iss_is_401() {
        let (signer, verifier) = setup();
        let token = signer.sign_claims(&with(claims(), "iss", json!("kn-core")));
        let err = verify_at(&verifier, &token, NOW).unwrap_err();
        assert!(matches!(err, AssertionError::WrongIssuer), "{err:?}");
        let token = signer.sign_claims(&without(claims(), "iss"));
        let err = verify_at(&verifier, &token, NOW).unwrap_err();
        assert!(matches!(err, AssertionError::WrongIssuer), "{err:?}");
    }

    #[test]
    fn expired_is_401() {
        let (signer, verifier) = setup();
        let token = signer.sign_claims(&claims());
        let exp = NOW + 30;
        let err = verify_at(&verifier, &token, exp + CLOCK_SKEW_SECS + 1).unwrap_err();
        assert!(matches!(err, AssertionError::Expired), "{err:?}");
    }

    #[test]
    fn skew_within_5s_is_accepted() {
        let (signer, verifier) = setup();
        let token = signer.sign_claims(&claims());
        let exp = NOW + 30;
        verify_at(&verifier, &token, exp + CLOCK_SKEW_SECS).unwrap();
        // An `iat` up to 5 s ahead of this clock is accepted; 6 s is not.
        verify_at(&verifier, &token, NOW - CLOCK_SKEW_SECS).unwrap();
        let err = verify_at(&verifier, &token, NOW - CLOCK_SKEW_SECS - 1).unwrap_err();
        assert!(matches!(err, AssertionError::NotYetValid), "{err:?}");
    }

    #[test]
    fn lifetime_over_60s_is_401() {
        let (signer, verifier) = setup();
        let sixty = signer.sign_claims(&with(claims(), "exp", json!(NOW + MAX_LIFETIME_SECS)));
        verify_at(&verifier, &sixty, NOW).unwrap();
        let token = signer.sign_claims(&with(claims(), "exp", json!(NOW + MAX_LIFETIME_SECS + 1)));
        let err = verify_at(&verifier, &token, NOW).unwrap_err();
        assert!(matches!(err, AssertionError::LifetimeTooLong), "{err:?}");
    }

    #[test]
    fn bad_signature_is_401() {
        let (signer, verifier) = setup();
        // Claims changed after signing.
        let good = signer.sign_claims(&claims());
        let parts: Vec<&str> = good.split('.').collect();
        let other_tenant = with(claims(), "tid", json!(Uuid::nil().to_string()));
        let swapped = format!(
            "{}.{}.{}",
            parts[0],
            URL_SAFE_NO_PAD.encode(other_tenant.to_string()),
            parts[2]
        );
        // Another key claiming this signer's kid.
        let forged = TestSigner::new().sign_with_kid(&signer.kid(), &claims());
        // A signature of the wrong length.
        let short = format!("{}.{}.{}", parts[0], parts[1], URL_SAFE_NO_PAD.encode([1_u8; 63]));
        for token in [&swapped, &forged, &short] {
            let err = verify_at(&verifier, token, NOW).unwrap_err();
            assert!(matches!(err, AssertionError::BadSignature), "{err:?}");
        }
    }

    #[test]
    fn unknown_kid_is_401() {
        let (_, verifier) = setup();
        let stranger = TestSigner::new();
        let err = verify_at(&verifier, &stranger.sign_claims(&claims()), NOW).unwrap_err();
        assert!(matches!(err, AssertionError::UnknownKey), "{err:?}");
    }

    #[test]
    fn rotated_key_is_accepted_while_listed() {
        let (old, new) = (TestSigner::new(), TestSigner::new());
        let both = AssertionKeys::from_pems([old.public_key_pem(), new.public_key_pem()]).unwrap();
        assert_eq!(both.kids(), vec![old.kid(), new.kid()]);
        let verifier = Verifier::new(both, AUD);
        verify_at(&verifier, &old.sign_claims(&claims()), NOW).unwrap();
        verify_at(&verifier, &new.sign_claims(&claims()), NOW).unwrap();

        let rotated = Verifier::new(AssertionKeys::from_pems([new.public_key_pem()]).unwrap(), AUD);
        verify_at(&rotated, &new.sign_claims(&claims()), NOW).unwrap();
        let err = verify_at(&rotated, &old.sign_claims(&claims()), NOW).unwrap_err();
        assert!(matches!(err, AssertionError::UnknownKey), "{err:?}");
    }

    #[test]
    fn method_mismatch_is_401() {
        let (signer, verifier) = setup();
        for htm in [json!("POST"), json!("get")] {
            let token = signer.sign_claims(&with(claims(), "htm", htm));
            let err = verify_at(&verifier, &token, NOW).unwrap_err();
            assert!(matches!(err, AssertionError::MethodMismatch), "{err:?}");
        }
        let token = signer.sign_claims(&without(claims(), "htm"));
        let err = verify_at(&verifier, &token, NOW).unwrap_err();
        assert!(matches!(err, AssertionError::MethodMismatch), "{err:?}");
    }

    #[test]
    fn target_mismatch_is_401() {
        let (signer, verifier) = setup();
        for htu in [
            "/acme/api/accounts",
            "/acme/api/accounts?page[size]=10",
            "/other/api/accounts?page%5Bsize%5D=10",
            "https://acme.example/acme/api/accounts?page%5Bsize%5D=10",
        ] {
            let token = signer.sign_claims(&with(claims(), "htu", json!(htu)));
            let err = verify_at(&verifier, &token, NOW).unwrap_err();
            assert!(matches!(err, AssertionError::TargetMismatch), "{htu}: {err:?}");
        }
        let token = signer.sign_claims(&without(claims(), "htu"));
        let err = verify_at(&verifier, &token, NOW).unwrap_err();
        assert!(matches!(err, AssertionError::TargetMismatch), "{err:?}");
    }

    #[test]
    fn sub_without_amr_is_401() {
        let (signer, verifier) = setup();
        for claims in [
            without(claims(), "amr"),
            without(claims(), "sub"),
            with(claims(), "amr", json!("password")),
            with(claims(), "sub", json!("not-a-uuid")),
            with(claims(), "tid", json!("acme")),
            without(claims(), "tid"),
        ] {
            let token = signer.sign_claims(&claims);
            let err = verify_at(&verifier, &token, NOW).unwrap_err();
            assert!(matches!(err, AssertionError::Malformed(_)), "{claims}: {err:?}");
        }
    }

    #[test]
    fn errors_never_print_the_token() {
        let (signer, verifier) = setup();
        let token = signer.sign_claims(&with(claims(), "iss", json!("kn-core")));
        let err = verify_at(&verifier, &token, NOW).unwrap_err();
        for part in token.split('.') {
            assert!(!format!("{err} {err:?}").contains(part));
        }
    }

    #[test]
    fn thumbprint_matches_rfc7638() {
        // The P-256 key of RFC 7517 Appendix A.1; the thumbprint was computed independently
        // (Python hashlib over the RFC 7638 member string).
        let x = URL_SAFE_NO_PAD
            .decode("MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4")
            .unwrap();
        let y = URL_SAFE_NO_PAD
            .decode("4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM")
            .unwrap();
        let sec1 = [&[0x04_u8][..], &x, &y].concat();
        let key = p256::PublicKey::from_sec1_bytes(&sec1).unwrap();
        assert_eq!(thumbprint(&key), "cn-I_WNMClehiVp51i_0VpOENW1upEerA8sEam5hn-s");

        let signer = TestSigner::new();
        let keys = AssertionKeys::from_pems([signer.public_key_pem()]).unwrap();
        assert_eq!(keys.kids(), vec![signer.kid()]);
    }

    #[test]
    fn from_pems_refuses_what_is_not_a_p256_public_key() {
        let err = AssertionKeys::from_pems(Vec::<String>::new()).unwrap_err();
        assert!(matches!(err, AssertionError::BadKey(_)), "{err:?}");

        let good = TestSigner::new().public_key_pem();
        let private = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
        for bad in ["not a key", private] {
            let err = AssertionKeys::from_pems([good.as_str(), bad]).unwrap_err();
            assert_eq!(
                err.to_string(),
                "bad assertion key: key 2 is not a P-256 public key (SPKI PUBLIC KEY PEM)"
            );
        }
    }

    #[test]
    fn a_key_listed_twice_is_kept_once() {
        let signer = TestSigner::new();
        let pem = signer.public_key_pem();
        let keys = AssertionKeys::from_pems([pem.as_str(), pem.as_str()]).unwrap();
        assert_eq!(keys.kids(), vec![signer.kid()]);
    }
}
