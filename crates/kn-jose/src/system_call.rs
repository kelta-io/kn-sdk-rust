//! The system call (kn-dev spec p4/07 C9, C25; kn-protocol
//! `schemas/modules/system-call.v1.schema.json`): the JWT a system module signs for one
//! `POST /internal/port-calls` and sends as `Kn-System-Call`.
//!
//! `KN_INTERNAL_TOKEN` only opens core's internal listener: the caller and the tenant come from
//! this assertion, never from the body. It is RS256, signed with a key of kn-identity's
//! access-token ring, which core already trusts (`GET /internal/jwks`).
//!
//! - kn-identity signs: [`SystemCallKey`] (its ring's RSA private key and `kid`, the private half
//!   only from a [`Secret`]), [`SystemCallClaims::bind`] and [`SystemCallClaims::sign`], or
//!   [`sign`] with a fresh `jti`.
//! - core verifies: [`SystemCallVerifier`] runs S1–S9 of kn-protocol's
//!   `system-call-vectors.json` in order, before the body is parsed. [`SystemCallVerifier::admit`]
//!   runs S1 and S2 (so `alg` is checked before any key lookup) and names the `kid`;
//!   [`SystemCallVerifier::finish`] runs S4–S9 with the key the caller looked up (S3);
//!   [`SystemCallVerifier::verify_with`] does all of it against a fixed [`RsaKeySet`]. Every
//!   failure is `401` with no body.

use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256, RsaKeyPair, RsaPublicKeyComponents};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use kn_config::Secret;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::call::is_module_id;
use crate::jwk::MAX_JWKS_BYTES;
use crate::jws::{DecodeError, Decoded, HeaderError, KeyError, check_header_alg, decode};
use crate::verify::{Admitted, Refused, ReplayGuard};
use crate::{b64url, same_bytes, sha256_b64url};

/// The request header that carries the call.
pub const HEADER: &str = "Kn-System-Call";

/// The assertion's `typ` (RFC 8725 §3.11), compared case-insensitively. It keeps a system call
/// apart from an access token (`at+jwt`) of the same ring.
pub const SYSTEM_CALL_TYP: &str = "kn-system-call+jwt";

/// The identity ring's algorithm, the only one admitted.
pub const RS256: &str = "RS256";

/// `aud`: a fixed name for the one route a system call is for, not an address (core knows no
/// address of its own in either topology).
pub const AUDIENCE: &str = "kn-internal://kn-core/internal/port-calls";

/// The longest `exp − iat` core admits (S7).
pub const MAX_LIFETIME_SECONDS: i64 = 60;

/// The clock skew core allows (S7), and the largest a verifier may be configured with.
pub const MAX_SKEW_SECONDS: i64 = 30;

/// The lifetime [`sign`] gives a call.
pub const DEFAULT_LIFETIME_SECONDS: i64 = 30;

/// The largest assertion core reads (S1: 8 KiB).
pub const MAX_ASSERTION_BYTES: usize = 8 * 1024;

/// The smallest RSA modulus a key set keeps, in bits.
pub const MIN_RSA_BITS: usize = 2048;

/// A key of kn-identity's access-token ring, to sign system calls. The private half is read
/// only from a [`Secret`] DER document and never printed: `Debug` shows the `kid`.
pub struct SystemCallKey {
    pair: RsaKeyPair,
    kid: String,
}

impl std::fmt::Debug for SystemCallKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemCallKey")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl SystemCallKey {
    /// The key of a PKCS#1 `RSAPrivateKey` DER document (kn-identity's `SigningKeys::private_der`),
    /// named `kid` as the ring's JWKS names it. A modulus under [`MIN_RSA_BITS`] is refused.
    pub fn from_pkcs1_der(der: &Secret<Vec<u8>>, kid: impl Into<String>) -> Result<Self, KeyError> {
        let pair = RsaKeyPair::from_der(der.expose()).map_err(|_| KeyError::NotAKey)?;
        Self::of(pair, kid.into())
    }

    /// The key of a PKCS#8 document, named `kid`.
    pub fn from_pkcs8(der: &Secret<Vec<u8>>, kid: impl Into<String>) -> Result<Self, KeyError> {
        let pair = RsaKeyPair::from_pkcs8(der.expose()).map_err(|_| KeyError::NotAKey)?;
        Self::of(pair, kid.into())
    }

    fn of(pair: RsaKeyPair, kid: String) -> Result<Self, KeyError> {
        if pair.public_modulus_len() * 8 < MIN_RSA_BITS || kid.is_empty() {
            return Err(KeyError::NotAKey);
        }
        Ok(Self { pair, kid })
    }

    /// The `kid`.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The RS256 (PKCS#1 v1.5, deterministic) signature of `message`.
    pub fn sign_bytes(&self, message: &[u8]) -> Result<Vec<u8>, KeyError> {
        let mut signature = vec![0_u8; self.pair.public_modulus_len()];
        self.pair
            .sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), message, &mut signature)
            .map_err(|_| KeyError::Sign)?;
        Ok(signature)
    }
}

/// The claims of one system call, members in the contract's order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemCallClaims {
    /// kn-identity's issuer base (`KELTA_AUTH_ISSUER_URI`), never a tenant issuer.
    pub iss: String,
    /// [`AUDIENCE`].
    pub aud: String,
    /// The calling system module's id.
    pub sub: String,
    /// The tenant the call is for.
    pub tenant_id: String,
    /// [`sha256_b64url`] of the exact body bytes.
    pub body_sha256: String,
    /// A UUID, single use.
    pub jti: String,
    /// Issued at, Unix seconds.
    pub iat: i64,
    /// At most [`MAX_LIFETIME_SECONDS`] after `iat`.
    pub exp: i64,
}

/// Why a system call cannot be signed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SignError {
    /// The lifetime is not 1 to [`MAX_LIFETIME_SECONDS`] seconds.
    #[error("the lifetime is not 1 to {MAX_LIFETIME_SECONDS} s")]
    Lifetime,
    /// `sub` is not a module id, `tenant_id` or `jti` not a UUID.
    #[error("the subject, tenant or jti is malformed")]
    Claims,
    /// The key could not sign.
    #[error(transparent)]
    Key(#[from] KeyError),
}

impl SystemCallClaims {
    /// The claims for one call from `module_id` in `tenant_id` binding `body` (the exact bytes
    /// sent), issued at `iat` for `lifetime_seconds` (1 to 60), with `jti` (a UUID).
    pub fn bind(
        issuer: &str,
        module_id: &str,
        tenant_id: &str,
        body: &[u8],
        iat: i64,
        lifetime_seconds: i64,
        jti: String,
    ) -> Result<Self, SignError> {
        if !(1..=MAX_LIFETIME_SECONDS).contains(&lifetime_seconds) {
            return Err(SignError::Lifetime);
        }
        if !is_module_id(module_id) || !is_uuid(tenant_id) || !is_uuid(&jti) {
            return Err(SignError::Claims);
        }
        Ok(Self {
            iss: issuer.to_owned(),
            aud: AUDIENCE.to_owned(),
            sub: module_id.to_owned(),
            tenant_id: tenant_id.to_owned(),
            body_sha256: sha256_b64url(body),
            jti,
            iat,
            exp: iat + lifetime_seconds,
        })
    }

    /// The compact JWS `{"alg":"RS256","kid":…,"typ":"kn-system-call+jwt"}` of these claims: the
    /// `Kn-System-Call` value.
    pub fn sign(&self, key: &SystemCallKey) -> Result<String, SignError> {
        #[derive(Serialize)]
        struct Header<'a> {
            alg: &'static str,
            kid: &'a str,
            typ: &'static str,
        }
        let header = Header {
            alg: RS256,
            kid: key.kid(),
            typ: SYSTEM_CALL_TYP,
        };
        let header = serde_json::to_vec(&header).map_err(|_| KeyError::Claims)?;
        let claims = serde_json::to_vec(self).map_err(|_| KeyError::Claims)?;
        let input = format!("{}.{}", b64url(header), b64url(claims));
        let signature = key.sign_bytes(input.as_bytes())?;
        Ok(format!("{input}.{}", b64url(signature)))
    }
}

/// A new random UUIDv4, for `jti`.
pub fn random_jti() -> Result<String, KeyError> {
    let mut bytes = [0_u8; 16];
    SystemRandom::new().fill(&mut bytes).map_err(|_| KeyError::Generate)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

/// The `Kn-System-Call` value for one call from `module_id` in `tenant_id` carrying `body`,
/// issued at `now` for [`DEFAULT_LIFETIME_SECONDS`] with a fresh [`random_jti`]. Sign a new one
/// for each request, a retry included.
pub fn sign(
    key: &SystemCallKey,
    issuer: &str,
    module_id: &str,
    tenant_id: &str,
    body: &[u8],
    now: i64,
) -> Result<String, SignError> {
    SystemCallClaims::bind(
        issuer,
        module_id,
        tenant_id,
        body,
        now,
        DEFAULT_LIFETIME_SECONDS,
        random_jti()?,
    )?
    .sign(key)
}

/// `true` for a UUID in its hyphenated text form (any version, either case).
pub fn is_uuid(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// An RSA public key of the identity JWKS and its `kid`.
#[derive(Clone, PartialEq, Eq)]
pub struct RsaPublicKey {
    n: Vec<u8>,
    e: Vec<u8>,
    kid: String,
}

impl std::fmt::Debug for RsaPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RsaPublicKey").field("kid", &self.kid).finish()
    }
}

impl RsaPublicKey {
    /// A usable key of a JWK set: `kty` `RSA`, `use` `sig` or absent, `alg` `RS256` or absent, a
    /// non-empty `kid`, `n` of at least [`MIN_RSA_BITS`] and `e`. Anything else is `None`, and the
    /// set ignores it. Private members are never read.
    pub fn from_jwk(jwk: &Value) -> Option<Self> {
        let field = |name: &str| jwk.get(name).and_then(Value::as_str);
        if field("kty") != Some("RSA") {
            return None;
        }
        if jwk.get("use").is_some() && field("use") != Some("sig") {
            return None;
        }
        if jwk.get("alg").is_some() && field("alg") != Some(RS256) {
            return None;
        }
        let kid = field("kid").filter(|kid| !kid.is_empty())?;
        let n = URL_SAFE_NO_PAD.decode(field("n")?).ok()?;
        let e = URL_SAFE_NO_PAD.decode(field("e")?).ok()?;
        let significant = n
            .iter()
            .position(|b| *b != 0)
            .map_or(0, |first| (n.len() - first) * 8 - n[first].leading_zeros() as usize);
        if significant < MIN_RSA_BITS || e.is_empty() {
            return None;
        }
        Some(Self {
            n,
            e,
            kid: kid.to_owned(),
        })
    }

    /// The `kid`.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// `true` when `signature` is this key's RS256 signature of `message`.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        RsaPublicKeyComponents { n: &self.n, e: &self.e }
            .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
            .is_ok()
    }
}

/// The usable RSA keys of one JWK set (the identity JWKS), in the set's order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RsaKeySet {
    keys: Vec<RsaPublicKey>,
}

/// Why a JWK set was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RsaKeySetError {
    /// The body is over 64 KiB.
    #[error("the key set is over {MAX_JWKS_BYTES} bytes")]
    TooLarge,
    /// The body is not `{"keys": [...]}`.
    #[error("the body is not a key set")]
    NotAKeySet,
    /// No key of the set is usable.
    #[error("the key set has no usable key")]
    NoUsableKey,
}

impl RsaKeySet {
    /// A set of `keys`, in that order.
    pub fn new(keys: Vec<RsaPublicKey>) -> Self {
        Self { keys }
    }

    /// The usable keys of a JWK set body of at most 64 KiB; a set with none is refused.
    pub fn parse(body: &[u8]) -> Result<Self, RsaKeySetError> {
        if body.len() > MAX_JWKS_BYTES {
            return Err(RsaKeySetError::TooLarge);
        }
        let value: Value = serde_json::from_slice(body).map_err(|_| RsaKeySetError::NotAKeySet)?;
        Self::from_value(&value)
    }

    /// The usable keys of a parsed JWK set.
    pub fn from_value(body: &Value) -> Result<Self, RsaKeySetError> {
        let keys = body
            .get("keys")
            .and_then(Value::as_array)
            .ok_or(RsaKeySetError::NotAKeySet)?;
        let keys: Vec<RsaPublicKey> = keys.iter().filter_map(RsaPublicKey::from_jwk).collect();
        if keys.is_empty() {
            return Err(RsaKeySetError::NoUsableKey);
        }
        Ok(Self { keys })
    }

    /// The first key named `kid`.
    pub fn get(&self, kid: &str) -> Option<&RsaPublicKey> {
        self.keys.iter().find(|key| key.kid == kid)
    }

    /// The keys, in order.
    pub fn keys(&self) -> &[RsaPublicKey] {
        &self.keys
    }
}

/// One of the checks S1–S9, in the order core runs them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SystemCheck {
    /// `Kn-System-Call` is a compact JWS of at most 8 KiB.
    S1,
    /// The header: `typ` (case-insensitive), `alg` `RS256`, no `crit`, a `kid`.
    S2,
    /// The key is in the identity JWKS.
    S3,
    /// The signature.
    S4,
    /// `iss`.
    S5,
    /// `aud`.
    S6,
    /// `iat`, `exp` and the lifetime.
    S7,
    /// `body_sha256` over the exact body bytes.
    S8,
    /// `sub` a module id, `tenant_id` a UUID, `jti` a UUID not seen.
    S9,
}

impl SystemCheck {
    /// `S1` … `S9`.
    pub fn name(self) -> &'static str {
        match self {
            Self::S1 => "S1",
            Self::S2 => "S2",
            Self::S3 => "S3",
            Self::S4 => "S4",
            Self::S5 => "S5",
            Self::S6 => "S6",
            Self::S7 => "S7",
            Self::S8 => "S8",
            Self::S9 => "S9",
        }
    }
}

/// A refused system call: the first check that failed and why, for core's log (never a claim
/// value). The answer is `401` with no body.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{} failed: {reason}", check.name())]
pub struct SystemCallRefusal {
    /// The check.
    pub check: SystemCheck,
    /// A short reason.
    pub reason: &'static str,
}

impl SystemCallRefusal {
    /// The HTTP status: `401`.
    pub fn status(&self) -> u16 {
        401
    }
}

/// Why a system call was not admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SystemCallError {
    /// `401`.
    #[error(transparent)]
    Refused(#[from] SystemCallRefusal),
    /// `503`: the replay guard is full (kn-dev spec p4/10 C10), so the caller retries.
    #[error("the replay guard is full")]
    Unavailable,
}

impl SystemCallError {
    /// The HTTP status: `401` or `503`.
    pub fn status(&self) -> u16 {
        match self {
            Self::Refused(refusal) => refusal.status(),
            Self::Unavailable => 503,
        }
    }
}

fn refuse(check: SystemCheck, reason: &'static str) -> SystemCallRefusal {
    SystemCallRefusal { check, reason }
}

/// A call past S1 and S2: its `kid` is the key to look up (S3).
#[derive(Clone, Debug)]
pub struct AdmittedSystemCall {
    decoded: Decoded,
    kid: String,
}

impl AdmittedSystemCall {
    /// The `kid` the header names.
    pub fn kid(&self) -> &str {
        &self.kid
    }
}

/// A verified system call: who calls, and for which tenant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSystemCall {
    /// The calling system module's id (`sub`). Core still checks it is a `system`-tier module
    /// whose manifest requires the port (`403 PORT_NOT_DECLARED`).
    pub sub: String,
    /// The tenant (`tenant_id`). Core still checks it is `ACTIVE` (`404 TENANT_NOT_FOUND`).
    pub tenant_id: String,
    /// `jti`.
    pub jti: String,
    /// The verifying key's `kid`.
    pub kid: String,
}

/// Why a verifier cannot be configured.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SystemCallConfigError {
    /// The skew is negative or over 30 s.
    #[error("the skew is not 0 to {MAX_SKEW_SECONDS} s")]
    Skew,
}

/// Core's verifier of system calls: the identity issuer it trusts.
#[derive(Clone, Debug)]
pub struct SystemCallVerifier {
    issuer: String,
    skew: i64,
}

impl SystemCallVerifier {
    /// A verifier trusting `issuer` (kn-identity's issuer base, exactly), allowing `skew_seconds`
    /// (at most 30).
    pub fn new(issuer: impl Into<String>, skew_seconds: i64) -> Result<Self, SystemCallConfigError> {
        if !(0..=MAX_SKEW_SECONDS).contains(&skew_seconds) {
            return Err(SystemCallConfigError::Skew);
        }
        Ok(Self {
            issuer: issuer.into(),
            skew: skew_seconds,
        })
    }

    /// S1 and S2 on the `Kn-System-Call` value: everything before a key is looked up.
    pub fn admit(&self, system_call: Option<&str>) -> Result<AdmittedSystemCall, SystemCallRefusal> {
        let token = system_call
            .filter(|token| !token.is_empty())
            .ok_or(refuse(SystemCheck::S1, "no system call"))?;
        let decoded = decode(token, MAX_ASSERTION_BYTES).map_err(|error| match error {
            DecodeError::TooLarge => refuse(SystemCheck::S1, "over 8 KiB"),
            DecodeError::Malformed => refuse(SystemCheck::S1, "not a compact JWS"),
        })?;
        let kid = check_header_alg(&decoded.header, SYSTEM_CALL_TYP, RS256)
            .map_err(|error| {
                refuse(
                    SystemCheck::S2,
                    match error {
                        HeaderError::Typ => "typ",
                        HeaderError::Alg => "alg",
                        HeaderError::Crit => "crit",
                        HeaderError::Kid => "kid missing",
                    },
                )
            })?
            .to_owned();
        Ok(AdmittedSystemCall { decoded, kid })
    }

    /// S4–S9 with `key`, the identity JWKS's key for [`AdmittedSystemCall::kid`] (S3 is the
    /// caller's lookup: an unknown `kid` is `S3`, [`Self::unknown_kid`]), on the exact `body`
    /// bytes, at `now` (Unix seconds). An admitted `jti` is kept until `exp` plus skew.
    pub async fn finish(
        &self,
        admitted: AdmittedSystemCall,
        key: &RsaPublicKey,
        body: &[u8],
        now: i64,
        replay: &dyn ReplayGuard,
    ) -> Result<VerifiedSystemCall, SystemCallError> {
        let AdmittedSystemCall { decoded, kid } = admitted;
        if !key.verify(decoded.signing_input(), decoded.signature()) {
            return Err(SystemCallError::Refused(refuse(SystemCheck::S4, "signature")));
        }
        let claims: &Map<String, Value> = &decoded.claims;
        let text = |name: &str| claims.get(name).and_then(Value::as_str);
        if text("iss") != Some(self.issuer.as_str()) {
            return Err(SystemCallError::Refused(refuse(SystemCheck::S5, "iss")));
        }
        if text("aud") != Some(AUDIENCE) {
            return Err(SystemCallError::Refused(refuse(SystemCheck::S6, "aud")));
        }
        let (Some(iat), Some(exp)) = (
            claims.get("iat").and_then(Value::as_i64),
            claims.get("exp").and_then(Value::as_i64),
        ) else {
            return Err(SystemCallError::Refused(refuse(SystemCheck::S7, "iat or exp")));
        };
        if iat > now + self.skew {
            return Err(SystemCallError::Refused(refuse(SystemCheck::S7, "iat in the future")));
        }
        if exp <= now - self.skew {
            return Err(SystemCallError::Refused(refuse(SystemCheck::S7, "expired")));
        }
        if exp - iat > MAX_LIFETIME_SECONDS {
            return Err(SystemCallError::Refused(refuse(SystemCheck::S7, "lifetime")));
        }
        let digest = sha256_b64url(body);
        if !same_bytes(digest.as_bytes(), text("body_sha256").unwrap_or("").as_bytes()) {
            return Err(SystemCallError::Refused(refuse(SystemCheck::S8, "body_sha256")));
        }
        let sub = text("sub")
            .filter(|sub| is_module_id(sub))
            .ok_or(refuse(SystemCheck::S9, "sub is not a module id"))?;
        let tenant_id = text("tenant_id")
            .filter(|tenant| is_uuid(tenant))
            .ok_or(refuse(SystemCheck::S9, "tenant_id"))?;
        let jti = text("jti")
            .filter(|jti| is_uuid(jti))
            .ok_or(refuse(SystemCheck::S9, "jti"))?;
        match replay.admit(jti, exp + self.skew, now).await {
            Ok(Admitted) => {}
            Err(Refused::Seen) => return Err(refuse(SystemCheck::S9, "jti replayed").into()),
            Err(Refused::Full) => return Err(SystemCallError::Unavailable),
        }
        Ok(VerifiedSystemCall {
            sub: sub.to_owned(),
            tenant_id: tenant_id.to_owned(),
            jti: jti.to_owned(),
            kid,
        })
    }

    /// The refusal for a `kid` the identity JWKS does not list (S3).
    pub fn unknown_kid() -> SystemCallRefusal {
        refuse(SystemCheck::S3, "unknown kid")
    }

    /// S1–S9 against a fixed key set.
    pub async fn verify_with(
        &self,
        system_call: Option<&str>,
        body: &[u8],
        keys: &RsaKeySet,
        now: i64,
        replay: &dyn ReplayGuard,
    ) -> Result<VerifiedSystemCall, SystemCallError> {
        let admitted = self.admit(system_call)?;
        let key = keys.get(admitted.kid()).cloned().ok_or_else(Self::unknown_kid)?;
        self.finish(admitted, &key, body, now, replay).await
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use base64::engine::general_purpose::STANDARD;

    use super::*;
    use crate::verify::{Admitted, MemoryReplayGuard};

    /// kn-protocol `schemas/modules/system-call-vectors.json`, vendored (9083502: kn-dev spec
    /// p4/07 C9).
    fn vectors() -> Value {
        serde_json::from_str(include_str!("../tests/fixtures/system-call-vectors.json")).unwrap()
    }

    fn verifier(vectors: &Value) -> SystemCallVerifier {
        SystemCallVerifier::new(vectors["issuer"].as_str().unwrap(), vectors["skew"].as_i64().unwrap()).unwrap()
    }

    async fn guard(vector: &Value) -> MemoryReplayGuard {
        let guard = MemoryReplayGuard::default();
        for jti in vector["seen"].as_array().unwrap() {
            assert_eq!(guard.admit(jti.as_str().unwrap(), i64::MAX, 0).await, Ok(Admitted));
        }
        guard
    }

    fn header(vector: &Value) -> Option<&str> {
        vector["request"]["headers"]["kn-system-call"].as_str()
    }

    fn body(vector: &Value) -> Vec<u8> {
        STANDARD.decode(vector["request"]["body"].as_str().unwrap()).unwrap()
    }

    fn named<'a>(vectors: &'a Value, name: &str) -> &'a Value {
        vectors["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == name)
            .unwrap_or_else(|| panic!("no vector {name}"))
    }

    /// DER of one definite-length TLV.
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else {
            let bytes: Vec<u8> = len.to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
            out.push(0x80 | bytes.len() as u8);
            out.extend(bytes);
        }
        out.extend_from_slice(content);
        out
    }

    /// The vectors' TEST-ONLY private JWK as a PKCS#1 `RSAPrivateKey` (kn-identity's form).
    fn vector_key(vectors: &Value) -> SystemCallKey {
        let mut content = tlv(0x02, &[0]);
        for name in ["n", "e", "d", "p", "q", "dp", "dq", "qi"] {
            let mut int = URL_SAFE_NO_PAD.decode(vectors["key"][name].as_str().unwrap()).unwrap();
            if int[0] & 0x80 != 0 {
                int.insert(0, 0);
            }
            content.extend(tlv(0x02, &int));
        }
        let der = Secret::new(tlv(0x30, &content));
        let kid = vectors["jwks"]["keys"][0]["kid"].as_str().unwrap();
        SystemCallKey::from_pkcs1_der(&der, kid).unwrap()
    }

    #[tokio::test]
    async fn system_call_vectors() {
        let vectors = vectors();
        assert_eq!(vectors["audience"], AUDIENCE);
        let verifier = verifier(&vectors);
        let keys = RsaKeySet::from_value(&vectors["jwks"]).unwrap();
        let mut failing = std::collections::HashSet::new();
        for vector in vectors["vectors"].as_array().unwrap() {
            let name = vector["name"].as_str().unwrap();
            let replay = guard(vector).await;
            let verdict = verifier
                .verify_with(
                    header(vector),
                    &body(vector),
                    &keys,
                    vector["now"].as_i64().unwrap(),
                    &replay,
                )
                .await;
            let expect = &vector["expect"];
            if expect["ok"].as_bool().unwrap() {
                let call = verdict.unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(call.sub, expect["sub"].as_str().unwrap(), "{name}");
                assert_eq!(call.tenant_id, expect["tenantId"].as_str().unwrap(), "{name}");
            } else {
                let check = expect["check"].as_str().unwrap();
                let refusal = match verdict {
                    Err(SystemCallError::Refused(refusal)) => refusal,
                    other => panic!("{name}: expected {check}, got {other:?}"),
                };
                assert_eq!(refusal.check.name(), check, "{name}: {refusal}");
                assert_eq!(refusal.status(), 401);
                failing.insert(check.to_owned());
            }
        }
        for n in 1..=9 {
            assert!(failing.contains(&format!("S{n}")), "no failing vector for S{n}");
        }
    }

    #[test]
    fn alg_is_checked_before_the_kid_is_looked_up() {
        let vectors = vectors();
        let verifier = verifier(&vectors);
        for name in ["alg-none", "alg-es256", "typ-access-token", "typ-module-call"] {
            let refusal = verifier.admit(header(named(&vectors, name))).unwrap_err();
            assert_eq!(refusal.check, SystemCheck::S2, "{name}");
        }
        let admitted = verifier.admit(header(named(&vectors, "valid"))).unwrap();
        assert_eq!(admitted.kid(), vectors["jwks"]["keys"][0]["kid"].as_str().unwrap());
    }

    #[test]
    fn the_builder_signs_what_the_vectors_hold() {
        // RS256 is deterministic: the same key, claims and order give the vector's bytes.
        let vectors = vectors();
        let key = vector_key(&vectors);
        let valid = named(&vectors, "valid");
        let token = header(valid).unwrap();
        let decoded = decode(token, MAX_ASSERTION_BYTES).unwrap();
        let signed: SystemCallClaims = serde_json::from_value(Value::Object(decoded.claims.clone())).unwrap();
        let bound = SystemCallClaims::bind(
            vectors["issuer"].as_str().unwrap(),
            "kn-identity",
            &signed.tenant_id,
            &body(valid),
            signed.iat,
            signed.exp - signed.iat,
            signed.jti.clone(),
        )
        .unwrap();
        assert_eq!(bound, signed);
        assert_eq!(bound.sign(&key).unwrap(), token);
        assert!(format!("{key:?}").contains(key.kid()));
        assert!(!format!("{key:?}").contains(vectors["key"]["d"].as_str().unwrap()));
    }

    #[tokio::test]
    async fn a_signed_call_verifies_once() {
        let vectors = vectors();
        let key = vector_key(&vectors);
        let keys = RsaKeySet::from_value(&vectors["jwks"]).unwrap();
        let verifier = verifier(&vectors);
        let issuer = vectors["issuer"].as_str().unwrap();
        let tenant = "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0701";
        let body = br#"{"port":"kn-notify.send","op":"send","input":{}}"#;
        let token = sign(&key, issuer, "kn-identity", tenant, body, 1_000).unwrap();
        let guard = MemoryReplayGuard::default();
        let call = verifier
            .verify_with(Some(&token), body, &keys, 1_010, &guard)
            .await
            .unwrap();
        assert_eq!((call.sub.as_str(), call.tenant_id.as_str()), ("kn-identity", tenant));
        assert!(is_uuid(&call.jti));
        assert_eq!(&call.jti[14..15], "4");
        let replayed = verifier
            .verify_with(Some(&token), body, &keys, 1_011, &guard)
            .await
            .unwrap_err();
        assert_eq!(
            replayed,
            SystemCallError::Refused(refuse(SystemCheck::S9, "jti replayed"))
        );
        // Each call gets its own jti.
        let again = sign(&key, issuer, "kn-identity", tenant, body, 1_000).unwrap();
        assert_ne!(again, token);
        assert!(
            verifier
                .verify_with(Some(&again), body, &keys, 1_010, &guard)
                .await
                .is_ok()
        );
        // The body binds the exact bytes.
        let other = sign(&key, issuer, "kn-identity", tenant, body, 1_000).unwrap();
        let refusal = verifier
            .verify_with(Some(&other), b"{}", &keys, 1_010, &MemoryReplayGuard::default())
            .await
            .unwrap_err();
        assert!(
            matches!(refusal, SystemCallError::Refused(refusal) if refusal.check == SystemCheck::S8),
            "{refusal:?}"
        );
    }

    #[test]
    fn the_builder_refuses_what_core_would() {
        let jti = || "6a1d3c2b-4e5f-4a7b-8c9d-0e1f2a3b4c5d".to_owned();
        let tenant = "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0701";
        let bind = |sub: &str, tenant: &str, lifetime: i64, jti: String| {
            SystemCallClaims::bind("https://auth.example.com", sub, tenant, b"", 0, lifetime, jti)
        };
        assert!(bind("kn-identity", tenant, 60, jti()).is_ok());
        assert_eq!(bind("kn-identity", tenant, 61, jti()), Err(SignError::Lifetime));
        assert_eq!(bind("kn-identity", tenant, 0, jti()), Err(SignError::Lifetime));
        assert_eq!(bind("KN", tenant, 30, jti()), Err(SignError::Claims));
        assert_eq!(bind("kn-identity", "acme", 30, jti()), Err(SignError::Claims));
        assert_eq!(bind("kn-identity", tenant, 30, "1".to_owned()), Err(SignError::Claims));
        let claims = bind("kn-identity", tenant, 30, jti()).unwrap();
        assert_eq!(claims.aud, AUDIENCE);
        assert_eq!(claims.exp, 30);
        assert_eq!(claims.body_sha256, sha256_b64url(b""));
    }

    #[test]
    fn a_key_set_keeps_only_usable_rsa_keys() {
        let vectors = vectors();
        let good = vectors["jwks"]["keys"][0].clone();
        let with = |name: &str, value: Value| {
            let mut key = good.clone();
            key[name] = value;
            key
        };
        assert!(RsaPublicKey::from_jwk(&good).is_some());
        for bad in [
            with("kty", "EC".into()),
            with("use", "enc".into()),
            with("alg", "ES256".into()),
            with("kid", "".into()),
            with("n", "AQAB".into()),
        ] {
            assert!(RsaPublicKey::from_jwk(&bad).is_none(), "{bad}");
        }
        let set = serde_json::json!({"keys": [with("kty", "EC".into()), good]});
        assert_eq!(RsaKeySet::from_value(&set).unwrap().keys().len(), 1);
        assert_eq!(
            RsaKeySet::from_value(&serde_json::json!({"keys": []})).unwrap_err(),
            RsaKeySetError::NoUsableKey
        );
        assert_eq!(
            RsaKeySet::parse(&vec![b' '; MAX_JWKS_BYTES + 1]).unwrap_err(),
            RsaKeySetError::TooLarge
        );
        assert_eq!(
            SystemCallVerifier::new("i", 31).unwrap_err(),
            SystemCallConfigError::Skew
        );
    }
}
