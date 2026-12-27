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

/// The request header of an edge call (kn-dev spec p9/10 R18): kn-edge's per-call proof on core's
/// `GET /internal/custom-hosts/{host}/certificate`, beside `KN_INTERNAL_TOKEN`.
pub const EDGE_CALL_HEADER: &str = "kn-system-call";

/// The JOSE `typ` of an edge call: never accepted as an assertion's, and an assertion is never
/// accepted as an edge call.
pub const EDGE_CALL_TYP: &str = "kn-edge-call+jwt";

/// The one `aud` of an edge call.
pub const EDGE_CALL_AUDIENCE: &str = "kn-internal://kn-core/internal/custom-hosts/certificate";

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
    /// A delegated token (kn-dev spec p5/01 C14): kn-identity's access token with `auth_method`
    /// `delegated`, minted for a caller and an install's service principal, which the assertion
    /// names in `act`. Every rule that limits `pat` limits it too.
    Delegated,
    /// A user's token issued to a connected app by the code flow (kn-dev spec p5/08 C17):
    /// kn-identity's access token with `auth_method` `app`. A person acts, but through an app,
    /// so every rule that limits `pat` limits it too.
    App,
    /// A staff impersonation token (kn-dev spec p10/14 R41, R45): kn-identity's access token with
    /// `auth_method` `impersonation`, minted for a staff user acting as another user of the
    /// tenant; the assertion names the staff user in `act` and, for a read-only token, `ro`.
    /// Every rule that limits `pat` limits it too (`amr != Oidc`).
    Impersonation,
}

impl Amr {
    /// The claim value: `oidc`, `pat`, `service`, `delegated` or `app`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oidc => "oidc",
            Self::Pat => "pat",
            Self::Service => "service",
            Self::Delegated => "delegated",
            Self::App => "app",
            Self::Impersonation => "impersonation",
        }
    }

    /// The method a claim value names.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "oidc" => Some(Self::Oidc),
            "pat" => Some(Self::Pat),
            "service" => Some(Self::Service),
            "delegated" => Some(Self::Delegated),
            "app" => Some(Self::App),
            "impersonation" => Some(Self::Impersonation),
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
    /// `nid` and `aid` (kn-dev spec p9/02 R26, C13): the org node and the assignment the
    /// credential is bound to, present exactly when `subject` is. A service that reads the tree
    /// takes the caller's profile from this assignment, never from the token.
    pub binding: Option<Binding>,
    /// `act`: the install's service principal a delegated token acts through (kn-dev spec p5/01
    /// C14); present exactly when `amr` is `delegated`, and never `subject`.
    pub actor: Option<Uuid>,
    /// `ro` (kn-dev spec p10/14 R45, R46): true on a read-only impersonation. Present only with
    /// `amr` `impersonation`; core's write pipeline refuses every write of such a caller.
    pub read_only: bool,
    /// `iat`, Unix seconds.
    pub issued_at: i64,
    /// `exp`, Unix seconds.
    pub expires_at: i64,
    /// The credential the edge authenticated the request with: `cexp` and `cjti` for an access
    /// token (a `ws` or `sse` route, spec p2/02 E10, and an acting module route), `cexp` and
    /// `cpid` for a PAT (an acting module route, kn-dev spec p5/01 C13). `None` on every other
    /// request.
    pub credential: Option<Credential>,
    /// `rsrc`: the resource URI the edge checked a resource token's audience against (kn-dev
    /// spec p8/07 C5): present only with `amr` `app` and an access-token credential, on that
    /// resource route. Core admits such a caller as a delegation source only when it equals the
    /// route's own resource URI (C6).
    pub resource: Option<String>,
    /// `capp`: the connected app's client id an `app` caller's token was issued to, on every
    /// route the edge forwards for an `app` token (kn-dev spec p10/15 R15: core's per-app budget
    /// and the realtime handshake key on it; p6/09 C2: a bulk job records the app that created
    /// it, and each batch checks the app is still active). Present only with `amr` `app`.
    pub app: Option<String>,
    /// `cip`: the client address the edge resolved (spec p2/11 C16); `None` when it resolved
    /// none. The only address audit and admission may use: `X-Forwarded-For` is outside the
    /// signature.
    pub client_ip: Option<IpAddr>,
    /// `hnid`: the host node, on a request the edge forwarded for a custom host (kn-dev spec
    /// p9/10 R23). Core uses it only to bind a guest (R33), never a signed-in caller.
    pub host_node: Option<Uuid>,
}

/// A verified edge call (kn-dev spec p9/10 R18).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdgeCall {
    /// The call's `jti`, for the audit event `domain-certificate.key-read`.
    pub jti: String,
}

/// The org-tree binding of a signed-in request (kn-dev spec p9/02 R26, C13): the assertion's
/// `nid` (the bound node) and `aid` (the bound assignment). A re-created assignment at the same
/// node has another id, so `aid` never stands for a removed one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Binding {
    /// `nid`: the org node of the credential's assignment. The tenant's root has the tenant's id.
    pub node: Uuid,
    /// `aid`: the assignment the credential is bound to.
    pub assignment: Uuid,
}

impl Binding {
    /// Whether the binding is at the tenant's root node (whose id is the tenant's, spec p9/01 C2).
    pub fn is_root(&self, tenant: Uuid) -> bool {
        self.node == tenant
    }
}

/// The credential a request was authenticated with, as the edge saw it (spec p2/02 E10, kn-dev
/// spec p5/01 C13): a service ends a stream at its expiry and when the revocation view holds its
/// marker (`j.<jti>` or `pid.<id>`). The credential itself never reaches a service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Credential {
    /// An access token: `cexp` and `cjti`, with `amr` `oidc`.
    AccessToken {
        /// `cexp`: the access token's `exp`, Unix seconds.
        expires_at: i64,
        /// `cjti`: the access token's `jti`.
        jti: String,
    },
    /// A personal access token: `cexp` and `cpid`, with `amr` `pat`; only on an acting module
    /// route.
    Pat {
        /// `cexp`: the PAT's `expiresAt`, Unix seconds.
        expires_at: i64,
        /// `cpid`: the PAT's id.
        id: Uuid,
    },
}

impl Credential {
    /// `cexp`, Unix seconds.
    pub fn expires_at(&self) -> i64 {
        match self {
            Self::AccessToken { expires_at, .. } | Self::Pat { expires_at, .. } => *expires_at,
        }
    }

    /// The access token's `jti`; `None` for a PAT.
    pub fn jti(&self) -> Option<&str> {
        match self {
            Self::AccessToken { jti, .. } => Some(jti),
            Self::Pat { .. } => None,
        }
    }

    /// The PAT's id; `None` for an access token.
    pub fn pat_id(&self) -> Option<Uuid> {
        match self {
            Self::AccessToken { .. } => None,
            Self::Pat { id, .. } => Some(*id),
        }
    }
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

    /// Steps 1–4: the header once, a compact ES256 JWS with a listed `kid`, its signature.
    fn signed_claims(&self, headers: &HeaderMap) -> Result<Claims, AssertionError> {
        self.signed_claims_in(headers, HEADER, None)
    }

    /// [`Self::signed_claims`] of the header `name`. With `typ`, the JOSE header's `typ` must be
    /// exactly it; without, a `typ` of [`EDGE_CALL_TYP`] is refused, so the two never cross.
    fn signed_claims_in(&self, headers: &HeaderMap, name: &str, typ: Option<&str>) -> Result<Claims, AssertionError> {
        // 1. Exactly one header value.
        let mut values = headers.get_all(name).iter();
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
        match (typ, header.typ.as_deref()) {
            (Some(wanted), Some(found)) if wanted == found => {}
            (Some(_), _) => return Err(AssertionError::Malformed("typ is not an edge call")),
            (None, Some(EDGE_CALL_TYP)) => return Err(AssertionError::Malformed("an edge call is not an assertion")),
            (None, _) => {}
        }
        let kid = header
            .kid
            .filter(|kid| !kid.is_empty())
            .ok_or(AssertionError::Malformed("no kid"))?;

        // 3. A listed key.
        let key = self.get(&kid).ok_or(AssertionError::UnknownKey)?;

        // 4. The signature over `header.payload`.
        let signature = Signature::from_slice(&signature_bytes).map_err(|_| AssertionError::BadSignature)?;
        let signing_input = &token[..header_b64.len() + 1 + payload_b64.len()];
        key.verify(signing_input.as_bytes(), &signature)
            .map_err(|_| AssertionError::BadSignature)?;

        let claims: Claims = serde_json::from_slice(&payload_json)
            .map_err(|_| AssertionError::Malformed("claims are not of the expected types"))?;
        Ok(claims)
    }

    /// Whether the request carries an assertion the edge signed with a listed key, issued by the
    /// edge and inside its lifetime (steps 1–5 and 7–9; the audience, the tenant and the target
    /// are the handler's [`Verifier::verify`]). The listener asks it before a request's span
    /// starts, so only an edge-forwarded request's `traceparent` joins the edge's trace (kn-dev
    /// spec p5/17 C3).
    pub fn signed_by_edge(&self, headers: &HeaderMap, now_unix: i64) -> bool {
        let Ok(claims) = self.signed_claims(headers) else {
            return false;
        };
        let (Some(iat), Some(exp)) = (claims.iat, claims.exp) else {
            return false;
        };
        claims.iss.as_deref() == Some(ISSUER)
            && exp >= iat
            && exp.saturating_sub(iat) <= MAX_LIFETIME_SECS
            && now_unix <= exp.saturating_add(CLOCK_SKEW_SECS)
            && iat <= now_unix.saturating_add(CLOCK_SKEW_SECS)
    }
}

impl AssertionKeys {
    /// Verifies the edge call on `headers` (kn-dev spec p9/10 R18) for the request path `path`,
    /// at `now_unix`: the header [`EDGE_CALL_HEADER`] once, an ES256 JWS of `typ`
    /// [`EDGE_CALL_TYP`] signed with a listed assertion key, `iss` and `sub` `kn-edge`, `aud`
    /// [`EDGE_CALL_AUDIENCE`], `htm` `GET`, `htu` exactly `path`, a `jti`, no `tid`, and the
    /// assertion's lifetime rules.
    pub fn verify_edge_call(&self, headers: &HeaderMap, path: &str, now_unix: i64) -> Result<EdgeCall, AssertionError> {
        let claims = self.signed_claims_in(headers, EDGE_CALL_HEADER, Some(EDGE_CALL_TYP))?;
        if claims.iss.as_deref() != Some(ISSUER) || claims.sub.as_deref() != Some(ISSUER) {
            return Err(AssertionError::WrongIssuer);
        }
        match &claims.aud {
            Some(serde_json::Value::String(aud)) if aud == EDGE_CALL_AUDIENCE => {}
            _ => return Err(AssertionError::WrongAudience),
        }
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
        if claims.htm.as_deref() != Some("GET") {
            return Err(AssertionError::MethodMismatch);
        }
        if claims.htu.as_deref() != Some(path) {
            return Err(AssertionError::TargetMismatch);
        }
        if claims.tid.is_some() || claims.amr.is_some() {
            return Err(AssertionError::Malformed("an edge call names no tenant or caller"));
        }
        let jti = claims
            .jti
            .filter(|jti| !jti.is_empty() && jti.len() <= 128 && jti.bytes().all(|b| b.is_ascii_graphic()))
            .ok_or(AssertionError::Malformed("jti is required"))?;
        Ok(EdgeCall { jti })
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

    /// The keys this verifier trusts, for [`crate::Service::trust_trace_context`].
    #[must_use]
    pub fn keys(&self) -> AssertionKeys {
        AssertionKeys::clone(&self.keys)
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
        // 1.–4.
        let claims = self.keys.signed_claims(headers)?;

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
                let amr = Amr::parse(amr).ok_or(AssertionError::Malformed(
                    "amr is not oidc, pat, service, delegated, app or impersonation",
                ))?;
                (Some(sub), Some(amr))
            }
            _ => return Err(AssertionError::Malformed("sub and amr go together")),
        };
        // And `act`, exactly with `amr` `delegated` or `impersonation` (kn-dev spec p5/01 C14,
        // p10/14 R45): a UUID, not `sub`.
        let actor = match (claims.act.as_deref(), amr) {
            (None, Some(Amr::Delegated | Amr::Impersonation)) => {
                return Err(AssertionError::Malformed("amr delegated and impersonation need act"));
            }
            (None, _) => None,
            (Some(act), Some(Amr::Delegated | Amr::Impersonation)) => {
                let act = Uuid::try_parse(act).map_err(|_| AssertionError::Malformed("act is not a UUID"))?;
                if Some(act) == subject {
                    return Err(AssertionError::Malformed("act is sub"));
                }
                Some(act)
            }
            (Some(_), _) => return Err(AssertionError::Malformed("act needs amr delegated or impersonation")),
        };
        // And `ro`, only with `amr` `impersonation` (kn-dev spec p10/14 R45).
        let read_only = match claims.ro {
            None => false,
            Some(ro) if amr == Some(Amr::Impersonation) => ro,
            Some(_) => return Err(AssertionError::Malformed("ro needs amr impersonation")),
        };

        // And `nid` with `aid`, exactly with `sub` (kn-dev spec p9/02 C13): an assertion with a
        // subject and no binding comes from an edge that predates the org tree and is refused.
        let binding = match (claims.nid.as_deref(), claims.aid.as_deref(), subject) {
            (None, None, None) => None,
            (Some(nid), Some(aid), Some(_)) => {
                let node = Uuid::try_parse(nid).map_err(|_| AssertionError::Malformed("nid is not a UUID"))?;
                let assignment = Uuid::try_parse(aid).map_err(|_| AssertionError::Malformed("aid is not a UUID"))?;
                Some(Binding { node, assignment })
            }
            (_, _, Some(_)) => return Err(AssertionError::Malformed("sub needs nid and aid")),
            (_, _, None) => return Err(AssertionError::Malformed("nid and aid need sub")),
        };

        // 12. Method. 13. Path and query, exactly.
        if claims.htm.as_deref() != Some(method.as_str()) {
            return Err(AssertionError::MethodMismatch);
        }
        let target = uri.path_and_query().map_or_else(|| uri.path(), |pq| pq.as_str());
        if claims.htu.as_deref() != Some(target) {
            return Err(AssertionError::TargetMismatch);
        }

        // 14. The credential claims (spec p2/02 E10, kn-dev spec p5/01 C13, p8/07 C6, p10/15 R12):
        // `cexp` with `cjti` and amr `oidc`, or amr `app` with `rsrc` (a resource token on its
        // route) or with `rk` `ws` (a first-party app's token on a `ws` route), or `cexp` with
        // `cpid` and amr `pat`; `rsrc` needs amr `app` and `cjti`; `rk` is `ws`, needs amr `app`
        // and `cjti`; anything else is malformed.
        let ws_route = match claims.rk.as_deref() {
            None => false,
            Some("ws") => {
                if amr != Some(Amr::App) || claims.cjti.is_none() {
                    return Err(AssertionError::Malformed("rk needs amr app and cjti"));
                }
                true
            }
            Some(_) => return Err(AssertionError::Malformed("rk is not a route kind")),
        };
        let resource = match claims.rsrc {
            None => None,
            Some(rsrc) => {
                if amr != Some(Amr::App) || claims.cjti.is_none() {
                    return Err(AssertionError::Malformed("rsrc needs amr app and cjti"));
                }
                if !(rsrc.starts_with("https://") || rsrc.starts_with("http://")) || rsrc.len() > 2048 {
                    return Err(AssertionError::Malformed("rsrc is not a resource URI"));
                }
                Some(rsrc)
            }
        };
        let credential = match (claims.cexp, claims.cjti, claims.cpid) {
            (None, None, None) => None,
            (Some(expires_at), Some(jti), None) => {
                let admitted = amr == Some(Amr::Oidc) || (amr == Some(Amr::App) && (resource.is_some() || ws_route));
                if !admitted {
                    return Err(AssertionError::Malformed(
                        "cexp and cjti need amr oidc, or amr app with rsrc or on a ws route",
                    ));
                }
                if expires_at < 0 || jti.is_empty() || jti.len() > 128 {
                    return Err(AssertionError::Malformed("cexp or cjti is out of range"));
                }
                Some(Credential::AccessToken { expires_at, jti })
            }
            (Some(expires_at), None, Some(id)) => {
                if amr != Some(Amr::Pat) {
                    return Err(AssertionError::Malformed("cexp and cpid need amr pat"));
                }
                let id = Uuid::try_parse(&id).map_err(|_| AssertionError::Malformed("cpid is not a UUID"))?;
                if expires_at < 0 {
                    return Err(AssertionError::Malformed("cexp is out of range"));
                }
                Some(Credential::Pat { expires_at, id })
            }
            _ => return Err(AssertionError::Malformed("cexp goes with exactly one of cjti and cpid")),
        };

        // And `capp`, only with amr `app` (kn-dev spec p6/09 C2): the app's client id.
        let app = match claims.capp {
            None => None,
            Some(capp) => {
                if amr != Some(Amr::App) {
                    return Err(AssertionError::Malformed("capp needs amr app"));
                }
                if capp.is_empty() || capp.len() > 128 || !capp.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err(AssertionError::Malformed("capp is not a client id"));
                }
                Some(capp)
            }
        };

        // 15. The client address, when the edge resolved one (spec p2/11 C16).
        let client_ip = match claims.cip.as_deref().map(str::parse::<IpAddr>) {
            None => None,
            Some(Ok(address)) => Some(address),
            Some(Err(_)) => return Err(AssertionError::Malformed("cip is not an address")),
        };

        // And `hnid`, the host node of a custom host (kn-dev spec p9/10 R23).
        let host_node = match claims.hnid.as_deref() {
            None => None,
            Some(hnid) => Some(Uuid::try_parse(hnid).map_err(|_| AssertionError::Malformed("hnid is not a UUID"))?),
        };

        // The verified tenant and user stamp the request's span (kn-dev spec p5/17 C3), with the
        // binding's node when there is one (kn-dev spec p9/06 R62).
        let span = tracing::Span::current();
        match binding {
            Some(binding) => kn_telemetry::tenant::record_node(&span, tenant, binding.node),
            None => kn_telemetry::tenant::record(&span, tenant),
        }
        if let Some(subject) = subject {
            span.record("kn.user.id", tracing::field::display(subject));
        }

        Ok(Assertion {
            tenant,
            subject,
            amr,
            binding,
            actor,
            read_only,
            issued_at: iat,
            expires_at: exp,
            credential,
            resource,
            app,
            client_ip,
            host_node,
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
    typ: Option<String>,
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
    act: Option<String>,
    ro: Option<bool>,
    nid: Option<String>,
    aid: Option<String>,
    cexp: Option<i64>,
    cjti: Option<String>,
    cpid: Option<String>,
    rsrc: Option<String>,
    capp: Option<String>,
    rk: Option<String>,
    cip: Option<String>,
    hnid: Option<String>,
    jti: Option<String>,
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

    use super::{Amr, AssertionKeys, Binding, ISSUER, thumbprint};

    /// The binding a [`TestSigner`] puts beside a subject unless it was [`TestSigner::bound`]
    /// (kn-dev spec p9/02 C13): the tenant's root node (whose id is the tenant's) and a stand-in
    /// assignment id derived from the subject, the same on every call. A service that reads the
    /// tree (kn-core) binds the real assignment instead.
    pub fn default_binding(tenant: Uuid, subject: Uuid) -> Binding {
        Binding {
            node: tenant,
            assignment: Uuid::from_u128(subject.as_u128() ^ 0x0000_0000_0000_0000_0000_a55a_a55a_a55a),
        }
    }

    /// Signs assertions with a random P-256 key.
    #[derive(Clone)]
    pub struct TestSigner {
        key: SigningKey,
        kid: String,
        binding: Option<Binding>,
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
            Self {
                key,
                kid,
                binding: None,
            }
        }

        /// This signer (the same key), putting `binding` as `nid` and `aid` beside every subject
        /// its `for_*` methods sign, in place of [`default_binding`].
        pub fn bound(&self, binding: Binding) -> Self {
            Self {
                binding: Some(binding),
                ..self.clone()
            }
        }

        /// `claims` with `nid` and `aid` added when they carry `sub` and no `nid`, then signed:
        /// every `for_*` method signs through it. [`TestSigner::sign_claims`] adds nothing.
        fn sign_request(&self, mut claims: serde_json::Value) -> String {
            if let Some(object) = claims.as_object_mut()
                && !object.contains_key("nid")
                && let Some(subject) = object
                    .get("sub")
                    .and_then(|v| v.as_str())
                    .and_then(|v| Uuid::try_parse(v).ok())
                && let Some(tenant) = object
                    .get("tid")
                    .and_then(|v| v.as_str())
                    .and_then(|v| Uuid::try_parse(v).ok())
            {
                let binding = self.binding.unwrap_or_else(|| default_binding(tenant, subject));
                object.insert("nid".to_owned(), json!(binding.node.to_string()));
                object.insert("aid".to_owned(), json!(binding.assignment.to_string()));
            }
            self.sign_claims(&claims)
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

        /// An edge call (kn-dev spec p9/10 R18) for `path`, issued at `now`, signed with this key:
        /// what kn-edge sends on `GET /internal/custom-hosts/{host}/certificate`.
        pub fn edge_call(&self, path: &str, now: i64) -> String {
            self.sign_typed(
                super::EDGE_CALL_TYP,
                &json!({
                    "iss": "kn-edge", "sub": "kn-edge", "aud": super::EDGE_CALL_AUDIENCE,
                    "htm": "GET", "htu": path, "jti": Uuid::now_v7().to_string(),
                    "iat": now, "exp": now + 30,
                }),
            )
        }

        /// `claims` signed with a JOSE header of `typ`.
        pub fn sign_typed(&self, typ: &str, claims: &serde_json::Value) -> String {
            let header = json!({ "alg": "ES256", "typ": typ, "kid": self.kid() });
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
            self.sign_request(claims)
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
            self.sign_request(json!({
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

        /// [`TestSigner::for_request`] for a delegated token's request (kn-dev spec p5/01 C14):
        /// `subject` the caller, `amr` `delegated`, `act` the install's service principal.
        pub fn for_request_delegated(
            &self,
            aud: &str,
            tenant: Uuid,
            subject: Uuid,
            actor: Uuid,
            method: &str,
            path_and_query: &str,
        ) -> String {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            self.sign_request(json!({
                "iss": ISSUER,
                "aud": aud,
                "iat": now,
                "exp": now + 30,
                "tid": tenant.to_string(),
                "sub": subject.to_string(),
                "amr": "delegated",
                "act": actor.to_string(),
                "htm": method,
                "htu": path_and_query,
            }))
        }

        /// [`TestSigner::for_request`] for an impersonation token's request (kn-dev spec p10/14
        /// R45): `subject` the target, `amr` `impersonation`, `act` the staff user, and `ro` when
        /// the token is read-only.
        #[allow(clippy::too_many_arguments)]
        pub fn for_request_impersonation(
            &self,
            aud: &str,
            tenant: Uuid,
            subject: Uuid,
            actor: Uuid,
            read_only: bool,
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
                "sub": subject.to_string(),
                "amr": "impersonation",
                "act": actor.to_string(),
                "htm": method,
                "htu": path_and_query,
            });
            if read_only {
                claims["ro"] = json!(true);
            }
            self.sign_request(claims)
        }

        /// An acting module route's assertion by a PAT caller (kn-dev spec p5/01 C13): `amr`
        /// `pat` with `cexp` and `cpid`; `pat` is the token's `(expiresAt, id)`.
        pub fn for_request_with_pat(
            &self,
            aud: &str,
            tenant: Uuid,
            subject: Uuid,
            method: &str,
            path_and_query: &str,
            pat: (i64, Uuid),
        ) -> String {
            let (pat_expires_at, pat_id) = pat;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            self.sign_request(json!({
                "iss": ISSUER,
                "aud": aud,
                "iat": now,
                "exp": now + 30,
                "tid": tenant.to_string(),
                "sub": subject.to_string(),
                "amr": "pat",
                "htm": method,
                "htu": path_and_query,
                "cexp": pat_expires_at,
                "cpid": pat_id.to_string(),
            }))
        }

        /// A `credential-source` route's assertion by a connected app's user token (kn-dev spec
        /// p6/09 C2): `amr` `app` with `capp`, the app's client id.
        pub fn for_request_with_app(
            &self,
            aud: &str,
            tenant: Uuid,
            subject: Uuid,
            method: &str,
            path_and_query: &str,
            client_id: &str,
        ) -> String {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            self.sign_request(json!({
                "iss": ISSUER,
                "aud": aud,
                "iat": now,
                "exp": now + 30,
                "tid": tenant.to_string(),
                "sub": subject.to_string(),
                "amr": "app",
                "htm": method,
                "htu": path_and_query,
                "capp": client_id,
            }))
        }

        /// A `ws` route's assertion by a first-party app's token (kn-dev spec p10/15 R12): `amr`
        /// `app` with `capp`, `cexp`, `cjti` and `rk` `ws`; `token` is the access token's
        /// `(exp, jti)`.
        #[allow(clippy::too_many_arguments)]
        pub fn for_ws_with_app(
            &self,
            aud: &str,
            tenant: Uuid,
            subject: Uuid,
            method: &str,
            path_and_query: &str,
            token: (i64, &str),
            client_id: &str,
        ) -> String {
            let (token_expires_at, token_jti) = token;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            self.sign_request(json!({
                "iss": ISSUER,
                "aud": aud,
                "iat": now,
                "exp": now + 30,
                "tid": tenant.to_string(),
                "sub": subject.to_string(),
                "amr": "app",
                "htm": method,
                "htu": path_and_query,
                "cexp": token_expires_at,
                "cjti": token_jti,
                "capp": client_id,
                "rk": "ws",
            }))
        }

        /// A resource route's assertion by a resource token (kn-dev spec p8/07 C5): `amr` `app`
        /// with `cexp`, `cjti` and `rsrc`; `token` is the access token's `(exp, jti)`.
        #[allow(clippy::too_many_arguments)]
        pub fn for_request_with_resource(
            &self,
            aud: &str,
            tenant: Uuid,
            subject: Uuid,
            method: &str,
            path_and_query: &str,
            token: (i64, &str),
            resource: &str,
        ) -> String {
            let (token_expires_at, token_jti) = token;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            self.sign_request(json!({
                "iss": ISSUER,
                "aud": aud,
                "iat": now,
                "exp": now + 30,
                "tid": tenant.to_string(),
                "sub": subject.to_string(),
                "amr": "app",
                "htm": method,
                "htu": path_and_query,
                "cexp": token_expires_at,
                "cjti": token_jti,
                "rsrc": resource,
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
            self.sign_request(claims)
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
            self.sign_request(json!({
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
            "nid": tenant().to_string(),
            "aid": assignment().to_string(),
            "htm": "GET",
            "htu": PATH,
        })
    }

    fn assignment() -> Uuid {
        Uuid::parse_str("0190f0c4-0000-7000-8000-000000000003").unwrap()
    }

    fn with(mut claims: Value, key: &str, value: Value) -> Value {
        claims.as_object_mut().unwrap().insert(key.to_owned(), value);
        claims
    }

    /// `claims` without `key`; without `sub`, also without its binding (`nid`, `aid`), which
    /// goes with it (kn-dev spec p9/02 C13).
    fn without(mut claims: Value, key: &str) -> Value {
        let object = claims.as_object_mut().unwrap();
        object.remove(key);
        if key == "sub" {
            object.remove("nid");
            object.remove("aid");
        }
        claims
    }

    fn headers(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(HEADER, HeaderValue::from_str(token).unwrap());
        headers
    }

    /// kn-dev spec p5/17 C3: the verified tenant and user stamp the span the handler runs in.
    #[test]
    fn verified_tid_stamps_the_request_span() {
        use tracing_subscriber::layer::SubscriberExt as _;
        let subscriber = tracing_subscriber::registry().with(kn_telemetry::tenant::TenantLayer::for_tests());
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("http.request", kn.user.id = tracing::field::Empty);
            let _entered = span.enter();
            let signer = TestSigner::new();
            let verifier = Verifier::new(signer.keys(), AUD);
            verify_at(&verifier, &signer.sign_claims(&claims()), NOW).unwrap();
            assert_eq!(kn_telemetry::tenant::current(&span), Some(tenant()));
            let child = tracing::info_span!("child");
            assert_eq!(kn_telemetry::tenant::current(&child), Some(tenant()));
        });
    }

    #[test]
    fn unverified_request_has_no_tenant() {
        use tracing_subscriber::layer::SubscriberExt as _;
        let subscriber = tracing_subscriber::registry().with(kn_telemetry::tenant::TenantLayer::for_tests());
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("http.request");
            let _entered = span.enter();
            let signer = TestSigner::new();
            let verifier = Verifier::new(signer.keys(), "kn-identity");
            assert!(verify_at(&verifier, &signer.sign_claims(&claims()), NOW).is_err());
            let other = TestSigner::new();
            let verifier = Verifier::new(other.keys(), AUD);
            assert!(verify_at(&verifier, &signer.sign_claims(&claims()), NOW).is_err());
            assert_eq!(kn_telemetry::tenant::current(&span), None);
        });
    }

    #[test]
    fn signed_by_edge_checks_the_signature_issuer_and_lifetime() {
        let signer = TestSigner::new();
        let headers = |token: String| {
            let mut headers = HeaderMap::new();
            headers.insert(HEADER, HeaderValue::from_str(&token).unwrap());
            headers
        };
        let keys = signer.keys();
        assert!(keys.signed_by_edge(&headers(signer.sign_claims(&claims())), NOW));
        assert!(
            !keys.signed_by_edge(&headers(signer.sign_claims(&claims())), NOW + 120),
            "expired"
        );
        assert!(!keys.signed_by_edge(&headers(signer.sign_claims(&with(claims(), "iss", json!("x")))), NOW));
        assert!(
            !TestSigner::new()
                .keys()
                .signed_by_edge(&headers(signer.sign_claims(&claims())), NOW)
        );
        assert!(!keys.signed_by_edge(&HeaderMap::new(), NOW));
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
                binding: Some(Binding {
                    node: tenant(),
                    assignment: assignment(),
                }),
                actor: None,
                read_only: false,
                issued_at: NOW,
                expires_at: NOW + 30,
                credential: None,
                client_ip: None,
                resource: None,
                app: None,
                host_node: None,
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
            Some(Credential::AccessToken {
                expires_at: NOW + 600,
                jti: "j-1".to_owned(),
            })
        );
    }

    /// Kn-dev spec p8/07 C5: a resource token's assertion carries `rsrc`, read back as signed.
    #[test]
    fn rsrc_round_trips() {
        let (signer, verifier) = setup();
        let uri = "https://kelta.example.com/acme/modules/kn-mcp";
        let token = signer.for_request_with_resource(AUD, tenant(), user(), "GET", PATH, (NOW + 600, "j-9"), uri);
        let assertion = verifier
            .verify(&headers(&token), &Method::GET, &PATH.parse().unwrap())
            .unwrap();
        assert_eq!(assertion.amr, Some(Amr::App));
        assert_eq!(assertion.resource.as_deref(), Some(uri));
        assert_eq!(
            assertion.credential,
            Some(Credential::AccessToken {
                expires_at: NOW + 600,
                jti: "j-9".to_owned(),
            })
        );
        // Every other assertion has none.
        let plain = verify_at(&verifier, &signer.sign_claims(&claims()), NOW).unwrap();
        assert_eq!(plain.resource, None);
    }

    /// Kn-dev spec p6/09 C2: `capp` is read back as signed, only with `amr` `app`, and is a client
    /// id; every other assertion has none.
    #[test]
    fn capp_needs_amr_app() {
        let (signer, verifier) = setup();
        let client = "kca_01jz0000000000000000000000";
        let token = signer.for_request_with_app(AUD, tenant(), user(), "GET", PATH, client);
        let assertion = verifier
            .verify(&headers(&token), &Method::GET, &PATH.parse().unwrap())
            .unwrap();
        assert_eq!(
            (assertion.amr, assertion.app.as_deref()),
            (Some(Amr::App), Some(client))
        );
        assert_eq!(assertion.credential, None);
        for amr in ["oidc", "pat", "service"] {
            let claims = with(with(claims(), "amr", json!(amr)), "capp", json!(client));
            assert!(
                matches!(
                    verify_at(&verifier, &signer.sign_claims(&claims), NOW),
                    Err(AssertionError::Malformed(_))
                ),
                "{amr}"
            );
        }
        for capp in [json!(""), json!("a b"), json!("x".repeat(129))] {
            let claims = with(with(claims(), "amr", json!("app")), "capp", capp.clone());
            assert!(
                matches!(
                    verify_at(&verifier, &signer.sign_claims(&claims), NOW),
                    Err(AssertionError::Malformed(_))
                ),
                "{capp}"
            );
        }
        let plain = verify_at(&verifier, &signer.sign_claims(&claims()), NOW).unwrap();
        assert_eq!(plain.app, None);
    }

    /// Kn-dev spec p10/15 R12: a first-party app's token on a `ws` route carries `cexp`, `cjti` and
    /// `rk` `ws` beside `capp`, and is read back as the socket's credential.
    #[test]
    fn app_with_ws_route_admits_cexp_and_cjti() {
        let (signer, verifier) = setup();
        let client = "kca_01jz0000000000000000000000";
        let token = signer.for_ws_with_app(AUD, tenant(), user(), "GET", PATH, (NOW + 600, "jti-1"), client);
        let assertion = verifier
            .verify(&headers(&token), &Method::GET, &PATH.parse().unwrap())
            .unwrap();
        assert_eq!(assertion.amr, Some(Amr::App));
        assert_eq!(assertion.app.as_deref(), Some(client));
        assert_eq!(
            assertion.credential,
            Some(Credential::AccessToken {
                expires_at: NOW + 600,
                jti: "jti-1".into()
            })
        );
    }

    /// Kn-dev spec p10/15 R12: `cexp` and `cjti` on `amr` `app` without `rsrc` and not on a `ws`
    /// route, and an `rk` that is not `ws` or has no `app` caller, stay malformed.
    #[test]
    fn app_on_a_non_ws_route_with_cexp_is_malformed() {
        let (signer, verifier) = setup();
        let app = with(
            with(with(claims(), "amr", json!("app")), "cexp", json!(NOW + 600)),
            "cjti",
            json!("j"),
        );
        let cases = [
            ("no rk", app.clone()),
            ("rk is not ws", with(app.clone(), "rk", json!("sse"))),
            (
                "rk with oidc",
                with(with(app.clone(), "amr", json!("oidc")), "rk", json!("ws")),
            ),
            ("rk without cjti", {
                let mut c = with(app.clone(), "rk", json!("ws"));
                c.as_object_mut().unwrap().remove("cjti");
                c
            }),
        ];
        for (name, claims) in cases {
            assert!(
                matches!(
                    verify_at(&verifier, &signer.sign_claims(&claims), NOW),
                    Err(AssertionError::Malformed(_))
                ),
                "{name}"
            );
        }
        assert!(verify_at(&verifier, &signer.sign_claims(&with(app, "rk", json!("ws"))), NOW).is_ok());
    }

    /// Kn-dev spec p10/15 R12: what an older parser does with an `app` `cexp` and `cjti` that lack
    /// `rsrc` (it knows no `rk`) is what this parser does without `rk`: it refuses, which fails
    /// closed during the rollout (SDK release, consumers, edge, then identity).
    #[test]
    fn an_older_parser_refuses_it() {
        let (signer, verifier) = setup();
        let claims = with(
            with(with(claims(), "amr", json!("app")), "cexp", json!(NOW + 600)),
            "cjti",
            json!("j"),
        );
        assert!(matches!(
            verify_at(&verifier, &signer.sign_claims(&claims), NOW),
            Err(AssertionError::Malformed(_))
        ));
    }

    /// Kn-dev spec p10/15 R15: `capp` goes only with `amr` `app`, on any route.
    #[test]
    fn capp_needs_amr_app_on_every_route() {
        let (signer, verifier) = setup();
        let claims = with(
            with(claims(), "amr", json!("oidc")),
            "capp",
            json!("kca_01jz0000000000000000000000"),
        );
        assert!(matches!(
            verify_at(&verifier, &signer.sign_claims(&claims), NOW),
            Err(AssertionError::Malformed(_))
        ));
    }

    /// Kn-dev spec p8/07 C5: `rsrc` needs `amr` `app` and `cjti`.
    #[test]
    fn rsrc_needs_app_and_cjti() {
        let (signer, verifier) = setup();
        let uri = json!("https://kelta.example.com/acme/modules/kn-mcp");
        let token = |amr: &str| {
            with(
                with(
                    with(with(claims(), "amr", json!(amr)), "cexp", json!(NOW + 600)),
                    "cjti",
                    json!("j-1"),
                ),
                "rsrc",
                uri.clone(),
            )
        };
        for amr in ["oidc", "pat", "service"] {
            assert!(
                matches!(
                    verify_at(&verifier, &signer.sign_claims(&token(amr)), NOW),
                    Err(AssertionError::Malformed(_))
                ),
                "{amr}"
            );
        }
        // No cjti.
        let bare = with(with(claims(), "amr", json!("app")), "rsrc", uri.clone());
        assert!(matches!(
            verify_at(&verifier, &signer.sign_claims(&bare), NOW),
            Err(AssertionError::Malformed(_))
        ));
        // Not a URI, or a scheme the edge never writes: it signs only C2's built URI, whose
        // scheme is lower case, so any other spelling is a malformed assertion, never C6's `403`.
        for rsrc in ["kn-mcp", "HTTPS://kelta.example.com/acme/modules/kn-mcp"] {
            let bad = with(token("app"), "rsrc", json!(rsrc));
            assert!(
                matches!(
                    verify_at(&verifier, &signer.sign_claims(&bad), NOW),
                    Err(AssertionError::Malformed(_))
                ),
                "{rsrc}"
            );
        }
        assert!(verify_at(&verifier, &signer.sign_claims(&token("app")), NOW).is_ok());
    }

    /// Kn-dev spec p8/07 C6: step 14 admits `cexp` with `cjti` for `amr` `app` only with `rsrc`.
    #[test]
    fn step_14_admits_cjti_with_app() {
        let (signer, verifier) = setup();
        let app = with(
            with(with(claims(), "amr", json!("app")), "cexp", json!(NOW + 600)),
            "cjti",
            json!("j-1"),
        );
        assert!(matches!(
            verify_at(&verifier, &signer.sign_claims(&app), NOW),
            Err(AssertionError::Malformed(_))
        ));
        let with_resource = with(app, "rsrc", json!("https://kelta.example.com/acme/modules/kn-mcp"));
        let assertion = verify_at(&verifier, &signer.sign_claims(&with_resource), NOW).unwrap();
        assert!(matches!(assertion.credential, Some(Credential::AccessToken { .. })));
    }

    #[test]
    fn cpid_round_trips() {
        // Kn-dev spec p5/01 C13: a PAT caller on an acting route.
        let (signer, verifier) = setup();
        let id = Uuid::parse_str("0192f0c4-7b1a-7c3e-9a7d-3c1f2e4d5a6b").unwrap();
        let signed = with(
            with(with(claims(), "amr", json!("pat")), "cexp", json!(NOW + 600)),
            "cpid",
            json!(id.to_string()),
        );
        let assertion = verify_at(&verifier, &signer.sign_claims(&signed), NOW).unwrap();
        assert_eq!(
            assertion.credential,
            Some(Credential::Pat {
                expires_at: NOW + 600,
                id
            })
        );
        assert_eq!(assertion.credential.as_ref().and_then(Credential::pat_id), Some(id));
        let token = signer.for_request_with_pat(AUD, tenant(), user(), "GET", PATH, (NOW + 600, id));
        let assertion = verifier
            .verify(&headers(&token), &Method::GET, &PATH.parse().unwrap())
            .unwrap();
        assert_eq!(assertion.credential.and_then(|c| c.pat_id()), Some(id));
        // Not a UUID.
        let bad = with(
            with(with(claims(), "amr", json!("pat")), "cexp", json!(NOW + 600)),
            "cpid",
            json!("p-1"),
        );
        assert!(matches!(
            verify_at(&verifier, &signer.sign_claims(&bad), NOW),
            Err(AssertionError::Malformed(_))
        ));
    }

    #[test]
    fn cjti_and_cpid_together_are_refused() {
        let (signer, verifier) = setup();
        for amr in ["oidc", "pat"] {
            let claims = with(
                with(
                    with(with(claims(), "amr", json!(amr)), "cexp", json!(NOW + 600)),
                    "cjti",
                    json!("j-1"),
                ),
                "cpid",
                json!("0192f0c4-7b1a-7c3e-9a7d-3c1f2e4d5a6b"),
            );
            assert!(
                matches!(
                    verify_at(&verifier, &signer.sign_claims(&claims), NOW),
                    Err(AssertionError::Malformed(_))
                ),
                "{amr}"
            );
        }
        // `cpid` without `cexp`.
        let claims = with(
            with(claims(), "amr", json!("pat")),
            "cpid",
            json!("0192f0c4-7b1a-7c3e-9a7d-3c1f2e4d5a6b"),
        );
        assert!(matches!(
            verify_at(&verifier, &signer.sign_claims(&claims), NOW),
            Err(AssertionError::Malformed(_))
        ));
    }

    #[test]
    fn step_14_pairs_cjti_with_oidc_and_cpid_with_pat() {
        let (signer, verifier) = setup();
        let pid = json!("0192f0c4-7b1a-7c3e-9a7d-3c1f2e4d5a6b");
        let act = json!("0192f0c4-0000-7000-8000-00000000000a");
        let cases = [
            ("oidc", "cjti", json!("j-1"), true),
            ("pat", "cjti", json!("j-1"), false),
            ("service", "cjti", json!("j-1"), false),
            ("delegated", "cjti", json!("j-1"), false),
            ("pat", "cpid", pid.clone(), true),
            ("oidc", "cpid", pid.clone(), false),
            ("service", "cpid", pid.clone(), false),
            ("delegated", "cpid", pid, false),
        ];
        for (amr, member, value, ok) in cases {
            let mut claims = with(
                with(with(claims(), "amr", json!(amr)), "cexp", json!(NOW + 600)),
                member,
                value,
            );
            if amr == "delegated" {
                claims = with(claims, "act", act.clone());
            }
            let found = verify_at(&verifier, &signer.sign_claims(&claims), NOW);
            assert_eq!(found.is_ok(), ok, "{amr} {member}: {found:?}");
        }
    }

    #[test]
    fn amr_delegated_round_trips() {
        let (signer, verifier) = setup();
        let actor = Uuid::parse_str("0192f0c4-0000-7000-8000-00000000000a").unwrap();
        let token = signer.for_request_delegated(AUD, tenant(), user(), actor, "GET", PATH);
        let assertion = verifier
            .verify(&headers(&token), &Method::GET, &PATH.parse().unwrap())
            .unwrap();
        assert_eq!(assertion.amr, Some(Amr::Delegated));
        assert_eq!(assertion.actor, Some(actor));
        assert_eq!(assertion.subject, Some(user()));
        assert_eq!(Amr::parse("delegated"), Some(Amr::Delegated));
        assert_eq!(Amr::Delegated.as_str(), "delegated");
    }

    #[test]
    fn act_exactly_with_amr_delegated() {
        let (signer, verifier) = setup();
        let act = json!("0192f0c4-0000-7000-8000-00000000000a");
        // `delegated` without `act`.
        let missing = with(claims(), "amr", json!("delegated"));
        // `act` on every other amr.
        let mut refused = vec![missing];
        for amr in ["oidc", "pat", "service"] {
            refused.push(with(with(claims(), "amr", json!(amr)), "act", act.clone()));
        }
        // `act` without a subject.
        refused.push(with(without(without(claims(), "sub"), "amr"), "act", act.clone()));
        // `act` that is not a UUID, or is `sub`.
        refused.push(with(with(claims(), "amr", json!("delegated")), "act", json!("module")));
        let sub = claims()["sub"].clone();
        refused.push(with(with(claims(), "amr", json!("delegated")), "act", sub));
        for claims in refused {
            let err = verify_at(&verifier, &signer.sign_claims(&claims), NOW).unwrap_err();
            assert!(matches!(err, AssertionError::Malformed(_)), "{claims}: {err:?}");
        }
        let ok = with(with(claims(), "amr", json!("delegated")), "act", act);
        assert!(verify_at(&verifier, &signer.sign_claims(&ok), NOW).is_ok());
    }

    /// Kn-dev spec p10/14 R45: `impersonation` needs `act` (a UUID, not `sub`); `ro` rides only
    /// with it and is read back.
    #[test]
    fn impersonation_needs_act_and_ro() {
        let (signer, verifier) = setup();
        let actor = Uuid::parse_str("0192f0c4-0000-7000-8000-00000000000a").unwrap();
        for read_only in [true, false] {
            let token = signer.for_request_impersonation(AUD, tenant(), user(), actor, read_only, "GET", PATH);
            let assertion = verifier
                .verify(&headers(&token), &Method::GET, &PATH.parse().unwrap())
                .unwrap();
            assert_eq!(assertion.amr, Some(Amr::Impersonation));
            assert_eq!((assertion.actor, assertion.read_only), (Some(actor), read_only));
        }
        let imp = with(claims(), "amr", json!("impersonation"));
        let act = json!(actor.to_string());
        let sub = claims()["sub"].clone();
        for refused in [
            imp.clone(),
            with(imp.clone(), "act", sub),
            with(imp.clone(), "act", json!("staff")),
            with(with(claims(), "act", act.clone()), "ro", json!(true)),
            with(with(claims(), "amr", json!("delegated")), "ro", json!(true)),
            with(with(imp.clone(), "act", act.clone()), "ro", json!("yes")),
        ] {
            let err = verify_at(&verifier, &signer.sign_claims(&refused), NOW).unwrap_err();
            assert!(matches!(err, AssertionError::Malformed(_)), "{refused}: {err:?}");
        }
        let ro_without_amr = with(with(claims(), "amr", json!("pat")), "ro", json!(true));
        assert!(verify_at(&verifier, &signer.sign_claims(&ro_without_amr), NOW).is_err());
        assert_eq!(Amr::parse("impersonation"), Some(Amr::Impersonation));
    }

    /// Kn-dev spec p10/14 R45: a parser that predates the variant refuses the unknown `amr`
    /// (fails closed); the parse is by exact name.
    #[test]
    fn an_older_parser_refuses_the_unknown_amr() {
        assert_eq!(Amr::parse("impersonate"), None);
        assert_eq!(Amr::parse("Impersonation"), None);
        let (signer, verifier) = setup();
        let bad = with(claims(), "amr", json!("impersonated"));
        assert!(matches!(
            verify_at(&verifier, &signer.sign_claims(&bad), NOW).unwrap_err(),
            AssertionError::Malformed(_)
        ));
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
        assert_eq!(assertion.credential.as_ref().and_then(Credential::jti), Some("j-2"));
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

    /// kn-dev spec p5/08 C17: `app` round-trips, and a value this release does not know fails
    /// closed.
    #[test]
    fn amr_app_round_trips() {
        let (signer, verifier) = setup();
        assert_eq!(Amr::parse("app"), Some(Amr::App));
        assert_eq!(Amr::App.as_str(), "app");
        let assertion = verify_at(
            &verifier,
            &signer.sign_claims(&with(claims(), "amr", json!("app"))),
            NOW,
        )
        .unwrap();
        assert_eq!(assertion.amr, Some(Amr::App));
        let with_credential = with(
            with(with(claims(), "amr", json!("app")), "cexp", json!(NOW + 600)),
            "cjti",
            json!("j-1"),
        );
        assert!(matches!(
            verify_at(&verifier, &signer.sign_claims(&with_credential), NOW),
            Err(AssertionError::Malformed(_))
        ));
    }

    /// An `amr` this release does not know is refused, never read as another method.
    #[test]
    fn unknown_amr_fails_closed() {
        let (signer, verifier) = setup();
        for amr in ["App", "api_key", "device"] {
            assert!(matches!(
                verify_at(&verifier, &signer.sign_claims(&with(claims(), "amr", json!(amr))), NOW),
                Err(AssertionError::Malformed(_))
            ));
        }
    }

    /// kn-dev spec p9/02 C13, R26: `sub` needs both `nid` and `aid`, and neither comes without
    /// `sub`; each is a UUID.
    #[test]
    fn sub_without_nid_or_aid_is_refused() {
        let (signer, verifier) = setup();
        let mut no_nid = claims();
        no_nid.as_object_mut().unwrap().remove("nid");
        let mut no_aid = claims();
        no_aid.as_object_mut().unwrap().remove("aid");
        let mut neither = claims();
        neither.as_object_mut().unwrap().remove("nid");
        neither.as_object_mut().unwrap().remove("aid");
        let mut anonymous_bound = without(without(claims(), "sub"), "amr");
        anonymous_bound
            .as_object_mut()
            .unwrap()
            .insert("nid".into(), json!(tenant().to_string()));
        anonymous_bound
            .as_object_mut()
            .unwrap()
            .insert("aid".into(), json!(assignment().to_string()));
        for (refused, reason) in [
            (no_nid, "sub needs nid and aid"),
            (no_aid, "sub needs nid and aid"),
            (neither, "sub needs nid and aid"),
            (anonymous_bound, "nid and aid need sub"),
            (with(claims(), "nid", json!("root")), "nid is not a UUID"),
            (with(claims(), "aid", json!("x")), "aid is not a UUID"),
        ] {
            match verify_at(&verifier, &signer.sign_claims(&refused), NOW) {
                Err(AssertionError::Malformed(said)) => assert_eq!(said, reason, "{refused}"),
                other => panic!("{refused}: {other:?}"),
            }
        }
        let bound = verify_at(&verifier, &signer.sign_claims(&claims()), NOW).unwrap();
        assert_eq!(
            bound.binding,
            Some(Binding {
                node: tenant(),
                assignment: assignment()
            })
        );
        assert!(bound.binding.unwrap().is_root(tenant()));
    }

    /// The test signer binds every subject: the default binding, or the one it was bound to.
    #[test]
    fn the_test_signer_binds_every_subject() {
        let (signer, verifier) = setup();
        let path = "/acme/api/x";
        let read = |token: String| {
            verifier
                .verify_at(&headers(&token), &Method::GET, &path.parse().unwrap(), now())
                .unwrap()
        };
        let default = read(signer.for_request(AUD, tenant(), Some(user()), "GET", path));
        assert_eq!(default.binding, Some(testing::default_binding(tenant(), user())));
        let anonymous = read(signer.for_request(AUD, tenant(), None, "GET", path));
        assert_eq!(anonymous.binding, None);
        let at = Binding {
            node: user(),
            assignment: assignment(),
        };
        let bound = read(
            signer
                .bound(at)
                .for_request_as(AUD, tenant(), user(), Amr::Pat, "GET", path),
        );
        assert_eq!(bound.binding, Some(at));
    }

    fn now() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .try_into()
            .unwrap()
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

    /// kn-dev spec p9/10 R23: `hnid` is read when present, and must be a UUID.
    #[test]
    fn hnid_is_the_host_node() {
        let (signer, verifier) = setup();
        let node = Uuid::now_v7();
        let read = |claims: serde_json::Value| verify_at(&verifier, &signer.sign_claims(&claims), NOW);
        assert_eq!(
            read(with(claims(), "hnid", json!(node.to_string()))).unwrap().host_node,
            Some(node)
        );
        assert_eq!(read(claims()).unwrap().host_node, None);
        assert!(matches!(
            read(with(claims(), "hnid", json!("nope"))),
            Err(AssertionError::Malformed("hnid is not a UUID"))
        ));
    }

    fn edge_headers(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(super::EDGE_CALL_HEADER, token.parse().unwrap());
        headers
    }

    /// kn-dev spec p9/10 R18: the edge call is checked claim by claim, and never crosses with an
    /// assertion.
    #[test]
    fn an_edge_call_is_verified() {
        let signer = TestSigner::new();
        let keys = signer.keys();
        let path = "/internal/custom-hosts/portal.example/certificate";
        let call = keys
            .verify_edge_call(&edge_headers(&signer.edge_call(path, NOW)), path, NOW)
            .unwrap();
        assert!(!call.jti.is_empty());

        let other = "/internal/custom-hosts/other.example/certificate";
        assert!(matches!(
            keys.verify_edge_call(&edge_headers(&signer.edge_call(path, NOW)), other, NOW),
            Err(AssertionError::TargetMismatch)
        ));
        assert!(matches!(
            keys.verify_edge_call(&edge_headers(&signer.edge_call(path, NOW)), path, NOW + 120),
            Err(AssertionError::Expired)
        ));
        assert!(matches!(
            keys.verify_edge_call(&HeaderMap::new(), path, NOW),
            Err(AssertionError::Missing)
        ));
        // Another key.
        let stranger = TestSigner::new();
        assert!(matches!(
            keys.verify_edge_call(&edge_headers(&stranger.edge_call(path, NOW)), path, NOW),
            Err(AssertionError::UnknownKey)
        ));
        // An assertion is not an edge call, and an edge call is not an assertion.
        let assertion = signer.sign_claims(&claims());
        assert!(keys.verify_edge_call(&edge_headers(&assertion), path, NOW).is_err());
        let mut headers = HeaderMap::new();
        headers.insert(HEADER, signer.edge_call(path, NOW).parse().unwrap());
        assert!(keys.signed_claims(&headers).is_err());
        // Each claim.
        let base = json!({
            "iss": "kn-edge", "sub": "kn-edge", "aud": super::EDGE_CALL_AUDIENCE,
            "htm": "GET", "htu": path, "jti": "j-1", "iat": NOW, "exp": NOW + 30,
        });
        let refused = |key: &str, value: serde_json::Value| {
            let token = signer.sign_typed(super::EDGE_CALL_TYP, &with(base.clone(), key, value));
            keys.verify_edge_call(&edge_headers(&token), path, NOW).is_err()
        };
        assert!(refused("sub", json!("kn-identity")));
        assert!(refused("iss", json!("kn-identity")));
        assert!(refused("aud", json!("kn-internal://kn-core/internal/port-calls")));
        assert!(refused("htm", json!("POST")));
        assert!(refused("tid", json!(tenant().to_string())));
        assert!(refused("jti", json!("")));
        assert!(refused("exp", json!(NOW + 61)));
        let wrong_typ = signer.sign_typed("JWT", &base);
        assert!(keys.verify_edge_call(&edge_headers(&wrong_typ), path, NOW).is_err());
    }
}
