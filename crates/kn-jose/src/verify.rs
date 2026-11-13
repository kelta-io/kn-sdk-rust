//! A module's checks of a platform call, M1–M12, M14 and the claims' part of M13, in order (spec
//! p4/02 → What a module must verify; kn-dev spec p4/06 C15 for M14: the `route` claim is bound to
//! the route path; kn-protocol `module/openapi.yaml` → Authenticating the platform).
//!
//! M13 is mostly the module's own data (the install is one it knows; a native module's tenant is
//! `ACTIVE`), so that is left to the caller. What a library can check runs after M14 (kn-dev spec
//! p4/07 C15, C18): `scope` only on a native module's `POST {base}/credential-tests/{type}`, with
//! no tenant claims; `tenant_id` and `tenant_slug` on every other call; on a native base, `sub` is
//! the module id. A native module ([`CallVerifier::new`] with its native base `kn-native://<id>`
//! as the audience) also refuses any `Kn-Access-Token` or `ath` (M10).
//!
//! [`CallVerifier::verify`] looks the key up in a [`JwksCache`] of the configured issuer's JWKS;
//! [`CallVerifier::verify_with`] takes a fixed [`KeySet`]. Both refuse with the first failing
//! check ([`CallError::Refused`], `401` with no detail) or, when the `kid` is unknown and the last
//! fetch failed, [`CallError::Unavailable`] (`503`).

use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::{Map, Value};

use crate::cache::{Intervals, JwksCache, KeyLookup, KeySource};
use crate::call::{
    CALL_TYP, Caller, MAX_ASSERTION_BYTES, MAX_LIFETIME_SECONDS, MAX_SKEW_SECONDS, PLATFORM_SCOPE, PROTOCOL_VERSION,
    RouteClaim, is_credential_test_path, is_route_path, native_module_id, normalize_base_url,
};
use crate::jwk::{KeySet, PublicKey};
use crate::jws::{Decoded, check_header, decode};
use crate::{same_bytes, sha256_b64url};

/// One of the checks M1–M14 (of M13, the part a library can check).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Check {
    /// `Authorization: Bearer` with a compact JWS of at most 8 KiB.
    M1,
    /// The header: `typ`, `alg` `ES256`, no `crit`, a `kid`.
    M2,
    /// The key comes from the issuer's JWKS.
    M3,
    /// The signature.
    M4,
    /// `iss`.
    M5,
    /// `aud`.
    M6,
    /// `iat`, `exp` and the lifetime.
    M7,
    /// `htm`.
    M8,
    /// `htu`.
    M9,
    /// `body_sha256`, `hct`, `idk`, `ath`.
    M10,
    /// `kpv`.
    M11,
    /// `jti`.
    M12,
    /// The claims' part of M13 (kn-dev spec p4/07 C15): `scope` only on a native credential test,
    /// the tenant claims everywhere else, a native call's `sub` its module id. Runs after M14.
    M13,
    /// The `route` claim is present exactly on a call at or below `{base path}/routes` (kn-dev
    /// spec p4/06 C15).
    M14,
}

impl Check {
    /// `M1` … `M12`, `M14`.
    pub fn name(self) -> &'static str {
        match self {
            Self::M1 => "M1",
            Self::M2 => "M2",
            Self::M3 => "M3",
            Self::M4 => "M4",
            Self::M5 => "M5",
            Self::M6 => "M6",
            Self::M7 => "M7",
            Self::M8 => "M8",
            Self::M9 => "M9",
            Self::M10 => "M10",
            Self::M11 => "M11",
            Self::M12 => "M12",
            Self::M13 => "M13",
            Self::M14 => "M14",
        }
    }
}

/// A refused call: the first check that failed and why, for the module's own log. The answer is
/// `401` with no body detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{} failed: {reason}", check.name())]
pub struct Refusal {
    /// The check.
    pub check: Check,
    /// A short reason (never a claim value).
    pub reason: &'static str,
}

/// Why a call is not admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CallError {
    /// `401`.
    #[error(transparent)]
    Refused(Refusal),
    /// `503`: the `kid` is unknown and the last JWKS fetch failed (M3), so the platform retries.
    #[error("the platform's keys are unavailable")]
    Unavailable,
}

impl CallError {
    /// The HTTP status a module answers.
    pub fn status(&self) -> u16 {
        match self {
            Self::Refused(_) => 401,
            Self::Unavailable => 503,
        }
    }
}

fn refuse(check: Check, reason: &'static str) -> CallError {
    CallError::Refused(Refusal { check, reason })
}

/// One received request, as the module read it, before any parsing of the body.
#[derive(Clone, Copy, Debug)]
pub struct CallRequest<'a> {
    /// The request method.
    pub method: &'a str,
    /// The full request URL: the module's base URL, the raw path below it, and `?` and the raw
    /// query when present ([`crate::call::request_url`]). A native module passes its native base
    /// and what follows its native address ([`crate::call::native_request_url`]).
    pub url: &'a str,
    /// `Authorization`.
    pub authorization: Option<&'a str>,
    /// `Content-Type`.
    pub content_type: Option<&'a str>,
    /// `Idempotency-Key`.
    pub idempotency_key: Option<&'a str>,
    /// `Kn-Access-Token`.
    pub access_token: Option<&'a str>,
    /// The raw body bytes.
    pub body: &'a [u8],
}

/// Remembers admitted `jti`s until `exp` plus skew (M12). Each replica keeps its own; a module
/// makes each operation idempotent on `Idempotency-Key`.
pub trait ReplayGuard: Send + Sync {
    /// Records `jti` until `until` (Unix seconds) and answers `true`, or `false` when it was
    /// already recorded and has not expired at `now`.
    fn admit(&self, jti: &str, until: i64, now: i64) -> bool;
}

/// An in-memory [`ReplayGuard`] that forgets expired entries as it admits new ones.
#[derive(Debug, Default)]
pub struct MemoryReplayGuard {
    seen: Mutex<HashMap<String, i64>>,
}

impl ReplayGuard for MemoryReplayGuard {
    fn admit(&self, jti: &str, until: i64, now: i64) -> bool {
        let mut seen = match self.seen.lock() {
            Ok(seen) => seen,
            Err(poisoned) => poisoned.into_inner(),
        };
        seen.retain(|_, expires| *expires >= now);
        if seen.contains_key(jti) {
            return false;
        }
        seen.insert(jti.to_owned(), until);
        true
    }
}

/// An admitted call's claims (the rest of M13 is the caller's: check that `tenant_id` and `sub`
/// name an install the module knows; a native module, that `tenant_id` names an `ACTIVE` tenant
/// unless [`VerifiedCall::is_platform_scope`]).
#[derive(Clone, Debug)]
pub struct VerifiedCall {
    /// The verifying key's `kid`.
    pub kid: String,
    /// Every claim, as signed.
    pub claims: Map<String, Value>,
}

impl VerifiedCall {
    fn text(&self, name: &str) -> Option<&str> {
        self.claims.get(name).and_then(Value::as_str)
    }

    /// `sub`: the install id; on a native base, the module id (M13 checked it).
    pub fn install_id(&self) -> Option<&str> {
        self.text("sub")
    }

    /// `tenant_id`: `None` exactly on the platform-scope credential test.
    pub fn tenant_id(&self) -> Option<&str> {
        self.text("tenant_id")
    }

    /// `tenant_slug`.
    pub fn tenant_slug(&self) -> Option<&str> {
        self.text("tenant_slug")
    }

    /// `jti`.
    pub fn jti(&self) -> Option<&str> {
        self.text("jti")
    }

    /// `true` on a native module's platform-scope credential test (`scope: "platform"`, kn-dev
    /// spec p4/07 C15): the call has no tenant and reaches no tenant data.
    pub fn is_platform_scope(&self) -> bool {
        self.text("scope") == Some(PLATFORM_SCOPE)
    }

    /// `caller`, when present and well formed.
    pub fn caller(&self) -> Option<Caller> {
        self.claims
            .get("caller")
            .and_then(|caller| serde_json::from_value(caller.clone()).ok())
    }

    /// `route`: `Some` exactly on a route call (M14 checked it against the path, and that it is
    /// well formed). On a route call the body, query and headers are the caller's input: on a
    /// `public` route (no `caller`), anyone's.
    pub fn route(&self) -> Option<RouteClaim> {
        self.claims
            .get("route")
            .and_then(|route| serde_json::from_value(route.clone()).ok())
    }
}

/// Why a verifier cannot be configured.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// The audience is neither a base URL in C9's normalized form nor a native base.
    #[error("the audience is not a normalized base URL or a native base")]
    Audience,
    /// The skew is negative or over 30 s.
    #[error("the skew is not 0 to {MAX_SKEW_SECONDS} s")]
    Skew,
}

/// A module's verifier: the one issuer it trusts and its own base URL (or native base).
#[derive(Clone, Debug)]
pub struct CallVerifier {
    issuer: String,
    audience: String,
    skew: i64,
    native: Option<String>,
}

struct Admitted {
    decoded: Decoded,
    kid: String,
}

/// The expected value of a bound claim, from the request's header.
type Bound = fn(&CallRequest<'_>) -> Option<String>;

const BOUND: [(&str, Bound); 3] = [
    ("hct", |r| r.content_type.map(str::to_owned)),
    ("idk", |r| r.idempotency_key.map(str::to_owned)),
    ("ath", |r| r.access_token.map(sha256_b64url)),
];

impl CallVerifier {
    /// A verifier trusting `issuer` (`{platform.public-base-url}/api/modules`, exactly) for calls
    /// to `audience` (the module's base URL, normalized; a native module's native base
    /// `kn-native://<id>`, kn-dev spec p4/07 C18), allowing `skew_seconds` (at most 30).
    pub fn new(issuer: impl Into<String>, audience: impl Into<String>, skew_seconds: i64) -> Result<Self, ConfigError> {
        let audience = audience.into();
        let native = native_module_id(&audience).map(str::to_owned);
        if native.is_none() && normalize_base_url(&audience).as_deref() != Some(audience.as_str()) {
            return Err(ConfigError::Audience);
        }
        if !(0..=MAX_SKEW_SECONDS).contains(&skew_seconds) {
            return Err(ConfigError::Skew);
        }
        Ok(Self {
            issuer: issuer.into(),
            audience,
            skew: skew_seconds,
            native,
        })
    }

    /// `true` for a native module's verifier.
    pub fn is_native(&self) -> bool {
        self.native.is_some()
    }

    /// The issuer's JWKS URL: `{iss}/.well-known/jwks.json` (M3).
    pub fn jwks_url(&self) -> String {
        format!("{}/.well-known/jwks.json", self.issuer)
    }

    /// M1–M14, the key from `keys` (M3's cache of the issuer's JWKS), at `now` (Unix seconds).
    pub async fn verify<S: KeySource>(
        &self,
        request: &CallRequest<'_>,
        keys: &JwksCache<S>,
        intervals: Intervals,
        now: i64,
        replay: &dyn ReplayGuard,
    ) -> Result<VerifiedCall, CallError> {
        let admitted = self.admit(request)?;
        let key = match keys.key(&admitted.kid, intervals).await {
            KeyLookup::Found(key) => key,
            KeyLookup::Unknown => return Err(refuse(Check::M3, "unknown kid")),
            KeyLookup::Unavailable => return Err(CallError::Unavailable),
        };
        self.finish(admitted, &key, request, now, replay)
    }

    /// M1–M14 against a fixed set: an unknown `kid` is refused (M3).
    pub fn verify_with(
        &self,
        request: &CallRequest<'_>,
        keys: &KeySet,
        now: i64,
        replay: &dyn ReplayGuard,
    ) -> Result<VerifiedCall, CallError> {
        let admitted = self.admit(request)?;
        let key = keys
            .get(&admitted.kid)
            .cloned()
            .ok_or(refuse(Check::M3, "unknown kid"))?;
        self.finish(admitted, &key, request, now, replay)
    }

    /// M1 and M2: everything before a key is looked up.
    fn admit(&self, request: &CallRequest<'_>) -> Result<Admitted, CallError> {
        let token = request
            .authorization
            .and_then(|value| value.strip_prefix("Bearer "))
            .filter(|token| !token.is_empty() && !token.bytes().any(|b| b.is_ascii_whitespace()))
            .ok_or(refuse(Check::M1, "no Bearer credential"))?;
        let decoded = decode(token, MAX_ASSERTION_BYTES).map_err(|error| match error {
            crate::jws::DecodeError::TooLarge => refuse(Check::M1, "over 8 KiB"),
            crate::jws::DecodeError::Malformed => refuse(Check::M1, "not a compact JWS"),
        })?;
        let kid = check_header(&decoded.header, CALL_TYP)
            .map_err(|error| {
                refuse(
                    Check::M2,
                    match error {
                        crate::jws::HeaderError::Typ => "typ",
                        crate::jws::HeaderError::Alg => "alg",
                        crate::jws::HeaderError::Crit => "crit",
                        crate::jws::HeaderError::Kid => "kid missing",
                    },
                )
            })?
            .to_owned();
        Ok(Admitted { decoded, kid })
    }

    /// M4–M12, then M14, then the claims' part of M13.
    fn finish(
        &self,
        admitted: Admitted,
        key: &PublicKey,
        request: &CallRequest<'_>,
        now: i64,
        replay: &dyn ReplayGuard,
    ) -> Result<VerifiedCall, CallError> {
        let Admitted { decoded, kid } = admitted;
        if decoded.signature().len() != 64 {
            return Err(refuse(Check::M4, "signature length"));
        }
        if !decoded.verifies_with(key) {
            return Err(refuse(Check::M4, "signature"));
        }
        let claims = &decoded.claims;
        let text = |name: &str| claims.get(name).and_then(Value::as_str);
        if text("iss") != Some(self.issuer.as_str()) {
            return Err(refuse(Check::M5, "iss"));
        }
        if text("aud") != Some(self.audience.as_str()) {
            return Err(refuse(Check::M6, "aud"));
        }
        let (Some(iat), Some(exp)) = (
            claims.get("iat").and_then(Value::as_i64),
            claims.get("exp").and_then(Value::as_i64),
        ) else {
            return Err(refuse(Check::M7, "iat or exp"));
        };
        if iat > now + self.skew {
            return Err(refuse(Check::M7, "iat in the future"));
        }
        if exp <= now - self.skew {
            return Err(refuse(Check::M7, "expired"));
        }
        if exp - iat > MAX_LIFETIME_SECONDS {
            return Err(refuse(Check::M7, "lifetime"));
        }
        if text("htm") != Some(request.method.to_ascii_uppercase().as_str()) {
            return Err(refuse(Check::M8, "htm"));
        }
        if text("htu") != Some(request.url) {
            return Err(refuse(Check::M9, "htu"));
        }
        // A native module has no install and no principal (C15): no token, so no `ath`.
        if self.native.is_some() && (request.access_token.is_some() || claims.contains_key("ath")) {
            return Err(refuse(Check::M10, "access token on a native call"));
        }
        let body = sha256_b64url(request.body);
        if !same_bytes(body.as_bytes(), text("body_sha256").unwrap_or("").as_bytes()) {
            return Err(refuse(Check::M10, "body_sha256"));
        }
        for (claim, expected) in BOUND {
            match (expected(request), claims.get(claim)) {
                (None, None) => {}
                (None, Some(_)) => return Err(refuse(Check::M10, "bound claim without its header")),
                (Some(expected), claimed) => {
                    let claimed = claimed.and_then(Value::as_str).unwrap_or("");
                    if !same_bytes(expected.as_bytes(), claimed.as_bytes()) {
                        return Err(refuse(Check::M10, "bound header"));
                    }
                }
            }
        }
        if claims.get("kpv").and_then(Value::as_i64) != Some(PROTOCOL_VERSION) {
            return Err(refuse(Check::M11, "kpv"));
        }
        let jti = text("jti")
            .filter(|jti| !jti.is_empty())
            .ok_or(refuse(Check::M12, "jti missing"))?;
        if !replay.admit(jti, exp + self.skew, now) {
            return Err(refuse(Check::M12, "jti replayed"));
        }
        // M14 (after M12, as the contract orders it): a route call's content is its caller's, so
        // the claim that marks one is bound to the path a module routes on. M9 already tied the
        // signed `htu` to the request URL, and M6 the audience to this module's base URL.
        let below = request.url.strip_prefix(self.audience.as_str()).unwrap_or("");
        let path = below.split('?').next().unwrap_or(below);
        match (is_route_path(path), claims.get("route")) {
            (false, None) => {}
            (true, Some(route)) => {
                if serde_json::from_value::<RouteClaim>(route.clone()).is_err() {
                    return Err(refuse(Check::M14, "route claim malformed"));
                }
            }
            (true, None) => return Err(refuse(Check::M14, "route path without a route claim")),
            (false, Some(_)) => return Err(refuse(Check::M14, "route claim off a route path")),
        }
        // M13, the claims' part (kn-dev spec p4/07 C15): `scope` exactly on a native credential
        // test, which names no tenant; every other call names its tenant.
        let has = |name: &str| claims.contains_key(name);
        if has("scope") {
            let credential_test = self.native.is_some()
                && request.method.eq_ignore_ascii_case("POST")
                && !below.contains('?')
                && is_credential_test_path(path);
            if !credential_test {
                return Err(refuse(Check::M13, "scope off a native credential test"));
            }
            if text("scope") != Some(PLATFORM_SCOPE) || has("tenant_id") || has("tenant_slug") {
                return Err(refuse(Check::M13, "platform scope with a tenant"));
            }
        } else if !text("tenant_id").is_some_and(|t| !t.is_empty())
            || !text("tenant_slug").is_some_and(|t| !t.is_empty())
        {
            return Err(refuse(Check::M13, "tenant claims missing"));
        }
        if let Some(module_id) = &self.native
            && text("sub") != Some(module_id.as_str())
        {
            return Err(refuse(Check::M13, "sub is not the module id"));
        }
        Ok(VerifiedCall {
            kid,
            claims: decoded.claims,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::Arc;
    use std::time::Duration;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    use super::*;
    use crate::cache::testing::FakeSource;
    use crate::call::{CallClaims, CallSubject, OutgoingCall};
    use crate::jws::SigningKey;

    /// kn-protocol `schemas/modules/module-call-vectors.json`, vendored (9083502: kn-dev spec
    /// p4/07 adds the native cases and M13's claims part; e0c7f96: kn-dev spec p4/06 adds M14's).
    fn vectors() -> Value {
        serde_json::from_str(include_str!("../tests/fixtures/module-call-vectors.json")).unwrap()
    }

    struct Owned {
        method: String,
        url: String,
        headers: Map<String, Value>,
        body: Vec<u8>,
    }

    impl Owned {
        fn of(vector: &Value) -> Self {
            let request = &vector["request"];
            Self {
                method: request["method"].as_str().unwrap().to_owned(),
                url: request["url"].as_str().unwrap().to_owned(),
                headers: request["headers"].as_object().unwrap().clone(),
                body: STANDARD.decode(request["body"].as_str().unwrap()).unwrap(),
            }
        }

        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .and_then(|(_, value)| value.as_str())
        }

        fn request(&self) -> CallRequest<'_> {
            CallRequest {
                method: &self.method,
                url: &self.url,
                authorization: self.header("authorization"),
                content_type: self.header("content-type"),
                idempotency_key: self.header("idempotency-key"),
                access_token: self.header("kn-access-token"),
                body: &self.body,
            }
        }
    }

    fn verifier(vectors: &Value) -> CallVerifier {
        CallVerifier::new(
            vectors["issuer"].as_str().unwrap(),
            vectors["audience"].as_str().unwrap(),
            vectors["skew"].as_i64().unwrap(),
        )
        .unwrap()
    }

    /// The verifier of one vector: its own `audience` when it has one (a native module's).
    fn verifier_for(vectors: &Value, vector: &Value) -> CallVerifier {
        CallVerifier::new(
            vectors["issuer"].as_str().unwrap(),
            vector.get("audience").unwrap_or(&vectors["audience"]).as_str().unwrap(),
            vectors["skew"].as_i64().unwrap(),
        )
        .unwrap()
    }

    fn named<'a>(vectors: &'a Value, name: &str) -> &'a Value {
        vectors["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == name)
            .unwrap_or_else(|| panic!("no vector {name}"))
    }

    fn guard(vector: &Value) -> MemoryReplayGuard {
        let guard = MemoryReplayGuard::default();
        for jti in vector["seen"].as_array().unwrap() {
            assert!(guard.admit(jti.as_str().unwrap(), i64::MAX, 0));
        }
        guard
    }

    #[test]
    fn module_call_vectors() {
        let vectors = vectors();
        let verifier = verifier(&vectors);
        let keys = KeySet::from_value(&vectors["jwks"]).unwrap();
        let mut failing = std::collections::HashSet::new();
        for vector in vectors["vectors"].as_array().unwrap() {
            let name = vector["name"].as_str().unwrap();
            let owned = Owned::of(vector);
            let now = vector["now"].as_i64().unwrap();
            let verifier = verifier_for(&vectors, vector);
            let verdict = verifier.verify_with(&owned.request(), &keys, now, &guard(vector));
            if vector["expect"]["ok"].as_bool().unwrap() {
                assert!(verdict.is_ok(), "{name}: {verdict:?}");
                let call = verdict.unwrap();
                if verifier.is_native() {
                    assert_eq!(call.install_id(), Some("kn-notify"), "{name}");
                } else {
                    assert_eq!(call.install_id(), Some("019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0806"));
                }
                if call.is_platform_scope() {
                    assert_eq!((call.tenant_id(), call.tenant_slug()), (None, None), "{name}");
                } else {
                    assert_eq!(call.tenant_slug(), Some("acme"), "{name}");
                }
            } else {
                let check = vector["expect"]["check"].as_str().unwrap();
                match verdict {
                    Err(CallError::Refused(refusal)) => {
                        assert_eq!(refusal.check.name(), check, "{name}: {refusal}");
                    }
                    other => panic!("{name}: expected {check}, got {other:?}"),
                }
                failing.insert(check.to_owned());
            }
        }
        for n in 1..=14 {
            assert!(failing.contains(&format!("M{n}")), "no failing vector for M{n}");
        }
        // kn-dev spec p4/06 C14: the admitted route calls carry what the contract says.
        let admitted = |name: &str| {
            let vector = named(&vectors, name);
            let owned = Owned::of(vector);
            verifier
                .verify_with(&owned.request(), &keys, vector["now"].as_i64().unwrap(), &guard(vector))
                .unwrap()
        };
        let public = admitted("route-public-with-raw-body");
        let route = public.route().unwrap();
        assert_eq!(route.key, "stripe-webhook");
        assert_eq!(route.client.as_deref(), Some("203.0.113.7"));
        assert!(public.caller().is_none(), "a public route call names no caller");
        let required = admitted("route-required-with-caller");
        assert!(required.route().unwrap().client.is_none());
        assert_eq!(required.caller().unwrap().user_type, "INTERNAL");
        assert!(admitted("route-at-the-prefix").route().is_some());
        assert!(
            admitted("route-socket-handshake-without-token")
                .claims
                .get("ath")
                .is_none()
        );
        // Every call off a route path is admitted without the claim.
        assert!(
            admitted(vectors["vectors"][0]["name"].as_str().unwrap())
                .route()
                .is_none()
        );
    }

    #[test]
    fn native_and_http_audiences_never_cross() {
        // kn-dev spec p4/07 C15: the native base is not an `https` URL, so neither assertion
        // passes the other's `aud` check (M6).
        let vectors = vectors();
        let keys = KeySet::from_value(&vectors["jwks"]).unwrap();
        let http = verifier(&vectors);
        let native_base = vectors["native"]["base"].as_str().unwrap();
        let native = CallVerifier::new(vectors["issuer"].as_str().unwrap(), native_base, 30).unwrap();
        assert!(native.is_native() && !http.is_native());
        let verdict = |verifier: &CallVerifier, name: &str| {
            let vector = named(&vectors, name);
            let owned = Owned::of(vector);
            verifier.verify_with(&owned.request(), &keys, vector["now"].as_i64().unwrap(), &guard(vector))
        };
        // Each admitted call passes its own verifier only.
        let native_call = "native-port-call-from-an-install";
        let http_call = vectors["vectors"][0]["name"].as_str().unwrap();
        assert!(verdict(&native, native_call).is_ok());
        assert!(verdict(&http, http_call).is_ok());
        assert_eq!(verdict(&http, native_call).unwrap_err(), refuse(Check::M6, "aud"));
        assert_eq!(verdict(&native, http_call).unwrap_err(), refuse(Check::M6, "aud"));
        for name in [
            "native-assertion-at-an-http-module",
            "http-assertion-at-a-native-module",
        ] {
            let vector = named(&vectors, name);
            let owned = Owned::of(vector);
            let refused = verifier_for(&vectors, vector)
                .verify_with(&owned.request(), &keys, vector["now"].as_i64().unwrap(), &guard(vector))
                .unwrap_err();
            assert_eq!(refused, refuse(Check::M6, "aud"), "{name}");
        }
        // The system caller is read as signed (C7).
        let system = verdict(&native, "native-port-call-from-a-system-module").unwrap();
        let caller = system.caller().unwrap();
        assert_eq!(
            (caller.sub.as_str(), caller.user_type.as_str(), caller.source.as_deref()),
            (
                "kn-identity",
                crate::call::USER_TYPE_SYSTEM,
                Some(crate::call::SOURCE_PORT)
            )
        );
        // The platform-scope credential test has no tenant.
        let platform = verdict(&native, "native-platform-credential-test").unwrap();
        assert!(platform.is_platform_scope());
        assert_eq!(platform.tenant_id(), None);
        assert!(!verdict(&native, native_call).unwrap().is_platform_scope());
        // An http module refuses `scope` on every path.
        assert_eq!(
            verdict(&http, "platform-scope-at-an-http-module").unwrap_err(),
            refuse(Check::M13, "scope off a native credential test")
        );
    }

    #[test]
    fn a_malformed_route_claim_is_refused() {
        let (key, _) = SigningKey::generate().unwrap();
        let keys = KeySet::new(vec![key.public_key().clone()]);
        let verifier = CallVerifier::new(ISSUER, BASE, 30).unwrap();
        let verify = |path: &str, route: Option<Value>| {
            let call = OutgoingCall {
                method: "GET",
                base_url: BASE,
                path,
                query: Some("a=/routes/x"),
                body: b"",
                content_type: None,
                idempotency_key: None,
                access_token: None,
            };
            let subject = CallSubject {
                issuer: ISSUER,
                install_id: "i",
                tenant_id: "t",
                tenant_slug: "acme",
                caller: None,
                route: None,
            };
            let claims = CallClaims::bind(subject, &call, 1_000, 30, "jti".to_owned());
            let mut claims = serde_json::to_value(&claims).unwrap();
            if let Some(route) = route {
                claims["route"] = route;
            }
            let authorization = format!("Bearer {}", key.sign(CALL_TYP, &claims).unwrap());
            let url = claims["htu"].as_str().unwrap().to_owned();
            let request = CallRequest {
                method: "GET",
                url: &url,
                authorization: Some(&authorization),
                content_type: None,
                idempotency_key: None,
                access_token: None,
                body: b"",
            };
            verifier.verify_with(&request, &keys, 1_000, &MemoryReplayGuard::default())
        };
        let good = serde_json::json!({"key": "plans", "url": "https://platform.example.com/acme/modules/x/plans"});
        assert!(verify("/routes/plans", Some(good.clone())).is_ok());
        // A query that names `/routes` does not make a route path.
        assert!(verify("/health", None).is_ok());
        assert_eq!(
            verify("/health", Some(good)).unwrap_err(),
            refuse(Check::M14, "route claim off a route path")
        );
        assert_eq!(
            verify("/routes/plans", None).unwrap_err(),
            refuse(Check::M14, "route path without a route claim")
        );
        for malformed in [
            serde_json::json!("plans"),
            serde_json::json!({"key": "plans"}),
            serde_json::json!({"key": "plans", "url": 7}),
            serde_json::json!({"key": "plans", "url": "https://x", "extra": true}),
            Value::Null,
        ] {
            assert_eq!(
                verify("/routes/plans", Some(malformed)).unwrap_err(),
                refuse(Check::M14, "route claim malformed")
            );
        }
    }

    #[test]
    fn a_replayed_jti_is_refused_after_the_first_admission() {
        let vectors = vectors();
        let verifier = verifier(&vectors);
        let keys = KeySet::from_value(&vectors["jwks"]).unwrap();
        let vector = &vectors["vectors"][0];
        let owned = Owned::of(vector);
        let now = vector["now"].as_i64().unwrap();
        let guard = MemoryReplayGuard::default();
        assert!(verifier.verify_with(&owned.request(), &keys, now, &guard).is_ok());
        assert_eq!(
            verifier.verify_with(&owned.request(), &keys, now, &guard).unwrap_err(),
            refuse(Check::M12, "jti replayed")
        );
        // A refused call records nothing: the same jti is still new to another guard.
        let other = MemoryReplayGuard::default();
        let mut tampered = Owned::of(vector);
        tampered.body.push(b' ');
        assert!(verifier.verify_with(&tampered.request(), &keys, now, &other).is_err());
        assert!(verifier.verify_with(&owned.request(), &keys, now, &other).is_ok());
    }

    /// A source that panics: the lookup must never happen.
    struct NoLookup;

    impl KeySource for NoLookup {
        async fn fetch(&self) -> Result<crate::cache::Fetched, crate::cache::FetchError> {
            panic!("a key was looked up")
        }
    }

    #[tokio::test]
    async fn alg_none_and_hs256_fail_before_key_lookup() {
        let vectors = vectors();
        let verifier = verifier(&vectors);
        let cache = JwksCache::new(NoLookup);
        for name in ["alg-none", "alg-hs256"] {
            let vector = named(&vectors, name);
            let owned = Owned::of(vector);
            let verdict = verifier
                .verify(
                    &owned.request(),
                    &cache,
                    Intervals::MODULE,
                    vector["now"].as_i64().unwrap(),
                    &MemoryReplayGuard::default(),
                )
                .await;
            assert_eq!(verdict.unwrap_err(), refuse(Check::M2, "alg"), "{name}");
        }
    }

    const BASE: &str = "https://modules.example.com/example/api";
    const ISSUER: &str = "https://platform.example.com/api/modules";

    fn signed(key: &SigningKey, now: i64) -> (String, String) {
        let call = OutgoingCall {
            method: "GET",
            base_url: BASE,
            path: "/health",
            query: None,
            body: b"",
            content_type: None,
            idempotency_key: None,
            access_token: None,
        };
        let subject = CallSubject {
            issuer: ISSUER,
            install_id: "i",
            tenant_id: "t",
            tenant_slug: "acme",
            caller: None,
            route: None,
        };
        let claims = CallClaims::bind(subject, &call, now, 30, format!("jti-{now}"));
        (format!("Bearer {}", claims.sign(key).unwrap()), claims.htu)
    }

    fn body(keys: &[&SigningKey]) -> Vec<u8> {
        let set = KeySet::new(keys.iter().map(|k| k.public_key().clone()).collect());
        serde_json::to_vec(&set.document()).unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn jwks_cache_unknown_kid_single_flight() {
        let (old, _) = SigningKey::generate().unwrap();
        let (rotated, _) = SigningKey::generate().unwrap();
        let source = Arc::new(FakeSource::serving(&body(&[&old])));
        let cache = Arc::new(JwksCache::new(source.clone()));
        cache.refresh().await.unwrap();
        // Core rotated: the next answer lists the new key, and fetching it takes a while.
        source.serve(&body(&[&rotated, &old]));
        *source.delay.lock().unwrap() = Duration::from_millis(200);
        let verifier = Arc::new(CallVerifier::new(ISSUER, BASE, 30).unwrap());
        let guard = Arc::new(MemoryReplayGuard::default());
        let mut calls = tokio::task::JoinSet::new();
        for n in 0..16 {
            let (cache, verifier, guard) = (cache.clone(), verifier.clone(), guard.clone());
            let (authorization, url) = signed(&rotated, 1_000 + n);
            calls.spawn(async move {
                let request = CallRequest {
                    method: "GET",
                    url: &url,
                    authorization: Some(&authorization),
                    content_type: None,
                    idempotency_key: None,
                    access_token: None,
                    body: b"",
                };
                verifier
                    .verify(&request, &cache, Intervals::MODULE, 1_000 + n, guard.as_ref())
                    .await
                    .map(|_| ())
            });
        }
        while let Some(result) = calls.join_next().await {
            assert_eq!(result.unwrap(), Ok(()));
        }
        // Sixteen calls signed with an unknown kid: one refetch for all of them.
        assert_eq!(source.fetches(), 2);
        // A forged kid within the minimum interval refetches nothing and is refused.
        let (forged, _) = SigningKey::generate().unwrap();
        let (authorization, url) = signed(&forged, 2_000);
        let request = CallRequest {
            method: "GET",
            url: &url,
            authorization: Some(&authorization),
            content_type: None,
            idempotency_key: None,
            access_token: None,
            body: b"",
        };
        let verdict = verifier
            .verify(&request, &cache, Intervals::MODULE, 2_000, guard.as_ref())
            .await;
        assert_eq!(verdict.unwrap_err(), refuse(Check::M3, "unknown kid"));
        assert_eq!(source.fetches(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn failed_refresh_with_unknown_kid_is_unavailable() {
        let (known, _) = SigningKey::generate().unwrap();
        let (unknown, _) = SigningKey::generate().unwrap();
        let source = Arc::new(FakeSource::serving(&body(&[&known])));
        let cache = JwksCache::new(source.clone());
        cache.refresh().await.unwrap();
        source.fail();
        let verifier = CallVerifier::new(ISSUER, BASE, 30).unwrap();
        let guard = MemoryReplayGuard::default();
        let verify = |authorization: String, url: String, now: i64| {
            let (verifier, cache, guard) = (&verifier, &cache, &guard);
            async move {
                let request = CallRequest {
                    method: "GET",
                    url: &url,
                    authorization: Some(&authorization),
                    content_type: None,
                    idempotency_key: None,
                    access_token: None,
                    body: b"",
                };
                verifier.verify(&request, cache, Intervals::MODULE, now, guard).await
            }
        };
        let (authorization, url) = signed(&unknown, 1_000);
        let verdict = verify(authorization, url, 1_000).await;
        assert_eq!(verdict.unwrap_err(), CallError::Unavailable);
        assert_eq!(CallError::Unavailable.status(), 503);
        // The old set is kept: a call signed with a known key still verifies.
        let (authorization, url) = signed(&known, 1_001);
        assert!(verify(authorization, url, 1_001).await.is_ok());
        // Once the issuer answers again (after the minimum interval), the unknown kid is a 401.
        source.serve(&body(&[&known]));
        tokio::time::advance(Duration::from_secs(10)).await;
        let (authorization, url) = signed(&unknown, 1_002);
        let verdict = verify(authorization, url, 1_002).await.unwrap_err();
        assert_eq!(verdict, refuse(Check::M3, "unknown kid"));
        assert_eq!(verdict.status(), 401);
    }

    #[test]
    fn the_verifier_needs_a_normalized_audience_and_a_bounded_skew() {
        assert_eq!(
            CallVerifier::new(ISSUER, "https://Modules.example.com/api/", 30).unwrap_err(),
            ConfigError::Audience
        );
        assert_eq!(CallVerifier::new(ISSUER, BASE, 31).unwrap_err(), ConfigError::Skew);
        assert!(
            CallVerifier::new(ISSUER, "kn-native://kn-notify", 30)
                .unwrap()
                .is_native()
        );
        for bad in [
            "kn-native://",
            "kn-native://KN",
            "kn-native://kn-notify/",
            "kn-native://a",
            "http://kn-notify",
        ] {
            assert_eq!(
                CallVerifier::new(ISSUER, bad, 30).unwrap_err(),
                ConfigError::Audience,
                "{bad}"
            );
        }
        assert_eq!(
            CallVerifier::new(ISSUER, BASE, 0).unwrap().jwks_url(),
            "https://platform.example.com/api/modules/.well-known/jwks.json"
        );
    }

    #[test]
    fn the_replay_guard_forgets_expired_entries() {
        let guard = MemoryReplayGuard::default();
        assert!(guard.admit("a", 100, 50));
        assert!(!guard.admit("a", 100, 60));
        assert!(guard.admit("a", 200, 101));
    }
}
