//! Core's principal grant request (spec p4/02 C20; kn-protocol
//! `schemas/modules/principal-grant.v1.schema.json`): the RFC 7523 assertion core sends to
//! kn-identity's `POST /internal/oauth2/token`.
//!
//! [`verify`] runs C20's checks (3) to (5): the header before any key lookup, the `kid` in core's
//! `principal-grant` keys, the signature. kn-identity runs (6) onwards on the returned claims
//! with its own clock, tenants and principals ([`GrantClaims::check_time`] is (7)).
//!
//! Kn-dev spec p5/01 C7 adds the delegation grant request (`schemas/modules/
//! delegation-grant.v1.schema.json`): the same endpoint, ring and lifetime, `typ`
//! [`DELEGATION_TYP`], for a delegated token of a caller through an install's principal.
//! Kn-dev spec p5/01 C24 adds the optional `acting` claim to the principal grant request: the
//! principal token is for one acting route call of a caller ([`Acting`]), and kn-identity checks
//! the caller and caps the token's `exp` at `acting.max_exp`.
//!
//! [`verify_any`] dispatches on `typ`: a principal grant, a delegation grant, or `invalid_grant`.

use serde::{Deserialize, Serialize};

use crate::cache::{Intervals, JwksCache, KeyLookup, KeySource};
use crate::jws::{DecodeError, HeaderError, KeyError, SigningKey, check_header, decode};

/// The grant request's `typ`.
pub const GRANT_TYP: &str = "kn-principal-grant+jwt";

/// The delegation grant request's `typ` (kn-dev spec p5/01 C7).
pub const DELEGATION_TYP: &str = "kn-delegation-grant+jwt";

/// The longest `min_lifetime` a delegation grant request asks for: the longest delegated token.
pub const MAX_MIN_LIFETIME_SECONDS: i64 = 900;

/// The grant request's `iss`.
pub const GRANT_ISSUER: &str = "kn-core";

/// The grant type (RFC 7523 §2.1).
pub const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// The largest grant request kn-identity reads (the form's `assertion` cap).
pub const MAX_GRANT_BYTES: usize = 8 * 1024;

/// The grant request's lifetime core signs (`exp = iat + 30`).
pub const GRANT_LIFETIME_SECONDS: i64 = 30;

/// The longest `exp − iat` kn-identity admits.
pub const MAX_GRANT_LIFETIME_SECONDS: i64 = 60;

/// How far ahead `iat` may be (C20 (7)).
pub const MAX_GRANT_IAT_AHEAD_SECONDS: i64 = 5;

/// The claims (C20).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantClaims {
    /// [`GRANT_ISSUER`].
    pub iss: String,
    /// The service principal's user id.
    pub sub: String,
    /// `{issuer base}/{slug}` of the principal's tenant.
    pub aud: String,
    /// The principal's tenant.
    pub tenant_id: String,
    /// Issued at, Unix seconds.
    pub iat: i64,
    /// `iat + 30`.
    pub exp: i64,
    /// A random UUIDv4.
    pub jti: String,
    /// The acting route call the token is for (kn-dev spec p5/01 C24): absent on every other
    /// principal grant request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acting: Option<Acting>,
}

/// A principal grant request's `acting` claim (kn-dev spec p5/01 C24): the token travels beside
/// the caller's delegated token on one acting route that declares `principal`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acting {
    /// The caller's user id: an `INTERNAL` or `PORTAL` user of the tenant, `ACTIVE`, not `sub`.
    pub caller: String,
    /// The install whose principal `sub` is.
    pub tenant_module_id: String,
    /// The route's key.
    pub route: String,
    /// The latest `exp` the token may have (Unix seconds): the delegated token's expiry.
    pub max_exp: i64,
}

impl GrantClaims {
    /// The claims for `principal` of `tenant_id` at the issuer `audience`, issued at `iat`.
    pub fn new(principal: &str, tenant_id: &str, audience: &str, iat: i64, jti: String) -> Self {
        Self {
            iss: GRANT_ISSUER.to_owned(),
            sub: principal.to_owned(),
            aud: audience.to_owned(),
            tenant_id: tenant_id.to_owned(),
            iat,
            exp: iat + GRANT_LIFETIME_SECONDS,
            jti,
            acting: None,
        }
    }

    /// These claims for one acting route call (kn-dev spec p5/01 C24).
    #[must_use]
    pub fn acting(mut self, acting: Acting) -> Self {
        self.acting = Some(acting);
        self
    }

    /// The compact JWS of these claims, signed by `key` (the `principal-grant` ring's `current`).
    pub fn sign(&self, key: &SigningKey) -> Result<String, KeyError> {
        key.sign(GRANT_TYP, self)
    }

    /// C20 (7): `exp` after `now`, `iat` at most 5 s ahead, `exp − iat` at most 60.
    pub fn check_time(&self, now: i64) -> bool {
        self.exp > now
            && self.iat <= now + MAX_GRANT_IAT_AHEAD_SECONDS
            && self.exp - self.iat <= MAX_GRANT_LIFETIME_SECONDS
            && self.exp >= self.iat
    }
}

/// The actor of a delegation grant request: the install's service principal (RFC 8693 §4.1).
/// A nested `act` is not a member, so it is malformed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Actor {
    /// The principal's user id.
    pub sub: String,
}

/// The credential a delegated token is minted from (kn-dev spec p5/01 C9), with its `exp`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum GrantSource {
    /// The caller's access token, by its `jti`; kn-identity checks it.
    AccessToken {
        /// The access token's `jti`.
        jti: String,
        /// Its `exp`, Unix seconds.
        exp: i64,
    },
    /// The caller's PAT, by its id; core checked it.
    Pat {
        /// The PAT's id.
        id: String,
        /// Its `expiresAt`, Unix seconds.
        exp: i64,
    },
}

impl GrantSource {
    /// `access-token` or `pat`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::AccessToken { .. } => "access-token",
            Self::Pat { .. } => "pat",
        }
    }

    /// The source's `exp`.
    pub fn exp(&self) -> i64 {
        match self {
            Self::AccessToken { exp, .. } | Self::Pat { exp, .. } => *exp,
        }
    }

    /// The access token's `jti` or the PAT's id.
    pub fn reference(&self) -> &str {
        match self {
            Self::AccessToken { jti, .. } => jti,
            Self::Pat { id, .. } => id,
        }
    }
}

/// The delegation grant request's claims (kn-dev spec p5/01 C7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationClaims {
    /// [`GRANT_ISSUER`].
    pub iss: String,
    /// The caller's user id.
    pub sub: String,
    /// The install's service principal.
    pub act: Actor,
    /// `{issuer base}/{slug}` of the tenant.
    pub aud: String,
    /// The tenant.
    pub tenant_id: String,
    /// The install whose principal acts.
    pub tenant_module_id: String,
    /// The caller's credential.
    pub source: GrantSource,
    /// The source credential's org assignment (kn-dev spec p9/02 R18; kn-protocol
    /// `delegation-grant.v1` `claims.org_assignment`): kn-identity mints only when it equals the
    /// source's own binding, and the delegated token carries it.
    pub org_assignment: String,
    /// The shortest life, in seconds, the token must have: the route's `timeoutMs`, rounded up.
    pub min_lifetime: i64,
    /// Issued at, Unix seconds.
    pub iat: i64,
    /// `iat + 30`.
    pub exp: i64,
    /// A random UUIDv4.
    pub jti: String,
    /// The resource URI the source token is bound to (kn-dev spec p8/07 C6, C21; kn-protocol
    /// `delegation-grant.v1` `claims.resource`): present exactly when the source is a resource
    /// token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

/// The parts of a delegation grant request core fills in.
#[derive(Clone, Debug)]
pub struct DelegationRequest<'a> {
    /// The caller.
    pub caller: &'a str,
    /// The install's principal.
    pub principal: &'a str,
    /// The tenant.
    pub tenant_id: &'a str,
    /// The install.
    pub tenant_module_id: &'a str,
    /// The tenant's issuer.
    pub audience: &'a str,
    /// The caller's credential.
    pub source: GrantSource,
    /// The source's org assignment (kn-dev spec p9/02).
    pub org_assignment: &'a str,
    /// Seconds.
    pub min_lifetime: i64,
    /// The source's resource URI, when the source is a resource token (kn-dev spec p8/07 C6).
    pub resource: Option<&'a str>,
}

impl DelegationClaims {
    /// The claims of `request`, issued at `iat`.
    pub fn new(request: DelegationRequest<'_>, iat: i64, jti: String) -> Self {
        Self {
            iss: GRANT_ISSUER.to_owned(),
            sub: request.caller.to_owned(),
            act: Actor {
                sub: request.principal.to_owned(),
            },
            aud: request.audience.to_owned(),
            tenant_id: request.tenant_id.to_owned(),
            tenant_module_id: request.tenant_module_id.to_owned(),
            source: request.source,
            org_assignment: request.org_assignment.to_owned(),
            min_lifetime: request.min_lifetime,
            iat,
            exp: iat + GRANT_LIFETIME_SECONDS,
            jti,
            resource: request.resource.map(str::to_owned),
        }
    }

    /// The compact JWS of these claims, signed by `key` (the `principal-grant` ring's `current`).
    pub fn sign(&self, key: &SigningKey) -> Result<String, KeyError> {
        key.sign(DELEGATION_TYP, self)
    }

    /// C20 (7), as for a principal grant.
    pub fn check_time(&self, now: i64) -> bool {
        self.exp > now
            && self.iat <= now + MAX_GRANT_IAT_AHEAD_SECONDS
            && self.exp - self.iat <= MAX_GRANT_LIFETIME_SECONDS
            && self.exp >= self.iat
    }
}

/// A verified grant request of either kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Grant {
    /// `kn-principal-grant+jwt` (spec p4/02 C19).
    Principal(GrantClaims),
    /// `kn-delegation-grant+jwt` (kn-dev spec p5/01 C7).
    Delegation(DelegationClaims),
}

/// Why a grant request failed C20 (3) to (5). Every reason but [`GrantError::Unavailable`] is
/// `invalid_grant`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum GrantError {
    /// Not a compact JWS of at most 8 KiB, or claims that are not the contract's.
    #[error("malformed")]
    Malformed,
    /// (3) the header.
    #[error("header: {0}")]
    Header(HeaderError),
    /// (4) the `kid` is not one of core's keys.
    #[error("unknown kid")]
    UnknownKid,
    /// (4) the `kid` is unknown and the last refresh failed: `503` `temporarily_unavailable`.
    #[error("core's keys are unavailable")]
    Unavailable,
    /// (5) the signature.
    #[error("signature")]
    Signature,
}

impl GrantError {
    /// A short label for the `security` line and the outcome metric.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Header(HeaderError::Typ) => "typ",
            Self::Header(HeaderError::Alg) => "alg",
            Self::Header(HeaderError::Crit) => "crit",
            Self::Header(HeaderError::Kid) => "kid",
            Self::UnknownKid => "unknown_kid",
            Self::Unavailable => "keys_unavailable",
            Self::Signature => "signature",
        }
    }
}

/// C20 (3) to (5) on `assertion`, the key from `keys` (core's `principal-grant` JWKS). Answers the
/// claims; kn-identity checks (6) onwards. Only a principal grant: [`verify_any`] takes either.
pub async fn verify<S: KeySource>(
    assertion: &str,
    keys: &JwksCache<S>,
    intervals: Intervals,
) -> Result<GrantClaims, GrantError> {
    let claims = verified(assertion, keys, intervals, GRANT_TYP).await?;
    serde_json::from_value(serde_json::Value::Object(claims)).map_err(|_| GrantError::Malformed)
}

/// [`verify`] for either request, by its `typ` (kn-dev spec p5/01 C7): `kn-principal-grant+jwt`
/// or `kn-delegation-grant+jwt`; any other `typ` is [`HeaderError::Typ`]. The header is checked
/// before any key lookup, and the claims must be exactly the `typ`'s.
pub async fn verify_any<S: KeySource>(
    assertion: &str,
    keys: &JwksCache<S>,
    intervals: Intervals,
) -> Result<Grant, GrantError> {
    let decoded = decode(assertion, MAX_GRANT_BYTES).map_err(|error| match error {
        DecodeError::TooLarge | DecodeError::Malformed => GrantError::Malformed,
    })?;
    let typ = decoded.header.get("typ").and_then(serde_json::Value::as_str);
    let delegation = typ.is_some_and(|typ| typ.eq_ignore_ascii_case(DELEGATION_TYP));
    let expected = if delegation { DELEGATION_TYP } else { GRANT_TYP };
    let claims = finish(decoded, keys, intervals, expected).await?;
    let claims = serde_json::Value::Object(claims);
    if delegation {
        serde_json::from_value(claims).map(Grant::Delegation)
    } else {
        serde_json::from_value(claims).map(Grant::Principal)
    }
    .map_err(|_| GrantError::Malformed)
}

async fn verified<S: KeySource>(
    assertion: &str,
    keys: &JwksCache<S>,
    intervals: Intervals,
    typ: &str,
) -> Result<serde_json::Map<String, serde_json::Value>, GrantError> {
    let decoded = decode(assertion, MAX_GRANT_BYTES).map_err(|error| match error {
        DecodeError::TooLarge | DecodeError::Malformed => GrantError::Malformed,
    })?;
    finish(decoded, keys, intervals, typ).await
}

async fn finish<S: KeySource>(
    decoded: crate::jws::Decoded,
    keys: &JwksCache<S>,
    intervals: Intervals,
    typ: &str,
) -> Result<serde_json::Map<String, serde_json::Value>, GrantError> {
    let kid = check_header(&decoded.header, typ).map_err(GrantError::Header)?;
    let key = match keys.key(kid, intervals).await {
        KeyLookup::Found(key) => key,
        KeyLookup::Unknown => return Err(GrantError::UnknownKid),
        KeyLookup::Unavailable => return Err(GrantError::Unavailable),
    };
    if !decoded.verifies_with(&key) {
        return Err(GrantError::Signature);
    }
    Ok(decoded.claims)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::cache::testing::FakeSource;
    use crate::call::{CallClaims, CallSubject, OutgoingCall};
    use crate::jwk::KeySet;

    const INTERVALS: Intervals = Intervals {
        refresh: Duration::from_secs(300),
        min_refresh: Duration::from_secs(10),
    };

    fn cache(keys: &[&SigningKey]) -> JwksCache<Arc<FakeSource>> {
        let set = KeySet::new(keys.iter().map(|k| k.public_key().clone()).collect());
        JwksCache::new(Arc::new(FakeSource::serving(
            &serde_json::to_vec(&set.document()).unwrap(),
        )))
    }

    fn claims() -> GrantClaims {
        GrantClaims::new(
            "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0804",
            "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0701",
            "https://auth.example.com/acme",
            1_000,
            "8d1f2e3a-4b5c-4d6e-8f70-91a2b3c4d5e6".to_owned(),
        )
    }

    #[tokio::test]
    async fn a_signed_grant_verifies_and_round_trips() {
        let (key, _) = SigningKey::generate().unwrap();
        let keys = cache(&[&key]);
        let token = claims().sign(&key).unwrap();
        assert_eq!(verify(&token, &keys, INTERVALS).await.unwrap(), claims());
        assert_eq!(claims().exp, 1_030);
    }

    /// Kn-dev spec p5/01 C24: `acting` round-trips, is absent without it, and refuses unknown
    /// members.
    #[tokio::test]
    async fn an_acting_grant_round_trips() {
        let (key, _) = SigningKey::generate().unwrap();
        let keys = cache(&[&key]);
        let acting = claims().acting(Acting {
            caller: "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0a01".to_owned(),
            tenant_module_id: "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0806".to_owned(),
            route: "checkout".to_owned(),
            max_exp: 1_300,
        });
        let token = acting.sign(&key).unwrap();
        assert_eq!(verify(&token, &keys, INTERVALS).await.unwrap(), acting);
        assert!(serde_json::to_value(claims()).unwrap().get("acting").is_none());
        let mut extra = serde_json::to_value(&acting).unwrap();
        extra["acting"]["extra"] = serde_json::json!(1);
        assert!(serde_json::from_value::<GrantClaims>(extra).is_err());
    }

    #[tokio::test]
    async fn a_module_call_assertion_is_never_a_grant() {
        let (key, _) = SigningKey::generate().unwrap();
        let keys = cache(&[&key]);
        let call = OutgoingCall {
            method: "GET",
            base_url: "https://modules.example.com",
            path: "/health",
            query: None,
            body: b"",
            content_type: None,
            idempotency_key: None,
            access_token: None,
            principal_token: None,
        };
        let subject = CallSubject {
            issuer: "https://platform.example.com/api/modules",
            install_id: "i",
            tenant_id: "t",
            tenant_slug: "acme",
            caller: None,
            route: None,
        };
        let assertion = CallClaims::bind(subject, &call, 1_000, 30, "j".to_owned())
            .sign(&key)
            .unwrap();
        assert_eq!(
            verify(&assertion, &keys, INTERVALS).await.unwrap_err(),
            GrantError::Header(HeaderError::Typ)
        );
        // The right typ signed by a key core's grant ring does not list (a module-call key).
        let (module_call_key, _) = SigningKey::generate().unwrap();
        let token = claims().sign(&module_call_key).unwrap();
        assert_eq!(
            verify(&token, &keys, INTERVALS).await.unwrap_err(),
            GrantError::UnknownKid
        );
    }

    #[tokio::test]
    async fn a_tampered_or_unparsable_grant_is_refused() {
        let (key, _) = SigningKey::generate().unwrap();
        let keys = cache(&[&key]);
        let token = claims().sign(&key).unwrap();
        let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
        let mut other = claims();
        other.sub = "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0999".to_owned();
        parts[1] = crate::b64url(serde_json::to_vec(&other).unwrap());
        assert_eq!(
            verify(&parts.join("."), &keys, INTERVALS).await.unwrap_err(),
            GrantError::Signature
        );
        assert_eq!(
            verify("a.b", &keys, INTERVALS).await.unwrap_err(),
            GrantError::Malformed
        );
        let extra = key
            .sign(GRANT_TYP, &serde_json::json!({"iss": "kn-core", "scope": "x"}))
            .unwrap();
        assert_eq!(
            verify(&extra, &keys, INTERVALS).await.unwrap_err(),
            GrantError::Malformed
        );
    }

    /// kn-dev spec p8/07 C6: `resource` is serialized only when the source is a resource token.
    #[test]
    fn delegation_resource_only_when_present() {
        let plain = serde_json::to_value(delegation()).unwrap();
        assert!(plain.get("resource").is_none());
        let mut bound = delegation();
        bound.resource = Some("https://app.example.test/acme/modules/kn-mcp".to_owned());
        let value = serde_json::to_value(&bound).unwrap();
        assert_eq!(value["resource"], "https://app.example.test/acme/modules/kn-mcp");
        assert_eq!(serde_json::from_value::<DelegationClaims>(value).unwrap(), bound);
    }

    fn delegation() -> DelegationClaims {
        DelegationClaims::new(
            DelegationRequest {
                caller: "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0802",
                principal: "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0804",
                tenant_id: "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0701",
                tenant_module_id: "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0901",
                audience: "https://auth.example.com/acme",
                source: GrantSource::AccessToken {
                    jti: "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0a01".to_owned(),
                    exp: 4_600,
                },
                org_assignment: "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0b01",
                min_lifetime: 35,
                resource: None,
            },
            1_000,
            "8d1f2e3a-4b5c-4d6e-8f70-91a2b3c4d5e7".to_owned(),
        )
    }

    #[tokio::test]
    async fn verify_any_dispatches_on_typ() {
        let (key, _) = SigningKey::generate().unwrap();
        let keys = cache(&[&key]);
        let principal = claims().sign(&key).unwrap();
        assert_eq!(
            verify_any(&principal, &keys, INTERVALS).await.unwrap(),
            Grant::Principal(claims())
        );
        let delegated = delegation().sign(&key).unwrap();
        assert_eq!(
            verify_any(&delegated, &keys, INTERVALS).await.unwrap(),
            Grant::Delegation(delegation())
        );
        // A delegation grant is never a principal grant.
        assert_eq!(
            verify(&delegated, &keys, INTERVALS).await.unwrap_err(),
            GrantError::Header(HeaderError::Typ)
        );
        // Another typ.
        let other = key.sign("JWT", &delegation()).unwrap();
        assert_eq!(
            verify_any(&other, &keys, INTERVALS).await.unwrap_err(),
            GrantError::Header(HeaderError::Typ)
        );
        // A principal grant's claims under the delegation typ, and the reverse.
        let swapped = key.sign(DELEGATION_TYP, &claims()).unwrap();
        assert_eq!(
            verify_any(&swapped, &keys, INTERVALS).await.unwrap_err(),
            GrantError::Malformed
        );
        let swapped = key.sign(GRANT_TYP, &delegation()).unwrap();
        assert_eq!(
            verify_any(&swapped, &keys, INTERVALS).await.unwrap_err(),
            GrantError::Malformed
        );
    }

    #[tokio::test]
    async fn a_nested_act_or_an_unknown_source_is_malformed() {
        let (key, _) = SigningKey::generate().unwrap();
        let keys = cache(&[&key]);
        let mut nested = serde_json::to_value(delegation()).unwrap();
        nested["act"]["act"] = serde_json::json!({"sub": "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0805"});
        let token = key.sign(DELEGATION_TYP, &nested).unwrap();
        assert_eq!(
            verify_any(&token, &keys, INTERVALS).await.unwrap_err(),
            GrantError::Malformed
        );
        for source in [
            serde_json::json!({"type": "run", "id": "r", "exp": 4_600}),
            serde_json::json!({"type": "pat", "jti": "j", "exp": 4_600}),
            serde_json::json!({"type": "access-token", "jti": "j", "exp": 4_600, "scope": "x"}),
        ] {
            let mut claims = serde_json::to_value(delegation()).unwrap();
            claims["source"] = source.clone();
            let token = key.sign(DELEGATION_TYP, &claims).unwrap();
            assert_eq!(
                verify_any(&token, &keys, INTERVALS).await.unwrap_err(),
                GrantError::Malformed,
                "{source}"
            );
        }
        let mut pat = delegation();
        pat.source = GrantSource::Pat {
            id: "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0b01".to_owned(),
            exp: 9_000,
        };
        let token = pat.sign(&key).unwrap();
        let Grant::Delegation(found) = verify_any(&token, &keys, INTERVALS).await.unwrap() else {
            panic!("a delegation grant");
        };
        assert_eq!((found.source.kind(), found.source.exp()), ("pat", 9_000));
    }

    #[test]
    fn the_time_check_is_c20_7() {
        let grant = claims();
        assert!(grant.check_time(1_000));
        assert!(grant.check_time(995)); // iat 5 s ahead.
        assert!(!grant.check_time(994));
        assert!(!grant.check_time(1_030)); // exp not after now.
        let mut long = claims();
        long.exp = long.iat + 61;
        assert!(!long.check_time(1_000));
        let mut backwards = claims();
        backwards.exp = backwards.iat - 1;
        assert!(!backwards.check_time(backwards.exp - 1));
    }
}
