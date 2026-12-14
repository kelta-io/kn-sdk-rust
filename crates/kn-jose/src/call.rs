//! The module-call assertion (spec p4/02 C7–C10; kn-protocol
//! `schemas/modules/module-call-assertion.v1.schema.json`): its claims, the base-URL rules of C9
//! and signing.
//!
//! A native module (kn-dev spec p4/07 C15) is called with the same assertion, signed for its
//! native base `kn-native://<module id>` ([`native_base`]): `aud` is the native base, `htu` the
//! native base followed by the path below the native address and the query
//! ([`native_request_url`]), `sub` the module id, and no `Kn-Access-Token` (so no `ath`). The one
//! call without a tenant is a native module's platform-scope credential test
//! ([`CallClaims::bind_platform`]).
//!
//! An installed native version's route call (kn-dev spec p5/14 C2) is the other kind of native
//! call: [`CallClaims::bind`] with the native base, `sub` the install id ([`is_install_id`]), the
//! tenant claims, and `Kn-Access-Token` bound by `ath`, as an `http` install's route call. A
//! native verifier tells the two apart by `sub` ([`is_installed_native_call`]), and each fails the
//! other's check.
//!
//! An acting route that declares `principal` (kn-dev spec p5/01 C25, C27) carries a second token:
//! the install's principal token in `Kn-Principal-Token`, bound by `pth` as `Kn-Access-Token` is by
//! `ath`. `pth` is valid only on a route call whose `route` claim carries `actsFor`.

use serde::{Deserialize, Serialize};

use crate::jws::{KeyError, SigningKey};
use crate::sha256_b64url;

/// The assertion's `typ` (C7, RFC 8725 §3.11).
pub const CALL_TYP: &str = "kn-module-call+jwt";

/// `kpv`: the module protocol version (C8).
pub const PROTOCOL_VERSION: i64 = 2;

/// The longest `exp − iat` a module admits (M7).
pub const MAX_LIFETIME_SECONDS: i64 = 60;

/// The largest clock skew a module allows (M7).
pub const MAX_SKEW_SECONDS: i64 = 30;

/// The largest assertion a module reads (M1: 8 KiB).
pub const MAX_ASSERTION_BYTES: usize = 8 * 1024;

/// The user whose action caused a call (C8): information only, no authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Caller {
    /// The user's id; for [`USER_TYPE_SYSTEM`], the system module's id (kn-dev spec p4/07 C7).
    pub sub: String,
    /// `INTERNAL`, `PORTAL`, `SERVICE` or [`USER_TYPE_SYSTEM`].
    pub user_type: String,
    /// `initiator`, `run_as`, `owner` on a flow's action; [`SOURCE_PORT`] on a port call; absent
    /// off a flow and a port call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The module install a delegated request acted through (kn-dev spec p5/16 C2, the shape of
    /// spec p5/01 C18): present only on a direct action call a delegated token made, so a module
    /// can record "user via module". Information only, no authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<CallerVia>,
    /// The org node of the caller's binding (kn-dev spec p9/06 R43; the tenant's id at the root),
    /// set with [`Self::aid`] on a route call, a port call and a root run's module task whose
    /// caller has a binding; absent for one without (a guest, a system caller). Information for
    /// the module, which may scope its own state by it (a `self` route, R46); core decides nothing
    /// from a module's copy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nid: Option<String>,
    /// The org assignment of the caller's binding (kn-dev spec p9/06 R43), with [`Self::nid`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aid: Option<String>,
}

impl Caller {
    /// The org node the caller is bound at (kn-dev spec p9/06 R47), when the claim names one
    /// that is a UUID.
    pub fn node(&self) -> Option<uuid::Uuid> {
        self.nid.as_deref().and_then(|id| uuid::Uuid::parse_str(id).ok())
    }

    /// The org assignment the caller is bound by (kn-dev spec p9/06 R47), when the claim names
    /// one that is a UUID.
    pub fn assignment(&self) -> Option<uuid::Uuid> {
        self.aid.as_deref().and_then(|id| uuid::Uuid::parse_str(id).ok())
    }

    /// This caller with the binding `(node, assignment)`, or none (kn-dev spec p9/06 R43): the one
    /// way core fills [`Self::nid`] and [`Self::aid`], so they are always set together.
    #[must_use]
    pub fn bound(mut self, binding: Option<(uuid::Uuid, uuid::Uuid)>) -> Self {
        (self.nid, self.aid) = match binding {
            Some((node, assignment)) => (Some(node.to_string()), Some(assignment.to_string())),
            None => (None, None),
        };
        self
    }
}

/// The acting install of a delegated request (kn-dev spec p5/01 C18): its service principal's
/// user id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallerVia {
    /// Always [`VIA_MODULE`].
    #[serde(rename = "type")]
    pub kind: String,
    /// The install's service principal's user id.
    #[serde(rename = "userId")]
    pub user_id: String,
}

/// The `type` of a [`CallerVia`].
pub const VIA_MODULE: &str = "module";

/// The `user_type` of a system module's port call (kn-dev spec p4/07 C7): `sub` is its module id.
pub const USER_TYPE_SYSTEM: &str = "SYSTEM";

/// The `source` of a port call's caller (kn-dev spec p4/07 C7).
pub const SOURCE_PORT: &str = "port";

/// The scheme of a native base (kn-dev spec p4/07 C15). It is never `https`, so a native
/// assertion never passes an `http` module's `aud` check (M6), and the reverse.
pub const NATIVE_SCHEME: &str = "kn-native://";

/// The `scope` claim of the one platform-scope call (kn-dev spec p4/07 C15).
pub const PLATFORM_SCOPE: &str = "platform";

/// The path below the base of a credential test (kn-dev spec p4/07 C23), before its `{type}`.
pub const CREDENTIAL_TESTS_PATH: &str = "/credential-tests/";

/// `true` for a module id: `^[a-z][a-z0-9-]{1,62}$`.
pub fn is_module_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (2..=63).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// `true` for an install id: a UUID in its canonical lower-case hyphenated form.
pub fn is_install_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(b),
        })
}

/// `true` when a call with this `aud` and `sub` is an installed native call (kn-dev spec p5/14 C2,
/// C3): `aud` a native base and `sub` an install id, not the base's module id. Such a call carries
/// `Kn-Access-Token` and `ath`; a native module's own call (`sub` its module id) carries neither.
pub fn is_installed_native_call(aud: &str, sub: &str) -> bool {
    native_module_id(aud).is_some_and(|module_id| sub != module_id && is_install_id(sub))
}

/// The native base of `module_id`, `kn-native://<module id>`, or `None` when it is not a module
/// id.
pub fn native_base(module_id: &str) -> Option<String> {
    is_module_id(module_id).then(|| format!("{NATIVE_SCHEME}{module_id}"))
}

/// The module id of a native base, or `None` when `base` is not exactly one.
pub fn native_module_id(base: &str) -> Option<&str> {
    base.strip_prefix(NATIVE_SCHEME).filter(|id| is_module_id(id))
}

/// `true` when `base` is a native base.
pub fn is_native_base(base: &str) -> bool {
    native_module_id(base).is_some()
}

/// The URL a native module verifies (`htu`, C15): its native base, then what follows its native
/// address in `received` (the full URL the listener saw, path and query exactly as received).
/// `None` when `received` is not at or below `address` (a segment boundary: `/modules/a` is not
/// below `/modules/ab`) or the path below it does not start with `/`.
pub fn native_request_url(base: &str, address: &str, received: &str) -> Option<String> {
    let address = address.strip_suffix('/').unwrap_or(address);
    let rest = received.strip_prefix(address)?;
    if !(rest.starts_with('/') || rest.starts_with('?')) {
        return None;
    }
    Some(format!("{base}{rest}"))
}

/// `true` when `path` (below the base, no query) is a credential test's,
/// `/credential-tests/{type}` with `{type}` matching `^[a-z][a-z0-9-]{0,99}$`.
pub fn is_credential_test_path(path: &str) -> bool {
    path.strip_prefix(CREDENTIAL_TESTS_PATH).is_some_and(|kind| {
        let bytes = kind.as_bytes();
        (1..=100).contains(&bytes.len())
            && bytes[0].is_ascii_lowercase()
            && bytes[1..]
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    })
}

/// The route a route call serves (kn-dev spec p4/06 C14): on a call whose path is
/// `{base path}/routes` or below it, and only there ([`is_route_path`], M14).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteClaim {
    /// The matched entry's `key` in the version's `module-routes.json`.
    pub key: String,
    /// The public URL the caller used: `{platform.public-base-url}` and the request target.
    pub url: String,
    /// The client address the edge resolved: on a `public` route only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    /// The tenant's shell base (kn-dev spec p4/12 C33): `platform.ui-base-url`, else
    /// `platform.public-base-url`, joined with `/{slug}`. The base the caller's browser has the
    /// shell on, so a module builds a return URL from it and never from the caller's input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui: Option<String>,
    /// The install's resolved settings (kn-dev spec p4/12; spec p4/04 C21): on a route call of a
    /// version that declares settings. A route call's body is the caller's bytes, so its
    /// settings are signed here, where no caller can set them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<serde_json::Map<String, serde_json::Value>>,
    /// `caller` on a route that acts for its caller (kn-dev spec p5/01 C10): the call's
    /// `Kn-Access-Token` is a delegated token of the caller, in place of the principal token.
    #[serde(rename = "actsFor", default, skip_serializing_if = "Option::is_none")]
    pub acts_for: Option<ActsFor>,
    /// The call's absolute deadline, Unix epoch milliseconds (kn-dev spec p5/14 C18): the call's
    /// start plus the route's `timeoutMs`. A module stops its work and its platform calls there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<i64>,
}

/// Whom a route call acts for (kn-dev spec p5/01 C1): one value, `caller`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ActsFor {
    /// The signed-in caller.
    Caller,
}

/// The path below the base URL of every route call: `/routes`, then the request's rest.
pub const ROUTES_PATH: &str = "/routes";

/// M14's path rule: `path` (below the base URL, without a query) is `/routes` or below it. The
/// prefix ends at a segment boundary: `/routesx` is not a route path.
pub fn is_route_path(path: &str) -> bool {
    path.strip_prefix(ROUTES_PATH)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The claims of one call (C8), members in the contract's order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallClaims {
    /// `{platform.public-base-url}/api/modules`.
    pub iss: String,
    /// The install's normalized base URL (C9), or a native module's native base (kn-dev spec
    /// p4/07 C15).
    pub aud: String,
    /// The install id; on a native base, the module id, or the install id on an installed native
    /// call (kn-dev spec p5/14 C2, [`is_installed_native_call`]).
    pub sub: String,
    /// The install's tenant: on every call but the platform-scope credential test.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// That tenant's slug: on every call but the platform-scope credential test.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_slug: Option<String>,
    /// [`PROTOCOL_VERSION`].
    pub kpv: i64,
    /// The request method.
    pub htm: String,
    /// The base URL, the path below it, and `?query` when there is one ([`request_url`]).
    pub htu: String,
    /// [`sha256_b64url`] of the body bytes as sent; of the empty string without a body (C10).
    pub body_sha256: String,
    /// The `Content-Type` value, exactly when the call has a body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hct: Option<String>,
    /// The `Idempotency-Key` value, exactly when the call carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idk: Option<String>,
    /// [`sha256_b64url`] of the `Kn-Access-Token` value, exactly when the call carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ath: Option<String>,
    /// [`sha256_b64url`] of the `Kn-Principal-Token` value, exactly when the call carries one (kn-dev
    /// spec p5/01 C25): only on an acting route that declares `principal`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pth: Option<String>,
    /// Issued at, Unix seconds.
    pub iat: i64,
    /// `iat + modules.assertion.lifetime-seconds`.
    pub exp: i64,
    /// A random UUIDv4, new for each call.
    pub jti: String,
    /// The user whose action caused the call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller: Option<Caller>,
    /// The route, exactly on a route call (M14).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<RouteClaim>,
    /// [`PLATFORM_SCOPE`], exactly on a native module's platform-scope credential test (kn-dev
    /// spec p4/07 C15), which then has no `tenant_id` or `tenant_slug`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

/// Why [`CallClaims::bind_platform`] refuses a call: only a native module's
/// `POST {native base}/credential-tests/{type}`, without a query or a `Kn-Access-Token`, is
/// platform-scoped (kn-dev spec p4/07 C15).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("only a native module's POST /credential-tests/{{type}} is a platform-scope call")]
pub struct NotPlatformScope;

/// One call's request, as the platform sends it.
#[derive(Clone, Copy, Debug)]
pub struct OutgoingCall<'a> {
    /// The method, upper case.
    pub method: &'a str,
    /// The install's normalized base URL, or a native module's native base ([`native_base`]).
    pub base_url: &'a str,
    /// The path below the base URL, starting with `/` (already refused by [`path_escapes`]).
    pub path: &'a str,
    /// The query, without `?`.
    pub query: Option<&'a str>,
    /// The body bytes; empty without a body.
    pub body: &'a [u8],
    /// `Content-Type`, with a body.
    pub content_type: Option<&'a str>,
    /// `Idempotency-Key`.
    pub idempotency_key: Option<&'a str>,
    /// `Kn-Access-Token`: the principal's token. Never on a native module's own call (C15); always
    /// on an installed native call (kn-dev spec p5/14 C2).
    pub access_token: Option<&'a str>,
    /// `Kn-Principal-Token`: the install's acting principal token, beside the caller's delegated
    /// `access_token`, only on an acting route that declares `principal` (kn-dev spec p5/01 C25).
    pub principal_token: Option<&'a str>,
}

/// Who signs and for whom.
#[derive(Clone, Debug)]
pub struct CallSubject<'a> {
    /// `{platform.public-base-url}/api/modules`.
    pub issuer: &'a str,
    /// The install id; for a native module's own call, its module id (C15).
    pub install_id: &'a str,
    /// The tenant id.
    pub tenant_id: &'a str,
    /// The tenant slug.
    pub tenant_slug: &'a str,
    /// The causing user.
    pub caller: Option<Caller>,
    /// The route of a route call: `Some` exactly when the call's path is a route path
    /// ([`is_route_path`]); a module refuses any other combination (M14).
    pub route: Option<RouteClaim>,
}

impl CallClaims {
    /// The claims binding `call`, issued at `iat` for `lifetime_seconds`, with `jti`.
    pub fn bind(
        subject: CallSubject<'_>,
        call: &OutgoingCall<'_>,
        iat: i64,
        lifetime_seconds: i64,
        jti: String,
    ) -> Self {
        Self {
            iss: subject.issuer.to_owned(),
            aud: call.base_url.to_owned(),
            sub: subject.install_id.to_owned(),
            tenant_id: Some(subject.tenant_id.to_owned()),
            tenant_slug: Some(subject.tenant_slug.to_owned()),
            kpv: PROTOCOL_VERSION,
            htm: call.method.to_owned(),
            htu: request_url(call.base_url, call.path, call.query),
            body_sha256: sha256_b64url(call.body),
            hct: call.content_type.map(str::to_owned),
            idk: call.idempotency_key.map(str::to_owned),
            ath: call.access_token.map(sha256_b64url),
            pth: call.principal_token.map(sha256_b64url),
            iat,
            exp: iat + lifetime_seconds,
            jti,
            caller: subject.caller,
            route: subject.route,
            scope: None,
        }
    }

    /// The claims of a native module's platform-scope credential test (kn-dev spec p4/07 C15,
    /// C23): `call.base_url` the native base, `sub` its module id, `scope` [`PLATFORM_SCOPE`], no
    /// `tenant_id` or `tenant_slug`, no caller and no route. Anything but a `POST` to
    /// `/credential-tests/{type}` without a query or an access token is refused.
    pub fn bind_platform(
        issuer: &str,
        call: &OutgoingCall<'_>,
        iat: i64,
        lifetime_seconds: i64,
        jti: String,
    ) -> Result<Self, NotPlatformScope> {
        let module_id = native_module_id(call.base_url).ok_or(NotPlatformScope)?;
        if call.method != "POST"
            || call.query.is_some()
            || call.access_token.is_some()
            || call.principal_token.is_some()
            || !is_credential_test_path(call.path)
        {
            return Err(NotPlatformScope);
        }
        let subject = CallSubject {
            issuer,
            install_id: module_id,
            tenant_id: "",
            tenant_slug: "",
            caller: None,
            route: None,
        };
        Ok(Self {
            tenant_id: None,
            tenant_slug: None,
            scope: Some(PLATFORM_SCOPE.to_owned()),
            ..Self::bind(subject, call, iat, lifetime_seconds, jti)
        })
    }

    /// M14, as a module checks it: the `route` claim is present exactly when the call's path is
    /// a route path. Core checks this before it signs, so no call it sends is refused for it.
    pub fn route_matches_path(&self) -> bool {
        let below = self.htu.strip_prefix(self.aud.as_str()).unwrap_or(&self.htu);
        let path = below.split('?').next().unwrap_or(below);
        is_route_path(path) == self.route.is_some()
    }

    /// The compact JWS of these claims, signed by `key` with [`CALL_TYP`].
    pub fn sign(&self, key: &SigningKey) -> Result<String, KeyError> {
        key.sign(CALL_TYP, self)
    }
}

/// `htu` (C9): the base URL, then `path`, then `?` and `query` when present, byte for byte.
pub fn request_url(base_url: &str, path: &str, query: Option<&str>) -> String {
    match query {
        Some(query) => format!("{base_url}{path}?{query}"),
        None => format!("{base_url}{path}"),
    }
}

/// C9: the base URL as slice p4/01 stores it, or `None` when it cannot be one. WHATWG URL
/// serialization (scheme and host lower case, IDNA A-labels, the default port dropped, existing
/// percent-encoding kept), `https` only, no userinfo, query or fragment, then no trailing `/`.
pub fn normalize_base_url(input: &str) -> Option<String> {
    if input.contains('?') || input.contains('#') {
        return None;
    }
    let url = url::Url::parse(input).ok()?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.host().is_none()
    {
        return None;
    }
    let serialized = url.as_str();
    Some(serialized.strip_suffix('/').unwrap_or(serialized).to_owned())
}

/// C9: `true` when a path below the base URL could leave it: a `.` or `..` segment, in any
/// percent-encoded form, or an encoded `/` or `\`. Core refuses to sign such a call
/// (`MODULE_CALL_INVALID`).
pub fn path_escapes(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2f") || lower.contains("%5c") {
        return true;
    }
    lower
        .split('/')
        .any(|segment| matches!(segment, "." | ".." | "%2e" | "%2e%2e" | ".%2e" | "%2e."))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde_json::Value;

    use super::*;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../tests/fixtures/module-call-vectors.json")).unwrap()
    }

    #[test]
    fn base_urls_normalize_as_c9_says() {
        let vectors = vectors();
        for case in vectors["normalization"].as_array().unwrap() {
            let input = case["input"].as_str().unwrap();
            let expected = case["normalized"].as_str().map(str::to_owned);
            assert_eq!(normalize_base_url(input), expected, "{input}");
        }
        let audience = vectors["audience"].as_str().unwrap();
        assert_eq!(normalize_base_url(audience).as_deref(), Some(audience));
        // An empty query is still a query.
        assert_eq!(normalize_base_url("https://modules.example.com/api?"), None);
    }

    #[test]
    fn a_path_with_a_dot_segment_or_an_encoded_slash_escapes() {
        for case in vectors()["pathEscapes"].as_array().unwrap() {
            let path = case["path"].as_str().unwrap();
            assert_eq!(path_escapes(path), case["escapes"].as_bool().unwrap(), "{path}");
        }
        assert!(path_escapes("/a/.%2E/b"));
        assert!(path_escapes("/a/%2E./b"));
        assert!(!path_escapes("/a/.well-known/b"));
    }

    #[test]
    fn bound_claims_follow_the_headers() {
        let (key, _) = SigningKey::generate().unwrap();
        let subject = || CallSubject {
            issuer: "https://platform.example.com/api/modules",
            install_id: "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0806",
            tenant_id: "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0701",
            tenant_slug: "acme",
            caller: None,
            route: None,
        };
        let get = OutgoingCall {
            method: "GET",
            base_url: "https://modules.example.com/example/api",
            path: "/health",
            query: Some("b=2&a=1"),
            body: b"",
            content_type: None,
            idempotency_key: None,
            access_token: None,
            principal_token: None,
        };
        let claims = CallClaims::bind(subject(), &get, 100, 30, "j".to_owned());
        assert_eq!(claims.htu, "https://modules.example.com/example/api/health?b=2&a=1");
        assert_eq!(claims.body_sha256, sha256_b64url(b""));
        assert_eq!(claims.exp, 130);
        let json = serde_json::to_value(&claims).unwrap();
        assert!(claims.route_matches_path());
        for absent in ["hct", "idk", "ath", "caller", "route"] {
            assert!(json.get(absent).is_none(), "{absent}");
        }
        let post = OutgoingCall {
            method: "POST",
            path: "/lifecycle/installed",
            query: None,
            body: b"{}",
            content_type: Some("application/json"),
            idempotency_key: Some("k"),
            access_token: Some("a.b.c"),
            principal_token: None,
            ..get
        };
        let claims = CallClaims::bind(subject(), &post, 100, 30, "j".to_owned());
        assert_eq!(claims.ath.as_deref(), Some(sha256_b64url("a.b.c").as_str()));
        assert_eq!(claims.hct.as_deref(), Some("application/json"));
        let token = claims.sign(&key).unwrap();
        let decoded = crate::jws::decode(&token, MAX_ASSERTION_BYTES).unwrap();
        assert_eq!(decoded.header["typ"], CALL_TYP);
        assert_eq!(decoded.header.len(), 3);
        assert_eq!(
            serde_json::from_value::<CallClaims>(Value::Object(decoded.claims)).unwrap(),
            claims
        );
    }

    /// The claims of a vector's assertion.
    fn signed_claims(vector: &Value) -> CallClaims {
        let authorization = vector["request"]["headers"]["authorization"].as_str().unwrap();
        let token = authorization.strip_prefix("Bearer ").unwrap();
        let decoded = crate::jws::decode(token, MAX_ASSERTION_BYTES).unwrap();
        serde_json::from_value(Value::Object(decoded.claims)).unwrap()
    }

    #[test]
    fn native_base() {
        // kn-dev spec p4/07 C15: what core signs for a native module, against the vectors.
        let vectors = vectors();
        let base = vectors["native"]["base"].as_str().unwrap();
        let address = vectors["native"]["address"].as_str().unwrap();
        assert_eq!(crate::call::native_base("kn-notify").as_deref(), Some(base));
        assert_eq!(native_module_id(base), Some("kn-notify"));
        assert!(is_native_base(base));
        for bad in ["Kn-Notify", "k", "kn_notify", "kn-notify/x", ""] {
            assert_eq!(crate::call::native_base(bad), None, "{bad}");
        }
        assert!(!is_native_base("https://kn-notify"));
        assert!(!is_native_base("kn-native://kn-notify/ports"));
        // The native base is never a normalized `https` base URL, and the reverse.
        assert_eq!(normalize_base_url(base), None);
        assert!(!is_native_base(vectors["audience"].as_str().unwrap()));

        let mut native = 0;
        for vector in vectors["vectors"].as_array().unwrap() {
            let Some(received) = vector.get("receivedUrl").and_then(Value::as_str) else {
                continue;
            };
            let url = vector["request"]["url"].as_str().unwrap();
            if !url.starts_with(base) {
                continue;
            }
            // `htu` is the native base and what follows the native address, exactly as received.
            assert_eq!(native_request_url(base, address, received).as_deref(), Some(url));
            if !vector["expect"]["ok"].as_bool().unwrap() {
                continue;
            }
            let signed = signed_claims(vector);
            if is_installed_native_call(&signed.aud, &signed.sub) {
                // An installed native call: `native_sub_kinds`.
                continue;
            }
            native += 1;
            let headers = &vector["request"]["headers"];
            let body = STANDARD.decode(vector["request"]["body"].as_str().unwrap()).unwrap();
            let below = url.strip_prefix(base).unwrap();
            let (path, query) = match below.split_once('?') {
                Some((path, query)) => (path, Some(query)),
                None => (below, None),
            };
            let call = OutgoingCall {
                method: vector["request"]["method"].as_str().unwrap(),
                base_url: base,
                path,
                query,
                body: &body,
                content_type: headers["content-type"].as_str(),
                idempotency_key: headers["idempotency-key"].as_str(),
                access_token: None,
                principal_token: None,
            };
            let lifetime = signed.exp - signed.iat;
            let bound = if signed.scope.is_some() {
                CallClaims::bind_platform(&signed.iss, &call, signed.iat, lifetime, signed.jti.clone()).unwrap()
            } else {
                let subject = CallSubject {
                    issuer: &signed.iss,
                    install_id: "kn-notify",
                    tenant_id: signed.tenant_id.as_deref().unwrap(),
                    tenant_slug: signed.tenant_slug.as_deref().unwrap(),
                    caller: signed.caller.clone(),
                    route: None,
                };
                CallClaims::bind(subject, &call, signed.iat, lifetime, signed.jti.clone())
            };
            assert_eq!(bound, signed, "{}", vector["name"]);
            assert_eq!(bound.aud, base);
            assert!(bound.ath.is_none());
        }
        assert!(native >= 4, "the vectors' admitted native calls");

        // The address and the received URL meet at a segment boundary.
        assert_eq!(
            native_request_url(base, &format!("{address}/"), &format!("{address}/health")).as_deref(),
            Some("kn-native://kn-notify/health")
        );
        assert_eq!(native_request_url(base, address, &format!("{address}x/health")), None);
        assert_eq!(
            native_request_url(base, address, "http://other:1/modules/kn-notify/health"),
            None
        );
        assert_eq!(native_request_url(base, address, address), None);
    }

    #[test]
    fn native_sub_kinds() {
        // kn-dev spec p5/14 C2, C3: on a native base, `sub` is the module id (a native module's own
        // call) or an install id (an installed version's route call, which carries the token).
        assert!(is_install_id("019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0806"));
        for bad in [
            "019A3D6E-5F00-7C3A-9B1E-4D2F8A6C0806",
            "019a3d6e5f007c3a9b1e4d2f8a6c0806",
            "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c080",
            "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0806 ",
            "kn-notify",
            "",
        ] {
            assert!(!is_install_id(bad), "{bad}");
        }
        let base = "kn-native://kn-notify";
        let install = "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0806";
        assert!(is_installed_native_call(base, install));
        assert!(!is_installed_native_call(base, "kn-notify"));
        assert!(!is_installed_native_call(base, "kn-identity"));
        assert!(!is_installed_native_call(
            "https://modules.example.com/example/api",
            install
        ));

        // Core binds the installed vector's request to its claims with `bind`, as an `http`
        // install's route call, only the base being the native base.
        let vectors = vectors();
        let vector = vectors["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == "native-installed-route-call")
            .unwrap();
        let signed = signed_claims(vector);
        assert!(is_installed_native_call(&signed.aud, &signed.sub));
        let headers = &vector["request"]["headers"];
        let body = STANDARD.decode(vector["request"]["body"].as_str().unwrap()).unwrap();
        let url = vector["request"]["url"].as_str().unwrap();
        let call = OutgoingCall {
            method: vector["request"]["method"].as_str().unwrap(),
            base_url: base,
            path: url.strip_prefix(base).unwrap(),
            query: None,
            body: &body,
            content_type: headers["content-type"].as_str(),
            idempotency_key: None,
            access_token: headers["kn-access-token"].as_str(),
            principal_token: None,
        };
        let subject = CallSubject {
            issuer: &signed.iss,
            install_id: install,
            tenant_id: signed.tenant_id.as_deref().unwrap(),
            tenant_slug: signed.tenant_slug.as_deref().unwrap(),
            caller: signed.caller.clone(),
            route: signed.route.clone(),
        };
        let bound = CallClaims::bind(subject, &call, signed.iat, signed.exp - signed.iat, signed.jti.clone());
        assert_eq!(bound, signed);
        assert!(bound.ath.is_some() && bound.route_matches_path());

        // The two crossed vectors are refused (the verifier's M10).
        for (name, installed) in [
            ("native-installed-call-without-a-token", true),
            ("native-module-sub-with-ath", false),
        ] {
            let vector = vectors["vectors"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["name"] == name)
                .unwrap();
            assert_eq!(vector["expect"]["check"], "M10", "{name}");
            let signed = signed_claims(vector);
            assert_eq!(is_installed_native_call(&signed.aud, &signed.sub), installed, "{name}");
        }
    }

    #[test]
    fn pth_round_trips() {
        // Kn-dev spec p5/01 C25, C27: core binds `Kn-Principal-Token` by `pth` as it binds
        // `Kn-Access-Token` by `ath`; the vector's claims are what `bind` makes from its request.
        let vectors = vectors();
        let vector = vectors["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == "route-acting-with-principal-token")
            .unwrap();
        let signed = signed_claims(vector);
        let headers = &vector["request"]["headers"];
        let principal = headers["kn-principal-token"].as_str().unwrap();
        assert_eq!(signed.pth.as_deref(), Some(sha256_b64url(principal).as_str()));
        assert_eq!(signed.route.as_ref().unwrap().acts_for, Some(ActsFor::Caller));
        let body = STANDARD.decode(vector["request"]["body"].as_str().unwrap()).unwrap();
        let url = vector["request"]["url"].as_str().unwrap();
        let base = signed.aud.as_str();
        let call = OutgoingCall {
            method: "POST",
            base_url: base,
            path: url.strip_prefix(base).unwrap(),
            query: None,
            body: &body,
            content_type: headers["content-type"].as_str(),
            idempotency_key: None,
            access_token: headers["kn-access-token"].as_str(),
            principal_token: Some(principal),
        };
        let subject = CallSubject {
            issuer: &signed.iss,
            install_id: &signed.sub,
            tenant_id: signed.tenant_id.as_deref().unwrap(),
            tenant_slug: signed.tenant_slug.as_deref().unwrap(),
            caller: signed.caller.clone(),
            route: signed.route.clone(),
        };
        let bound = CallClaims::bind(subject, &call, signed.iat, signed.exp - signed.iat, signed.jti.clone());
        assert_eq!(bound, signed);
        let wire = serde_json::to_value(&bound).unwrap();
        assert_eq!(serde_json::from_value::<CallClaims>(wire.clone()).unwrap(), bound);
        // Without the header there is no `pth` member at all.
        let plain = CallClaims::bind(
            CallSubject {
                issuer: &signed.iss,
                install_id: &signed.sub,
                tenant_id: "t",
                tenant_slug: "s",
                caller: None,
                route: None,
            },
            &OutgoingCall {
                principal_token: None,
                ..call
            },
            0,
            30,
            "j".to_owned(),
        );
        assert!(serde_json::to_value(&plain).unwrap().get("pth").is_none());
    }

    #[test]
    fn a_route_claim_carries_its_deadline() {
        // kn-dev spec p5/14 C18: `route.deadline`, epoch milliseconds, optional.
        let vectors = vectors();
        let vector = vectors["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == "route-with-deadline")
            .unwrap();
        let route = signed_claims(vector).route.unwrap();
        assert_eq!(route.deadline, Some(1_762_851_600_000 + 30_000));
        let none = RouteClaim {
            deadline: None,
            ..route.clone()
        };
        assert!(serde_json::to_value(&none).unwrap().get("deadline").is_none());
        let json = serde_json::to_value(&route).unwrap();
        assert_eq!(json["deadline"], 1_762_851_630_000_i64);
        let mut text = json;
        text["deadline"] = serde_json::json!("soon");
        assert!(serde_json::from_value::<RouteClaim>(text).is_err());
    }

    #[test]
    fn a_platform_scope_call_is_only_a_native_credential_test() {
        let base = crate::call::native_base("kn-notify").unwrap();
        let test = OutgoingCall {
            method: "POST",
            base_url: &base,
            path: "/credential-tests/smtp-login",
            query: None,
            body: b"{}",
            content_type: Some("application/json"),
            idempotency_key: None,
            access_token: None,
            principal_token: None,
        };
        let issuer = "https://platform.example.com/api/modules";
        let claims = CallClaims::bind_platform(issuer, &test, 100, 30, "j".to_owned()).unwrap();
        let json = serde_json::to_value(&claims).unwrap();
        assert_eq!(json["scope"], PLATFORM_SCOPE);
        assert_eq!(json["sub"], "kn-notify");
        assert_eq!(json["htu"], "kn-native://kn-notify/credential-tests/smtp-login");
        for absent in ["tenant_id", "tenant_slug", "caller", "route", "ath"] {
            assert!(json.get(absent).is_none(), "{absent}");
        }
        let http = OutgoingCall {
            base_url: "https://modules.example.com/example/api",
            ..test
        };
        let refused = [
            http,
            OutgoingCall { method: "GET", ..test },
            OutgoingCall {
                query: Some("a=1"),
                ..test
            },
            OutgoingCall {
                access_token: Some("a.b.c"),
                ..test
            },
            OutgoingCall {
                path: "/ports/kn-notify.send/send",
                ..test
            },
            OutgoingCall {
                path: "/credential-tests/",
                ..test
            },
            OutgoingCall {
                path: "/credential-tests/smtp-login/x",
                ..test
            },
            OutgoingCall {
                path: "/credential-tests/SMTP",
                ..test
            },
        ];
        for call in refused {
            assert_eq!(
                CallClaims::bind_platform(issuer, &call, 100, 30, "j".to_owned()),
                Err(NotPlatformScope),
                "{call:?}"
            );
        }
    }

    #[test]
    fn a_route_call_carries_the_route_claim() {
        // kn-dev spec p4/06 C14, Annex A: a public route's call.
        let route = RouteClaim {
            key: "stripe-webhook".to_owned(),
            url: "https://platform.example.com/acme/modules/acc-billing/webhooks/stripe?x=1".to_owned(),
            client: Some("203.0.113.7".to_owned()),
            ui: None,
            settings: None,
            acts_for: None,
            deadline: None,
        };
        let subject = |route: Option<RouteClaim>| CallSubject {
            issuer: "https://platform.example.com/api/modules",
            install_id: "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0806",
            tenant_id: "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0701",
            tenant_slug: "acme",
            caller: None,
            route,
        };
        let call = OutgoingCall {
            method: "POST",
            base_url: "https://modules.example.com/example/api",
            path: "/routes/webhooks/stripe",
            query: Some("x=1"),
            body: &[0xff, 0xfe, 0x00],
            content_type: Some("application/octet-stream"),
            idempotency_key: None,
            access_token: Some("a.b.c"),
            principal_token: None,
        };
        let claims = CallClaims::bind(subject(Some(route.clone())), &call, 100, 30, "j".to_owned());
        assert_eq!(
            claims.htu,
            "https://modules.example.com/example/api/routes/webhooks/stripe?x=1"
        );
        assert_eq!(claims.body_sha256, sha256_b64url([0xff, 0xfe, 0x00]));
        assert!(claims.route_matches_path());
        let json = serde_json::to_value(&claims).unwrap();
        assert_eq!(
            json["route"],
            serde_json::json!({
                "key": "stripe-webhook",
                "url": "https://platform.example.com/acme/modules/acc-billing/webhooks/stripe?x=1",
                "client": "203.0.113.7"
            })
        );
        assert!(json.get("caller").is_none());
        // A required route's claim has no client.
        let required = RouteClaim {
            client: None,
            ..route.clone()
        };
        assert!(serde_json::to_value(&required).unwrap().get("client").is_none());
        // kn-dev spec p4/12 C33: the tenant's shell base, last in the claim.
        let with_ui = RouteClaim {
            ui: Some("https://app.example.com/acme".to_owned()),
            ..required.clone()
        };
        let json = serde_json::to_value(&with_ui).unwrap();
        assert_eq!(json["ui"], "https://app.example.com/acme");
        assert_eq!(serde_json::from_value::<RouteClaim>(json).unwrap(), with_ui);
        // The resolved settings: an object, absent when the version declares none.
        assert!(serde_json::to_value(&with_ui).unwrap().get("settings").is_none());
        let serde_json::Value::Object(settings) = serde_json::json!({"successPath": "/m/acc/done", "tolerance": 300})
        else {
            unreachable!()
        };
        let with_settings = RouteClaim {
            settings: Some(settings),
            ..with_ui.clone()
        };
        let json = serde_json::to_value(&with_settings).unwrap();
        assert_eq!(json["settings"]["tolerance"], 300);
        assert_eq!(
            serde_json::from_value::<RouteClaim>(json.clone()).unwrap(),
            with_settings
        );
        let mut ill = json;
        ill["settings"] = serde_json::json!(["a"]);
        assert!(serde_json::from_value::<RouteClaim>(ill).is_err());
        // Kn-dev spec p5/01 C10: an acting route's claim says so; no other value is read.
        let acting = RouteClaim {
            acts_for: Some(ActsFor::Caller),
            ..required.clone()
        };
        let json = serde_json::to_value(&acting).unwrap();
        assert_eq!(json["actsFor"], "caller");
        assert_eq!(serde_json::from_value::<RouteClaim>(json.clone()).unwrap(), acting);
        let mut other = json;
        other["actsFor"] = serde_json::json!("module");
        assert!(serde_json::from_value::<RouteClaim>(other).is_err());
        assert!(serde_json::to_value(&required).unwrap().get("actsFor").is_none());
        // M14 both ways: a route path without the claim, and the claim on another path.
        assert!(!CallClaims::bind(subject(None), &call, 100, 30, "j".to_owned()).route_matches_path());
        let lifecycle = OutgoingCall {
            path: "/lifecycle",
            query: None,
            ..call
        };
        assert!(!CallClaims::bind(subject(Some(route)), &lifecycle, 100, 30, "j".to_owned()).route_matches_path());
        for (path, is_route) in [
            ("/routes", true),
            ("/routes/", true),
            ("/routes/plans", true),
            ("/routesx", false),
            ("/routesx/plans", false),
            ("/lifecycle", false),
            ("/x/routes", false),
            ("", false),
            ("/Routes", false),
        ] {
            assert_eq!(is_route_path(path), is_route, "{path:?}");
        }
    }

    /// Kn-dev spec p9/06 R43: the caller's binding is signed as `nid` and `aid` to every module,
    /// native or `http`, and read back by [`Caller::node`] and [`Caller::assignment`].
    #[test]
    fn caller_carries_nid_and_aid() {
        let node = uuid::Uuid::parse_str("019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0902").unwrap();
        let assignment = uuid::Uuid::parse_str("019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0903").unwrap();
        let caller = Caller {
            sub: "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0901".to_owned(),
            user_type: "INTERNAL".to_owned(),
            source: None,
            via: None,
            nid: None,
            aid: None,
        }
        .bound(Some((node, assignment)));
        assert_eq!((caller.node(), caller.assignment()), (Some(node), Some(assignment)));
        let subject = |caller: Caller| CallSubject {
            issuer: "https://platform.example.com/api/modules",
            install_id: "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0806",
            tenant_id: "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0701",
            tenant_slug: "acme",
            caller: Some(caller),
            route: None,
        };
        let native = super::native_base("kn-files").unwrap();
        for base in [native.as_str(), "https://modules.example.com/example/api"] {
            let call = OutgoingCall {
                method: "GET",
                base_url: base,
                path: "/routes/x",
                query: None,
                body: b"",
                content_type: None,
                idempotency_key: None,
                access_token: None,
                principal_token: None,
            };
            let claims = CallClaims::bind(subject(caller.clone()), &call, 100, 30, "j".to_owned());
            let json = serde_json::to_value(&claims).unwrap();
            assert_eq!(json["caller"]["nid"], node.to_string(), "{base}");
            assert_eq!(json["caller"]["aid"], assignment.to_string(), "{base}");
            assert!(json["caller"].get("org_node").is_none(), "{base}");
            let back: Caller = serde_json::from_value(json["caller"].clone()).unwrap();
            assert_eq!(back, caller);
            // A caller with no binding (a guest, a system caller) carries neither.
            let unbound = caller.clone().bound(None);
            let claims = CallClaims::bind(subject(unbound), &call, 100, 30, "j".to_owned());
            let json = serde_json::to_value(&claims).unwrap();
            assert!(json["caller"].get("nid").is_none() && json["caller"].get("aid").is_none());
        }
        // The old member names are refused: the caller refuses unknown members.
        let old = serde_json::json!({"sub": "x", "user_type": "INTERNAL", "org_node": "y"});
        assert!(serde_json::from_value::<Caller>(old).is_err());
    }
}
