//! The module-call assertion (spec p4/02 C7–C10; kn-protocol
//! `schemas/modules/module-call-assertion.v1.schema.json`): its claims, the base-URL rules of C9
//! and signing.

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
    /// The user's id.
    pub sub: String,
    /// `INTERNAL`, `PORTAL` or `SERVICE`.
    pub user_type: String,
    /// `initiator`, `run_as`, `owner` on a flow's action; absent off a flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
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
    /// The install's normalized base URL (C9).
    pub aud: String,
    /// The install id.
    pub sub: String,
    /// The install's tenant.
    pub tenant_id: String,
    /// That tenant's slug.
    pub tenant_slug: String,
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
}

/// One call's request, as the platform sends it.
#[derive(Clone, Copy, Debug)]
pub struct OutgoingCall<'a> {
    /// The method, upper case.
    pub method: &'a str,
    /// The install's normalized base URL.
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
    /// `Kn-Access-Token`: the principal's token.
    pub access_token: Option<&'a str>,
}

/// Who signs and for whom.
#[derive(Clone, Debug)]
pub struct CallSubject<'a> {
    /// `{platform.public-base-url}/api/modules`.
    pub issuer: &'a str,
    /// The install id.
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
            tenant_id: subject.tenant_id.to_owned(),
            tenant_slug: subject.tenant_slug.to_owned(),
            kpv: PROTOCOL_VERSION,
            htm: call.method.to_owned(),
            htu: request_url(call.base_url, call.path, call.query),
            body_sha256: sha256_b64url(call.body),
            hct: call.content_type.map(str::to_owned),
            idk: call.idempotency_key.map(str::to_owned),
            ath: call.access_token.map(sha256_b64url),
            iat,
            exp: iat + lifetime_seconds,
            jti,
            caller: subject.caller,
            route: subject.route,
        }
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

    #[test]
    fn a_route_call_carries_the_route_claim() {
        // kn-dev spec p4/06 C14, Annex A: a public route's call.
        let route = RouteClaim {
            key: "stripe-webhook".to_owned(),
            url: "https://platform.example.com/acme/modules/acc-billing/webhooks/stripe?x=1".to_owned(),
            client: Some("203.0.113.7".to_owned()),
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
}
