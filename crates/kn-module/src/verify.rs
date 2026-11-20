//! A native module's kinds of call (kn-dev spec p4/07 C15, spec p5/14 C3), told apart after
//! kn-jose's checks M1–M14 ([`kn_jose::verify::CallVerifier`]) and before M13's tenant check
//! ([`crate::installs`]).
//!
//! A native module is called by core in two ways, both signed for its native base
//! `kn-native://<module id>`:
//!
//! - **its own call** (a port call, a job, an action of the module itself): `sub` is its module
//!   id, and the call carries neither `Kn-Access-Token` nor `ath`. The one call without a tenant is
//!   its platform-scope credential test.
//! - **an installed call**: a route call of an installed `tenant`-tier native version (spec p5/14
//!   C2). `sub` is the install id (a UUID), and the call carries `Kn-Access-Token` bound by `ath`
//!   (the install's principal token, or on an acting route the caller's delegated token) and the
//!   tenant claims.
//!
//! kn-jose's verifier makes each kind fail the other's check (M10). An installed call has no
//! install store: core's route admission (an `active` install of this tenant) is the install check,
//! made on the operator's network by the process that signs, so the module's own
//! [`crate::installs::TenantCheck`] is the only check left, and it still runs.

use kn_jose::call::native_base;

use crate::call::CallContext;

/// The kind of a native module's verified call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NativeCall {
    /// `sub` the module id, a tenant, no token.
    Own,
    /// The platform-scope credential test: `sub` the module id, no tenant, no token.
    Platform,
    /// An installed native version's call: `sub` the install id, a tenant and a token.
    Installed,
}

/// The kind of `ctx`, a call verified by the native module `module_id`; `None` when it is neither
/// kind (another module's id, or a token on the wrong kind). kn-jose already refused such calls;
/// this is the module's own decision, made from the claims and the bound header alone.
pub(crate) fn native_kind(ctx: &CallContext, module_id: &str) -> Option<NativeCall> {
    let verified = &ctx.verified;
    let sub = verified.install_id()?;
    let has_ath = verified.claims.contains_key("ath");
    if sub == module_id {
        if ctx.access_token.is_some() || has_ath {
            return None;
        }
        return Some(if verified.is_platform_scope() {
            NativeCall::Platform
        } else {
            NativeCall::Own
        });
    }
    let aud = verified.claims.get("aud").and_then(serde_json::Value::as_str);
    let installed = verified.is_installed_native()
        && aud.is_some()
        && aud == native_base(module_id).as_deref()
        && ctx.install_id.is_some()
        && ctx.access_token.is_some()
        && has_ath
        && !verified.is_platform_scope();
    installed.then_some(NativeCall::Installed)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use http::{Method, StatusCode};
    use serde_json::{Value, json};

    use super::*;
    use crate::config::Jwks;
    use crate::endpoint::BoxFuture;
    use crate::installs::{KeyRefresh, TenantCheck};
    use crate::module::Module;
    use crate::routes::{RouteAnswer, RouteCall};
    use crate::testing::{CallOptions, Fault, TestPlatform};

    const MODULE: &str = "kn-mcp";

    /// Every tenant is `ACTIVE` unless it is the one named.
    struct Tenants(Option<uuid::Uuid>);

    impl TenantCheck for Tenants {
        fn active(&self, tenant_id: uuid::Uuid) -> BoxFuture<'_, Result<bool, String>> {
            Box::pin(std::future::ready(Ok(self.0 != Some(tenant_id))))
        }
    }

    /// A native module `kn-mcp` with one route `mcp` and one port operation: the route answers
    /// what it was given (the install, the tenant, whether it has a platform client) after one
    /// platform call with that client; the port answers whether it has a token.
    fn module(platform: &TestPlatform, inactive: Option<uuid::Uuid>) -> Module {
        let mut config = platform.module_config();
        config.jwks = Jwks::Url(platform.jwks_url());
        let routes = json!({"formatVersion": 1, "routes": [
            {"key": "mcp", "path": "/mcp", "methods": ["POST"], "auth": "required", "permission": "API_ACCESS"}
        ]});
        let version = crate::router::tests::version(
            json!({"id": MODULE, "provides": [{"port": "kn-mcp.probe", "version": 1, "operations": [
                {"op": "ping", "runtime": "native"}
            ]}]}),
            Some(routes),
        );
        let (_sender, refresh) = KeyRefresh::channel();
        Module::builder(config, version)
            .tenant_check(Tenants(inactive))
            .key_refresh(refresh)
            .route("mcp", |call: RouteCall| async move {
                let platform = call.platform();
                let listed = match &platform {
                    Some(client) => client
                        .list("notes", &crate::client::Query::new())
                        .await
                        .map(|records| records.len())
                        .ok(),
                    None => None,
                };
                RouteAnswer::json(
                    StatusCode::OK,
                    &json!({
                        "install": call.context().install_id(),
                        "tenant": call.context().tenant_id(),
                        "platform": platform.is_some(),
                        "listed": listed,
                    }),
                )
            })
            .port_op(
                "kn-mcp.probe",
                "ping",
                |call: crate::Call<crate::ports::PortCall<Value>>| async move {
                    Ok::<_, crate::ports::PortError>(json!({"token": call.context().has_token()}))
                },
            )
            .build()
            .unwrap()
    }

    fn installed(token: Option<bool>) -> CallOptions {
        CallOptions {
            installed_native: true,
            token,
            ..CallOptions::default()
        }
    }

    fn body() -> Option<(bytes::Bytes, &'static str)> {
        Some((bytes::Bytes::from_static(b"{}"), "application/json"))
    }

    /// Kn-dev spec p5/14 C3: a UUID `sub` on the native base is an installed call. It carries its
    /// token bound by `ath` (M10) and its tenant claims; its `platform()` is a client with that
    /// token, and the tenant check still runs. Without the token, or with another one, it is `401`.
    #[tokio::test]
    async fn native_uuid_sub_needs_token_and_ath() {
        let platform = TestPlatform::start_native(MODULE).await;
        platform.set_module(MODULE, "1.0.0");
        let router = module(&platform, None).router();
        let call = platform.route_call("mcp", Method::POST, "/mcp", body(), &installed(None));
        let prepared = platform.prepare(&call).unwrap();
        assert_eq!(prepared.claims.sub, platform.install_id().to_string());
        assert_eq!(prepared.claims.aud, "kn-native://kn-mcp");
        assert!(prepared.claims.ath.is_some() && prepared.token.is_some());
        let answer = platform.send_prepared(&router, &prepared).await.unwrap();
        assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.json());
        let answered = answer.json().unwrap();
        assert_eq!(answered["install"], json!(platform.install_id()));
        assert_eq!(answered["tenant"], json!(platform.tenant_id()));
        assert_eq!(answered["platform"], true);
        assert_eq!(answered["listed"], 0);
        // The platform call carried the call's own token.
        let requests = platform.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].token, prepared.token);

        // No token, so no `ath`: refused.
        let no_token = platform.route_call("mcp", Method::POST, "/mcp", body(), &installed(Some(false)));
        let answer = platform.send(&router, &no_token).await.unwrap();
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
        // Another token than the one `ath` binds: refused.
        let tampered = installed(None);
        let tampered = platform.route_call(
            "mcp",
            Method::POST,
            "/mcp",
            body(),
            &CallOptions {
                fault: Fault::TamperAccessToken,
                ..tampered
            },
        );
        let answer = platform.send(&router, &tampered).await.unwrap();
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
        // The tenant check still decides: an installed call of an inactive tenant is refused.
        let inactive = module(&platform, Some(platform.tenant_id())).router();
        let answer = platform.send(&inactive, &call).await.unwrap();
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    }

    /// Kn-dev spec p4/07 C15, unchanged by p5/14 C3: a native module's own call (`sub` its module
    /// id) carries no token and no `ath`; one that does is refused.
    #[tokio::test]
    async fn native_module_sub_refuses_ath() {
        let platform = TestPlatform::start_native(MODULE).await;
        let router = module(&platform, None).router();
        let own = platform.port_call("kn-mcp.probe", "ping", json!({}), &CallOptions::default());
        let prepared = platform.prepare(&own).unwrap();
        assert_eq!(prepared.claims.sub, MODULE);
        assert!(prepared.claims.ath.is_none());
        let answer = platform.send_prepared(&router, &prepared).await.unwrap();
        assert_eq!(answer.status, StatusCode::OK);
        assert_eq!(answer.json().unwrap()["output"]["token"], false);
        // The module's own call with a token and its `ath`: refused (M10).
        let with_token = own.clone().token(true);
        let prepared = platform.prepare(&with_token).unwrap();
        assert_eq!(prepared.claims.sub, MODULE);
        assert!(prepared.claims.ath.is_some());
        let answer = platform.send_prepared(&router, &prepared).await.unwrap();
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    }

    /// Kn-dev spec p5/14 C3: each kind fails the other's check. An installed call signed with the
    /// module id's `sub` (its token kept) and a module's own call signed with an install id's
    /// `sub` (no token) are both refused, and neither reaches a handler.
    #[tokio::test]
    async fn installed_and_platform_native_calls_fail_each_other() {
        let platform = TestPlatform::start_native(MODULE).await;
        platform.set_module(MODULE, "1.0.0");
        let router = module(&platform, None).router();
        // An installed route call, but `sub` the module id: a token on the module's own call.
        let as_own = platform
            .route_call("mcp", Method::POST, "/mcp", body(), &CallOptions::default())
            .token(true);
        let prepared = platform.prepare(&as_own).unwrap();
        assert_eq!(prepared.claims.sub, MODULE);
        assert!(prepared.token.is_some());
        let answer = platform.send_prepared(&router, &prepared).await.unwrap();
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
        // A module's own port call, but `sub` the install id: an installed call without a token.
        let as_installed = platform
            .port_call("kn-mcp.probe", "ping", json!({}), &CallOptions::default())
            .installed_native();
        let prepared = platform.prepare(&as_installed).unwrap();
        assert_eq!(prepared.claims.sub, platform.install_id().to_string());
        assert!(prepared.token.is_none());
        let answer = platform.send_prepared(&router, &prepared).await.unwrap();
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
        // The platform-scope credential test is the module's own, never an installed call.
        let platform_test = crate::testing::SignedCall::new(Method::POST, "/credential-tests/smtp-login")
            .json(&json!({}))
            .platform_scope()
            .installed_native();
        let prepared = platform.prepare(&platform_test).unwrap();
        assert_eq!(prepared.claims.sub, MODULE, "bind_platform names the module");
        assert!(platform.sent().iter().all(|sent| sent.status != Some(StatusCode::OK)));
        assert!(platform.requests().is_empty(), "no handler ran");

        // The classification itself, from the claims and the bound header.
        let ctx = crate::lifecycle::tests::ctx_with;
        let install = platform.install_id().to_string();
        let tenant = platform.tenant_id().to_string();
        let aud = "kn-native://kn-mcp";
        let kind = |claims: Value, token: bool| native_kind(&ctx(claims, token), MODULE);
        assert_eq!(
            kind(
                json!({"aud": aud, "sub": MODULE, "tenant_id": tenant, "tenant_slug": "acme"}),
                false
            ),
            Some(NativeCall::Own)
        );
        assert_eq!(
            kind(json!({"aud": aud, "sub": MODULE, "scope": "platform"}), false),
            Some(NativeCall::Platform)
        );
        assert_eq!(
            kind(
                json!({"aud": aud, "sub": install, "tenant_id": tenant, "tenant_slug": "acme", "ath": "x"}),
                true
            ),
            Some(NativeCall::Installed)
        );
        for (claims, token) in [
            (json!({"aud": aud, "sub": MODULE, "ath": "x"}), true),
            (json!({"aud": aud, "sub": MODULE}), true),
            (
                json!({"aud": aud, "sub": install, "tenant_id": tenant, "tenant_slug": "acme"}),
                false,
            ),
            (
                json!({"aud": aud, "sub": install, "tenant_id": tenant, "tenant_slug": "acme", "ath": "x"}),
                false,
            ),
            (
                json!({"aud": aud, "sub": install, "scope": "platform", "ath": "x"}),
                true,
            ),
            (json!({"aud": "kn-native://kn-other", "sub": install, "ath": "x"}), true),
            (json!({"aud": aud, "sub": "kn-other"}), false),
        ] {
            assert_eq!(kind(claims.clone(), token), None, "{claims}");
        }
    }
}
