//! The kit against the stub (kn-dev spec p4/10 C30, C32): every check passes against the stub,
//! fails against a module that breaks it, and a native run signs for `kn-native://`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};
use kn_module::actions::ActionError;
use kn_module::installs::{KeyRefresh, TenantCheck};
use kn_module::testing::TestPlatform;
use kn_module::{Audience, Call, Module, ModuleConfig, VersionFiles};
use serde_json::{Value, json};

use crate::checks::{CALLS, Selection, VERSION};
use crate::kit::{Listen, RunOptions, run_with_platform};
use crate::report::{Outcome, Report};
use crate::version::{Fetcher, Location, Version};

/// The stub's base URL: its manifest's `baseUrl` and the audience of its calls. The kit sends to
/// `--target`, the stub's loopback address.
const BASE: &str = "https://module.invalid/conformance-stub";
/// The stub's fixtures (C32).
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../kn-module-stub/kn-conformance.json");

fn scratch(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("kn-conformance-{name}-{}", uuid::Uuid::new_v4()))
}

/// Serves `router` on a loopback port: its `http://` origin.
async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{address}")
}

/// The kit's listener, bound first so the module's configuration names its issuer.
async fn kit_listener() -> (tokio::net::TcpListener, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}/api/modules", listener.local_addr().unwrap());
    (listener, issuer)
}

fn options(manifest: String, target: Option<String>, issuer: String, listener: tokio::net::TcpListener) -> RunOptions {
    RunOptions {
        manifest,
        target,
        native: None,
        issuer,
        listen: Listen::Bound(listener),
        internal_token_file: None,
        fixtures: Some(PathBuf::from(FIXTURES)),
        selection: Selection::default(),
        report: None,
        wait: Duration::from_secs(10),
    }
}

/// A run of the kit against the stub (main version), `wrap` around its router: the report and
/// the kit's platform.
async fn stub_run(wrap: impl FnOnce(Router) -> Router, selection: Selection) -> (Report, Arc<TestPlatform>, String) {
    let (listener, issuer) = kit_listener().await;
    let dir = scratch("stub");
    let stub =
        kn_module_stub::Stub::new(ModuleConfig::new(issuer.clone(), Audience::Base(BASE.to_owned())), &dir).unwrap();
    let target = serve(wrap(stub.router())).await;
    let mut options = options(format!("{target}/kn-module.json"), Some(target), issuer, listener);
    options.selection = selection;
    let mut out = Vec::new();
    let (report, platform) = run_with_platform(options, &mut out).await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    (report, platform.unwrap(), String::from_utf8(out).unwrap())
}

/// A full run against the stub: the report, the platform and the terminal output.
pub(crate) async fn full_stub_run() -> (Report, Arc<TestPlatform>, String) {
    stub_run(|router| router, Selection::default()).await
}

fn outcomes(report: &Report) -> BTreeMap<String, Outcome> {
    report.checks.iter().map(|c| (c.id.clone(), c.outcome)).collect()
}

/// C30, C32: against the stub's main version every check passes, but
/// `version.wasm-components` (it has none), which is skipped. The wasm-only version (C34, no
/// `baseUrl`) passes the version checks it needs, and its call checks are skipped. Each report
/// matches the schema (C31).
#[tokio::test]
async fn stub_passes_every_check() {
    let (report, _, out) = full_stub_run().await;
    assert_eq!(crate::report::tests::schema_problems(&report), Vec::<String>::new());
    let ids: Vec<&str> = report.checks.iter().map(|c| c.id.as_str()).collect();
    let all: Vec<&str> = VERSION.iter().chain(CALLS.iter()).copied().collect();
    assert_eq!(ids, all, "every check, in order");
    for check in &report.checks {
        let want = if check.id == "version.wasm-components" {
            Outcome::Skipped
        } else {
            Outcome::Passed
        };
        assert_eq!(check.outcome, want, "{}: {}\n{out}", check.id, check.detail);
    }
    assert!(report.passed);
    assert_eq!(out.lines().count(), all.len() + 1, "one line per check and the verdict");

    // The wasm-only version, served by the stub beside the main one.
    let (listener, issuer) = kit_listener().await;
    let dir = scratch("wasm");
    let stub =
        kn_module_stub::Stub::new(ModuleConfig::new(issuer.clone(), Audience::Base(BASE.to_owned())), &dir).unwrap();
    let target = serve(stub.router()).await;
    let mut options = options(format!("{target}/wasm/kn-module.json"), None, issuer, listener);
    options.fixtures = None;
    let mut out = Vec::new();
    let (report, _) = run_with_platform(options, &mut out).await.unwrap();
    let out = String::from_utf8(out).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(crate::report::tests::schema_problems(&report), Vec::<String>::new());
    for check in &report.checks {
        let skipped = CALLS.contains(&check.id.as_str())
            || matches!(
                check.id.as_str(),
                // `version.wasm-components` runs: the wasm-only version carries spec p4/11's
                // stub component and bundle.
                "version.module-routes" | "version.settings" | "version.tool-rows"
            );
        let want = if skipped { Outcome::Skipped } else { Outcome::Passed };
        assert_eq!(check.outcome, want, "{}: {}\n{out}", check.id, check.detail);
    }
    assert!(report.passed);
}

/// How a broken module breaks the protocol: each wraps the stub's router.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Break {
    /// Answers every call `200 {"output": {}}`, verifying nothing.
    AdmitsAll,
    /// Answers every call `401`.
    RefusesAll,
    /// Answers every action `202`, with or without a task.
    AlwaysAccepted,
    /// Answers an action's `200` with `{"output": 1}`.
    BadOutput,
    /// Writes through the API with each call's token, a repeat's too.
    WritesEveryCall,
    /// Uses a call's token after the answer.
    LateToken,
    /// Answers its routes as `text/html`.
    HtmlRoutes,
    /// Answers its `sse` route as `text/plain`.
    SseAsText,
    /// Answers the socket's upgrade with a wrong `Sec-WebSocket-Accept`.
    WrongAccept,
    /// Answers a notice without `Kn-Access-Token` `500`.
    NeedsToken,
    /// Refuses a route call whose `route` claim has a member it does not know (`ui`).
    StrictRouteClaim,
    /// The connector port's `call` answers every envelope with an output and performs no effect
    /// (kn-dev spec p10/16 R37).
    ConnectorAcceptsAnything,
    /// The connector port's `call` answers an error whose cause holds the planted secret.
    ConnectorLeaks,
    /// The connector port's `call` answers an error named outside R16's list.
    ConnectorBadName,
}

const CONNECTOR_CALL: &str = "/ports/conformance-stub.connector/call";

fn is_version_file(path: &str) -> bool {
    path.ends_with("kn-module.json") || path.ends_with("kn-package.json")
}

async fn broken(kind: Break, request: Request, next: Next) -> Response {
    let path = request.uri().path().to_owned();
    if is_version_file(&path) {
        return next.run(request).await;
    }
    let token = request
        .headers()
        .get("kn-access-token")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let issuer = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .and_then(issuer_of);
    let api = issuer.map(|iss| format!("{}/conformance/api", iss.trim_end_matches("/api/modules")));
    let write = |token: String, api: String, method: http::Method, at: &'static str| async move {
        let _ = reqwest::Client::new()
            .request(method, format!("{api}/{at}"))
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/vnd.api+json")
            .body("{}")
            .send()
            .await;
    };
    match kind {
        Break::AdmitsAll => return axum::Json(json!({"output": {}})).into_response(),
        Break::RefusesAll => return StatusCode::UNAUTHORIZED.into_response(),
        Break::AlwaysAccepted if path.starts_with("/actions/") => {
            return (StatusCode::ACCEPTED, axum::Json(json!({}))).into_response();
        }
        Break::StrictRouteClaim
            if path.starts_with("/routes/")
                && request
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.strip_prefix("Bearer "))
                    .and_then(claims_of)
                    .is_some_and(|claims| claims.pointer("/route/ui").is_some()) =>
        {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        Break::ConnectorAcceptsAnything if path == CONNECTOR_CALL => {
            return axum::Json(json!({"output": {"status": "SUCCEEDED", "output": {}}})).into_response();
        }
        Break::ConnectorLeaks if path == CONNECTOR_CALL => {
            return axum::Json(json!({"error": {"name": "Connector.Rejected", "cause": "conformance-test-secret"}}))
                .into_response();
        }
        Break::ConnectorBadName if path == CONNECTOR_CALL => {
            return axum::Json(json!({"error": {"name": "Vendor.Exploded"}})).into_response();
        }
        Break::NeedsToken if path == "/lifecycle" && token.is_none() => {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        Break::WritesEveryCall => {
            if let (Some(token), Some(api)) = (token.clone(), api.clone()) {
                write(token, api, http::Method::POST, "conformance_stub_calls").await;
            }
        }
        _ => {}
    }
    let mut answer = next.run(request).await;
    match kind {
        Break::LateToken => {
            if let (Some(token), Some(api)) = (token, api) {
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    write(token, api, http::Method::GET, "conformance_stub_calls").await;
                });
            }
        }
        Break::BadOutput if path.starts_with("/actions/") && answer.status() == StatusCode::OK => {
            return axum::Json(json!({"output": 1})).into_response();
        }
        Break::HtmlRoutes if path.starts_with("/routes/") => {
            answer
                .headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
        }
        Break::SseAsText if path.starts_with("/routes/stream") => {
            answer
                .headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        }
        Break::WrongAccept if answer.status() == StatusCode::SWITCHING_PROTOCOLS => {
            answer
                .headers_mut()
                .insert(header::SEC_WEBSOCKET_ACCEPT, HeaderValue::from_static("d3Jvbmc="));
        }
        _ => {}
    }
    answer
}

/// The `iss` of a JWT, read without verifying (the broken module needs the API's address).
fn issuer_of(jwt: &str) -> Option<String> {
    claims_of(jwt)?.get("iss")?.as_str().map(str::to_owned)
}

/// The claims of a JWT, read without verifying.
fn claims_of(jwt: &str) -> Option<Value> {
    use base64::Engine;
    let payload = jwt.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Which checks each broken module must fail (C30). Every call check is somewhere.
fn breaks() -> Vec<(Break, Vec<&'static str>)> {
    vec![
        (
            Break::AdmitsAll,
            vec![
                "auth.tampered-body",
                "auth.tampered-method",
                "auth.tampered-url",
                "auth.tampered-query",
                "auth.tampered-content-type",
                "auth.tampered-idempotency-key",
                "auth.tampered-access-token",
                "auth.expired",
                "auth.future-iat",
                "auth.long-lifetime",
                "auth.replayed-jti",
                "auth.alg-none",
                "auth.alg-hs256",
                "auth.typ",
                "auth.crit",
                "auth.no-kid",
                "auth.other-audience",
                "auth.other-issuer",
                "auth.kpv",
                "auth.unknown-kid-refetches",
                "auth.jwks-down-unknown-kid",
                "auth.route-claim-missing",
                "auth.route-claim-elsewhere",
                "auth.unknown-install",
                "route.principal-token-binding",
                "route.principal-token-undeclared",
                "event.unknown-subscription",
                "health.ok",
                "route.sse-stream",
                "route.ws-handshake",
                "lifecycle.uninstalled-forgets",
            ],
        ),
        (
            Break::RefusesAll,
            vec![
                "auth.valid",
                "lifecycle.installed",
                "lifecycle.repeat",
                "lifecycle.stale-sequence",
                "lifecycle.disabled-no-token",
                "action.answer-shape",
                "action.idempotent",
                "action.async-completes",
                "job.answer-shape",
                "job.idempotent",
                "event.delivered",
                "event.idempotent",
                "port.answer-shape",
                "port.idempotent",
                "route.raw-body",
                "route.acts-for",
                "route.principal-token",
                "route.answer-media",
            ],
        ),
        (Break::AlwaysAccepted, vec!["action.async-202-only-with-task"]),
        (Break::BadOutput, vec!["action.answer-shape"]),
        (
            Break::WritesEveryCall,
            vec![
                "lifecycle.repeat",
                "lifecycle.stale-sequence",
                "action.idempotent",
                "job.idempotent",
                "event.idempotent",
                "port.idempotent",
            ],
        ),
        (Break::LateToken, vec!["token.only-to-the-api"]),
        (Break::HtmlRoutes, vec!["route.answer-media"]),
        (Break::SseAsText, vec!["route.sse-stream"]),
        (Break::WrongAccept, vec!["route.ws-handshake"]),
        (Break::NeedsToken, vec!["lifecycle.disabled-no-token"]),
        (Break::StrictRouteClaim, vec!["route.ui-claim"]),
        (
            Break::ConnectorAcceptsAnything,
            vec![
                "connector.envelope-validated",
                "connector.idempotent-replay",
                "connector.key-conflict",
                "connector.timeout-inside",
                "connector.inbound-fields",
            ],
        ),
        (Break::ConnectorLeaks, vec!["connector.no-canary"]),
        (Break::ConnectorBadName, vec!["connector.error-names"]),
    ]
}

/// Writes the stub's main version to a new directory and returns it.
fn packed_stub() -> PathBuf {
    let dir = scratch("version");
    kn_module::pack::pack(&kn_module_stub::main_version(), Some(BASE))
        .unwrap()
        .write_to(&dir)
        .unwrap();
    dir
}

/// Rewrites the package document of the version at `dir` with `edit` on its files, canonical, and
/// pins the new digest, so only the edited rule is broken.
fn edit_package(dir: &Path, edit: impl FnOnce(&mut BTreeMap<String, String>)) {
    let manifest_path = dir.join("kn-module.json");
    let mut manifest: Value = serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    let package_path = dir.join(manifest["package"]["path"].as_str().unwrap());
    let document: Value = serde_json::from_slice(&std::fs::read(&package_path).unwrap()).unwrap();
    let mut files: BTreeMap<String, String> = document["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["path"].as_str().unwrap().to_owned(),
                f["content"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    edit(&mut files);
    let bytes = crate::version::canonical_document(&files);
    repin(&mut manifest, &bytes);
    std::fs::write(&package_path, bytes).unwrap();
    std::fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
}

fn repin(manifest: &mut Value, package: &[u8]) {
    manifest["package"]["sha256"] = json!(crate::version::sha256_hex(package));
}

async fn version_outcome(dir: &Path, id: &str) -> (Outcome, String) {
    let fetcher = Fetcher::new(Location::parse(dir.to_str().unwrap()).unwrap()).unwrap();
    let version = Version::load(&fetcher).await.unwrap();
    let check = version.checks(false).into_iter().find(|c| c.id == id).unwrap();
    (check.outcome, check.detail)
}

/// C30: each check fails against a module (or version) that breaks its rule. The call checks run
/// against broken modules around the stub's router; the version checks against edited copies of
/// its version. `version.wasm-components` needs a component, which the stub has not: its rules fail
/// in `wasm::tests::vectors`.
#[tokio::test]
async fn each_check_fails_against_a_module_that_breaks_it() {
    let mut covered: Vec<&str> = Vec::new();
    let runs = breaks().into_iter().map(|(kind, ids)| async move {
        let selection = Selection::new(ids.iter().map(|s| (*s).to_owned()).collect(), Vec::new()).unwrap();
        let (report, _, out) = stub_run(
            move |router| router.layer(axum::middleware::from_fn(move |r, n| broken(kind, r, n))),
            selection,
        )
        .await;
        (kind, ids, report, out)
    });
    for (kind, ids, report, out) in futures::future::join_all(runs).await {
        let got = outcomes(&report);
        for id in &ids {
            assert_eq!(got.get(*id), Some(&Outcome::Failed), "{kind:?} must fail {id}\n{out}");
        }
        assert!(!report.passed);
        covered.extend(ids);
    }
    for id in CALLS {
        assert!(covered.contains(id), "no broken module fails {id}");
    }

    // The version checks.
    type Edit = Box<dyn Fn(&Path)>;
    let edits: Vec<(&str, Edit)> = vec![
        (
            "version.manifest-schema",
            Box::new(|dir| {
                let path = dir.join("kn-module.json");
                let mut manifest: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                manifest["tier"] = json!("everywhere");
                std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
            }),
        ),
        (
            "version.digests",
            Box::new(|dir| {
                let path = dir.join("kn-package.json");
                let mut bytes = std::fs::read(&path).unwrap();
                bytes.push(b' ');
                std::fs::write(&path, bytes).unwrap();
            }),
        ),
        (
            "version.package-document",
            Box::new(|dir| {
                let manifest_path = dir.join("kn-module.json");
                let mut manifest: Value = serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
                let path = dir.join("kn-package.json");
                let document: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                let bytes = serde_json::to_vec_pretty(&document).unwrap();
                repin(&mut manifest, &bytes);
                std::fs::write(&path, bytes).unwrap();
                std::fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
            }),
        ),
        (
            "version.module-routes",
            Box::new(|dir| {
                edit_package(dir, |files| {
                    files.insert(
                        kn_module::pack::MODULE_ROUTES.to_owned(),
                        r#"{"routes":[{"key":"x"}]}"#.to_owned(),
                    );
                });
            }),
        ),
        (
            "version.settings",
            Box::new(|dir| {
                edit_package(dir, |files| {
                    files.insert(kn_module::pack::MODULE_SETTINGS.to_owned(), r#"{"bogus":1}"#.to_owned());
                });
            }),
        ),
        (
            "version.no-ui",
            Box::new(|dir| {
                let path = dir.join("kn-module.json");
                let mut manifest: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                manifest["ui"] = json!({"manifest": {"path": "ui/ui-manifest.json", "sha256": "0".repeat(64)}});
                std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
            }),
        ),
        (
            "version.tool-rows",
            Box::new(|dir| {
                edit_package(dir, |files| {
                    files.retain(|path, _| !path.ends_with("flow-tools.json"));
                });
            }),
        ),
    ];
    for (id, edit) in edits {
        let dir = packed_stub();
        assert_eq!(
            version_outcome(&dir, id).await.0,
            Outcome::Passed,
            "{id} before the edit"
        );
        edit(&dir);
        let (outcome, detail) = version_outcome(&dir, id).await;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(outcome, Outcome::Failed, "{id}: {detail}");
    }
}

/// A small native module (spec p4/07): one native action, no `baseUrl`.
fn native_version() -> VersionFiles {
    VersionFiles::from_files([
        (
            "kn-module.src.json",
            br#"{"protocolVersion":2,"id":"conformance-native","version":"1.0.0","name":"Conformance native","tier":"platform","actions":[{"key":"echo","runtime":"native"}]}"#.as_slice(),
        ),
        (
            "package/package.json",
            br#"{"formatVersion":1,"id":"conformance-native","settingNamespaces":[]}"#.as_slice(),
        ),
    ])
}

/// Every tenant is active.
struct Active;

impl TenantCheck for Active {
    fn active(
        &self,
        _tenant_id: uuid::Uuid,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, String>> + Send + '_>> {
        Box::pin(std::future::ready(Ok(true)))
    }
}

async fn native_echo(call: Call<Value>) -> Result<Value, ActionError> {
    Ok(json!({"echo": call.body().get("parameters").cloned().unwrap_or(Value::Null)}))
}

/// C27 native mode: calls are signed for `kn-native://<id>` and carry no token, and the module
/// reads the internal JWKS behind the token file's token.
#[tokio::test]
async fn native_mode_signs_kn_native_and_sends_no_token() {
    let (listener, issuer) = kit_listener().await;
    let dir = scratch("native");
    std::fs::create_dir_all(&dir).unwrap();
    let token_file = dir.join("internal-token");
    std::fs::write(
        &token_file,
        format!("kn-test-internal.{}\n", uuid::Uuid::new_v4().simple()),
    )
    .unwrap();
    let version = dir.join("version");
    kn_module::pack::pack(&native_version(), None)
        .unwrap()
        .write_to(&version)
        .unwrap();
    let api = issuer.trim_end_matches("/api/modules").to_owned();
    let config = ModuleConfig::from_vars([
        (kn_module::config::ISSUER_VAR.to_owned(), issuer.clone()),
        (
            kn_module::config::NATIVE_ID_VAR.to_owned(),
            "conformance-native".to_owned(),
        ),
        (
            kn_module::config::JWKS_URL_VAR.to_owned(),
            format!("{api}/internal/modules/module-call-jwks"),
        ),
        (
            kn_module::config::JWKS_TOKEN_FILE_VAR.to_owned(),
            token_file.display().to_string(),
        ),
    ])
    .unwrap();
    let (_keys, refresh) = KeyRefresh::channel();
    let module = Module::builder(config, native_version())
        .action("echo", native_echo)
        .tenant_check(Active)
        .key_refresh(refresh)
        .build()
        .unwrap();
    let target = serve(module.router()).await;
    let options = RunOptions {
        manifest: version.display().to_string(),
        target: Some(target),
        native: Some("conformance-native".to_owned()),
        issuer,
        listen: Listen::Bound(listener),
        internal_token_file: Some(token_file.clone()),
        fixtures: None,
        selection: Selection::new(
            vec![
                "auth.valid".to_owned(),
                "auth.other-audience".to_owned(),
                "action.answer-shape".to_owned(),
                "health.ok".to_owned(),
                "lifecycle.installed".to_owned(),
                "auth.unknown-install".to_owned(),
                "token.only-to-the-api".to_owned(),
            ],
            Vec::new(),
        )
        .unwrap(),
        report: None,
        wait: Duration::from_secs(5),
    };
    let mut out = Vec::new();
    let (report, platform) = run_with_platform(options, &mut out).await.unwrap();
    let out = String::from_utf8(out).unwrap();
    let platform = platform.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(report.module.native);
    assert_eq!(platform.audience(), &Audience::Native("conformance-native".to_owned()));
    let got = outcomes(&report);
    for id in ["auth.valid", "auth.other-audience", "action.answer-shape", "health.ok"] {
        assert_eq!(got.get(id), Some(&Outcome::Passed), "{id}\n{out}");
    }
    for id in ["lifecycle.installed", "auth.unknown-install", "token.only-to-the-api"] {
        assert_eq!(got.get(id), Some(&Outcome::Skipped), "{id}\n{out}");
    }
    // Signed for kn-native://, and no call carried a token, so none was issued.
    let sent = platform.sent();
    assert!(!sent.is_empty());
    assert!(sent.iter().all(|call| call.token.is_none()));
    assert!(platform.issued_tokens().is_empty());
    assert!(platform.jwks_fetches() > 0, "the module read the internal JWKS");
}

/// A small native `tenant`-tier module (kn-dev spec p5/14 C2): one native action and one route,
/// no `baseUrl`.
fn native_tenant_version() -> VersionFiles {
    VersionFiles::from_files([
        (
            "kn-module.src.json",
            br#"{"protocolVersion":2,"id":"conformance-native","version":"1.0.0","name":"Conformance native","tier":"tenant","actions":[{"key":"echo","runtime":"native"}]}"#.as_slice(),
        ),
        (
            "package/package.json",
            br#"{"formatVersion":1,"id":"conformance-native","settingNamespaces":[]}"#.as_slice(),
        ),
        (
            "package/module-routes.json",
            br#"{"formatVersion":1,"routes":[{"key":"who","path":"/who","methods":["GET"],"auth":"required","permission":"API_ACCESS"}]}"#.as_slice(),
        ),
    ])
}

/// Kn-dev spec p5/14 C3: `--native` on a `tenant`-tier version signs its route calls as installed
/// calls (`sub` the install id, a token the kit issued, bound by `ath`) and checks M10 on them;
/// its own calls (the action) still carry no token.
#[tokio::test]
async fn native_tenant_mode_signs_installed_route_calls() {
    let (listener, issuer) = kit_listener().await;
    let dir = scratch("native-tenant");
    std::fs::create_dir_all(&dir).unwrap();
    let token_file = dir.join("internal-token");
    std::fs::write(
        &token_file,
        format!("kn-test-internal.{}\n", uuid::Uuid::new_v4().simple()),
    )
    .unwrap();
    let version = dir.join("version");
    kn_module::pack::pack(&native_tenant_version(), None)
        .unwrap()
        .write_to(&version)
        .unwrap();
    let api = issuer.trim_end_matches("/api/modules").to_owned();
    let config = ModuleConfig::from_vars([
        (kn_module::config::ISSUER_VAR.to_owned(), issuer.clone()),
        (
            kn_module::config::NATIVE_ID_VAR.to_owned(),
            "conformance-native".to_owned(),
        ),
        (
            kn_module::config::JWKS_URL_VAR.to_owned(),
            format!("{api}/internal/modules/module-call-jwks"),
        ),
        (
            kn_module::config::JWKS_TOKEN_FILE_VAR.to_owned(),
            token_file.display().to_string(),
        ),
    ])
    .unwrap();
    let (_keys, refresh) = KeyRefresh::channel();
    let module = Module::builder(config, native_tenant_version())
        .action("echo", native_echo)
        .route("who", |call: kn_module::routes::RouteCall| async move {
            // The installed call's token reaches the platform API, and only there.
            let listed = match call.platform() {
                Some(client) => client.list("notes", &kn_module::client::Query::new()).await.is_ok(),
                None => false,
            };
            kn_module::routes::RouteAnswer::json(
                StatusCode::OK,
                &json!({"install": call.context().install_id(), "listed": listed}),
            )
        })
        .tenant_check(Active)
        .key_refresh(refresh)
        .build()
        .unwrap();
    let target = serve(module.router()).await;
    let options = RunOptions {
        manifest: version.display().to_string(),
        target: Some(target),
        native: Some("conformance-native".to_owned()),
        issuer,
        listen: Listen::Bound(listener),
        internal_token_file: Some(token_file.clone()),
        fixtures: None,
        selection: Selection::new(
            vec![
                "auth.valid".to_owned(),
                "auth.tampered-access-token".to_owned(),
                "auth.route-claim-missing".to_owned(),
                "action.answer-shape".to_owned(),
                "token.only-to-the-api".to_owned(),
            ],
            Vec::new(),
        )
        .unwrap(),
        report: None,
        wait: Duration::from_secs(5),
    };
    let mut out = Vec::new();
    let (report, platform) = run_with_platform(options, &mut out).await.unwrap();
    let out = String::from_utf8(out).unwrap();
    let platform = platform.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(report.module.native);
    let got = outcomes(&report);
    for id in [
        "auth.valid",
        "auth.tampered-access-token",
        "auth.route-claim-missing",
        "action.answer-shape",
        "token.only-to-the-api",
    ] {
        assert_eq!(got.get(id), Some(&Outcome::Passed), "{id}\n{out}");
    }
    // Route calls carried a token the kit issued; the action's own calls carried none.
    let sent = platform.sent();
    assert!(
        sent.iter()
            .any(|call| call.path.starts_with("/routes/") && call.token.is_some())
    );
    assert!(
        sent.iter()
            .filter(|call| call.path.starts_with("/actions/"))
            .all(|call| call.token.is_none())
    );
    assert!(!platform.issued_tokens().is_empty());
    assert!(
        platform.requests().iter().any(|request| request.token.is_some()),
        "the route's platform call carried the installed call's token"
    );
}
