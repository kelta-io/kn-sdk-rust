#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::time::Duration;

use axum::body::Body;
use http::Request;
use kn_module::Audience;
use kn_module::installs::EphemeralInstallStore;
use kn_module::testing::{CallOptions, PortAnswer, TestPlatform};
use tower::ServiceExt;

use super::*;

const ISSUER: &str = "https://platform.example.com/api/modules";
const BASE: &str = "https://modules.example.com/conformance-stub";

fn config() -> ModuleConfig {
    ModuleConfig::new(ISSUER, Audience::Base(BASE.to_owned()))
}

fn stub(dir: &Path) -> Stub {
    Stub::new(config(), dir).unwrap()
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kn-module-stub-{name}-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&dir));
    dir
}

/// C33, C34: both versions pack, the main one with its base URL, and every handler matches a
/// declaration (C5).
#[test]
fn package_and_manifests_pack() {
    let main = kn_module::pack::pack(&main_version(), Some(BASE)).unwrap();
    let manifest = main.manifest();
    assert_eq!(manifest["id"], MODULE_ID);
    assert_eq!(manifest["tier"], "tenant");
    assert_eq!(manifest["baseUrl"], BASE);
    assert!(
        manifest.get("wasmComponents").is_none(),
        "the main version has no wasm capability"
    );
    let routes = main.module_routes().unwrap().expect("module-routes.json");
    let keys: Vec<_> = routes.routes.iter().map(|route| route.key.as_str()).collect();
    assert_eq!(keys, ["hello", "stream", "socket", "own", "hook"]);
    // Pack the stable collection prefixes required for a fresh install (p10/09 R9).
    let collections: Value = serde_json::from_slice(main.package_file("records/collections.json").unwrap()).unwrap();
    let prefixes: Vec<_> = collections["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| (row["name"].as_str().unwrap(), row["idPrefix"].as_str().unwrap()))
        .collect();
    assert_eq!(
        prefixes,
        [("conformance_stub_calls", "csc"), ("conformance_stub_items", "csi")]
    );
    // Every embedded source is a package file of the packed document.
    for (path, _) in MAIN_FILES {
        if let Some(rest) = path.strip_prefix("package/") {
            assert!(main.package_file(rest).is_some(), "{rest} is not in the package");
        }
    }

    let wasm = pack_wasm().unwrap();
    assert_eq!(wasm.manifest()["id"], WASM_MODULE_ID);
    // Kn-dev spec p4/11 → The conformance stub: the component and the bundle are pinned by the
    // packer and served under `wasm/`.
    let components = wasm.manifest()["wasmComponents"].as_array().unwrap().clone();
    assert_eq!(components.len(), 2);
    let served: Vec<&str> = wasm.wasm_files().map(|(path, _)| path).collect();
    assert_eq!(served, ["wasm/kn-extension-stub.wasm", "wasm/stub.js"]);
    for component in &components {
        assert_eq!(component["sha256"].as_str().map(str::len), Some(64), "{component}");
        assert!(served.contains(&component["path"].as_str().unwrap()));
    }
    assert_eq!(wasm.manifest()["hooks"].as_array().map(Vec::len), Some(2));
    assert_eq!(wasm.manifest()["validators"].as_array().map(Vec::len), Some(1));

    let store = EphemeralInstallStore::new();
    builder(config())
        .install_store(store)
        .allow_ephemeral()
        .build()
        .unwrap();
}

/// C34: the wasm-only version has no `baseUrl`, and the stub serves it at `/wasm/kn-module.json`
/// with its package document beside it, unauthenticated.
#[tokio::test]
async fn wasm_version_has_no_base_url() {
    let dir = scratch("wasm");
    let stub = stub(&dir);
    assert!(stub.wasm.manifest().get("baseUrl").is_none());
    assert_eq!(stub.wasm.manifest()["id"], WASM_MODULE_ID);

    let get = |path: &str| Request::builder().uri(path).body(Body::empty()).unwrap();
    let answer = stub.router().oneshot(get("/wasm/kn-module.json")).await.unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20).await.unwrap();
    assert_eq!(bytes.as_ref(), stub.wasm.manifest_bytes());
    let served: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(served.get("baseUrl").is_none());

    let package = format!("/wasm/{}", stub.wasm.package_path());
    let answer = stub.router().oneshot(get(&package)).await.unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20).await.unwrap();
    assert_eq!(bytes.as_ref(), stub.wasm.package_bytes());

    // The main version is still the module's own, with its base URL.
    let answer = stub.router().oneshot(get("/.well-known/kn-module.json")).await.unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20).await.unwrap();
    let main: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(main["baseUrl"], BASE);
    assert_eq!(main["id"], MODULE_ID);
    drop(std::fs::remove_dir_all(&dir));
}

/// The `Stub-Signature` header's grammar (C33).
#[test]
fn signature_header_is_sha256_hex() {
    let hex = "00ff".repeat(16);
    assert_eq!(
        signature_bytes(&format!("sha256={hex}")).unwrap(),
        [0x00, 0xff].repeat(16)
    );
    assert!(signature_bytes(&hex).is_none());
    assert!(signature_bytes("sha256=00").is_none());
    assert!(signature_bytes(&format!("sha256={}", "zz".repeat(32))).is_none());
}

/// The calls the stub recorded through the test platform's API, as `(kind, key, attributes)`.
fn recorded(platform: &TestPlatform) -> Vec<(String, String, Value)> {
    platform
        .records(CALLS)
        .into_iter()
        .map(|resource| {
            let attributes = resource["attributes"].clone();
            let text = |name: &str| attributes[name].as_str().unwrap_or_default().to_owned();
            (text("kind"), text("key"), attributes)
        })
        .collect()
}

/// The one record of `kind`/`key` written since `before` records.
fn one(platform: &TestPlatform, before: usize, kind: &str, key: &str) -> Value {
    let calls = recorded(platform);
    let new: Vec<_> = calls[before..]
        .iter()
        .filter(|(k, n, _)| k == kind && n == key)
        .collect();
    assert_eq!(new.len(), 1, "{kind}/{key}: {:?}", &calls[before..]);
    new[0].2.clone()
}

fn settings(greeting: &str) -> Map<String, Value> {
    let Value::Object(settings) = json!({"greeting": greeting}) else {
        unreachable!()
    };
    settings
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// C33: every handler with a token writes one `conformance_stub_calls` record (kind, key,
/// idempotency key, detail) before it answers, and answers as the cases expect; calls without a
/// token record nothing; no record holds a token.
#[tokio::test]
async fn every_handler_logs_its_call() {
    let platform = TestPlatform::start(BASE).await;
    platform.set_module(MODULE_ID, "1.0.0");
    let dir = scratch("handlers");
    let stub = Stub::new(platform.module_config(), &dir).unwrap();
    let router = stub.router();
    let options = CallOptions {
        settings: settings("bonjour"),
        ..CallOptions::default()
    };

    // installed: {installId, sequence, enabled}.
    let answer = platform.install(&router).await.unwrap();
    assert!(answer.status.is_success(), "{:?}", answer.status);
    let installed = one(&platform, 0, "lifecycle", "installed");
    assert_eq!(installed["detail"]["installId"], platform.install_id().to_string());
    assert_eq!(installed["detail"]["enabled"], true);
    assert!(installed["idempotencyKey"].is_string());

    // echo: {"echo": parameters, "settings": settings}; records {runId, parameters, settings}.
    let before = recorded(&platform).len();
    let answer = platform
        .call_action(&router, "echo", json!({"word": "hi"}), &options)
        .await
        .unwrap();
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(
        answer.json().unwrap(),
        json!({"output": {"echo": {"word": "hi"}, "settings": {"greeting": "bonjour"}}})
    );
    let echo = one(&platform, before, "action", "echo");
    assert_eq!(echo["detail"]["parameters"], json!({"word": "hi"}));
    assert_eq!(echo["detail"]["settings"], json!({"greeting": "bonjour"}));
    assert!(echo["detail"]["runId"].is_string());

    // fail: the business error Stub.Failed.
    let before = recorded(&platform).len();
    let answer = platform
        .call_action(&router, "fail", json!({}), &options)
        .await
        .unwrap();
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.json().unwrap()["error"]["name"], "Stub.Failed");
    one(&platform, before, "action", "fail");

    // slow: 202, one heartbeat, a task record, then {"done": true}.
    let before = recorded(&platform).len();
    let slow = CallOptions {
        task: Some(Duration::from_secs(60)),
        ..options.clone()
    };
    let call = platform.action_call("slow", json!({}), &slow);
    let body: Value = serde_json::from_slice(call.body_bytes()).unwrap();
    let task: uuid::Uuid = body["task"]["id"].as_str().unwrap().parse().unwrap();
    let answer = platform.send(&router, &call).await.unwrap();
    assert_eq!(answer.status, StatusCode::ACCEPTED);
    let outcome = async {
        loop {
            if let Some(outcome) = platform.task_outcome(task) {
                return outcome;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let outcome = tokio::time::timeout(Duration::from_secs(10), outcome).await.unwrap();
    assert_eq!(outcome.status, "SUCCEEDED");
    assert_eq!(outcome.output, Some(json!({"done": true})));
    assert!(platform.task_heartbeats(task) >= 1);
    one(&platform, before, "action", "slow");
    let beat = one(&platform, before, "task", "slow");
    assert_eq!(beat["detail"]["heartbeat"], true);
    assert_eq!(beat["detail"]["runId"], slow_run(&platform, before));

    // publish: the event names the call's run; records {runId, publishedRun, eventId}.
    let before = recorded(&platform).len();
    let answer = platform
        .call_action(&router, "publish", json!({}), &options)
        .await
        .unwrap();
    assert_eq!(answer.status, StatusCode::OK);
    let event_id = answer.json().unwrap()["output"]["eventId"].as_str().unwrap().to_owned();
    let published = one(&platform, before, "action", "publish");
    assert_eq!(published["detail"]["eventId"], event_id.as_str());
    assert_eq!(published["detail"]["publishedRun"], published["detail"]["runId"]);
    let events = platform.events();
    let event = events.iter().find(|event| event["id"] == event_id.as_str()).unwrap();
    assert_eq!(event["attributes"]["eventType"], PINGED);
    assert_eq!(
        event["relationships"]["run"]["data"]["id"],
        published["detail"]["runId"]
    );

    // notify: the port's output.
    let Value::Object(output) =
        json!({"id": uuid::Uuid::new_v4().to_string(), "status": "QUEUED", "locale": "en", "replayed": false})
    else {
        unreachable!()
    };
    platform.set_port_answer(NOTIFY_PORT, "send", PortAnswer::Output(output.clone()));
    let before = recorded(&platform).len();
    let parameters = json!({"to": "someone@example.com", "templateKey": "conformance.test"});
    let answer = platform
        .call_action(&router, "notify", parameters.clone(), &options)
        .await
        .unwrap();
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.json().unwrap()["output"], Value::Object(output));
    assert_eq!(
        one(&platform, before, "action", "notify")["detail"]["parameters"],
        parameters
    );
    assert_eq!(platform.port_calls().last().unwrap()["input"], parameters);

    // tick: {parameters} with the run's Idempotency-Key.
    let before = recorded(&platform).len();
    let call = platform.job_call("tick", json!({"n": 7}), &options);
    let run_key = call.key().unwrap().to_owned();
    let answer = platform.send(&router, &call).await.unwrap();
    assert!(answer.status.is_success(), "{:?}", answer.status);
    let tick = one(&platform, before, "job", "tick");
    assert_eq!(tick["detail"]["parameters"], json!({"n": 7}));
    assert_eq!(tick["idempotencyKey"], run_key.as_str());

    // records: {recordId, change}, keyed by the delivery.
    let before = recorded(&platform).len();
    let event = TestPlatform::record_event(ITEMS, json!({"label": "one"}));
    let record_id = event["record"]["id"].clone();
    let answer = platform.deliver(&router, "records", event, &options).await.unwrap();
    assert!(answer.status.is_success(), "{:?}", answer.status);
    let delivered = one(&platform, before, "event", "records");
    assert_eq!(delivered["detail"]["recordId"], record_id);
    assert_eq!(delivered["detail"]["change"], "created");
    assert!(delivered["idempotencyKey"].is_string());

    // pings: {eventId, eventType, payload}.
    let before = recorded(&platform).len();
    let event = TestPlatform::catalog_event(PINGED, json!({"runId": uuid::Uuid::new_v4().to_string()}));
    let answer = platform
        .deliver(&router, "pings", event.clone(), &options)
        .await
        .unwrap();
    assert!(answer.status.is_success(), "{:?}", answer.status);
    assert_eq!(
        one(&platform, before, "event", "pings")["detail"]["eventId"],
        event["id"]
    );

    // The provided port's echo answers its input.
    let before = recorded(&platform).len();
    let answer = platform
        .call_port(&router, ECHO_PORT, "echo", json!({"word": "hi"}), &options)
        .await
        .unwrap();
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.json().unwrap()["output"], json!({"word": "hi"}));
    one(&platform, before, "port", "echo");

    // hello: {query, caller, route}.
    let before = recorded(&platform).len();
    let answer = platform
        .call_route(&router, "hello", http::Method::GET, "/hello?who=ada", None, &options)
        .await
        .unwrap();
    assert_eq!(answer.status, StatusCode::OK);
    let hello = answer.json().unwrap();
    assert_eq!(hello["query"], "who=ada");
    assert_eq!(hello["route"]["key"], "hello");
    assert_eq!(one(&platform, before, "route", "hello")["detail"], hello);

    // stream: data 1, 2, 3, then the end.
    let before = recorded(&platform).len();
    let answer = platform
        .call_route(&router, "stream", http::Method::GET, "/stream", None, &options)
        .await
        .unwrap();
    assert_eq!(answer.status, StatusCode::OK);
    assert!(answer.content_type().unwrap().starts_with("text/event-stream"));
    let text = String::from_utf8(answer.body.to_vec()).unwrap();
    assert_eq!(text, "data: 1\n\ndata: 2\n\ndata: 3\n\n");
    one(&platform, before, "route", "stream");

    // own: an acting route that declares `principal` (kn-dev spec p5/01 C27) records with the
    // principal token; a call without it is refused `401` by the router.
    let principal = CallOptions {
        acts_for: true,
        principal_token: true,
        ..options.clone()
    };
    let before = recorded(&platform).len();
    let answer = platform
        .call_route(&router, "own", http::Method::GET, "/own", None, &principal)
        .await
        .unwrap();
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.json().unwrap()["principal"], true);
    one(&platform, before, "route", "own");
    let acting_only = CallOptions {
        acts_for: true,
        ..options.clone()
    };
    let answer = platform
        .call_route(&router, "own", http::Method::GET, "/own", None, &acting_only)
        .await
        .unwrap();
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);

    // hook: 204 for sha256=<hex HMAC of the raw body> with the credential's key, 400 otherwise.
    platform.set_credential(
        HOOK_CREDENTIAL,
        "conformance-stub-hmac",
        json!({}),
        json!({"key": "stub-test-key"}),
    );
    let raw = bytes::Bytes::from_static(&[0x7b, 0x22, 0x78, 0x22, 0x3a, 0x22, 0xc3, 0xa9, 0x00, 0xff, 0x22, 0x7d]);
    let key = hmac::Key::new(hmac::HMAC_SHA256, b"stub-test-key");
    let good = format!("sha256={}", hex(hmac::sign(&key, &raw).as_ref()));
    for (signature, status) in [
        (good, StatusCode::NO_CONTENT),
        (format!("sha256={}", "0".repeat(64)), StatusCode::BAD_REQUEST),
    ] {
        let before = recorded(&platform).len();
        let public = CallOptions {
            route_client: Some("203.0.113.7".to_owned()),
            token: Some(true),
            headers: vec![(
                http::HeaderName::from_static(SIGNATURE_HEADER),
                http::HeaderValue::from_str(&signature).unwrap(),
            )],
            ..options.clone()
        };
        let answer = platform
            .call_route(
                &router,
                "hook",
                http::Method::POST,
                "/hook",
                Some((raw.clone(), "application/octet-stream")),
                &public,
            )
            .await
            .unwrap();
        assert_eq!(answer.status, status);
        assert_eq!(
            one(&platform, before, "route", "hook")["detail"]["bodyBytes"],
            raw.len()
        );
    }

    // Health, disabled and uninstalled carry no token: nothing is recorded. enabled is.
    let before = recorded(&platform).len();
    assert_eq!(platform.health(&router).await.unwrap().status, StatusCode::OK);
    let answer = platform
        .notice(&router, "disabled", platform.next_sequence())
        .await
        .unwrap();
    assert!(answer.status.is_success(), "{:?}", answer.status);
    assert_eq!(recorded(&platform).len(), before);
    let answer = platform
        .notice(&router, "enabled", platform.next_sequence())
        .await
        .unwrap();
    assert!(answer.status.is_success(), "{:?}", answer.status);
    assert_eq!(
        one(&platform, before, "lifecycle", "enabled")["detail"]["enabled"],
        true
    );

    // No record holds a token the platform handed out.
    let stored = serde_json::to_string(&platform.records(CALLS)).unwrap();
    for issued in platform.issued_tokens() {
        assert!(
            !stored.contains(&issued.token),
            "a record holds the token of {}",
            issued.label
        );
    }
    drop(std::fs::remove_dir_all(&dir));
}

/// The `runId` of the slow action's own record written since `before`.
fn slow_run(platform: &TestPlatform, before: usize) -> Value {
    one(platform, before, "action", "slow")["detail"]["runId"].clone()
}
