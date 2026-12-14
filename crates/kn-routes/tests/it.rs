//! The validator on the packages' real routes (copied from kn-protocol) and on each refusal.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use kn_routes::{ApiPrefixes, Route, RouteTable, RoutesFile, policies, top_level_segments, validate};
use serde_json::json;

const CORE: &str = r#"{"formatVersion":1,"owner":"core","routes":[
 {"id":"core.api","base":"root","tenant":true,"path":"/api/**","target":{"service":"kn-core"},"auth":"required","permission":"API_ACCESS"},
 {"id":"core.api.admin","base":"root","tenant":true,"path":"/api/admin/**","target":{"service":"kn-core"},"auth":"required","permission":"API_ACCESS","tags":["admin"]},
 {"id":"core.api.tenants","base":"root","tenant":true,"path":"/api/tenants","methods":["GET","HEAD"],"target":{"service":"kn-core"},"auth":"optional","permission":"API_ACCESS"},
 {"id":"core.api.tenants.one","base":"root","tenant":true,"path":"/api/tenants/*","methods":["GET","HEAD"],"target":{"service":"kn-core"},"auth":"optional","permission":"API_ACCESS"}
]}"#;

fn package_routes() -> Vec<Route> {
    let mut routes = Vec::new();
    for text in [
        CORE,
        include_str!("kn-edge.routes.json"),
        include_str!("kn-identity.routes.json"),
    ] {
        routes.extend(RoutesFile::parse(text.as_bytes()).unwrap().into_routes());
    }
    routes
}

fn route(value: serde_json::Value) -> Route {
    let mut base = json!({
        "id": "x", "owner": "test", "base": "root", "tenant": true, "path": "/x",
        "target": {"service": "kn-core"}, "auth": "required"
    });
    for (k, v) in value.as_object().unwrap() {
        base[k] = v.clone();
    }
    serde_json::from_value(base).unwrap()
}

fn reasons(routes: &[Route]) -> Vec<String> {
    validate(routes, &ApiPrefixes::default())
        .expect_err("should be refused")
        .0
        .into_iter()
        .map(|p| format!("{}: {}", p.routes.join(","), p.reason))
        .collect()
}

#[test]
fn the_packages_routes_validate_together() {
    let routes = package_routes();
    validate(&routes, &ApiPrefixes::default()).unwrap();
    let segments: Vec<String> = top_level_segments(&routes, None).into_iter().collect();
    // kn-edge's .well-known routes: the association file (kn-dev spec p8/02) and the protected-
    // resource metadata (kn-dev spec p8/07 C3).
    // kn-dev spec p9/10 R24: `/ui/shell/host.json` is kn-edge's.
    assert_eq!(
        segments,
        [".well-known", "actuator", "api", "internal", "robots.txt", "ui"]
    );
    // kn-dev spec p9/10 R21: the shared and refresh routes' first literals.
    let reserved: Vec<String> = kn_routes::custom_host_reserved_segments(&routes).into_iter().collect();
    assert_eq!(reserved, ["oauth2", "robots.txt", "ui"]);
    let with_issuer: Vec<String> = top_level_segments(&routes, Some("/auth")).into_iter().collect();
    assert!(with_issuer.contains(&"auth".to_owned()));
}

#[test]
fn table_round_trips_with_defaults() {
    let table = RouteTable {
        version: 3,
        routes: package_routes(),
    };
    let text = serde_json::to_string(&table).unwrap();
    let back: RouteTable = serde_json::from_str(&text).unwrap();
    assert_eq!(back, table);
    let edge_api = back.routes.iter().find(|r| r.id == "core.api").unwrap();
    assert_eq!(edge_api.response_headers, "api");
    assert!(!edge_api.forward_credentials);
}

#[test]
fn unknown_fields_and_targets_fail_the_schema() {
    let bad = json!({"id":"a","owner":"o","base":"root","tenant":false,"path":"/a","target":{"service":"kn-mail"},"auth":"public"});
    assert!(serde_json::from_value::<Route>(bad).is_err());
    let both = json!({"id":"a","owner":"o","base":"root","tenant":false,"path":"/a","target":{"service":"kn-core","handler":"robots"},"auth":"public"});
    assert!(serde_json::from_value::<Route>(both).is_err());
    let extra = json!({"id":"a","owner":"o","base":"root","tenant":false,"path":"/a","target":{"handler":"robots"},"auth":"public","secret":1});
    assert!(serde_json::from_value::<Route>(extra).is_err());
}

#[test]
fn each_rule_refuses() {
    let cases: Vec<(Vec<Route>, &str)> = vec![
        (
            vec![route(json!({"id": "a"})), route(json!({"id": "a", "path": "/y"}))],
            "id is used by 2 routes",
        ),
        (
            vec![route(json!({"id": "a"})), route(json!({"id": "b"}))],
            "same base, tenant flag, pattern and methods",
        ),
        (
            vec![
                route(json!({"id": "a", "path": "/a/*"})),
                route(json!({"id": "b", "path": "/*/b"})),
            ],
            "equal specificity",
        ),
        (vec![route(json!({"path": "/internal/**"}))], "internal or actuator"),
        (vec![route(json!({"path": "/actuator"}))], "internal or actuator"),
        (
            vec![route(json!({"auth": "public", "permission": "API_ACCESS"}))],
            "public route cannot name",
        ),
        (
            vec![route(json!({"forwardCredentials": true}))],
            "forwardCredentials needs a public route",
        ),
        (vec![route(json!({"kind": "ws"}))], "methods must be exactly [GET]"),
        (vec![route(json!({"path": "/a//b"}))], "empty segment"),
        (vec![route(json!({"id": "Bad"}))], "id does not match"),
        (
            vec![route(json!({"permission": "api_access"}))],
            "permission does not match",
        ),
        (vec![route(json!({"methods": ["GET", "GET"]}))], "without repeats"),
        (vec![route(json!({"timeouts": {"readMs": 0}}))], "timeouts must be"),
        (
            vec![route(json!({"tenant": false, "path": "/*"}))],
            "tenantless pattern must start",
        ),
        (
            vec![route(json!({"tenant": false, "path": "/**"}))],
            "tenantless pattern must start",
        ),
        (
            vec![route(
                json!({"path": "/api/files/**", "target": {"service": "kn-identity"}}),
            )],
            "/api/files is not listed for kn-identity",
        ),
        (
            vec![route(json!({"path": "/api/**", "target": {"service": "kn-shell"}}))],
            "must name a listed prefix",
        ),
    ];
    for (routes, expected) in cases {
        let found = reasons(&routes);
        assert!(found.iter().any(|r| r.contains(expected)), "{expected}: {found:?}");
    }
}

#[test]
fn route_to_the_listed_owner_passes() {
    let prefixes = ApiPrefixes([("files".to_owned(), "kn-identity".to_owned())].into_iter().collect());
    let routes = [route(
        json!({"path": "/api/files/**", "target": {"service": "kn-identity"}}),
    )];
    validate(&routes, &prefixes).unwrap();
    let routes = [
        route(json!({"id": "a", "methods": ["GET"]})),
        route(json!({"id": "b", "methods": ["POST"]})),
        route(json!({"id": "c", "tenant": false, "path": "/", "auth": "public"})),
    ];
    validate(&routes, &ApiPrefixes::default()).unwrap();
}

#[test]
fn the_seeded_route_policies_validate() {
    policies::compile(include_str!("route-policies.cedar")).unwrap();
}

#[test]
fn refusal_lists_each_problem_on_its_own_line() {
    let refused = validate(
        &[
            route(json!({"id": "a", "kind": "ws", "methods": ["GET", "POST"]})),
            route(json!({"id": "b", "path": "/internal"})),
        ],
        &ApiPrefixes::default(),
    )
    .unwrap_err();
    assert_eq!(refused.to_string().lines().count(), 2);
}

/// Spec p2/25: only a core route under a tenant admits a guest, never admin, issuer or `ws`.
#[test]
fn guest_route_rules() {
    let guest =
        json!({"id": "core.api", "owner": "core", "path": "/api/**", "auth": "guest", "permission": "API_ACCESS"});
    validate(&[route(guest.clone())], &ApiPrefixes::default()).unwrap();
    let with = |key: &str, value: serde_json::Value| {
        let mut r = guest.clone();
        r[key] = value;
        reasons(&[route(r)])
    };
    let socket = {
        let mut r = guest.clone();
        r["kind"] = json!("ws");
        r["methods"] = json!(["GET"]);
        reasons(&[route(r)])
    };
    let cases = [
        (with("tenant", json!(false)), "a guest route needs a tenant"),
        (
            with("tags", json!(["admin"])),
            "a route tagged admin cannot admit a guest",
        ),
        (
            with("base", json!("issuer")),
            "a route on the issuer base cannot admit a guest",
        ),
        (with("owner", json!("kn-notify")), "only core routes can admit a guest"),
        (socket, "a ws route needs auth required"),
    ];
    for (found, expected) in cases {
        assert!(found.iter().any(|reason| reason.contains(expected)), "{found:?}");
    }
    let parsed: Route = serde_json::from_value(serde_json::to_value(route(guest)).unwrap()).unwrap();
    assert_eq!(serde_json::to_value(&parsed).unwrap()["auth"], "guest");
}

#[test]
fn ws_route_rules() {
    // spec p2/02 E1: the realtime socket's route passes
    let socket = json!({"id": "realtime.socket", "path": "/ws/realtime", "methods": ["GET"], "kind": "ws", "permission": "API_ACCESS"});
    validate(&[route(socket.clone())], &ApiPrefixes::default()).unwrap();

    let with = |key: &str, value: serde_json::Value| {
        let mut r = socket.clone();
        r[key] = value;
        reasons(&[route(r)])
    };
    let cases = [
        (with("methods", json!(["GET", "HEAD"])), "methods must be exactly [GET]"),
        (with("methods", json!(["POST"])), "methods must be exactly [GET]"),
        (with("target", json!({"handler": "not-found"})), "must target a service"),
        (with("auth", json!("optional")), "needs auth required"),
        (with("cors", json!("upstream")), "needs cors edge"),
    ];
    for (found, expected) in cases {
        assert!(found.iter().any(|r| r.contains(expected)), "{expected}: {found:?}");
    }
    let mut no_methods = socket;
    no_methods.as_object_mut().unwrap().remove("methods");
    assert!(
        reasons(&[route(no_methods)])
            .iter()
            .any(|r| r.contains("exactly [GET]"))
    );
}

#[test]
fn route_to_another_owner_is_refused() {
    let routes = [route(
        json!({"path": "/api/files/**", "target": {"service": "kn-identity"}}),
    )];
    let error = validate(&routes, ApiPrefixes::contract()).unwrap_err();
    assert!(error.to_string().contains("/api/files is not listed for kn-identity"));
    let unknown = [route(
        json!({"path": "/api/unlisted/**", "target": {"service": "kn-identity"}}),
    )];
    assert!(validate(&unknown, ApiPrefixes::contract()).is_err());
}

#[test]
fn handler_target_is_not_checked() {
    let routes = [route(
        json!({"path": "/api/files/**", "target": {"handler": "not-found"}}),
    )];
    validate(&routes, ApiPrefixes::contract()).unwrap();
}

#[test]
fn notify_routes_use_the_reserved_service_prefix() {
    let routes = RoutesFile::parse(include_bytes!("kn-notify.routes.json"))
        .unwrap()
        .into_routes();
    validate(&routes, ApiPrefixes::contract()).unwrap();
    assert!(
        routes
            .iter()
            .all(|route| route.target == kn_routes::Target::Service(kn_routes::Service::Notify))
    );
    assert_eq!(kn_routes::Service::Notify.as_str(), "kn-notify");
}

#[test]
fn every_service_round_trips_through_its_name() {
    use kn_routes::Service;

    for (service, name) in [
        (Service::Cli, "kn-cli"),
        (Service::Core, "kn-core"),
        (Service::Identity, "kn-identity"),
        (Service::Notify, "kn-notify"),
        (Service::Shell, "kn-shell"),
    ] {
        assert_eq!(service.as_str(), name);
        assert_eq!(serde_json::to_value(service).unwrap(), json!(name));
        assert_eq!(serde_json::from_value::<Service>(json!(name)).unwrap(), service);
    }
    assert!(serde_json::from_value::<Service>(json!("kn-unknown")).is_err());
}

#[test]
fn cli_files_route_targets_kn_cli() {
    // kn-dev spec p5/19 C25: kn-core's `kn-cli` system package.
    let route = route(json!({
        "id": "cli.files", "owner": "kn-cli", "base": "root", "tenant": false, "path": "/cli/**",
        "methods": ["GET", "HEAD"], "target": {"service": "kn-cli"}, "auth": "public",
        "responseHeaders": "static"
    }));
    assert_eq!(route.target, kn_routes::Target::Service(kn_routes::Service::Cli));
    validate(std::slice::from_ref(&route), ApiPrefixes::contract()).unwrap();
}
