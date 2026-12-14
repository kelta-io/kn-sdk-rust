use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::{
    ApiPrefixes, Auth, Base, Cors, CustomHosts, Handler, Kind, Method, Pattern, Route, Segment, Service, Target, module,
};

/// One reason a table is refused, with the routes it concerns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    /// The route ids involved, sorted.
    pub routes: Vec<String>,
    /// What is wrong.
    pub reason: String,
}

/// A refused table: every problem found.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub struct Refused(pub Vec<Problem>);

impl fmt::Display for Refused {
    /// One line per problem: `route-a, route-b: reason`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, p) in self.0.iter().enumerate() {
            if i > 0 {
                writeln!(f)?;
            }
            write!(f, "{}: {}", p.routes.join(", "), p.reason)?;
        }
        Ok(())
    }
}

const RESERVED_AFTER_SLUG: [&str; 2] = ["internal", "actuator"];

/// The one package whose routes may admit a guest, so a module cannot open itself (spec p2/25).
const GUEST_OWNER: &str = "core";

fn is_id(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=128).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'-'))
}

/// `^[a-z][a-z0-9-]{0,max-1}$`.
pub(crate) fn is_name(s: &str, max: usize) -> bool {
    let b = s.as_bytes();
    (1..=max).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// `^[A-Z][A-Z0-9_]{0,99}$`.
pub(crate) fn is_permission(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=100).contains(&b.len())
        && b[0].is_ascii_uppercase()
        && b.iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_')
}

/// A package name, or `module:<moduleId>` for a module's derived routes (kn-dev spec p4/06 C3):
/// no other owner takes a colon.
fn is_owner(s: &str) -> bool {
    is_name(s, 64) || module::owner_module_id(s).is_some()
}

const MAX_TIMEOUT_MS: u64 = 86_400_000;
const MAX_BODY_BYTES: u64 = 1_073_741_824;

/// Checks a whole table (spec p1/10 → Validation): the schema's rules, unique ids, no two
/// routes a request could match with equal specificity, nothing exposed after a slug under
/// `internal` or `actuator`, credentials rules, the `ws` rules (spec p2/02 E1), the `guest` rules
/// (spec p2/25), the `module-routes` handler's rules (kn-dev spec p4/06 C9), and the `/api/`
/// prefixes of other services. Every problem is reported.
pub fn validate(routes: &[Route], prefixes: &ApiPrefixes) -> Result<(), Refused> {
    let mut problems = Vec::new();
    let mut one = |route: &Route, reason: String| {
        problems.push(Problem {
            routes: vec![route.id.clone()],
            reason,
        });
    };

    let mut patterns = Vec::with_capacity(routes.len());
    for route in routes {
        if !is_id(&route.id) {
            one(route, "id does not match ^[a-z0-9][a-z0-9.-]{0,127}$".into());
        }
        if !is_owner(&route.owner) {
            one(
                route,
                "owner does not match ^[a-z][a-z0-9-]{0,63}$ or ^module:[a-z][a-z0-9-]{0,62}$".into(),
            );
        }
        let pattern = match Pattern::parse(&route.path) {
            Ok(p) => Some(p),
            Err(e) => {
                one(route, e);
                None
            }
        };
        if let Some(methods) = &route.methods {
            let unique: BTreeSet<_> = methods.iter().collect();
            if methods.is_empty() || unique.len() != methods.len() {
                one(route, "methods must be a non-empty list without repeats".into());
            }
        }
        // Kn-dev spec p5/01 C1: only a module's derived required http or sse route acts for its
        // caller.
        if route.acts_for.is_some()
            && (module::owner_module_id(&route.owner).is_none()
                || route.auth != Auth::Required
                || route.kind == Kind::Ws)
        {
            one(route, "actsFor is only on a module's required http or sse route".into());
        }
        // Kn-dev spec p8/07 C1: only a module's derived required acting route on one URI (no
        // wildcard) is an OAuth protected resource.
        if route.oauth_resource
            && (module::owner_module_id(&route.owner).is_none()
                || route.auth != Auth::Required
                || route.acts_for.is_none()
                || pattern.as_ref().is_none_or(|p| !p.is_literal()))
        {
            one(
                route,
                "oauthResource is only on a module's required acting route whose path has no wildcard".into(),
            );
        }
        // Kn-dev spec p8/05 C9, p8/06 R7: only a module's derived required http route that does not
        // act for its caller, and that serves GET, admits a delegated caller.
        if route.delegated_callers
            && (module::owner_module_id(&route.owner).is_none()
                || route.auth != Auth::Required
                || route.kind != Kind::Http
                || route.acts_for.is_some()
                || !route.methods.as_ref().is_some_and(|m| m.contains(&crate::Method::Get)))
        {
            one(
                route,
                "delegatedCallers is only on a module's required http GET route that does not act for its caller"
                    .into(),
            );
        }
        // Kn-dev spec p8/07 C3: cors public goes with the protected-resource-metadata handler and
        // only with it.
        let metadata = route.target == Target::Handler(Handler::ProtectedResourceMetadata);
        if (route.cors == Cors::Public) != metadata {
            one(
                route,
                "cors public is exactly the protected-resource-metadata handler's".into(),
            );
        }
        if metadata
            && (route.tenant
                || route.auth != Auth::Public
                || route.methods.as_deref() != Some(&[Method::Get][..])
                || route.base != Base::Root
                || !pattern.as_ref().is_some_and(Pattern::has_rest))
        {
            one(
                route,
                "the protected-resource-metadata handler is a tenantless public GET route on the root base whose path ends with /**".into(),
            );
        }
        if let Some(permission) = &route.permission {
            if !is_permission(permission) {
                one(route, "permission does not match ^[A-Z][A-Z0-9_]{0,99}$".into());
            }
            if route.auth == Auth::Public {
                one(route, "a public route cannot name a permission".into());
            }
        }
        let tags: BTreeSet<_> = route.tags.iter().collect();
        if route.tags.len() > 16 || tags.len() != route.tags.len() || !route.tags.iter().all(|t| is_name(t, 64)) {
            one(
                route,
                "tags must be at most 16 unique names (^[a-z][a-z0-9-]{0,63}$)".into(),
            );
        }
        if !is_name(&route.response_headers, 64) {
            one(route, "responseHeaders does not match ^[a-z][a-z0-9-]{0,63}$".into());
        }
        let t = route.timeouts;
        if [t.connect_ms, t.read_ms, t.write_ms, t.idle_ms]
            .into_iter()
            .flatten()
            .any(|ms| !(1..=MAX_TIMEOUT_MS).contains(&ms))
        {
            one(route, format!("timeouts must be 1 to {MAX_TIMEOUT_MS} ms"));
        }
        if route.max_body_bytes.is_some_and(|b| b > MAX_BODY_BYTES) {
            one(route, format!("maxBodyBytes must be at most {MAX_BODY_BYTES}"));
        }
        if route.forward_credentials && route.auth != Auth::Public {
            one(route, "forwardCredentials needs a public route".into());
        }
        if route.kind == Kind::Ws {
            // spec p2/02 E1: a WebSocket handshake is a GET, tunnelled to a service, signed in,
            // with the edge's CORS (none applies to a WebSocket).
            if route.methods.as_deref() != Some(&[Method::Get][..]) {
                one(route, "a ws route's methods must be exactly [GET]".into());
            }
            if !matches!(route.target, Target::Service(_)) {
                one(route, "a ws route must target a service".into());
            }
            if route.auth != Auth::Required {
                one(route, "a ws route needs auth required".into());
            }
            if route.cors != Cors::Edge {
                one(route, "a ws route needs cors edge".into());
            }
        }
        if route.target == Target::Handler(Handler::ModuleRoutes) {
            // kn-dev spec p4/06 C9: the one platform row that reserves the module segment and
            // hands the rest of the path to the tenant's derived routes.
            if !route.tenant {
                one(route, "the module-routes handler needs a tenant".into());
            }
            if !pattern.as_ref().is_some_and(Pattern::has_rest) {
                one(route, "the module-routes handler's path must end with /**".into());
            }
        }
        if route.auth == Auth::Guest {
            // Spec p2/25: anonymous callers reach one tenant's public data, through core, and
            // never an admin, sign-in or socket route.
            if !route.tenant {
                one(route, "a guest route needs a tenant".into());
            }
            if route.tags.iter().any(|tag| tag == "admin") {
                one(route, "a route tagged admin cannot admit a guest".into());
            }
            if route.base == Base::Issuer {
                one(route, "a route on the issuer base cannot admit a guest".into());
            }
            if route.owner != GUEST_OWNER {
                one(route, format!("only {GUEST_OWNER} routes can admit a guest"));
            }
        }
        // Kn-dev spec p9/10 R21: what a route is on a custom host.
        match route.custom_hosts {
            Some(CustomHosts::Tenant) if !(route.tenant && route.base == Base::Root) => {
                one(
                    route,
                    "customHosts tenant is only on a tenant route of base root".into(),
                );
            }
            Some(CustomHosts::Shared) if route.tenant || route.base != Base::Root => {
                one(
                    route,
                    "customHosts shared is only on a tenantless route of base root".into(),
                );
            }
            Some(CustomHosts::Refresh) if !route.tenant || route.base != Base::Issuer => {
                one(
                    route,
                    "customHosts refresh is only on a tenant route of base issuer".into(),
                );
            }
            _ => {}
        }
        if matches!(route.custom_hosts(), CustomHosts::Shared | CustomHosts::Refresh)
            && pattern.as_ref().is_some_and(|p| p.first_literal().is_none())
        {
            one(
                route,
                "a shared or refresh route's path must start with a literal segment".into(),
            );
        }
        if route.target == Target::Handler(Handler::CustomHost)
            && (route.tenant
                || route.base != Base::Root
                || route.auth != Auth::Public
                || route.custom_hosts() != CustomHosts::Shared
                || !route
                    .methods
                    .as_ref()
                    .is_some_and(|m| m.iter().all(|m| matches!(m, Method::Get | Method::Head))))
        {
            one(
                route,
                "the custom-host handler is a tenantless public GET or HEAD route of base root with customHosts shared"
                    .into(),
            );
        }
        if let Some(p) = &pattern {
            if route.tenant {
                if p.first_literal().is_some_and(|l| RESERVED_AFTER_SLUG.contains(&l)) {
                    one(
                        route,
                        "a pattern after a slug cannot start with internal or actuator".into(),
                    );
                }
            } else if p.first_literal().is_none() && !(p.segments().is_empty() && !p.has_rest()) {
                one(
                    route,
                    "a tenantless pattern must start with a literal segment, or be / alone".into(),
                );
            }
            if let Some(reason) = api_prefix_problem(route, p, prefixes) {
                one(route, reason);
            }
        }
        patterns.push(pattern);
    }

    let mut ids: BTreeMap<&str, usize> = BTreeMap::new();
    for route in routes {
        *ids.entry(route.id.as_str()).or_default() += 1;
    }
    for (id, count) in ids {
        if count > 1 {
            problems.push(Problem {
                routes: vec![id.to_owned()],
                reason: format!("id is used by {count} routes"),
            });
        }
    }

    let module_handlers: Vec<&Route> = routes
        .iter()
        .filter(|r| r.target == Target::Handler(Handler::ModuleRoutes))
        .collect();
    let metadata_handlers: Vec<String> = routes
        .iter()
        .filter(|r| r.target == Target::Handler(Handler::ProtectedResourceMetadata))
        .map(|r| r.id.clone())
        .collect();
    if metadata_handlers.len() > 1 {
        let mut ids = metadata_handlers;
        ids.sort();
        problems.push(Problem {
            routes: ids,
            reason: "only one route may target the protected-resource-metadata handler".into(),
        });
    }

    let host_handlers: Vec<String> = routes
        .iter()
        .filter(|r| r.target == Target::Handler(Handler::CustomHost))
        .map(|r| r.id.clone())
        .collect();
    if host_handlers.len() > 1 {
        let mut ids = host_handlers;
        ids.sort();
        problems.push(Problem {
            routes: ids,
            reason: "only one route may target the custom-host handler".into(),
        });
    }
    custom_host_conflicts(routes, &patterns, &mut problems);

    if module_handlers.len() > 1 {
        let mut ids: Vec<String> = module_handlers.iter().map(|r| r.id.clone()).collect();
        ids.sort();
        problems.push(Problem {
            routes: ids,
            reason: "only one route may target the module-routes handler".into(),
        });
    }

    for (i, a) in routes.iter().enumerate() {
        for (j, b) in routes.iter().enumerate().skip(i + 1) {
            let (Some(pa), Some(pb)) = (&patterns[i], &patterns[j]) else {
                continue;
            };
            if ambiguous(a, pa, b, pb) {
                let mut ids = vec![a.id.clone(), b.id.clone()];
                ids.sort();
                let reason = if a.path == b.path {
                    "same base, tenant flag, pattern and methods".to_owned()
                } else {
                    "a request can match both with equal specificity".to_owned()
                };
                problems.push(Problem { routes: ids, reason });
            }
        }
    }

    if problems.is_empty() {
        Ok(())
    } else {
        problems.sort_by(|x, y| x.routes.cmp(&y.routes).then_with(|| x.reason.cmp(&y.reason)));
        Err(Refused(problems))
    }
}

/// Kn-dev spec p9/10 R21's validation: on a custom host, a path's first segment chooses between
/// the `shared`, the `refresh` and the `tenant` routes, so no first literal segment may belong to
/// two of those groups. Literal first segments only: a `tenant` route that starts with a wildcard
/// (the shell's pages) never conflicts.
fn custom_host_conflicts(routes: &[Route], patterns: &[Option<Pattern>], problems: &mut Vec<Problem>) {
    let mut groups: BTreeMap<&str, BTreeMap<CustomHosts, Vec<&str>>> = BTreeMap::new();
    for (route, pattern) in routes.iter().zip(patterns) {
        let kind = route.custom_hosts();
        if kind == CustomHosts::None {
            continue;
        }
        if let Some(first) = pattern.as_ref().and_then(Pattern::first_literal) {
            groups
                .entry(first)
                .or_default()
                .entry(kind)
                .or_default()
                .push(route.id.as_str());
        }
    }
    for (segment, kinds) in groups {
        if kinds.len() < 2 {
            continue;
        }
        let mut ids: Vec<String> = kinds.values().flatten().map(|id| (*id).to_owned()).collect();
        ids.sort();
        ids.dedup();
        let names: Vec<&str> = kinds.keys().map(|k| k.as_str()).collect();
        problems.push(Problem {
            routes: ids,
            reason: format!(
                "on a custom host the first segment {segment} belongs to {} routes",
                names.join(" and ")
            ),
        });
    }
}

/// The first literal segments of the `shared` and `refresh` routes (kn-dev spec p9/10 R21): on a
/// custom host these segments never reach the tenant's routes, so core refuses a `ui-routes` path
/// that starts with one (`reservedPath`).
pub fn custom_host_reserved_segments(routes: &[Route]) -> BTreeSet<String> {
    routes
        .iter()
        .filter(|r| matches!(r.custom_hosts(), CustomHosts::Shared | CustomHosts::Refresh))
        .filter_map(|r| Pattern::parse(&r.path).ok())
        .filter_map(|p| p.first_literal().map(str::to_owned))
        .collect()
}

/// Two routes a request could match with no winner (Matching 5): same base and tenant flag,
/// a method in common, overlapping patterns, and equal specificity on every rule.
pub(crate) fn ambiguous(a: &Route, pa: &Pattern, b: &Route, pb: &Pattern) -> bool {
    a.base == b.base
        && a.tenant == b.tenant
        && a.methods.is_some() == b.methods.is_some()
        && a.allowed_methods().iter().any(|m| b.allows(*m))
        && pa.specificity(pb) == Ordering::Equal
        && pa.has_rest() == pb.has_rest()
        && pa.overlaps(pb)
}

/// A route under `/{slug}/api/<segment>` that targets a service other than kn-core needs
/// `<segment>` listed for that service.
fn api_prefix_problem(route: &Route, pattern: &Pattern, prefixes: &ApiPrefixes) -> Option<String> {
    let Target::Service(service) = route.target else {
        return None;
    };
    if service == Service::Core || route.base != Base::Root || !route.tenant {
        return None;
    }
    if pattern.first_literal() != Some("api") {
        return None;
    }
    match pattern.segments().get(1) {
        Some(Segment::Literal(prefix)) if prefixes.0.get(prefix).map(String::as_str) == Some(service.as_str()) => None,
        Some(Segment::Literal(prefix)) => Some(format!(
            "/api/{prefix} is not listed for {} in kn-protocol public-api/api-prefixes.yaml",
            service.as_str()
        )),
        _ => Some(format!(
            "a {} route under /api/ must name a listed prefix",
            service.as_str()
        )),
    }
}

/// The edge's top-level segments (spec p1/10 → Reserved top-level segments): the first literal
/// segments of the tenantless `root` routes, plus the first segment of the issuer base's path
/// when it has one. Core refuses them as slugs (spec p1/06 C6).
pub fn top_level_segments(routes: &[Route], issuer_path: Option<&str>) -> BTreeSet<String> {
    let mut segments: BTreeSet<String> = routes
        .iter()
        .filter(|r| r.base == Base::Root && !r.tenant)
        .filter_map(|r| Pattern::parse(&r.path).ok())
        .filter_map(|p| p.first_literal().map(str::to_owned))
        .collect();
    if let Some(first) = issuer_path
        .and_then(|p| p.trim_start_matches('/').split('/').next())
        .filter(|s| !s.is_empty())
    {
        segments.insert(first.to_owned());
    }
    segments
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use serde_json::json;

    use super::*;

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
    fn module_owner_is_the_only_owner_with_a_colon() {
        let longest = format!("module:m{}", "a".repeat(62));
        for owner in ["core", "kn-edge", "module:acc-billing", longest.as_str()] {
            validate(&[route(json!({"owner": owner}))], &ApiPrefixes::default())
                .unwrap_or_else(|e| panic!("{owner}: {e}"));
        }
        let too_long = format!("module:m{}", "a".repeat(63));
        for owner in [
            "module:",
            "module:Acc",
            "module:1abc",
            "module:a:b",
            "modules:acc",
            "tenant:acc",
            "core:acc",
            ":acc",
            "module:acc billing",
            too_long.as_str(),
        ] {
            assert_eq!(
                reasons(&[route(json!({"owner": owner}))]),
                ["x: owner does not match ^[a-z][a-z0-9-]{0,63}$ or ^module:[a-z][a-z0-9-]{0,62}$"],
                "{owner}"
            );
        }
    }

    #[test]
    fn one_module_routes_handler_under_a_tenant_rest_path() {
        let handler = |id: &str, extra: serde_json::Value| {
            let mut value = json!({
                "id": id, "owner": "core", "path": "/modules/**",
                "target": {"handler": "module-routes"}, "auth": "public"
            });
            for (k, v) in extra.as_object().unwrap() {
                value[k] = v.clone();
            }
            route(value)
        };
        // Core's row (kn-dev spec p4/06 C9): every method, cors edge.
        let core = handler("core.modules.routes", json!({}));
        assert_eq!(core.target, Target::Handler(Handler::ModuleRoutes));
        validate(std::slice::from_ref(&core), &ApiPrefixes::default()).unwrap();
        // A derived route below it is more specific and lists its methods: no ambiguity.
        let derived = route(json!({
            "id": "module.acc-x.plans", "owner": "module:acc-x", "path": "/modules/acc-x/plans",
            "methods": ["GET"], "permission": "API_ACCESS", "responseHeaders": "module"
        }));
        validate(&[core.clone(), derived], &ApiPrefixes::default()).unwrap();

        assert_eq!(
            reasons(&[handler("a", json!({"tenant": false}))]),
            ["a: the module-routes handler needs a tenant"]
        );
        for path in ["/modules", "/modules/*", "/"] {
            assert_eq!(
                reasons(&[handler("a", json!({"path": path}))]),
                ["a: the module-routes handler's path must end with /**"],
                "{path}"
            );
        }
        assert_eq!(
            reasons(&[core, handler("b", json!({"path": "/other/**"}))]),
            ["b,core.modules.routes: only one route may target the module-routes handler"]
        );
    }
}
