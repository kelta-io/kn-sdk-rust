use std::fmt;

use axum::Router;
use axum::handler::Handler;
use axum::routing::{self, MethodRouter};
use kn_jsonapi::{Negotiate, Policy};

use crate::RequestId;

/// One `METHOD path` a router serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RouteEntry {
    /// HTTP method, upper case.
    pub method: &'static str,
    /// axum path pattern, e.g. `/api/{collection}/{id}`.
    pub path: &'static str,
}

impl fmt::Display for RouteEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.method, self.path)
    }
}

impl RouteEntry {
    /// The path with every parameter name blanked, so `/a/{id}` and `/a/{key}` compare equal.
    fn shape(&self) -> String {
        let mut shape = String::with_capacity(self.path.len());
        let mut in_param = false;
        for c in self.path.chars() {
            match c {
                '{' => {
                    in_param = true;
                    shape.push('{');
                }
                '}' => {
                    in_param = false;
                    shape.push('}');
                }
                '*' if in_param => shape.push('*'),
                _ if in_param => {}
                _ => shape.push(c),
            }
        }
        shape
    }
}

/// One service's router plus the table of every route it registered.
///
/// Routes are added one method and path at a time so the table can be snapshot-tested (agent
/// guide, rule 7). `S` is the handler state; [`Routes::with_state`] turns it into `Routes<()>`.
pub struct Routes<S = ()> {
    router: Router<S>,
    table: Vec<RouteEntry>,
    policies: Vec<(RouteEntry, &'static Policy)>,
}

impl<S> fmt::Debug for Routes<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Routes")
            .field("table", &self.table)
            .field("policies", &self.policies)
            .finish_non_exhaustive()
    }
}

impl<S: Clone + Send + Sync + 'static> Default for Routes<S> {
    fn default() -> Self {
        Self::new()
    }
}

/// The request id of `meta.requestId` in kn-jsonapi's answers.
fn request_id(extensions: &http::Extensions) -> Option<String> {
    extensions.get::<RequestId>().map(|id| id.as_str().to_owned())
}

macro_rules! api_method {
    ($(#[$doc:meta])* $fn:ident, $method:literal, $routing:ident) => {
        $(#[$doc])*
        pub fn $fn<H, T>(self, path: &'static str, policy: &'static Policy, handler: H) -> Self
        where
            H: Handler<T, S>,
            T: 'static,
        {
            self.add_api($method, path, policy, routing::$routing(handler))
        }
    };
}

macro_rules! method {
    ($(#[$doc:meta])* $fn:ident, $method:literal) => {
        $(#[$doc])*
        pub fn $fn<H, T>(self, path: &'static str, handler: H) -> Self
        where
            H: Handler<T, S>,
            T: 'static,
        {
            self.add($method, path, routing::$fn(handler))
        }
    };
}

impl<S: Clone + Send + Sync + 'static> Routes<S> {
    /// No routes.
    pub fn new() -> Self {
        Self {
            router: Router::new(),
            table: Vec::new(),
            policies: Vec::new(),
        }
    }

    api_method!(
        /// Adds `GET path`, a JSON:API route negotiated by `policy` (spec p2/40, rule 2):
        /// kn-jsonapi's [`Negotiate`] answers `406`, `415` and `400` before the handler runs, and
        /// the handler takes the admitted [`kn_jsonapi::QueryParams`] as an extractor.
        get_api,
        "GET",
        get
    );
    api_method!(
        /// Adds `POST path`, a JSON:API route negotiated by `policy` (see [`Routes::get_api`]).
        post_api,
        "POST",
        post
    );
    api_method!(
        /// Adds `PATCH path`, a JSON:API route negotiated by `policy` (see [`Routes::get_api`]).
        patch_api,
        "PATCH",
        patch
    );
    api_method!(
        /// Adds `DELETE path`, a JSON:API route negotiated by `policy` (see [`Routes::get_api`]).
        delete_api,
        "DELETE",
        delete
    );

    fn add_api(
        mut self,
        method: &'static str,
        path: &'static str,
        policy: &'static Policy,
        method_router: MethodRouter<S>,
    ) -> Self {
        let layer = Negotiate::new(policy).request_id(request_id);
        self = self.add(method, path, method_router.layer(layer));
        self.policies.push((RouteEntry { method, path }, policy));
        self
    }

    method!(
        /// Adds `GET path`.
        get,
        "GET"
    );
    method!(
        /// Adds `POST path`.
        post,
        "POST"
    );
    method!(
        /// Adds `PUT path`.
        put,
        "PUT"
    );
    method!(
        /// Adds `PATCH path`.
        patch,
        "PATCH"
    );
    method!(
        /// Adds `DELETE path`.
        delete,
        "DELETE"
    );
    method!(
        /// Adds `OPTIONS path`: a CORS preflight answer for the routes of `path` (spec p1/09a,
        /// kn-identity's token and userinfo endpoints). Without it a preflight gets `405`.
        options,
        "OPTIONS"
    );

    fn add(mut self, method: &'static str, path: &'static str, method_router: MethodRouter<S>) -> Self {
        let entry = RouteEntry { method, path };
        if let Some(existing) = self
            .table
            .iter()
            .find(|e| e.method == method && e.shape() == entry.shape())
        {
            // A programming error in a route function; the route-table test catches it first.
            panic!("{entry} is already registered as {existing}");
        }
        self.router = self.router.route(path, method_router);
        self.table.push(entry);
        self
    }

    /// The answer to a request whose path one of these routes matches but whose method none
    /// serves (spec p1/08 R3: core's `405` envelope), instead of axum's empty `405`. It applies
    /// to the routes added so far, and to no other service's: call it after the last route.
    #[must_use]
    pub fn method_not_allowed_fallback<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.router = self.router.method_not_allowed_fallback(handler);
        self
    }

    /// Applies middleware to the routes registered so far, preserving their route table and
    /// JSON:API policies (spec p2/06: core's tenant concurrency layer). Routes added afterward,
    /// other services and unmatched paths are unaffected. Call after registering the intended
    /// route group; axum rejects an empty group. Later layers run outside earlier layers.
    pub fn route_layer<L>(mut self, layer: L) -> Self
    where
        L: tower::Layer<axum::routing::Route> + Clone + Send + Sync + 'static,
        L::Service: tower::Service<axum::extract::Request> + Clone + Send + Sync + 'static,
        <L::Service as tower::Service<axum::extract::Request>>::Response: axum::response::IntoResponse + 'static,
        <L::Service as tower::Service<axum::extract::Request>>::Error: Into<std::convert::Infallible> + 'static,
        <L::Service as tower::Service<axum::extract::Request>>::Future: Send + 'static,
    {
        self.router = self.router.route_layer(layer);
        self
    }

    /// Supplies the handler state.
    pub fn with_state<S2>(self, state: S) -> Routes<S2> {
        Routes {
            router: self.router.with_state(state),
            table: self.table,
            policies: self.policies,
        }
    }

    /// Every route registered, in registration order.
    pub fn table(&self) -> &[RouteEntry] {
        &self.table
    }

    /// The negotiation policy of a JSON:API route (added with `get_api`, `post_api`, …).
    pub fn policy_of(&self, entry: &RouteEntry) -> Option<&'static Policy> {
        self.policies.iter().find(|(e, _)| e == entry).map(|(_, p)| *p)
    }
}

impl Routes {
    /// Combines two services' routes. Two services that register the same method and path are
    /// a wiring error.
    pub fn merge(mut self, other: Routes) -> Result<Routes, DuplicateRoute> {
        for entry in &other.table {
            if let Some(existing) = self
                .table
                .iter()
                .find(|e| e.method == entry.method && e.shape() == entry.shape())
            {
                return Err(DuplicateRoute {
                    route: *entry,
                    existing: *existing,
                });
            }
        }
        self.router = self.router.merge(other.router);
        self.table.extend(other.table);
        self.policies.extend(other.policies);
        Ok(self)
    }

    pub(crate) fn into_router(self) -> Router {
        self.router
    }
}

/// Two services registered the same route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{route} is registered twice (also as {existing})")]
pub struct DuplicateRoute {
    /// The route being added.
    pub route: RouteEntry,
    /// The route already registered with the same method and path shape.
    pub existing: RouteEntry,
}

/// Fails on any route under `/api` (or under one of `jsonapi_paths`, the other JSON:API routes
/// of a service: kn-identity's) that was not added with a negotiation policy (`get_api`,
/// `post_api`, …): every API route follows JSON:API 1.1 (spec p2/40, `api_routes_have_a_policy`).
/// Returns the offending routes.
pub fn check_api_routes_have_a_policy<S>(routes: &Routes<S>, jsonapi_paths: &[&str]) -> Result<(), Vec<RouteEntry>> {
    let offending: Vec<RouteEntry> = routes
        .table
        .iter()
        .filter(|e| e.method != "OPTIONS")
        .filter(|e| e.path == "/api" || e.path.starts_with("/api/") || jsonapi_paths.contains(&e.path))
        .filter(|e| !routes.policies.iter().any(|(p, _)| p == *e))
        .copied()
        .collect();
    if offending.is_empty() { Ok(()) } else { Err(offending) }
}

/// Fails on any wildcard or catch-all route under `/api` that is not in `allowed`.
///
/// A catch-all under `/api` shadows every more specific route registered later (agent guide,
/// pitfall "A catch-all route registered under `/api`"). Returns the offending routes.
pub fn check_no_wildcard_under_api(table: &[RouteEntry], allowed: &[&str]) -> Result<(), Vec<RouteEntry>> {
    let offending: Vec<RouteEntry> = table
        .iter()
        .filter(|e| e.path == "/api" || e.path.starts_with("/api/"))
        .filter(|e| e.path.contains('*'))
        .filter(|e| !allowed.contains(&e.path))
        .copied()
        .collect();
    if offending.is_empty() { Ok(()) } else { Err(offending) }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    async fn ok() -> &'static str {
        "ok"
    }

    /// Middleware stays with its group when services merge, and does not change routing.
    #[tokio::test]
    async fn route_layer_is_scoped_and_preserves_metadata() {
        use axum::body::Body;
        use axum::middleware::{Next, from_fn};
        use http::{Request, StatusCode};
        use tower::ServiceExt as _;

        async fn mark(request: axum::extract::Request, next: Next) -> axum::response::Response {
            let mut response = next.run(request).await;
            response.headers_mut().insert("x-group", "limited".parse().unwrap());
            response
        }

        static POLICY: Policy = Policy::new();
        let group = Routes::<()>::new()
            .get_api("/limited", &POLICY, ok)
            .post("/limited", ok);
        let expected = group.table().to_vec();
        let group = group.route_layer(from_fn(mark));
        assert_eq!(group.table(), expected);
        assert!(std::ptr::eq(group.policy_of(&expected[0]).unwrap(), &POLICY));
        let router = group
            .get("/later", ok)
            .merge(Routes::new().get("/other", ok))
            .unwrap()
            .into_router();
        for (method, path, status, marked) in [
            ("GET", "/limited", StatusCode::OK, true),
            ("POST", "/limited", StatusCode::OK, true),
            ("GET", "/later", StatusCode::OK, false),
            ("GET", "/other", StatusCode::OK, false),
            ("GET", "/missing", StatusCode::NOT_FOUND, false),
        ] {
            let request = Request::builder().method(method).uri(path).body(Body::empty()).unwrap();
            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), status, "{method} {path}");
            assert_eq!(response.headers().contains_key("x-group"), marked, "{method} {path}");
        }
    }

    #[test]
    fn table_lists_every_route() {
        let routes = Routes::<()>::new()
            .get("/api/a", ok)
            .post("/api/a", ok)
            .delete("/api/a/{id}", ok);
        let shown: Vec<String> = routes.table().iter().map(ToString::to_string).collect();
        assert_eq!(shown, ["GET /api/a", "POST /api/a", "DELETE /api/a/{id}"]);
    }

    /// An `OPTIONS` route sits next to the other methods of its path, is listed in the table,
    /// and answers the preflight; the path's other methods still answer.
    #[tokio::test]
    async fn options_answers_next_to_the_other_methods() {
        use axum::body::Body;
        use http::{Request, StatusCode};
        use tower::ServiceExt as _;

        async fn preflight() -> StatusCode {
            StatusCode::NO_CONTENT
        }

        let routes = Routes::<()>::new()
            .get("/t/userinfo", ok)
            .options("/t/userinfo", preflight);
        let shown: Vec<String> = routes.table().iter().map(ToString::to_string).collect();
        assert_eq!(shown, ["GET /t/userinfo", "OPTIONS /t/userinfo"]);
        let router = routes.into_router();
        for (method, status) in [
            ("OPTIONS", StatusCode::NO_CONTENT),
            ("GET", StatusCode::OK),
            ("POST", StatusCode::METHOD_NOT_ALLOWED),
        ] {
            let request = Request::builder()
                .method(method)
                .uri("/t/userinfo")
                .body(Body::empty())
                .unwrap();
            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), status, "{method}");
        }
    }

    #[test]
    #[should_panic(expected = "already registered")]
    fn options_twice_on_one_shape_panics() {
        let _ = Routes::<()>::new().options("/a/{id}", ok).options("/a/{key}", ok);
    }

    #[test]
    #[should_panic(expected = "already registered")]
    fn same_method_and_shape_twice_panics() {
        let _ = Routes::<()>::new().get("/api/a/{id}", ok).get("/api/a/{key}", ok);
    }

    #[test]
    fn merge_refuses_a_duplicate() {
        let a = Routes::new().get("/api/a", ok);
        let b = Routes::new().get("/api/a", ok);
        let err = a.merge(b).unwrap_err();
        assert_eq!(err.route.to_string(), "GET /api/a");
        let a = Routes::new().get("/api/a", ok);
        let c = Routes::new().post("/api/a", ok);
        assert_eq!(a.merge(c).unwrap().table().len(), 2);
    }

    /// Spec p2/40: an `/api` route (or a named JSON:API path) without a policy is refused; a
    /// route added with one is negotiated before its handler runs.
    #[tokio::test]
    async fn api_routes_have_a_policy() {
        use axum::body::Body;
        use http::{Request, StatusCode, header};
        use tower::ServiceExt as _;

        static GET: Policy = Policy::new().page();
        let routes = Routes::<()>::new()
            .get_api("/api/a", &GET, ok)
            .post("/api/a", ok)
            .post("/t/claim-links", ok)
            .get("/actuator/health", ok);
        let offending = check_api_routes_have_a_policy(&routes, &["/t/claim-links"]).unwrap_err();
        let shown: Vec<String> = offending.iter().map(ToString::to_string).collect();
        assert_eq!(shown, ["POST /api/a", "POST /t/claim-links"]);
        assert_eq!(routes.policy_of(&routes.table()[0]), Some(&GET));
        let merged = Routes::new()
            .get_api("/api/b", &GET, ok)
            .merge(Routes::new().get_api("/api/c", &GET, ok))
            .unwrap();
        assert!(check_api_routes_have_a_policy(&merged, &[]).is_ok());

        let router = routes.into_router();
        let request = Request::get("/api/a?foo=1").body(Body::empty()).unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(response.headers()[header::CONTENT_TYPE], kn_jsonapi::MEDIA_TYPE);
        let request = Request::get("/api/a?page[size]=1").body(Body::empty()).unwrap();
        assert_eq!(router.oneshot(request).await.unwrap().status(), StatusCode::OK);
    }

    #[test]
    fn wildcard_under_api_is_refused_unless_allowed() {
        let table = [
            RouteEntry {
                method: "GET",
                path: "/api/{*rest}",
            },
            RouteEntry {
                method: "GET",
                path: "/api/files/{*key}",
            },
            RouteEntry {
                method: "GET",
                path: "/assets/{*path}",
            },
            RouteEntry {
                method: "GET",
                path: "/api/{collection}",
            },
        ];
        let offending = check_no_wildcard_under_api(&table, &["/api/files/{*key}"]).unwrap_err();
        assert_eq!(offending, [table[0]]);
        assert!(check_no_wildcard_under_api(&table[1..], &["/api/files/{*key}"]).is_ok());
    }
}
