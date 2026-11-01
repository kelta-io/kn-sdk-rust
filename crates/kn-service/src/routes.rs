use std::fmt;

use axum::Router;
use axum::handler::Handler;
use axum::routing::{self, MethodRouter};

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
}

impl<S> fmt::Debug for Routes<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Routes")
            .field("table", &self.table)
            .finish_non_exhaustive()
    }
}

impl<S: Clone + Send + Sync + 'static> Default for Routes<S> {
    fn default() -> Self {
        Self::new()
    }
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
        }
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

    /// Supplies the handler state.
    pub fn with_state<S2>(self, state: S) -> Routes<S2> {
        Routes {
            router: self.router.with_state(state),
            table: self.table,
        }
    }

    /// Every route registered, in registration order.
    pub fn table(&self) -> &[RouteEntry] {
        &self.table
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
