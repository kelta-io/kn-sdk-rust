//! The edge's route table and route policies (spec p1/10 → Route registry contract, Route
//! check): the types of `kn-protocol` `schemas/internal/edge-route.v1.schema.json`, the path
//! pattern, and the one validator that `kn migrate` runs inside its transaction and kn-edge runs
//! on every table it fetches. The address check (an upstream without an address) is the edge's
//! own: it needs the edge's bootstrap values.

pub mod module;
mod pattern;
pub mod policies;
mod prefixes;
mod validate;

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

pub use pattern::{Pattern, Segment};
pub use prefixes::ApiPrefixes;
pub use validate::{Problem, Refused, top_level_segments, validate};

/// The table core serves on `GET /internal/edge-routes`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteTable {
    /// Grows with every change to the table.
    pub version: i64,
    /// Every route of every owner.
    pub routes: Vec<Route>,
}

/// A package's `routes.json` (`$defs.routesFile`): one owner's routes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoutesFile {
    /// Always 1.
    pub format_version: u32,
    /// The package that declares the routes.
    pub owner: String,
    /// The routes, without their owner.
    pub routes: Vec<DeclaredRoute>,
}

impl RoutesFile {
    /// Parses a file; `formatVersion` must be 1.
    pub fn parse(json: &[u8]) -> Result<Self, String> {
        let file: Self = serde_json::from_slice(json).map_err(|e| e.to_string())?;
        if file.format_version != 1 {
            return Err(format!("formatVersion {} is not 1", file.format_version));
        }
        Ok(file)
    }

    /// The routes with their owner.
    pub fn into_routes(self) -> Vec<Route> {
        let owner = self.owner;
        self.routes.into_iter().map(|r| r.with_owner(owner.clone())).collect()
    }
}

/// One route as a package declares it: a [`Route`] without `owner`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeclaredRoute {
    /// See [`Route::id`].
    pub id: String,
    /// See [`Route::base`].
    pub base: Base,
    /// See [`Route::tenant`].
    pub tenant: bool,
    /// See [`Route::path`].
    pub path: String,
    /// See [`Route::methods`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<Method>>,
    /// See [`Route::target`].
    pub target: Target,
    /// See [`Route::auth`].
    pub auth: Auth,
    /// See [`Route::permission`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission: Option<String>,
    /// See [`Route::tags`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// See [`Route::kind`].
    #[serde(default)]
    pub kind: Kind,
    /// See [`Route::timeouts`].
    #[serde(default, skip_serializing_if = "Timeouts::is_empty")]
    pub timeouts: Timeouts,
    /// See [`Route::max_body_bytes`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<u64>,
    /// See [`Route::forward_credentials`].
    #[serde(default)]
    pub forward_credentials: bool,
    /// See [`Route::cors`].
    #[serde(default)]
    pub cors: Cors,
    /// See [`Route::response_headers`].
    #[serde(default = "default_profile")]
    pub response_headers: String,
}

impl DeclaredRoute {
    /// The route with its owner.
    pub fn with_owner(self, owner: String) -> Route {
        Route {
            id: self.id,
            owner,
            base: self.base,
            tenant: self.tenant,
            path: self.path,
            methods: self.methods,
            target: self.target,
            auth: self.auth,
            permission: self.permission,
            tags: self.tags,
            kind: self.kind,
            timeouts: self.timeouts,
            max_body_bytes: self.max_body_bytes,
            forward_credentials: self.forward_credentials,
            cors: self.cors,
            response_headers: self.response_headers,
        }
    }
}

/// One entry of the route table (spec p1/10 → Entry).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Route {
    /// Unique in the table; names the route in logs, traces and metrics.
    pub id: String,
    /// The package that declared it.
    pub owner: String,
    /// Where the path starts.
    pub base: Base,
    /// `true`: the first segment after the base is the tenant slug.
    pub tenant: bool,
    /// The pattern after the base and the slug ([`Pattern`]).
    pub path: String,
    /// `None`: every [`Method`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<Method>>,
    /// The upstream or the edge-local handler.
    pub target: Target,
    /// Credentials.
    pub auth: Auth,
    /// The system permission a principal needs (the route check).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission: Option<String>,
    /// Inputs to the route policies (Phase 1: `admin`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Timeout defaults and streaming.
    #[serde(default)]
    pub kind: Kind,
    /// Overrides of the `edge.upstream.*` timeouts.
    #[serde(default, skip_serializing_if = "Timeouts::is_empty")]
    pub timeouts: Timeouts,
    /// Overrides `edge.request.max-body-bytes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<u64>,
    /// `true`: the client's `Authorization` and `Cookie` reach the upstream. Only on a public
    /// route.
    #[serde(default)]
    pub forward_credentials: bool,
    /// Who answers CORS.
    #[serde(default)]
    pub cors: Cors,
    /// The response-header profile (setting `edge.response-headers`).
    #[serde(default = "default_profile")]
    pub response_headers: String,
}

fn default_profile() -> String {
    "api".to_owned()
}

impl Route {
    /// The methods the route accepts.
    pub fn allowed_methods(&self) -> &[Method] {
        self.methods.as_deref().unwrap_or(&Method::ALL)
    }

    /// `true` when the route accepts `method`.
    pub fn allows(&self, method: Method) -> bool {
        self.allowed_methods().contains(&method)
    }
}

/// Where a route's path starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Base {
    /// The origin's root, on any host.
    Root,
    /// The issuer base of spec p1/09a (`KELTA_AUTH_ISSUER_URI`).
    Issuer,
}

/// The methods a route may list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
#[allow(missing_docs)]
pub enum Method {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
    Options,
}

impl Method {
    /// Every method, the default of a route without `methods`.
    pub const ALL: [Method; 7] = [
        Method::Get,
        Method::Head,
        Method::Post,
        Method::Put,
        Method::Patch,
        Method::Delete,
        Method::Options,
    ];

    /// The method token.
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Head => "HEAD",
            Method::Post => "POST",
            Method::Put => "PUT",
            Method::Patch => "PATCH",
            Method::Delete => "DELETE",
            Method::Options => "OPTIONS",
        }
    }

    /// The method of a request line; `None` for any other token (`CONNECT`, `TRACE`, …).
    pub fn parse(token: &str) -> Option<Self> {
        Method::ALL.into_iter().find(|m| m.as_str() == token)
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The upstreams a route may name. The list is closed: a module's routes target `kn-core`, which
/// makes the signed module call, so the edge never has a module upstream (kn-dev spec p4/06 C12,
/// [`module`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Service {
    /// Core.
    #[serde(rename = "kn-core")]
    Core,
    /// kn-identity's public listener.
    #[serde(rename = "kn-identity")]
    Identity,
    /// kn-notify's public listener.
    #[serde(rename = "kn-notify")]
    Notify,
    /// The shell's static server (optional: its routes answer 503 without an address).
    #[serde(rename = "kn-shell")]
    Shell,
}

impl Service {
    /// The upstream name.
    pub fn as_str(self) -> &'static str {
        match self {
            Service::Core => "kn-core",
            Service::Identity => "kn-identity",
            Service::Notify => "kn-notify",
            Service::Shell => "kn-shell",
        }
    }
}

/// The edge-local handlers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Handler {
    /// `robots.txt`: disallow everything.
    #[serde(rename = "robots")]
    Robots,
    /// `404 NOT_FOUND`: reserves a segment.
    #[serde(rename = "not-found")]
    NotFound,
    /// The tenant's module routes (kn-dev spec p4/06 C9): a request that matches this route is
    /// decided against the derived routes of the tenant document ([`module`]), and the matched
    /// one is the route for every later step.
    #[serde(rename = "module-routes")]
    ModuleRoutes,
}

/// A route's target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawTarget", into = "RawTarget")]
pub enum Target {
    /// Forward to an upstream.
    Service(Service),
    /// Answer at the edge.
    Handler(Handler),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTarget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    service: Option<Service>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    handler: Option<Handler>,
}

impl TryFrom<RawTarget> for Target {
    type Error = &'static str;

    fn try_from(raw: RawTarget) -> Result<Self, Self::Error> {
        match (raw.service, raw.handler) {
            (Some(service), None) => Ok(Target::Service(service)),
            (None, Some(handler)) => Ok(Target::Handler(handler)),
            _ => Err("target must name exactly one of service and handler"),
        }
    }
}

impl From<Target> for RawTarget {
    fn from(target: Target) -> Self {
        match target {
            Target::Service(service) => RawTarget {
                service: Some(service),
                handler: None,
            },
            Target::Handler(handler) => RawTarget {
                service: None,
                handler: Some(handler),
            },
        }
    }
}

/// Credentials a route takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Auth {
    /// No credential is read; none is forwarded unless `forwardCredentials`.
    Public,
    /// A credential is checked when sent.
    Optional,
    /// A valid credential is needed.
    Required,
    /// A sent credential is checked as on a `required` route; none admits a guest where the
    /// tenant has one (spec p2/25).
    Guest,
}

/// Timeout defaults and streaming.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A request and its response.
    #[default]
    Http,
    /// Server-sent events.
    Sse,
    /// WebSocket (refused in Phase 1).
    Ws,
}

/// Per-route timeout overrides, in milliseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[allow(missing_docs)]
pub struct Timeouts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_ms: Option<u64>,
}

impl Timeouts {
    /// `true` when nothing is overridden.
    pub fn is_empty(&self) -> bool {
        *self == Timeouts::default()
    }
}

/// Who answers CORS for a route.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Cors {
    /// The edge answers preflights and adds the headers.
    #[default]
    Edge,
    /// The upstream answers CORS itself.
    Upstream,
}

/// Routes by id, for lookups.
pub fn by_id(routes: &[Route]) -> BTreeMap<&str, &Route> {
    routes.iter().map(|r| (r.id.as_str(), r)).collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::str::FromStr as _;

    use cedar_policy::{
        Authorizer, Context, Decision, Entities, Entity, EntityId, EntityTypeName, EntityUid, Request,
        RestrictedExpression,
    };

    use crate::policies;

    /// kn-protocol `packages/system-modules/kn-edge/route-policies.cedar`, the platform set.
    const PLATFORM_POLICIES: &str = include_str!("../tests/route-policies.cedar");

    fn uid(kind: &str, id: &str) -> EntityUid {
        EntityUid::from_type_name_and_id(EntityTypeName::from_str(kind).unwrap(), EntityId::new(id))
    }

    fn decide(tags: &[&str], amr: &str) -> Decision {
        let set = policies::compile(PLATFORM_POLICIES).unwrap();
        let schema = policies::schema();
        let user = Entity::new(
            uid("User", "u"),
            [
                (
                    "permissions".to_owned(),
                    RestrictedExpression::new_set([RestrictedExpression::new_string("API_ACCESS".into())]),
                ),
                (
                    "userType".to_owned(),
                    RestrictedExpression::new_string("INTERNAL".into()),
                ),
                ("platformAdmin".to_owned(), RestrictedExpression::new_bool(false)),
            ]
            .into_iter()
            .collect(),
            Default::default(),
        )
        .unwrap();
        let route = Entity::new(
            uid("Route", "r"),
            [
                (
                    "id".to_owned(),
                    RestrictedExpression::new_string("core.api.me.tokens.mint".into()),
                ),
                (
                    "permission".to_owned(),
                    RestrictedExpression::new_string("API_ACCESS".into()),
                ),
                (
                    "tags".to_owned(),
                    RestrictedExpression::new_set(tags.iter().map(|t| RestrictedExpression::new_string((*t).into()))),
                ),
            ]
            .into_iter()
            .collect(),
            Default::default(),
        )
        .unwrap();
        let entities = Entities::from_entities([user, route], Some(schema)).unwrap();
        let context = Context::from_pairs([("amr".to_owned(), RestrictedExpression::new_string(amr.into()))]).unwrap();
        let request = Request::new(
            uid("User", "u"),
            uid("Action", "route"),
            uid("Route", "r"),
            context,
            Some(schema),
        )
        .expect("a request with the amr context validates against the schema");
        Authorizer::new().is_authorized(&request, &set, &entities).decision()
    }

    #[test]
    fn route_policies_validate_with_the_amr_context() {
        // spec p2/01 C2: the platform set validates strictly with the context, and
        // pat-no-credential-issuance denies a PAT on a credential-issuance route only.
        assert!(policies::compile(PLATFORM_POLICIES).is_ok());
        assert_eq!(decide(&["credential-issuance"], "pat"), Decision::Deny);
        assert_eq!(decide(&["credential-issuance"], "oidc"), Decision::Allow);
        assert_eq!(decide(&[], "pat"), Decision::Allow);
        // kn-dev spec p4/02 C18: a service principal is bound by every PAT rule.
        assert_eq!(decide(&["credential-issuance"], "service"), Decision::Deny);
        assert_eq!(decide(&["session-only"], "service"), Decision::Deny);
        assert_eq!(decide(&["session-only"], "pat"), Decision::Deny);
        assert_eq!(decide(&["session-only"], "oidc"), Decision::Allow);
        assert_eq!(decide(&[], "service"), Decision::Allow);
        // A request without the context does not validate: the edge must always set it.
        let schema = policies::schema();
        assert!(
            Request::new(
                uid("User", "u"),
                uid("Action", "route"),
                uid("Route", "r"),
                Context::empty(),
                Some(schema)
            )
            .is_err()
        );
        // A policy over an unknown context attribute is refused.
        let unknown = "forbid (principal, action == Action::\"route\", resource) when { context.scope == \"x\" };";
        assert!(policies::compile(unknown).is_err());
    }
}
