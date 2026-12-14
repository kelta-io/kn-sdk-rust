//! The edge's route table and route policies (spec p1/10 → Route registry contract, Route
//! check): the types of `kn-protocol` `schemas/internal/edge-route.v1.schema.json`, the path
//! pattern, and the one validator that `kn migrate` runs inside its transaction and kn-edge runs
//! on every table it fetches. The address check (an upstream without an address) is the edge's
//! own: it needs the edge's bootstrap values.

pub mod module;
mod pattern;
pub mod policies;
mod prefixes;
pub mod tree;
mod validate;

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

pub use pattern::{Pattern, Segment};
pub use prefixes::ApiPrefixes;
pub use validate::{Problem, Refused, custom_host_reserved_segments, top_level_segments, validate};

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
    /// See [`Route::custom_hosts`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_hosts: Option<CustomHosts>,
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
            acts_for: None,
            oauth_resource: false,
            delegated_callers: false,
            tree: None,
            timeouts: self.timeouts,
            max_body_bytes: self.max_body_bytes,
            forward_credentials: self.forward_credentials,
            cors: self.cors,
            response_headers: self.response_headers,
            custom_hosts: self.custom_hosts,
        }
    }
}

/// Whom a module route's call acts for (kn-dev spec p5/01 C1): one value, `caller`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ActsFor {
    /// The signed-in caller: the module gets a delegated token for them.
    Caller,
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
    /// `caller`: a module route whose call acts for the signed-in caller (kn-dev spec p5/01 C1):
    /// the edge signs the source credential into the assertion (C13). Only a module's derived
    /// `required` `http` or `sse` route carries it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acts_for: Option<ActsFor>,
    /// `true`: an OAuth protected resource (kn-dev spec p8/07 C1): a module's derived `required`
    /// acting route whose path holds no wildcard. The edge serves its RFC 9728 metadata, names it
    /// in every `401`'s challenge and admits on it a resource token for exactly its resource URI
    /// ([`module::resource_uri`]). Serialized only when `true` (C22), so a document without
    /// flagged routes loads on an edge that predates the member.
    #[serde(default, skip_serializing_if = "is_false")]
    pub oauth_resource: bool,
    /// `true`: a module's derived `required` `http` route without `actsFor` that admits a
    /// delegated token on its `GET` (kn-dev spec p8/05 C9, p8/06 R7). Every other method of the
    /// route, and every route without it, stays `403` to a delegated token. Core admits the call
    /// only for an install that consented to the route (`permissions.delegated.moduleRoutes`),
    /// and never forwards the token. Serialized only when `true`, so a document without flagged
    /// routes loads on an edge that predates the member.
    #[serde(default, skip_serializing_if = "is_false")]
    pub delegated_callers: bool,
    /// A module's derived route's own org-tree scope (kn-dev spec p9/06 R44, R45): `reach`,
    /// `self`, `root-only` or `public`, as its `module-routes.json` declares it; absent means
    /// `root-only`. The gates read it only for a module owner with no entry in kn-protocol's
    /// tree table ([`tree::TreeTable::route_scope`]). Serialized only when declared, so a
    /// document without it loads on an edge that predates the member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree: Option<tree::Scope>,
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
    /// What the route is on a custom host (kn-dev spec p9/10 R21). `None`: the default,
    /// [`Route::custom_hosts`]. Serialized only when set, so a table without the member loads on
    /// an edge that predates it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_hosts: Option<CustomHosts>,
}

/// What a route is on a custom host (kn-dev spec p9/10 R21).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CustomHosts {
    /// A tenant route of base `root`, matched as if `/{slug}` preceded the path; the forwarded
    /// target gets the slug. The default of a tenant route of base `root`.
    Tenant,
    /// A tenantless route of base `root` served on every host as it is (the shell's files,
    /// `robots.txt`).
    Shared,
    /// A tenant route of base `issuer` (kn-identity's token and revocation endpoints), forwarded
    /// as the issuer base's path, then `/{slug}`, then the request's path.
    Refresh,
    /// Never a candidate on a custom host. The default of every other route.
    None,
}

impl CustomHosts {
    /// The value's name in the table.
    pub fn as_str(self) -> &'static str {
        match self {
            CustomHosts::Tenant => "tenant",
            CustomHosts::Shared => "shared",
            CustomHosts::Refresh => "refresh",
            CustomHosts::None => "none",
        }
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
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

    /// What the route is on a custom host: its `customHosts`, else `tenant` for a tenant route of
    /// base `root` and `none` for every other route (kn-dev spec p9/10 R21).
    pub fn custom_hosts(&self) -> CustomHosts {
        self.custom_hosts.unwrap_or(if self.tenant && self.base == Base::Root {
            CustomHosts::Tenant
        } else {
            CustomHosts::None
        })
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
    /// kn-cli's static file server: the CLI's release files under `/cli/**` (kn-dev spec p5/19
    /// C25; optional: its route answers 503 without an address).
    #[serde(rename = "kn-cli")]
    Cli,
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
            Service::Cli => "kn-cli",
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
    /// `apple-app-site-association` (kn-dev spec p8/02 R51): the platform's Apple app ids as
    /// universal links and web credentials; `404` with none.
    #[serde(rename = "apple-app-site-association")]
    AppleAppSiteAssociation,
    /// `404 NOT_FOUND`: reserves a segment.
    #[serde(rename = "not-found")]
    NotFound,
    /// The tenant's module routes (kn-dev spec p4/06 C9): a request that matches this route is
    /// decided against the derived routes of the tenant document ([`module`]), and the matched
    /// one is the route for every later step.
    #[serde(rename = "module-routes")]
    ModuleRoutes,
    /// RFC 9728 protected-resource metadata (kn-dev spec p8/07 C3): the edge answers it for a
    /// tenant's resource route from the tenant document as held, never calling an upstream or
    /// refreshing the document. At most one route, `tenant: false`, `GET` only, auth `public`,
    /// cors [`Cors::Public`].
    #[serde(rename = "protected-resource-metadata")]
    ProtectedResourceMetadata,
    /// `GET /ui/shell/host.json` (kn-dev spec p9/10 R24): on a custom host `200`
    /// `{"slug": "<slug>"}` with `Cache-Control: no-store`; on a platform host `404 NOT_FOUND`.
    /// At most one route, `tenant: false`, `GET`/`HEAD` only, auth `public`, `customHosts: shared`.
    #[serde(rename = "custom-host")]
    CustomHost,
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
    /// (kn-dev spec p8/07 C3) Any origin, no credentials: the edge never refuses the route's CORS
    /// and answers `Access-Control-Allow-Origin: *`, a preflight included. Only with the
    /// [`Handler::ProtectedResourceMetadata`] handler.
    Public,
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

    use crate::{Base, Route, policies};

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

    /// Kn-dev spec p8/07 C3, C22: the metadata handler and `cors: public` parse, a route without
    /// `oauthResource` loads, and the table takes the handler's route only in its one shape.
    #[test]
    fn oauth_resource_serialized_only_when_true() {
        let route: Route = serde_json::from_value(serde_json::json!({
            "id": "edge.oauth-protected-resource", "owner": "kn-edge", "base": "root", "tenant": false,
            "path": "/.well-known/oauth-protected-resource/**", "methods": ["GET"],
            "target": {"handler": "protected-resource-metadata"}, "auth": "public", "cors": "public",
            "responseHeaders": "module"
        }))
        .unwrap();
        assert!(!route.oauth_resource);
        assert!(serde_json::to_value(&route).unwrap().get("oauthResource").is_none());
        crate::validate(std::slice::from_ref(&route), crate::ApiPrefixes::contract()).unwrap();
        // cors public anywhere else, the handler without it, a tenant, a second method or two
        // such routes are refused.
        let mut other = route.clone();
        other.target = crate::Target::Handler(crate::Handler::Robots);
        assert!(crate::validate(&[other], crate::ApiPrefixes::contract()).is_err());
        let mut edge_cors = route.clone();
        edge_cors.cors = crate::Cors::Edge;
        assert!(crate::validate(&[edge_cors], crate::ApiPrefixes::contract()).is_err());
        let mut tenant = route.clone();
        tenant.tenant = true;
        assert!(crate::validate(&[tenant], crate::ApiPrefixes::contract()).is_err());
        let mut methods = route.clone();
        methods.methods = Some(vec![crate::Method::Get, crate::Method::Post]);
        assert!(crate::validate(&[methods], crate::ApiPrefixes::contract()).is_err());
        let mut second = route.clone();
        second.id = "edge.oauth-protected-resource-2".into();
        second.path = "/.well-known/x/**".into();
        assert!(crate::validate(&[route, second], crate::ApiPrefixes::contract()).is_err());
    }

    /// kn-dev spec p4/16 C14: there is no `isolated-ui` base; a route that names it does not parse.
    #[test]
    fn no_isolated_ui_base() {
        assert!(serde_json::from_value::<Base>(serde_json::json!("isolated-ui")).is_err());
        let route = serde_json::from_value::<Route>(serde_json::json!({
            "id": "core.ui.isolated", "owner": "core", "base": "isolated-ui", "tenant": true,
            "path": "/module-ui/**", "methods": ["GET", "HEAD"], "target": {"service": "kn-core"},
            "auth": "public", "responseHeaders": "api"
        }));
        assert!(route.is_err());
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

    fn table_route(value: serde_json::Value) -> Route {
        let mut base = serde_json::json!({
            "id": "x", "owner": "test", "base": "root", "tenant": true, "path": "/x",
            "target": {"service": "kn-core"}, "auth": "required"
        });
        for (k, v) in value.as_object().unwrap() {
            base[k] = v.clone();
        }
        serde_json::from_value(base).unwrap()
    }

    fn refusals(routes: &[Route]) -> Vec<String> {
        match crate::validate(routes, crate::ApiPrefixes::contract()) {
            Ok(()) => Vec::new(),
            Err(refused) => refused.0.into_iter().map(|p| p.reason).collect(),
        }
    }

    /// Kn-dev spec p9/10 R21: `customHosts` defaults by base and tenant, each explicit value is
    /// allowed only where it means something, the table is refused when a `shared` or `refresh`
    /// route's first literal segment is a `tenant` route's, and the reserved segments are the
    /// `shared` and `refresh` routes' first literals.
    #[test]
    fn custom_host_attribute_validates_literal_first_segments() {
        use crate::CustomHosts;

        let api = table_route(serde_json::json!({"id": "core.api", "path": "/api/**"}));
        let pages = table_route(
            serde_json::json!({"id": "shell.pages", "path": "/**", "methods": ["GET"],
            "target": {"service": "kn-shell"}, "auth": "public"}),
        );
        let assets = table_route(
            serde_json::json!({"id": "shell.assets", "tenant": false, "path": "/ui/shell/**",
            "methods": ["GET", "HEAD"], "target": {"service": "kn-shell"}, "auth": "public", "customHosts": "shared"}),
        );
        let host = table_route(serde_json::json!({"id": "edge.custom-host", "tenant": false,
            "path": "/ui/shell/host.json", "methods": ["GET"], "target": {"handler": "custom-host"},
            "auth": "public", "customHosts": "shared"}));
        let token = table_route(
            serde_json::json!({"id": "identity.token", "base": "issuer", "path": "/oauth2/token",
            "methods": ["POST"], "target": {"service": "kn-identity"}, "auth": "public", "customHosts": "refresh"}),
        );
        let admin = table_route(serde_json::json!({"id": "core.admin", "tenant": false, "path": "/api/admin/**"}));
        let issuer = table_route(
            serde_json::json!({"id": "identity.tenant", "base": "issuer", "path": "/**",
            "target": {"service": "kn-identity"}, "auth": "public"}),
        );

        // The defaults: tenant for a tenant root route, none for the rest.
        assert_eq!(api.custom_hosts(), CustomHosts::Tenant);
        assert_eq!(pages.custom_hosts(), CustomHosts::Tenant);
        assert_eq!(admin.custom_hosts(), CustomHosts::None);
        assert_eq!(issuer.custom_hosts(), CustomHosts::None);
        assert_eq!(assets.custom_hosts(), CustomHosts::Shared);
        assert_eq!(token.custom_hosts(), CustomHosts::Refresh);
        // Serialized only when set.
        assert!(serde_json::to_value(&api).unwrap().get("customHosts").is_none());
        assert_eq!(serde_json::to_value(&assets).unwrap()["customHosts"], "shared");

        let table = vec![
            api.clone(),
            pages.clone(),
            assets.clone(),
            host.clone(),
            token.clone(),
            admin.clone(),
            issuer.clone(),
        ];
        assert_eq!(refusals(&table), Vec::<String>::new());
        assert_eq!(
            crate::custom_host_reserved_segments(&table),
            ["oauth2", "ui"].into_iter().map(str::to_owned).collect()
        );

        // A shared route whose first literal is a tenant route's.
        let mut clash = table.clone();
        clash.push(table_route(
            serde_json::json!({"id": "edge.api-shared", "tenant": false, "path": "/api/x",
            "methods": ["GET"], "target": {"handler": "not-found"}, "auth": "public", "customHosts": "shared"}),
        ));
        assert!(
            refusals(&clash)
                .contains(&"on a custom host the first segment api belongs to tenant and shared routes".to_owned()),
            "{:?}",
            refusals(&clash)
        );
        // A tenant route under a refresh route's first literal.
        let mut clash = table.clone();
        clash.push(table_route(
            serde_json::json!({"id": "core.oauth2", "path": "/oauth2/x"}),
        ));
        assert!(
            refusals(&clash)
                .contains(&"on a custom host the first segment oauth2 belongs to tenant and refresh routes".to_owned())
        );
        // A none route never conflicts: the platform's own `/api/admin/**` stays.
        assert!(refusals(&table).is_empty());

        // Each explicit value only where it means something.
        let wrong = [
            (
                serde_json::json!({"customHosts": "tenant", "tenant": false, "path": "/t"}),
                "customHosts tenant is only on a tenant route of base root",
            ),
            (
                serde_json::json!({"customHosts": "shared", "path": "/s"}),
                "customHosts shared is only on a tenantless route of base root",
            ),
            (
                serde_json::json!({"customHosts": "refresh", "path": "/r"}),
                "customHosts refresh is only on a tenant route of base issuer",
            ),
            (
                serde_json::json!({"customHosts": "refresh", "base": "issuer", "path": "/*/r"}),
                "a shared or refresh route's path must start with a literal segment",
            ),
            (
                serde_json::json!({"target": {"handler": "custom-host"}, "tenant": false, "path": "/h",
                "methods": ["GET"], "auth": "public"}),
                "the custom-host handler is a tenantless public GET or HEAD route of base root with customHosts shared",
            ),
        ];
        for (value, reason) in wrong {
            let reasons = refusals(&[table_route(value.clone())]);
            assert!(reasons.contains(&reason.to_owned()), "{value}: {reasons:?}");
        }
        // An unknown value does not parse.
        assert!(
            serde_json::from_value::<Route>(serde_json::json!({
                "id": "x", "owner": "test", "base": "root", "tenant": true, "path": "/x",
                "target": {"service": "kn-core"}, "auth": "required", "customHosts": "all"
            }))
            .is_err()
        );
        // Two custom-host handlers.
        let mut two = vec![host.clone()];
        let mut other = host;
        other.id = "edge.custom-host-2".into();
        other.path = "/ui/shell/host2.json".into();
        two.push(other);
        assert!(refusals(&two).contains(&"only one route may target the custom-host handler".to_owned()));
    }
}
