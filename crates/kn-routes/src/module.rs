//! Module routes (kn-dev spec p4/06 C1, C3, C4): a module version's `module-routes.json`
//! (kn-protocol `schemas/module/module-routes.v1.schema.json`), its checks, and the one derived
//! [`Route`] each entry compiles to.
//!
//! A module declares only a path below its own prefix, methods, a kind, `required` with a
//! permission or `public`, a deadline and a body cap. Everything else of the derived route is the
//! platform's ([`compile`]): the target is always `kn-core`, which makes the signed module call,
//! so the edge never connects to a module and [`crate::Service`] stays closed.
//!
//! Core runs [`check`] when it fetches a version and when it plans an install, and [`check_set`]
//! on a tenant's installs inside the transaction that writes them. The edge runs
//! [`check_document`] on the `moduleRoutes` member of each tenant document it loads. Both run the
//! same code, so core cannot commit a set an edge of the same kn-routes would refuse.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde_json::{Map, Value};

use crate::validate::{ambiguous, is_name, is_permission};
use crate::{
    ApiPrefixes, Auth, Base, Cors, Kind, Method, Pattern, Problem, Refused, Route, Segment, Service, Target, Timeouts,
    validate,
};

/// The file's name in a module version's package.
pub const FILE_NAME: &str = "module-routes.json";

/// The first segment after the slug of every module route: `/{slug}/modules/{moduleId}/…`.
pub const SEGMENT: &str = "modules";

/// The response-header profile of every derived route (spec p4/06 C11).
pub const PROFILE: &str = "module";

/// The owner prefix of a derived route: `module:<moduleId>`.
pub const OWNER_PREFIX: &str = "module:";

/// The most routes one file declares.
pub const MAX_ROUTES: usize = 64;

/// The longest declared path, in characters.
pub const MAX_PATH_CHARS: usize = 256;

/// `timeoutMs` when a route declares none.
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// The largest `timeoutMs`.
pub const MAX_TIMEOUT_MS: u64 = 120_000;

/// `maxBodyBytes` when a route declares none.
pub const DEFAULT_MAX_BODY_BYTES: u64 = 262_144;

/// The largest `maxBodyBytes`.
pub const MAX_BODY_BYTES: u64 = 4_194_304;

/// What the edge's read timeout adds to a route's `timeoutMs`, so core's error reaches the caller
/// before the edge cuts the connection (C3).
pub const EDGE_READ_MARGIN_MS: u64 = 5_000;

/// The edge's idle timeout on a stream (`sse`, `ws`): kn-routes' maximum, so core's own stream
/// limits decide first (C3).
pub const STREAM_IDLE_MS: u64 = 86_400_000;

/// The methods a module route may list: every [`Method`] but `OPTIONS`, which the edge answers.
pub const METHODS: [Method; 6] = [
    Method::Get,
    Method::Head,
    Method::Post,
    Method::Put,
    Method::Patch,
    Method::Delete,
];

/// Who may call a module route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Access {
    /// A signed-in caller who holds `permission`.
    Required {
        /// The permission's name.
        permission: String,
    },
    /// Anyone, without a credential (an inbound webhook).
    Public,
}

/// How core passes an `http` route's answer on (kn-dev spec p4/16, module-routes.v1
/// `responseMode`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ResponseMode {
    /// The answer rules of spec p4/06 C16, within core's buffered cap.
    #[default]
    Buffered,
    /// A download, passed through unbuffered: only on an `http` route whose methods are exactly
    /// `[GET]`. The module's answer carries `Content-Length`; core bounds it by its stream caps and
    /// idle timeouts, and the derived edge route has [`STREAM_IDLE_MS`] as its idle timeout, as an
    /// `sse` or `ws` route does, so core's limits decide first.
    Stream,
}

/// The most hosts a redirect answer may declare.
pub const MAX_ANSWER_HOSTS: usize = 8;

/// What a route's `2xx` answer is, when it is not the module's own bytes (kn-dev spec p4/12 C19).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// A JSON:API document whose `data.attributes.url` core checks and re-serializes: an
    /// absolute `https` URL whose host is one of `hosts`. Only on a `required` route whose
    /// methods are exactly `POST`.
    Redirect {
        /// The hosts the URL may name, as declared: 1 to [`MAX_ANSWER_HOSTS`] lower-case DNS
        /// names, without a port, a wildcard or an address literal.
        hosts: Vec<String>,
    },
}

impl Answer {
    /// The hosts of a redirect answer.
    pub fn hosts(&self) -> &[String] {
        match self {
            Self::Redirect { hosts } => hosts,
        }
    }
}

/// `true` when `host` may be a redirect answer's host: a lower-case DNS name of two or more
/// labels whose last label starts with a letter (so no address literal), at most 253 characters,
/// with no port and no wildcard.
pub fn is_answer_host(host: &str) -> bool {
    let label = |label: &str| {
        let bytes = label.as_bytes();
        (1..=63).contains(&bytes.len())
            && bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
            && bytes[0] != b'-'
            && bytes[bytes.len() - 1] != b'-'
    };
    let labels: Vec<&str> = host.split('.').collect();
    host.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| label(l))
        && labels
            .last()
            .is_some_and(|last| last.as_bytes()[0].is_ascii_lowercase())
}

/// The request headers core forwards on every `required` route (spec p4/06 C14), beside
/// `Content-Type` and `Idempotency-Key`, which the call client signs. Lower case.
pub const REQUIRED_FORWARDED: [&str; 4] = ["accept", "accept-language", "if-match", "last-event-id"];

/// The request headers core strips from a `public` route's call (spec p4/06 C14), beside the
/// prefixes of [`PUBLIC_STRIPPED_PREFIXES`] and the headers `Connection` names. Lower case. A
/// route's `requestHeaders` may name none of them (kn-dev spec p5/14 C4).
pub const PUBLIC_STRIPPED: [&str; 24] = [
    "authorization",
    "cookie",
    "host",
    "forwarded",
    "x-real-ip",
    "x-request-id",
    "traceparent",
    "tracestate",
    "content-length",
    "transfer-encoding",
    "expect",
    "accept-encoding",
    "te",
    "trailer",
    "upgrade",
    "connection",
    "keep-alive",
    "range",
    "if-range",
    "if-none-match",
    "if-modified-since",
    // Signed and sent by the call client.
    "content-type",
    "idempotency-key",
    // Hop-by-hop on an HTTP/1.1 upgrade to HTTP/2: never end-to-end.
    "http2-settings",
];

/// The prefixes core strips from a `public` route's call (a caller's `Kn-Access-Token` and
/// `Kn-Assertion` among them). Lower case.
pub const PUBLIC_STRIPPED_PREFIXES: [&str; 4] = ["x-forwarded-", "kn-", "proxy-", "sec-websocket-"];

/// The most names a route's `requestHeaders` lists (kn-dev spec p5/14 C4).
pub const MAX_REQUEST_HEADERS: usize = 8;

/// The longest value of a listed request header core forwards, in bytes (kn-dev spec p5/14 C4).
pub const MAX_REQUEST_HEADER_VALUE_BYTES: usize = 256;

/// `true` when `name` has the shape of a `requestHeaders` entry: `^[A-Za-z][A-Za-z0-9-]{0,63}$`.
pub fn is_request_header_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_alphabetic()
        && bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

/// `true` when a route may not list `name` in `requestHeaders` (kn-dev spec p5/14 C4), compared
/// case-insensitively: a header a `public` route's call strips ([`PUBLIC_STRIPPED`],
/// [`PUBLIC_STRIPPED_PREFIXES`]), one every `required` route forwards already
/// ([`REQUIRED_FORWARDED`]), a credential-like name (`Sec-*`, `*-Token`, `*-Key`, `*-Auth*`,
/// `*Session*`, `*Cookie*`), and the conditional and framing headers `Origin`, `Referer`,
/// `Priority`, `Range`, `If-*`, `Accept-Encoding`, `TE`, `Expect` and `Content-Length`.
pub fn is_refused_request_header(name: &str) -> bool {
    const FRAMING: [&str; 8] = [
        "origin",
        "referer",
        "priority",
        "range",
        "accept-encoding",
        "te",
        "expect",
        "content-length",
    ];
    let name = name.to_ascii_lowercase();
    let name = name.as_str();
    PUBLIC_STRIPPED.contains(&name)
        || PUBLIC_STRIPPED_PREFIXES.iter().any(|prefix| name.starts_with(prefix))
        || REQUIRED_FORWARDED.contains(&name)
        || FRAMING.contains(&name)
        || name.starts_with("sec-")
        || name.starts_with("if-")
        || name.ends_with("-token")
        || name.ends_with("-key")
        || name.contains("-auth")
        || name.contains("session")
        || name.contains("cookie")
}

/// One entry of a checked `module-routes.json`, defaults filled in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleRoute {
    /// Unique in the file; the `route` claim's `key`.
    pub key: String,
    /// The pattern below the module prefix; `/` is the prefix itself.
    pub path: String,
    /// The methods, as declared.
    pub methods: Vec<Method>,
    /// `required` with its permission, or `public`.
    pub access: Access,
    /// `http`, `sse` or `ws`.
    pub kind: Kind,
    /// `true`: the call acts for the signed-in caller with a delegated token (kn-dev spec p5/01
    /// C1); only on a `required` `http` or `sse` route.
    pub acts_for: bool,
    /// `true`: an OAuth protected resource (kn-dev spec p8/07 C1); only on a `required` acting
    /// route whose path holds no `*` and no `**`.
    pub oauth_resource: bool,
    /// `true`: core also sends the install's principal token on the route's call, as
    /// `Kn-Principal-Token` bound by `pth` (kn-dev spec p5/01 C22); only on a `required` `http`
    /// route that acts for its caller, is not an OAuth resource and whose permission is not
    /// `API_ACCESS`. The derived edge route does not carry it.
    pub principal: bool,
    /// `true`: the route admits a delegated token on its `GET` (kn-dev spec p8/05 C9, p8/06 R7);
    /// only on a `required` `http` route without `actsFor` whose methods hold `GET`.
    pub delegated_callers: bool,
    /// Request headers core forwards beside spec p4/06 C14's allowlist (kn-dev spec p5/14 C4), as
    /// declared: at most [`MAX_REQUEST_HEADERS`] distinct names, only on a `required` route.
    pub request_headers: Vec<String>,
    /// The call's deadline.
    pub timeout_ms: u64,
    /// The request body cap.
    pub max_body_bytes: u64,
    /// A declared answer kind (kn-dev spec p4/12 C19); `None`: the module's own bytes, under
    /// spec p4/06 C16's rules.
    pub answer: Option<Answer>,
    /// `buffered` (the default) or `stream` (kn-dev spec p4/16).
    pub response_mode: ResponseMode,
    /// The route's org-tree scope (kn-dev spec p9/06 R44): `reach`, `self`, `root-only` or
    /// `public` (only on a `public` route), as declared; `None` (absent) means `root-only`.
    pub tree: Option<crate::tree::Scope>,
}

impl ModuleRoute {
    /// `required` or `public`.
    pub fn auth(&self) -> Auth {
        match self.access {
            Access::Required { .. } => Auth::Required,
            Access::Public => Auth::Public,
        }
    }

    /// The permission of a `required` route.
    pub fn permission(&self) -> Option<&str> {
        match &self.access {
            Access::Required { permission } => Some(permission),
            Access::Public => None,
        }
    }

    /// The public path below the slug for `module_id`: `/modules/<moduleId>` and the declared
    /// path (`/` adds nothing).
    pub fn public_path(&self, module_id: &str) -> String {
        if self.path == "/" {
            prefix(module_id)
        } else {
            format!("{}{}", prefix(module_id), self.path)
        }
    }
}

/// A checked `module-routes.json` (`formatVersion` 1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModuleRoutesFile {
    /// The routes, in the file's order: entry `n` is at the pointer `/routes/<n>`.
    pub routes: Vec<ModuleRoute>,
}

/// One reason a `module-routes.json` is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileProblem {
    /// The rule that failed, named as kn-protocol's vectors name it: a JSON Schema keyword
    /// (`required`, `pattern`, `enum`, `type`, `additionalProperties`, `maxItems`, `minItems`,
    /// `uniqueItems`, `maxLength`, `minValue`, `maxValue`), `notAllowed` (a `permission` on a
    /// public route), `unique` (a key used twice), `path` (a dot segment), `ambiguous` (two
    /// routes a request could match alike) or `table` (another route table rule).
    pub constraint: &'static str,
    /// The JSON pointer into the file; empty for the document itself. A missing member points
    /// at its object, a member that is not allowed at itself.
    pub pointer: String,
    /// What is wrong. Never a value from the file beyond a route key.
    pub detail: String,
}

impl fmt::Display for FileProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.pointer.is_empty() {
            f.write_str(&self.detail)
        } else {
            write!(f, "{}: {}", self.pointer, self.detail)
        }
    }
}

/// The module prefix below the slug: `/modules/<moduleId>`.
pub fn prefix(module_id: &str) -> String {
    format!("/{SEGMENT}/{module_id}")
}

/// The owner of a module's derived routes: `module:<moduleId>`.
pub fn owner(module_id: &str) -> String {
    format!("{OWNER_PREFIX}{module_id}")
}

/// `^[a-z][a-z0-9-]{0,62}$`: a module id.
pub fn is_module_id(s: &str) -> bool {
    is_name(s, 63)
}

/// The module id of an owner `module:<moduleId>`; `None` for any other owner.
pub fn owner_module_id(owner: &str) -> Option<&str> {
    owner.strip_prefix(OWNER_PREFIX).filter(|id| is_module_id(id))
}

/// `^[a-z][a-z0-9-]{0,55}$`.
fn is_key(s: &str) -> bool {
    is_name(s, 56)
}

/// Checks the bytes of a `module-routes.json` (C1): the schema's rules, then that no two routes
/// could match one request and that every derived route passes the route table's rules. Every
/// problem is reported, sorted by pointer.
pub fn check(json: &[u8]) -> Result<ModuleRoutesFile, Vec<FileProblem>> {
    match serde_json::from_slice::<Value>(json) {
        Ok(value) => check_value(&value),
        Err(_) => Err(vec![problem("type", "", "the file is not JSON")]),
    }
}

/// [`check`] on a parsed document.
pub fn check_value(document: &Value) -> Result<ModuleRoutesFile, Vec<FileProblem>> {
    let mut problems = Vec::new();
    let Some(object) = document.as_object() else {
        return Err(vec![problem("type", "", "the document must be an object")]);
    };
    unknown_members(object, &["formatVersion", "routes"], "", &mut problems);
    match object.get("formatVersion") {
        Some(version) if version.is_u64() && version.as_u64() == Some(1) => {}
        Some(_) => problems.push(problem("enum", "/formatVersion", "formatVersion must be 1")),
        None => problems.push(problem("required", "", "formatVersion is required")),
    }
    let entries = match object.get("routes") {
        Some(Value::Array(entries)) => entries.as_slice(),
        Some(_) => {
            problems.push(problem("type", "/routes", "routes must be an array"));
            &[]
        }
        None => {
            problems.push(problem("required", "", "routes is required"));
            &[]
        }
    };
    if entries.len() > MAX_ROUTES {
        problems.push(problem("maxItems", "/routes", format!("at most {MAX_ROUTES} routes")));
    }

    // Each entry with its index: an entry with a problem is left out of the pair checks.
    let mut routes: Vec<(usize, ModuleRoute)> = Vec::new();
    let mut keys: BTreeMap<&str, usize> = BTreeMap::new();
    for (n, entry) in entries.iter().enumerate() {
        let before = problems.len();
        let route = entry_route(n, entry, &mut problems);
        if let Some(route) = &route
            && let Some(key) = entry.get("key").and_then(Value::as_str)
            && let Some(first) = keys.insert(key, n)
        {
            keys.insert(key, first);
            problems.push(problem(
                "unique",
                format!("/routes/{n}/key"),
                format!("key {} is already used by /routes/{first}", route.key),
            ));
        }
        if let Some(route) = route
            && problems.len() == before
        {
            routes.push((n, route));
        }
    }

    // The table's rules on the derived routes, with a stand-in module id: ambiguity first (the
    // rule the route table uses, reported once at the later entry), then everything else
    // `validate` knows.
    let derived: Vec<Route> = routes.iter().map(|(_, r)| derive("m", r)).collect();
    let patterns: Vec<Option<Pattern>> = derived.iter().map(|r| Pattern::parse(&r.path).ok()).collect();
    for j in 0..derived.len() {
        let earlier = (0..j).find(|&i| match (&patterns[i], &patterns[j]) {
            (Some(a), Some(b)) => ambiguous(&derived[i], a, &derived[j], b),
            _ => false,
        });
        if let Some(i) = earlier {
            problems.push(problem(
                "ambiguous",
                format!("/routes/{}", routes[j].0),
                format!(
                    "a request can match this route and /routes/{} ({}) alike",
                    routes[i].0, routes[i].1.key
                ),
            ));
        }
    }
    if problems.is_empty()
        && let Err(Refused(refused)) = validate(&derived, ApiPrefixes::contract())
    {
        let index: BTreeMap<&str, usize> = derived
            .iter()
            .zip(&routes)
            .map(|(d, (n, _))| (d.id.as_str(), *n))
            .collect();
        for p in refused {
            let pointer = p
                .routes
                .first()
                .and_then(|id| index.get(id.as_str()))
                .map(|n| format!("/routes/{n}"))
                .unwrap_or_else(|| "/routes".to_owned());
            problems.push(problem("table", pointer, p.reason));
        }
    }

    if problems.is_empty() {
        Ok(ModuleRoutesFile {
            routes: routes.into_iter().map(|(_, r)| r).collect(),
        })
    } else {
        problems.sort_by(|a, b| a.pointer.cmp(&b.pointer).then_with(|| a.detail.cmp(&b.detail)));
        problems.dedup();
        Err(problems)
    }
}

fn problem(constraint: &'static str, pointer: impl Into<String>, detail: impl Into<String>) -> FileProblem {
    FileProblem {
        constraint,
        pointer: pointer.into(),
        detail: detail.into(),
    }
}

fn unknown_members(object: &Map<String, Value>, known: &[&str], at: &str, problems: &mut Vec<FileProblem>) {
    for name in object.keys() {
        if !known.contains(&name.as_str()) {
            // The member's name is the file's own text: point at it, never repeat it.
            problems.push(problem(
                "additionalProperties",
                format!("{at}/{}", pointer_token(name)),
                "this member is not allowed",
            ));
        }
    }
}

/// RFC 6901 escaping of one reference token.
fn pointer_token(name: &str) -> String {
    name.replace('~', "~0").replace('/', "~1")
}

const MEMBERS: [&str; 16] = [
    "key",
    "path",
    "methods",
    "auth",
    "permission",
    "kind",
    "actsFor",
    "oauthResource",
    "principal",
    "delegatedCallers",
    "requestHeaders",
    "timeoutMs",
    "maxBodyBytes",
    "answer",
    "responseMode",
    "tree",
];

/// A member that must be a string: `Err` when it is something else (reported), `Ok(None)` when
/// absent.
fn text<'a>(
    object: &'a Map<String, Value>,
    at: &str,
    name: &str,
    problems: &mut Vec<FileProblem>,
) -> Result<Option<&'a str>, ()> {
    match object.get(name) {
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => {
            problems.push(problem(
                "type",
                format!("{at}/{name}"),
                format!("{name} must be a string"),
            ));
            Err(())
        }
        None => Ok(None),
    }
}

/// A member that must be a whole number from 1 to `max`; `default` when absent.
fn number(
    object: &Map<String, Value>,
    at: &str,
    name: &str,
    max: u64,
    default: u64,
    problems: &mut Vec<FileProblem>,
) -> Option<u64> {
    let Some(value) = object.get(name) else {
        return Some(default);
    };
    let pointer = format!("{at}/{name}");
    let detail = format!("{name} must be a whole number from 1 to {max}");
    let whole = value.as_i64().map(i128::from).or(value.as_u64().map(i128::from));
    match whole {
        Some(v) if v < 1 => problems.push(problem("minValue", pointer, detail)),
        Some(v) if v > i128::from(max) => problems.push(problem("maxValue", pointer, detail)),
        Some(v) => return u64::try_from(v).ok(),
        None => problems.push(problem("type", pointer, detail)),
    }
    None
}

/// One entry's own rules. `None` when the entry has a problem (each is reported).
fn entry_route(n: usize, entry: &Value, problems: &mut Vec<FileProblem>) -> Option<ModuleRoute> {
    let at = format!("/routes/{n}");
    let before = problems.len();
    let Some(object) = entry.as_object() else {
        problems.push(problem("type", at, "a route must be an object"));
        return None;
    };
    unknown_members(object, &MEMBERS, &at, problems);
    for name in ["key", "path", "methods", "auth"] {
        if !object.contains_key(name) {
            problems.push(problem("required", at.clone(), format!("{name} is required")));
        }
    }

    let key = text(object, &at, "key", problems).ok().flatten().filter(|key| {
        let ok = is_key(key);
        if !ok {
            problems.push(problem(
                "pattern",
                format!("{at}/key"),
                "key does not match ^[a-z][a-z0-9-]{0,55}$",
            ));
        }
        ok
    });

    let path = text(object, &at, "path", problems).ok().flatten().filter(|path| {
        let refusal = if path.chars().count() > MAX_PATH_CHARS {
            Some(("maxLength", format!("path is longer than {MAX_PATH_CHARS} characters")))
        } else {
            match Pattern::parse(path) {
                Ok(_) => None,
                Err(reason) if reason.contains("dot segment") => Some(("path", reason)),
                Err(reason) => Some(("pattern", reason)),
            }
        };
        match refusal {
            Some((constraint, reason)) => {
                problems.push(problem(constraint, format!("{at}/path"), reason));
                false
            }
            None => true,
        }
    });

    let methods = match object.get("methods") {
        Some(Value::Array(tokens)) => {
            let mut methods = Vec::with_capacity(tokens.len());
            let mut ok = true;
            for (i, token) in tokens.iter().enumerate() {
                match token
                    .as_str()
                    .and_then(Method::parse)
                    .filter(|method| METHODS.contains(method))
                {
                    Some(method) => methods.push(method),
                    None => {
                        ok = false;
                        problems.push(problem(
                            "enum",
                            format!("{at}/methods/{i}"),
                            "a method is GET, HEAD, POST, PUT, PATCH or DELETE",
                        ));
                    }
                }
            }
            if tokens.is_empty() {
                ok = false;
                problems.push(problem(
                    "minItems",
                    format!("{at}/methods"),
                    "methods must not be empty",
                ));
            }
            if methods.iter().collect::<BTreeSet<_>>().len() != methods.len() {
                ok = false;
                problems.push(problem(
                    "uniqueItems",
                    format!("{at}/methods"),
                    "methods must not repeat a method",
                ));
            }
            ok.then_some(methods)
        }
        Some(_) => {
            problems.push(problem("type", format!("{at}/methods"), "methods must be an array"));
            None
        }
        None => None,
    };

    let kind = match object.get("kind") {
        None => Some(Kind::Http),
        Some(Value::String(kind)) if kind == "http" => Some(Kind::Http),
        Some(Value::String(kind)) if kind == "sse" => Some(Kind::Sse),
        Some(Value::String(kind)) if kind == "ws" => Some(Kind::Ws),
        Some(_) => {
            problems.push(problem("enum", format!("{at}/kind"), "kind must be http, sse or ws"));
            None
        }
    };

    let auth = match object.get("auth") {
        Some(Value::String(auth)) if auth == "required" => Some(Auth::Required),
        Some(Value::String(auth)) if auth == "public" => Some(Auth::Public),
        Some(_) => {
            problems.push(problem("enum", format!("{at}/auth"), "auth must be required or public"));
            None
        }
        None => None,
    };
    let permission = if auth == Some(Auth::Public) && object.contains_key("permission") {
        problems.push(problem(
            "notAllowed",
            format!("{at}/permission"),
            "a public route cannot name a permission",
        ));
        None
    } else {
        text(object, &at, "permission", problems)
            .ok()
            .flatten()
            .filter(|permission| {
                let ok = is_permission(permission);
                if !ok {
                    problems.push(problem(
                        "pattern",
                        format!("{at}/permission"),
                        "permission does not match ^[A-Z][A-Z0-9_]{0,99}$",
                    ));
                }
                ok
            })
    };
    if auth == Some(Auth::Required) && !object.contains_key("permission") {
        problems.push(problem("required", at.clone(), "a required route names its permission"));
    }

    let timeout_ms = number(object, &at, "timeoutMs", MAX_TIMEOUT_MS, DEFAULT_TIMEOUT_MS, problems);
    let max_body_bytes = number(
        object,
        &at,
        "maxBodyBytes",
        MAX_BODY_BYTES,
        DEFAULT_MAX_BODY_BYTES,
        problems,
    );

    // The rules across members.
    if auth == Some(Auth::Public) && kind.is_some_and(|kind| kind != Kind::Http) {
        problems.push(problem("enum", format!("{at}/kind"), "a public route is http"));
    }
    if let (Some(Kind::Ws), Some(methods)) = (kind, &methods)
        && methods.as_slice() != [Method::Get]
    {
        problems.push(problem(
            "enum",
            format!("{at}/methods"),
            "a ws route's methods must be exactly [GET]",
        ));
    }
    if let (Some(Kind::Sse), Some(methods)) = (kind, &methods)
        && let Some(i) = methods.iter().position(|m| *m == Method::Head)
    {
        problems.push(problem("enum", format!("{at}/methods/{i}"), "an sse route has no HEAD"));
    }

    // Kn-dev spec p5/01 C1: `actsFor` is `caller`, and only on a required http or sse route: a
    // public route has no caller, a socket gets no token.
    let acts_for = match object.get("actsFor") {
        None => false,
        Some(Value::String(value)) if value == "caller" => {
            if auth == Some(Auth::Public) {
                problems.push(problem(
                    "notAllowed",
                    format!("{at}/actsFor"),
                    "a public route has no caller to act for",
                ));
            } else if kind == Some(Kind::Ws) {
                problems.push(problem(
                    "notAllowed",
                    format!("{at}/actsFor"),
                    "a ws route cannot act for its caller",
                ));
            }
            true
        }
        Some(_) => {
            problems.push(problem("enum", format!("{at}/actsFor"), "actsFor must be caller"));
            false
        }
    };

    // Kn-dev spec p8/07 C1: `oauthResource` is `true`, and only on a required acting route with
    // one URI (a resource has one, RFC 9728 §3.3).
    let oauth_resource = match object.get("oauthResource") {
        None => false,
        Some(Value::Bool(true)) => {
            let wildcard = object
                .get("path")
                .and_then(Value::as_str)
                .is_some_and(|path| path.contains('*'));
            if auth == Some(Auth::Public) || !object.contains_key("actsFor") || wildcard {
                problems.push(problem(
                    "notAllowed",
                    format!("{at}/oauthResource"),
                    "oauthResource is only on a required acting route whose path has no * or **",
                ));
            }
            true
        }
        Some(_) => {
            problems.push(problem(
                "const",
                format!("{at}/oauthResource"),
                "oauthResource must be true",
            ));
            false
        }
    };

    // Kn-dev spec p5/01 C22: `principal` is `true`, and only on a required http route that acts
    // for its caller and is not an OAuth resource: an sse stream outlives its tokens, and an OAuth
    // resource's third-party callers must not trigger the module's own access (§5 Q8); and never
    // with `permission: API_ACCESS`, which every signed-in user holds (§9 review finding 3).
    let principal = match object.get("principal") {
        None => false,
        Some(Value::Bool(true)) => {
            if auth == Some(Auth::Public)
                || kind.is_some_and(|kind| kind != Kind::Http)
                || !object.contains_key("actsFor")
                || object.contains_key("oauthResource")
                || permission == Some("API_ACCESS")
            {
                problems.push(problem(
                    "notAllowed",
                    format!("{at}/principal"),
                    "principal is only on a required http route that acts for its caller, is not an oauthResource and needs a permission other than API_ACCESS",
                ));
            }
            true
        }
        Some(_) => {
            problems.push(problem("enum", format!("{at}/principal"), "principal must be true"));
            false
        }
    };

    // Kn-dev spec p8/05 C9, p8/06 R7: `delegatedCallers` is `true`, and only on a required http
    // route that does not act for its caller and serves GET: the one method it admits a delegated
    // token on.
    let delegated_callers = match object.get("delegatedCallers") {
        None => false,
        Some(Value::Bool(true)) => {
            let serves_get = methods.as_ref().is_some_and(|m| m.contains(&Method::Get));
            if auth == Some(Auth::Public)
                || kind.is_some_and(|kind| kind != Kind::Http)
                || object.contains_key("actsFor")
                || (methods.is_some() && !serves_get)
            {
                problems.push(problem(
                    "notAllowed",
                    format!("{at}/delegatedCallers"),
                    "delegatedCallers is only on a required http route without actsFor whose methods hold GET",
                ));
            }
            true
        }
        Some(_) => {
            problems.push(problem(
                "const",
                format!("{at}/delegatedCallers"),
                "delegatedCallers must be true",
            ));
            false
        }
    };

    let request_headers = entry_request_headers(object, &at, auth, problems);

    let answer = entry_answer(object, &at, problems);
    if object.contains_key("answer") {
        // Where a redirect answer may be declared.
        if auth == Some(Auth::Public) {
            problems.push(problem(
                "notAllowed",
                format!("{at}/answer"),
                "a public route cannot declare an answer",
            ));
        } else if kind.is_some_and(|kind| kind != Kind::Http) {
            problems.push(problem(
                "notAllowed",
                format!("{at}/answer"),
                "only an http route can declare an answer",
            ));
        } else if methods
            .as_ref()
            .is_some_and(|methods| methods.as_slice() != [Method::Post])
        {
            problems.push(problem(
                "notAllowed",
                format!("{at}/answer"),
                "a route that declares an answer has methods exactly [POST]",
            ));
        }
    }

    // Kn-dev spec p4/16: `stream` only on an http route whose methods are exactly [GET].
    let response_mode = match object.get("responseMode") {
        None => ResponseMode::Buffered,
        Some(Value::String(mode)) if mode == "buffered" => ResponseMode::Buffered,
        Some(Value::String(mode)) if mode == "stream" => {
            if kind != Some(Kind::Http) || methods.as_ref().is_some_and(|m| m.as_slice() != [Method::Get]) {
                problems.push(problem(
                    "enum",
                    format!("{at}/responseMode"),
                    "responseMode stream is only on an http route whose methods are exactly [GET]",
                ));
            }
            ResponseMode::Stream
        }
        Some(_) => {
            problems.push(problem(
                "enum",
                format!("{at}/responseMode"),
                "responseMode must be buffered or stream",
            ));
            ResponseMode::Buffered
        }
    };

    // Kn-dev spec p9/06 R44: `tree` is `reach`, `self` or `root-only` on a required route, and
    // `public` only on a public one (a public route takes no credential, so the tree does not
    // apply).
    let tree = match object.get("tree") {
        None => None,
        Some(Value::String(value)) => {
            let scope = match value.as_str() {
                "reach" => Some(crate::tree::Scope::Reach),
                "self" => Some(crate::tree::Scope::Own),
                "root-only" => Some(crate::tree::Scope::RootOnly),
                "public" => Some(crate::tree::Scope::Public),
                _ => None,
            };
            match scope {
                None => {
                    problems.push(problem(
                        "enum",
                        format!("{at}/tree"),
                        "tree must be reach, self, root-only or public",
                    ));
                    None
                }
                Some(scope) if (scope == crate::tree::Scope::Public) != (auth == Some(Auth::Public)) => {
                    problems.push(problem(
                        "enum",
                        format!("{at}/tree"),
                        "a public route's tree is public, and only a public route's",
                    ));
                    None
                }
                scope => scope,
            }
        }
        Some(_) => {
            problems.push(problem(
                "enum",
                format!("{at}/tree"),
                "tree must be reach, self, root-only or public",
            ));
            None
        }
    };

    if problems.len() != before {
        return None;
    }
    let access = match auth? {
        Auth::Public => Access::Public,
        _ => Access::Required {
            permission: permission?.to_owned(),
        },
    };
    Some(ModuleRoute {
        key: key?.to_owned(),
        path: path?.to_owned(),
        methods: methods?,
        access,
        kind: kind?,
        acts_for,
        oauth_resource,
        principal,
        delegated_callers,
        request_headers,
        timeout_ms: timeout_ms?,
        max_body_bytes: max_body_bytes?,
        answer,
        response_mode,
        tree,
    })
}

/// The entry's `requestHeaders` (kn-dev spec p5/14 C4): 1 to [`MAX_REQUEST_HEADERS`] names of
/// the shape [`is_request_header_name`], distinct case-insensitively, none
/// [`is_refused_request_header`], only on a `required` route. Empty when absent.
fn entry_request_headers(
    object: &Map<String, Value>,
    at: &str,
    auth: Option<Auth>,
    problems: &mut Vec<FileProblem>,
) -> Vec<String> {
    let at = format!("{at}/requestHeaders");
    let Some(value) = object.get("requestHeaders") else {
        return Vec::new();
    };
    if auth == Some(Auth::Public) {
        problems.push(problem(
            "notAllowed",
            at,
            "a public route forwards its caller's headers already",
        ));
        return Vec::new();
    }
    let Value::Array(entries) = value else {
        problems.push(problem("type", at, "requestHeaders must be an array"));
        return Vec::new();
    };
    if entries.is_empty() {
        problems.push(problem("minItems", at.clone(), "requestHeaders must not be empty"));
    }
    if entries.len() > MAX_REQUEST_HEADERS {
        problems.push(problem(
            "maxItems",
            at.clone(),
            format!("at most {MAX_REQUEST_HEADERS} request headers"),
        ));
    }
    let mut names = Vec::with_capacity(entries.len());
    for (i, entry) in entries.iter().enumerate() {
        match entry.as_str() {
            Some(name) if !is_request_header_name(name) => problems.push(problem(
                "pattern",
                format!("{at}/{i}"),
                "a request header does not match ^[A-Za-z][A-Za-z0-9-]{0,63}$",
            )),
            Some(name) if is_refused_request_header(name) => problems.push(problem(
                "notAllowed",
                format!("{at}/{i}"),
                "a route cannot list a credential, framing or platform header",
            )),
            Some(name) => names.push(name.to_owned()),
            None => problems.push(problem(
                "type",
                format!("{at}/{i}"),
                "a request header must be a string",
            )),
        }
    }
    let distinct: BTreeSet<String> = names.iter().map(|name| name.to_ascii_lowercase()).collect();
    if distinct.len() != names.len() {
        problems.push(problem(
            "uniqueItems",
            at,
            "requestHeaders must not repeat a name, in any case",
        ));
    }
    names
}

/// The entry's `answer` member, its own shape checked: `{kind: "redirect", hosts: [...]}`.
fn entry_answer(object: &Map<String, Value>, at: &str, problems: &mut Vec<FileProblem>) -> Option<Answer> {
    let at = format!("{at}/answer");
    let answer = match object.get("answer")? {
        Value::Object(answer) => answer,
        _ => {
            problems.push(problem("type", at, "answer must be an object"));
            return None;
        }
    };
    let before = problems.len();
    unknown_members(answer, &["kind", "hosts"], &at, problems);
    match answer.get("kind") {
        Some(Value::String(kind)) if kind == "redirect" => {}
        Some(_) => problems.push(problem(
            "enum",
            format!("{at}/kind"),
            "an answer's kind must be redirect",
        )),
        None => problems.push(problem("required", at.clone(), "kind is required")),
    }
    let mut hosts = Vec::new();
    match answer.get("hosts") {
        Some(Value::Array(entries)) => {
            if entries.is_empty() {
                problems.push(problem("minItems", format!("{at}/hosts"), "hosts must not be empty"));
            }
            if entries.len() > MAX_ANSWER_HOSTS {
                problems.push(problem(
                    "maxItems",
                    format!("{at}/hosts"),
                    format!("at most {MAX_ANSWER_HOSTS} hosts"),
                ));
            }
            for (i, entry) in entries.iter().enumerate() {
                match entry.as_str() {
                    Some(host) if is_answer_host(host) => hosts.push(host.to_owned()),
                    Some(_) => problems.push(problem(
                        "pattern",
                        format!("{at}/hosts/{i}"),
                        "a host is a lower-case DNS name, without a port, a wildcard or an address",
                    )),
                    None => problems.push(problem("type", format!("{at}/hosts/{i}"), "a host must be a string")),
                }
            }
            if hosts.iter().collect::<BTreeSet<_>>().len() != hosts.len() {
                problems.push(problem(
                    "uniqueItems",
                    format!("{at}/hosts"),
                    "hosts must not repeat a host",
                ));
            }
        }
        Some(_) => problems.push(problem("type", format!("{at}/hosts"), "hosts must be an array")),
        None => problems.push(problem("required", at.clone(), "hosts is required")),
    }
    (problems.len() == before).then_some(Answer::Redirect { hosts })
}

/// The derived routes of a checked file for `module_id` (C3), sorted by id, as the tenant
/// document lists them. [`ModuleRoute::key`] gives each route's id: `module.<moduleId>.<key>`.
pub fn compile(module_id: &str, file: &ModuleRoutesFile) -> Vec<Route> {
    let mut derived: Vec<Route> = file.routes.iter().map(|route| derive(module_id, route)).collect();
    derived.sort_by(|a, b| a.id.cmp(&b.id));
    derived
}

/// The id of the route derived from the entry `key` of `module_id`'s file.
pub fn route_id(module_id: &str, key: &str) -> String {
    format!("module.{module_id}.{key}")
}

fn derive(module_id: &str, route: &ModuleRoute) -> Route {
    let stream = route.kind != Kind::Http || route.response_mode == ResponseMode::Stream;
    Route {
        id: route_id(module_id, &route.key),
        owner: owner(module_id),
        base: Base::Root,
        tenant: true,
        path: route.public_path(module_id),
        methods: Some(route.methods.clone()),
        target: Target::Service(Service::Core),
        auth: route.auth(),
        permission: route.permission().map(str::to_owned),
        tags: Vec::new(),
        kind: route.kind,
        acts_for: route.acts_for.then_some(crate::ActsFor::Caller),
        oauth_resource: route.oauth_resource,
        delegated_callers: route.delegated_callers,
        tree: route.tree,
        timeouts: Timeouts {
            read_ms: Some(route.timeout_ms + EDGE_READ_MARGIN_MS),
            idle_ms: stream.then_some(STREAM_IDLE_MS),
            ..Timeouts::default()
        },
        max_body_bytes: Some(route.max_body_bytes),
        forward_credentials: false,
        cors: Cors::Edge,
        response_headers: PROFILE.to_owned(),
        // A module route is a tenant route of base root: `tenant` on a custom host.
        custom_hosts: None,
    }
}

/// One install's derived routes, for [`check_set`].
#[derive(Clone, Copy, Debug)]
pub struct InstalledRoutes<'a> {
    /// The installed module's id.
    pub module_id: &'a str,
    /// Its derived routes.
    pub routes: &'a [Route],
}

/// Checks a tenant's whole set of derived routes (C4), one entry per install: no two installs of
/// one module id, every route the shape [`compile`] derives for its own module (owner, id, the
/// module's prefix, target `kn-core`, the `module` profile, no forwarded credentials), and every
/// route table rule ([`validate`]) on the set.
pub fn check_set(installs: &[InstalledRoutes<'_>], prefixes: &ApiPrefixes) -> Result<(), Refused> {
    let mut problems = Vec::new();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut all: Vec<Route> = Vec::new();
    for install in installs {
        let ids = || {
            let mut ids: Vec<String> = install.routes.iter().map(|r| r.id.clone()).collect();
            ids.sort();
            ids
        };
        if !is_module_id(install.module_id) {
            problems.push(Problem {
                routes: ids(),
                reason: "the module id does not match ^[a-z][a-z0-9-]{0,62}$".into(),
            });
            continue;
        }
        if !seen.insert(install.module_id) {
            problems.push(Problem {
                routes: ids(),
                reason: format!("module {} is installed twice", install.module_id),
            });
        }
        for route in install.routes {
            for reason in shape_problems(install.module_id, route) {
                problems.push(Problem {
                    routes: vec![route.id.clone()],
                    reason,
                });
            }
        }
        all.extend_from_slice(install.routes);
    }
    if let Err(Refused(refused)) = validate(&all, prefixes) {
        problems.extend(refused);
    }
    if problems.is_empty() {
        Ok(())
    } else {
        problems.sort_by(|x, y| x.routes.cmp(&y.routes).then_with(|| x.reason.cmp(&y.reason)));
        problems.dedup();
        Err(Refused(problems))
    }
}

/// [`check_set`] on the flat `moduleRoutes` member of a tenant document, as the edge holds it:
/// the routes are grouped by their owner. A route whose owner is not `module:<moduleId>` is
/// refused.
pub fn check_document(routes: &[Route], prefixes: &ApiPrefixes) -> Result<(), Refused> {
    let mut groups: BTreeMap<&str, Vec<Route>> = BTreeMap::new();
    let mut problems = Vec::new();
    for route in routes {
        match owner_module_id(&route.owner) {
            Some(module_id) => groups.entry(module_id).or_default().push(route.clone()),
            None => problems.push(Problem {
                routes: vec![route.id.clone()],
                reason: "a module route's owner is module:<moduleId>".into(),
            }),
        }
    }
    let installs: Vec<InstalledRoutes<'_>> = groups
        .iter()
        .map(|(module_id, routes)| InstalledRoutes { module_id, routes })
        .collect();
    if let Err(Refused(refused)) = check_set(&installs, prefixes) {
        problems.extend(refused);
    }
    if problems.is_empty() {
        Ok(())
    } else {
        problems.sort_by(|x, y| x.routes.cmp(&y.routes).then_with(|| x.reason.cmp(&y.reason)));
        Err(Refused(problems))
    }
}

/// What makes `route` something [`compile`] would not derive for `module_id`.
fn shape_problems(module_id: &str, route: &Route) -> Vec<String> {
    let mut reasons = Vec::new();
    if route.owner != owner(module_id) {
        reasons.push(format!("the owner is not module:{module_id}"));
    }
    let id_prefix = format!("module.{module_id}.");
    if !route.id.strip_prefix(&id_prefix).is_some_and(is_key) {
        reasons.push(format!("the id is not module.{module_id}.<key>"));
    }
    if route.base != Base::Root || !route.tenant {
        reasons.push("a module route is a tenant route on the root base".into());
    }
    let under_prefix = Pattern::parse(&route.path).is_ok_and(|p| {
        matches!(
            p.segments(),
            [Segment::Literal(first), Segment::Literal(second), ..] if first == SEGMENT && second == module_id
        )
    });
    if !under_prefix {
        reasons.push(format!("the path is not under /{SEGMENT}/{module_id}"));
    }
    if route.target != Target::Service(Service::Core) {
        reasons.push("a module route targets kn-core".into());
    }
    match (route.auth, &route.permission) {
        (Auth::Required, Some(_)) | (Auth::Public, None) => {}
        (Auth::Required, None) => reasons.push("a required module route names its permission".into()),
        (Auth::Public, Some(_)) => {}
        _ => reasons.push("a module route's auth is required or public".into()),
    }
    if route.auth == Auth::Public && route.kind != Kind::Http {
        reasons.push("a public module route is http".into());
    }
    match &route.methods {
        Some(methods) if methods.iter().all(|m| METHODS.contains(m)) => {
            if route.kind == Kind::Sse && methods.contains(&Method::Head) {
                reasons.push("an sse module route has no HEAD".into());
            }
        }
        _ => reasons.push("a module route lists its methods, without OPTIONS".into()),
    }
    if route.cors != Cors::Edge {
        reasons.push("a module route needs cors edge".into());
    }
    if route.response_headers != PROFILE {
        reasons.push(format!("a module route's responseHeaders is {PROFILE}"));
    }
    if route.forward_credentials {
        reasons.push("a module route forwards no credentials".into());
    }
    if !route.tags.is_empty() {
        reasons.push("a module route has no tags".into());
    }
    if route.max_body_bytes.is_none_or(|b| !(1..=MAX_BODY_BYTES).contains(&b)) {
        reasons.push(format!("maxBodyBytes must be 1 to {MAX_BODY_BYTES}"));
    }
    reasons
}

/// The canonical form of `platform.public-base-url` for a resource URI (kn-dev spec p8/07 C2):
/// the scheme and host lower case, no default port, no trailing `/`. `None` for a value that is
/// not an `http` or `https` URL with a host and no userinfo, query or fragment.
fn canonical_base(base: &str) -> Option<String> {
    let (scheme, rest) = base.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "https" => ":443",
        "http" => ":80",
        _ => return None,
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') || rest.contains(['?', '#']) {
        return None;
    }
    let authority = authority.to_ascii_lowercase();
    let authority = authority.strip_suffix(default_port).unwrap_or(&authority);
    Some(format!("{scheme}://{authority}{}", path.trim_end_matches('/')))
}

/// The resource URI of a resource route (kn-dev spec p8/07 C2):
/// `{public base}/{slug}/modules/{moduleId}{route path}`, a route path of `/` adding nothing.
/// The one builder the edge, core and kn-identity use; `None` for a malformed base. The vectors
/// are kn-protocol's `schemas/module/resource-uri-vectors.json`.
pub fn resource_uri(public_base_url: &str, slug: &str, module_id: &str, route_path: &str) -> Option<String> {
    let base = canonical_base(public_base_url)?;
    let path = if route_path == "/" { "" } else { route_path };
    Some(format!("{base}/{slug}{}{path}", prefix(module_id)))
}

/// [`resource_uri`] of a derived route: its `path` is already the public path below the slug.
pub fn route_resource_uri(public_base_url: &str, slug: &str, route: &Route) -> Option<String> {
    let base = canonical_base(public_base_url)?;
    Some(format!("{base}/{slug}{}", route.path))
}

/// The one inbound normalization of a resource identifier (kn-dev spec p8/07 C2): exactly one
/// trailing `/` removed; the result is compared by simple string comparison, nothing else
/// normalized (an upper-case host, a default port or a dot segment does not match).
pub fn normalize_resource(value: &str) -> &str {
    value.strip_suffix('/').unwrap_or(value)
}

/// The route a request matches among derived routes (spec p1/10 → Matching 5: the most literal
/// segments win, then a pattern without `**`). `path` is the raw segments after the slug
/// (`["modules", "<moduleId>", …]`). `None` when no route matches the path and the method.
pub fn find<'a>(routes: impl IntoIterator<Item = &'a Route>, path: &[&str], method: Method) -> Option<&'a Route> {
    let mut best: Option<(&'a Route, Pattern)> = None;
    for route in routes {
        if !route.allows(method) {
            continue;
        }
        let Ok(pattern) = Pattern::parse(&route.path) else {
            continue;
        };
        if !pattern.matches(path) {
            continue;
        }
        if best
            .as_ref()
            .is_none_or(|(_, held)| pattern.specificity(held) == std::cmp::Ordering::Greater)
        {
            best = Some((route, pattern));
        }
    }
    best.map(|(route, _)| route)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use serde_json::json;

    use super::*;

    /// Spec p4/06 Annex A (kn-protocol's `valid/billing.json`).
    const ANNEX_A: &str = include_str!("../tests/module-routes/valid/billing.json");

    /// Each problem as `<constraint> <pointer>`.
    fn problems(document: Value) -> Vec<String> {
        check_value(&document)
            .expect_err("should be refused")
            .into_iter()
            .map(|p| format!("{} {}", p.constraint, p.pointer))
            .collect()
    }

    fn file(routes: Value) -> Value {
        json!({"formatVersion": 1, "routes": routes})
    }

    fn one(route: Value) -> Vec<String> {
        problems(file(json!([route])))
    }

    fn by_id<'a>(routes: &'a [Route], id: &str) -> &'a Route {
        routes.iter().find(|r| r.id == id).expect(id)
    }

    /// kn-protocol `schemas/module/examples/module-routes/<dir>`, vendored (d859775: kn-dev spec p4/12 adds the `answer` cases): each file but
    /// `expectations.json`, and the expectations.
    fn vectors(dir: &str) -> (Vec<(String, Vec<u8>)>, Value) {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/module-routes")
            .join(dir);
        let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|e| e == "json"))
            .map(|path| {
                (
                    path.file_stem().unwrap().to_string_lossy().into_owned(),
                    std::fs::read(&path).unwrap(),
                )
            })
            .filter(|(name, _)| name != "expectations")
            .collect();
        files.sort();
        let expectations = serde_json::from_slice(&std::fs::read(dir.join("expectations.json")).unwrap()).unwrap();
        (files, expectations)
    }

    #[test]
    fn schema_vectors() {
        let (valid, expected) = vectors("valid");
        assert!(valid.len() >= 6, "{} valid vectors", valid.len());
        for (name, bytes) in valid {
            let checked = check(&bytes).unwrap_or_else(|p| panic!("{name}: {p:?}"));
            let expectation = &expected[&name];
            let module_id = expectation["moduleId"].as_str().expect(&name);
            // The derived routes are the contract's, field for field and in its order.
            let derived = compile(module_id, &checked);
            let contract: Vec<Route> = serde_json::from_value(expectation["derived"].clone()).expect(&name);
            assert_eq!(derived, contract, "{name}");
            validate(&derived, ApiPrefixes::contract()).unwrap_or_else(|e| panic!("{name}: {e}"));
            check_document(&derived, ApiPrefixes::contract()).unwrap_or_else(|e| panic!("{name}: {e}"));
        }
        let (invalid, expected) = vectors("invalid");
        assert!(invalid.len() >= 30, "{} invalid vectors", invalid.len());
        for (name, bytes) in invalid {
            // Each invalid file has exactly the one problem the contract names, where it names it.
            let found = check(&bytes).expect_err(&name);
            let found: Vec<Value> = found
                .iter()
                .map(|p| json!({"constraint": p.constraint, "pointer": p.pointer}))
                .collect();
            assert_eq!(found, [expected[&name].clone()], "{name}");
        }
    }

    fn acting(extra: Value) -> Value {
        let mut route = json!({"key": "mcp", "path": "/", "methods": ["POST"], "auth": "required",
            "permission": "API_ACCESS", "kind": "sse", "actsFor": "caller"});
        for (k, v) in extra.as_object().unwrap() {
            if v.is_null() {
                route.as_object_mut().unwrap().remove(k);
            } else {
                route[k] = v.clone();
            }
        }
        route
    }

    /// Kn-dev spec p8/07 C1: `oauthResource` only on a required route that acts for its caller;
    /// a public route, a route without `actsFor` and a value other than `true` are refused.
    #[test]
    fn oauth_resource_needs_required_acting_route() {
        let checked = check_value(&file(json!([acting(json!({"oauthResource": true}))]))).unwrap();
        assert!(checked.routes[0].oauth_resource);
        let derived = compile("kn-mcp", &checked);
        assert!(derived[0].oauth_resource);
        validate(&derived, ApiPrefixes::contract()).unwrap();
        check_document(&derived, ApiPrefixes::contract()).unwrap();
        assert_eq!(
            one(acting(json!({"oauthResource": true, "actsFor": null}))),
            ["notAllowed /routes/0/oauthResource"]
        );
        assert_eq!(
            one(
                json!({"key": "hook", "path": "/hook", "methods": ["POST"], "auth": "public",
                "oauthResource": true})
            ),
            ["notAllowed /routes/0/oauthResource"]
        );
        assert_eq!(
            one(acting(json!({"oauthResource": false}))),
            ["const /routes/0/oauthResource"]
        );
        // A route without the member is not a resource.
        let plain = check_value(&file(json!([acting(json!({}))]))).unwrap();
        assert!(!plain.routes[0].oauth_resource);
        // The table refuses the flag on a route compile would never derive it for.
        let mut table = compile("kn-mcp", &plain);
        table[0].acts_for = None;
        table[0].oauth_resource = true;
        assert!(validate(&table, ApiPrefixes::contract()).is_err());
    }

    /// Kn-dev spec p8/05 C9, p8/06 R7: `delegatedCallers` only on a required http route without
    /// `actsFor` whose methods hold `GET`; the derived route carries it, serialized only when
    /// `true`, and the table refuses it anywhere compile would never derive it.
    /// Kn-dev spec p9/06 R44: `tree` is `reach`, `self` or `root-only` on a required route and
    /// `public` only on a public one; the derived route carries it, and absent stays absent
    /// (`root-only`).
    #[test]
    fn tree_member() {
        let required = |tree: Value| {
            json!({"key": "own", "path": "/own", "methods": ["GET"], "auth": "required",
                "permission": "API_ACCESS", "actsFor": "caller", "tree": tree})
        };
        for (token, scope) in [
            ("reach", crate::tree::Scope::Reach),
            ("self", crate::tree::Scope::Own),
            ("root-only", crate::tree::Scope::RootOnly),
        ] {
            let checked = check_value(&file(json!([required(json!(token))]))).unwrap();
            assert_eq!(checked.routes[0].tree, Some(scope));
            let derived = compile("acc-x", &checked);
            assert_eq!(serde_json::to_value(&derived[0]).unwrap()["tree"], token);
            assert_eq!(derived[0].tree, Some(scope));
        }
        let none = check_value(&file(json!([acting(json!({}))]))).unwrap();
        assert_eq!(none.routes[0].tree, None);
        assert!(
            serde_json::to_value(&compile("acc-x", &none)[0])
                .unwrap()
                .get("tree")
                .is_none()
        );
        let public = json!({"key": "hook", "path": "/hook", "methods": ["POST"], "auth": "public", "tree": "public"});
        let checked = check_value(&file(json!([public]))).unwrap();
        assert_eq!(checked.routes[0].tree, Some(crate::tree::Scope::Public));
        // `public` needs `auth: public`, and a public route takes no other scope.
        assert_eq!(one(required(json!("public"))), ["enum /routes/0/tree"]);
        assert_eq!(
            one(json!({"key": "hook", "path": "/hook", "methods": ["POST"], "auth": "public", "tree": "self"})),
            ["enum /routes/0/tree"]
        );
        for bad in [json!("subtree-admin"), json!("everyone"), json!(true)] {
            assert_eq!(one(required(bad.clone())), ["enum /routes/0/tree"], "{bad}");
        }
    }

    #[test]
    fn delegated_callers_admit_get_only() {
        let route = |extra: Value| {
            let mut route = json!({"key": "files", "path": "/files/*", "methods": ["GET", "POST"],
                "auth": "required", "permission": "ACC__USE"});
            for (k, v) in extra.as_object().unwrap() {
                route[k] = v.clone();
            }
            route
        };
        let checked = check_value(&file(json!([route(json!({"delegatedCallers": true}))]))).unwrap();
        assert!(checked.routes[0].delegated_callers);
        let derived = compile("acc-files", &checked);
        assert!(derived[0].delegated_callers);
        assert_eq!(serde_json::to_value(&derived[0]).unwrap()["delegatedCallers"], true);
        validate(&derived, ApiPrefixes::contract()).unwrap();
        check_document(&derived, ApiPrefixes::contract()).unwrap();
        let plain = compile("acc-files", &check_value(&file(json!([route(json!({}))]))).unwrap());
        assert!(!plain[0].delegated_callers);
        assert!(
            serde_json::to_value(&plain[0])
                .unwrap()
                .get("delegatedCallers")
                .is_none()
        );
        for refused in [
            route(json!({"delegatedCallers": true, "methods": ["POST"]})),
            route(json!({"delegatedCallers": true, "kind": "sse", "methods": ["GET"]})),
            route(json!({"delegatedCallers": true, "actsFor": "caller"})),
        ] {
            assert_eq!(
                one(refused.clone()),
                ["notAllowed /routes/0/delegatedCallers"],
                "{refused}"
            );
        }
        assert_eq!(
            one(
                json!({"key": "hook", "path": "/hook", "methods": ["GET"], "auth": "public",
                "delegatedCallers": true})
            ),
            ["notAllowed /routes/0/delegatedCallers"]
        );
        assert_eq!(
            one(route(json!({"delegatedCallers": false}))),
            ["const /routes/0/delegatedCallers"]
        );
        // The table refuses the flag on an acting route and on a route without GET.
        let mut acting_table = derived.clone();
        acting_table[0].acts_for = Some(crate::ActsFor::Caller);
        assert!(validate(&acting_table, ApiPrefixes::contract()).is_err());
        let mut post_only = derived.clone();
        post_only[0].methods = Some(vec![Method::Post]);
        assert!(validate(&post_only, ApiPrefixes::contract()).is_err());
    }

    /// Kn-dev spec p8/07 C1, B8: a resource has one URI, so a path with `*` or `**` is refused.
    #[test]
    fn oauth_resource_refused_on_a_wildcard_path() {
        for path in ["/sessions/*", "/**", "/a/*/b"] {
            assert_eq!(
                one(acting(json!({"oauthResource": true, "path": path}))),
                ["notAllowed /routes/0/oauthResource"],
                "{path}"
            );
        }
        let checked = check_value(&file(json!([acting(json!({"oauthResource": true}))]))).unwrap();
        let mut table = compile("kn-mcp", &checked);
        table[0].path = "/modules/kn-mcp/**".into();
        assert!(validate(&table, ApiPrefixes::contract()).is_err());
    }

    /// Kn-dev spec p8/07 C1, C22: the derived route carries `oauthResource` only when `true`, so
    /// an edge that predates the member loads a document from a core without flagged routes.
    #[test]
    fn oauth_resource_serialized_only_when_true() {
        let plain = compile("kn-mcp", &check_value(&file(json!([acting(json!({}))]))).unwrap());
        let wire = serde_json::to_value(&plain[0]).unwrap();
        assert!(wire.get("oauthResource").is_none(), "{wire}");
        let flagged = compile(
            "kn-mcp",
            &check_value(&file(json!([acting(json!({"oauthResource": true}))]))).unwrap(),
        );
        let wire = serde_json::to_value(&flagged[0]).unwrap();
        assert_eq!(wire["oauthResource"], true);
        assert_eq!(serde_json::from_value::<Route>(wire).unwrap(), flagged[0]);
    }

    /// Kn-dev spec p8/07 C2: kn-protocol's `resource-uri-vectors.json`, vendored.
    #[test]
    fn resource_uri_vectors() {
        let vectors: Value = serde_json::from_str(include_str!("../tests/resource-uri-vectors.json")).unwrap();
        let build = vectors["build"].as_array().unwrap();
        assert!(build.len() >= 5);
        for v in build {
            let s = |k: &str| v[k].as_str().unwrap();
            assert_eq!(
                resource_uri(s("base"), s("slug"), s("moduleId"), s("path")).as_deref(),
                Some(s("uri")),
                "{v}"
            );
        }
        let matching = vectors["match"].as_array().unwrap();
        assert!(matching.len() >= 8);
        for v in matching {
            let input = v["input"].as_str().unwrap();
            assert_eq!(
                normalize_resource(input) == v["canonical"].as_str().unwrap(),
                v["matches"].as_bool().unwrap(),
                "{v}"
            );
        }
        // The derived route's URI is the same builder's.
        let flagged = compile(
            "kn-mcp",
            &check_value(&file(json!([acting(json!({"oauthResource": true, "path": "/mcp"}))]))).unwrap(),
        );
        assert_eq!(
            route_resource_uri("https://Kelta.example.com:443/", "acme", &flagged[0]).as_deref(),
            resource_uri("https://kelta.example.com", "acme", "kn-mcp", "/mcp").as_deref()
        );
        for bad in [
            "kelta.example.com",
            "ftp://x.example",
            "https://",
            "https://u@x.example",
            "https://x.example/?q",
        ] {
            assert_eq!(resource_uri(bad, "acme", "kn-mcp", "/"), None, "{bad}");
        }
    }

    /// Kn-dev spec p4/16: `responseMode` `stream` only on an http route whose methods are exactly
    /// `[GET]`; its derived route gets the stream idle timeout, a buffered one none.
    #[test]
    fn response_mode_stream_only_on_an_http_get() {
        let route = |extra: Value| {
            let mut route = json!({"key": "content", "path": "/content", "methods": ["GET"],
                "auth": "required", "permission": "API_ACCESS"});
            for (k, v) in extra.as_object().unwrap() {
                route[k] = v.clone();
            }
            route
        };
        let checked = check_value(&file(json!([route(json!({"responseMode": "stream"}))]))).unwrap();
        assert_eq!(checked.routes[0].response_mode, ResponseMode::Stream);
        let derived = compile("acc-x", &checked);
        assert_eq!(derived[0].kind, Kind::Http);
        assert_eq!(derived[0].timeouts.idle_ms, Some(STREAM_IDLE_MS));
        assert_eq!(
            derived[0].timeouts.read_ms,
            Some(DEFAULT_TIMEOUT_MS + EDGE_READ_MARGIN_MS)
        );
        check_document(&derived, ApiPrefixes::contract()).unwrap();
        for extra in [json!({}), json!({"responseMode": "buffered"})] {
            let checked = check_value(&file(json!([route(extra)]))).unwrap();
            assert_eq!(checked.routes[0].response_mode, ResponseMode::Buffered);
            assert_eq!(compile("acc-x", &checked)[0].timeouts.idle_ms, None);
        }
        for extra in [
            json!({"responseMode": "stream", "methods": ["POST"]}),
            json!({"responseMode": "stream", "methods": ["GET", "HEAD"]}),
            json!({"responseMode": "stream", "kind": "sse"}),
            json!({"responseMode": "stream", "kind": "ws"}),
            json!({"responseMode": "chunked"}),
            json!({"responseMode": true}),
        ] {
            assert_eq!(one(route(extra.clone())), ["enum /routes/0/responseMode"], "{extra}");
        }
    }

    /// Kn-dev spec p5/01 C1: `actsFor` is `caller`, only on a required http or sse route, and the
    /// derived route carries it.
    #[test]
    fn acts_for_only_on_required_http_and_sse() {
        let file = |route: Value| serde_json::to_vec(&json!({"formatVersion": 1, "routes": [route]})).unwrap();
        for kind in ["http", "sse"] {
            let methods = if kind == "sse" { json!(["POST"]) } else { json!(["GET"]) };
            let bytes = file(json!({
                "key": "a", "path": "/a", "methods": methods, "auth": "required",
                "permission": "ACC__MEMBER", "kind": kind, "actsFor": "caller"
            }));
            let checked = check(&bytes).unwrap_or_else(|p| panic!("{kind}: {p:?}"));
            assert!(checked.routes[0].acts_for, "{kind}");
            let derived = compile("acc", &checked);
            assert_eq!(derived[0].acts_for, Some(crate::ActsFor::Caller), "{kind}");
            validate(&derived, ApiPrefixes::contract()).unwrap_or_else(|e| panic!("{kind}: {e}"));
        }
        let refused = |route: Value| -> Vec<(&'static str, String)> {
            check(&file(route))
                .expect_err("refused")
                .into_iter()
                .map(|p| (p.constraint, p.pointer))
                .collect()
        };
        assert_eq!(
            refused(json!({"key": "a", "path": "/a", "methods": ["GET"], "auth": "public", "actsFor": "caller"})),
            [("notAllowed", "/routes/0/actsFor".to_owned())]
        );
        assert_eq!(
            refused(json!({
                "key": "a", "path": "/a", "methods": ["GET"], "auth": "required",
                "permission": "ACC__MEMBER", "kind": "ws", "actsFor": "caller"
            })),
            [("notAllowed", "/routes/0/actsFor".to_owned())]
        );
        assert_eq!(
            refused(json!({
                "key": "a", "path": "/a", "methods": ["GET"], "auth": "required",
                "permission": "ACC__MEMBER", "actsFor": "module"
            })),
            [("enum", "/routes/0/actsFor".to_owned())]
        );
        // No route but a module's carries it.
        let plain = compile(
            "acc",
            &check(&file(
                json!({"key": "a", "path": "/a", "methods": ["GET"], "auth": "required", "permission": "ACC__MEMBER"}),
            ))
            .unwrap(),
        );
        assert_eq!(plain[0].acts_for, None);
        let mut core = plain[0].clone();
        core.owner = "core".into();
        core.acts_for = Some(crate::ActsFor::Caller);
        assert!(validate(&[core], ApiPrefixes::contract()).is_err());
    }

    /// Kn-dev spec p5/01 C22: `principal` is `true`, only on a required `http` route that acts for
    /// its caller and is not an OAuth resource; the derived edge route never carries it.
    #[test]
    fn principal_only_on_acting_http_without_oauth_resource() {
        let http = |extra: Value| {
            let mut route = acting(json!({"kind": "http", "path": "/checkout", "permission": "ACC__CHECKOUT"}));
            for (k, v) in extra.as_object().unwrap() {
                if v.is_null() {
                    route.as_object_mut().unwrap().remove(k);
                } else {
                    route[k] = v.clone();
                }
            }
            route
        };
        let checked = check_value(&file(json!([http(json!({"principal": true}))]))).unwrap();
        assert!(checked.routes[0].principal);
        let wire = serde_json::to_value(&compile("acc", &checked)[0]).unwrap();
        assert!(wire.get("principal").is_none(), "{wire}");
        let plain = check_value(&file(json!([http(json!({}))]))).unwrap();
        assert!(!plain.routes[0].principal);

        let at = ["notAllowed /routes/0/principal"];
        // Not acting, an sse route, an OAuth resource, a public route.
        assert_eq!(one(http(json!({"principal": true, "actsFor": null}))), at);
        assert_eq!(one(http(json!({"principal": true, "kind": "sse"}))), at);
        // `API_ACCESS` is every signed-in user's: never with the module's own access (§9 finding 3).
        assert_eq!(one(http(json!({"principal": true, "permission": "API_ACCESS"}))), at);
        assert_eq!(one(http(json!({"principal": true, "oauthResource": true}))), at);
        assert_eq!(
            one(json!({"key": "a", "path": "/a", "methods": ["POST"], "auth": "public", "principal": true})),
            at
        );
        assert_eq!(one(http(json!({"principal": false}))), ["enum /routes/0/principal"]);
    }

    /// A required route listing `names` as its `requestHeaders`.
    fn listing(names: Value) -> Value {
        json!({
            "key": "a", "path": "/a", "methods": ["POST"], "auth": "required",
            "permission": "ACC__MEMBER", "requestHeaders": names
        })
    }

    /// Kn-dev spec p5/14 C4: a name spec p4/06 C14 strips from a public route, one the required
    /// allowlist forwards already, and the conditional and framing headers are refused at their
    /// own pointer; a listed name is kept as declared, and the derived route does not carry it.
    #[test]
    fn request_headers_refuse_denied_names() {
        let checked = check_value(&file(json!([listing(json!(["MCP-Protocol-Version", "X-Custom"]))]))).unwrap();
        assert_eq!(checked.routes[0].request_headers, ["MCP-Protocol-Version", "X-Custom"]);
        let derived = compile("acc", &checked);
        assert_eq!(serde_json::to_value(&derived[0]).unwrap().get("requestHeaders"), None);
        let plain = check_value(&file(json!([
            {"key": "a", "path": "/a", "methods": ["GET"], "auth": "required", "permission": "ACC__MEMBER"}
        ])))
        .unwrap();
        assert!(plain.routes[0].request_headers.is_empty());

        let stripped = PUBLIC_STRIPPED.iter().copied().chain([
            "X-Forwarded-For",
            "Kn-Access-Token",
            "Proxy-Authorization",
            "Sec-WebSocket-Key",
        ]);
        let allowlisted = REQUIRED_FORWARDED.iter().copied();
        let framing = [
            "Origin",
            "Referer",
            "Priority",
            "Range",
            "If-Unmodified-Since",
            "If-None-Match",
            "Accept-Encoding",
            "TE",
            "Expect",
            "Content-Length",
            "ACCEPT",
            "Last-Event-ID",
            "Host",
            "Upgrade",
        ];
        for name in stripped.chain(allowlisted).chain(framing) {
            assert_eq!(
                one(listing(json!(["X-Fine", name]))),
                ["notAllowed /routes/0/requestHeaders/1"],
                "{name}"
            );
        }
        // A public route forwards its caller's headers already: the member itself is refused.
        assert_eq!(
            one(json!({"key": "a", "path": "/a", "methods": ["POST"], "auth": "public", "requestHeaders": ["X-Fine"]})),
            ["notAllowed /routes/0/requestHeaders"]
        );
    }

    /// Kn-dev spec p5/14 C4: 1 to 8 names of the declared shape, distinct in any case.
    #[test]
    fn request_headers_bounds() {
        let names = |n: usize| json!((0..n).map(|i| format!("X-H{i}")).collect::<Vec<_>>());
        assert!(check_value(&file(json!([listing(names(1))]))).is_ok());
        assert_eq!(
            check_value(&file(json!([listing(names(MAX_REQUEST_HEADERS))])))
                .unwrap()
                .routes[0]
                .request_headers
                .len(),
            MAX_REQUEST_HEADERS
        );
        assert_eq!(one(listing(names(0))), ["minItems /routes/0/requestHeaders"]);
        assert_eq!(one(listing(names(9))), ["maxItems /routes/0/requestHeaders"]);
        assert_eq!(
            one(listing(json!(["X-Trace", "x-trace"]))),
            ["uniqueItems /routes/0/requestHeaders"]
        );
        assert_eq!(one(listing(json!("X-Trace"))), ["type /routes/0/requestHeaders"]);
        assert_eq!(one(listing(json!([7]))), ["type /routes/0/requestHeaders/0"]);
        let longest = format!("X{}", "a".repeat(63));
        assert!(check_value(&file(json!([listing(json!([longest]))]))).is_ok());
        for bad in [
            format!("X{}", "a".repeat(64)),
            "1-Leading-Digit".into(),
            "-X".into(),
            "X_Under".into(),
            "X Space".into(),
            String::new(),
        ] {
            assert_eq!(
                one(listing(json!([bad]))),
                ["pattern /routes/0/requestHeaders/0"],
                "{bad}"
            );
        }
    }

    /// Kn-dev spec p5/14 C4: names shaped like a credential are refused, in any case.
    #[test]
    fn credential_name_patterns_refused() {
        for name in [
            "Sec-Fetch-Site",
            "sec-ch-ua",
            "X-CSRF-Token",
            "X-Api-Key",
            "x-api-key",
            "X-Auth",
            "X-Authorization",
            "X-Auth-User",
            "My-Session",
            "X-SESSION-ID",
            "Sessionid",
            "Set-Cookie",
            "X-Cookie-Jar",
            "If-Anything",
        ] {
            assert_eq!(
                one(listing(json!([name]))),
                ["notAllowed /routes/0/requestHeaders/0"],
                "{name}"
            );
        }
        // Near misses are names a protocol may need.
        for name in [
            "MCP-Protocol-Version",
            "X-Keyboard",
            "X-Tokens-Used",
            "Author",
            "X-Trace",
        ] {
            assert!(check_value(&file(json!([listing(json!([name]))]))).is_ok(), "{name}");
        }
    }

    /// kn-dev spec p4/12 C19: where a redirect answer may be declared, and what its hosts are.
    #[test]
    fn redirect_answer_rules() {
        let route = |edit: &dyn Fn(&mut Value)| {
            let mut route = json!({
                "key": "checkout", "path": "/checkout-sessions", "methods": ["POST"],
                "auth": "required", "permission": "ACC__MEMBER",
                "answer": {"kind": "redirect", "hosts": ["checkout.example.com"]}
            });
            edit(&mut route);
            route
        };
        // As declared, it is kept on the checked route, and derives nothing new.
        let checked = check_value(&file(json!([route(&|_| {})]))).unwrap();
        let answer = checked.routes[0].answer.clone().unwrap();
        assert_eq!(answer.hosts(), ["checkout.example.com"]);
        let derived = serde_json::to_value(compile("acc", &checked)).unwrap();
        assert!(derived[0].get("answer").is_none());
        let plain = check_value(&file(json!([
            {"key": "a", "path": "/a", "methods": ["GET"], "auth": "public"}
        ])))
        .unwrap();
        assert_eq!(plain.routes[0].answer, None);

        // Only a required http route whose methods are exactly POST.
        let public = route(&|r| {
            r["auth"] = json!("public");
            r.as_object_mut().unwrap().remove("permission");
        });
        assert_eq!(one(public), ["notAllowed /routes/0/answer"]);
        for methods in [json!(["GET"]), json!(["POST", "PUT"]), json!(["GET", "POST"])] {
            assert_eq!(
                one(route(&|r| r["methods"] = methods.clone())),
                ["notAllowed /routes/0/answer"]
            );
        }
        let sse = route(&|r| {
            r["kind"] = json!("sse");
        });
        assert_eq!(one(sse), ["notAllowed /routes/0/answer"]);

        // The member's own shape.
        for (answer, expected) in [
            (json!("redirect"), "type /routes/0/answer"),
            (json!({"hosts": ["a.example.com"]}), "required /routes/0/answer"),
            (json!({"kind": "redirect"}), "required /routes/0/answer"),
            (
                json!({"kind": "proxy", "hosts": ["a.example.com"]}),
                "enum /routes/0/answer/kind",
            ),
            (
                json!({"kind": "redirect", "hosts": "a.example.com"}),
                "type /routes/0/answer/hosts",
            ),
            (
                json!({"kind": "redirect", "hosts": []}),
                "minItems /routes/0/answer/hosts",
            ),
            (
                json!({"kind": "redirect", "hosts": ["a.example.com", "a.example.com"]}),
                "uniqueItems /routes/0/answer/hosts",
            ),
            (
                json!({"kind": "redirect", "hosts": ["a.example.com"], "status": 303}),
                "additionalProperties /routes/0/answer/status",
            ),
            (
                json!({"kind": "redirect", "hosts": [7]}),
                "type /routes/0/answer/hosts/0",
            ),
        ] {
            assert_eq!(one(route(&|r| r["answer"] = answer.clone())), [expected], "{answer}");
        }
        let nine: Vec<String> = (0..9).map(|n| format!("h{n}.example.com")).collect();
        assert_eq!(
            one(route(&|r| r["answer"]["hosts"] = json!(nine))),
            ["maxItems /routes/0/answer/hosts"]
        );
        let eight: Vec<String> = (0..8).map(|n| format!("h{n}.example.com")).collect();
        assert!(check_value(&file(json!([route(&|r| r["answer"]["hosts"] = json!(eight))]))).is_ok());

        // A host is a lower-case DNS name: no port, wildcard, address literal, scheme or path.
        for host in [
            "checkout.example.com:443",
            "*.example.com",
            "192.0.2.7",
            "[2001:db8::1]",
            "2001:db8::1",
            "Checkout.example.com",
            "localhost",
            "example.com.",
            "https://checkout.example.com",
            "checkout.example.com/pay",
            "-a.example.com",
            "a-.example.com",
            "a..example.com",
            "user@example.com",
            "",
            "example.123",
        ] {
            assert!(!is_answer_host(host), "{host}");
            assert_eq!(
                one(route(&|r| r["answer"]["hosts"] = json!([host]))),
                ["pattern /routes/0/answer/hosts/0"],
                "{host}"
            );
        }
        for host in [
            "checkout.example.com",
            "a.b-c.example.co",
            "xn--bcher-kva.example",
            "1.example.com",
        ] {
            assert!(is_answer_host(host), "{host}");
        }
        assert!(!is_answer_host(&format!("{}.example.com", "a".repeat(64))));
        assert!(!is_answer_host(&format!("{}.com", ["abcdefgh"; 30].join("."))));
    }

    #[test]
    fn the_file_shape_is_closed() {
        let not_json = check(b"nope").unwrap_err();
        assert_eq!(not_json[0].detail, "the file is not JSON");
        assert_eq!(problems(json!([])), ["type "]);
        assert_eq!(problems(json!({"routes": []})), ["required "]);
        assert_eq!(problems(json!({"formatVersion": 1})), ["required "]);
        assert_eq!(
            problems(json!({"formatVersion": 2, "routes": []})),
            ["enum /formatVersion"]
        );
        assert_eq!(
            problems(json!({"formatVersion": 1.0, "routes": []})),
            ["enum /formatVersion"]
        );
        assert_eq!(problems(json!({"formatVersion": 1, "routes": {}})), ["type /routes"]);
        assert_eq!(
            problems(json!({"formatVersion": 1, "routes": [], "owner": "core"})),
            ["additionalProperties /owner"]
        );
        assert!(check_value(&file(json!([]))).unwrap().routes.is_empty());
        let many: Vec<Value> = (0..65)
            .map(|n| json!({"key": format!("k{n}"), "path": format!("/p{n}"), "methods": ["GET"], "auth": "public"}))
            .collect();
        assert_eq!(problems(file(json!(many))), ["maxItems /routes"]);
        // A member the platform derives is refused, whatever it holds.
        for member in [
            "cors",
            "responseHeaders",
            "forwardCredentials",
            "tags",
            "target",
            "tenant",
            "id",
            "owner",
            "base",
        ] {
            let mut route = json!({"key": "a", "path": "/a", "methods": ["GET"], "auth": "public"});
            route[member] = json!("x");
            assert_eq!(one(route), [format!("additionalProperties /routes/0/{member}")]);
        }
        assert_eq!(
            one(json!({"key": "a", "path": "/a", "methods": ["GET"], "auth": "public", "a/b~c": 1})),
            ["additionalProperties /routes/0/a~1b~0c"]
        );
        assert_eq!(one(json!("plans")), ["type /routes/0"]);
        for (route, expected) in [
            (
                json!({"key": "A", "path": "/a", "methods": ["GET"], "auth": "public"}),
                "pattern /routes/0/key",
            ),
            (
                json!({"key": 7, "path": "/a", "methods": ["GET"], "auth": "public"}),
                "type /routes/0/key",
            ),
            (
                json!({"key": "a", "path": "/a", "methods": ["GET", "OPTIONS"], "auth": "public"}),
                "enum /routes/0/methods/1",
            ),
            (
                json!({"key": "a", "path": "/a", "methods": ["get"], "auth": "public"}),
                "enum /routes/0/methods/0",
            ),
            (
                json!({"key": "a", "path": "/a", "methods": [], "auth": "public"}),
                "minItems /routes/0/methods",
            ),
            (
                json!({"key": "a", "path": "/a", "methods": ["GET", "GET"], "auth": "public"}),
                "uniqueItems /routes/0/methods",
            ),
            (
                json!({"key": "a", "path": "/a", "methods": "GET", "auth": "public"}),
                "type /routes/0/methods",
            ),
            (
                json!({"key": "a", "path": "/a", "auth": "public"}),
                "required /routes/0",
            ),
            (
                json!({"key": "a", "path": "/a", "methods": ["GET"], "auth": "optional"}),
                "enum /routes/0/auth",
            ),
            (
                json!({"key": "a", "path": "/a", "methods": ["GET"], "auth": "guest"}),
                "enum /routes/0/auth",
            ),
            (
                json!({"key": "a", "path": "/a", "methods": ["GET"], "auth": "public", "timeoutMs": 120001}),
                "maxValue /routes/0/timeoutMs",
            ),
            (
                json!({"key": "a", "path": "/a", "methods": ["GET"], "auth": "public", "timeoutMs": -1}),
                "minValue /routes/0/timeoutMs",
            ),
            (
                json!({"key": "a", "path": "/a", "methods": ["GET"], "auth": "public", "timeoutMs": 1.5}),
                "type /routes/0/timeoutMs",
            ),
            (
                json!({"key": "a", "path": "/a", "methods": ["GET"], "auth": "public", "maxBodyBytes": 0}),
                "minValue /routes/0/maxBodyBytes",
            ),
            (
                json!({"key": "a", "path": "/a", "methods": ["GET"], "auth": "public", "maxBodyBytes": 4194305}),
                "maxValue /routes/0/maxBodyBytes",
            ),
            (
                json!({"key": "a", "path": "/a", "methods": ["GET"], "auth": "public", "kind": "grpc"}),
                "enum /routes/0/kind",
            ),
        ] {
            assert_eq!(one(route), [expected]);
        }
        let twice = file(json!([
            {"key": "a", "path": "/a", "methods": ["GET"], "auth": "public"},
            {"key": "a", "path": "/b", "methods": ["GET"], "auth": "public"}
        ]));
        assert_eq!(problems(twice), ["unique /routes/1/key"]);
        // Every problem of a file is reported, sorted by pointer.
        let several = file(json!([
            {"key": "a", "path": "/a", "methods": ["GET"], "auth": "public", "kind": "sse"},
            {"key": "B", "path": "b", "methods": ["GET"], "auth": "required"}
        ]));
        assert_eq!(
            problems(several),
            [
                "enum /routes/0/kind",
                "required /routes/1",
                "pattern /routes/1/key",
                "pattern /routes/1/path"
            ]
        );
    }

    #[test]
    fn defaults_are_filled_in() {
        let checked = check(ANNEX_A.as_bytes()).unwrap();
        let plans = &checked.routes[0];
        assert_eq!(
            (plans.kind, plans.timeout_ms, plans.max_body_bytes),
            (Kind::Http, DEFAULT_TIMEOUT_MS, DEFAULT_MAX_BODY_BYTES)
        );
        assert_eq!(plans.permission(), Some("API_ACCESS"));
        assert_eq!(plans.public_path("acc-billing"), "/modules/acc-billing/plans");
        let checkout = &checked.routes[1];
        assert_eq!((checkout.timeout_ms, checkout.max_body_bytes), (15_000, 8_192));
        assert_eq!(checked.routes[5].auth(), Auth::Public);
        assert_eq!(checked.routes[5].permission(), None);
        // The limits themselves are allowed.
        let limits = check_value(&file(json!([
            {"key": "a", "path": "/a", "methods": ["GET"], "auth": "public", "timeoutMs": 120000, "maxBodyBytes": 4194304},
            {"key": "b", "path": "/b", "methods": ["GET"], "auth": "public", "timeoutMs": 1, "maxBodyBytes": 1}
        ])))
        .unwrap();
        assert_eq!(
            (limits.routes[0].timeout_ms, limits.routes[0].max_body_bytes),
            (120_000, 4_194_304)
        );
        assert_eq!((limits.routes[1].timeout_ms, limits.routes[1].max_body_bytes), (1, 1));
    }

    #[test]
    fn public_is_http_only() {
        for kind in ["sse", "ws"] {
            let refused = check_value(&file(json!([
                {"key": "a", "path": "/a", "methods": ["GET"], "auth": "public", "kind": kind}
            ])))
            .unwrap_err();
            assert_eq!(refused.len(), 1, "{kind}");
            assert_eq!(
                (
                    refused[0].constraint,
                    refused[0].pointer.as_str(),
                    refused[0].detail.as_str()
                ),
                ("enum", "/routes/0/kind", "a public route is http")
            );
        }
        let public = check_value(&file(json!([
            {"key": "a", "path": "/a", "methods": ["POST"], "auth": "public", "kind": "http"}
        ])))
        .unwrap();
        assert_eq!(public.routes[0].access, Access::Public);
    }

    #[test]
    fn ws_is_get_and_required() {
        let ws = |methods: Value| json!({"key": "a", "path": "/a", "methods": methods, "auth": "required", "permission": "API_ACCESS", "kind": "ws"});
        let checked = check_value(&file(json!([ws(json!(["GET"]))]))).unwrap();
        assert_eq!(checked.routes[0].kind, Kind::Ws);
        for methods in [json!(["GET", "POST"]), json!(["POST"])] {
            assert_eq!(one(ws(methods)), ["enum /routes/0/methods"]);
        }
        // A public ws route is refused as a public route that is not http: a socket is signed in.
        assert_eq!(
            one(json!({"key": "a", "path": "/a", "methods": ["GET"], "auth": "public", "kind": "ws"})),
            ["enum /routes/0/kind"]
        );
        // An sse route has no HEAD.
        assert_eq!(
            one(
                json!({"key": "a", "path": "/a", "methods": ["GET", "HEAD"], "auth": "required", "permission": "API_ACCESS", "kind": "sse"})
            ),
            ["enum /routes/0/methods/1"]
        );
        // The derived ws route passes the table's own ws rules (spec p2/02 E1).
        validate(&compile("acc-x", &checked), ApiPrefixes::contract()).unwrap();
    }

    #[test]
    fn permission_exactly_when_required() {
        assert_eq!(
            one(json!({"key": "a", "path": "/a", "methods": ["GET"], "auth": "required"})),
            ["required /routes/0"]
        );
        assert_eq!(
            one(json!({"key": "a", "path": "/a", "methods": ["GET"], "auth": "public", "permission": "API_ACCESS"})),
            ["notAllowed /routes/0/permission"]
        );
        assert_eq!(
            one(json!({"key": "a", "path": "/a", "methods": ["GET"], "auth": "public", "permission": null})),
            ["notAllowed /routes/0/permission"]
        );
        assert_eq!(
            one(json!({"key": "a", "path": "/a", "methods": ["GET"], "auth": "required", "permission": "api_access"})),
            ["pattern /routes/0/permission"]
        );
        assert_eq!(
            one(json!({"key": "a", "path": "/a", "methods": ["GET"], "auth": "required", "permission": null})),
            ["type /routes/0/permission"]
        );
        let longest = "A".repeat(100);
        assert!(
            check_value(&file(json!([
                {"key": "a", "path": "/a", "methods": ["GET"], "auth": "required", "permission": longest}
            ])))
            .is_ok()
        );
        assert_eq!(
            one(
                json!({"key": "a", "path": "/a", "methods": ["GET"], "auth": "required", "permission": "A".repeat(101)})
            ),
            ["pattern /routes/0/permission"]
        );
        // API_ACCESS is a permission like any other (D4).
        let open = check_value(&file(json!([
            {"key": "a", "path": "/a", "methods": ["GET"], "auth": "required", "permission": "API_ACCESS"}
        ])))
        .unwrap();
        assert_eq!(
            open.routes[0].access,
            Access::Required {
                permission: "API_ACCESS".into()
            }
        );
    }

    #[test]
    fn ambiguous_routes_are_refused() {
        let route = |key: &str, path: &str, methods: Value| json!({"key": key, "path": path, "methods": methods, "auth": "public"});
        // The same pattern with a method in common.
        let refused = check_value(&file(json!([
            route("a", "/x", json!(["GET", "POST"])),
            route("b", "/x", json!(["POST"]))
        ])))
        .unwrap_err();
        assert_eq!(refused.len(), 1);
        assert_eq!(
            refused[0].to_string(),
            "/routes/1: a request can match this route and /routes/0 (a) alike"
        );
        assert_eq!(refused[0].constraint, "ambiguous");
        // Two patterns of equal specificity that overlap.
        assert_eq!(
            problems(file(json!([
                route("a", "/a/*", json!(["GET"])),
                route("b", "/*/b", json!(["GET"]))
            ]))),
            ["ambiguous /routes/1"]
        );
        // A route that clashes with two earlier ones is reported once.
        assert_eq!(
            problems(file(json!([
                route("a", "/x", json!(["GET"])),
                route("b", "/x", json!(["POST"])),
                route("c", "/x", json!(["GET", "POST"]))
            ]))),
            ["ambiguous /routes/2"]
        );
        // Disjoint methods, or a more specific pattern, are two routes.
        for routes in [
            json!([route("a", "/x", json!(["GET"])), route("b", "/x", json!(["POST"]))]),
            json!([route("a", "/x/**", json!(["GET"])), route("b", "/x/y", json!(["GET"]))]),
            json!([route("a", "/", json!(["GET"])), route("b", "/**", json!(["GET"]))]),
            json!([route("a", "/a/*", json!(["GET"])), route("b", "/a/b", json!(["GET"]))]),
        ] {
            assert!(check_value(&file(routes)).is_ok());
        }
    }

    #[test]
    fn unparseable_patterns_are_refused() {
        for path in [
            "", "x", "/a/", "/a/**/b", "/a%2Fb", "/a b", "/**x", "//", "/a?x=1", "/a#b", "/é",
        ] {
            assert_eq!(
                one(json!({"key": "a", "path": path, "methods": ["GET"], "auth": "public"})),
                ["pattern /routes/0/path"],
                "{path:?}"
            );
        }
        // A dot segment could leave the module's prefix: its own constraint.
        for path in ["/a/../b", "/..", "/./a", "/a/."] {
            assert_eq!(
                one(json!({"key": "a", "path": path, "methods": ["GET"], "auth": "public"})),
                ["path /routes/0/path"],
                "{path:?}"
            );
        }
        let long = format!("/{}", "a".repeat(256));
        assert_eq!(
            one(json!({"key": "a", "path": long, "methods": ["GET"], "auth": "public"})),
            ["maxLength /routes/0/path"]
        );
        let longest = format!("/{}", "a".repeat(255));
        assert!(
            check_value(&file(
                json!([{"key": "a", "path": longest, "methods": ["GET"], "auth": "public"}])
            ))
            .is_ok()
        );
    }

    #[test]
    fn compile_derives_every_field() {
        let checked = check(ANNEX_A.as_bytes()).unwrap();
        let derived = compile("acc-billing", &checked);
        // Sorted by id, as the tenant document lists them.
        let ids: Vec<&str> = derived.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "module.acc-billing.checkout-sessions",
                "module.acc-billing.events",
                "module.acc-billing.invoice-pdf",
                "module.acc-billing.live",
                "module.acc-billing.plans",
                "module.acc-billing.stripe-webhook"
            ]
        );
        assert_eq!(route_id("acc-billing", "plans"), "module.acc-billing.plans");
        // Annex A's derived route, as the contract writes it.
        let webhook: Route = serde_json::from_value(json!({
            "id": "module.acc-billing.stripe-webhook",
            "owner": "module:acc-billing",
            "base": "root",
            "tenant": true,
            "path": "/modules/acc-billing/webhooks/stripe",
            "methods": ["POST"],
            "target": { "service": "kn-core" },
            "auth": "public",
            "kind": "http",
            "timeouts": { "readMs": 35000 },
            "maxBodyBytes": 524288,
            "cors": "edge",
            "responseHeaders": "module"
        }))
        .unwrap();
        assert_eq!(by_id(&derived, "module.acc-billing.stripe-webhook"), &webhook);
        assert_eq!(webhook.permission, None);
        for route in &derived {
            // C12: the target is always core; the edge never has a module upstream.
            assert_eq!(route.target, Target::Service(Service::Core), "{}", route.id);
            assert_eq!(route.owner, "module:acc-billing");
            assert_eq!((route.base, route.tenant), (Base::Root, true));
            assert_eq!(route.cors, Cors::Edge);
            assert_eq!(route.response_headers, "module");
            assert!(!route.forward_credentials);
            assert!(route.tags.is_empty());
            assert!(route.methods.is_some());
            assert!(route.timeouts.connect_ms.is_none() && route.timeouts.write_ms.is_none());
        }
        let checkout = by_id(&derived, "module.acc-billing.checkout-sessions");
        assert_eq!(checkout.path, "/modules/acc-billing/checkout-sessions");
        assert_eq!(checkout.methods.as_deref(), Some(&[Method::Post][..]));
        assert_eq!(checkout.permission.as_deref(), Some("ACC_BILLING__CHECKOUT"));
        assert_eq!(checkout.auth, Auth::Required);
        assert_eq!(checkout.kind, Kind::Http);
        assert_eq!(checkout.max_body_bytes, Some(8_192));
        // The edge's read timeout sits 5 s above the route's deadline; only streams get an idle
        // override, kn-routes' maximum.
        assert_eq!(
            checkout.timeouts,
            Timeouts {
                read_ms: Some(20_000),
                ..Timeouts::default()
            }
        );
        let events = by_id(&derived, "module.acc-billing.events");
        let live = by_id(&derived, "module.acc-billing.live");
        assert_eq!((events.kind, live.kind), (Kind::Sse, Kind::Ws));
        for stream in [events, live] {
            assert_eq!(
                stream.timeouts,
                Timeouts {
                    read_ms: Some(35_000),
                    idle_ms: Some(86_400_000),
                    ..Timeouts::default()
                }
            );
            assert_eq!(stream.max_body_bytes, Some(DEFAULT_MAX_BODY_BYTES));
        }
        assert_eq!(
            by_id(&derived, "module.acc-billing.invoice-pdf").path,
            "/modules/acc-billing/invoices/*/pdf"
        );
        validate(&derived, ApiPrefixes::contract()).unwrap();
        check_set(
            &[InstalledRoutes {
                module_id: "acc-billing",
                routes: &derived,
            }],
            ApiPrefixes::contract(),
        )
        .unwrap();
        check_document(&derived, ApiPrefixes::contract()).unwrap();
        // The derived routes sit below core's one platform row without ambiguity.
        let mut table = derived.clone();
        table.push(
            serde_json::from_value(json!({
                "id": "core.modules.routes", "owner": "core", "base": "root", "tenant": true,
                "path": "/modules/**", "target": {"handler": "module-routes"}, "auth": "public"
            }))
            .unwrap(),
        );
        validate(&table, ApiPrefixes::contract()).unwrap();
        // The wire form round-trips.
        let wire = serde_json::to_value(&derived).unwrap();
        assert_eq!(serde_json::from_value::<Vec<Route>>(wire).unwrap(), derived);
    }

    #[test]
    fn the_root_path_is_the_prefix() {
        let checked = check_value(&file(json!([
            {"key": "root", "path": "/", "methods": ["GET"], "auth": "public"},
            {"key": "rest", "path": "/**", "methods": ["GET"], "auth": "public"}
        ])))
        .unwrap();
        assert_eq!(checked.routes[0].public_path("acc-x"), "/modules/acc-x");
        let derived = compile("acc-x", &checked);
        assert_eq!(by_id(&derived, "module.acc-x.root").path, "/modules/acc-x");
        assert_eq!(by_id(&derived, "module.acc-x.rest").path, "/modules/acc-x/**");
        assert_eq!(prefix("acc-x"), "/modules/acc-x");
        validate(&derived, ApiPrefixes::contract()).unwrap();
        check_document(&derived, ApiPrefixes::contract()).unwrap();
        // The prefix itself matches the root route; anything below it, the rest route.
        assert_eq!(
            find(&derived, &["modules", "acc-x"], Method::Get).unwrap().id,
            "module.acc-x.root"
        );
        assert_eq!(
            find(&derived, &["modules", "acc-x", "a", "b"], Method::Get).unwrap().id,
            "module.acc-x.rest"
        );
        assert!(find(&derived, &["modules", "acc-x"], Method::Post).is_none());
        assert!(find(&derived, &["modules", "acc-y"], Method::Get).is_none());
        assert!(find(&derived, &["modules"], Method::Get).is_none());
        // The most literal segments win, then a pattern without `**`.
        let specific = compile(
            "acc-x",
            &check_value(&file(json!([
                {"key": "any", "path": "/items/*", "methods": ["GET"], "auth": "public"},
                {"key": "new", "path": "/items/new", "methods": ["GET"], "auth": "public"},
                {"key": "rest", "path": "/items/**", "methods": ["GET"], "auth": "public"}
            ])))
            .unwrap(),
        );
        let found = |path: &[&str]| find(&specific, path, Method::Get).map(|r| r.id.as_str());
        assert_eq!(found(&["modules", "acc-x", "items", "new"]), Some("module.acc-x.new"));
        assert_eq!(found(&["modules", "acc-x", "items", "7"]), Some("module.acc-x.any"));
        assert_eq!(
            found(&["modules", "acc-x", "items", "7", "x"]),
            Some("module.acc-x.rest")
        );
        assert_eq!(found(&["modules", "acc-x", "items"]), Some("module.acc-x.rest"));
    }

    #[test]
    fn the_longest_module_id_and_key_validate() {
        let module_id = format!("m{}", "a".repeat(62));
        let key = format!("k{}", "b".repeat(55));
        assert!(is_module_id(&module_id) && !is_module_id(&format!("{module_id}a")));
        let checked = check_value(&file(json!([
            {"key": key, "path": "/x", "methods": ["GET"], "auth": "required", "permission": "API_ACCESS"}
        ])))
        .unwrap();
        let derived = compile(&module_id, &checked);
        assert_eq!(derived[0].id.len(), 127);
        assert_eq!(derived[0].owner.len(), 70);
        assert_eq!(owner_module_id(&derived[0].owner), Some(module_id.as_str()));
        validate(&derived, ApiPrefixes::contract()).unwrap();
        check_document(&derived, ApiPrefixes::contract()).unwrap();
        // One character more in the key is refused by the file's own rule.
        assert_eq!(
            one(json!({"key": format!("{key}b"), "path": "/x", "methods": ["GET"], "auth": "public"})),
            ["pattern /routes/0/key"]
        );
        // One character more in the module id is refused by the set's.
        let too_long = format!("{module_id}a");
        let widened = compile(&too_long, &checked);
        assert!(
            check_set(
                &[InstalledRoutes {
                    module_id: &too_long,
                    routes: &widened
                }],
                ApiPrefixes::contract()
            )
            .is_err()
        );
        assert!(check_document(&widened, ApiPrefixes::contract()).is_err());
    }

    fn derived(module_id: &str, routes: Value) -> Vec<Route> {
        compile(module_id, &check_value(&file(routes)).unwrap())
    }

    fn set_reasons(installs: &[InstalledRoutes<'_>]) -> Vec<String> {
        check_set(installs, ApiPrefixes::contract())
            .expect_err("should be refused")
            .0
            .into_iter()
            .map(|p| format!("{}: {}", p.routes.join(","), p.reason))
            .collect()
    }

    #[test]
    fn check_set_refuses_a_route_outside_its_prefix() {
        let good = derived(
            "acc-a",
            json!([{"key": "x", "path": "/x", "methods": ["GET"], "auth": "public"}]),
        );
        // Another module's prefix, the platform's API, a prefix that only starts alike, the
        // segment itself and a wildcard where the module id belongs.
        for path in [
            "/modules/acc-b/x",
            "/api/x",
            "/modules/acc-ab/x",
            "/modules",
            "/modules/*/x",
            "/modules/**",
            "/**",
        ] {
            let mut routes = good.clone();
            routes[0].path = path.to_owned();
            let reasons = set_reasons(&[InstalledRoutes {
                module_id: "acc-a",
                routes: &routes,
            }]);
            assert!(
                reasons.contains(&"module.acc-a.x: the path is not under /modules/acc-a".to_owned()),
                "{path}: {reasons:?}"
            );
            assert!(check_document(&routes, ApiPrefixes::contract()).is_err(), "{path}");
        }
        // Every other field `compile` fixes is checked too: nothing the edge serves as a
        // module's route can be more than a module may declare.
        type Change = fn(&mut Route);
        let tamper: [(&str, Change); 12] = [
            ("the owner is not module:acc-a", |r| r.owner = "module:acc-b".into()),
            ("the owner is not module:acc-a", |r| r.owner = "core".into()),
            ("the id is not module.acc-a.<key>", |r| r.id = "core.api".into()),
            ("a module route is a tenant route on the root base", |r| {
                r.tenant = false
            }),
            ("a module route is a tenant route on the root base", |r| {
                r.base = Base::Issuer
            }),
            ("a module route targets kn-core", |r| {
                r.target = Target::Service(Service::Identity);
            }),
            ("a module route forwards no credentials", |r| {
                r.forward_credentials = true
            }),
            ("a module route's responseHeaders is module", |r| {
                r.response_headers = "api".into();
            }),
            ("a module route needs cors edge", |r| r.cors = Cors::Upstream),
            ("a module route's auth is required or public", |r| {
                r.auth = Auth::Optional
            }),
            ("a module route lists its methods, without OPTIONS", |r| {
                r.methods = None
            }),
            ("a module route has no tags", |r| r.tags = vec!["admin".into()]),
        ];
        for (reason, change) in tamper {
            let mut routes = good.clone();
            change(&mut routes[0]);
            let reasons = set_reasons(&[InstalledRoutes {
                module_id: "acc-a",
                routes: &routes,
            }]);
            assert!(reasons.iter().any(|r| r.ends_with(reason)), "{reason}: {reasons:?}");
        }
        // The edge's flat form refuses an owner that names no module.
        let mut routes = good.clone();
        routes[0].owner = "core".into();
        let refused = check_document(&routes, ApiPrefixes::contract()).unwrap_err();
        assert_eq!(refused.0[0].reason, "a module route's owner is module:<moduleId>");
        // A required route without its permission would admit every signed-in caller.
        let mut routes = good;
        routes[0].auth = Auth::Required;
        let reasons = set_reasons(&[InstalledRoutes {
            module_id: "acc-a",
            routes: &routes,
        }]);
        assert_eq!(
            reasons,
            ["module.acc-a.x: a required module route names its permission"]
        );
    }

    #[test]
    fn check_set_refuses_two_installs_of_one_module() {
        let first = derived(
            "acc-a",
            json!([{"key": "x", "path": "/x", "methods": ["GET"], "auth": "public"}]),
        );
        let second = derived(
            "acc-a",
            json!([{"key": "y", "path": "/y", "methods": ["GET"], "auth": "public"}]),
        );
        let other = derived(
            "acc-b",
            json!([{"key": "x", "path": "/x", "methods": ["GET"], "auth": "public"}]),
        );
        let install = |module_id, routes| InstalledRoutes { module_id, routes };
        assert_eq!(
            set_reasons(&[install("acc-a", &first), install("acc-a", &second)]),
            ["module.acc-a.y: module acc-a is installed twice"]
        );
        check_set(
            &[install("acc-a", &first), install("acc-b", &other)],
            ApiPrefixes::contract(),
        )
        .unwrap();
        check_set(&[], ApiPrefixes::contract()).unwrap();
        check_document(&[], ApiPrefixes::contract()).unwrap();
        // An install without routes still takes its module id.
        assert_eq!(
            set_reasons(&[install("acc-a", &[]), install("acc-a", &second)]),
            ["module.acc-a.y: module acc-a is installed twice"]
        );
        // The same install listed twice repeats its ids: the table's own rule refuses that too.
        let reasons = set_reasons(&[install("acc-a", &first), install("acc-a", &first)]);
        assert!(
            reasons.contains(&"module.acc-a.x: id is used by 2 routes".to_owned()),
            "{reasons:?}"
        );
    }
}
