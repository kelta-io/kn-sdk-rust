//! The tree table (kn-dev spec p9/04 R9): every operation's `x-kn-tree` tag, read from
//! kn-protocol's `generated/tree-operations.json`, and the one matcher kn-edge and kn-core ask
//! whether a credential bound below the tenant's root may call a path. kn-routes holds no table:
//! each binary embeds the generated file through its own link (R10) and parses it at startup.
//!
//! The matcher:
//! - an entry's `{name}` segment matches exactly one non-empty segment that does not start with
//!   `_` (kn-dev spec p9/03 C14), so `/api/{collection}` never matches `/api/_search`;
//! - of the entries that match, the most specific wins: at the first segment where two differ, a
//!   literal beats a parameter;
//! - `HEAD` takes its `GET`'s entry unless the table has an explicit `HEAD` entry for the path,
//!   which wins;
//! - `OPTIONS` has no entry: a preflight carries no credential, so it never reaches a guard.
//!
//! The table refuses to load when two entries of one owner, base, tenancy and method have the
//! same shape (so they would tie on a path), and on an unknown member or scope: a binary never
//! runs on a table it misreads.

use std::cmp::Ordering;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{Base, Method};

/// An operation's scope (`x-kn-tree.scope`, kn-protocol `schemas/tree/tree-tag.v1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scope {
    /// Node-scoped data, limited to the binding's reach by the data plane (kn-dev spec p9/03).
    Reach,
    /// Limited to the caller's own principal and binding.
    #[serde(rename = "self")]
    Own,
    /// Administers nodes, users or assignments strictly below the binding's node.
    SubtreeAdmin,
    /// Only a root binding may call it.
    RootOnly,
    /// Takes no caller credential: the tree does not apply.
    Public,
}

impl Scope {
    /// `true` for the scopes a binding below the root may call: `reach`, `self` and
    /// `subtree-admin`.
    pub fn admits_non_root(self) -> bool {
        matches!(self, Scope::Reach | Scope::Own | Scope::SubtreeAdmin)
    }

    /// The tag's token.
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Reach => "reach",
            Scope::Own => "self",
            Scope::SubtreeAdmin => "subtree-admin",
            Scope::RootOnly => "root-only",
            Scope::Public => "public",
        }
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The prefix of a module's registry owner, `module:<id>`.
pub const MODULE_OWNER_PREFIX: &str = "module:";

/// An operation's `x-kn-tree` tag, as written.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tag {
    /// The scope.
    pub scope: Scope,
    /// The slice that will open a `root-only` operation (`p9/NN`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
    /// Free text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// One entry of `tree-operations.json` (kn-dev spec p9/04 R6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Entry {
    /// The registry owner: `core`, `kn-identity`, `kn-notify`, `kn-edge` or `module:<id>`.
    pub owner: String,
    /// Where the path starts.
    pub base: Base,
    /// Whether the path starts at a tenant slug.
    pub tenant: bool,
    /// The path after the base and the slug, each `{name}` kept: `/api/{collection}/{id}`.
    pub pattern: String,
    /// The method.
    pub method: Method,
    /// The contract's operation id.
    pub operation_id: String,
    /// The contract file, relative to kn-protocol.
    pub file: String,
    /// The tag.
    pub tree: Tag,
}

/// The file's document.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    #[allow(dead_code)]
    description: String,
    operations: Vec<Entry>,
}

/// One segment of an entry's pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Part {
    Literal(String),
    Param,
}

impl Part {
    fn matches(&self, segment: &str) -> bool {
        match self {
            Part::Literal(l) => l == segment,
            Part::Param => !segment.is_empty() && !segment.starts_with('_'),
        }
    }

    fn is_literal(&self) -> bool {
        matches!(self, Part::Literal(_))
    }
}

/// A pattern's segments, `{name}` as a parameter; `/` alone has none.
fn parts(pattern: &str) -> Result<Vec<Part>, String> {
    if pattern == "/" {
        return Ok(Vec::new());
    }
    let Some(body) = pattern.strip_prefix('/') else {
        return Err(format!("pattern {pattern:?} must start with /"));
    };
    body.split('/')
        .map(|s| {
            if s.is_empty() {
                Err(format!("pattern {pattern:?} has an empty segment"))
            } else if let Some(name) = s.strip_prefix('{').and_then(|r| r.strip_suffix('}')) {
                if name.is_empty() || name.contains(['{', '}']) {
                    Err(format!("pattern {pattern:?} has a malformed parameter"))
                } else {
                    Ok(Part::Param)
                }
            } else if s.contains(['{', '}']) {
                Err(format!("pattern {pattern:?} has a malformed parameter"))
            } else {
                Ok(Part::Literal(s.to_owned()))
            }
        })
        .collect()
}

/// Orders two patterns of one length that match the same path: at the first segment where one is
/// a literal and the other a parameter, the literal wins. `Equal` means the same shape.
fn specificity(a: &[Part], b: &[Part]) -> Ordering {
    a.iter()
        .zip(b)
        .map(|(x, y)| x.is_literal().cmp(&y.is_literal()))
        .find(|o| o.is_ne())
        .unwrap_or(Ordering::Equal)
}

/// Why a table did not load.
#[derive(Debug, thiserror::Error)]
pub enum TreeError {
    /// The document is not a table: an unknown member or scope, a missing one, bad JSON.
    #[error("tree-operations.json does not parse: {0}")]
    Parse(#[from] serde_json::Error),
    /// A pattern is malformed.
    #[error("tree-operations.json: {0}")]
    Pattern(String),
    /// Two entries would tie on a path.
    #[error("tree-operations.json: {owner} {method} {a} and {b} have the same shape: one path would match both")]
    Tie {
        /// The owner.
        owner: String,
        /// The method.
        method: Method,
        /// One entry's pattern.
        a: String,
        /// The other's.
        b: String,
    },
}

#[derive(Clone, Debug)]
struct Compiled {
    entry: Entry,
    parts: Vec<Part>,
}

/// The parsed table (kn-dev spec p9/04 R9).
#[derive(Clone, Debug)]
pub struct TreeTable {
    entries: Vec<Compiled>,
}

impl TreeTable {
    /// Parses `tree-operations.json`. Refuses an unknown member or scope, a malformed pattern and
    /// two entries of one owner, base, tenancy and method with the same shape.
    pub fn parse(json: &str) -> Result<Self, TreeError> {
        let document: Document = serde_json::from_str(json)?;
        let mut entries = Vec::with_capacity(document.operations.len());
        for entry in document.operations {
            let parts = parts(&entry.pattern).map_err(TreeError::Pattern)?;
            entries.push(Compiled { entry, parts });
        }
        for (i, a) in entries.iter().enumerate() {
            for b in &entries[i + 1..] {
                let same_key = a.entry.owner == b.entry.owner
                    && a.entry.base == b.entry.base
                    && a.entry.tenant == b.entry.tenant
                    && a.entry.method == b.entry.method;
                // Parameter names are blanked by `parts`: equal parts are the same shape.
                if same_key && a.parts == b.parts {
                    return Err(TreeError::Tie {
                        owner: a.entry.owner.clone(),
                        method: a.entry.method,
                        a: a.entry.pattern.clone(),
                        b: b.entry.pattern.clone(),
                    });
                }
            }
        }
        Ok(Self { entries })
    }

    /// Every entry, in the file's order.
    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().map(|c| &c.entry)
    }

    /// The tag of the one most specific entry of `owner` at `base` that matches `method` and
    /// `rest` (the request's segments after the base and the slug), or `None`. Only tenant
    /// entries are asked: a binding is always a tenant's.
    pub fn scope_of(&self, owner: &str, base: Base, method: Method, rest: &[&str]) -> Option<Scope> {
        self.entry_of(owner, base, method, rest).map(|e| e.tree.scope)
    }

    /// Whether the table holds any entry of `owner`: an in-tree owner (kn-dev spec p9/06 R45).
    pub fn has_owner(&self, owner: &str) -> bool {
        self.entries.iter().any(|c| c.entry.owner == owner)
    }

    /// The scope a gate reads for a request on a matched route (kn-dev spec p9/06 R45): the
    /// table's entry, as [`scope_of`](Self::scope_of); for a module owner (`module:<id>`) with no
    /// entry at all (an out-of-tree module), the route's own `tree` from the registry
    /// (`route_tree`). Only `self` and `public` are taken from the route: `reach` needs its owner
    /// in the table (kn-dev spec p9/04 C3), so a module's own `reach` reads as `root-only`, as
    /// does a route with no `tree`.
    pub fn route_scope(
        &self,
        owner: &str,
        base: Base,
        method: Method,
        rest: &[&str],
        route_tree: Option<Scope>,
    ) -> Option<Scope> {
        if let Some(scope) = self.scope_of(owner, base, method, rest) {
            return Some(scope);
        }
        if !owner.starts_with(MODULE_OWNER_PREFIX) || self.has_owner(owner) {
            return None;
        }
        Some(match route_tree {
            Some(scope @ (Scope::Own | Scope::Public)) => scope,
            _ => Scope::RootOnly,
        })
    }

    /// The entry [`scope_of`](Self::scope_of) answers with.
    pub fn entry_of(&self, owner: &str, base: Base, method: Method, rest: &[&str]) -> Option<&Entry> {
        match method {
            Method::Options => None,
            Method::Head => self
                .best(owner, base, Method::Head, rest)
                .or_else(|| self.best(owner, base, Method::Get, rest)),
            _ => self.best(owner, base, method, rest),
        }
    }

    fn best(&self, owner: &str, base: Base, method: Method, rest: &[&str]) -> Option<&Entry> {
        let mut best: Option<&Compiled> = None;
        for c in &self.entries {
            let e = &c.entry;
            if !e.tenant || e.base != base || e.method != method || e.owner != owner {
                continue;
            }
            if c.parts.len() != rest.len() || !c.parts.iter().zip(rest).all(|(p, s)| p.matches(s)) {
                continue;
            }
            if best.is_none_or(|held| specificity(&c.parts, &held.parts) == Ordering::Greater) {
                best = Some(c);
            }
        }
        best.map(|c| &c.entry)
    }

    /// The entry of exactly `owner`, `method` and the shape of `template` (a tenant root path,
    /// parameter names ignored): kn-core's route test (kn-dev spec p9/04 R16 (a)), never a
    /// request.
    pub fn entry_of_shape(&self, owner: &str, method: Method, template: &str) -> Option<&Entry> {
        let shape = parts(template).ok()?;
        self.entries
            .iter()
            .find(|c| {
                c.entry.tenant
                    && c.entry.base == Base::Root
                    && c.entry.owner == owner
                    && c.entry.method == method
                    && c.parts == shape
            })
            .map(|c| &c.entry)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// The generated table, through the crate's link (kn-dev spec p9/04 R10).
    const GENERATED: &str = include_str!("../tree-operations.json");

    fn table(entries: &[(&str, &str, &str, &str)]) -> Result<TreeTable, TreeError> {
        let operations: Vec<_> = entries
            .iter()
            .enumerate()
            .map(|(i, (owner, method, pattern, scope))| {
                serde_json::json!({
                    "owner": owner, "base": "root", "tenant": true, "pattern": pattern,
                    "method": method, "operationId": format!("op{i}"), "file": "openapi/core/t.yaml",
                    "tree": {"scope": scope}
                })
            })
            .collect();
        TreeTable::parse(&serde_json::json!({"description": "t", "operations": operations}).to_string())
    }

    fn ask(t: &TreeTable, method: Method, path: &str) -> Option<Scope> {
        let rest: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        t.scope_of("core", Base::Root, method, &rest)
    }

    #[test]
    fn parses_the_generated_table() {
        let t = TreeTable::parse(GENERATED).unwrap();
        assert!(t.entries().count() > 250);
        let at = |m, p| ask(&t, m, p);
        assert_eq!(at(Method::Get, "/api/accounts/1"), Some(Scope::Reach));
        assert_eq!(at(Method::Get, "/api/me"), Some(Scope::Own));
        assert_eq!(at(Method::Get, "/api/credentials"), Some(Scope::RootOnly));
        // Kn-dev spec p9/05: search and the socket answer within reach; history stays root-only.
        assert_eq!(at(Method::Get, "/ws/realtime"), Some(Scope::Reach));
        assert_eq!(at(Method::Get, "/api/_search"), Some(Scope::Reach));
        assert_eq!(at(Method::Get, "/api/accounts/_history"), Some(Scope::RootOnly));
        // Kn-dev spec p9/06 R53: kn-files opens below the root.
        let rest = ["modules", "kn-files", "attachments", "a1"];
        assert_eq!(
            t.scope_of("module:kn-files", Base::Root, Method::Get, &rest),
            Some(Scope::Reach)
        );
        assert_eq!(
            t.scope_of("core", Base::Root, Method::Get, &rest),
            None,
            "the owner limits a match"
        );
        assert_eq!(
            t.scope_of("kn-identity", Base::Issuer, Method::Get, &["device-sessions"]),
            Some(Scope::SubtreeAdmin),
            "kn-dev spec p9/07 R32"
        );
        assert_eq!(
            t.scope_of("kn-identity", Base::Issuer, Method::Get, &["app-consents"]),
            Some(Scope::Own)
        );
    }

    #[test]
    fn most_specific_wins() {
        let t = table(&[
            ("core", "GET", "/api/{collection}/{id}", "reach"),
            ("core", "GET", "/api/credentials/{id}", "root-only"),
            ("core", "GET", "/api/{collection}/latest", "self"),
        ])
        .unwrap();
        assert_eq!(ask(&t, Method::Get, "/api/accounts/7"), Some(Scope::Reach));
        assert_eq!(ask(&t, Method::Get, "/api/credentials/7"), Some(Scope::RootOnly));
        assert_eq!(ask(&t, Method::Get, "/api/accounts/latest"), Some(Scope::Own));
        // The first segment where they differ decides: `credentials` beats `{collection}`.
        assert_eq!(ask(&t, Method::Get, "/api/credentials/latest"), Some(Scope::RootOnly));
        assert_eq!(
            ask(&t, Method::Get, "/api/accounts"),
            None,
            "a length mismatch never matches"
        );
        assert_eq!(ask(&t, Method::Post, "/api/accounts/7"), None);
    }

    #[test]
    fn parameter_never_matches_underscore() {
        let t = table(&[("core", "GET", "/api/{collection}", "reach")]).unwrap();
        assert_eq!(ask(&t, Method::Get, "/api/_search"), None);
        assert_eq!(ask(&t, Method::Get, "/api/"), None, "an empty segment");
        assert_eq!(ask(&t, Method::Get, "/api/a_b"), Some(Scope::Reach));
    }

    #[test]
    fn head_takes_get() {
        let t = table(&[("core", "GET", "/api/{collection}", "reach")]).unwrap();
        assert_eq!(ask(&t, Method::Head, "/api/accounts"), Some(Scope::Reach));
    }

    #[test]
    fn explicit_head_wins() {
        let t = table(&[
            ("core", "GET", "/api/page", "self"),
            ("core", "HEAD", "/api/page", "public"),
        ])
        .unwrap();
        assert_eq!(ask(&t, Method::Head, "/api/page"), Some(Scope::Public));
        assert_eq!(ask(&t, Method::Get, "/api/page"), Some(Scope::Own));
    }

    #[test]
    fn options_has_no_entry() {
        let t = table(&[
            ("core", "OPTIONS", "/api/x", "reach"),
            ("core", "GET", "/api/x", "reach"),
        ])
        .unwrap();
        assert_eq!(ask(&t, Method::Options, "/api/x"), None);
    }

    #[test]
    fn a_tie_refuses_the_table() {
        let tie = table(&[
            ("core", "GET", "/api/{collection}", "reach"),
            ("core", "GET", "/api/{name}", "root-only"),
        ]);
        assert!(matches!(tie, Err(TreeError::Tie { .. })), "{tie:?}");
        // Another method, owner or shape is no tie.
        table(&[
            ("core", "GET", "/api/{a}", "reach"),
            ("core", "POST", "/api/{b}", "reach"),
        ])
        .unwrap();
        table(&[
            ("core", "GET", "/api/{a}", "reach"),
            ("kn-notify", "GET", "/api/{b}", "self"),
        ])
        .unwrap();
        table(&[("core", "GET", "/api/{a}", "reach"), ("core", "GET", "/api/x", "self")]).unwrap();
    }

    #[test]
    fn unknown_scope_refuses_the_table() {
        assert!(matches!(
            table(&[("core", "GET", "/api/x", "everyone")]),
            Err(TreeError::Parse(_))
        ));
        let extra = r#"{"description":"t","operations":[{"owner":"core","base":"root","tenant":true,"pattern":"/a","method":"GET","operationId":"a","file":"f","tree":{"scope":"reach","note":"x"}}]}"#;
        assert!(matches!(TreeTable::parse(extra), Err(TreeError::Parse(_))));
        let member = r#"{"description":"t","operations":[{"owner":"core","base":"root","tenant":true,"pattern":"/a","method":"GET","operationId":"a","file":"f","tree":{"scope":"reach"},"x":1}]}"#;
        assert!(matches!(TreeTable::parse(member), Err(TreeError::Parse(_))));
        assert!(matches!(
            table(&[("core", "GET", "/a/{", "reach")]),
            Err(TreeError::Pattern(_))
        ));
    }

    #[test]
    fn shape_lookup_ignores_parameter_names() {
        let t = table(&[
            ("core", "GET", "/api/{collection}/{id}", "reach"),
            ("core", "GET", "/api/credentials", "root-only"),
        ])
        .unwrap();
        assert_eq!(
            t.entry_of_shape("core", Method::Get, "/api/{c}/{x}").unwrap().pattern,
            "/api/{collection}/{id}"
        );
        assert_eq!(
            t.entry_of_shape("core", Method::Get, "/api/credentials")
                .unwrap()
                .tree
                .scope,
            Scope::RootOnly
        );
        assert!(
            t.entry_of_shape("core", Method::Get, "/api/{c}").is_none(),
            "a literal entry never answers a parameter shape"
        );
        assert!(
            t.entry_of_shape("core", Method::Head, "/api/credentials").is_none(),
            "exactly the method"
        );
    }

    #[test]
    fn scope_tokens() {
        for s in [
            Scope::Reach,
            Scope::Own,
            Scope::SubtreeAdmin,
            Scope::RootOnly,
            Scope::Public,
        ] {
            assert_eq!(serde_json::to_value(s).unwrap(), serde_json::json!(s.as_str()));
        }
        assert!(
            Scope::Reach.admits_non_root() && Scope::Own.admits_non_root() && Scope::SubtreeAdmin.admits_non_root()
        );
        assert!(!Scope::RootOnly.admits_non_root() && !Scope::Public.admits_non_root());
    }

    /// Kn-dev spec p9/06 R45: a module owner with no entry takes its route's own `self` or
    /// `public`; its `reach`, `root-only` and a route without `tree` read as `root-only`; an
    /// in-tree owner (any entry) and `core` never read the route.
    #[test]
    fn route_scope_reads_the_route_only_off_the_table() {
        let t = table(&[
            ("module:in-tree", "GET", "/modules/in-tree/x", "reach"),
            ("core", "GET", "/api/x", "reach"),
        ])
        .unwrap();
        let rest = ["modules", "out", "y"];
        let ask = |owner: &str, route: Option<Scope>| t.route_scope(owner, Base::Root, Method::Get, &rest, route);
        assert!(!t.has_owner("module:out") && t.has_owner("module:in-tree"));
        assert_eq!(ask("module:out", Some(Scope::Own)), Some(Scope::Own));
        assert_eq!(ask("module:out", Some(Scope::Public)), Some(Scope::Public));
        for route in [None, Some(Scope::RootOnly), Some(Scope::Reach)] {
            assert_eq!(ask("module:out", route), Some(Scope::RootOnly), "{route:?}");
        }
        // The table decides for an in-tree owner: an unmatched path has no scope at all.
        assert_eq!(ask("module:in-tree", Some(Scope::Own)), None);
        let rest = ["modules", "in-tree", "x"];
        assert_eq!(
            t.route_scope("module:in-tree", Base::Root, Method::Get, &rest, Some(Scope::Own)),
            Some(Scope::Reach)
        );
        assert_eq!(
            t.route_scope("core", Base::Root, Method::Get, &["api", "y"], Some(Scope::Own)),
            None
        );
    }
}
