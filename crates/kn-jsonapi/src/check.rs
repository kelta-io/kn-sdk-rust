//! A validator of whole documents (spec p2/40 → The rule, as checks, 3–8): every rule a document
//! breaks, with the rule's id (the spec's R-number). Services assert `document(&body).is_empty()`
//! in their tests; kn-dev `acceptance/api/support/jsonapi.ts` is the black-box twin.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

/// One broken rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Violation {
    /// The rule (`R5`, `R6`, `R7`, `R9`, `R13`, `R14`).
    pub rule: &'static str,
    /// A JSON Pointer into the document.
    pub at: String,
    /// What is wrong.
    pub message: String,
}

struct Checker {
    found: Vec<Violation>,
}

impl Checker {
    fn add(&mut self, rule: &'static str, at: &str, message: impl Into<String>) {
        self.found.push(Violation {
            rule,
            at: at.to_owned(),
            message: message.into(),
        });
    }
}

const TOP_LEVEL: &[&str] = &["data", "errors", "meta", "links", "included", "jsonapi"];
const RESOURCE: &[&str] = &["type", "id", "attributes", "relationships", "links", "meta"];
const RELATIONSHIP: &[&str] = &["data", "links", "meta"];
const ERROR: &[&str] = &["id", "links", "status", "code", "title", "detail", "source", "meta"];

/// Every violation in `document`, in document order.
pub fn document(document: &Value) -> Vec<Violation> {
    let mut c = Checker { found: Vec::new() };
    let Some(top) = document.as_object() else {
        c.add("R5", "", "a document is an object");
        return c.found;
    };
    for key in top.keys() {
        if !TOP_LEVEL.contains(&key.as_str()) {
            c.add("R5", &format!("/{key}"), format!("'{key}' is not a top-level member"));
        }
    }
    match (top.get("data"), top.get("errors")) {
        (Some(_), Some(_)) => c.add("R5", "", "data and errors together"),
        (None, None) if !top.contains_key("meta") => c.add("R5", "", "none of data, errors, meta"),
        _ => {}
    }
    if top.contains_key("included") && !top.contains_key("data") {
        c.add("R5", "/included", "included without data");
    }
    if top
        .get("jsonapi")
        .and_then(|j| j.get("version"))
        .and_then(Value::as_str)
        != Some(crate::VERSION)
    {
        c.add("R5", "/jsonapi", "jsonapi.version is not 1.1");
    }
    let mut seen = BTreeSet::new();
    let mut linked = BTreeSet::new();
    match top.get("data") {
        Some(Value::Array(items)) => {
            for (i, r) in items.iter().enumerate() {
                resource(&mut c, r, &format!("/data/{i}"), &mut seen, &mut linked);
            }
        }
        Some(Value::Null) | None => {}
        Some(r) => resource(&mut c, r, "/data", &mut seen, &mut linked),
    }
    if let Some(included) = top.get("included") {
        let primary = seen.clone();
        let mut graph = Vec::new();
        for (i, r) in included.as_array().into_iter().flatten().enumerate() {
            let at = format!("/included/{i}");
            let before = seen.len();
            let mut its_links = BTreeSet::new();
            resource(&mut c, r, &at, &mut seen, &mut its_links);
            if seen.len() == before {
                c.add("R14", &at, "a resource appears twice");
            }
            graph.push((key(r), its_links, at));
        }
        // Full linkage: every included resource is reached from the primary data.
        let mut reached: BTreeSet<(String, String)> = linked;
        let mut grew = true;
        while grew {
            grew = false;
            for (k, links, _) in &graph {
                if k.as_ref().is_some_and(|k| reached.contains(k) || primary.contains(k)) {
                    for l in links {
                        grew |= reached.insert(l.clone());
                    }
                }
            }
        }
        for (k, _, at) in &graph {
            if k.as_ref().is_some_and(|k| !reached.contains(k)) {
                c.add("R14", at, "an included resource no one links");
            }
        }
    }
    if let Some(errors) = top.get("errors") {
        match errors.as_array() {
            Some(errors) => {
                for (i, e) in errors.iter().enumerate() {
                    error(&mut c, e, &format!("/errors/{i}"));
                }
            }
            None => c.add("R5", "/errors", "errors is not an array"),
        }
    }
    if let Some(links) = top.get("links") {
        links_object(&mut c, links, "/links");
    }
    c.found
}

fn key(r: &Value) -> Option<(String, String)> {
    Some((r.get("type")?.as_str()?.to_owned(), r.get("id")?.as_str()?.to_owned()))
}

fn resource(
    c: &mut Checker,
    r: &Value,
    at: &str,
    seen: &mut BTreeSet<(String, String)>,
    linked: &mut BTreeSet<(String, String)>,
) {
    let Some(object) = r.as_object() else {
        c.add("R6", at, "a resource is an object");
        return;
    };
    for k in object.keys() {
        if !RESOURCE.contains(&k.as_str()) {
            c.add("R6", &format!("{at}/{k}"), format!("'{k}' is not a resource member"));
        }
    }
    for member in ["type", "id"] {
        if !object
            .get(member)
            .is_some_and(|v| v.as_str().is_some_and(|s| !s.is_empty()))
        {
            c.add(
                "R6",
                &format!("{at}/{member}"),
                format!("a resource has a string {member}"),
            );
        }
    }
    if let Some(k) = key(r) {
        seen.insert(k);
    }
    let attributes = object.get("attributes").and_then(Value::as_object);
    let relationships = object.get("relationships").and_then(Value::as_object);
    for (member, names) in [("attributes", attributes), ("relationships", relationships)] {
        for name in names.into_iter().flat_map(Map::keys) {
            if name == "type" || name == "id" {
                c.add("R6", &format!("{at}/{member}/{name}"), format!("a field named {name}"));
            }
        }
    }
    if let (Some(a), Some(rel)) = (attributes, relationships) {
        for name in a.keys().filter(|n| rel.contains_key(*n)) {
            c.add(
                "R6",
                &format!("{at}/attributes/{name}"),
                format!("'{name}' is an attribute and a relationship"),
            );
        }
    }
    for (name, value) in attributes.into_iter().flatten() {
        if let Err(crate::DocumentError::ReservedMember(p)) =
            crate::document::reserved_members(value, &format!("{at}/attributes/{name}"))
        {
            c.add("R6", &p, "links or relationships inside an attribute value");
        }
    }
    for (name, rel) in relationships.into_iter().flatten() {
        let rat = format!("{at}/relationships/{name}");
        let Some(rel) = rel.as_object() else {
            c.add("R7", &rat, "a relationship is an object");
            continue;
        };
        if !RELATIONSHIP.iter().any(|m| rel.contains_key(*m)) {
            c.add("R7", &rat, "a relationship has data, links or meta");
        }
        for k in rel.keys().filter(|k| !RELATIONSHIP.contains(&k.as_str())) {
            c.add(
                "R7",
                &format!("{rat}/{k}"),
                format!("'{k}' is not a relationship member"),
            );
        }
        let ids: Vec<&Value> = match rel.get("data") {
            Some(Value::Array(items)) => items.iter().collect(),
            Some(Value::Null) | None => Vec::new(),
            Some(one) => vec![one],
        };
        for id in ids {
            match key(id) {
                Some(k)
                    if id
                        .as_object()
                        .is_some_and(|o| o.keys().all(|m| ["type", "id", "meta"].contains(&m.as_str()))) =>
                {
                    linked.insert(k);
                }
                _ => c.add(
                    "R7",
                    &format!("{rat}/data"),
                    "linkage is a resource identifier (type and id)",
                ),
            }
        }
        if let Some(links) = rel.get("links") {
            links_object(c, links, &format!("{rat}/links"));
        }
    }
    match object.get("links") {
        Some(links) => {
            links_object(c, links, &format!("{at}/links"));
            if links.get("self").is_none() {
                c.add("R6", &format!("{at}/links"), "a resource has links.self");
            }
        }
        None => c.add("R6", &format!("{at}/links"), "a resource has links.self"),
    }
}

fn error(c: &mut Checker, e: &Value, at: &str) {
    let Some(object) = e.as_object() else {
        c.add("R13", at, "an error is an object");
        return;
    };
    for k in object.keys().filter(|k| !ERROR.contains(&k.as_str())) {
        c.add("R13", &format!("{at}/{k}"), format!("'{k}' is not an error member"));
    }
    if object.get("status").is_some_and(|s| !s.is_string()) {
        c.add("R13", &format!("{at}/status"), "status is a string");
    }
    if let Some(source) = object.get("source") {
        let kinds = ["pointer", "parameter", "header"]
            .iter()
            .filter(|k| source.get(**k).is_some())
            .count();
        if kinds != 1 || source.as_object().is_some_and(|s| s.len() != 1) {
            c.add(
                "R13",
                &format!("{at}/source"),
                "source has exactly one of pointer, parameter, header",
            );
        }
    }
}

fn links_object(c: &mut Checker, links: &Value, at: &str) {
    let Some(links) = links.as_object() else {
        c.add("R9", at, "links is an object");
        return;
    };
    for (name, link) in links {
        let href = match link {
            Value::Null => continue,
            Value::String(s) => s.as_str(),
            Value::Object(o) => match o.get("href").and_then(Value::as_str) {
                Some(h) => h,
                None => {
                    c.add("R9", &format!("{at}/{name}"), "a link object has href");
                    continue;
                }
            },
            _ => {
                c.add("R9", &format!("{at}/{name}"), "a link is a string, an object or null");
                continue;
            }
        };
        if let Some(problem) = link_problem(href) {
            c.add("R9", &format!("{at}/{name}"), problem);
        }
    }
}

/// Why `href` is not a path-absolute, percent-encoded link with the tenant slug (D8), if it
/// is not.
pub fn link_problem(href: &str) -> Option<String> {
    if !href.starts_with('/') || href.starts_with("//") {
        return Some(format!("'{href}' is not path-absolute"));
    }
    if href.starts_with("/api/") || href == "/api" {
        return Some(format!("'{href}' has no tenant slug"));
    }
    if let Some(c) = href.chars().find(|c| {
        matches!(
            c,
            '[' | ']' | ' ' | '"' | '<' | '>' | '\\' | '^' | '`' | '{' | '|' | '}'
        ) || !c.is_ascii()
            || c.is_ascii_control()
    }) {
        return Some(format!("'{href}' has the unencoded character {c:?}"));
    }
    None
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::json;

    use super::*;

    fn rules(doc: &Value) -> Vec<&'static str> {
        document(doc).into_iter().map(|v| v.rule).collect()
    }

    fn r(kind: &str, id: &str) -> Value {
        json!({"type": kind, "id": id, "links": {"self": format!("/t/api/{kind}/{id}")}})
    }

    /// The spec's checker cases: each fault fails with its rule; conforming documents pass.
    #[test]
    fn faults_and_passes() {
        let v = json!({"version": "1.1"});
        let mut owner = r("gadgets", "1");
        owner["relationships"] = json!({"owner": {"data": {"type": "users", "id": "u"}}});
        let ok = json!({"jsonapi": v, "data": owner.clone(), "included": [r("users", "u")]});
        assert!(rules(&ok).is_empty(), "{:?}", document(&ok));
        let list = json!({"jsonapi": v, "data": [r("g", "1")], "meta": {"page": {}}, "links": {"self": "/t/api/g?page%5Bnumber%5D=1", "prev": null}});
        assert!(rules(&list).is_empty());
        let err = json!({"jsonapi": v, "errors": [{"status": "400", "code": "X", "title": "t", "detail": "d", "source": {"parameter": "foo"}}]});
        assert!(rules(&err).is_empty());

        assert_eq!(rules(&json!({"jsonapi": v, "data": [], "metadata": {}})), ["R5"]);
        assert_eq!(rules(&json!({"jsonapi": v, "data": [], "errors": []})), ["R5"]);
        assert_eq!(rules(&json!({"jsonapi": v, "included": [], "meta": {}})), ["R5"]);
        assert_eq!(rules(&json!({"data": []})), ["R5"]);
        let mut bad = r("g", "1");
        bad["attributes"] = json!({"id": 1});
        assert_eq!(rules(&json!({"jsonapi": v, "data": bad})), ["R6"]);
        let mut both = r("g", "1");
        both["attributes"] = json!({"owner": "u"});
        both["relationships"] = json!({"owner": {"data": null}});
        assert_eq!(rules(&json!({"jsonapi": v, "data": both})), ["R6"]);
        let mut nested = r("g", "1");
        nested["attributes"] = json!({"doc": {"links": {}}});
        assert_eq!(rules(&json!({"jsonapi": v, "data": nested})), ["R6"]);
        assert_eq!(
            rules(&json!({"jsonapi": v, "data": {"id": "1", "links": {"self": "/t/api/g/1"}}})),
            ["R6"]
        );
        let mut empty_rel = r("g", "1");
        empty_rel["relationships"] = json!({"owner": {}});
        assert_eq!(rules(&json!({"jsonapi": v, "data": empty_rel})), ["R7"]);
        let mut untyped = r("g", "1");
        untyped["relationships"] = json!({"owner": {"data": {"id": "u"}}});
        assert_eq!(rules(&json!({"jsonapi": v, "data": untyped})), ["R7"]);
        let e = |o: Value| rules(&json!({"jsonapi": v, "errors": [o]}));
        assert_eq!(e(json!({"status": "400", "extra": 1})), ["R13"]);
        assert_eq!(
            e(json!({"status": "400", "source": {"pointer": "/data", "parameter": "x"}})),
            ["R13"]
        );
        assert_eq!(e(json!({"status": 400})), ["R13"]);
        let mut rel = r("g", "1");
        rel["links"] = json!({"self": "/api/g/1"});
        assert_eq!(rules(&json!({"jsonapi": v, "data": rel})), ["R9"]);
        assert_eq!(
            rules(&json!({"jsonapi": v, "data": [], "links": {"next": "/t/api/g?page[number]=2"}})),
            ["R9"]
        );
        assert_eq!(
            rules(&json!({"jsonapi": v, "data": owner.clone(), "included": [r("users", "u"), r("users", "u")]})),
            ["R14"]
        );
        assert_eq!(
            rules(&json!({"jsonapi": v, "data": owner, "included": [r("users", "u"), r("tags", "x")]})),
            ["R14"]
        );
    }
}
