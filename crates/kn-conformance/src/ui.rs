//! `version.ui` (kn-dev spec p4/10 C30): U1–U10 of spec p4/08 Annex D against the module surface
//! vendored with the kit (`protocol/module-surface.json`, kn-protocol `ui/module-surface.json`,
//! spec p4/08 C12, X3), plus the bundle's own pins (each `files` entry's SRI digest).
//!
//! U10 checks the `modules.ui.*` limits of spec p4/01 C19 at their defaults: a platform with
//! lowered limits applies its own at install.

use std::collections::BTreeMap;

use base64::Engine as _;
use bytes::Bytes;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The vendored module surface (kn-protocol `ui/module-surface.json`).
pub const MODULE_SURFACE: &str = include_str!("../protocol/module-surface.json");
/// The vendored `ui-bundle-manifest.v1` schema.
const BUNDLE_SCHEMA: &str = include_str!("../protocol/ui-bundle-manifest.v1.schema.json");

/// `modules.ui.max-file-bytes`' default (spec p4/01 C19).
pub const MAX_FILE_BYTES: usize = 5_242_880;
/// `modules.ui.max-bytes`' default: every asset plus the manifest.
pub const MAX_BYTES: usize = 20_971_520;
/// `modules.ui.max-files`' default.
pub const MAX_FILES: usize = 500;

/// What `version.ui` reads.
#[derive(Debug)]
pub struct UiInput<'a> {
    /// The manifest's `id`.
    pub module_id: &'a str,
    /// The manifest's `version`.
    pub version: &'a str,
    /// `ui-manifest.json`'s bytes, when the manifest has a `ui`.
    pub bundle: Option<&'a [u8]>,
    /// The bundle's files, by path relative to `ui-manifest.json` (`assets/x.js`).
    pub files: &'a BTreeMap<String, Result<Bytes, String>>,
    /// The package's `components` rows.
    pub components: &'a [Value],
}

/// Every problem, each `U<n> <PROBLEM>: <members>` (Annex D); empty when the bundle passes.
pub fn problems(input: &UiInput<'_>) -> Vec<String> {
    let mut out = Vec::new();
    let Some(bytes) = input.bundle else {
        // U7: a package with `components` and no `ui`.
        for row in input.components {
            out.push(format!("U7 EXPOSE_MISSING: key {}, file ui", text(row, "key")));
        }
        return out;
    };
    let bundle: Value = match serde_json::from_slice(bytes) {
        Ok(value) => value,
        Err(_) => return vec!["the UI bundle manifest is not JSON".to_owned()],
    };
    if let Ok(schema) = serde_json::from_str::<Value>(BUNDLE_SCHEMA)
        && let Ok(validator) = jsonschema::validator_for(&schema)
    {
        for error in validator.iter_errors(&bundle).take(5) {
            out.push(format!(
                "the UI bundle manifest fails '{}' at '{}'",
                error.kind().keyword(),
                error.instance_path()
            ));
        }
    }
    for (member, want) in [("name", input.module_id), ("version", input.version)] {
        if bundle.get(member).and_then(Value::as_str) != Some(want) {
            out.push(format!("the UI bundle's `{member}` is not the module's"));
        }
    }
    let empty = serde_json::Map::new();
    let exposes = bundle.get("exposes").and_then(Value::as_object).unwrap_or(&empty);
    for (key, expose) in exposes {
        let kind = text(expose, "kind");
        if matches!(kind.as_str(), "page" | "chrome") {
            out.push(format!("U1 EXPOSE_KIND: key {key}"));
        }
        if !key.starts_with(&format!("{}.", input.module_id)) || !component_key(key) {
            out.push(format!("U2 EXPOSE_KEY: key {key}"));
        }
    }
    shared(&bundle, &mut out);
    let rows: BTreeMap<String, &Value> = input.components.iter().map(|row| (text(row, "key"), row)).collect();
    for (key, expose) in exposes {
        let Some(row) = rows.get(key) else {
            out.push(format!("U6 DESCRIPTOR_MISSING: key {key}"));
            continue;
        };
        if !placements_fit(row, &text(expose, "kind")) {
            out.push(format!("U8 PLACEMENT: key {key}"));
        }
        if !row.get("codeExport").is_some_and(Value::is_null) || !row.get("bundle").is_none_or(Value::is_null) {
            out.push(format!("U9 DESCRIPTOR_CODE: key {key}"));
        }
    }
    for key in rows.keys() {
        if !exposes.contains_key(key) {
            out.push(format!("U7 EXPOSE_MISSING: key {key}, file records/components.json"));
        }
    }
    // The bundle's pins, and U10 at the default limits.
    let files = bundle.get("files").and_then(Value::as_object).unwrap_or(&empty);
    let mut total = bytes.len();
    for (path, sri) in files {
        match input.files.get(path) {
            Some(Ok(asset)) => {
                let digest = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(asset));
                if sri.as_str() != Some(format!("sha256-{digest}").as_str()) {
                    out.push(format!("the UI file {path} does not have its pinned digest"));
                }
                if asset.len() > MAX_FILE_BYTES {
                    out.push("U10 BUNDLE_BUDGET: limit modules.ui.max-file-bytes".to_owned());
                }
                total = total.saturating_add(asset.len());
            }
            Some(Err(reason)) => out.push(format!("the UI file {path} cannot be read: {reason}")),
            None => out.push(format!("the UI file {path} was not read")),
        }
    }
    if total > MAX_BYTES {
        out.push("U10 BUNDLE_BUDGET: limit modules.ui.max-bytes".to_owned());
    }
    if files.len() + 1 > MAX_FILES {
        out.push("U10 BUNDLE_BUDGET: limit modules.ui.max-files".to_owned());
    }
    out.dedup();
    out
}

fn text(value: &Value, member: &str) -> String {
    value.get(member).and_then(Value::as_str).unwrap_or_default().to_owned()
}

/// The component key grammar: `^[a-z][a-z0-9-]*(\.[a-z0-9-]+)*$`.
fn component_key(key: &str) -> bool {
    let mut segments = key.split('.');
    let first = segments.next().unwrap_or_default();
    let ok = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    first.bytes().next().is_some_and(|b| b.is_ascii_lowercase()) && ok(first) && segments.all(ok)
}

/// U8 (spec p4/08 C14): non-empty, no `route`, `record-action` alone, and matching the kind.
fn placements_fit(row: &Value, kind: &str) -> bool {
    let placements: Vec<&str> = row
        .get("placements")
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if placements.is_empty() || placements.contains(&"route") {
        return false;
    }
    let action = placements.contains(&"record-action");
    if action && placements.len() > 1 {
        return false;
    }
    match kind {
        "block" => placements.iter().any(|p| matches!(*p, "view" | "slot")) && !action,
        "action" => action,
        _ => true,
    }
}

/// U3–U5: every `shared` specifier, name and range against the vendored surface.
fn shared(bundle: &Value, out: &mut Vec<String>) {
    let Ok(surface) = serde_json::from_str::<Value>(MODULE_SURFACE) else {
        out.push("the vendored module surface does not read".to_owned());
        return;
    };
    let Some(shared) = bundle.get("shared").and_then(Value::as_object) else {
        return;
    };
    for (specifier, entry) in shared {
        let Some(offered) = surface.pointer(&format!(
            "/specifiers/{}",
            specifier.replace('~', "~0").replace('/', "~1")
        )) else {
            out.push(format!("U3 SHARED_SPECIFIER: specifier {specifier}"));
            continue;
        };
        let exports: Vec<&str> = offered
            .get("exports")
            .and_then(Value::as_array)
            .map(|items| items.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let missing: Vec<&str> = entry
            .get("imports")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|n| !exports.contains(n))
                    .collect()
            })
            .unwrap_or_default();
        if !missing.is_empty() {
            out.push(format!(
                "U4 SHARED_NAME: specifier {specifier}, names {}",
                missing.join(", ")
            ));
        }
        let version = text(offered, "version");
        let range = text(entry, "range");
        if !satisfies(&range, &version) {
            out.push(format!(
                "U5 SHARED_RANGE: specifier {specifier}, range {range}, surfaceVersion {version}"
            ));
        }
    }
}

fn semver(text: &str) -> Option<(u64, u64, u64)> {
    let mut parts = text.split('.').map(str::parse::<u64>);
    let major = parts.next()?.ok()?;
    let minor = parts.next()?.ok()?;
    let patch = match parts.next() {
        Some(patch) => patch.ok()?,
        None => 0,
    };
    parts.next().is_none().then_some((major, minor, patch))
}

/// Semver caret rules: `^x.y[.z]`, or an exact `x.y.z` (`ui-bundle-manifest.v1`).
fn satisfies(range: &str, version: &str) -> bool {
    let Some(version) = semver(version) else {
        return false;
    };
    match range.strip_prefix('^') {
        Some(caret) => {
            let Some(low) = semver(caret) else {
                return false;
            };
            let high = if low.0 > 0 {
                (low.0 + 1, 0, 0)
            } else if low.1 > 0 {
                (0, low.1 + 1, 0)
            } else {
                (0, 0, low.2 + 1)
            };
            version >= low && version < high
        }
        None => range.split('.').count() == 3 && semver(range) == Some(version),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use serde_json::json;

    use super::*;

    fn sri(bytes: &[u8]) -> String {
        format!(
            "sha256-{}",
            base64::engine::general_purpose::STANDARD.encode(Sha256::digest(bytes))
        )
    }

    fn check(bundle: &Value, components: &[Value]) -> Vec<String> {
        let mut files = BTreeMap::new();
        files.insert("assets/a.js".to_owned(), Ok(Bytes::from_static(b"export const a = 1;")));
        let bytes = serde_json::to_vec(bundle).unwrap();
        problems(&UiInput {
            module_id: "acme",
            version: "1.0.0",
            bundle: Some(&bytes),
            files: &files,
            components,
        })
    }

    fn good() -> (Value, Vec<Value>) {
        let bundle = json!({
            "name": "acme", "version": "1.0.0",
            "shared": {"@kn/sdk": {"range": "^1.0", "imports": ["records"]}},
            "exposes": {"acme.card": {"kind": "block", "file": "assets/a.js", "export": "card", "imports": []}},
            "files": {"assets/a.js": sri(b"export const a = 1;")},
        });
        let rows = vec![json!({"key": "acme.card", "placements": ["view"], "codeExport": null, "bundle": null})];
        (bundle, rows)
    }

    /// U1–U10, one failing input each, and a bundle that passes.
    #[test]
    fn u1_to_u10() {
        let (bundle, rows) = good();
        assert_eq!(check(&bundle, &rows), Vec::<String>::new());
        #[allow(clippy::type_complexity)]
        let cases: Vec<(&str, Box<dyn Fn(&mut Value, &mut Vec<Value>)>)> = vec![
            (
                "U1 ",
                Box::new(|b, _| b["exposes"]["acme.card"]["kind"] = json!("page")),
            ),
            (
                "U2 ",
                Box::new(|b, r| {
                    b["exposes"] = json!({"other.card": b["exposes"]["acme.card"].clone()});
                    r[0]["key"] = json!("other.card");
                }),
            ),
            (
                "U3 ",
                Box::new(|b, _| b["shared"] = json!({"left-pad": {"range": "^1.0", "imports": ["x"]}})),
            ),
            (
                "U4 ",
                Box::new(|b, _| b["shared"]["@kn/sdk"]["imports"] = json!(["nope"])),
            ),
            ("U5 ", Box::new(|b, _| b["shared"]["@kn/sdk"]["range"] = json!("^2.0"))),
            ("U6 ", Box::new(|_, r| r.clear())),
            (
                "U7 ",
                Box::new(|_, r| r.push(json!({"key": "acme.extra", "placements": ["view"], "codeExport": null}))),
            ),
            ("U8 ", Box::new(|_, r| r[0]["placements"] = json!(["route"]))),
            ("U9 ", Box::new(|_, r| r[0]["codeExport"] = json!("Card"))),
        ];
        for (code, change) in cases {
            let (mut bundle, mut rows) = good();
            change(&mut bundle, &mut rows);
            let found = check(&bundle, &rows);
            assert!(found.iter().any(|p| p.starts_with(code)), "{code}: {found:?}");
        }
        // U10: an asset over the file limit.
        let big = vec![b'x'; MAX_FILE_BYTES + 1];
        let (mut bundle, rows) = good();
        bundle["files"]["assets/a.js"] = json!(sri(&big));
        let mut files = BTreeMap::new();
        files.insert("assets/a.js".to_owned(), Ok(Bytes::from(big)));
        let bytes = serde_json::to_vec(&bundle).unwrap();
        let found = problems(&UiInput {
            module_id: "acme",
            version: "1.0.0",
            bundle: Some(&bytes),
            files: &files,
            components: &rows,
        });
        assert!(found.iter().any(|p| p.starts_with("U10 ")), "{found:?}");
        // U7: components and no ui.
        let found = problems(&UiInput {
            module_id: "acme",
            version: "1.0.0",
            bundle: None,
            files: &BTreeMap::new(),
            components: &rows,
        });
        assert!(found.iter().any(|p| p.starts_with("U7 ")), "{found:?}");
        assert!(satisfies("^0.1", "0.1.5") && !satisfies("^0.1", "0.2.0") && satisfies("1.2.3", "1.2.3"));
    }
}
