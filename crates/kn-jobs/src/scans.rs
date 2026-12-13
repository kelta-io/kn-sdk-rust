//! Source scans over kn-jobs' own code (tests only).
#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};

/// The non-test code of every `.rs` file under `src/`, by path relative to it.
fn sources() -> Vec<(String, String)> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs")
                && !["tests.rs", "testing.rs", "scans.rs"].iter().any(|n| path.ends_with(n))
            {
                let text = std::fs::read_to_string(&path).unwrap();
                let code = text.split("#[cfg(test)]").next().unwrap_or_default().to_owned();
                files.push((path.strip_prefix(&root).unwrap().display().to_string(), code));
            }
        }
    }
    files.sort();
    assert!(files.len() > 3, "the scan found kn-jobs' sources");
    files
}

/// Every `NodeBinding::root` label in kn-jobs' non-test sources, with why (kn-dev spec p9/03 R38).
/// Test code's label is `test`.
/// Every `NodeBinding::root` label in kn-jobs' non-test sources, with why (kn-dev spec p9/03 R38).
/// Test code's label is `test`. Kn-dev spec p9/06 R7: none is left; every transaction of a job
/// binds the job's node.
const ROOT_BINDINGS: &[(&str, &str)] = &[];

/// The sources that may bind a node (kn-dev spec p9/06 R7): the worker binds a claimed job's
/// node, and a context names its binding.
const NODE_BINDERS: [&str; 2] = ["context.rs", "worker.rs"];

/// Kn-dev spec p9/03 R38: every root binding's label in kn-jobs is listed with its reason, none
/// is stale, and no source binds a node.
#[test]
fn root_bindings() {
    let needle = ["NodeBinding::", "root(\""].concat();
    let mut found = BTreeSet::new();
    let files = sources();
    for (_, code) in &files {
        for (at, _) in code.match_indices(needle.as_str()) {
            let rest = &code[at + needle.len()..];
            if let Some(end) = rest.find('"') {
                found.insert(rest[..end].to_owned());
            }
        }
    }
    found.remove("test");
    let listed: BTreeMap<&str, &str> = ROOT_BINDINGS.iter().copied().collect();
    let unlisted: Vec<&String> = found.iter().filter(|l| !listed.contains_key(l.as_str())).collect();
    assert!(
        unlisted.is_empty(),
        "list these root bindings with a reason (kn-dev spec p9/03 R38): {unlisted:?}"
    );
    let stale: Vec<&&str> = listed.keys().filter(|l| !found.contains(**l)).collect();
    assert!(
        stale.is_empty(),
        "these listed root bindings no longer exist: {stale:?}"
    );
    // A root binding is only ever a literal label, so the scan sees every one.
    let opaque = ["NodeBinding::", "root("].concat();
    let unlabelled: Vec<&String> = files
        .iter()
        .filter(|(_, code)| code.matches(opaque.as_str()).count() != code.matches(needle.as_str()).count())
        .map(|(path, _)| path)
        .collect();
    assert!(
        unlabelled.is_empty(),
        "a root binding without a literal label: {unlabelled:?}"
    );
    let node = ["NodeBinding::", "node("].concat();
    let binding_nodes: Vec<&String> = files
        .iter()
        .filter(|(path, code)| code.contains(node.as_str()) && !NODE_BINDERS.contains(&path.as_str()))
        .map(|(path, _)| path)
        .collect();
    assert!(
        binding_nodes.is_empty(),
        "only the worker and the context bind a node (kn-dev spec p9/06 R7): {binding_nodes:?}"
    );
}

/// Kn-dev spec p9/06 R2: a `NodeContext` is built only in `context.rs`, by its three
/// constructors (and the worker's read of a stored row through `NodeContext::stored`).
#[test]
fn context_has_three_constructors() {
    let literal = ["NodeContext", " {\n"].concat();
    let outside: Vec<String> = sources()
        .into_iter()
        .filter(|(path, code)| {
            path != "context.rs"
                && code.matches(literal.as_str()).count()
                    != code.matches(["&", literal.as_str()].concat().as_str()).count()
        })
        .map(|(path, _)| path)
        .collect();
    assert!(
        outside.is_empty(),
        "a NodeContext built outside context.rs: {outside:?}"
    );
}
