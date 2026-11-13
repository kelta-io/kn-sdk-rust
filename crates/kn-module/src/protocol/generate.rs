//! The generator of `generated.rs` (kn-dev spec p4/10 C3): typify, pinned in the workspace, run by
//! the test `protocol::tests::generated_is_fresh` (`KN_UPDATE_PROTOCOL=1` writes the file, which
//! `scripts/vendor-module-protocol.sh` does), never by `build.rs`.
//!
//! typify 0.8 takes one self-contained schema with `#/$defs/<name>` references and no
//! `if`/`then`/`else`. Before it runs, each root schema is bundled:
//!
//! - every `$ref` to another vendored file, or to a deeper pointer than `#/$defs/<name>`, is hoisted
//!   into the root's `$defs` (named after the target, prefixed with its file's name on a clash);
//! - `if`/`then`/`else` are dropped. They only narrow a value the types already hold (a native
//!   job's longer `timeoutMs`); `pack` checks the manifest against the schema itself.
//!
//! After it runs, the tokens are post-processed:
//!
//! - in a lenient root, `#[serde(deny_unknown_fields)]` is dropped from every type the root
//!   reaches, so a member a later platform adds is ignored. The lenient roots are what a module
//!   reads: the five inbound call bodies, and the platform API resources it reads in an answer
//!   document (`module-tasks`, `module-task-heartbeats`, `module-credential-reads`,
//!   `module-events`, `port-calls`). A type only what the module sends reaches stays strict: a
//!   call's answer (`$defs/answer`), a request document (`$defs/create`, `$defs/update`). Shared
//!   types are lenient; `deny_unknown_fields` only acts when deserializing, and the module
//!   serializes what it sends;
//! - `chrono`'s `DateTime<Utc>` becomes `jiff::Timestamp`, the workspace's time type (both
//!   serialize RFC 3339).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};
use syn3 as syn;
use syn3::visit::Visit;

/// One generated module: its name, its schema below `protocol/` and whether its root is something
/// the module reads (lenient).
pub(super) struct Root {
    pub module: &'static str,
    /// The root type's name (the schema's `title` is replaced with it, so derived names are short).
    pub name: &'static str,
    pub schema: &'static str,
    pub lenient: bool,
}

/// The schemas the SDK needs. The others of `protocol/` are vendored for the
/// tests and the conformance kit but not generated: several reference files outside the vendored
/// set (`schemas/vault/`, `schemas/config/`, `schemas/notify/`), and nothing in a module reads them.
pub(super) const ROOTS: &[Root] = &[
    Root {
        module: "manifest",
        name: "Manifest",
        schema: "schemas/module/manifest.v2.schema.json",
        lenient: false,
    },
    Root {
        module: "module_routes",
        name: "ModuleRoutes",
        schema: "schemas/module/module-routes.v1.schema.json",
        lenient: false,
    },
    Root {
        module: "package_document",
        name: "PackageDocument",
        schema: "schemas/module/package-document.v1.schema.json",
        lenient: false,
    },
    Root {
        module: "lifecycle_notice",
        name: "LifecycleNotice",
        schema: "schemas/modules/lifecycle-notice.v1.schema.json",
        lenient: true,
    },
    Root {
        module: "action_call",
        name: "ActionCall",
        schema: "schemas/modules/action-call.v1.schema.json",
        lenient: true,
    },
    Root {
        module: "job_call",
        name: "JobCall",
        schema: "schemas/modules/job-call.v1.schema.json",
        lenient: true,
    },
    Root {
        module: "event_delivery",
        name: "EventDelivery",
        schema: "schemas/modules/event-delivery.v1.schema.json",
        lenient: true,
    },
    Root {
        module: "port_call",
        name: "PortCall",
        schema: "schemas/modules/port-call.v1.schema.json",
        lenient: true,
    },
    Root {
        module: "health",
        name: "Health",
        schema: "schemas/modules/health.v1.schema.json",
        lenient: false,
    },
    Root {
        module: "module_task",
        name: "ModuleTask",
        schema: "schemas/modules/module-task.v1.schema.json",
        lenient: true,
    },
    Root {
        module: "module_task_heartbeat",
        name: "ModuleTaskHeartbeat",
        schema: "schemas/modules/module-task-heartbeat.v1.schema.json",
        lenient: true,
    },
    Root {
        module: "module_credential_read",
        name: "ModuleCredentialRead",
        schema: "schemas/modules/module-credential-read.v1.schema.json",
        lenient: true,
    },
    Root {
        module: "module_event",
        name: "ModuleEvent",
        schema: "schemas/modules/module-event.v1.schema.json",
        lenient: true,
    },
    Root {
        module: "port_calls",
        name: "PortCalls",
        schema: "schemas/modules/port-calls.v1.schema.json",
        lenient: true,
    },
    Root {
        module: "module_settings",
        name: "ModuleSettings",
        schema: "schemas/modules/module-settings.v1.schema.json",
        lenient: false,
    },
    Root {
        module: "conformance_report",
        name: "ConformanceReport",
        schema: "schemas/modules/conformance-report.v1.schema.json",
        lenient: false,
    },
    Root {
        module: "conformance_fixtures",
        name: "ConformanceFixtures",
        schema: "schemas/modules/conformance-fixtures.v1.schema.json",
        lenient: false,
    },
];

/// The vendored contracts' directory.
pub(super) fn protocol_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("protocol")
}

/// `generated.rs` as the vendored schemas make it.
pub(super) fn generate(dir: &Path) -> Result<String, String> {
    let source = std::fs::read_to_string(dir.join("SOURCE")).map_err(|e| format!("SOURCE: {e}"))?;
    let mut out = String::new();
    out.push_str(&format!(
        "//! Generated by `protocol::tests::generated_is_fresh` (typify 0.8.0) from kn-protocol {}.\n\
         //! Do not edit: run `scripts/vendor-module-protocol.sh` (kn-dev spec p4/10 C3).\n\n",
        source.trim()
    ));
    for root in ROOTS {
        let body = generate_root(dir, root)?;
        out.push_str(&format!(
            "/// Types of kn-protocol `{}`.\npub mod {} {{\n",
            root.schema, root.module
        ));
        out.push_str(&body);
        out.push_str("}\n");
    }
    // One pass of prettyplease over the whole file, so the layout is the generator's alone.
    let file: syn::File = syn::parse_str(&out).map_err(|e| format!("generated code does not parse: {e}"))?;
    let text = prettyplease::unparse(&file);
    Ok(text.replace("::chrono::DateTime<::chrono::offset::Utc>", "::jiff::Timestamp"))
}

fn generate_root(dir: &Path, root: &Root) -> Result<String, String> {
    let mut bundler = Bundler::new(dir, root.schema)?;
    let mut schema = bundler.bundle()?;
    if let Some(object) = schema.as_object_mut() {
        object.insert("title".to_owned(), Value::String(root.name.to_owned()));
    }
    let schema: schemars08::schema::RootSchema =
        serde_json::from_value(schema).map_err(|e| format!("{}: not a schema typify reads: {e}", root.schema))?;
    let mut settings = typify::TypeSpaceSettings::default();
    settings.with_struct_builder(false);
    let mut space = typify::TypeSpace::new(&settings);
    let id = space
        .add_root_schema(schema)
        .map_err(|e| format!("{}: {e}", root.schema))?
        .ok_or_else(|| format!("{}: no root type", root.schema))?;
    let root_name = space.get_type(&id).map_err(|e| format!("{}: {e}", root.schema))?.name();
    let mut file: syn::File = syn::parse2(space.to_stream()).map_err(|e| format!("{}: {e}", root.schema))?;
    if root.lenient {
        let reached = reachable(&file, &root_name);
        for item in &mut file.items {
            let (name, attrs) = match item {
                syn::Item::Struct(s) => (s.ident.to_string(), &mut s.attrs),
                syn::Item::Enum(e) => (e.ident.to_string(), &mut e.attrs),
                _ => continue,
            };
            if reached.contains(&name) {
                attrs.retain(|attr| !is_deny_unknown_fields(attr));
            }
        }
    }
    Ok(quote::ToTokens::to_token_stream(&file).to_string())
}

fn is_deny_unknown_fields(attr: &syn::Attribute) -> bool {
    attr.path().is_ident("serde")
        && matches!(&attr.meta, syn::Meta::List(list) if list.tokens.to_string() == "deny_unknown_fields")
}

/// The type names `root` reaches through its fields and variants.
fn reachable(file: &syn::File, root: &str) -> BTreeSet<String> {
    let mut items = BTreeMap::new();
    for item in &file.items {
        match item {
            syn::Item::Struct(s) => {
                items.insert(s.ident.to_string(), item);
            }
            syn::Item::Enum(e) => {
                items.insert(e.ident.to_string(), item);
            }
            syn::Item::Type(t) => {
                items.insert(t.ident.to_string(), item);
            }
            _ => {}
        }
    }
    let mut seen = BTreeSet::new();
    let mut queue = VecDeque::from([root.to_owned()]);
    while let Some(name) = queue.pop_front() {
        if !seen.insert(name.clone()) {
            continue;
        }
        let Some(item) = items.get(&name) else { continue };
        let mut idents = Idents::default();
        idents.visit_item(item);
        queue.extend(idents.0.into_iter().filter(|n| items.contains_key(n)));
    }
    seen
}

#[derive(Default)]
struct Idents(BTreeSet<String>);

impl<'a> Visit<'a> for Idents {
    fn visit_path_segment(&mut self, segment: &'a syn::PathSegment) {
        self.0.insert(segment.ident.to_string());
        syn::visit::visit_path_segment(self, segment);
    }
    fn visit_attribute(&mut self, _: &'a syn::Attribute) {}
}

/// Makes one root schema self-contained (module docs).
struct Bundler {
    dir: PathBuf,
    root: String,
    files: BTreeMap<String, Value>,
    hoisted: BTreeMap<(String, String), String>,
    defs: Map<String, Value>,
    taken: BTreeSet<String>,
}

impl Bundler {
    fn new(dir: &Path, root: &str) -> Result<Self, String> {
        let mut this = Self {
            dir: dir.to_owned(),
            root: root.to_owned(),
            files: BTreeMap::new(),
            hoisted: BTreeMap::new(),
            defs: Map::new(),
            taken: BTreeSet::new(),
        };
        let doc = this.file(root)?.clone();
        if let Some(defs) = doc.get("$defs").and_then(Value::as_object) {
            this.taken.extend(defs.keys().cloned());
        }
        Ok(this)
    }

    fn file(&mut self, path: &str) -> Result<&Value, String> {
        if !self.files.contains_key(path) {
            let text = std::fs::read_to_string(self.dir.join(path)).map_err(|e| format!("{path}: {e}"))?;
            let value: Value = serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
            self.files.insert(path.to_owned(), value);
        }
        Ok(&self.files[path])
    }

    fn bundle(&mut self) -> Result<Value, String> {
        let root = self.root.clone();
        let mut doc = self.file(&root)?.clone();
        self.rewrite(&mut doc, &root)?;
        let defs = std::mem::take(&mut self.defs);
        if !defs.is_empty() {
            let object = doc.as_object_mut().ok_or("the root schema is not an object")?;
            let target = object.entry("$defs").or_insert_with(|| Value::Object(Map::new()));
            let target = target.as_object_mut().ok_or("$defs is not an object")?;
            for (name, schema) in defs {
                target.insert(name, schema);
            }
        }
        Ok(doc)
    }

    fn rewrite(&mut self, value: &mut Value, file: &str) -> Result<(), String> {
        match value {
            Value::Object(object) => {
                object.remove("if");
                object.remove("then");
                object.remove("else");
                if let Some(Value::String(reference)) = object.get("$ref") {
                    let (target, pointer) = resolve(file, reference)?;
                    let direct =
                        target == self.root && pointer.strip_prefix("/$defs/").is_some_and(|name| !name.contains('/'));
                    if !direct {
                        let name = self.hoist(&target, &pointer)?;
                        object.insert("$ref".to_owned(), Value::String(format!("#/$defs/{name}")));
                    }
                }
                for (key, member) in object.iter_mut() {
                    if key != "$ref" {
                        self.rewrite(member, file)?;
                    }
                }
                Ok(())
            }
            Value::Array(items) => items.iter_mut().try_for_each(|item| self.rewrite(item, file)),
            _ => Ok(()),
        }
    }

    fn hoist(&mut self, file: &str, pointer: &str) -> Result<String, String> {
        let key = (file.to_owned(), pointer.to_owned());
        if let Some(name) = self.hoisted.get(&key) {
            return Ok(name.clone());
        }
        let name = self.name_for(file, pointer);
        self.taken.insert(name.clone());
        self.hoisted.insert(key, name.clone());
        let mut schema = self
            .file(file)?
            .pointer(pointer)
            .cloned()
            .ok_or_else(|| format!("{file}#{pointer} does not exist"))?;
        self.rewrite(&mut schema, file)?;
        self.defs.insert(name.clone(), schema);
        Ok(name)
    }

    fn name_for(&self, file: &str, pointer: &str) -> String {
        let segments: Vec<&str> = pointer
            .split('/')
            .filter(|s| !s.is_empty() && !matches!(*s, "$defs" | "properties" | "items"))
            .collect();
        let base = camel(&segments);
        let stem = Path::new(file).file_name().and_then(|n| n.to_str()).unwrap_or(file);
        let stem = stem.trim_end_matches(".json").trim_end_matches(".schema");
        let stem_parts: Vec<&str> = stem.split(['.', '-']).collect();
        let mut candidate = if base.is_empty() {
            camel(&stem_parts)
        } else {
            base.clone()
        };
        if self.taken.contains(&candidate) {
            candidate = camel(&[camel(&stem_parts).as_str(), base.as_str()]);
        }
        let mut n = 2;
        let first = candidate.clone();
        while self.taken.contains(&candidate) {
            candidate = format!("{first}{n}");
            n += 1;
        }
        candidate
    }
}

fn camel(parts: &[&str]) -> String {
    let mut out = String::new();
    for (i, part) in parts.iter().enumerate() {
        for (j, word) in part.split(['-', '.', '_']).filter(|w| !w.is_empty()).enumerate() {
            let mut chars = word.chars();
            if let Some(first) = chars.next() {
                if i == 0 && j == 0 {
                    out.push(first);
                } else {
                    out.extend(first.to_uppercase());
                }
                out.push_str(chars.as_str());
            }
        }
    }
    out
}

/// `reference` in `file` → (the target file below `protocol/`, the JSON pointer).
fn resolve(file: &str, reference: &str) -> Result<(String, String), String> {
    let (path, pointer) = reference.split_once('#').unwrap_or((reference, ""));
    if path.is_empty() {
        return Ok((file.to_owned(), pointer.to_owned()));
    }
    if path.contains("://") {
        return Err(format!("{file}: remote $ref {reference}"));
    }
    let mut segments: Vec<&str> = file.split('/').collect();
    segments.pop();
    for segment in path.split('/') {
        match segment {
            ".." => {
                segments
                    .pop()
                    .ok_or_else(|| format!("{file}: $ref {reference} leaves protocol/"))?;
            }
            "." | "" => {}
            other => segments.push(other),
        }
    }
    Ok((segments.join("/"), pointer.to_owned()))
}
