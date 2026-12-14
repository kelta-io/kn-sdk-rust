//! The version files and the static checks (kn-dev spec p4/10 C28, C30 → Version).
//!
//! A version is read from its manifest's URL, with every other file fetched from beside it as core
//! does (spec p4/01 C14: each pin's `path` joined to the manifest's URL), or from a directory or
//! file on disk. [`Version::checks`] runs `version.*` with no module running: for a static host
//! (`kn-conformance version`), and as the first step of `run`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use kn_module::pack::{Problem, Source, check_manifest};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::report::{CheckResult, Outcome};

/// The manifest's name in a version directory.
pub const MANIFEST: &str = "kn-module.json";

/// The largest manifest the kit reads (`modules.manifest.max-bytes`' maximum, spec p4/01 C19).
const MAX_MANIFEST_BYTES: usize = 1_048_576;
/// The largest package document (`modules.package.max-bytes`' maximum).
const MAX_PACKAGE_BYTES: usize = 33_554_432;
/// The largest wasm component (`modules.wasm.max-component-bytes`' maximum).
const MAX_COMPONENT_BYTES: usize = 67_108_864;
/// The deadline of one fetch.
const FETCH_DEADLINE: Duration = Duration::from_secs(30);

/// `version.no-ui`'s failure: C1's error, as kn-core answers it (kn-dev spec p4/16 C1).
fn no_ui_detail() -> String {
    format!(
        "INVALID_MANIFEST ({}) at /ui: {}",
        kn_module::pack::UI_CODE_RETIRED,
        kn_module::pack::UI_CODE_RETIRED_DETAIL
    )
}

/// SHA-256, lower-case hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Where the version's manifest is (C27 `--manifest`, C28).
#[derive(Clone, Debug)]
pub enum Location {
    /// The manifest's URL.
    Url(url::Url),
    /// The manifest's file.
    File(PathBuf),
}

impl Location {
    /// `text` as a URL (`http://`, `https://`; one ending with `/` names its `kn-module.json`),
    /// else a path: a directory names its `kn-module.json`.
    ///
    /// # Errors
    /// A URL that does not parse, has a query or a fragment.
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.starts_with("http://") || text.starts_with("https://") {
            let mut url = url::Url::parse(text).map_err(|_| "the manifest URL does not parse".to_owned())?;
            if url.query().is_some() || url.fragment().is_some() {
                return Err("the manifest URL has a query or a fragment (spec p4/01 C14)".to_owned());
            }
            if url.path().ends_with('/') {
                url = url
                    .join(MANIFEST)
                    .map_err(|_| "the manifest URL does not parse".to_owned())?;
            }
            Ok(Self::Url(url))
        } else {
            let path = PathBuf::from(text);
            if path.is_dir() {
                Ok(Self::File(path.join(MANIFEST)))
            } else {
                Ok(Self::File(path))
            }
        }
    }
}

/// Reads a version's files (C27, C28).
#[derive(Clone, Debug)]
pub struct Fetcher {
    location: Location,
    http: reqwest::Client,
}

impl Fetcher {
    /// A fetcher for `location`: no redirect, a 30 s deadline per file.
    ///
    /// # Errors
    /// No HTTP client.
    pub fn new(location: Location) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(FETCH_DEADLINE)
            .build()
            .map_err(|_| "no HTTP client".to_owned())?;
        Ok(Self { location, http })
    }

    /// The manifest's bytes.
    ///
    /// # Errors
    /// The kit's own text: a status, a missing file, a cap.
    pub async fn manifest(&self) -> Result<Bytes, String> {
        match &self.location {
            Location::Url(url) => self.get(url.clone(), MAX_MANIFEST_BYTES).await,
            Location::File(path) => read_file(path, MAX_MANIFEST_BYTES),
        }
    }

    /// The file at the pin `path`, relative to the manifest.
    ///
    /// # Errors
    /// An unsafe path, or [`Fetcher::manifest`]'s.
    pub async fn beside(&self, path: &str, cap: usize) -> Result<Bytes, String> {
        if !safe_relative(path) {
            return Err(format!("the path '{}' is not a safe relative path", printable(path)));
        }
        match &self.location {
            Location::Url(url) => {
                let url = url
                    .join(path)
                    .map_err(|_| "the path does not join the manifest URL".to_owned())?;
                self.get(url, cap).await
            }
            Location::File(manifest) => {
                let dir = manifest.parent().unwrap_or(Path::new("."));
                read_file(&dir.join(path), cap)
            }
        }
    }

    async fn get(&self, url: url::Url, cap: usize) -> Result<Bytes, String> {
        let mut response = self.http.get(url).send().await.map_err(|error| {
            if error.is_timeout() {
                "no answer within 30 s"
            } else {
                "the request failed"
            }
            .to_owned()
        })?;
        let status = response.status();
        if !status.is_success() {
            return Err(format!("answered {}", status.as_u16()));
        }
        let mut body = BytesMut::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| "the answer failed".to_owned())? {
            if body.len() + chunk.len() > cap {
                return Err(format!("over {cap} bytes"));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body.freeze())
    }
}

fn read_file(path: &Path, cap: usize) -> Result<Bytes, String> {
    let bytes = std::fs::read(path).map_err(|_| format!("{} cannot be read", path.display()))?;
    if bytes.len() > cap {
        return Err(format!("over {cap} bytes"));
    }
    Ok(Bytes::from(bytes))
}

/// A relative path of segments `[A-Za-z0-9._-]`, none `.` or `..` (spec p4/01 C5).
fn safe_relative(path: &str) -> bool {
    !path.is_empty()
        && path.split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

fn printable(text: &str) -> String {
    text.chars()
        .take(128)
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .collect()
}

/// An action the version declares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Action {
    /// Its key.
    pub key: String,
    /// `async`.
    pub is_async: bool,
}

/// A subscription the version declares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subscription {
    /// Its key.
    pub key: String,
    /// `eventTypes`.
    pub event_types: Vec<String>,
    /// `collections`.
    pub collections: Vec<String>,
}

/// A provided port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port {
    /// The port.
    pub port: String,
    /// Its version.
    pub version: i64,
    /// Its operations.
    pub ops: Vec<String>,
}

/// A route of the package's `module-routes.json`, read leniently (the strict check is
/// `version.module-routes`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    /// Its key.
    pub key: String,
    /// Its pattern below the module prefix.
    pub path: String,
    /// Its methods.
    pub methods: Vec<String>,
    /// `auth: public`.
    pub public: bool,
    /// `http`, `sse` or `ws`.
    pub kind: kn_routes::Kind,
    /// `actsFor: "caller"` (kn-dev spec p5/01 C1).
    pub acts_for: bool,
    /// `principal: true` (kn-dev spec p5/01 C22): the call also carries the install's principal
    /// token in `Kn-Principal-Token`, bound by `pth`.
    pub principal: bool,
}

impl Route {
    /// The `rest` of a call to this route: its path, each `{param}` segment filled with
    /// `conformance`, then `extra`. The prefix itself (`/`) is empty.
    pub fn rest(&self, extra: &str) -> String {
        let path: Vec<&str> = self
            .path
            .split('/')
            .map(|segment| {
                if segment.starts_with('{') {
                    "conformance"
                } else {
                    segment
                }
            })
            .collect();
        let path = path.join("/");
        let path = if path == "/" { String::new() } else { path };
        format!("{path}{extra}")
    }
}

/// What the version declares: the capabilities the call checks exercise (C30).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Declared {
    /// `actions`.
    pub actions: Vec<Action>,
    /// `jobs`, by key.
    pub jobs: Vec<String>,
    /// `subscriptions`.
    pub subscriptions: Vec<Subscription>,
    /// `provides`.
    pub ports: Vec<Port>,
    /// `module-routes.json`'s routes.
    pub routes: Vec<Route>,
    /// `credentials`: key and type.
    pub credentials: Vec<(String, String)>,
    /// `requires`: the ports the module calls.
    pub requires: Vec<String>,
}

fn list<'a>(value: &'a Value, member: &str) -> &'a [Value] {
    value
        .get(member)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

fn text(value: &Value, member: &str) -> String {
    value.get(member).and_then(Value::as_str).unwrap_or_default().to_owned()
}

fn texts(value: &Value, member: &str) -> Vec<String> {
    list(value, member)
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

/// A version's files as read (C28).
#[derive(Clone, Debug)]
pub struct Version {
    /// The manifest's bytes.
    pub manifest_bytes: Bytes,
    /// The manifest, when it is JSON.
    pub manifest: Option<Value>,
    /// The package document, when the manifest pins one.
    pub package: Option<Result<Bytes, String>>,
    /// The package's files by path, when the document reads.
    pub package_files: BTreeMap<String, String>,
    /// Each `wasmComponents[]` entry and its bytes.
    pub components: Vec<(Value, Result<Bytes, String>)>,
}

/// One static check: its outcome and detail.
type VersionCheck = fn(&Version, bool) -> (Outcome, String);

impl Version {
    /// Reads the version: the manifest, then every file it pins.
    ///
    /// # Errors
    /// The manifest cannot be read.
    pub async fn load(fetcher: &Fetcher) -> Result<Self, String> {
        let manifest_bytes = fetcher
            .manifest()
            .await
            .map_err(|reason| format!("the manifest: {reason}"))?;
        let manifest: Option<Value> = serde_json::from_slice(&manifest_bytes).ok();
        let mut version = Self {
            manifest_bytes,
            manifest: manifest.clone(),
            package: None,
            package_files: BTreeMap::new(),
            components: Vec::new(),
        };
        let Some(manifest) = manifest else {
            return Ok(version);
        };
        if let Some(path) = manifest.pointer("/package/path").and_then(Value::as_str) {
            let package = fetcher.beside(path, MAX_PACKAGE_BYTES).await;
            if let Ok(bytes) = &package
                && let Ok(document) = serde_json::from_slice::<Value>(bytes)
            {
                for file in list(&document, "files") {
                    if let (Some(path), Some(content)) = (
                        file.get("path").and_then(Value::as_str),
                        file.get("content").and_then(Value::as_str),
                    ) {
                        version.package_files.insert(path.to_owned(), content.to_owned());
                    }
                }
            }
            version.package = Some(package);
        }
        for entry in list(&manifest, "wasmComponents") {
            let path = text(entry, "path");
            let bytes = fetcher.beside(&path, MAX_COMPONENT_BYTES).await;
            version.components.push((entry.clone(), bytes));
        }
        Ok(version)
    }

    /// The manifest's `id`, or `unknown`.
    pub fn id(&self) -> String {
        self.manifest
            .as_ref()
            .map(|m| text(m, "id"))
            .filter(|id| kn_jose::call::is_module_id(id))
            .unwrap_or_else(|| "unknown".to_owned())
    }

    /// The manifest's `version`, or `unknown`.
    pub fn version(&self) -> String {
        self.manifest
            .as_ref()
            .map(|m| text(m, "version"))
            .filter(|v| !v.is_empty() && v.len() <= 64)
            .unwrap_or_else(|| "unknown".to_owned())
    }

    /// The manifest's `baseUrl`.
    pub fn base_url(&self) -> Option<String> {
        self.manifest.as_ref()?.get("baseUrl")?.as_str().map(str::to_owned)
    }

    /// The rows of the package files whose `collection` is `collection`.
    pub fn rows(&self, collection: &str) -> Vec<Value> {
        let mut out = Vec::new();
        for content in self.package_files.values() {
            if let Ok(file) = serde_json::from_str::<Value>(content)
                && file.get("collection").and_then(Value::as_str) == Some(collection)
            {
                out.extend(list(&file, "records").iter().cloned());
            }
        }
        out
    }

    /// The manifest's `tier` (`platform` or `tenant`), when it has one.
    pub fn tier(&self) -> Option<String> {
        self.manifest
            .as_ref()
            .and_then(|manifest| manifest.get("tier"))
            .and_then(Value::as_str)
            .map(str::to_owned)
    }

    /// What the version declares.
    pub fn declared(&self) -> Declared {
        let Some(manifest) = &self.manifest else {
            return Declared::default();
        };
        let routes = self
            .package_files
            .get(kn_module::pack::MODULE_ROUTES)
            .and_then(|content| serde_json::from_str::<Value>(content).ok())
            .map(|file| {
                list(&file, "routes")
                    .iter()
                    .map(|route| Route {
                        key: text(route, "key"),
                        path: text(route, "path"),
                        methods: texts(route, "methods"),
                        public: text(route, "auth") == "public",
                        kind: match text(route, "kind").as_str() {
                            "sse" => kn_routes::Kind::Sse,
                            "ws" => kn_routes::Kind::Ws,
                            _ => kn_routes::Kind::Http,
                        },
                        acts_for: text(route, "actsFor") == "caller",
                        principal: route.get("principal").and_then(Value::as_bool) == Some(true),
                    })
                    .collect()
            })
            .unwrap_or_default();
        Declared {
            actions: list(manifest, "actions")
                .iter()
                .map(|action| Action {
                    key: text(action, "key"),
                    is_async: action.get("async").is_some_and(|a| !a.is_null()),
                })
                .collect(),
            jobs: list(manifest, "jobs").iter().map(|job| text(job, "key")).collect(),
            subscriptions: list(manifest, "subscriptions")
                .iter()
                .map(|s| Subscription {
                    key: text(s, "key"),
                    event_types: texts(s, "eventTypes"),
                    collections: texts(s, "collections"),
                })
                .collect(),
            ports: list(manifest, "provides")
                .iter()
                .map(|p| Port {
                    port: text(p, "port"),
                    version: p.get("version").and_then(Value::as_i64).unwrap_or(1),
                    ops: list(p, "operations").iter().map(|op| text(op, "op")).collect(),
                })
                .collect(),
            routes,
            credentials: list(manifest, "credentials")
                .iter()
                .map(|c| (text(c, "key"), text(c, "type")))
                .collect(),
            requires: list(manifest, "requires").iter().map(|r| text(r, "port")).collect(),
        }
    }

    /// The static checks (C30 → Version), in order. `native`: a native module's version (the
    /// distribution's seed rules apply).
    pub fn checks(&self, native: bool) -> Vec<CheckResult> {
        let checks: [(&str, VersionCheck); 8] = [
            ("version.manifest-schema", Self::manifest_schema),
            ("version.digests", Self::digests),
            ("version.package-document", Self::package_document),
            ("version.module-routes", Self::module_routes),
            ("version.settings", Self::settings),
            ("version.tool-rows", Self::tool_rows),
            ("version.no-ui", Self::no_ui),
            ("version.wasm-components", Self::wasm_components),
        ];
        checks
            .iter()
            .map(|(id, check)| {
                let (outcome, detail) = check(self, native);
                CheckResult::new(id, outcome, detail, Vec::new())
            })
            .collect()
    }

    fn manifest_schema(&self, native: bool) -> (Outcome, String) {
        let Some(manifest) = &self.manifest else {
            return (Outcome::Failed, "the manifest is not JSON".to_owned());
        };
        let declares_native = ["actions", "jobs", "subscriptions"]
            .iter()
            .flat_map(|member| list(manifest, member))
            .chain(list(manifest, "provides").iter().flat_map(|p| list(p, "operations")))
            .any(|entry| text(entry, "runtime") == "native");
        let source = if native || declares_native {
            Source::Seed
        } else {
            Source::Registered
        };
        let problems = check_manifest(manifest, source);
        if problems.is_empty() {
            (Outcome::Passed, String::new())
        } else {
            (Outcome::Failed, describe(&problems))
        }
    }

    fn digests(&self, _: bool) -> (Outcome, String) {
        let Some(manifest) = &self.manifest else {
            return (Outcome::Error, "the manifest is not JSON".to_owned());
        };
        let mut problems = Vec::new();
        let mut compare = |what: &str, pin: Option<&str>, bytes: &Option<Result<Bytes, String>>| match (pin, bytes) {
            (Some(pin), Some(Ok(bytes))) => {
                if sha256_hex(bytes) != pin {
                    problems.push(format!("{what}'s sha256 is not the manifest's pin"));
                }
            }
            (Some(_), Some(Err(reason))) => problems.push(format!("{what} cannot be read: {reason}")),
            _ => {}
        };
        compare(
            "the package document",
            manifest.pointer("/package/sha256").and_then(Value::as_str),
            &self.package,
        );
        for (entry, bytes) in &self.components {
            let key = text(entry, "key");
            compare(
                &format!("the wasm component {key}"),
                entry.get("sha256").and_then(Value::as_str),
                &Some(bytes.clone()),
            );
        }
        if self.package.is_none() {
            problems.push("the manifest pins no package document".to_owned());
        }
        if problems.is_empty() {
            (Outcome::Passed, String::new())
        } else {
            (Outcome::Failed, problems.join("; "))
        }
    }

    fn package_document(&self, _: bool) -> (Outcome, String) {
        let bytes = match &self.package {
            None => return (Outcome::Failed, "the manifest pins no package document".to_owned()),
            Some(Err(reason)) => return (Outcome::Error, format!("the package document cannot be read: {reason}")),
            Some(Ok(bytes)) => bytes,
        };
        let Ok(document) = serde_json::from_slice::<Value>(bytes) else {
            return (Outcome::Failed, "the package document is not JSON".to_owned());
        };
        let schema: Value = match serde_json::from_str(kn_module::protocol::schemas::PACKAGE_DOCUMENT_V1) {
            Ok(schema) => schema,
            Err(_) => return (Outcome::Error, "the vendored schema does not read".to_owned()),
        };
        if let Ok(validator) = jsonschema::validator_for(&schema) {
            let problems: Vec<String> = validator
                .iter_errors(&document)
                .take(5)
                .map(|e| format!("fails '{}' at '{}'", e.kind().keyword(), e.instance_path()))
                .collect();
            if !problems.is_empty() {
                return (Outcome::Failed, problems.join("; "));
            }
        }
        if canonical_document(&self.package_files) != **bytes {
            return (
                Outcome::Failed,
                "the package document is not canonical JSON with its files sorted by path".to_owned(),
            );
        }
        (Outcome::Passed, String::new())
    }

    fn module_routes(&self, native: bool) -> (Outcome, String) {
        let Some(content) = self.package_files.get(kn_module::pack::MODULE_ROUTES) else {
            return (Outcome::Skipped, "the package has no module-routes.json".to_owned());
        };
        let mut problems: Vec<String> = match kn_routes::module::check(content.as_bytes()) {
            Ok(_) => Vec::new(),
            Err(found) => found
                .iter()
                .take(10)
                .map(|p| format!("{} at '{}': {}", p.constraint, p.pointer, p.detail))
                .collect(),
        };
        // A native module is called at its native address, so its routes need no base URL
        // (kn-dev spec p5/17 C20; `kn_module::pack` holds the platform tier to the same rule).
        if self.base_url().is_none() && !native {
            problems.push("routes need a base URL".to_owned());
        }
        if problems.is_empty() {
            (Outcome::Passed, String::new())
        } else {
            (Outcome::Failed, problems.join("; "))
        }
    }

    fn settings(&self, _: bool) -> (Outcome, String) {
        let Some(content) = self.package_files.get(kn_module::pack::MODULE_SETTINGS) else {
            return (Outcome::Skipped, "the package has no module-settings.json".to_owned());
        };
        let problems = settings_problems(content);
        if problems.is_empty() {
            (Outcome::Passed, String::new())
        } else {
            (Outcome::Failed, problems.join("; "))
        }
    }

    fn tool_rows(&self, _: bool) -> (Outcome, String) {
        let declared = self.declared();
        if declared.actions.is_empty() && declared.jobs.is_empty() {
            return (Outcome::Skipped, "the version has no action and no job".to_owned());
        }
        let id = self.id();
        let keys =
            |collection: &str| -> Vec<String> { self.rows(collection).iter().map(|row| text(row, "key")).collect() };
        let (tools, jobs) = (keys("flow-tools"), keys("job-types"));
        let mut missing = Vec::new();
        for action in &declared.actions {
            if !tools.contains(&format!("{id}.{}", action.key)) {
                missing.push(format!("flow-tools {id}.{}", action.key));
            }
        }
        for job in &declared.jobs {
            if !jobs.contains(&format!("{id}.{job}")) {
                missing.push(format!("job-types {id}.{job}"));
            }
        }
        if missing.is_empty() {
            (Outcome::Passed, String::new())
        } else {
            (Outcome::Failed, format!("no package row: {}", missing.join(", ")))
        }
    }

    /// `version.no-ui` (kn-dev spec p4/16 C2 (d)): a manifest with a `ui` member fails with
    /// kn-core's one refusal of it (C1). A module's UI is catalog views in its package.
    fn no_ui(&self, _: bool) -> (Outcome, String) {
        let Some(manifest) = &self.manifest else {
            return (Outcome::Error, "the manifest is not JSON".to_owned());
        };
        if manifest.get("ui").is_none() {
            return (Outcome::Passed, String::new());
        }
        (Outcome::Failed, no_ui_detail())
    }

    fn wasm_components(&self, _: bool) -> (Outcome, String) {
        if self.components.is_empty() {
            return (Outcome::Skipped, "the version has no wasm component".to_owned());
        }
        let mut problems = Vec::new();
        for (entry, bytes) in &self.components {
            let key = text(entry, "key");
            let bytes = match bytes {
                Ok(bytes) => bytes,
                Err(reason) => {
                    problems.push(format!("{key}: cannot be read: {reason}"));
                    continue;
                }
            };
            let world = text(entry, "world");
            let kind = if text(entry, "type") == "javascript" {
                crate::wasm::Kind::Javascript
            } else {
                crate::wasm::Kind::Component
            };
            let declared = crate::wasm::Declared {
                world: &world,
                kind,
                caps: crate::wasm::StaticCaps::default(),
            };
            if let Err(refusal) = crate::wasm::check(bytes, &declared) {
                problems.push(format!("{key}: {refusal}"));
            }
        }
        if problems.is_empty() {
            (Outcome::Passed, String::new())
        } else {
            (Outcome::Failed, problems.join("; "))
        }
    }
}

/// A problem list as the kit shows it: code, constraint and pointer, never the instance's value.
fn describe(problems: &[Problem]) -> String {
    problems
        .iter()
        .take(10)
        .map(|p| match &p.constraint {
            Some(constraint) => format!("{} {constraint} at '{}'", p.code, p.pointer),
            None => format!("{} at '{}'", p.code, p.pointer),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// kn-protocol's `packageDocument` of `files`: `{"files":[{"content","path"}…],"formatVersion":1}`
/// sorted by path, RFC 8785 (members by UTF-16 code units; serde_json's string escaping is
/// JSON.stringify's for any Rust string), no whitespace, no final newline.
pub(crate) fn canonical_document(files: &BTreeMap<String, String>) -> Vec<u8> {
    let mut sorted: Vec<(&String, &String)> = files.iter().collect();
    sorted.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
    let mut out = String::from("{\"files\":[");
    for (i, (path, content)) in sorted.into_iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"content\":");
        out.push_str(&serde_json::to_string(content).unwrap_or_default());
        out.push_str(",\"path\":");
        out.push_str(&serde_json::to_string(path).unwrap_or_default());
        out.push('}');
    }
    out.push_str("],\"formatVersion\":1}");
    out.into_bytes()
}

/// `module-settings.json` (spec p4/04 C19): its schema, unique keys, each `default` valid against
/// its `schema` (kn-module's packer runs the same rules, C6).
fn settings_problems(content: &str) -> Vec<String> {
    let Ok(value) = serde_json::from_str::<Value>(content) else {
        return vec!["module-settings.json is not JSON".to_owned()];
    };
    let schema: Value = match serde_json::from_str(kn_module::protocol::schemas::MODULE_SETTINGS_V1) {
        Ok(schema) => schema,
        Err(_) => return vec!["the vendored schema does not read".to_owned()],
    };
    let Ok(validator) = jsonschema::validator_for(&schema) else {
        return vec!["the vendored schema does not compile".to_owned()];
    };
    let mut out: Vec<String> = validator
        .iter_errors(&value)
        .take(5)
        .map(|e| format!("fails '{}' at '{}'", e.kind().keyword(), e.instance_path()))
        .collect();
    if !out.is_empty() {
        return out;
    }
    let mut keys = Vec::new();
    for (i, definition) in list(&value, "settings").iter().enumerate() {
        let key = definition.get("key");
        if keys.contains(&key) {
            out.push(format!(
                "the key at '/settings/{i}/key' repeats an earlier definition's"
            ));
        }
        keys.push(key);
        if let (Some(schema), Some(default)) = (definition.get("schema"), definition.get("default")) {
            match jsonschema::validator_for(schema) {
                Ok(validator) if validator.is_valid(default) => {}
                Ok(_) => out.push(format!(
                    "the default at '/settings/{i}/default' is not valid against its schema"
                )),
                Err(_) => out.push(format!("the schema at '/settings/{i}/schema' does not compile")),
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use serde_json::json;

    use super::*;

    /// kn-dev spec p4/16 C2 (d): `version.no-ui` fails a manifest with a `ui` member with C1's
    /// error and passes one without; `version.manifest-schema` names the same refusal.
    #[test]
    fn no_ui_reports_the_member() {
        let version = |manifest: Value| Version {
            manifest_bytes: Bytes::from(serde_json::to_vec(&manifest).unwrap()),
            manifest: Some(manifest),
            package: None,
            package_files: BTreeMap::new(),
            components: Vec::new(),
        };
        let manifest = json!({"protocolVersion": 2, "id": "acme-x", "version": "1.0.0", "name": "X",
            "tier": "tenant", "baseUrl": "https://x.example.com"});
        assert_eq!(version(manifest.clone()).no_ui(false), (Outcome::Passed, String::new()));
        let mut with_ui = manifest;
        with_ui["ui"] = json!({"manifest": {"path": "ui/ui-manifest.json", "sha256": "0".repeat(64)}});
        let (outcome, detail) = version(with_ui.clone()).no_ui(false);
        assert_eq!(outcome, Outcome::Failed);
        assert_eq!(
            detail,
            "INVALID_MANIFEST (uiCodeRetired) at /ui: A module's UI is catalog views: ship ui-views, \
             ui-routes, ui-slot-assignments and ui-messages in its package, with no UI code."
        );
        let checks = version(with_ui).checks(false);
        let by_id = |id: &str| checks.iter().find(|c| c.id == id).unwrap();
        assert_eq!(by_id("version.no-ui").outcome, Outcome::Failed);
        assert_eq!(by_id("version.manifest-schema").outcome, Outcome::Failed);
        assert!(
            by_id("version.manifest-schema").detail.contains("uiCodeRetired"),
            "{}",
            by_id("version.manifest-schema").detail
        );
    }

    /// The canonical form equals kn-module's packer's bytes for the stub's version.
    #[tokio::test]
    async fn canonical_document_is_the_packers() {
        let packed = kn_module::pack::pack(&kn_module_stub::main_version(), Some("https://stub.example")).unwrap();
        let document: Value = serde_json::from_slice(packed.package_bytes()).unwrap();
        let files: BTreeMap<String, String> = list(&document, "files")
            .iter()
            .map(|f| (text(f, "path"), text(f, "content")))
            .collect();
        assert_eq!(canonical_document(&files), packed.package_bytes());
    }

    #[test]
    fn locations_and_paths() {
        assert!(matches!(
            Location::parse("https://m.example/v1/").unwrap(),
            Location::Url(url) if url.as_str() == "https://m.example/v1/kn-module.json"
        ));
        assert!(Location::parse("https://m.example/kn-module.json?x=1").is_err());
        assert!(safe_relative("ui/assets/a.js") && safe_relative(".well-known/kn-package.json"));
        for bad in ["", "../x", "a//b", "/abs", "a/./b", "a\\b", "a?b"] {
            assert!(!safe_relative(bad), "{bad}");
        }
        let route = Route {
            key: "k".to_owned(),
            path: "/items/{id}".to_owned(),
            methods: vec![],
            public: false,
            kind: kn_routes::Kind::Http,
            acts_for: false,
            principal: false,
        };
        assert_eq!(route.rest("/more"), "/items/conformance/more");
        let root = Route {
            path: "/".to_owned(),
            ..route
        };
        assert_eq!(root.rest(""), "");
    }
}
