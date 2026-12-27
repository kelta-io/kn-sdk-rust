//! Version files (kn-dev spec p4/10 C6): the publishable module version built from its sources.
//!
//! A version's sources are `kn-module.src.json` (the manifest without digests), `package/**` (the
//! metadata package) and `wasm/**` (the wasm components and
//! JavaScript bundles of `wasmComponents`, spec p4/11, optional). [`pack`] makes the version files: the
//! package document `kn-package.json` (spec p4/01 C21: every file below `package/` as
//! `{path, content}`, sorted by path in byte order, RFC 8785 canonical JSON with no final newline),
//! and `kn-module.json` with `package.sha256` (the document's SHA-256) filled, each `wasmComponents[].sha256` filled from the `wasm/` file at its `path`, and `baseUrl`
//! set when the service packs at startup. The bytes equal kn-protocol's
//! builder (`scripts/module-packages.mjs`): `kn-module.json` is two-space JSON in the source's
//! member order with a final newline.
//!
//! [`pack`] refuses a version the platform would refuse:
//!
//! - a manifest with a `ui` member, or a `ui/` source directory (kn-dev spec p4/16 C2 (e)): one
//!   `INVALID_MANIFEST` at `/ui`, constraint [`UI_CODE_RETIRED`], detail [`UI_CODE_RETIRED_DETAIL`].
//!   A module's UI is catalog views in its package, with no UI code;
//! - the manifest as [`check_manifest`] checks it for [`Source::Seed`]: `protocolVersion`, then
//!   `manifest.v2.schema.json`, then the cross-references of kn-protocol's
//!   `scripts/module-manifest.mjs` (`unique`, `wasmComponentUnknown`, `calculatorWorld`, `pureAction`, `writesOnStar`,
//!   `baseUrlRequired`, `portNamespace`, `portSelf`, `apiAccessImplied`), then the reserved ids.
//!   The other source rules (`TIER_NOT_ALLOWED`, `RUNTIME_NOT_ALLOWED`, a `kn-` id) depend on who
//!   registers the version, which a packer cannot know: the platform applies them at fetch, and
//!   [`check_manifest`] with [`Source::Fetched`] or [`Source::Registered`] gives an author the
//!   same answer before publishing;
//! - a `module-routes.json` that `kn_routes::module::check` refuses, or one without a `baseUrl`
//!   (spec p4/06 C2) in a version that is not a native one (kn-dev spec p5/17 C20: `platform` tier;
//!   p5/14 C2: `tenant` tier, its routes written per install);
//! - a `module-settings.json` that `module-settings.v1` refuses, with two keys alike, or with a
//!   `default` its `schema` refuses (spec p4/04 C19);
//! - a `wasmComponents[].path` that is not a `wasm/` source, and a `wasm/` source no entry names
//!   or that is not `.wasm` or `.js`.
//!
//! [`Packed::serve`] answers the unauthenticated version files (C7).

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use http::{HeaderValue, StatusCode, header};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The source manifest's name (C6).
pub const SOURCE_MANIFEST: &str = "kn-module.src.json";
/// The packed manifest's name.
pub const MANIFEST: &str = "kn-module.json";
/// The package document's default path, relative to the manifest.
pub const PACKAGE_DOCUMENT: &str = "kn-package.json";
/// The constraint of the one refusal of UI code (kn-dev spec p4/16 C1, C2 (e)).
pub const UI_CODE_RETIRED: &str = "uiCodeRetired";
/// The detail of that refusal, word for word kn-core's (kn-dev spec p4/16 C1).
pub const UI_CODE_RETIRED_DETAIL: &str = "A module's UI is catalog views: ship ui-views, ui-routes, \
     ui-slot-assignments and ui-messages in its package, with no UI code.";
/// The package file of a module's routes (spec p4/06 C1).
pub const MODULE_ROUTES: &str = "module-routes.json";
/// The package file of a module's setting definitions (spec p4/04 C19).
pub const MODULE_SETTINGS: &str = "module-settings.json";

/// A version's sources in memory (C6): `kn-module.src.json`, `package/**` and `wasm/**`, keyed by
/// their path relative to the source directory with `/` separators.
#[derive(Clone, Debug, Default)]
pub struct VersionFiles {
    files: BTreeMap<String, Vec<u8>>,
}

impl VersionFiles {
    /// The sources of the directory `dir`: its `kn-module.src.json` and every regular file below
    /// its `package/` and `wasm/`, and below a `ui/` too, so [`pack`] refuses it (kn-dev spec p4/16
    /// C2 (e)). Anything else in `dir` is not read. A symbolic link is refused.
    ///
    /// # Errors
    /// A file cannot be read, or a path is a link or not UTF-8 (`UNREADABLE`).
    pub fn from_dir(dir: impl AsRef<Path>) -> Result<Self, PackError> {
        let dir = dir.as_ref();
        let mut files = BTreeMap::new();
        let mut problems = Vec::new();
        let source = dir.join(SOURCE_MANIFEST);
        match std::fs::read(&source) {
            Ok(bytes) => {
                files.insert(SOURCE_MANIFEST.to_owned(), bytes);
            }
            Err(e) => problems.push(Problem::file(Code::Unreadable, SOURCE_MANIFEST, e.to_string())),
        }
        for top in ["package", "ui", "wasm"] {
            let root = dir.join(top);
            match std::fs::symlink_metadata(&root) {
                Ok(meta) if meta.is_dir() => walk(&root, top, &mut files, &mut problems),
                Ok(_) => problems.push(Problem::file(Code::Unreadable, top, "not a directory".to_owned())),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => problems.push(Problem::file(Code::Unreadable, top, e.to_string())),
            }
        }
        if problems.is_empty() {
            Ok(Self { files })
        } else {
            Err(PackError { problems })
        }
    }

    /// Sources given as `(relative path, bytes)` pairs, for a binary that embeds its version (with
    /// `include_bytes!` or a build-time list). [`pack`] checks the paths.
    pub fn from_files<I, P, B>(files: I) -> Self
    where
        I: IntoIterator<Item = (P, B)>,
        P: Into<String>,
        B: Into<Vec<u8>>,
    {
        Self {
            files: files
                .into_iter()
                .map(|(path, bytes)| (path.into(), bytes.into()))
                .collect(),
        }
    }

    /// The bytes of one source file.
    pub fn get(&self, path: &str) -> Option<&[u8]> {
        self.files.get(path).map(Vec::as_slice)
    }

    /// Every source path, sorted.
    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.files.keys().map(String::as_str)
    }
}

fn walk(dir: &Path, prefix: &str, files: &mut BTreeMap<String, Vec<u8>>, problems: &mut Vec<Problem>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => return problems.push(Problem::file(Code::Unreadable, prefix, e.to_string())),
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                problems.push(Problem::file(Code::Unreadable, prefix, e.to_string()));
                continue;
            }
        };
        let Ok(name) = entry.file_name().into_string() else {
            problems.push(Problem::file(
                Code::Unreadable,
                prefix,
                "a file name is not UTF-8".to_owned(),
            ));
            continue;
        };
        let path = format!("{prefix}/{name}");
        match entry.file_type() {
            Ok(kind) if kind.is_dir() => walk(&entry.path(), &path, files, problems),
            Ok(kind) if kind.is_file() => match std::fs::read(entry.path()) {
                Ok(bytes) => {
                    files.insert(path, bytes);
                }
                Err(e) => problems.push(Problem::file(Code::Unreadable, &path, e.to_string())),
            },
            Ok(_) => problems.push(Problem::file(Code::Unreadable, &path, "not a regular file".to_owned())),
            Err(e) => problems.push(Problem::file(Code::Unreadable, &path, e.to_string())),
        }
    }
}

/// A packed version (C6): the files a static host or the module's router serves.
#[derive(Clone, Debug, Default)]
pub struct Packed {
    manifest: Value,
    manifest_bytes: Bytes,
    package_path: String,
    package_bytes: Bytes,
    package_files: BTreeMap<String, Bytes>,
    wasm: BTreeMap<String, Bytes>,
    routes: Option<kn_routes::module::ModuleRoutesFile>,
}

impl Packed {
    /// The packed manifest, `kn-module.json`, parsed.
    pub fn manifest(&self) -> &Value {
        &self.manifest
    }

    /// `kn-module.json` as served.
    pub fn manifest_bytes(&self) -> &[u8] {
        &self.manifest_bytes
    }

    /// `kn-package.json` as served: the canonical package document.
    pub fn package_bytes(&self) -> &[u8] {
        &self.package_bytes
    }

    /// The manifest's `package.path`: where the package document is served, relative to the
    /// manifest.
    pub fn package_path(&self) -> &str {
        &self.package_path
    }

    /// The bytes of one package file, by its path below `package/` (`module-routes.json`).
    pub fn package_file(&self, path: &str) -> Option<&[u8]> {
        self.package_files.get(path).map(|b| b.as_ref())
    }

    /// The wasm components and bundles, by their path relative to the manifest (`wasm/x.wasm`,
    /// spec p4/11).
    pub fn wasm_files(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.wasm.iter().map(|(path, bytes)| (path.as_str(), bytes.as_ref()))
    }

    /// The package's `module-routes.json`, checked by `kn_routes::module::check` when the version
    /// was packed (spec p4/06 C1); `None` when the package has none.
    ///
    /// # Errors
    /// Never for a version [`pack`] made: the check ran there.
    pub fn module_routes(&self) -> Result<Option<kn_routes::module::ModuleRoutesFile>, PackError> {
        Ok(self.routes.clone())
    }

    /// The answer to an unauthenticated `GET` (`head` false) or `HEAD` (C7) of a version file:
    /// `/.well-known/kn-module.json` and `/kn-module.json` (the manifest), the package document,
    /// and `/wasm/**`, each also below `/.well-known/` (relative to that manifest URL);
    /// `None` for any other path. `Cache-Control: no-cache`, the type from spec
    /// p4/01 C13's table by extension and `nosniff`, never a type from the bytes.
    pub fn serve(&self, path: &str, head: bool) -> Option<Response> {
        let bytes = match path {
            "/.well-known/kn-module.json" | "/kn-module.json" => &self.manifest_bytes,
            _ => {
                // Pinned paths are relative to the manifest's URL, so a manifest read at
                // `/.well-known/kn-module.json` names them below `/.well-known/`.
                let relative = path.strip_prefix("/.well-known/").or_else(|| path.strip_prefix('/'))?;
                if relative == self.package_path {
                    &self.package_bytes
                } else if relative.starts_with("wasm/") {
                    self.wasm.get(relative)?
                } else {
                    return None;
                }
            }
        };
        let kind = if path.starts_with("/wasm/") || path.starts_with("/.well-known/wasm/") {
            wasm_type(path)?
        } else {
            content_type(path)?
        };
        let length = bytes.len();
        let body = if head { Body::empty() } else { Body::from(bytes.clone()) };
        let mut response = Response::new(body);
        *response.status_mut() = StatusCode::OK;
        let headers = response.headers_mut();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
        Some(response)
    }

    /// Writes the version files below the new directory `out` (the binary `kn-module-pack`): the
    /// manifest, the package document and the wasm files. An existing `out` is refused, never
    /// written into.
    ///
    /// # Errors
    /// `out` exists or a file cannot be written.
    pub fn write_to(&self, out: &Path) -> std::io::Result<()> {
        std::fs::create_dir(out)?;
        let mut files: Vec<(PathBuf, &[u8])> = vec![
            (out.join(MANIFEST), &self.manifest_bytes),
            (out.join(&self.package_path), &self.package_bytes),
        ];
        files.extend(self.wasm.iter().map(|(path, bytes)| (out.join(path), bytes.as_ref())));
        for (path, bytes) in files {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .and_then(|mut file| {
                    use std::io::Write;
                    file.write_all(bytes)?;
                    file.sync_all()
                })?;
        }
        Ok(())
    }
}

/// spec p4/01 C13's closed table, by extension.
fn content_type(path: &str) -> Option<&'static str> {
    let name = path.rsplit('/').next()?;
    let (_, extension) = name.rsplit_once('.')?;
    match extension {
        "json" => Some("application/json"),
        "js" => Some("text/javascript; charset=utf-8"),
        _ => None,
    }
}

/// A `wasm/` file's type: a component (`application/wasm`) or a JavaScript bundle (spec p4/11).
fn wasm_type(path: &str) -> Option<&'static str> {
    let name = path.rsplit('/').next()?;
    let (_, extension) = name.rsplit_once('.')?;
    match extension {
        "wasm" => Some("application/wasm"),
        "js" => Some("text/javascript; charset=utf-8"),
        _ => None,
    }
}

/// What a problem is about (C6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Code {
    /// A source cannot be read.
    Unreadable,
    /// A source path is not `kn-module.src.json`, `package/…` or `wasm/…` with safe segments.
    Path,
    /// A source is not UTF-8 JSON, or an object repeats a member.
    InvalidJson,
    /// A manifest rule, with its `constraint` (kn-core's `INVALID_MANIFEST`).
    InvalidManifest,
    /// A `protocolVersion` other than 2.
    UnsupportedProtocolVersion,
    /// A tier the source may not register.
    TierNotAllowed,
    /// A runtime the source may not register.
    RuntimeNotAllowed,
    /// An id no source, or this source, may use.
    ModuleIdReserved,
    /// A package problem: no file, a file that is not UTF-8.
    InvalidPackage,
    /// `module-routes.json` is refused (spec p4/06 C2's `ROUTES`).
    Routes,
    /// `module-settings.json` is refused.
    Settings,
    /// A `wasm/` source or a `wasmComponents` pin (spec p4/11).
    Wasm,
}

impl Code {
    /// The code as kn-core spells it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unreadable => "UNREADABLE",
            Self::Path => "PATH",
            Self::InvalidJson => "INVALID_JSON",
            Self::InvalidManifest => "INVALID_MANIFEST",
            Self::UnsupportedProtocolVersion => "UNSUPPORTED_PROTOCOL_VERSION",
            Self::TierNotAllowed => "TIER_NOT_ALLOWED",
            Self::RuntimeNotAllowed => "RUNTIME_NOT_ALLOWED",
            Self::ModuleIdReserved => "MODULE_ID_RESERVED",
            Self::InvalidPackage => "INVALID_PACKAGE",
            Self::Routes => "ROUTES",
            Self::Settings => "SETTINGS",
            Self::Wasm => "WASM",
        }
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One reason a version does not pack (C6): kn-core's `{code, constraint?, pointer}`, with the
/// source file the pointer is into.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    /// What failed.
    pub code: Code,
    /// The rule (an `INVALID_MANIFEST`'s, a route or settings check's): a JSON Schema keyword as
    /// kn-protocol's `schemaProblem` names it, or a code check's name.
    pub constraint: Option<String>,
    /// A JSON pointer into `file`; empty for the document itself.
    pub pointer: String,
    /// The source path the problem is about (`kn-module.src.json`, `package/module-routes.json`).
    pub file: String,
    /// What is wrong, for the author. Never a secret: sources hold none.
    pub detail: String,
}

impl Problem {
    fn file(code: Code, file: &str, detail: String) -> Self {
        Self {
            code,
            constraint: None,
            pointer: String::new(),
            file: file.to_owned(),
            detail,
        }
    }

    fn manifest(code: Code, constraint: Option<&str>, pointer: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            code,
            constraint: constraint.map(str::to_owned),
            pointer: pointer.into(),
            file: SOURCE_MANIFEST.to_owned(),
            detail: detail.into(),
        }
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.file, self.code)?;
        if let Some(constraint) = &self.constraint {
            write!(f, " ({constraint})")?;
        }
        if !self.pointer.is_empty() {
            write!(f, " at {}", self.pointer)?;
        }
        if !self.detail.is_empty() {
            write!(f, ": {}", self.detail)?;
        }
        Ok(())
    }
}

/// Why a version does not pack (C6): every problem found.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub struct PackError {
    /// The problems, in the order they were found.
    pub problems: Vec<Problem>,
}

impl fmt::Display for PackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the version does not pack: ")?;
        for (i, problem) in self.problems.iter().enumerate() {
            if i > 0 {
                f.write_str("; ")?;
            }
            write!(f, "{problem}")?;
        }
        Ok(())
    }
}

/// Who registers a version: kn-core's three sources (spec p4/01 C7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The distribution's seed.
    Seed,
    /// The platform operator.
    Registered,
    /// A tenant admin's fetch by URL.
    Fetched,
}

/// Module ids no source may use (spec p4/08 C24).
const RESERVED_IDS: [&str; 5] = ["core", "kn", "label", "shell", "tenant"];

/// Packs `files` (C6). `base_url`, when given, becomes the manifest's `baseUrl`: a service packs
/// at startup with its `ModuleConfig::audience` base, so the manifest it serves names the base it
/// verifies against.
///
/// # Errors
/// Every problem of the module docs' list.
pub fn pack(files: &VersionFiles, base_url: Option<&str>) -> Result<Packed, PackError> {
    let mut problems = Vec::new();
    let mut package: Vec<(String, String)> = Vec::new();
    let mut has_ui = false;
    let mut wasm: BTreeMap<String, Bytes> = BTreeMap::new();
    let mut source = None;
    for (path, bytes) in &files.files {
        if path == SOURCE_MANIFEST {
            source = Some(bytes);
        } else if let Some(rest) = path.strip_prefix("package/").filter(|rest| safe_path(rest)) {
            match String::from_utf8(bytes.clone()) {
                Ok(text) => package.push((rest.to_owned(), text)),
                Err(_) => problems.push(Problem::file(Code::InvalidPackage, path, "not UTF-8 text".to_owned())),
            }
        } else if path.starts_with("ui/") {
            has_ui = true;
        } else if path.strip_prefix("wasm/").is_some_and(safe_path) {
            if wasm_type(path).is_none() {
                problems.push(Problem::file(
                    Code::Wasm,
                    path,
                    "a wasm file is a `.wasm` component or a `.js` bundle (spec p4/11)".to_owned(),
                ));
            }
            wasm.insert(path.clone(), Bytes::from(bytes.clone()));
        } else {
            problems.push(Problem::file(
                Code::Path,
                path,
                "a source is kn-module.src.json, package/… or wasm/…, with segments of [A-Za-z0-9._-] and no `.` or `..`"
                    .to_owned(),
            ));
        }
    }
    let Some(source) = source else {
        problems.push(Problem::file(Code::Unreadable, SOURCE_MANIFEST, "missing".to_owned()));
        return Err(PackError { problems });
    };
    let mut manifest = match json::parse(source) {
        Ok(json::Json::Object(members)) => members,
        Ok(_) => {
            problems.push(Problem::manifest(
                Code::InvalidManifest,
                Some("type"),
                "",
                "not an object",
            ));
            return Err(PackError { problems });
        }
        Err(detail) => {
            problems.push(Problem::file(Code::InvalidJson, SOURCE_MANIFEST, detail));
            return Err(PackError { problems });
        }
    };
    if has_ui {
        problems.push(ui_code_retired("ui"));
    }
    if package.is_empty() {
        problems.push(Problem::file(
            Code::InvalidPackage,
            "package",
            "the package has no file".to_owned(),
        ));
    }

    // kn-protocol's `packageDocument`: sorted by path in byte order, canonical, no final newline.
    package.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let document = json::Json::Object(vec![
        ("formatVersion".to_owned(), json::Json::Number(1.into())),
        (
            "files".to_owned(),
            json::Json::Array(
                package
                    .iter()
                    .map(|(path, content)| {
                        json::Json::Object(vec![
                            ("path".to_owned(), json::Json::String(path.clone())),
                            ("content".to_owned(), json::Json::String(content.clone())),
                        ])
                    })
                    .collect(),
            ),
        ),
    ]);
    let package_bytes = Bytes::from(json::canonical(&document));

    // Fill the pins and the base.
    let package_path = pinned_path(&manifest, "package", PACKAGE_DOCUMENT);
    json::set(
        &mut manifest,
        "package",
        json::Json::Object(vec![
            ("path".to_owned(), json::Json::String(package_path.clone())),
            ("sha256".to_owned(), json::Json::String(sha256_hex(&package_bytes))),
        ]),
    );
    problems.extend(pin_wasm(&mut manifest, &wasm));
    if let Some(base) = base_url {
        json::set(&mut manifest, "baseUrl", json::Json::String(base.to_owned()));
    }
    let manifest = json::Json::Object(manifest);
    let manifest_bytes = Bytes::from(json::pretty(&manifest) + "\n");
    let value = manifest.to_value();

    // Packing cannot know where the version goes: `quotas` is the registration's rule alone.
    problems.extend(
        check_manifest(&value, Source::Seed)
            .into_iter()
            .filter(|p| p.constraint.as_deref() != Some(QUOTAS_NEED_REGISTRY)),
    );

    let package_files: BTreeMap<String, Bytes> = package
        .into_iter()
        .map(|(path, content)| (path, Bytes::from(content.into_bytes())))
        .collect();
    let mut routes = None;
    if let Some(bytes) = package_files.get(MODULE_ROUTES) {
        let file = format!("package/{MODULE_ROUTES}");
        match kn_routes::module::check(bytes) {
            Ok(checked) => routes = Some(checked),
            Err(found) => problems.extend(found.into_iter().map(|p| Problem {
                code: Code::Routes,
                constraint: Some(p.constraint.to_owned()),
                pointer: p.pointer,
                file: file.clone(),
                detail: p.detail,
            })),
        }
        if value.get("baseUrl").is_none() && !native_only(&value) {
            problems.push(Problem {
                code: Code::Routes,
                constraint: None,
                pointer: String::new(),
                file,
                detail: "Routes need a base URL".to_owned(),
            });
        }
    }
    if let Some(bytes) = package_files.get(MODULE_SETTINGS) {
        problems.extend(check_settings(bytes));
    }

    if !problems.is_empty() {
        return Err(PackError { problems });
    }
    Ok(Packed {
        manifest: value,
        manifest_bytes,
        package_path,
        package_bytes,
        package_files,
        wasm,
        routes,
    })
}

/// Fills each `wasmComponents[].sha256` from the `wasm/` source at its `path` (spec p4/11), and
/// refuses a path that names no source and a source no entry names.
fn pin_wasm(manifest: &mut [(String, json::Json)], wasm: &BTreeMap<String, Bytes>) -> Vec<Problem> {
    let mut problems = Vec::new();
    let mut named = std::collections::BTreeSet::new();
    if let Some((_, json::Json::Array(entries))) = manifest.iter_mut().find(|(k, _)| k == "wasmComponents") {
        for (i, entry) in entries.iter_mut().enumerate() {
            let json::Json::Object(members) = entry else { continue };
            let Some(json::Json::String(path)) = json::get(members, "path").cloned() else {
                continue;
            };
            match wasm.get(&path) {
                Some(bytes) => {
                    json::set(members, "sha256", json::Json::String(sha256_hex(bytes)));
                    named.insert(path);
                }
                None => problems.push(Problem::manifest(
                    Code::Wasm,
                    None,
                    format!("/wasmComponents/{i}/path"),
                    format!("{path} is not among the wasm/ files"),
                )),
            }
        }
    }
    for path in wasm.keys().filter(|path| !named.contains(*path)) {
        problems.push(Problem::file(
            Code::Wasm,
            path,
            "no `wasmComponents[].path` names this file".to_owned(),
        ));
    }
    problems
}

/// The `path` of the pin `member` in the source, else `default`.
fn pinned_path(manifest: &[(String, json::Json)], member: &str, default: &str) -> String {
    match json::get(manifest, member) {
        Some(json::Json::Object(pin)) => match json::get(pin, "path") {
            Some(json::Json::String(path)) => path.clone(),
            _ => default.to_owned(),
        },
        _ => default.to_owned(),
    }
}

/// A relative path of segments `[A-Za-z0-9._-]`, none `.` or `..` (the manifest's `path`).
fn safe_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && path.split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

fn compile(schema: &str) -> Result<jsonschema::Validator, String> {
    let schema: Value = serde_json::from_str(schema).map_err(|e| e.to_string())?;
    jsonschema::validator_for(&schema).map_err(|e| e.to_string())
}

static MANIFEST_SCHEMA: LazyLock<Result<jsonschema::Validator, String>> =
    LazyLock::new(|| compile(crate::protocol::schemas::MANIFEST_V2));
static SETTINGS_SCHEMA: LazyLock<Result<jsonschema::Validator, String>> =
    LazyLock::new(|| compile(crate::protocol::schemas::MODULE_SETTINGS_V1));

fn escape(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

/// kn-protocol's `schemaProblem`: the constraint of a keyword, and an extra member pointed at.
fn schema_problems(validator: &jsonschema::Validator, instance: &Value) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for error in validator.iter_errors(instance) {
        use jsonschema::error::ValidationErrorKind as Kind;
        let at = error.instance_path().as_str().to_owned();
        let detail = error.to_string();
        let constraint = match error.kind() {
            Kind::AdditionalProperties { unexpected } => {
                for name in unexpected {
                    out.push((
                        "additionalProperties".to_owned(),
                        format!("{at}/{}", escape(name)),
                        detail.clone(),
                    ));
                }
                continue;
            }
            Kind::Required { .. } => "required",
            Kind::Pattern { .. } => "pattern",
            Kind::Enum { .. } | Kind::Constant { .. } => "enum",
            Kind::Maximum { .. } | Kind::ExclusiveMaximum { .. } => "maxValue",
            Kind::Minimum { .. } | Kind::ExclusiveMinimum { .. } => "minValue",
            Kind::Type { .. } => "type",
            Kind::MinLength { .. } => "minLength",
            Kind::MaxLength { .. } => "maxLength",
            Kind::MinItems { .. } => "minItems",
            Kind::MaxItems { .. } => "maxItems",
            Kind::UniqueItems => "uniqueItems",
            Kind::Format { .. } => "format",
            other => other.keyword(),
        };
        out.push((constraint.to_owned(), at, detail));
    }
    out
}

/// The checks kn-core runs on a manifest (spec p4/01 C3, C7; kn-protocol
/// `scripts/module-manifest.mjs`), in its order: a `protocolVersion` other than 2 alone, else the
/// schema's problems, else the cross-references, else the source rules for `source`.
pub fn check_manifest(manifest: &Value, source: Source) -> Vec<Problem> {
    let Some(object) = manifest.as_object() else {
        return vec![Problem::manifest(
            Code::InvalidManifest,
            Some("type"),
            "",
            "not an object",
        )];
    };
    // kn-dev spec p4/16 C1: UI code is refused before the schema runs, with one named error and
    // never the schema's unknown-member one.
    if object.contains_key("ui") {
        return vec![ui_code_retired(SOURCE_MANIFEST)];
    }
    // JavaScript's `Number.isInteger`: 1 and 1.0 alike.
    if let Some(protocol) = object.get("protocolVersion").and_then(Value::as_f64)
        && protocol.fract() == 0.0
        && protocol != 2.0
    {
        return vec![Problem::manifest(
            Code::UnsupportedProtocolVersion,
            None,
            "/protocolVersion",
            "this SDK speaks module protocol 2",
        )];
    }
    let validator = match &*MANIFEST_SCHEMA {
        Ok(validator) => validator,
        Err(e) => return vec![Problem::manifest(Code::InvalidManifest, Some("schema"), "", e.clone())],
    };
    let schema: Vec<Problem> = schema_problems(validator, manifest)
        .into_iter()
        .map(|(constraint, pointer, detail)| {
            Problem::manifest(Code::InvalidManifest, Some(&constraint), pointer, detail)
        })
        .collect();
    if !schema.is_empty() {
        return schema;
    }
    let references = cross_references(manifest);
    if !references.is_empty() {
        return references;
    }
    source_problems(manifest, source)
}

/// The one refusal of UI code (kn-dev spec p4/16 C1, C2 (e)), about `file`: the manifest's `ui`
/// member or a `ui/` source directory.
fn ui_code_retired(file: &str) -> Problem {
    Problem {
        code: Code::InvalidManifest,
        constraint: Some(UI_CODE_RETIRED.to_owned()),
        pointer: "/ui".to_owned(),
        file: file.to_owned(),
        detail: UI_CODE_RETIRED_DETAIL.to_owned(),
    }
}

fn list<'a>(value: &'a Value, member: &str) -> &'a [Value] {
    value
        .get(member)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

/// The checks of one grant set (`permissions`, or `permissions.delegated`) at `base`.
fn grant_set_problems(set: &Value, base: &str, out: &mut Vec<Problem>) {
    for (i, name) in list(set, "system").iter().enumerate() {
        if name.as_str() == Some("API_ACCESS") {
            out.push(Problem::manifest(
                Code::InvalidManifest,
                Some("apiAccessImplied"),
                format!("{base}/system/{i}"),
                "API_ACCESS is always granted and never listed",
            ));
        }
    }
    duplicates(list(set, "objects"), "collection", &format!("{base}/objects"), out);
    let mut fields = Vec::new();
    for (i, grant) in list(set, "fields").iter().enumerate() {
        let key = (grant.get("collection"), grant.get("field"));
        if fields.contains(&key) {
            out.push(Problem::manifest(
                Code::InvalidManifest,
                Some("unique"),
                format!("{base}/fields/{i}/field"),
                "one `fields` entry per collection and field",
            ));
        }
        fields.push(key);
    }
}

fn duplicates(entries: &[Value], field: &str, base: &str, out: &mut Vec<Problem>) {
    let mut seen = Vec::new();
    for (i, entry) in entries.iter().enumerate() {
        let value = entry.get(field);
        if seen.contains(&value) {
            out.push(Problem::manifest(
                Code::InvalidManifest,
                Some("unique"),
                format!("{base}/{i}/{field}"),
                format!("`{field}` repeats an earlier entry's"),
            ));
        }
        seen.push(value);
    }
}

/// Every capability entry, port operations included: (pointer, entry).
fn capabilities(manifest: &Value) -> Vec<(String, &Value)> {
    let mut out = Vec::new();
    for member in ["actions", "jobs", "subscriptions", "hooks", "validators"] {
        for (i, entry) in list(manifest, member).iter().enumerate() {
            out.push((format!("/{member}/{i}"), entry));
        }
    }
    for (i, port) in list(manifest, "provides").iter().enumerate() {
        for (j, op) in list(port, "operations").iter().enumerate() {
            out.push((format!("/provides/{i}/operations/{j}"), op));
        }
    }
    out
}

fn cross_references(manifest: &Value) -> Vec<Problem> {
    let mut out = Vec::new();
    for member in [
        "wasmComponents",
        "actions",
        "jobs",
        "subscriptions",
        "hooks",
        "validators",
        "credentials",
        "quotas",
    ] {
        duplicates(list(manifest, member), "key", &format!("/{member}"), &mut out);
    }
    duplicates(list(manifest, "provides"), "port", "/provides", &mut out);
    duplicates(list(manifest, "requires"), "port", "/requires", &mut out);
    for (i, port) in list(manifest, "provides").iter().enumerate() {
        duplicates(
            list(port, "operations"),
            "op",
            &format!("/provides/{i}/operations"),
            &mut out,
        );
    }
    let id = manifest.get("id").and_then(Value::as_str).unwrap_or_default();
    let provided: Vec<&str> = list(manifest, "provides")
        .iter()
        .filter_map(|p| p.get("port")?.as_str())
        .collect();
    for (i, port) in provided.iter().enumerate() {
        if port.split('.').next() != Some(id) {
            out.push(Problem::manifest(
                Code::InvalidManifest,
                Some("portNamespace"),
                format!("/provides/{i}/port"),
                "a provided port's first segment is the module's id",
            ));
        }
    }
    for (i, port) in list(manifest, "requires").iter().enumerate() {
        if port
            .get("port")
            .and_then(Value::as_str)
            .is_some_and(|p| provided.contains(&p))
        {
            out.push(Problem::manifest(
                Code::InvalidManifest,
                Some("portSelf"),
                format!("/requires/{i}/port"),
                "a module does not require a port it provides",
            ));
        }
    }
    // Spec p4/02 C15a, and kn-dev spec p5/01 C2 within `permissions.delegated`.
    let permissions = manifest.get("permissions").unwrap_or(&Value::Null);
    grant_set_problems(permissions, "/permissions", &mut out);
    if let Some(delegated) = permissions.get("delegated") {
        grant_set_problems(delegated, "/permissions/delegated", &mut out);
    }
    direct_action_problems(manifest, id, &mut out);
    let components: Vec<&Value> = list(manifest, "wasmComponents")
        .iter()
        .filter_map(|c| c.get("key"))
        .collect();
    for member in ["hooks", "validators"] {
        for (i, entry) in list(manifest, member).iter().enumerate() {
            if let Some(component) = entry.get("wasm").and_then(|w| w.get("component"))
                && !components.contains(&component)
            {
                out.push(Problem::manifest(
                    Code::InvalidManifest,
                    Some("wasmComponentUnknown"),
                    format!("/{member}/{i}/wasm/component"),
                    "names no `wasmComponents[].key`",
                ));
            }
        }
    }
    // Kn-dev spec p10/06 R3: a calculator runs a component of the calculation world, and no other
    // capability may run one.
    let worlds: Vec<(&Value, Option<&str>)> = list(manifest, "wasmComponents")
        .iter()
        .filter_map(|c| Some((c.get("key")?, c.get("world").and_then(Value::as_str))))
        .collect();
    for member in ["hooks", "validators", "calculators"] {
        for (i, entry) in list(manifest, member).iter().enumerate() {
            let Some(component) = entry.get("wasm").and_then(|w| w.get("component")) else {
                continue;
            };
            let Some((_, world)) = worlds.iter().find(|(key, _)| *key == component) else {
                continue;
            };
            if (member == "calculators") != (*world == Some("kn:extension/calculation@1.0.0")) {
                out.push(Problem::manifest(
                    Code::InvalidManifest,
                    Some("calculatorWorld"),
                    format!("/{member}/{i}/wasm/component"),
                    "only a calculator runs a component of the calculation world, and a calculator runs no other",
                ));
            }
        }
    }
    // Kn-dev spec p10/06 R2: a pure action is a plain http action.
    for (i, action) in list(manifest, "actions").iter().enumerate() {
        if action.get("pure").and_then(Value::as_bool) != Some(true) {
            continue;
        }
        let plain = action.get("runtime").and_then(Value::as_str).unwrap_or("http") == "http"
            && action.get("permission").is_none()
            && action.get("async").is_none()
            && action.get("direct").and_then(Value::as_bool) != Some(true);
        if !plain {
            out.push(Problem::manifest(
                Code::InvalidManifest,
                Some("pureAction"),
                format!("/actions/{i}/pure"),
                "a pure action is an http action with no permission, no async wait and no direct call",
            ));
        }
    }
    for (i, hook) in list(manifest, "hooks").iter().enumerate() {
        let star = list(hook, "collections").iter().any(|c| c.as_str() == Some("*"));
        if star && !list(hook, "writes").is_empty() {
            out.push(Problem::manifest(
                Code::InvalidManifest,
                Some("writesOnStar"),
                format!("/hooks/{i}/writes"),
                "a hook on `*` sets no field",
            ));
        }
    }
    if manifest.get("baseUrl").is_none() {
        for (pointer, entry) in capabilities(manifest) {
            match entry.get("runtime").and_then(Value::as_str) {
                None => out.push(Problem::manifest(
                    Code::InvalidManifest,
                    Some("baseUrlRequired"),
                    pointer,
                    "an http capability needs `baseUrl`",
                )),
                Some("http") => out.push(Problem::manifest(
                    Code::InvalidManifest,
                    Some("baseUrlRequired"),
                    format!("{pointer}/runtime"),
                    "an http capability needs `baseUrl`",
                )),
                Some(_) => {}
            }
        }
    }
    out
}

/// Kn-dev spec p5/16 C1: a direct action names a permission in the module's own namespace
/// (`<ID>__…`, the id upper-cased with `-` as `_`) and is not async. Whether its package declares
/// that permission is kn-core's check at fetch and seed, which reads the package.
fn direct_action_problems(manifest: &Value, id: &str, out: &mut Vec<Problem>) {
    let prefix = format!("{}__", id.to_ascii_uppercase().replace('-', "_"));
    for (i, action) in list(manifest, "actions").iter().enumerate() {
        if action.get("direct").and_then(Value::as_bool) != Some(true) {
            continue;
        }
        let pointer = format!("/actions/{i}/direct");
        match action.get("permission").and_then(Value::as_str) {
            None => out.push(Problem::manifest(
                Code::InvalidManifest,
                Some("directNeedsPermission"),
                pointer.clone(),
                "a direct action declares `permission`",
            )),
            Some(permission) if !(permission.starts_with(&prefix) && permission.len() > prefix.len()) => {
                out.push(Problem::manifest(
                    Code::InvalidManifest,
                    Some("directNeedsOwnPermission"),
                    pointer.clone(),
                    "a direct action's permission is one of the module's own",
                ));
            }
            Some(_) => {}
        }
        if action.get("async").is_some() {
            out.push(Problem::manifest(
                Code::InvalidManifest,
                Some("directNotAsync"),
                pointer,
                "a direct action is not async",
            ));
        }
    }
}

/// A `platform`- or `tenant`-tier version whose every capability is `runtime: native` (kn-dev spec
/// p5/17 C20, p5/14 C2): the distribution's own module, called at its native address, whose
/// routes need no `baseUrl`. Core's seed decides which such versions it registers.
fn native_only(manifest: &Value) -> bool {
    matches!(
        manifest.get("tier").and_then(Value::as_str),
        Some("platform" | "tenant")
    ) && capabilities(manifest)
        .into_iter()
        .all(|(_, entry)| entry.get("runtime").and_then(Value::as_str) == Some("native"))
}

/// The constraint of `quotas` in a version the operator does not register (kn-dev spec p6/08 C16).
pub const QUOTAS_NEED_REGISTRY: &str = "quotasNeedRegistry";

fn source_problems(manifest: &Value, source: Source) -> Vec<Problem> {
    let id = manifest.get("id").and_then(Value::as_str).unwrap_or_default();
    if RESERVED_IDS.contains(&id) {
        return vec![Problem::manifest(
            Code::ModuleIdReserved,
            None,
            "/id",
            "no module may use this id",
        )];
    }
    // Kn-dev spec p6/08 C16: a module quota is a platform limit, declared only by a version the
    // operator registers.
    let mut out = Vec::new();
    if source != Source::Registered && !list(manifest, "quotas").is_empty() {
        out.push(Problem::manifest(
            Code::InvalidManifest,
            Some(QUOTAS_NEED_REGISTRY),
            "/quotas",
            "only the platform operator's registration declares module quotas",
        ));
    }
    if source == Source::Seed {
        return out;
    }
    let tier = manifest.get("tier").and_then(Value::as_str).unwrap_or("tenant");
    let allowed: &[&str] = if source == Source::Registered {
        &["platform", "tenant"]
    } else {
        &["tenant"]
    };
    if !allowed.contains(&tier) {
        out.push(Problem::manifest(
            Code::TierNotAllowed,
            None,
            "/tier",
            "this source may not register this tier",
        ));
    }
    for (pointer, entry) in capabilities(manifest) {
        if entry.get("runtime").and_then(Value::as_str) == Some("native") {
            out.push(Problem::manifest(
                Code::RuntimeNotAllowed,
                None,
                format!("{pointer}/runtime"),
                "only the distribution's seed is native",
            ));
        }
    }
    if source == Source::Fetched && id.starts_with("kn-") {
        out.push(Problem::manifest(
            Code::ModuleIdReserved,
            None,
            "/id",
            "a `kn-` id is the platform's",
        ));
    }
    out
}

/// `module-settings.json` (spec p4/04 C19): the schema, unique keys, each `default` valid against
/// its `schema`.
fn check_settings(bytes: &[u8]) -> Vec<Problem> {
    let file = format!("package/{MODULE_SETTINGS}");
    let problem = |constraint: &str, pointer: String, detail: String| Problem {
        code: Code::Settings,
        constraint: Some(constraint.to_owned()),
        pointer,
        file: file.clone(),
        detail,
    };
    let value: Value = match serde_json::from_slice(bytes) {
        Ok(value) => value,
        Err(e) => return vec![Problem::file(Code::InvalidJson, &file, e.to_string())],
    };
    let validator = match &*SETTINGS_SCHEMA {
        Ok(validator) => validator,
        Err(e) => return vec![problem("schema", String::new(), e.clone())],
    };
    let mut out: Vec<Problem> = schema_problems(validator, &value)
        .into_iter()
        .map(|(constraint, pointer, detail)| problem(&constraint, pointer, detail))
        .collect();
    if !out.is_empty() {
        return out;
    }
    let mut keys = Vec::new();
    for (i, definition) in list(&value, "settings").iter().enumerate() {
        let key = definition.get("key");
        if keys.contains(&key) {
            out.push(problem(
                "unique",
                format!("/settings/{i}/key"),
                "the key repeats an earlier definition's".to_owned(),
            ));
        }
        keys.push(key);
        if let (Some(schema), Some(default)) = (definition.get("schema"), definition.get("default")) {
            match jsonschema::validator_for(schema) {
                Ok(validator) => {
                    if !validator.is_valid(default) {
                        out.push(problem(
                            "default",
                            format!("/settings/{i}/default"),
                            "the default is not valid against the definition's schema".to_owned(),
                        ));
                    }
                }
                Err(e) => out.push(problem("schema", format!("/settings/{i}/schema"), e.to_string())),
            }
        }
    }
    out
}

/// An order-keeping JSON model: kn-protocol's builder keeps the source's member order, and
/// `serde_json::Value` sorts members (without its `preserve_order` feature, which would change
/// every crate in a build).
mod json {
    use std::fmt;

    use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
    use serde_json::{Number, Value};

    #[derive(Clone, Debug, PartialEq)]
    pub(super) enum Json {
        Null,
        Bool(bool),
        Number(Number),
        String(String),
        Array(Vec<Json>),
        Object(Vec<(String, Json)>),
    }

    impl<'de> Deserialize<'de> for Json {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer.deserialize_any(JsonVisitor)
        }
    }

    struct JsonVisitor;

    impl<'de> Visitor<'de> for JsonVisitor {
        type Value = Json;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("JSON")
        }
        fn visit_unit<E>(self) -> Result<Json, E> {
            Ok(Json::Null)
        }
        fn visit_bool<E>(self, v: bool) -> Result<Json, E> {
            Ok(Json::Bool(v))
        }
        fn visit_i64<E>(self, v: i64) -> Result<Json, E> {
            Ok(Json::Number(v.into()))
        }
        fn visit_u64<E>(self, v: u64) -> Result<Json, E> {
            Ok(Json::Number(v.into()))
        }
        fn visit_f64<E: de::Error>(self, v: f64) -> Result<Json, E> {
            Number::from_f64(v)
                .map(Json::Number)
                .ok_or_else(|| E::custom("not a finite number"))
        }
        fn visit_str<E>(self, v: &str) -> Result<Json, E> {
            Ok(Json::String(v.to_owned()))
        }
        fn visit_string<E>(self, v: String) -> Result<Json, E> {
            Ok(Json::String(v))
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Json, A::Error> {
            let mut items = Vec::new();
            while let Some(item) = seq.next_element()? {
                items.push(item);
            }
            Ok(Json::Array(items))
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Json, A::Error> {
            let mut members: Vec<(String, Json)> = Vec::new();
            while let Some((key, value)) = map.next_entry::<String, Json>()? {
                if members.iter().any(|(k, _)| *k == key) {
                    return Err(de::Error::custom(format!("the member {key:?} appears twice")));
                }
                members.push((key, value));
            }
            Ok(Json::Object(members))
        }
    }

    pub(super) fn parse(bytes: &[u8]) -> Result<Json, String> {
        let text = std::str::from_utf8(bytes).map_err(|_| "not UTF-8".to_owned())?;
        serde_json::from_str(text).map_err(|e| e.to_string())
    }

    pub(super) fn get<'a>(members: &'a [(String, Json)], key: &str) -> Option<&'a Json> {
        members.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// Replaces `key`'s value in place, or appends it (JavaScript's `{...o, key}`).
    pub(super) fn set(members: &mut Vec<(String, Json)>, key: &str, value: Json) {
        match members.iter_mut().find(|(k, _)| k == key) {
            Some((_, slot)) => *slot = value,
            None => members.push((key.to_owned(), value)),
        }
    }

    impl Json {
        pub(super) fn to_value(&self) -> Value {
            match self {
                Self::Null => Value::Null,
                Self::Bool(b) => Value::Bool(*b),
                Self::Number(n) => Value::Number(n.clone()),
                Self::String(s) => Value::String(s.clone()),
                Self::Array(items) => Value::Array(items.iter().map(Self::to_value).collect()),
                Self::Object(members) => {
                    Value::Object(members.iter().map(|(k, v)| (k.clone(), v.to_value())).collect())
                }
            }
        }
    }

    fn string(s: &str) -> String {
        // serde_json escapes exactly as JSON.stringify: `"`, `\`, and U+0000–U+001F (`\b`, `\t`,
        // `\n`, `\f`, `\r`, else `\u00xx` in lower-case hex).
        serde_json::to_string(s).unwrap_or_default()
    }

    /// JavaScript's number text for the JSON this tool reads: an integral value prints as an
    /// integer.
    fn number(n: &Number) -> String {
        match n.as_f64() {
            Some(f) if !n.is_i64() && !n.is_u64() && f.fract() == 0.0 && f.abs() < 9_007_199_254_740_992.0 => {
                format!("{}", f as i64)
            }
            _ => n.to_string(),
        }
    }

    /// `JSON.stringify(value, null, 2)`.
    pub(super) fn pretty(value: &Json) -> String {
        let mut out = String::new();
        write_pretty(value, 0, &mut out);
        out
    }

    fn write_pretty(value: &Json, depth: usize, out: &mut String) {
        let pad = |depth: usize, out: &mut String| out.extend(std::iter::repeat_n("  ", depth));
        match value {
            Json::Array(items) if !items.is_empty() => {
                out.push_str("[\n");
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    pad(depth + 1, out);
                    write_pretty(item, depth + 1, out);
                }
                out.push('\n');
                pad(depth, out);
                out.push(']');
            }
            Json::Object(members) if !members.is_empty() => {
                out.push_str("{\n");
                for (i, (key, item)) in members.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    pad(depth + 1, out);
                    out.push_str(&string(key));
                    out.push_str(": ");
                    write_pretty(item, depth + 1, out);
                }
                out.push('\n');
                pad(depth, out);
                out.push('}');
            }
            other => write_compact(other, out),
        }
    }

    fn write_compact(value: &Json, out: &mut String) {
        match value {
            Json::Null => out.push_str("null"),
            Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Json::Number(n) => out.push_str(&number(n)),
            Json::String(s) => out.push_str(&string(s)),
            Json::Array(_) => out.push_str("[]"),
            Json::Object(_) => out.push_str("{}"),
        }
    }

    /// RFC 8785 (JCS): members sorted by their UTF-16 code units, no whitespace.
    pub(super) fn canonical(value: &Json) -> String {
        let mut out = String::new();
        write_canonical(value, &mut out);
        out
    }

    fn write_canonical(value: &Json, out: &mut String) {
        match value {
            Json::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_canonical(item, out);
                }
                out.push(']');
            }
            Json::Object(members) => {
                let mut sorted: Vec<&(String, Json)> = members.iter().collect();
                sorted.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
                out.push('{');
                for (i, (key, item)) in sorted.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&string(key));
                    out.push(':');
                    write_canonical(item, out);
                }
                out.push('}');
            }
            other => write_compact(other, out),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::path::{Path, PathBuf};

    use serde_json::{Value, json};

    use super::*;

    fn protocol() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("protocol")
    }

    fn read_json(path: &Path) -> Value {
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    /// The files below `dir`, as `(prefix/relative path, bytes)`.
    fn files_below(dir: &Path, prefix: &str) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let name = format!("{prefix}/{}", entry.file_name().into_string().unwrap());
            if entry.file_type().unwrap().is_dir() {
                out.extend(files_below(&entry.path(), &name));
            } else {
                out.push((name, std::fs::read(entry.path()).unwrap()));
            }
        }
        out
    }

    /// `kn-module.json` without its package digest: the source a module author writes.
    fn source_of(manifest: &[u8]) -> Vec<u8> {
        let json::Json::Object(mut members) = json::parse(manifest).unwrap() else {
            panic!("not an object")
        };
        if let Some((_, json::Json::Object(pin))) = members.iter_mut().find(|(k, _)| k == "package") {
            pin.retain(|(k, _)| k != "sha256");
        }
        (json::pretty(&json::Json::Object(members)) + "\n").into_bytes()
    }

    fn minimal_source(extra: Value) -> Value {
        let mut source = json!({
            "protocolVersion": 2,
            "id": "acme-example",
            "version": "1.0.0",
            "name": "Example",
            "baseUrl": "https://modules.example.com/acme",
            "package": {"path": "kn-package.json"}
        });
        for (k, v) in extra.as_object().unwrap() {
            source[k] = v.clone();
        }
        source
    }

    fn package_json() -> (String, Vec<u8>) {
        (
            "package/package.json".to_owned(),
            b"{\n  \"formatVersion\": 1,\n  \"id\": \"acme-example\",\n  \"settingNamespaces\": []\n}\n".to_vec(),
        )
    }

    fn version(source: &Value, more: Vec<(String, Vec<u8>)>) -> VersionFiles {
        let mut files = vec![
            (SOURCE_MANIFEST.to_owned(), serde_json::to_vec_pretty(source).unwrap()),
            package_json(),
        ];
        files.extend(more);
        VersionFiles::from_files(files)
    }

    #[test]
    fn kn_protocol_vectors_byte_for_byte() {
        let modules = protocol().join("modules");
        let mut seen = 0;
        for entry in std::fs::read_dir(&modules).unwrap() {
            let dir = entry.unwrap().path();
            if !dir.is_dir() {
                continue; // `index.json`
            }
            let manifest = std::fs::read(dir.join(MANIFEST)).unwrap();
            let document = std::fs::read(dir.join(PACKAGE_DOCUMENT)).unwrap();
            let mut files = files_below(&dir.join("package"), "package");
            files.push((SOURCE_MANIFEST.to_owned(), source_of(&manifest)));
            let packed = pack(&VersionFiles::from_files(files), None).unwrap_or_else(|e| panic!("{dir:?}: {e}"));
            assert!(
                packed.package_bytes() == document.as_slice(),
                "{dir:?}: kn-package.json differs"
            );
            assert!(
                packed.manifest_bytes() == manifest.as_slice(),
                "{dir:?}: kn-module.json differs"
            );
            assert_eq!(packed.manifest()["package"]["sha256"], sha256_hex(&document));
            // From a directory too: the same bytes.
            let tmp = scratch("vector");
            std::fs::write(tmp.join(SOURCE_MANIFEST), source_of(&manifest)).unwrap();
            copy_dir(&dir.join("package"), &tmp.join("package"));
            let again = pack(&VersionFiles::from_dir(&tmp).unwrap(), None).unwrap();
            assert_eq!(again.manifest_bytes(), packed.manifest_bytes());
            seen += 1;
        }
        assert!(seen >= 2, "kn-protocol's distribution modules");
    }

    fn copy_dir(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                copy_dir(&entry.path(), &to.join(entry.file_name()));
            } else {
                std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
            }
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kn-module-pack-{name}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn has(problems: &[Problem], code: &str, constraint: Option<&str>, pointer: &str) -> bool {
        problems
            .iter()
            .any(|p| p.code.as_str() == code && p.constraint.as_deref() == constraint && p.pointer == pointer)
    }

    #[test]
    fn invalid_examples_refused_with_their_expectations() {
        let dir = protocol().join("schemas/module/examples/invalid");
        let expectations = read_json(&dir.join("expectations.json"));
        let mut through_pack = 0;
        for (name, want) in expectations.as_object().unwrap() {
            let example = read_json(&dir.join(format!("{name}.json")));
            let source = match want["source"].as_str().unwrap() {
                "seed" => Source::Seed,
                "registered" => Source::Registered,
                _ => Source::Fetched,
            };
            let code = want["code"].as_str().unwrap();
            let constraint = want.get("constraint").and_then(Value::as_str);
            let pointer = want["pointer"].as_str().unwrap();
            let problems = check_manifest(&example, source);
            assert!(
                has(&problems, code, constraint, pointer),
                "{name}: want {want}, got {problems:?}"
            );

            // Through `pack`, which checks as the seed: every expectation but the source rules
            // a seed may break and a digest pack computes itself.
            let source_rule = matches!(code, "TIER_NOT_ALLOWED" | "RUNTIME_NOT_ALLOWED")
                || constraint == Some(QUOTAS_NEED_REGISTRY)
                || (code == "MODULE_ID_RESERVED" && source != Source::Seed);
            if source_rule || name == "bad-digest" {
                continue;
            }
            let mut src = example.clone();
            if let Some(pin) = src.get_mut("package").and_then(Value::as_object_mut) {
                pin.remove("sha256");
            }
            let refused = pack(&version(&src, Vec::new()), None).unwrap_err();
            assert!(
                has(&refused.problems, code, constraint, pointer),
                "{name} through pack: {refused}"
            );
            through_pack += 1;
        }
        assert!(through_pack >= 25, "only {through_pack} examples went through pack");

        // The valid examples pass for their source.
        let dir = protocol().join("schemas/module/examples/valid");
        for (name, want) in read_json(&dir.join("expectations.json")).as_object().unwrap() {
            let example = read_json(&dir.join(format!("{name}.json")));
            let source = match want["source"].as_str().unwrap() {
                "seed" => Source::Seed,
                "registered" => Source::Registered,
                _ => Source::Fetched,
            };
            assert_eq!(check_manifest(&example, source), Vec::new(), "{name}");
        }
    }

    /// Kn-dev spec p5/01 C22: pack refuses `principal` wherever `kn_routes::module::check` does
    /// (not acting, `sse`, an OAuth resource, `API_ACCESS`), and packs it on an acting `http` route.
    #[test]
    fn pack_refuses_an_undeclarable_principal() {
        let dir = protocol().join("schemas/module/examples/module-routes");
        let valid = std::fs::read(dir.join("valid/acts-for-principal.json")).unwrap();
        let packed = pack(
            &version(
                &minimal_source(json!({})),
                vec![("package/module-routes.json".to_owned(), valid)],
            ),
            None,
        )
        .unwrap();
        assert!(packed.module_routes().unwrap().unwrap().routes[0].principal);
        for name in [
            "principal-without-acts-for",
            "principal-on-sse",
            "principal-with-oauth-resource",
            "principal-with-api-access",
        ] {
            let bytes = std::fs::read(dir.join(format!("invalid/{name}.json"))).unwrap();
            let refused = pack(
                &version(
                    &minimal_source(json!({})),
                    vec![("package/module-routes.json".to_owned(), bytes)],
                ),
                None,
            )
            .unwrap_err();
            assert!(
                refused.problems.iter().any(|p| p.code == Code::Routes
                    && p.constraint.as_deref() == Some("notAllowed")
                    && p.pointer == "/routes/0/principal"),
                "{name}: {refused}"
            );
        }
    }

    #[test]
    fn routes_and_settings_are_checked() {
        let dir = protocol().join("schemas/module/examples/module-routes");
        let valid = std::fs::read(dir.join("valid/billing.json")).unwrap();
        let routes = ("package/module-routes.json".to_owned(), valid.clone());
        let packed = pack(&version(&minimal_source(json!({})), vec![routes.clone()]), None).unwrap();
        assert!(!packed.module_routes().unwrap().unwrap().routes.is_empty());
        assert_eq!(packed.package_file(MODULE_ROUTES), Some(valid.as_slice()));

        // Every invalid route file of kn-protocol is refused with its constraint and pointer.
        let expectations = read_json(&dir.join("invalid/expectations.json"));
        for (name, want) in expectations.as_object().unwrap() {
            let bytes = std::fs::read(dir.join(format!("invalid/{name}.json"))).unwrap();
            let files = version(
                &minimal_source(json!({})),
                vec![("package/module-routes.json".to_owned(), bytes)],
            );
            let refused = pack(&files, None).unwrap_err();
            let constraint = want.get("constraint").and_then(Value::as_str);
            let pointer = want.get("pointer").and_then(Value::as_str).unwrap_or_default();
            assert!(
                refused.problems.iter().any(|p| p.code == Code::Routes
                    && p.file == "package/module-routes.json"
                    && (constraint.is_none() || p.constraint.as_deref() == constraint)
                    && p.pointer == pointer),
                "{name}: want {want}, got {refused}"
            );
        }

        // Routes need a base URL (spec p4/06 C2).
        let mut no_base = minimal_source(json!({}));
        no_base.as_object_mut().unwrap().remove("baseUrl");
        let refused = pack(&version(&no_base, vec![routes.clone()]), None).unwrap_err();
        assert!(
            refused
                .problems
                .iter()
                .any(|p| p.code == Code::Routes && p.pointer.is_empty()),
            "{refused}"
        );
        // Kn-dev spec p5/17 C20, p5/14 C2: a platform or tenant version whose capabilities are all
        // native is called at its native address, so its routes need no base URL; one with an
        // `http` capability still does.
        let mut native = no_base.clone();
        native["tier"] = json!("platform");
        native.as_object_mut().unwrap().remove("actions");
        native.as_object_mut().unwrap().remove("jobs");
        native.as_object_mut().unwrap().remove("subscriptions");
        native.as_object_mut().unwrap().remove("hooks");
        native.as_object_mut().unwrap().remove("validators");
        pack(&version(&native, vec![routes.clone()]), None).unwrap();
        native["tier"] = json!("tenant");
        pack(&version(&native, vec![routes.clone()]), None).unwrap();
        native["actions"] = json!([{"key": "echo"}]);
        assert!(pack(&version(&native, vec![routes.clone()]), None).is_err());

        // module-settings.json: valid, then against the schema, a repeated key, a bad default.
        let setting = |key: &str, default: Value| json!({"key": key, "displayName": "Region", "schema": {"type": "string", "maxLength": 4}, "default": default});
        let settings = |doc: Value| {
            (
                "package/module-settings.json".to_owned(),
                serde_json::to_vec(&doc).unwrap(),
            )
        };
        let ok = settings(json!({"formatVersion": 1, "settings": [setting("region", json!("eu"))]}));
        pack(&version(&minimal_source(json!({})), vec![ok]), None).unwrap();
        for (doc, constraint, pointer) in [
            (json!({"formatVersion": 2, "settings": []}), "enum", "/formatVersion"),
            (
                json!({"formatVersion": 1, "settings": [], "extra": 1}),
                "additionalProperties",
                "/extra",
            ),
            (
                json!({"formatVersion": 1, "settings": [setting("region", json!("eu")), setting("region", json!("us"))]}),
                "unique",
                "/settings/1/key",
            ),
            (
                json!({"formatVersion": 1, "settings": [setting("region", json!("europe"))]}),
                "default",
                "/settings/0/default",
            ),
        ] {
            let refused = pack(&version(&minimal_source(json!({})), vec![settings(doc.clone())]), None).unwrap_err();
            assert!(
                refused.problems.iter().any(|p| p.code == Code::Settings
                    && p.constraint.as_deref() == Some(constraint)
                    && p.pointer == pointer),
                "{doc}: {refused}"
            );
        }
    }

    #[test]
    fn hyphenated_collection_names_pack() {
        // Core's own collections are named with a hyphen (kn-dev spec p4/13 C19): an object grant,
        // a subscription's collections and a read all take one.
        let source = minimal_source(json!({
            "tier": "tenant",
            "subscriptions": [{
                "key": "on-entitlements",
                "eventTypes": ["record.updated"],
                "collections": ["user-entitlements", "member-quotas"],
                "timeoutMs": 5000
            }],
            "permissions": {"objects": [
                {"collection": "user-entitlements", "actions": ["read", "create", "edit", "delete"]},
                {"collection": "acme_passes", "actions": ["read"]}
            ]}
        }));
        let packed = pack(&version(&source, vec![]), None);
        assert!(
            packed.is_ok(),
            "{}",
            packed.err().map(|e| e.to_string()).unwrap_or_default()
        );
        // A name that starts with a hyphen, or holds a space or a capital, is still refused.
        for bad in ["-user", "user entitlements", "User-entitlements"] {
            let mut source = source.clone();
            source["permissions"]["objects"][0]["collection"] = json!(bad);
            let refused = pack(&version(&source, vec![]), None).unwrap_err();
            assert!(
                refused
                    .problems
                    .iter()
                    .any(|p| p.pointer == "/permissions/objects/0/collection"),
                "{bad}: {refused}"
            );
        }
    }

    #[test]
    fn existing_out_dir_is_refused() {
        let packed = pack(&version(&minimal_source(json!({})), Vec::new()), None).unwrap();
        let base = scratch("out");
        let out = base.join("site");
        packed.write_to(&out).unwrap();
        assert_eq!(std::fs::read(out.join(MANIFEST)).unwrap(), packed.manifest_bytes());
        assert_eq!(
            std::fs::read(out.join(PACKAGE_DOCUMENT)).unwrap(),
            packed.package_bytes()
        );
        // A second write, or a write into a directory someone made, changes nothing.
        let error = packed.write_to(&out).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        let other = base.join("made");
        std::fs::create_dir(&other).unwrap();
        assert!(packed.write_to(&other).is_err());
        assert_eq!(std::fs::read_dir(&other).unwrap().count(), 0);
    }

    #[test]
    fn startup_pack_sets_the_base_url() {
        let mut source = minimal_source(json!({"actions": [{"key": "sync"}]}));
        source.as_object_mut().unwrap().remove("baseUrl");
        let files = version(&source, Vec::new());
        // Without a base, the http action needs one.
        let refused = pack(&files, None).unwrap_err();
        assert!(
            has(
                &refused.problems,
                "INVALID_MANIFEST",
                Some("baseUrlRequired"),
                "/actions/0"
            ),
            "{refused}"
        );
        let base = "https://modules.example.com/acme";
        let packed = pack(&files, Some(base)).unwrap();
        assert_eq!(packed.manifest()["baseUrl"], base);
        let served: Value = serde_json::from_slice(packed.manifest_bytes()).unwrap();
        assert_eq!(served["baseUrl"], base);
        // A base in the source is replaced by the service's.
        let mut stale = minimal_source(json!({}));
        stale["baseUrl"] = json!("https://old.example.com");
        let packed = pack(&version(&stale, Vec::new()), Some(base)).unwrap();
        assert_eq!(packed.manifest()["baseUrl"], base);
    }

    #[tokio::test]
    async fn serves_the_version_files_with_fixed_types() {
        let packed = pack(&version(&minimal_source(json!({})), Vec::new()), None).unwrap();
        for (path, kind) in [
            ("/.well-known/kn-module.json", "application/json"),
            ("/kn-module.json", "application/json"),
            ("/kn-package.json", "application/json"),
        ] {
            for head in [false, true] {
                let response = packed.serve(path, head).unwrap_or_else(|| panic!("{path}"));
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(response.headers()[header::CONTENT_TYPE], kind);
                assert_eq!(response.headers()[header::CACHE_CONTROL], "no-cache");
                let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
                assert_eq!(body.is_empty(), head, "{path}");
            }
        }
        for path in [
            "/health",
            "/package/package.json",
            "/ui/ui-manifest.json",
            "/ui/../kn-module.json",
            "/",
        ] {
            assert!(packed.serve(path, false).is_none(), "{path}");
        }
    }

    /// kn-dev spec p4/16 C2 (e): a `ui` member and a `ui/` directory are each refused with C1's
    /// one error, never the schema's unknown-member one.
    #[test]
    fn refuses_ui() {
        let is_retired = |p: &Problem, file: &str| {
            p.code == Code::InvalidManifest
                && p.constraint.as_deref() == Some(UI_CODE_RETIRED)
                && p.pointer == "/ui"
                && p.file == file
                && p.detail == UI_CODE_RETIRED_DETAIL
        };
        // The member, alone or with its files.
        let source = minimal_source(json!({"ui": {"manifest": {"path": "ui/ui-manifest.json"}}}));
        let refused = pack(&version(&source, Vec::new()), None).unwrap_err();
        assert_eq!(refused.problems.len(), 1, "{refused}");
        assert!(is_retired(&refused.problems[0], SOURCE_MANIFEST), "{refused}");
        let problems = check_manifest(&source, Source::Fetched);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(is_retired(&problems[0], SOURCE_MANIFEST));
        // The directory, without the member: one problem however many files.
        let ui = vec![
            ("ui/ui-manifest.json".to_owned(), b"{}".to_vec()),
            ("ui/assets/x.js".to_owned(), b"export {};".to_vec()),
            ("ui/index.html".to_owned(), b"<html>".to_vec()),
        ];
        let refused = pack(&version(&minimal_source(json!({})), ui), None).unwrap_err();
        assert_eq!(refused.problems.len(), 1, "{refused}");
        assert!(is_retired(&refused.problems[0], "ui"), "{refused}");
        // From a directory too.
        let tmp = scratch("ui");
        std::fs::write(
            tmp.join(SOURCE_MANIFEST),
            serde_json::to_vec(&minimal_source(json!({}))).unwrap(),
        )
        .unwrap();
        std::fs::create_dir_all(tmp.join("package")).unwrap();
        std::fs::write(tmp.join("package/package.json"), package_json().1).unwrap();
        std::fs::create_dir_all(tmp.join("ui/assets")).unwrap();
        std::fs::write(tmp.join("ui/assets/x.js"), b"export {};").unwrap();
        let refused = pack(&VersionFiles::from_dir(&tmp).unwrap(), None).unwrap_err();
        assert!(refused.problems.iter().any(|p| is_retired(p, "ui")), "{refused}");
        assert!(refused.to_string().contains(UI_CODE_RETIRED_DETAIL));
    }

    #[test]
    fn source_paths_are_checked() {
        let files = version(
            &minimal_source(json!({})),
            vec![
                ("package/../x.json".to_owned(), b"{}".to_vec()),
                ("notes.txt".to_owned(), b"x".to_vec()),
            ],
        );
        let refused = pack(&files, None).unwrap_err();
        assert_eq!(
            refused.problems.iter().filter(|p| p.code == Code::Path).count(),
            2,
            "{refused}"
        );
    }

    /// spec p4/11: a `wasm/` source is pinned by its entry's `sha256` and served; a path no source
    /// has and a source no entry names are refused.
    #[test]
    fn wasm_components_are_pinned_and_served() {
        let component = b"\0asm\x0d\0\x01\0".to_vec();
        let source = minimal_source(json!({
            "wasmComponents": [{"key": "checks", "path": "wasm/checks.wasm", "world": "kn:extension/write@1.0.0"}]
        }));
        let packed = pack(
            &version(&source, vec![("wasm/checks.wasm".to_owned(), component.clone())]),
            None,
        )
        .unwrap();
        assert_eq!(
            packed.manifest()["wasmComponents"][0]["sha256"],
            json!(sha256_hex(&component))
        );
        let served = packed.serve("/wasm/checks.wasm", false).unwrap();
        assert!(packed.serve("/.well-known/wasm/checks.wasm", true).is_some());
        assert!(packed.serve("/.well-known/kn-package.json", true).is_some());
        assert_eq!(served.headers()[header::CONTENT_TYPE], "application/wasm");
        assert_eq!(packed.wasm_files().count(), 1);

        let missing = pack(&version(&source, vec![]), None).unwrap_err();
        assert!(
            missing
                .problems
                .iter()
                .any(|p| p.code == Code::Wasm && p.pointer == "/wasmComponents/0/path"),
            "{missing}"
        );
        let stray = pack(
            &version(
                &source,
                vec![
                    ("wasm/checks.wasm".to_owned(), component),
                    ("wasm/other.wasm".to_owned(), b"x".to_vec()),
                    ("wasm/notes.txt".to_owned(), b"x".to_vec()),
                ],
            ),
            None,
        )
        .unwrap_err();
        assert_eq!(
            stray.problems.iter().filter(|p| p.code == Code::Wasm).count(),
            3,
            "{stray}"
        );
    }

    #[test]
    fn canonical_json_sorts_by_utf16_code_units() {
        // U+E000 sorts before U+1F600 in UTF-8 byte order but after it in UTF-16 (RFC 8785 §3.2.3).
        let value = json::parse("{\"\u{1F600}\": 1, \"\u{E000}\": 2, \"a\": \"\\u0001\\n\"}".as_bytes()).unwrap();
        assert_eq!(
            json::canonical(&value),
            "{\"a\":\"\\u0001\\n\",\"\u{1F600}\":1,\"\u{E000}\":2}"
        );
        assert!(json::parse(b"{\"a\": 1, \"a\": 2}").is_err());
    }
}
