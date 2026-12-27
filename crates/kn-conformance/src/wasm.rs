//! `version.wasm-components` (kn-dev spec p4/10 C30, spec p4/11 → The conformance stub): each
//! component's imports and exports against kn-protocol's `wit/vectors/` rules.
//!
//! This is kn-core's code gate (`crates/core-wasm/src/check.rs`) on the same two crates,
//! `wasmparser` 0.261 (validation) and `wit-parser` 0.261 (the world), in its order: a component at
//! all, the static caps and the pool's per-component maxima, validation, the world, the exports,
//! the imports. The caps are the platform defaults (spec p4/11 → Install checks); a tenant's lower
//! setting is the platform's to apply at install. The test `wasm::tests::vectors` holds it to
//! kn-protocol's `wit/vectors/vectors.json` (read in place through the link `protocol/wit`), which
//! kn-core's `check::tests::vectors` runs too. A JavaScript bundle gets the static part only: UTF-8
//! and no `import` declaration; its compile is the engine's.
//!
//! A refusal's detail names an import, an export or a limit. It never holds code bytes.

use std::sync::OnceLock;

use wasmparser::{Encoding, Parser, Payload, Validator, WasmFeatures};
use wit_parser::decoding::{DecodedWasm, decode};
use wit_parser::{Function, InterfaceId, Resolve, Type, TypeDefKind, WorldItem, WorldKey};

/// kn-core's hard caps and pool maxima (`crates/core-wasm/src/caps.rs`), the ones the check reads.
mod caps {
    /// A refusal's detail, at most.
    pub(super) const MESSAGE_CHARS: usize = 1000;
    /// One slot's memory, MiB.
    pub(super) const MEMORY_MIB: u64 = 512;
    /// One slot's memory, bytes.
    pub(super) const SLOT_MEMORY_BYTES: usize = (MEMORY_MIB as usize) << 20;
    /// Memories per component.
    pub(super) const MEMORIES_PER_COMPONENT: u32 = 1;
    /// Tables per component.
    pub(super) const TABLES_PER_COMPONENT: u32 = 8;
    /// Core instances per component.
    pub(super) const CORE_INSTANCES_PER_COMPONENT: u32 = 32;
    /// A table's initial elements.
    pub(super) const TABLE_ELEMENTS: usize = 100_000;
}

/// The static caps (`wasm.compile.*` defaults, kn-core `limits::StaticCaps::default()`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StaticCaps {
    /// The code sections together.
    pub code_bytes: u64,
    /// Functions.
    pub functions: u64,
    /// One function body.
    pub function_bytes: u64,
    /// Locals in one function.
    pub locals: u64,
}

impl Default for StaticCaps {
    fn default() -> Self {
        Self {
            code_bytes: 4_194_304,
            functions: 20_000,
            function_bytes: 524_288,
            locals: 10_000,
        }
    }
}

/// The worlds this platform offers. A minor version joins the list.
pub const WORLDS: [&str; 1] = ["kn:extension/write@1.0.0"];

/// The WASI patch level the host links (`wasi:*@0.2.<n>`): wasmtime-wasi's.
pub const WASI_PATCH: u64 = 12;

/// The interfaces a component may import, without their versions (kn-protocol `wit/README.md` →
/// Allowed imports). `kn:extension` at `1.x`, WASI at `0.2.x` up to [`WASI_PATCH`]. The linker
/// links exactly these.
pub const ALLOWED_IMPORTS: [&str; 24] = [
    "kn:extension/types",
    "kn:extension/log",
    "kn:extension/records",
    "kn:extension/write-context",
    "wasi:cli/environment",
    "wasi:cli/exit",
    "wasi:cli/stdin",
    "wasi:cli/stdout",
    "wasi:cli/stderr",
    "wasi:cli/terminal-input",
    "wasi:cli/terminal-output",
    "wasi:cli/terminal-stdin",
    "wasi:cli/terminal-stdout",
    "wasi:cli/terminal-stderr",
    "wasi:clocks/wall-clock",
    "wasi:clocks/monotonic-clock",
    "wasi:random/random",
    "wasi:random/insecure",
    "wasi:random/insecure-seed",
    "wasi:io/error",
    "wasi:io/poll",
    "wasi:io/streams",
    "wasi:filesystem/types",
    "wasi:filesystem/preopens",
];

/// Why code is refused: `meta.problem` of `INVALID_WASM_COMPONENT`, and a plan blocker's code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    /// Not a valid component, a core module, past a static cap or the pool's maxima; a bundle
    /// that is not UTF-8, has an `import` declaration or does not compile.
    ComponentInvalid,
    /// The declared `world` is not one this platform offers.
    WorldUnsupported,
    /// The world's exports are missing or have other types.
    WorldMismatch,
    /// An import outside [`ALLOWED_IMPORTS`].
    ImportNotAllowed,
}

impl Code {
    /// The catalog code.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ComponentInvalid => "WASM_COMPONENT_INVALID",
            Self::WorldUnsupported => "WASM_WORLD_UNSUPPORTED",
            Self::WorldMismatch => "WASM_WORLD_MISMATCH",
            Self::ImportNotAllowed => "WASM_IMPORT_NOT_ALLOWED",
        }
    }
}

/// A refusal.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{}: {detail}", code.as_str())]
pub struct Refusal {
    /// The check code.
    pub code: Code,
    /// What is wrong: an import, an export or a limit. Never code bytes.
    pub detail: String,
}

fn refuse<T>(code: Code, detail: impl Into<String>) -> Result<T, Refusal> {
    let mut detail: String = detail.into();
    if detail.chars().count() > caps::MESSAGE_CHARS {
        detail = detail.chars().take(caps::MESSAGE_CHARS).collect();
    }
    Err(Refusal { code, detail })
}

/// What a `wasmComponents[]` entry's `type` says the bytes are. The host never guesses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A WebAssembly component.
    Component,
    /// A JavaScript bundle, run on the engine.
    Javascript,
}

/// The manifest's declaration of the code.
#[derive(Clone, Copy, Debug)]
pub struct Declared<'a> {
    /// `wasmComponents[].world`.
    pub world: &'a str,
    /// `wasmComponents[].type`.
    pub kind: Kind,
    /// The static caps to apply.
    pub caps: StaticCaps,
}

impl<'a> Declared<'a> {
    /// A component of `world` under the default static caps.
    #[must_use]
    pub fn component(world: &'a str) -> Self {
        Self {
            world,
            kind: Kind::Component,
            caps: StaticCaps::default(),
        }
    }
}

/// What a passing check measured.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Checked {
    /// The bytes of the code sections.
    pub code_bytes: u64,
    /// The functions.
    pub functions: u64,
}

/// The features a component may use: what the engine's config enables. Everything the guest SDKs
/// do not need is off (threads, shared memory, `memory64`, GC, exceptions, stack switching, wide
/// arithmetic, custom page sizes, component-model async).
#[must_use]
pub fn features() -> WasmFeatures {
    WasmFeatures::MUTABLE_GLOBAL
        | WasmFeatures::SATURATING_FLOAT_TO_INT
        | WasmFeatures::SIGN_EXTENSION
        | WasmFeatures::REFERENCE_TYPES
        | WasmFeatures::CALL_INDIRECT_OVERLONG
        | WasmFeatures::MULTI_VALUE
        | WasmFeatures::BULK_MEMORY
        | WasmFeatures::BULK_MEMORY_OPT
        | WasmFeatures::SIMD
        | WasmFeatures::RELAXED_SIMD
        | WasmFeatures::TAIL_CALL
        | WasmFeatures::FLOATS
        | WasmFeatures::MULTI_MEMORY
        | WasmFeatures::EXTENDED_CONST
        | WasmFeatures::COMPONENT_MODEL
}

/// Checks `code` against its declaration.
///
/// # Errors
///
/// The [`Refusal`], with its code and a detail.
pub fn check(code: &[u8], declared: &Declared<'_>) -> Result<Checked, Refusal> {
    match declared.kind {
        Kind::Component => component(code, declared),
        Kind::Javascript => bundle(code, declared),
    }
}

fn component(code: &[u8], declared: &Declared<'_>) -> Result<Checked, Refusal> {
    let caps = declared.caps;
    let checked = structure(code, &caps)?;
    if let Err(error) = Validator::new_with_features(features()).validate_all(code) {
        return refuse(
            Code::ComponentInvalid,
            format!("not a valid component: {}", error.message()),
        );
    }
    if !WORLDS.contains(&declared.world) {
        return refuse(
            Code::WorldUnsupported,
            format!("this platform does not offer '{}'", printable(declared.world)),
        );
    }
    let (resolve, world) = match decode(code) {
        Ok(DecodedWasm::Component(resolve, world)) => (resolve, world),
        Ok(DecodedWasm::WitPackage(..)) => return refuse(Code::ComponentInvalid, "a WIT package, not a component"),
        Err(error) => return refuse(Code::ComponentInvalid, format!("its world cannot be read: {error}")),
    };
    let world = &resolve.worlds[world];
    let reference = reference();
    for interface in ["hooks", "validators"] {
        let wanted = reference.interface(interface);
        let found = world.exports.iter().find_map(|(key, _)| match key {
            WorldKey::Interface(id) if export_matches(&resolve, *id, interface) => Some(*id),
            _ => None,
        });
        let Some(found) = found else {
            return refuse(
                Code::WorldMismatch,
                format!("does not export 'kn:extension/{interface}@1'"),
            );
        };
        for (name, function) in &reference.resolve.interfaces[wanted].functions {
            let Some(theirs) = resolve.interfaces[found].functions.get(name) else {
                return refuse(Code::WorldMismatch, format!("'{interface}' does not export '{name}'"));
            };
            if !same_function(&reference.resolve, function, &resolve, theirs) {
                return refuse(
                    Code::WorldMismatch,
                    format!("'{interface}.{name}' does not have the world's type"),
                );
            }
        }
    }
    for (key, item) in &world.imports {
        let name = match (key, item) {
            (WorldKey::Interface(id), WorldItem::Interface { .. }) => resolve.id_of(*id),
            _ => None,
        };
        let Some(name) = name else {
            return refuse(
                Code::ImportNotAllowed,
                format!(
                    "imports '{}', which is no interface",
                    printable(&resolve.name_world_key(key))
                ),
            );
        };
        if !import_allowed(&name) {
            return refuse(Code::ImportNotAllowed, format!("imports '{}'", printable(&name)));
        }
    }
    Ok(checked)
}

/// The parse-only pass: a component at all, the static caps and the pool's per-component maxima.
fn structure(code: &[u8], caps: &StaticCaps) -> Result<Checked, Refusal> {
    let mut checked = Checked::default();
    let mut first = true;
    let mut memories = 0u32;
    let mut tables = 0u32;
    let mut core_instances = 0u32;
    for payload in Parser::new(0).parse_all(code) {
        let payload = match payload {
            Ok(payload) => payload,
            Err(error) => return refuse(Code::ComponentInvalid, format!("not WebAssembly: {}", error.message())),
        };
        if first {
            first = false;
            match payload {
                Payload::Version {
                    encoding: Encoding::Component,
                    ..
                } => continue,
                Payload::Version {
                    encoding: Encoding::Module,
                    ..
                } => {
                    return refuse(Code::ComponentInvalid, "a core WebAssembly module, not a component");
                }
                _ => return refuse(Code::ComponentInvalid, "not WebAssembly"),
            }
        }
        match payload {
            Payload::CodeSectionStart { count, size, .. } => {
                checked.code_bytes += u64::from(size);
                checked.functions += u64::from(count);
                if checked.code_bytes > caps.code_bytes {
                    return refuse(
                        Code::ComponentInvalid,
                        format!("its code is over {} bytes", caps.code_bytes),
                    );
                }
                if checked.functions > caps.functions {
                    return refuse(
                        Code::ComponentInvalid,
                        format!("it has over {} functions", caps.functions),
                    );
                }
            }
            Payload::CodeSectionEntry(body) => {
                let size = body.range().end.saturating_sub(body.range().start);
                if size > caps.function_bytes {
                    return refuse(
                        Code::ComponentInvalid,
                        format!("a function is over {} bytes", caps.function_bytes),
                    );
                }
                let mut locals = 0u64;
                let reader = body.get_locals_reader().map_err(|e| invalid(&e))?;
                for local in reader {
                    let (count, _) = local.map_err(|e| invalid(&e))?;
                    locals += u64::from(count);
                    if locals > caps.locals {
                        return refuse(
                            Code::ComponentInvalid,
                            format!("a function has over {} locals", caps.locals),
                        );
                    }
                }
            }
            Payload::MemorySection(reader) => {
                for memory in reader {
                    let memory = memory.map_err(|e| invalid(&e))?;
                    memories += 1;
                    let pages = (caps::SLOT_MEMORY_BYTES as u64) >> 16;
                    if memory.initial > pages {
                        return refuse(
                            Code::ComponentInvalid,
                            format!("its memory starts over {} MiB", caps::MEMORY_MIB),
                        );
                    }
                }
            }
            Payload::TableSection(reader) => {
                for table in reader {
                    let table = table.map_err(|e| invalid(&e))?;
                    tables += 1;
                    if table.ty.initial > caps::TABLE_ELEMENTS as u64 {
                        return refuse(
                            Code::ComponentInvalid,
                            format!("a table starts over {} elements", caps::TABLE_ELEMENTS),
                        );
                    }
                }
            }
            Payload::InstanceSection(reader) => core_instances += reader.count(),
            _ => {}
        }
    }
    if first {
        return refuse(Code::ComponentInvalid, "not WebAssembly");
    }
    if memories > caps::MEMORIES_PER_COMPONENT {
        return refuse(
            Code::ComponentInvalid,
            format!(
                "it has {memories} memories; a component has at most {}",
                caps::MEMORIES_PER_COMPONENT
            ),
        );
    }
    if tables > caps::TABLES_PER_COMPONENT {
        return refuse(
            Code::ComponentInvalid,
            format!(
                "it has {tables} tables; a component has at most {}",
                caps::TABLES_PER_COMPONENT
            ),
        );
    }
    if core_instances > caps::CORE_INSTANCES_PER_COMPONENT {
        return refuse(
            Code::ComponentInvalid,
            format!(
                "it has {core_instances} core instances; a component has at most {}",
                caps::CORE_INSTANCES_PER_COMPONENT
            ),
        );
    }
    Ok(checked)
}

fn invalid(error: &wasmparser::BinaryReaderError) -> Refusal {
    Refusal {
        code: Code::ComponentInvalid,
        detail: format!("not a valid component: {}", error.message()),
    }
}

/// A guest-chosen name, made safe to show: printable ASCII, at most 128 characters.
fn printable(name: &str) -> String {
    name.chars()
        .take(128)
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .collect()
}

/// Whether `name` (`ns:pkg/iface@version`) is an allowed import.
#[must_use]
pub fn import_allowed(name: &str) -> bool {
    let Some((interface, version)) = name.split_once('@') else {
        return false;
    };
    if !ALLOWED_IMPORTS.contains(&interface) {
        return false;
    }
    let mut parts = version.split('.').map(str::parse::<u64>);
    let (Some(Ok(major)), Some(Ok(minor)), Some(Ok(patch)), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if interface.starts_with("kn:extension/") {
        major == 1 && minor == 0
    } else {
        major == 0 && minor == 2 && patch <= WASI_PATCH
    }
}

fn export_matches(resolve: &Resolve, id: InterfaceId, interface: &str) -> bool {
    let Some(name) = resolve.id_of(id) else {
        return false;
    };
    let Some((path, version)) = name.split_once('@') else {
        return false;
    };
    path == format!("kn:extension/{interface}") && version.starts_with("1.")
}

/// The world's own types: the vendored WIT of kn-protocol.
struct Reference {
    resolve: Resolve,
}

impl Reference {
    #[allow(clippy::expect_used)] // The vendored WIT is checked by this crate's tests.
    fn interface(&self, name: &str) -> InterfaceId {
        self.resolve
            .interfaces
            .iter()
            .find(|(id, i)| {
                i.name.as_deref() == Some(name)
                    && self.resolve.id_of(*id).is_some_and(|n| n.starts_with("kn:extension/"))
            })
            .map(|(id, _)| id)
            .expect("the vendored WIT has the world's interfaces")
    }
}

/// The vendored WIT files, by name.
pub const WIT: [(&str, &str); 9] = [
    ("types.wit", include_str!("../protocol/wit/kn-extension/types.wit")),
    ("log.wit", include_str!("../protocol/wit/kn-extension/log.wit")),
    ("records.wit", include_str!("../protocol/wit/kn-extension/records.wit")),
    ("hooks.wit", include_str!("../protocol/wit/kn-extension/hooks.wit")),
    (
        "validators.wit",
        include_str!("../protocol/wit/kn-extension/validators.wit"),
    ),
    ("write.wit", include_str!("../protocol/wit/kn-extension/write.wit")),
    (
        "write-context.wit",
        include_str!("../protocol/wit/kn-extension/write-context.wit"),
    ),
    (
        "javascript.wit",
        include_str!("../protocol/wit/kn-extension/javascript.wit"),
    ),
    (
        "js-engine.wit",
        include_str!("../protocol/wit/kn-extension/js-engine.wit"),
    ),
];

#[allow(clippy::expect_used)] // The vendored WIT is checked by this crate's tests.
fn reference() -> &'static Reference {
    static REFERENCE: OnceLock<Reference> = OnceLock::new();
    REFERENCE.get_or_init(|| {
        let mut map = wit_parser::SourceMap::new();
        for (name, text) in WIT {
            map.push_str(name, text);
        }
        let group = map.parse().map_err(|(_, e)| e).expect("the vendored WIT parses");
        let mut resolve = Resolve::default();
        resolve.push_group(group).expect("the vendored WIT resolves");
        Reference { resolve }
    })
}

fn same_function(a: &Resolve, fa: &Function, b: &Resolve, fb: &Function) -> bool {
    fa.params.len() == fb.params.len()
        && fa
            .params
            .iter()
            .zip(&fb.params)
            .all(|(pa, pb)| pa.name == pb.name && same_type(a, &pa.ty, b, &pb.ty, 0))
        && match (&fa.result, &fb.result) {
            (None, None) => true,
            (Some(ra), Some(rb)) => same_type(a, ra, b, rb, 0),
            _ => false,
        }
}

fn same_optional(a: &Resolve, ta: Option<&Type>, b: &Resolve, tb: Option<&Type>, depth: u32) -> bool {
    match (ta, tb) {
        (None, None) => true,
        (Some(ta), Some(tb)) => same_type(a, ta, b, tb, depth),
        _ => false,
    }
}

/// Structural equality of two types of two resolves: names of fields and cases count, names of
/// the types themselves do not (an alias is its target).
fn same_type(a: &Resolve, ta: &Type, b: &Resolve, tb: &Type, depth: u32) -> bool {
    if depth > 32 {
        return false;
    }
    let depth = depth + 1;
    match (ta, tb) {
        (Type::Id(ia), Type::Id(ib)) => match (&a.types[*ia].kind, &b.types[*ib].kind) {
            (TypeDefKind::Type(inner), _) => same_type(a, inner, b, tb, depth),
            (_, TypeDefKind::Type(inner)) => same_type(a, ta, b, inner, depth),
            (TypeDefKind::Record(ra), TypeDefKind::Record(rb)) => {
                ra.fields.len() == rb.fields.len()
                    && ra
                        .fields
                        .iter()
                        .zip(&rb.fields)
                        .all(|(x, y)| x.name == y.name && same_type(a, &x.ty, b, &y.ty, depth))
            }
            (TypeDefKind::Variant(va), TypeDefKind::Variant(vb)) => {
                va.cases.len() == vb.cases.len()
                    && va
                        .cases
                        .iter()
                        .zip(&vb.cases)
                        .all(|(x, y)| x.name == y.name && same_optional(a, x.ty.as_ref(), b, y.ty.as_ref(), depth))
            }
            (TypeDefKind::Enum(ea), TypeDefKind::Enum(eb)) => {
                ea.cases.len() == eb.cases.len() && ea.cases.iter().zip(&eb.cases).all(|(x, y)| x.name == y.name)
            }
            (TypeDefKind::Option(x), TypeDefKind::Option(y)) | (TypeDefKind::List(x), TypeDefKind::List(y)) => {
                same_type(a, x, b, y, depth)
            }
            (TypeDefKind::Result(x), TypeDefKind::Result(y)) => {
                same_optional(a, x.ok.as_ref(), b, y.ok.as_ref(), depth)
                    && same_optional(a, x.err.as_ref(), b, y.err.as_ref(), depth)
            }
            (TypeDefKind::Tuple(x), TypeDefKind::Tuple(y)) => {
                x.types.len() == y.types.len()
                    && x.types.iter().zip(&y.types).all(|(x, y)| same_type(a, x, b, y, depth))
            }
            _ => false,
        },
        (Type::Id(ia), _) => match &a.types[*ia].kind {
            TypeDefKind::Type(inner) => same_type(a, inner, b, tb, depth),
            _ => false,
        },
        (_, Type::Id(ib)) => match &b.types[*ib].kind {
            TypeDefKind::Type(inner) => same_type(a, ta, b, inner, depth),
            _ => false,
        },
        _ => ta == tb,
    }
}

fn bundle(code: &[u8], declared: &Declared<'_>) -> Result<Checked, Refusal> {
    let Ok(source) = std::str::from_utf8(code) else {
        return refuse(Code::ComponentInvalid, "a JavaScript bundle is UTF-8");
    };
    if let Some(line) = import_declaration(source) {
        return refuse(
            Code::ComponentInvalid,
            format!("a bundle is one module without 'import' (line {line})"),
        );
    }
    if !WORLDS.contains(&declared.world) {
        return refuse(
            Code::WorldUnsupported,
            format!("this platform does not offer '{}'", printable(declared.world)),
        );
    }
    // The engine's `compile` is the rest of a bundle's check (its syntax, its exports, the compile
    // limits): `Sandbox::compile_bundle` runs it, in the sandbox.
    Ok(Checked {
        code_bytes: code.len() as u64,
        functions: 0,
    })
}

/// The line of the first `import` declaration of `source`, skipping comments, strings and
/// template text. `import(` and `import.meta` are expressions, not declarations.
fn import_declaration(source: &str) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut i = 0;
    let mut line = 1;
    while i < bytes.len() {
        let c = bytes[i];
        match c {
            b'\n' => {
                line += 1;
                i += 1;
            }
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i < bytes.len() && !(bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/')) {
                    if bytes[i] == b'\n' {
                        line += 1;
                    }
                    i += 1;
                }
                i += 2;
            }
            b'"' | b'\'' | b'`' => {
                i += 1;
                while i < bytes.len() && bytes[i] != c {
                    if bytes[i] == b'\\' {
                        i += 1;
                    }
                    if bytes.get(i) == Some(&b'\n') {
                        line += 1;
                    }
                    i += 1;
                }
                i += 1;
            }
            _ if c.is_ascii_alphanumeric() || c == b'_' || c == b'$' || c >= 0x80 => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$' || bytes[i] >= 0x80)
                {
                    i += 1;
                }
                let after_dot = start > 0 && bytes[start - 1] == b'.';
                if &bytes[start..i] == b"import" && !after_dot {
                    let mut j = i;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if !matches!(bytes.get(j), Some(b'(' | b'.' | b':')) {
                        return Some(line);
                    }
                }
            }
            _ => {
                i += 1;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use serde_json::Value;

    use super::*;

    const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/protocol/wit/vectors");

    fn vector(file: &str) -> Vec<u8> {
        std::fs::read(format!("{VECTORS}/{file}")).unwrap()
    }

    /// C30 `version.wasm-components`: every kn-protocol `wit/vectors/` case gives its expected
    /// code, as kn-core's `check::tests::vectors` does.
    #[test]
    fn vectors() {
        let index: Value = serde_json::from_slice(&vector("vectors.json")).unwrap();
        let vectors = index["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 12);
        for v in vectors {
            let name = v["name"].as_str().unwrap();
            let bytes = vector(v["file"].as_str().unwrap());
            assert_eq!(
                crate::version::sha256_hex(&bytes),
                v["sha256"].as_str().unwrap(),
                "{name}: the vendored bytes"
            );
            let kind = if v["declared"]["type"] == "javascript" {
                Kind::Javascript
            } else {
                Kind::Component
            };
            let declared = Declared {
                world: v["declared"]["world"].as_str().unwrap(),
                kind,
                caps: StaticCaps::default(),
            };
            let result = check(&bytes, &declared);
            let code = result.as_ref().map_or_else(|r| r.code.as_str(), |_| "ok");
            assert_eq!(code, v["expect"].as_str().unwrap(), "{name}: {result:?}");
            if let Some(detail) = v["detail"].as_str() {
                assert!(result.unwrap_err().detail.contains(detail), "{name}");
            }
        }
    }
}
