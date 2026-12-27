//! A test sandbox for the built guests: wasmtime with fuel, the wasm stack of kn-core's sandbox
//! and a memory cap, a fixed wall clock, and `log` and `records` backed by plain data.
//!
//! It links all of WASI preview 2, which the platform does not: [`imports`] is what a test
//! compares with the platform's allow-list.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use wasmparser::{Parser, Payload};
use wasmtime::component::{Component, HasSelf, Linker, ResourceTable};
use wasmtime::{Config, Engine, ResourceLimiter, Store};
use wasmtime_wasi::clocks::HostWallClock;
use wasmtime_wasi::{WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};
use wit_parser::decoding::{DecodedWasm, decode};
use wit_parser::{WorldItem, WorldKey};

/// The world `kn:extension/js-engine`, as a host calls it.
#[allow(missing_docs, reason = "wasmtime's bindgen output")]
pub mod engine {
    wasmtime::component::bindgen!({
        world: "js-engine",
        path: "../../kn-extension/wit/kn-extension",
    });
}

/// The world `kn:extension/write`, as a host calls it.
#[allow(missing_docs, reason = "wasmtime's bindgen output")]
pub mod write {
    wasmtime::component::bindgen!({
        world: "write",
        path: "../../kn-extension/wit/kn-extension",
        with: {
            "kn:extension/types": super::engine::kn::extension::types,
            "kn:extension/log": super::engine::kn::extension::log,
            "kn:extension/records": super::engine::kn::extension::records,
            "kn:extension/write-context": super::engine::kn::extension::write_context,
        },
    });
}

pub use engine::kn::extension::log::Level;
pub use engine::kn::extension::records::ReadError;
pub use engine::kn::extension::types::{Caller, CallerKind, DeleteVerdict, Operation, Problem, SaveVerdict, Write};

/// The interfaces a module's code may import, without their versions: kn-protocol
/// `wit/README.md` → Allowed imports, and kn-core `core_wasm::check::ALLOWED_IMPORTS`.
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

/// The WASI patch level kn-core's sandbox links (`core_wasm::check::WASI_PATCH`).
pub const WASI_PATCH: u64 = 12;

/// The wasm stack of kn-core's sandbox (`core_wasm::caps::WASM_STACK_BYTES`).
pub const WASM_STACK_BYTES: usize = 1 << 20;

/// What a call may use, and what its reads find.
#[derive(Clone, Debug)]
pub struct Options {
    /// The call's fuel. The default is the platform's default for a write.
    pub fuel: u64,
    /// The call's linear memory, in bytes. The default is the platform's default for a write.
    pub memory: usize,
    /// What the wall clock reads, since the Unix epoch.
    pub now: Duration,
    /// Whether the write is an atomic preview.
    pub dry_run: bool,
    /// What `records` answers, by collection: its records (each a JSON text with an `id`), or
    /// the read error. A collection that is not listed is `not-declared`.
    pub collections: BTreeMap<String, Result<Vec<String>, ReadError>>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            fuel: 500_000_000,
            memory: 64 << 20,
            // 2026-11-12T09:30:00.123456Z
            now: Duration::new(1_794_475_800, 123_456_000),
            dry_run: false,
            collections: BTreeMap::new(),
        }
    }
}

/// One call's state.
pub struct Host {
    wasi: WasiCtx,
    table: ResourceTable,
    memory: usize,
    dry_run: bool,
    collections: BTreeMap<String, Result<Vec<String>, ReadError>>,
    /// The `log` lines the guest wrote.
    pub logs: Vec<(Level, String)>,
    /// The reads the guest made: `get <collection> <id>` or `find <collection> <filter> <limit>`.
    pub reads: Vec<String>,
    /// Whether the memory cap refused a growth: how the platform knows a call ran out of memory,
    /// whatever the guest then answered.
    pub memory_denied: bool,
}

impl WasiView for Host {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl ResourceLimiter for Host {
    fn memory_growing(&mut self, _: usize, desired: usize, _: Option<usize>) -> wasmtime::Result<bool> {
        if desired > self.memory {
            self.memory_denied = true;
            return Ok(false);
        }
        Ok(true)
    }

    fn table_growing(&mut self, _: usize, desired: usize, _: Option<usize>) -> wasmtime::Result<bool> {
        Ok(desired <= 100_000)
    }
}

impl engine::kn::extension::types::Host for Host {}

impl engine::kn::extension::write_context::Host for Host {
    fn dry_run(&mut self) -> bool {
        self.dry_run
    }
}

impl engine::kn::extension::log::Host for Host {
    fn write(&mut self, level: Level, message: String) {
        self.logs.push((level, message));
    }
}

impl engine::kn::extension::records::Host for Host {
    fn get(&mut self, collection: String, id: String) -> Result<Option<String>, ReadError> {
        self.reads.push(format!("get {collection} {id}"));
        let records = self
            .collections
            .get(&collection)
            .cloned()
            .unwrap_or(Err(ReadError::NotDeclared))?;
        let needle = format!("\"id\":\"{id}\"");
        Ok(records.into_iter().find(|record| record.contains(&needle)))
    }

    fn find(&mut self, collection: String, filter: String, limit: u32) -> Result<Vec<String>, ReadError> {
        self.reads.push(format!("find {collection} {filter} {limit}"));
        if filter == "bad" {
            return Err(ReadError::InvalidFilter("no field 'bad'".to_owned()));
        }
        let records = self
            .collections
            .get(&collection)
            .cloned()
            .unwrap_or(Err(ReadError::NotDeclared))?;
        Ok(records.into_iter().take(limit as usize).collect())
    }
}

struct Fixed(Duration);

impl HostWallClock for Fixed {
    fn resolution(&self) -> Duration {
        Duration::from_micros(1)
    }

    fn now(&self) -> Duration {
        self.0
    }
}

/// One compiled guest.
pub struct Sandbox {
    engine: Engine,
    component: Component,
    linker: Linker<Host>,
}

impl Sandbox {
    /// Compiles `wasm`, a component.
    ///
    /// # Errors
    ///
    /// The bytes are no component wasmtime compiles.
    pub fn new(wasm: &[u8]) -> Result<Self> {
        let mut config = Config::new();
        config
            .consume_fuel(true)
            .max_wasm_stack(WASM_STACK_BYTES)
            .cranelift_nan_canonicalization(true);
        let engine = Engine::new(&config)?;
        let component = Component::new(&engine, wasm)?;
        let mut linker = Linker::new(&engine);
        wasmtime_wasi::p2::add_to_linker_sync(&mut linker)?;
        engine::kn::extension::log::add_to_linker::<Host, HasSelf<Host>>(&mut linker, |host| host)?;
        engine::kn::extension::records::add_to_linker::<Host, HasSelf<Host>>(&mut linker, |host| host)?;
        engine::kn::extension::write_context::add_to_linker::<Host, HasSelf<Host>>(&mut linker, |host| host)?;
        Ok(Self {
            engine,
            component,
            linker,
        })
    }

    /// A store for one call.
    ///
    /// # Errors
    ///
    /// wasmtime refuses the fuel.
    pub fn store(&self, options: Options) -> Result<Store<Host>> {
        let host = Host {
            wasi: WasiCtxBuilder::new().wall_clock(Fixed(options.now)).build(),
            table: ResourceTable::new(),
            memory: options.memory,
            dry_run: options.dry_run,
            collections: options.collections,
            logs: Vec::new(),
            reads: Vec::new(),
            memory_denied: false,
        };
        let mut store = Store::new(&self.engine, host);
        store.limiter(|host| host);
        store.set_fuel(options.fuel)?;
        Ok(store)
    }

    /// A fresh instance of the engine, as every call gets.
    ///
    /// # Errors
    ///
    /// The component is not of the world `js-engine`.
    pub fn engine(&self, store: &mut Store<Host>) -> Result<engine::JsEngine> {
        Ok(engine::JsEngine::instantiate(store, &self.component, &self.linker)?)
    }

    /// A fresh instance of a module's component.
    ///
    /// # Errors
    ///
    /// The component is not of the world `write`.
    pub fn write(&self, store: &mut Store<Host>) -> Result<write::Write> {
        Ok(write::Write::instantiate(store, &self.component, &self.linker)?)
    }
}

/// The interfaces `wasm` imports, with their versions, in the component's order.
///
/// # Errors
///
/// The bytes are no component, or it imports something that is no interface.
pub fn imports(wasm: &[u8]) -> Result<Vec<String>> {
    let (resolve, world) = match decode(wasm)? {
        DecodedWasm::Component(resolve, world) => (resolve, world),
        DecodedWasm::WitPackage(..) => bail!("a WIT package, not a component"),
    };
    resolve.worlds[world]
        .imports
        .iter()
        .map(|(key, item)| match (key, item) {
            (WorldKey::Interface(id), WorldItem::Interface { .. }) => {
                resolve.id_of(*id).context("an import without a name")
            }
            _ => bail!("imports '{}', which is no interface", resolve.name_world_key(key)),
        })
        .collect()
}

/// What kn-core's check measures of a component (`core_wasm::check`): the per-component maxima
/// of its pool and the static caps of `wasm.compile.*`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Shape {
    /// The linear memories of all core modules.
    pub memories: u32,
    /// The largest initial size of a memory, in 64 KiB pages.
    pub initial_memory_pages: u64,
    /// The tables of all core modules.
    pub tables: u32,
    /// The largest initial size of a table, in elements.
    pub largest_table: u64,
    /// The core instances.
    pub core_instances: u32,
    /// The bytes of the code sections.
    pub code_bytes: u64,
    /// The functions.
    pub functions: u64,
    /// The largest function body, in bytes.
    pub largest_function_bytes: u64,
    /// The most locals one function declares.
    pub most_locals: u64,
}

/// Measures `wasm`, a component.
///
/// # Errors
///
/// The bytes do not parse.
pub fn shape(wasm: &[u8]) -> Result<Shape> {
    let mut shape = Shape::default();
    for payload in Parser::new(0).parse_all(wasm) {
        match payload? {
            Payload::CodeSectionStart { count, size, .. } => {
                shape.code_bytes += u64::from(size);
                shape.functions += u64::from(count);
            }
            Payload::CodeSectionEntry(body) => {
                let size = body.range().end.saturating_sub(body.range().start);
                shape.largest_function_bytes = shape.largest_function_bytes.max(size);
                let mut locals = 0u64;
                for local in body.get_locals_reader()? {
                    locals += u64::from(local?.0);
                }
                shape.most_locals = shape.most_locals.max(locals);
            }
            Payload::MemorySection(reader) => {
                for memory in reader {
                    shape.memories += 1;
                    shape.initial_memory_pages = shape.initial_memory_pages.max(memory?.initial);
                }
            }
            Payload::TableSection(reader) => {
                for table in reader {
                    shape.tables += 1;
                    shape.largest_table = shape.largest_table.max(table?.ty.initial);
                }
            }
            Payload::InstanceSection(reader) => shape.core_instances += reader.count(),
            _ => {}
        }
    }
    Ok(shape)
}

/// Whether the platform's check allows `import` (`package:name/interface@version`): an
/// allow-listed interface, `kn:extension` at `1.x` or WASI at `0.2.x` up to [`WASI_PATCH`].
#[must_use]
pub fn allowed(import: &str) -> bool {
    let Some((name, version)) = import.split_once('@') else {
        return false;
    };
    let mut parts = version.split('.').map(str::parse::<u64>);
    let (Some(Ok(major)), Some(Ok(minor)), Some(Ok(patch)), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let version_allowed = if name.starts_with("kn:extension/") {
        major == 1
    } else {
        major == 0 && minor == 2 && patch <= WASI_PATCH
    };
    version_allowed && ALLOWED_IMPORTS.contains(&name)
}

/// A built guest: `$KN_WASM_GUESTS/<name>`, or `target/wasm-guests/<name>` of the checkout,
/// where `scripts/build-wasm-guests.sh` writes it.
///
/// # Errors
///
/// The file is not there: build the guests first.
pub fn artifact(name: &str) -> Result<Vec<u8>> {
    let directory = std::env::var_os("KN_WASM_GUESTS").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../target/wasm-guests"),
        PathBuf::from,
    );
    let path = directory.join(name);
    std::fs::read(&path).with_context(|| format!("{} is not built: run scripts/build-wasm-guests.sh", path.display()))
}

/// A `write` record for a test: an update of `orders` by a user, with `record` as `after`.
#[must_use]
pub fn write_of(operation: Operation, record: &str) -> Write {
    let record = Some(record.to_owned());
    Write {
        capability: "check".to_owned(),
        tenant_id: "0198a1b2-0000-7000-8000-000000000001".to_owned(),
        collection: "orders".to_owned(),
        operation,
        record_id: (operation != Operation::Create).then(|| "0198a1b2-0000-7000-8000-000000000002".to_owned()),
        before: if operation == Operation::Create {
            None
        } else {
            record.clone()
        },
        after: if operation == Operation::Delete { None } else { record },
        changed: vec!["name".to_owned()],
        caller: Caller {
            kind: CallerKind::PlatformAdmin,
            user_id: Some("0198a1b2-0000-7000-8000-000000000003".to_owned()),
        },
        change_source: "API".to_owned(),
        locale: "en".to_owned(),
        now: "2026-11-12T09:30:00.123456Z".to_owned(),
        settings: r#"{"limit":3}"#.to_owned(),
    }
}
