//! The QuickJS runtime and what a bundle sees in it.
//!
//! [`with`] builds the runtime on first use. The build tool calls it at pre-initialization, so a
//! call starts from a snapshot that already holds the runtime, and nothing here may read the
//! clock or randomness while it builds: a value read then would be the same in every call.
//!
//! **Globals.** QuickJS's own (the ECMAScript built-ins; no `Intl`), plus:
//!
//! - `kn.log(level, message)`: one `log` line; `level` is `debug`, `info`, `warn` or `error`.
//! - `console.log`, `info` and `debug` (lines at `info` and `debug`), `warn` and `error`.
//! - `kn.records.get(collection, id)` and `kn.records.find(collection, filter, limit)`:
//!   synchronous reads. A read error is thrown as an `Error` whose `name` is the `read-error`
//!   case in camelCase.
//!
//! **Absent** ([`ABSENT`]): no network, no timers, no module system, no host object.
//!
//! **No module loader.** A bundle is one module: the resolver refuses every specifier with a
//! `TypeError`, so a static `import` fails the compile and `import()` rejects.
//!
//! **`Math.random`** is seeded from `wasi:random` on its first use in a call. Instances of one
//! snapshot would otherwise repeat each other's sequence (kn-dev spike c §6).
//!
//! **No limits of its own.** QuickJS gets no memory limit, and on WASI it has no stack check:
//! the sandbox's memory cap and wasm stack are the only limits (→ `BUILD.md`, Limits).

use std::cell::{Cell, OnceCell, RefCell};

use rquickjs::context::intrinsic;
use rquickjs::convert::Coerced;
use rquickjs::function::{Opt, Rest};
use rquickjs::loader::{ImportAttributes, Loader, Resolver};
use rquickjs::module::Declared;
use rquickjs::{Context, Ctx, Exception, Function, Module, Object, Runtime, Value};

use crate::bindings::kn::extension::log::{self, Level};
use crate::bindings::kn::extension::records::{self, ReadError};

/// Globals a bundle must not find. QuickJS with the engine's intrinsics defines none of them today
/// (no `performance`); they are deleted all the same, so an upgrade cannot add one unseen.
pub(crate) const ABSENT: [&str; 12] = [
    "fetch",
    "XMLHttpRequest",
    "WebSocket",
    "require",
    "process",
    "Javy",
    "WebAssembly",
    "setTimeout",
    "setInterval",
    "setImmediate",
    "performance",
    "Intl",
];

/// The specifier of the module the export probe imports (→ `compile`).
pub(crate) const PROBED: &str = "kn:bundle";
/// The specifier of a module with no export.
pub(crate) const EMPTY: &str = "kn:empty";
/// The name of the probe module.
pub(crate) const PROBE: &str = "kn:probe";

thread_local! {
    static CONTEXT: OnceCell<Context> = const { OnceCell::new() };
    /// `Math.random`'s generator: none until a call first asks for a number.
    static RANDOM: RefCell<Option<fastrand::Rng>> = const { RefCell::new(None) };
    /// The bytecode the export probe imports; none outside `compile`.
    static PROBED_CODE: Cell<Option<&'static [u8]>> = const { Cell::new(None) };
}

/// Runs `f` with the context, building it first if this instance has none.
pub(crate) fn with<R>(f: impl FnOnce(&Context) -> R) -> R {
    CONTEXT.with(|context| f(context.get_or_init(build)))
}

/// Sets the bytecode the export probe may import, for the time of `f`.
pub(crate) fn probing<R>(code: &'static [u8], f: impl FnOnce() -> R) -> R {
    PROBED_CODE.set(Some(code));
    let result = f();
    PROBED_CODE.set(None);
    result
}

/// The language a bundle gets: the base objects and these. No `TextEncoder`, `WeakRef` or
/// `performance`.
type Intrinsics = (
    intrinsic::Date,
    intrinsic::Eval,
    intrinsic::RegExpCompiler,
    intrinsic::RegExp,
    intrinsic::Json,
    intrinsic::Proxy,
    intrinsic::MapSet,
    intrinsic::TypedArrays,
    intrinsic::Promise,
);

fn build() -> Context {
    let context = runtime().unwrap_or_else(|error| panic!("the QuickJS runtime does not start: {error}"));
    context
        .with(|ctx| globals(&ctx))
        .unwrap_or_else(|error| panic!("the engine's globals do not install: {error}"));
    context
}

/// A runtime with no limit of its own: the sandbox ends a bundle. QuickJS's stack check is off, so
/// an overflow is the sandbox's trap, which a bundle cannot catch (kn-dev spec p4/11 N22).
fn runtime() -> rquickjs::Result<Context> {
    let runtime = Runtime::new()?;
    runtime.set_gc_threshold(usize::MAX);
    runtime.set_memory_limit(usize::MAX);
    // Zero turns the check off.
    runtime.set_max_stack_size(0);
    runtime.set_loader(NoImports, NoImports);
    Context::custom::<Intrinsics>(&runtime)
}

fn globals<'js>(ctx: &Ctx<'js>) -> rquickjs::Result<()> {
    let globals = ctx.globals();
    for name in ABSENT {
        globals.remove(name)?;
    }

    let math: Object<'js> = globals.get("Math")?;
    math.set("random", Function::new(ctx.clone(), random)?.with_name("random")?)?;

    let kn = Object::new(ctx.clone())?;
    kn.set("log", Function::new(ctx.clone(), kn_log)?.with_name("log")?)?;
    let records = Object::new(ctx.clone())?;
    records.set("get", Function::new(ctx.clone(), records_get)?.with_name("get")?)?;
    records.set("find", Function::new(ctx.clone(), records_find)?.with_name("find")?)?;
    kn.set("records", records)?;
    globals.set("kn", kn)?;

    let console = Object::new(ctx.clone())?;
    for (name, level) in [
        ("log", Level::Info),
        ("info", Level::Info),
        ("debug", Level::Debug),
        ("warn", Level::Warn),
        ("error", Level::Error),
    ] {
        let line = move |ctx: Ctx<'js>, values: Rest<Value<'js>>| {
            let texts: Vec<String> = values.0.iter().map(|value| printed(&ctx, value)).collect();
            log::write(level, &texts.join(" "));
        };
        console.set(name, Function::new(ctx.clone(), line)?.with_name(name)?)?;
    }
    globals.set("console", console)?;
    Ok(())
}

/// A number in `[0, 1)`. The generator is seeded from `wasi:random` at its first use in a call.
fn random() -> f64 {
    RANDOM.with_borrow_mut(|random| {
        random
            .get_or_insert_with(|| {
                let mut seed = [0u8; 8];
                // With no randomness the seed is 0: a host that links `wasi:random` never fails.
                let _ = getrandom::fill(&mut seed);
                fastrand::Rng::with_seed(u64::from_le_bytes(seed))
            })
            .f64()
    })
}

/// A value as `console` prints it: a string as it is, an error as `name: message`, any other
/// object as JSON, and everything else as `String(value)`.
fn printed<'js>(ctx: &Ctx<'js>, value: &Value<'js>) -> String {
    if let Some(text) = value.as_string() {
        return text.to_string().unwrap_or_else(|_| unprintable(ctx));
    }
    if value.is_object() && !value.is_function() && !value.is_error() {
        match ctx.json_stringify(value.clone()) {
            Ok(Some(json)) => return json.to_string().unwrap_or_else(|_| unprintable(ctx)),
            Ok(None) => {}
            // A cycle, a throwing `toJSON`: fall back to `String(value)`.
            Err(_) => drop(ctx.catch()),
        }
    }
    match value.get::<Coerced<String>>() {
        Ok(text) => text.0,
        Err(_) => unprintable(ctx),
    }
}

fn unprintable(ctx: &Ctx<'_>) -> String {
    drop(ctx.catch());
    "[unprintable]".to_owned()
}

fn kn_log<'js>(ctx: Ctx<'js>, level: Value<'js>, message: Value<'js>) -> rquickjs::Result<()> {
    let level = match level.as_string().and_then(|level| level.to_string().ok()).as_deref() {
        Some("debug") => Level::Debug,
        Some("info") => Level::Info,
        Some("warn") => Level::Warn,
        Some("error") => Level::Error,
        _ => {
            return Err(Exception::throw_type(
                &ctx,
                "kn.log: the level is 'debug', 'info', 'warn' or 'error'",
            ));
        }
    };
    log::write(level, &printed(&ctx, &message));
    Ok(())
}

/// The argument at `position` of a `kn.records` function, which must be a string.
fn text<'js>(ctx: &Ctx<'js>, function: &str, position: &str, value: &Value<'js>) -> rquickjs::Result<String> {
    match value.as_string() {
        Some(text) => text.to_string(),
        None => Err(Exception::throw_type(
            ctx,
            &format!("kn.records.{function}: the {position} is a string"),
        )),
    }
}

/// Throws a read error: an `Error` whose `name` is the case in camelCase.
fn thrown(ctx: &Ctx<'_>, error: &ReadError) -> rquickjs::Error {
    let (name, message) = match error {
        ReadError::NotDeclared => ("notDeclared", "the capability's reads do not name this collection"),
        ReadError::Forbidden => ("forbidden", "the module may not read this collection"),
        ReadError::LimitExceeded => ("limitExceeded", "the call's read limits are spent"),
        ReadError::InvalidFilter(why) => ("invalidFilter", why.as_str()),
        ReadError::Unavailable => ("unavailable", "the read could not run now"),
    };
    let exception = match Exception::from_message(ctx.clone(), message) {
        Ok(exception) => exception.into_object(),
        Err(error) => return error,
    };
    match exception.set("name", name) {
        Ok(()) => ctx.throw(exception.into_value()),
        Err(error) => error,
    }
}

/// `kn.records.get(collection, id)`: the record, or `undefined` when it does not exist or the
/// module cannot see it.
fn records_get<'js>(ctx: Ctx<'js>, collection: Value<'js>, id: Value<'js>) -> rquickjs::Result<Value<'js>> {
    let collection = text(&ctx, "get", "collection", &collection)?;
    let id = text(&ctx, "get", "id", &id)?;
    match records::get(&collection, &id) {
        Ok(Some(record)) => ctx.json_parse(record),
        Ok(None) => Ok(Value::new_undefined(ctx)),
        Err(error) => Err(thrown(&ctx, &error)),
    }
}

/// `kn.records.find(collection, filter, limit)`: an array of records. Without a filter every
/// record matches; without a limit the platform's own applies.
fn records_find<'js>(
    ctx: Ctx<'js>,
    collection: Value<'js>,
    filter: Opt<Value<'js>>,
    limit: Opt<Value<'js>>,
) -> rquickjs::Result<Value<'js>> {
    let collection = text(&ctx, "find", "collection", &collection)?;
    let filter = match filter.0.filter(|filter| !filter.is_undefined()) {
        Some(filter) => text(&ctx, "find", "filter", &filter)?,
        None => String::new(),
    };
    let limit = match limit.0.filter(|limit| !limit.is_undefined()) {
        None => u32::MAX,
        Some(limit) => match limit.as_number() {
            Some(number) if number.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(&number) => number as u32,
            _ => {
                return Err(Exception::throw_type(
                    &ctx,
                    "kn.records.find: the limit is a whole number from 0",
                ));
            }
        },
    };
    match records::find(&collection, &filter, limit) {
        Ok(found) => {
            let array = rquickjs::Array::new(ctx.clone())?;
            for (index, record) in found.into_iter().enumerate() {
                array.set(index, ctx.json_parse(record)?)?;
            }
            Ok(array.into_value())
        }
        Err(error) => Err(thrown(&ctx, &error)),
    }
}

/// The module system of a bundle: there is none. Only the export probe resolves, and only
/// while `compile` runs it.
struct NoImports;

impl Resolver for NoImports {
    fn resolve<'js>(
        &mut self,
        ctx: &Ctx<'js>,
        base: &str,
        name: &str,
        _: Option<ImportAttributes<'js>>,
    ) -> rquickjs::Result<String> {
        let probing = PROBED_CODE.get().is_some();
        if probing && base == PROBE && (name == PROBED || name == EMPTY) {
            return Ok(name.to_owned());
        }
        let name: String = name.chars().take(200).collect();
        Err(Exception::throw_type(
            ctx,
            &format!("a bundle is one module and cannot import '{name}'"),
        ))
    }
}

impl Loader for NoImports {
    fn load<'js>(
        &mut self,
        ctx: &Ctx<'js>,
        name: &str,
        _: Option<ImportAttributes<'js>>,
    ) -> rquickjs::Result<Module<'js, Declared>> {
        match (name, PROBED_CODE.get()) {
            (EMPTY, Some(_)) => Module::declare(ctx.clone(), EMPTY, "export {};"),
            (PROBED, Some(code)) => crate::compile::load(ctx, code),
            _ => Err(Exception::throw_type(ctx, "a bundle is one module and cannot import")),
        }
    }
}
