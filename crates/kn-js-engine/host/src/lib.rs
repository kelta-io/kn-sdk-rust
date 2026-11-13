//! The engine's build step and a test sandbox for the built guests (kn-dev spec p4/11).
//!
//! [`componentize`] turns the engine's core module (`wasm32-wasip1`) into the component kn-core
//! vendors: it pre-initializes the module, then wraps it with the WASI preview1 reactor adapter.
//! Both steps are pure functions of their input: no clock, no randomness, no file, no
//! environment reaches the output, so one input gives one `sha256`.
//!
//! [`sandbox`] runs a built guest in wasmtime, configured like kn-core's `core-wasm` where a
//! test depends on it (fuel, the 1 MiB wasm stack, a memory cap). It is for this repo's tests;
//! the platform's sandbox is `core-wasm`.

pub mod sandbox;

use anyhow::{Context, Result};
use wasi_preview1_component_adapter_provider::{
    WASI_SNAPSHOT_PREVIEW1_ADAPTER_NAME, WASI_SNAPSHOT_PREVIEW1_REACTOR_ADAPTER,
};
use wasmtime::{Caller, Config, Engine, Extern, Linker, Store};
use wasmtime_wizer::Wizer;
use wit_component::ComponentEncoder;

/// The export the engine's pre-initialization runs (`kn-js-engine`'s `initialize`).
pub const INITIALIZE: &str = "kn-js-engine-initialize";

/// Every byte of "randomness" the engine's initialization reads.
const INITIAL_RANDOM: u8 = 0x6b;

/// The import module of WASI preview1.
const PREVIEW1: &str = "wasi_snapshot_preview1";

fn memory(caller: &mut Caller<'_, ()>) -> wasmtime::Result<wasmtime::Memory> {
    match caller.get_export("memory") {
        Some(Extern::Memory(memory)) => Ok(memory),
        _ => wasmtime::bail!("the module exports no memory"),
    }
}

/// Pre-initializes the engine's core module and makes it a component.
///
/// # Errors
///
/// The module is not the engine's, its initialization traps or calls an import, or the result
/// is no valid component.
pub fn componentize(module: &[u8]) -> Result<Vec<u8>> {
    let snapshot = preinitialize(module).context("pre-initializing the engine")?;
    ComponentEncoder::default()
        .validate(true)
        .module(&snapshot)
        .context("reading the module's component type")?
        .adapter(
            WASI_SNAPSHOT_PREVIEW1_ADAPTER_NAME,
            WASI_SNAPSHOT_PREVIEW1_REACTOR_ADAPTER,
        )
        .context("adding the WASI preview1 reactor adapter")?
        .encode()
        .context("encoding the component")
}

/// Runs the module's `_initialize` and [`INITIALIZE`], and writes the instance's state back as
/// the module's initial state.
///
/// Every import but two is a trap: an initialization that reads a file, the environment or
/// anything else of its host fails the build. The two answer constants, so the snapshot holds
/// nothing of the machine or the moment that made it:
///
/// - preview1's `random_get` answers [`INITIAL_RANDOM`] bytes. Rust's standard library asks it
///   for the hash keys of the runtime's own tables. Those keys are then the same in every
///   instance, which matters to nobody: a bundle that floods them slows only its own call, which
///   fuel ends.
/// - preview1's `clock_time_get` answers 0. QuickJS seeds its built-in `Math.random` from the
///   clock when a context starts; the engine replaces that function with one seeded per call
///   (`kn-js-engine`'s `engine`), so the seed is never used.
fn preinitialize(module: &[u8]) -> Result<Vec<u8>> {
    let engine = Engine::new(&Config::new())?;
    let mut store = Store::new(&engine, ());
    let mut wizer = Wizer::new();
    wizer.init_func(INITIALIZE);
    let snapshot = wizer.run(&mut store, module, async |store, module| {
        let mut linker = Linker::new(module.engine());
        linker.func_wrap(
            PREVIEW1,
            "random_get",
            |mut caller: Caller<'_, ()>, buffer: i32, length: i32| -> wasmtime::Result<i32> {
                let bytes = vec![INITIAL_RANDOM; length.cast_unsigned() as usize];
                memory(&mut caller)?.write(&mut caller, buffer.cast_unsigned() as usize, &bytes)?;
                Ok(0)
            },
        )?;
        linker.func_wrap(
            PREVIEW1,
            "clock_time_get",
            |mut caller: Caller<'_, ()>, _clock: i32, _precision: i64, time: i32| -> wasmtime::Result<i32> {
                memory(&mut caller)?.write(&mut caller, time.cast_unsigned() as usize, &0u64.to_le_bytes())?;
                Ok(0)
            },
        )?;
        linker.define_unknown_imports_as_traps(module)?;
        linker.instantiate_async(store, module).await
    });
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    Ok(runtime.block_on(snapshot)?)
}
