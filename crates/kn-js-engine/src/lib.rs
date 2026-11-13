//! kn's JavaScript engine: a guest of the wasm sandbox that implements the world
//! `kn:extension/js-engine@1.0.0` on javy's QuickJS (kn-dev spec p4/11 → JavaScript; the
//! binding is kn-protocol's `wit/README.md` → JavaScript).
//!
//! A module's JavaScript capability is a bundle: one ES module with no `import`. The platform
//! runs it here: [`compile`](exports::kn::extension::javascript::Guest::compile) turns its
//! source into QuickJS bytecode and lists its exports, and the three calls run that bytecode for
//! one record write. Every call runs in a fresh instance of this component, so nothing a bundle
//! does outlives its call.
//!
//! The crate builds for `wasm32-wasip1`. `host/` pre-initializes the module (the QuickJS
//! runtime and the globals are in its snapshot) and makes it a component with the WASI preview1
//! reactor adapter; `BUILD.md` pins every input.
//!
//! - `engine`: the runtime, built once at pre-initialization: the globals a bundle sees and the
//!   ones it does not, the module loader that refuses every import.
//! - `binding`: the `write` record as a JavaScript object, and a returned value as a verdict.
//! - `compile`: source to bytecode, and the export list read without running the bundle.

#[allow(
    unsafe_code,
    missing_docs,
    unreachable_pub,
    clippy::all,
    reason = "wit-bindgen's output: the canonical ABI's raw pointers"
)]
mod bindings {
    wit_bindgen::generate!({
        world: "js-engine",
        path: "../kn-extension/wit/kn-extension",
    });
}

mod binding;
mod compile;
mod engine;

use bindings::exports::kn::extension::javascript::{Compiled, Guest, JsError};
use bindings::kn::extension::types::{DeleteVerdict, Problem, SaveVerdict, Write};

/// The name every bundle is compiled under: what its stack traces and `import.meta` show.
const BUNDLE: &str = "bundle.js";

struct Engine;

impl Guest for Engine {
    fn compile(source: String) -> Result<Compiled, JsError> {
        engine::with(|runtime| compile::compile(runtime, &source))
    }

    fn before_save(code: Vec<u8>, write: Write) -> Result<SaveVerdict, JsError> {
        engine::with(|runtime| {
            binding::call(
                runtime,
                code,
                write,
                "beforeSave",
                SaveVerdict::Allow,
                binding::save_verdict,
            )
        })
    }

    fn before_delete(code: Vec<u8>, write: Write) -> Result<DeleteVerdict, JsError> {
        engine::with(|runtime| {
            binding::call(
                runtime,
                code,
                write,
                "beforeDelete",
                DeleteVerdict::Allow,
                binding::delete_verdict,
            )
        })
    }

    fn validate(code: Vec<u8>, write: Write) -> Result<Vec<Problem>, JsError> {
        engine::with(|runtime| binding::call(runtime, code, write, "validate", Vec::new(), binding::problems))
    }
}

/// The function `host/` runs once at build time, before it snapshots the module: it builds the
/// QuickJS runtime and its globals. It calls no import.
#[allow(unsafe_code, reason = "an exported symbol: `export_name` is an unsafe attribute")]
#[unsafe(export_name = "kn-js-engine-initialize")]
pub extern "C" fn initialize() {
    engine::with(|_| ());
}

#[allow(unsafe_code, reason = "the world's exported functions are `unsafe extern \"C\"`")]
mod export {
    use super::Engine;
    super::bindings::export!(Engine with_types_in super::bindings);
}
