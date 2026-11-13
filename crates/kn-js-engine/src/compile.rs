//! `compile`: a bundle's source to QuickJS bytecode, and the list of its exports.
//!
//! Compiling parses the source as an ES module and runs none of it. A static `import` fails
//! here, since the engine's resolver refuses every specifier.
//!
//! **The export list is read without running the bundle.** QuickJS has no call that lists a
//! module's exports before it is evaluated, so for each of `beforeSave`, `beforeDelete` and
//! `validate` the engine links a probe module:
//!
//! ```js
//! import { beforeSave as probed } from "kn:bundle";
//! import { missing } from "kn:empty";
//! ```
//!
//! Linking checks a module's imports in order and happens before any module is evaluated. The
//! second import always fails, so the probe never runs, and neither does the bundle; the error
//! names `kn:empty` when the bundle has the export, and the bundle when it does not.

use javy::Runtime;
use rquickjs::module::{Declared, WriteOptions};
use rquickjs::{Ctx, Module};

use crate::BUNDLE;
use crate::binding::thrown_text;
use crate::bindings::exports::kn::extension::javascript::{Compiled, JsError};
use crate::engine::{self, EMPTY, PROBE, PROBED};

/// The functions a bundle may export, in the order `compiled.exports` lists them.
const EXPORTS: [&str; 3] = ["beforeSave", "beforeDelete", "validate"];

pub(crate) fn compile(runtime: &Runtime, source: &str) -> Result<Compiled, JsError> {
    runtime.context().with(|ctx| {
        let bytecode = Module::declare(ctx.clone(), BUNDLE, source)
            .and_then(|module| {
                module.write(WriteOptions {
                    // Smaller bytecode; `Function.prototype.toString` gives no source. Line numbers stay.
                    strip_source: true,
                    ..WriteOptions::default()
                })
            })
            .map_err(|error| JsError::Syntax(thrown_text(&ctx, error)))?;
        // The probes read the bytecode in place: it must outlive the context, which is never freed.
        let code: &'static [u8] = Box::leak(bytecode.clone().into_boxed_slice());
        let mut exports = Vec::new();
        for name in EXPORTS {
            if engine::probing(code, || exported(&ctx, name)).map_err(JsError::Syntax)? {
                exports.push(name.to_owned());
            }
        }
        Ok(Compiled { bytecode, exports })
    })
}

/// Reads a module from bytecode this engine wrote.
pub(crate) fn load<'js>(ctx: &Ctx<'js>, code: &'static [u8]) -> rquickjs::Result<Module<'js, Declared>> {
    #[allow(
        unsafe_code,
        reason = "QuickJS does not verify bytecode. The platform passes only what this engine's `compile` \
                  returned; bytes from anywhere else can corrupt this instance's own memory and nothing \
                  past it: the sandbox is the boundary"
    )]
    unsafe {
        Module::load(ctx.clone(), code)
    }
}

/// Whether the bundle exports `name`: links the probe, which always fails, and reads why.
fn exported(ctx: &Ctx<'_>, name: &str) -> Result<bool, String> {
    let probe = format!("import {{ {name} as probed }} from \"{PROBED}\";\nimport {{ missing }} from \"{EMPTY}\";\n");
    let linked = Module::declare(ctx.clone(), PROBE, probe).and_then(Module::eval);
    let why = match linked {
        Ok(_) => return Err("the engine could not read the bundle's exports: its probe linked".to_owned()),
        Err(error) => thrown_text(ctx, error),
    };
    if !why.contains("Could not find export") {
        return Err(format!("the engine could not read the bundle's exports: {why}"));
    }
    Ok(why.contains(&format!("'{EMPTY}'")))
}
