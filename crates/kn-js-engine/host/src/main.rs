//! `kn-js-engine-host <core module> <component>`: the last step of the engine's build
//! (`scripts/build-wasm-guests.sh`, `BUILD.md`).

use std::process::ExitCode;

use anyhow::{Context, Result};

fn run(input: &str, output: &str) -> Result<()> {
    let module = std::fs::read(input).with_context(|| format!("reading {input}"))?;
    let component = kn_js_engine_host::componentize(&module)?;
    std::fs::write(output, component).with_context(|| format!("writing {output}"))
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [input, output] = arguments.as_slice() else {
        eprintln!("usage: kn-js-engine-host <core module> <component>");
        return ExitCode::from(64);
    };
    match run(input, output) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("kn-js-engine-host: {error:#}");
            ExitCode::FAILURE
        }
    }
}
