//! `kn-module-pack <src> <out>` (kn-dev spec p4/10 C6): packs the module version in `<src>`
//! (`kn-module.src.json`, `package/`, `ui/`) into the new directory `<out>` for static hosting:
//! `kn-module.json`, `kn-package.json` and `ui/`. An existing `<out>` is refused.
//!
//! Exit `0` packed, `1` the version does not pack or `<out>` cannot be written, `2` usage.

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [src, out] = args.as_slice() else {
        eprintln!("usage: kn-module-pack <src> <out>");
        return ExitCode::from(2);
    };
    let out = PathBuf::from(out);
    if out.symlink_metadata().is_ok() {
        eprintln!("kn-module-pack: {} exists; give a new directory", out.display());
        return ExitCode::from(1);
    }
    let packed =
        match kn_module::pack::VersionFiles::from_dir(src).and_then(|files| kn_module::pack::pack(&files, None)) {
            Ok(packed) => packed,
            Err(error) => {
                for problem in &error.problems {
                    eprintln!("kn-module-pack: {problem}");
                }
                return ExitCode::from(1);
            }
        };
    if let Err(error) = packed.write_to(&out) {
        eprintln!("kn-module-pack: cannot write {}: {error}", out.display());
        return ExitCode::from(1);
    }
    eprintln!("kn-module-pack: wrote {}", out.display());
    ExitCode::SUCCESS
}
