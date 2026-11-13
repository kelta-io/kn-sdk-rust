//! `kn-conformance` (kn-dev spec p4/10 C27): the module conformance kit's command line.

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    kn_conformance::cli::main().await
}
