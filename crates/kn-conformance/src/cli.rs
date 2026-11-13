//! The command line (kn-dev spec p4/10 C27): `run` and `version`, exit `0` when every selected
//! check passed, `1` when one failed or erred, `2` on a usage error.

use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};

use crate::checks::Selection;
use crate::kit::{self, Listen, RunError, RunOptions};
use crate::report::{ModuleInfo, Report};
use crate::version::{Fetcher, Location, Version};

/// Exit `0`: every selected check passed (C27).
pub const PASSED: u8 = 0;
/// Exit `1`: a check failed or erred, or the run could not finish (C27).
pub const FAILED: u8 = 1;
/// Exit `2`: a usage error (C27).
pub const USAGE: u8 = 2;

/// `kn-conformance` (C27).
#[derive(Debug, Parser)]
#[command(name = "kn-conformance", version, about = "The Kelta Next module conformance kit")]
pub struct Cli {
    /// The command.
    #[command(subcommand)]
    pub command: Command,
}

/// The commands (C27).
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Plays the platform against a running module and runs every check.
    Run(Box<RunArgs>),
    /// Runs the version checks only, on a version directory or URL: no module runs.
    Version(VersionArgs),
}

/// `run`'s arguments (C27).
#[derive(Debug, clap::Args)]
pub struct RunArgs {
    /// The version's manifest: a URL or a path (a directory means its `kn-module.json`).
    #[arg(long)]
    pub manifest: String,
    /// Where calls go; default the manifest's `baseUrl`.
    #[arg(long)]
    pub target: Option<String>,
    /// Test a native module with this id: calls are for `kn-native://<id>` and carry no token.
    #[arg(long)]
    pub native: Option<String>,
    /// The issuer the module trusts; its path ends with `/api/modules`.
    #[arg(long)]
    pub issuer: String,
    /// Where the kit serves the JWKS and the platform API.
    #[arg(long)]
    pub listen: SocketAddr,
    /// The file holding the internal token a native module sends for the internal JWKS.
    #[arg(long)]
    pub internal_token_file: Option<PathBuf>,
    /// The fixtures file (`conformance-fixtures.v1`).
    #[arg(long)]
    pub fixtures: Option<PathBuf>,
    /// Run only these checks.
    #[arg(long, num_args = 1..)]
    pub only: Vec<String>,
    /// Skip these checks.
    #[arg(long, num_args = 1..)]
    pub skip: Vec<String>,
    /// Write the JSON report here.
    #[arg(long)]
    pub report: Option<PathBuf>,
    /// How long to retry reading the manifest while the module starts.
    #[arg(long, default_value_t = 30)]
    pub wait_seconds: u64,
}

/// `version`'s arguments (C27).
#[derive(Debug, clap::Args)]
pub struct VersionArgs {
    /// The version: a directory, a manifest file or a URL.
    pub location: String,
    /// Write the JSON report here.
    #[arg(long)]
    pub report: Option<PathBuf>,
}

/// Runs the command line `args` (with the program name first), writing to `out` and `err`:
/// the exit code (C27).
pub async fn main_with<I, T>(args: I, out: &mut (dyn Write + Send), err: &mut (dyn Write + Send)) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error) => {
            let code = if error.use_stderr() { USAGE } else { PASSED };
            let text = error.render().to_string();
            let sink: &mut (dyn Write + Send) = if error.use_stderr() { err } else { out };
            let _ = sink.write_all(text.as_bytes());
            return code;
        }
    };
    match cli.command {
        Command::Run(args) => run(*args, out, err).await,
        Command::Version(args) => version(args, out, err).await,
    }
}

/// `main()`'s body: the process's arguments and standard streams.
pub async fn main() -> ExitCode {
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    ExitCode::from(main_with(std::env::args_os(), &mut out, &mut err).await)
}

fn complain(err: &mut (dyn Write + Send), text: &str) {
    let _ = writeln!(err, "kn-conformance: {text}");
}

async fn run(args: RunArgs, out: &mut (dyn Write + Send), err: &mut (dyn Write + Send)) -> u8 {
    let selection = match Selection::new(args.only, args.skip) {
        Ok(selection) => selection,
        Err(reason) => {
            complain(err, &reason);
            return USAGE;
        }
    };
    let options = RunOptions {
        manifest: args.manifest,
        target: args.target,
        native: args.native,
        issuer: args.issuer,
        listen: Listen::Addr(args.listen),
        internal_token_file: args.internal_token_file,
        fixtures: args.fixtures,
        selection,
        report: args.report,
        wait: Duration::from_secs(args.wait_seconds),
    };
    exit(kit::run(options, out).await, err)
}

fn exit(result: Result<Report, RunError>, err: &mut (dyn Write + Send)) -> u8 {
    match result {
        Ok(report) if report.passed => PASSED,
        Ok(_) => FAILED,
        Err(RunError::Usage(reason)) => {
            complain(err, &reason);
            USAGE
        }
        Err(RunError::Failed(reason)) => {
            complain(err, &reason);
            FAILED
        }
    }
}

async fn version(args: VersionArgs, out: &mut (dyn Write + Send), err: &mut (dyn Write + Send)) -> u8 {
    let result = async {
        let location = Location::parse(&args.location).map_err(RunError::Usage)?;
        let fetcher = Fetcher::new(location).map_err(RunError::Failed)?;
        let version = Version::load(&fetcher).await.map_err(RunError::Failed)?;
        let started_at = jiff::Timestamp::now();
        let checks = version.checks(false);
        for check in &checks {
            let _ = writeln!(out, "{}", check.line());
        }
        let module = ModuleInfo {
            id: version.id(),
            version: version.version(),
            manifest_sha256: crate::version::sha256_hex(&version.manifest_bytes),
            native: false,
        };
        let report = Report::new(module, started_at, checks);
        if let Some(path) = &args.report {
            report
                .write(path)
                .map_err(|_| RunError::Failed(format!("the report {} cannot be written", path.display())))?;
        }
        Ok(report)
    }
    .await;
    exit(result, err)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    async fn exit_of(args: &[&str]) -> (u8, String, String) {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = main_with(args.iter().copied(), &mut out, &mut err).await;
        (code, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
    }

    fn stub_dir() -> tempdir::Dir {
        tempdir::Dir::with(&kn_module_stub::main_version(), Some("https://module.invalid"))
    }

    /// A version packed and written out: `kn-module.json` and its pinned files.
    pub(crate) mod tempdir {
        use std::path::PathBuf;

        pub(crate) struct Dir(pub(crate) PathBuf);

        impl Dir {
            pub(crate) fn with(version: &kn_module::pack::VersionFiles, base_url: Option<&str>) -> Self {
                let root = std::env::temp_dir().join(format!("kn-conformance-{}", uuid::Uuid::new_v4()));
                kn_module::pack::pack(version, base_url)
                    .unwrap()
                    .write_to(&root)
                    .unwrap();
                Self(root)
            }
        }

        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    /// C27: `0` all passed, `1` a check failed, `2` a usage error.
    #[tokio::test]
    async fn exit_codes() {
        let dir = stub_dir();
        let path = dir.0.to_str().unwrap();
        let (code, out, _) = exit_of(&["kn-conformance", "version", path]).await;
        assert_eq!(code, PASSED, "{out}");

        // A version check fails: a pinned file's bytes changed.
        let package = dir.0.join("kn-package.json");
        let mut bytes = std::fs::read(&package).unwrap();
        bytes.push(b' ');
        std::fs::write(&package, bytes).unwrap();
        let (code, out, _) = exit_of(&["kn-conformance", "version", path]).await;
        assert_eq!(code, FAILED, "{out}");
        assert!(out.contains("FAIL  version.digests"), "{out}");

        // Usage: an unknown argument, an unknown check, a missing required argument, a bad
        // fixtures file, --native without its token file.
        for args in [
            &["kn-conformance", "run", "--bogus"][..],
            &["kn-conformance", "nothing"],
            &[
                "kn-conformance",
                "run",
                "--manifest",
                path,
                "--issuer",
                "http://127.0.0.1:1/api/modules",
            ],
            &[
                "kn-conformance",
                "run",
                "--manifest",
                path,
                "--issuer",
                "http://127.0.0.1:1/api/modules",
                "--listen",
                "127.0.0.1:0",
                "--only",
                "auth.nothing",
            ],
            &[
                "kn-conformance",
                "run",
                "--manifest",
                path,
                "--issuer",
                "http://127.0.0.1:1/api/modules",
                "--listen",
                "127.0.0.1:0",
                "--native",
                "conformance-stub",
            ],
            &[
                "kn-conformance",
                "run",
                "--manifest",
                path,
                "--issuer",
                "http://127.0.0.1:1/api/modules",
                "--listen",
                "127.0.0.1:0",
                "--fixtures",
                path,
            ],
        ] {
            let (code, _, _) = exit_of(args).await;
            assert_eq!(code, USAGE, "{args:?}");
        }
        let (code, out, _) = exit_of(&["kn-conformance", "--help"]).await;
        assert_eq!(code, PASSED);
        assert!(out.contains("run"));
    }

    /// C27: `version` runs every version check with no module and no listener, and the
    /// call checks are not in its report.
    #[tokio::test]
    async fn version_runs_without_a_module() {
        let dir = stub_dir();
        let report = dir.0.join("report.json");
        let (code, out, err) = exit_of(&[
            "kn-conformance",
            "version",
            dir.0.to_str().unwrap(),
            "--report",
            report.to_str().unwrap(),
        ])
        .await;
        assert_eq!(code, PASSED, "{out}{err}");
        assert_eq!(out.lines().count(), crate::checks::VERSION.len(), "{out}");
        let report: serde_json::Value = serde_json::from_slice(&std::fs::read(&report).unwrap()).unwrap();
        let ids: Vec<&str> = report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, crate::checks::VERSION.to_vec());
        assert_eq!(report["passed"], true);
    }
}
