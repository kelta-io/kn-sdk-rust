//! `kn-module-stub` (kn-dev spec p4/10 C33): the conformance stub's service.
//!
//! Configured by `ModuleConfig::from_env()` alone (`KN_MODULE_*`, spec C4); it serves plain HTTP on
//! `KN_MODULE_LISTEN` (default `0.0.0.0:8080`) and its probes on `KN_MODULE_PROBE_LISTEN`, and
//! keeps its installs below `/var/lib/kn-module-stub`, a volume. A bad configuration exits `78`
//! (naming the variable, never its value), any other start failure `1`.

use std::process::ExitCode;

use kn_module::ModuleConfig;
use kn_module_stub::{STATE_DIR, Stub};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .json()
        .init();
    let config = match ModuleConfig::from_env() {
        Ok(config) => config,
        Err(error) => {
            tracing::error!(%error, "the stub's configuration is refused");
            return ExitCode::from(78);
        }
    };
    let stub = match Stub::new(config.clone(), STATE_DIR) {
        Ok(stub) => stub,
        Err(error) => {
            tracing::error!(%error, "the stub does not start");
            return ExitCode::FAILURE;
        }
    };
    tracing::info!(listen = %config.listen, probes = %config.probe_listen, "the conformance stub serves");
    match stub.serve(&config, shutdown()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "the stub stopped");
            ExitCode::FAILURE
        }
    }
}

/// `SIGTERM` or `SIGINT`.
async fn shutdown() {
    let interrupt = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut terminate = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(signal) => signal,
            Err(_) => return drop(interrupt.await),
        };
        tokio::select! {
            _ = interrupt => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    drop(interrupt.await);
}
