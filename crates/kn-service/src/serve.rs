use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Duration;

use kn_config::{Bootstrap, EXIT_CONFIG};
use tokio::net::TcpListener;

use crate::BoxError;
use crate::process::{BuildInfo, Exit, Process};
use crate::service::Service;
use crate::shutdown::{ShutdownPhase, ShutdownStep, Signals};

/// Time the telemetry flush may take inside the shutdown deadline.
const TELEMETRY_FLUSH: Duration = Duration::from_secs(5);

/// Reads the bootstrap config (lifecycle step 2). On any problem, prints one line per variable
/// to stderr, never a value, and returns exit code 78.
pub fn read_bootstrap() -> Result<Bootstrap, ExitCode> {
    Bootstrap::from_env().map_err(|errors| {
        for line in errors.to_string().lines() {
            eprintln!("config error: {line}");
        }
        ExitCode::from(EXIT_CONFIG)
    })
}

/// Runs a binary's `serve` command: telemetry (step 3), the public listener on `SERVER_PORT`
/// (step 4), then the process until shutdown. `services` builds the services from the config,
/// inside the runtime (a lazy DB pool needs one); an error there exits 1 before anything binds.
pub fn serve<F>(build: BuildInfo, bootstrap: &Bootstrap, services: F) -> ExitCode
where
    F: FnOnce(&Bootstrap) -> Result<Vec<Service>, BoxError>,
{
    // Before the runtime: the OTLP exporter owns a blocking HTTP client.
    let telemetry = match kn_telemetry::init(&bootstrap.telemetry, build.name, build.version) {
        Ok(telemetry) => telemetry,
        Err(e) => {
            eprintln!("telemetry: {e}");
            return Exit::Failed.into();
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(e) => {
            tracing::error!(error = %e, "cannot start the tokio runtime");
            return Exit::Failed.into();
        }
    };

    let exit = runtime.block_on(async {
        let services = match services(bootstrap) {
            Ok(services) => services,
            Err(e) => {
                tracing::error!(error = %e, "cannot build the services");
                return Exit::Failed;
            }
        };
        let address = SocketAddr::from(([0, 0, 0, 0], bootstrap.server_port));
        let listener = match TcpListener::bind(address).await {
            Ok(listener) => listener,
            Err(e) => {
                tracing::error!(%address, error = %e, "cannot bind the listener");
                return Exit::Failed;
            }
        };
        let signals = match Signals::os() {
            Ok(signals) => signals,
            Err(e) => {
                tracing::error!(error = %e, "cannot listen for signals");
                return Exit::Failed;
            }
        };
        let mut process = Process::new(build);
        for service in services {
            process = process.service(service);
        }
        tracing::info!(%address, version = build.version, services = ?process.service_names(), "starting");
        process
            .shutdown_step(ShutdownStep::new(
                "telemetry",
                ShutdownPhase::Telemetry,
                move || async move {
                    let _ = tokio::task::spawn_blocking(move || telemetry.shutdown(TELEMETRY_FLUSH)).await;
                },
            ))
            .run(vec![listener], signals)
            .await
    });

    // Whatever is left (a request past the deadline) is abandoned, not awaited.
    runtime.shutdown_timeout(Duration::from_millis(100));
    exit.into()
}
