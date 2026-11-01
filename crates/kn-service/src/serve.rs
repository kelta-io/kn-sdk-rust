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
    read_bootstrap_with(&[])
}

/// [`read_bootstrap`] for a binary whose services read variables of their own: it accepts the
/// `KN_*` variables `declared` lists (each service's [`kn_config::ServiceVars`]) and still
/// refuses every other unknown one.
pub fn read_bootstrap_with(declared: &[kn_config::ServiceVars]) -> Result<Bootstrap, ExitCode> {
    Bootstrap::from_env_with(declared).map_err(|errors| {
        for line in errors.to_string().lines() {
            eprintln!("config error: {line}");
        }
        ExitCode::from(EXIT_CONFIG)
    })
}

/// Runs a binary's `serve` command: telemetry (step 3), the public listener on `SERVER_PORT`
/// (step 4), then the process until shutdown. `services` builds the services from the config,
/// inside the runtime (a lazy DB pool needs one); an error there exits 1 before anything serves.
pub fn serve<F>(build: BuildInfo, bootstrap: &Bootstrap, services: F) -> ExitCode
where
    F: FnOnce(&Bootstrap) -> Result<Vec<Service>, BoxError>,
{
    let options = ServeOptions {
        listen: vec![SocketAddr::from(([0, 0, 0, 0], bootstrap.server_port))],
        worker_threads: None,
    };
    serve_with(build, &bootstrap.telemetry, options, |_| services(bootstrap))
}

/// Where [`serve_with`] listens and how many worker threads it runs.
#[derive(Debug, Clone, Default)]
pub struct ServeOptions {
    /// The HTTP listeners (axum) to bind, in order. Port `0` binds a free port; the bound
    /// addresses are handed to the services closure. Empty is allowed: a process whose only
    /// listener is an [`Intake`](crate::Intake) (kn-edge without a health port).
    pub listen: Vec<SocketAddr>,
    /// Tokio worker threads; `None` = one per CPU the process may use.
    pub worker_threads: Option<usize>,
}

/// [`serve`] for a binary that does not read [`Bootstrap`] (kn-edge) or chooses its own
/// listeners (the all-in-one `kn`, which binds the in-process services on loopback and hands
/// their addresses to the edge, spec p1/01 Q10). `services` receives the bound addresses of
/// `options.listen`, in order.
pub fn serve_with<F>(
    build: BuildInfo,
    telemetry_config: &kn_config::Telemetry,
    options: ServeOptions,
    services: F,
) -> ExitCode
where
    F: FnOnce(&[SocketAddr]) -> Result<Vec<Service>, BoxError>,
{
    // Before the runtime: the OTLP exporter owns a blocking HTTP client.
    let telemetry = match kn_telemetry::init(telemetry_config, build.name, build.version) {
        Ok(telemetry) => telemetry,
        Err(e) => {
            eprintln!("telemetry: {e}");
            return Exit::Failed.into();
        }
    };
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    if let Some(threads) = options.worker_threads {
        runtime.worker_threads(threads);
    }
    let runtime = match runtime.enable_all().build() {
        Ok(runtime) => runtime,
        Err(e) => {
            tracing::error!(error = %e, "cannot start the tokio runtime");
            return Exit::Failed.into();
        }
    };

    let exit = runtime.block_on(async {
        let mut listeners = Vec::with_capacity(options.listen.len());
        let mut addresses = Vec::with_capacity(options.listen.len());
        for address in options.listen {
            match TcpListener::bind(address).await.and_then(|l| Ok((l.local_addr()?, l))) {
                Ok((bound, listener)) => {
                    addresses.push(bound);
                    listeners.push(listener);
                }
                Err(e) => {
                    tracing::error!(%address, error = %e, "cannot bind the listener");
                    return Exit::Failed;
                }
            }
        }
        let services = match services(&addresses) {
            Ok(services) => services,
            Err(e) => {
                tracing::error!(error = %e, "cannot build the services");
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
        tracing::info!(addresses = ?addresses, version = build.version, services = ?process.service_names(), "starting");
        process
            .shutdown_step(ShutdownStep::new(
                "telemetry",
                ShutdownPhase::Telemetry,
                move || async move {
                    let _ = tokio::task::spawn_blocking(move || telemetry.shutdown(TELEMETRY_FLUSH)).await;
                },
            ))
            .run(listeners, signals)
            .await
    });

    // Whatever is left (a request past the deadline) is abandoned, not awaited.
    runtime.shutdown_timeout(Duration::from_millis(100));
    exit.into()
}
