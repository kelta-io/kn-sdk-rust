use std::process::ExitCode;
use std::sync::Arc;

use serde::Serialize;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::body_limit::Limits;
use crate::health::{self, HealthState, Readiness};
use crate::intake::IntakeContext;
use crate::routes::{RouteEntry, Routes};
use crate::service::Service;
use crate::shutdown::{self, ShutdownStep, Signals};
use kn_config::Live;

use crate::timings::Timings;
use crate::{BoxError, router, startup, tasks};

/// Name and version of the binary, served by `/actuator/info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BuildInfo {
    /// Binary name, e.g. `kn-core`.
    pub name: &'static str,
    /// Semver of the binary.
    pub version: &'static str,
}

/// How a process ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// Shut down on a signal and every step finished inside the deadline: exit 0.
    Clean,
    /// A fatal error, a stopped critical task, a missed deadline or a second signal: exit 1.
    Failed,
}

impl Exit {
    /// The process exit code.
    pub fn code(self) -> u8 {
        match self {
            Exit::Clean => 0,
            Exit::Failed => 1,
        }
    }
}

impl From<Exit> for ExitCode {
    fn from(exit: Exit) -> Self {
        ExitCode::from(exit.code())
    }
}

/// One OS process: the services it runs, on the listeners it is given.
///
/// Every listener serves the routes of every service plus the health routes, and reports the
/// same process-wide readiness (spec 01, C16).
#[derive(Debug)]
pub struct Process {
    build: BuildInfo,
    services: Vec<Service>,
    timings: Option<Live<Timings>>,
    shutdown_steps: Vec<ShutdownStep>,
    readiness: Readiness,
}

enum Reason {
    Signal,
    Fatal,
}

impl Process {
    /// A process with no services yet. Its timings are the first service's
    /// ([`Service::timings`]), else the defaults.
    pub fn new(build: BuildInfo) -> Self {
        Self {
            build,
            services: Vec::new(),
            timings: None,
            shutdown_steps: Vec::new(),
            readiness: Readiness::default(),
        }
    }

    /// Adds a service.
    pub fn service(mut self, service: Service) -> Self {
        self.services.push(service);
        self
    }

    /// Replaces the timings, whatever the services hand in. Each value is read when used.
    pub fn timings(mut self, timings: impl Into<Live<Timings>>) -> Self {
        self.timings = Some(timings.into());
        self
    }

    /// Adds a process-level shutdown step, such as the telemetry flush.
    pub fn shutdown_step(mut self, step: ShutdownStep) -> Self {
        self.shutdown_steps.push(step);
        self
    }

    /// Names of the services, in the order added.
    pub fn service_names(&self) -> Vec<&'static str> {
        self.services.iter().map(Service::name).collect()
    }

    /// Every route a listener of this process serves, sorted.
    pub fn route_table(&self) -> Vec<RouteEntry> {
        listener_route_table(self.services.iter().map(Service::routes))
    }

    /// A handle on the process readiness.
    pub fn readiness(&self) -> Readiness {
        self.readiness.clone()
    }

    /// Serves until shutdown and reports how it ended.
    pub async fn run(self, listeners: Vec<TcpListener>, mut signals: Signals) -> Exit {
        let Process {
            build,
            services,
            timings,
            mut shutdown_steps,
            readiness,
        } = self;
        let timings = timings
            .or_else(|| services.iter().find_map(|s| s.timings.clone()))
            .unwrap_or_else(|| Timings::default().into());

        let mut routes = Routes::new();
        let mut fallback = None;
        let mut body_limit = None;
        let mut payload_too_large = None;
        let mut trace_keys = None;
        let mut startup_tasks = Vec::new();
        let mut background_tasks = Vec::new();
        let mut before_ready_tasks = Vec::new();
        let mut checks = Vec::new();
        let mut info = Vec::new();
        let mut service_steps = Vec::new();
        let mut intakes = Vec::new();
        for service in services {
            routes = match routes.merge(service.routes) {
                Ok(routes) => routes,
                Err(e) => {
                    tracing::error!(error = %e, "cannot combine the services' routes");
                    return Exit::Failed;
                }
            };
            if fallback.is_none() {
                fallback = service.fallback;
            }
            if body_limit.is_none() {
                body_limit = service.body_limit;
            }
            if payload_too_large.is_none() {
                payload_too_large = service.payload_too_large;
            }
            if trace_keys.is_none() {
                trace_keys = service.trace_keys;
            }
            startup_tasks.extend(service.startup_tasks);
            background_tasks.extend(service.background_tasks);
            before_ready_tasks.extend(service.before_ready_tasks);
            checks.extend(service.health_checks);
            info.extend(service.info);
            service_steps.extend(service.shutdown_steps);
            intakes.extend(service.intakes);
        }
        if let Some(problem) = health::info_key_problem(&info) {
            tracing::error!(%problem, "cannot combine the services' info entries");
            return Exit::Failed;
        }
        // Service steps first, so process steps (telemetry) run last within their phase.
        service_steps.append(&mut shutdown_steps);

        let health = Arc::new(HealthState {
            readiness: readiness.clone(),
            checks,
            check_timeout: timings.map(|t| t.health_check_timeout),
            build,
            info,
        });
        let health_router = health::routes().with_state(health.clone()).into_router();
        let limits = Limits {
            limit: body_limit.unwrap_or_default(),
            answer: payload_too_large,
        };
        let app = router::listener_router(routes, fallback, limits, health, trace_keys);

        let http_stop = CancellationToken::new();
        let mut servers: JoinSet<Result<(), BoxError>> = JoinSet::new();
        for listener in listeners {
            let app = app.clone();
            let stop = http_stop.clone();
            servers.spawn(async move {
                axum::serve(listener, app)
                    .with_graceful_shutdown(stop.cancelled_owned())
                    .await
                    .map_err(BoxError::from)
            });
        }
        for intake in intakes {
            let name = intake.name();
            let run = intake.start(IntakeContext {
                readiness: readiness.clone(),
                stop: http_stop.clone(),
                health: health_router.clone(),
            });
            servers.spawn(async move {
                let ended = run.await;
                if let Err(e) = &ended {
                    tracing::error!(intake = name, error = %e, "intake ended with an error");
                }
                ended
            });
        }

        let background_stop = CancellationToken::new();
        let (fatal_tx, mut fatal_rx) = mpsc::unbounded_channel();
        // Run dependency followers before cross-service startup waits. The same supervisor
        // and stop token keep them alive through readiness and the HTTP drain.
        let mut before_ready = tasks::start(before_ready_tasks, &background_stop, &fatal_tx, &timings);
        let mut background_tasks = Some(background_tasks);
        let mut background = None;
        let mut startup = Box::pin(startup::run_all(startup_tasks, timings.clone()));
        let mut started = false;

        let reason = loop {
            tokio::select! {
                () = &mut startup, if !started => {
                    started = true;
                    background = Some(tasks::start(
                        background_tasks.take().unwrap_or_default(),
                        &background_stop,
                        &fatal_tx,
                        &timings,
                    ));
                    readiness.mark_ready();
                    tracing::info!("ready");
                }
                () = signals.next() => break Reason::Signal,
                Some(task) = fatal_rx.recv() => {
                    tracing::error!(task, "stopping after a critical task stopped");
                    break Reason::Fatal;
                }
                Some(ended) = servers.join_next() => {
                    tracing::error!(?ended, "a listener stopped unexpectedly");
                    break Reason::Fatal;
                }
            }
        };
        drop(startup);

        readiness.mark_draining();
        // Read once, when shutdown starts: the deadline cannot move under a running shutdown.
        let timings = timings.get();
        tracing::info!(
            drain_ms = u64::try_from(timings.drain_delay.as_millis()).unwrap_or(u64::MAX),
            deadline_ms = u64::try_from(timings.shutdown_deadline.as_millis()).unwrap_or(u64::MAX),
            "shutting down"
        );
        let deadline = tokio::time::Instant::now() + timings.shutdown_deadline;
        let graceful = async {
            // 1. Readiness already answers 503; keep serving while the endpoints are removed.
            tokio::time::sleep(timings.drain_delay).await;
            // 2. Stop accepting, close idle connections, let in-flight requests finish.
            http_stop.cancel();
            while let Some(ended) = servers.join_next().await {
                if let Ok(Err(e)) = ended {
                    tracing::warn!(error = %e, "listener ended with an error");
                }
            }
            // 3. Cancel background tasks and await them.
            background_stop.cancel();
            while before_ready.join_next().await.is_some() {}
            if let Some(set) = &mut background {
                while set.join_next().await.is_some() {}
            }
            // 4–6. NATS, then the DB pool, then telemetry.
            shutdown::run_steps(service_steps, deadline).await;
        };

        let exit = tokio::select! {
            () = graceful => {
                tracing::info!("shutdown complete");
                match reason {
                    Reason::Signal => Exit::Clean,
                    Reason::Fatal => Exit::Failed,
                }
            }
            () = tokio::time::sleep_until(deadline) => {
                tracing::error!("shutdown deadline passed; abandoning the remaining steps");
                Exit::Failed
            }
            () = signals.next() => {
                tracing::warn!("second signal during shutdown; exiting now");
                Exit::Failed
            }
        };
        // Deadline/second-signal exits must not leave before-ready supervisors alive in an
        // embedded caller's retained runtime, even when startup never became ready.
        background_stop.cancel();
        before_ready.shutdown().await;
        exit
    }
}

/// The routes every listener serves: the services' routes plus the health routes, sorted.
pub(crate) fn listener_route_table<'a>(services: impl Iterator<Item = &'a Routes>) -> Vec<RouteEntry> {
    let mut table: Vec<RouteEntry> = services.flat_map(|r| r.table().iter().copied()).collect();
    table.extend(health::routes().table().iter().copied());
    table.sort();
    table
}
