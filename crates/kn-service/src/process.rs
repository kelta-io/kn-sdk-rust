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
        let mut deprecations = None;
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
            if deprecations.is_none() {
                deprecations = service.deprecations;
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
        let app = router::listener_router(routes, fallback, limits, health, trace_keys, deprecations);

        let http_stop = CancellationToken::new();
        let mut servers: JoinSet<Result<(), BoxError>> = JoinSet::new();
        for listener in listeners {
            servers.spawn(serve_listener(listener, app.clone(), http_stop.clone()));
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

/// Serves `app` on `listener` until `stop`, then lets its connections finish.
///
/// The accept loop runs on a thread of its own (`Handle::block_on`), not on a runtime worker: a
/// handler that holds its worker (CPU work, a blocking call) would otherwise also hold the accept
/// loop when it was woken onto that worker, and new connections would wait in the kernel's accept
/// queue until the handler yields (staging, 2026-12-02: kn-core took one connection every ~70 ms
/// during a page's burst, and requests waited up to 1.5 s before any span started; spec p1/01
/// C21). Connections are still served on the runtime's workers: a task spawned from this thread
/// goes to the runtime's shared queue, which every worker takes from.
async fn serve_listener(listener: TcpListener, app: axum::Router, stop: CancellationToken) -> Result<(), BoxError> {
    let runtime = tokio::runtime::Handle::current();
    // Dropping this future (the process ended without draining) ends the thread too.
    let abandoned = CancellationToken::new();
    let _abandon = abandoned.clone().drop_guard();
    let (ended_tx, ended_rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("kn-http-accept".to_owned())
        .spawn(move || {
            let serve = axum::serve(listener, app).with_graceful_shutdown(stop.cancelled_owned());
            let ended = runtime.block_on(async move {
                tokio::select! {
                    ended = serve => ended.map_err(BoxError::from),
                    () = abandoned.cancelled() => Ok(()),
                }
            });
            let _ = ended_tx.send(ended);
        })?;
    ended_rx
        .await
        .unwrap_or_else(|_| Err(BoxError::from("the listener's thread ended without an answer")))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use axum::extract::{Path, State};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;
    use crate::testing::{TestProcess, timings};

    /// A page's burst of requests, each on a new connection.
    const REQUESTS: usize = 27;

    /// When each request of a burst reached its handler.
    type Entered = Arc<Mutex<Vec<(usize, Instant)>>>;

    /// How long each handler blocks its worker thread, in slices with an await between them (a
    /// handler doing CPU work or a blocking call between database round trips).
    const SLICE: Duration = Duration::from_millis(100);

    /// How many requests of a burst may reach their handler late (half a slice or more) when the
    /// burst counts as on time: an OS scheduling hiccup can delay one now and then.
    const LATE_ALLOWED: usize = REQUESTS / 4;

    /// How many bursts the test sends before it gives up on seeing one on time.
    ///
    /// With the accept loop on a runtime worker (the bug), every burst stalls: 26 of 27 requests
    /// wait out a slice, in 30 runs of 30, idle or under load. The fixed accept loop can stall
    /// too, now and then, on a loaded runner: the runtime polls I/O only from a worker that parks,
    /// and when the worker last holding the I/O driver picks up a blocking handler, no one polls
    /// until a slice ends, so the requests behind it look the same (CI, 2026-12-04: 22 of 27 late
    /// by 60–93 ms; locally, 1 run in 20 beside 36 busy loops). Only the bug stalls every burst,
    /// so the test asks for one burst on time out of `ROUNDS`.
    const ROUNDS: usize = 5;

    /// A request on a new connection reaches its handler while other handlers block their worker
    /// threads: the accept loop never waits behind them (staging, 2026-12-02: kn-core's accept
    /// queue held up to 13 connections, one taken every ~70 ms, behind handlers that blocked for
    /// 20–165 ms, and the edge's burst requests waited up to 1.5 s before core saw them).
    #[tokio::test(flavor = "multi_thread", worker_threads = 64)]
    async fn new_connections_are_accepted_while_handlers_block() {
        let entered: Entered = Arc::default();
        let routes = Routes::new()
            .get(
                "/block/{i}",
                |State(entered): State<Entered>, Path(i): Path<usize>| async move {
                    entered.lock().unwrap().push((i, Instant::now()));
                    for _ in 0..3 {
                        std::thread::sleep(SLICE);
                        tokio::time::sleep(Duration::from_millis(3)).await;
                    }
                    "done"
                },
            )
            .with_state(entered.clone());
        let process = TestProcess::start(Service::new("test", routes), timings()).await;
        process.wait_ready().await;

        let mut stalled = Vec::new();
        for round in 1..=ROUNDS {
            entered.lock().unwrap().clear();
            let late = burst(process.address(), &entered).await;
            if late.len() <= LATE_ALLOWED {
                break;
            }
            eprintln!(
                "burst {round}: {} of {REQUESTS} requests reached their handler late ({late:?})",
                late.len()
            );
            stalled.push(late.len());
        }
        assert!(
            stalled.len() < ROUNDS,
            "every burst stalled (late requests per burst: {stalled:?} of {REQUESTS}): the accept loop waited behind blocked workers"
        );
        assert_eq!(process.stop().await, Exit::Clean);
    }

    /// Sends one burst of [`REQUESTS`], each on a new connection 500 µs after the last, and returns
    /// the requests that reached their handler half a slice or more after they were sent.
    async fn burst(address: std::net::SocketAddr, entered: &Entered) -> Vec<(usize, Duration)> {
        // The client runs on a runtime of its own, as the edge does: the server's runtime gets
        // nothing but the connections.
        let sent = std::thread::spawn(move || {
            let client = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            client.block_on(async move {
                let mut sent = Vec::new();
                let mut requests = Vec::new();
                for i in 0..REQUESTS {
                    sent.push(Instant::now());
                    requests.push(tokio::spawn(async move {
                        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
                        let head = format!("GET /block/{i} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n");
                        stream.write_all(head.as_bytes()).await.unwrap();
                        let mut answer = Vec::new();
                        stream.read_to_end(&mut answer).await.unwrap();
                        assert!(
                            answer.starts_with(b"HTTP/1.1 200"),
                            "{}",
                            String::from_utf8_lossy(&answer)
                        );
                    }));
                    tokio::time::sleep(Duration::from_micros(500)).await;
                }
                for request in requests {
                    request.await.unwrap();
                }
                sent
            })
        });
        let sent = tokio::task::spawn_blocking(move || sent.join().unwrap()).await.unwrap();
        let entered = entered.lock().unwrap().clone();
        assert_eq!(entered.len(), REQUESTS);
        entered
            .into_iter()
            .map(|(i, at)| (i, at.duration_since(sent[i])))
            .filter(|&(_, waited)| waited >= SLICE / 2)
            .collect()
    }
}
