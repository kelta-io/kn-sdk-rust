use std::future::Future;

use tokio::sync::mpsc;

use crate::BoxFuture;

/// When a shutdown step runs. Steps run after HTTP intake has stopped, in-flight requests have
/// finished and background tasks have been stopped and awaited; then phase by phase in this
/// order, and in registration order within a phase (spec 01, R14).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ShutdownPhase {
    /// Drain subscriptions, flush and close NATS (slice 05).
    Messaging,
    /// Close the DB pool (slice 02).
    Storage,
    /// Flush telemetry; always last.
    Telemetry,
}

/// One step of graceful shutdown.
pub struct ShutdownStep {
    name: &'static str,
    phase: ShutdownPhase,
    run: Box<dyn FnOnce(tokio::time::Instant) -> BoxFuture<()> + Send>,
}

impl std::fmt::Debug for ShutdownStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShutdownStep")
            .field("name", &self.name)
            .field("phase", &self.phase)
            .finish_non_exhaustive()
    }
}

impl ShutdownStep {
    /// A named step in a phase.
    pub fn new<F, Fut>(name: &'static str, phase: ShutdownPhase, run: F) -> Self
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Self::with_deadline(name, phase, move |_| run())
    }

    /// A step that receives the process's absolute shutdown deadline. It may use only the
    /// time remaining, including time already spent draining intake and earlier steps.
    pub fn with_deadline<F, Fut>(name: &'static str, phase: ShutdownPhase, run: F) -> Self
    where
        F: FnOnce(tokio::time::Instant) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Self {
            name,
            phase,
            run: Box::new(move |deadline| Box::pin(run(deadline))),
        }
    }
}

/// Runs the steps phase by phase.
pub(crate) async fn run_steps(mut steps: Vec<ShutdownStep>, deadline: tokio::time::Instant) {
    // Stable sort: registration order holds within a phase.
    steps.sort_by_key(|s| s.phase);
    for step in steps {
        tracing::info!(step = step.name, phase = ?step.phase, "shutdown step");
        (step.run)(deadline).await;
    }
}

/// Shutdown requests: SIGTERM and SIGINT in a binary, a channel in tests. The first one starts
/// graceful shutdown; a second one during shutdown exits 1 at once.
#[derive(Debug)]
pub struct Signals {
    rx: mpsc::UnboundedReceiver<()>,
}

/// Sends shutdown requests to a [`Signals`] made by [`Signals::channel`].
#[derive(Debug, Clone)]
pub struct SignalSender(mpsc::UnboundedSender<()>);

impl SignalSender {
    /// Requests shutdown, as one SIGTERM would.
    pub fn send(&self) {
        let _ = self.0.send(());
    }
}

impl Signals {
    /// SIGTERM and SIGINT of this process. Call inside the tokio runtime.
    pub fn os() -> std::io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate())?;
        let mut int = signal(SignalKind::interrupt())?;
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let name = tokio::select! {
                    Some(()) = term.recv() => "SIGTERM",
                    Some(()) = int.recv() => "SIGINT",
                    else => return,
                };
                tracing::info!(signal = name, "signal received");
                if tx.send(()).is_err() {
                    return;
                }
            }
        });
        Ok(Self { rx })
    }

    /// Signals fed by the returned sender, for tests and embedding.
    pub fn channel() -> (SignalSender, Self) {
        let (tx, rx) = mpsc::unbounded_channel();
        (SignalSender(tx), Self { rx })
    }

    /// The next request. Pends forever once every sender is gone.
    pub(crate) async fn next(&mut self) {
        if self.rx.recv().await.is_none() {
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tokio::time::Instant;

    use super::*;
    use crate::testing::{self, TestProcess};
    use crate::{BackgroundTask, Exit, Service, Timings};

    fn timings(drain_ms: u64, deadline_ms: u64) -> Timings {
        Timings {
            drain_delay: Duration::from_millis(drain_ms),
            shutdown_deadline: Duration::from_millis(deadline_ms),
            ..Timings::default()
        }
    }

    #[tokio::test]
    async fn steps_run_in_order() {
        let order = Arc::new(Mutex::new(Vec::<&str>::new()));
        let record = |name: &'static str| {
            let order = order.clone();
            move || async move { order.lock().unwrap().push(name) }
        };
        let background_order = order.clone();
        let background = BackgroundTask::restartable("relay", move |token| {
            let order = background_order.clone();
            async move {
                token.cancelled().await;
                order.lock().unwrap().push("background");
                Ok(())
            }
        });
        let http_order = order.clone();
        let routes = testing::routes().get("/slow-recorded", move || {
            let order = http_order.clone();
            async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                order.lock().unwrap().push("http");
                "done"
            }
        });
        // Registered out of order on purpose: the phase decides.
        let service = Service::new("test", routes)
            .background_task(background)
            .shutdown_step(ShutdownStep::new("db pool", ShutdownPhase::Storage, record("storage")))
            .shutdown_step(ShutdownStep::new("nats", ShutdownPhase::Messaging, record("messaging")));
        let p = TestProcess::start_with(service, timings(50, 5_000), |process| {
            process.shutdown_step(ShutdownStep::new(
                "telemetry",
                ShutdownPhase::Telemetry,
                record("telemetry"),
            ))
        })
        .await;
        p.wait_ready().await;
        let request = p.get_in_background("/slow-recorded");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(p.stop().await, Exit::Clean);
        assert_eq!(request.await.unwrap(), (200, "done".to_owned()));
        assert_eq!(
            *order.lock().unwrap(),
            ["http", "background", "messaging", "storage", "telemetry"]
        );
    }

    /// The drain delay is read when shutdown starts, from the service's live timings
    /// (spec p1/04 C17, `service.shutdown.drain-delay-ms`).
    #[tokio::test]
    async fn drain_delay_follows_setting() {
        use std::sync::atomic::{AtomicU64, Ordering};

        let drain_ms = Arc::new(AtomicU64::new(30_000));
        let read = drain_ms.clone();
        let live = kn_config::Live::from_fn(move || timings(read.load(Ordering::Relaxed), 60_000));
        let service = Service::new("test", testing::routes()).timings(live);
        let p = TestProcess::launch(
            crate::Process::new(crate::BuildInfo {
                name: "test",
                version: "0.0.0",
            })
            .service(service),
        )
        .await;
        p.wait_ready().await;
        drain_ms.store(50, Ordering::Relaxed);
        let started = Instant::now();
        p.signal();
        assert_eq!(p.wait_exit().await, Exit::Clean);
        let took = started.elapsed();
        assert!(
            took >= Duration::from_millis(50) && took < Duration::from_secs(5),
            "the changed drain delay applies: {took:?}"
        );
    }

    #[tokio::test]
    async fn in_flight_request_finishes_before_exit() {
        let p = TestProcess::start(Service::new("test", testing::routes()), timings(50, 5_000)).await;
        p.wait_ready().await;
        let request = p.get_in_background("/slow");
        tokio::time::sleep(Duration::from_millis(100)).await;
        p.signal();
        assert_eq!(request.await.unwrap(), (200, "slow".to_owned()));
        assert_eq!(p.wait_exit().await, Exit::Clean);
    }

    #[tokio::test]
    async fn listener_serves_during_drain_delay() {
        let p = TestProcess::start(Service::new("test", testing::routes()), timings(600, 5_000)).await;
        p.wait_ready().await;
        p.signal();
        tokio::time::sleep(Duration::from_millis(100)).await;
        // Readiness says "take me out of rotation", yet new connections are still served.
        assert_eq!(
            p.get("/actuator/health/readiness").await,
            (503, r#"{"status":"OUT_OF_SERVICE"}"#.to_owned())
        );
        assert_eq!(p.get("/api/test").await, (200, "test".to_owned()));
        assert_eq!(p.get("/actuator/health/liveness").await.0, 200);
        assert_eq!(p.wait_exit().await, Exit::Clean);
    }

    #[tokio::test]
    async fn deadline_forces_exit_1() {
        let p = TestProcess::start(Service::new("test", testing::routes()), timings(20, 300)).await;
        p.wait_ready().await;
        let _hanging = p.get_in_background("/hang");
        tokio::time::sleep(Duration::from_millis(50)).await;
        let started = Instant::now();
        p.signal();
        assert_eq!(p.wait_exit().await, Exit::Failed);
        let took = started.elapsed();
        assert!(
            took >= Duration::from_millis(300) && took < Duration::from_millis(1_000),
            "{took:?}"
        );
    }

    #[tokio::test]
    async fn second_signal_exits_at_once() {
        let p = TestProcess::start(Service::new("test", testing::routes()), timings(5_000, 30_000)).await;
        p.wait_ready().await;
        p.signal();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let started = Instant::now();
        p.signal();
        assert_eq!(p.wait_exit().await, Exit::Failed);
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn signal_during_startup_stops_cleanly() {
        let never = crate::StartupTask::new("never", || async { Err::<(), crate::BoxError>("down".into()) });
        let p = TestProcess::start(
            Service::new("test", testing::routes()).startup_task(never),
            timings(20, 2_000),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(p.stop().await, Exit::Clean);
    }

    #[tokio::test]
    async fn deadline_aware_steps_share_the_process_deadline() {
        let received = Arc::new(Mutex::new(Vec::new()));
        let first = received.clone();
        let second = received.clone();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        run_steps(
            vec![
                ShutdownStep::with_deadline("storage", ShutdownPhase::Storage, move |until| async move {
                    second.lock().unwrap().push(("storage", until));
                }),
                ShutdownStep::with_deadline("messaging", ShutdownPhase::Messaging, move |until| async move {
                    first.lock().unwrap().push(("messaging", until));
                }),
            ],
            deadline,
        )
        .await;
        assert_eq!(
            *received.lock().unwrap(),
            [("messaging", deadline), ("storage", deadline)]
        );
    }
}
