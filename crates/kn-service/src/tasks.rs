use std::future::Future;
use std::sync::Arc;

use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use kn_config::Live;

use crate::timings::{Backoff, Timings};
use crate::{BoxError, BoxFuture};

/// Supervised long-running work: the outbox relay, consumers, schedulers. It starts once
/// ready via [`crate::Service::background_task`], or before startup completes via
/// [`crate::Service::before_ready_task`] for dependency followers.
///
/// The task gets a `CancellationToken` and must return soon after it is cancelled. A critical
/// task that ends or panics before shutdown starts graceful shutdown with exit 1, so the
/// supervisor restarts the pod; a restartable one is logged and restarted with backoff (spec 01,
/// C18).
#[derive(Clone)]
pub struct BackgroundTask {
    name: &'static str,
    critical: bool,
    run: Arc<dyn Fn(CancellationToken) -> BoxFuture<Result<(), BoxError>> + Send + Sync>,
}

impl std::fmt::Debug for BackgroundTask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackgroundTask")
            .field("name", &self.name)
            .field("critical", &self.critical)
            .finish_non_exhaustive()
    }
}

impl BackgroundTask {
    /// A task the process cannot work without: its end stops the process with exit 1.
    pub fn critical<F, Fut>(name: &'static str, run: F) -> Self
    where
        F: Fn(CancellationToken) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), BoxError>> + Send + 'static,
    {
        Self::new(name, true, run)
    }

    /// A task that is restarted with backoff when it ends.
    pub fn restartable<F, Fut>(name: &'static str, run: F) -> Self
    where
        F: Fn(CancellationToken) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), BoxError>> + Send + 'static,
    {
        Self::new(name, false, run)
    }

    fn new<F, Fut>(name: &'static str, critical: bool, run: F) -> Self
    where
        F: Fn(CancellationToken) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), BoxError>> + Send + 'static,
    {
        Self {
            name,
            critical,
            run: Arc::new(move |token| Box::pin(run(token))),
        }
    }

    /// The task's name, for logs.
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// `true` for a critical task.
    pub fn is_critical(&self) -> bool {
        self.critical
    }
}

/// Starts every task under a supervisor. A critical task's end is reported on `fatal`.
pub(crate) fn start(
    tasks: Vec<BackgroundTask>,
    token: &CancellationToken,
    fatal: &mpsc::UnboundedSender<&'static str>,
    timings: &Live<Timings>,
) -> JoinSet<()> {
    let mut set = JoinSet::new();
    for task in tasks {
        set.spawn(supervise(task, token.clone(), fatal.clone(), timings.clone()));
    }
    set
}

async fn supervise(
    task: BackgroundTask,
    token: CancellationToken,
    fatal: mpsc::UnboundedSender<&'static str>,
    timings: Live<Timings>,
) {
    let mut backoff = Backoff::new(timings);
    loop {
        let started = Instant::now();
        // The task runs in its own tokio task so a panic is an ordinary end.
        let mut run = JoinSet::new();
        run.spawn((task.run)(token.child_token()));
        let outcome = match run.join_next().await {
            Some(Ok(Ok(()))) => "ended".to_owned(),
            Some(Ok(Err(e))) => format!("failed: {e}"),
            Some(Err(join_error)) => format!("panicked: {join_error}"),
            None => "did not run".to_owned(),
        };
        if token.is_cancelled() {
            return;
        }
        if task.critical {
            tracing::error!(
                task = task.name,
                outcome,
                "critical background task stopped; shutting down"
            );
            let _ = fatal.send(task.name);
            return;
        }
        if started.elapsed() > backoff.max() {
            backoff.reset();
        }
        let delay = backoff.next_delay();
        tracing::warn!(
            task = task.name,
            outcome,
            restart_in_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            "background task stopped; restarting"
        );
        tokio::select! {
            () = tokio::time::sleep(delay) => {}
            () = token.cancelled() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;
    use crate::testing::{self, TestProcess};
    use crate::{Exit, Service, Timings};

    fn fast() -> Timings {
        Timings {
            drain_delay: Duration::from_millis(20),
            shutdown_deadline: Duration::from_secs(5),
            backoff_initial: Duration::from_millis(10),
            backoff_max: Duration::from_millis(20),
            ..Timings::default()
        }
    }

    #[tokio::test]
    async fn critical_task_exit_starts_shutdown_with_exit_1() {
        for outcome in ["error", "panic", "ok"] {
            let task = BackgroundTask::critical("relay", move |_token| async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                match outcome {
                    "error" => Err::<(), BoxError>("lost the connection".into()),
                    "panic" => panic!("relay panicked"),
                    _ => Ok(()),
                }
            });
            let p = TestProcess::start(Service::new("test", testing::routes()).background_task(task), fast()).await;
            // No signal is sent: the task's end alone stops the process.
            let exit = tokio::time::timeout(Duration::from_secs(5), p.wait_exit())
                .await
                .unwrap();
            assert_eq!(exit, Exit::Failed, "{outcome}");
        }
    }

    #[tokio::test]
    async fn non_critical_task_restarts() {
        let runs = Arc::new(AtomicUsize::new(0));
        let counted = runs.clone();
        let task = BackgroundTask::restartable("consumer", move |_token| {
            let counted = counted.clone();
            async move {
                let n = counted.fetch_add(1, Ordering::SeqCst);
                if n.is_multiple_of(2) {
                    Err::<(), BoxError>("stream closed".into())
                } else {
                    panic!("consumer panicked")
                }
            }
        });
        let p = TestProcess::start(Service::new("test", testing::routes()).background_task(task), fast()).await;
        p.wait_ready().await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            runs.load(Ordering::SeqCst) >= 4,
            "ran {} times",
            runs.load(Ordering::SeqCst)
        );
        assert_eq!(p.get("/actuator/health/readiness").await.0, 200);
        assert_eq!(p.stop().await, Exit::Clean);
    }

    #[tokio::test]
    async fn background_tasks_start_only_after_startup() {
        let started = Arc::new(AtomicUsize::new(0));
        let counted = started.clone();
        let task = BackgroundTask::restartable("consumer", move |token| {
            let counted = counted.clone();
            async move {
                counted.fetch_add(1, Ordering::SeqCst);
                token.cancelled().await;
                Ok(())
            }
        });
        let never = crate::StartupTask::new("never", || async { Err::<(), BoxError>("down".into()) });
        let service = Service::new("test", testing::routes())
            .startup_task(never)
            .background_task(task);
        let p = TestProcess::start(service, fast()).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(started.load(Ordering::SeqCst), 0);
        assert_eq!(p.stop().await, Exit::Clean);
    }

    #[tokio::test]
    async fn before_ready_follower_unblocks_startup_and_survives_readiness_until_shutdown() {
        let initialized = CancellationToken::new();
        let stopped = CancellationToken::new();
        let follower_ready = initialized.clone();
        let follower_stopped = stopped.clone();
        let task = BackgroundTask::critical("dependency follower", move |token| {
            let (initialized, stopped) = (follower_ready.clone(), follower_stopped.clone());
            async move {
                initialized.cancel();
                token.cancelled().await;
                stopped.cancel();
                Ok(())
            }
        });
        let startup = crate::StartupTask::new("dependent startup", move || {
            let initialized = initialized.clone();
            async move {
                initialized.cancelled().await;
                Ok(())
            }
        });
        let service = Service::new("test", testing::routes())
            .before_ready_task(task)
            .startup_task(startup);
        let p = TestProcess::start(service, fast()).await;
        tokio::time::timeout(Duration::from_secs(5), p.wait_ready())
            .await
            .unwrap();
        assert!(!stopped.is_cancelled(), "readiness must not stop the follower");
        assert_eq!(p.get("/actuator/health/readiness").await.0, 200);
        assert_eq!(p.stop().await, Exit::Clean);
        assert!(stopped.is_cancelled(), "shutdown must await follower cancellation");
    }

    #[tokio::test]
    async fn critical_before_ready_exit_stops_process_while_startup_is_waiting() {
        for outcome in ["error", "panic", "ok"] {
            let task = BackgroundTask::critical("dependency follower", move |_token| async move {
                match outcome {
                    "error" => Err::<(), BoxError>("follower lost".into()),
                    "panic" => panic!("follower panicked"),
                    _ => Ok(()),
                }
            });
            let waiting = crate::StartupTask::new("waiting", || std::future::pending());
            let service = Service::new("test", testing::routes())
                .before_ready_task(task)
                .startup_task(waiting);
            let p = TestProcess::start(service, fast()).await;
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(5), p.wait_exit())
                    .await
                    .unwrap(),
                Exit::Failed,
                "{outcome}"
            );
        }
    }

    #[tokio::test]
    async fn stopping_failed_or_cancelled_startup_awaits_the_running_follower() {
        for outcome in ["failed", "timed out", "waiting"] {
            let running = CancellationToken::new();
            let stopped = CancellationToken::new();
            let started = running.clone();
            let finished = stopped.clone();
            let follower = BackgroundTask::critical("follower", move |token| {
                let (started, finished) = (started.clone(), finished.clone());
                async move {
                    started.cancel();
                    token.cancelled().await;
                    finished.cancel();
                    Ok(())
                }
            });
            let startup = crate::StartupTask::new("unavailable", move || async move {
                match outcome {
                    "failed" => Err::<(), BoxError>("unavailable".into()),
                    "timed out" => {
                        tokio::time::timeout(Duration::from_millis(1), std::future::pending::<()>()).await?;
                        Ok(())
                    }
                    _ => std::future::pending().await,
                }
            });
            let p = TestProcess::start(
                Service::new("test", testing::routes())
                    .before_ready_task(follower)
                    .startup_task(startup),
                fast(),
            )
            .await;
            tokio::time::timeout(Duration::from_secs(5), running.cancelled())
                .await
                .unwrap();
            assert_eq!(p.get("/actuator/health/readiness").await.0, 503, "{outcome}");
            assert_eq!(p.stop().await, Exit::Clean, "{outcome}");
            assert!(stopped.is_cancelled(), "{outcome}: follower outlived the process");
        }
    }

    #[tokio::test]
    async fn shutdown_deadline_aborts_before_ready_work_before_returning() {
        struct Finished(CancellationToken);
        impl Drop for Finished {
            fn drop(&mut self) {
                self.0.cancel();
            }
        }
        let running = CancellationToken::new();
        let stopped = CancellationToken::new();
        let started = running.clone();
        let finished = stopped.clone();
        let follower = BackgroundTask::critical("stuck follower", move |_token| {
            let (started, finished) = (started.clone(), finished.clone());
            async move {
                let _finished = Finished(finished);
                started.cancel();
                std::future::pending::<Result<(), BoxError>>().await
            }
        });
        let mut timings = fast();
        timings.drain_delay = Duration::from_secs(1);
        timings.shutdown_deadline = Duration::from_millis(50);
        let p = TestProcess::start(
            Service::new("test", testing::routes())
                .before_ready_task(follower)
                .startup_task(crate::StartupTask::new("waiting", || std::future::pending())),
            timings,
        )
        .await;
        tokio::time::timeout(Duration::from_secs(5), running.cancelled())
            .await
            .unwrap();
        assert_eq!(p.stop().await, Exit::Failed);
        assert!(stopped.is_cancelled(), "aborted follower outlived process return");
    }
}
