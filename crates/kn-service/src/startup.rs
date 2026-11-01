use std::future::Future;
use std::sync::Arc;

use tokio::task::JoinSet;

use kn_config::Live;

use crate::timings::{Backoff, Timings};
use crate::{BoxError, BoxFuture};

/// Work that must succeed before the process is ready: DB reachable, schema at head, registries
/// loaded, NATS subscribed.
///
/// A failing (or panicking) attempt is logged and retried with exponential backoff; the process
/// stays up and not ready meanwhile (spec 01, C9 and C10).
#[derive(Clone)]
pub struct StartupTask {
    name: &'static str,
    run: Arc<dyn Fn() -> BoxFuture<Result<(), BoxError>> + Send + Sync>,
}

impl std::fmt::Debug for StartupTask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StartupTask")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl StartupTask {
    /// A named task. `run` is called once per attempt.
    pub fn new<F, Fut>(name: &'static str, run: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), BoxError>> + Send + 'static,
    {
        Self {
            name,
            run: Arc::new(move || Box::pin(run())),
        }
    }

    /// The task's name, for logs.
    pub fn name(&self) -> &'static str {
        self.name
    }
}

/// Runs every task concurrently until each has succeeded once. Dropping the future cancels the
/// tasks still running.
pub(crate) async fn run_all(tasks: Vec<StartupTask>, timings: Live<Timings>) {
    futures::future::join_all(tasks.into_iter().map(|t| run_one(t, timings.clone()))).await;
}

async fn run_one(task: StartupTask, timings: Live<Timings>) {
    let mut backoff = Backoff::new(timings);
    let mut attempt: u32 = 1;
    loop {
        // Each attempt runs in its own task so a panic is an ordinary failure; the JoinSet
        // aborts it if startup is cancelled.
        let mut attempt_set = JoinSet::new();
        attempt_set.spawn((task.run)());
        let error = match attempt_set.join_next().await {
            Some(Ok(Ok(()))) => {
                tracing::info!(task = task.name, attempt, "startup task done");
                return;
            }
            Some(Ok(Err(e))) => e.to_string(),
            Some(Err(join_error)) => format!("panicked: {join_error}"),
            None => "did not run".to_owned(),
        };
        let delay = backoff.next_delay();
        tracing::warn!(
            task = task.name,
            attempt,
            error,
            retry_in_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            "startup task failed"
        );
        tokio::time::sleep(delay).await;
        attempt += 1;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::Mutex;
    use std::time::Duration;

    use tokio::time::Instant;

    use super::*;
    use crate::testing::{self, TestProcess};
    use crate::{Service, Timings};

    #[tokio::test]
    async fn failed_task_keeps_process_not_ready() {
        let task = StartupTask::new("db", || async { Err::<(), BoxError>("connection refused".into()) });
        let p = TestProcess::start(
            Service::new("test", testing::routes()).startup_task(task),
            testing::timings(),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(p.get("/actuator/health/readiness").await.0, 503);
        assert_eq!(p.get("/actuator/health/liveness").await.0, 200);
        assert_eq!(p.get("/actuator/health").await.0, 503);
        p.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn task_retries_with_backoff() {
        let attempts = Arc::new(Mutex::new(Vec::new()));
        let recorded = attempts.clone();
        let task = StartupTask::new("flaky", move || {
            let recorded = recorded.clone();
            async move {
                let mut attempts = recorded.lock().unwrap();
                attempts.push(Instant::now());
                if attempts.len() < 5 {
                    Err::<(), BoxError>("not yet".into())
                } else {
                    Ok(())
                }
            }
        });
        let timings = Timings {
            backoff_initial: Duration::from_secs(1),
            backoff_max: Duration::from_secs(4),
            ..Timings::default()
        };
        run_all(vec![task], timings.into()).await;
        let attempts = attempts.lock().unwrap();
        let gaps: Vec<u64> = attempts.windows(2).map(|w| (w[1] - w[0]).as_secs()).collect();
        assert_eq!(gaps, [1, 2, 4, 4]);
    }

    #[tokio::test(start_paused = true)]
    async fn panicking_task_is_retried() {
        let attempts = Arc::new(Mutex::new(0_u32));
        let counted = attempts.clone();
        let task = StartupTask::new("panics-once", move || {
            let counted = counted.clone();
            async move {
                let first = {
                    let mut n = counted.lock().unwrap();
                    *n += 1;
                    *n == 1
                };
                assert!(!first, "first attempt panics");
                Ok(())
            }
        });
        run_all(vec![task], Timings::default().into()).await;
        assert_eq!(*attempts.lock().unwrap(), 2);
    }
}
