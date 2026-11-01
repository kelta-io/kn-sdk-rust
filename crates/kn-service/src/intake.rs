use std::fmt;

use axum::Router;
use tokio_util::sync::CancellationToken;

use crate::health::Readiness;
use crate::{BoxError, BoxFuture};

/// A listener a service runs itself, beside the process's HTTP listeners: kn-edge's public
/// listener, whose accept loop and HTTP parser are Pingora's, not axum's (spec p1/10).
///
/// The process starts it with the HTTP listeners, before the startup tasks finish, and treats it
/// like one of them: if it ends before shutdown, the process stops (exit 1). At shutdown step 2
/// (after the drain delay) [`IntakeContext::stop`] is cancelled; the intake then stops
/// accepting, lets in-flight requests finish and returns. The shutdown deadline bounds the wait.
pub struct Intake {
    name: &'static str,
    run: Box<dyn FnOnce(IntakeContext) -> BoxFuture<Result<(), BoxError>> + Send>,
}

/// What a running [`Intake`] gets from the process.
#[derive(Clone)]
pub struct IntakeContext {
    /// The process readiness: answer `503` before ready, `Connection: close` while draining.
    pub readiness: Readiness,
    /// Cancelled when the listeners must stop accepting (shutdown step 2).
    pub stop: CancellationToken,
    /// Spec 01's health and info routes of this process, to serve ahead of everything else (spec
    /// p1/10 → Listeners and trust). Probes through it are never traced or logged.
    pub health: Router,
}

impl Intake {
    /// An intake named `name` (used in logs) that runs `run` until it returns.
    pub fn new<F, Fut>(name: &'static str, run: F) -> Self
    where
        F: FnOnce(IntakeContext) -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), BoxError>> + Send + 'static,
    {
        Self {
            name,
            run: Box::new(move |context| Box::pin(run(context))),
        }
    }

    /// The intake name.
    pub fn name(&self) -> &'static str {
        self.name
    }

    pub(crate) fn start(self, context: IntakeContext) -> BoxFuture<Result<(), BoxError>> {
        (self.run)(context)
    }
}

impl fmt::Debug for Intake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Intake")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for IntakeContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntakeContext")
            .field("readiness", &self.readiness)
            .field("stop", &self.stop.is_cancelled())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use axum::body::Body;
    use http::Request;
    use tower::ServiceExt as _;

    use super::*;
    use crate::testing::{self, TestProcess};
    use crate::{Exit, Service, StartupTask};

    #[tokio::test]
    async fn intake_sees_readiness_and_stops_after_the_drain_delay() {
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let record = seen.clone();
        let intake = Intake::new("edge", move |ctx: IntakeContext| async move {
            record
                .lock()
                .unwrap()
                .push(format!("start ready={}", ctx.readiness.is_ready()));
            // Health is served through the process's own router, before readiness too.
            let response = ctx
                .health
                .clone()
                .oneshot(Request::get("/actuator/health/liveness").body(Body::empty()).unwrap())
                .await
                .unwrap();
            record
                .lock()
                .unwrap()
                .push(format!("liveness {}", response.status().as_u16()));
            ctx.stop.cancelled().await;
            record
                .lock()
                .unwrap()
                .push(format!("stop draining={}", ctx.readiness.is_draining()));
            Ok(())
        });
        let service = Service::new("test", testing::routes())
            .startup_task(StartupTask::new("slow", || async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                Ok(())
            }))
            .intake(intake);
        let p = TestProcess::start(service, testing::timings()).await;
        p.wait_ready().await;
        assert_eq!(p.stop().await, Exit::Clean);
        assert_eq!(
            *seen.lock().unwrap(),
            ["start ready=false", "liveness 200", "stop draining=true"]
        );
    }

    #[tokio::test]
    async fn an_intake_that_ends_early_stops_the_process() {
        let intake = Intake::new("edge", |_ctx| async { Err::<(), BoxError>("accept failed".into()) });
        let p = TestProcess::start(
            Service::new("test", testing::routes()).intake(intake),
            testing::timings(),
        )
        .await;
        assert_eq!(p.wait_exit().await, Exit::Failed);
    }
}
