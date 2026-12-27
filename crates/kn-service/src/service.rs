use axum::handler::Handler;
use axum::routing::{MethodRouter, any};
use kn_config::Live;

use crate::body_limit::{BodyLimit, TooLargeAnswer};
use crate::health::{HealthCheck, InfoEntry};
use crate::intake::Intake;
use crate::routes::Routes;
use crate::shutdown::ShutdownStep;
use crate::startup::StartupTask;
use crate::tasks::BackgroundTask;
use crate::timings::Timings;

/// One deployable unit (core, identity, edge, a first-party module), as a value.
///
/// A service crate exports one function that builds its `Service`. The split binary runs one;
/// the all-in-one binary runs several. Nothing differs between the two but the list.
#[derive(Debug)]
pub struct Service {
    pub(crate) name: &'static str,
    pub(crate) routes: Routes,
    pub(crate) startup_tasks: Vec<StartupTask>,
    pub(crate) background_tasks: Vec<BackgroundTask>,
    pub(crate) before_ready_tasks: Vec<BackgroundTask>,
    pub(crate) health_checks: Vec<HealthCheck>,
    pub(crate) info: Vec<InfoEntry>,
    pub(crate) shutdown_steps: Vec<ShutdownStep>,
    pub(crate) intakes: Vec<Intake>,
    pub(crate) timings: Option<Live<Timings>>,
    pub(crate) fallback: Option<MethodRouter>,
    pub(crate) body_limit: Option<BodyLimit>,
    pub(crate) payload_too_large: Option<TooLargeAnswer>,
    pub(crate) trace_keys: Option<std::sync::Arc<crate::assertion::AssertionKeys>>,
    pub(crate) deprecations: Option<std::sync::Arc<crate::deprecation::Deprecations>>,
}

impl Service {
    /// A service with its routes and nothing else.
    pub fn new(name: &'static str, routes: Routes) -> Self {
        Self {
            name,
            routes,
            startup_tasks: Vec::new(),
            background_tasks: Vec::new(),
            before_ready_tasks: Vec::new(),
            health_checks: Vec::new(),
            info: Vec::new(),
            shutdown_steps: Vec::new(),
            intakes: Vec::new(),
            timings: None,
            fallback: None,
            body_limit: None,
            payload_too_large: None,
            trace_keys: None,
            deprecations: None,
        }
    }

    /// The deprecated operations of the contract (kn-dev spec p10/15 R27, R28): a response of one
    /// carries `Deprecation`, `Sunset` and `Link`, and the call is counted. The process takes the
    /// first service's table; every route it serves is looked up in it.
    #[must_use]
    pub fn deprecations(mut self, table: crate::deprecation::Deprecations) -> Self {
        self.deprecations = Some(std::sync::Arc::new(table));
        self
    }

    /// The edge's assertion keys: a request whose `Kn-Assertion` one of them signed joins the
    /// trace of its `traceparent`; every other request starts a new trace (kn-dev spec p5/17 C3).
    /// The process takes the first service's; a process with none never joins a caller's trace.
    pub fn trust_trace_context(mut self, keys: crate::assertion::AssertionKeys) -> Self {
        self.trace_keys = Some(std::sync::Arc::new(keys));
        self
    }

    /// Hands the process its lifecycle timings, read from this service's settings at each use
    /// (spec p1/04 C17). The process takes the first service's; a process with none uses the
    /// defaults.
    pub fn timings(mut self, timings: impl Into<Live<Timings>>) -> Self {
        self.timings = Some(timings.into());
        self
    }

    /// The answer to a request no route of the process matches (spec p1/08 R3: core's `404`
    /// envelope). The process takes the first service's; a process with none answers axum's
    /// empty `404`. It runs inside the request-id and trace layers.
    pub fn fallback<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, ()>,
        T: 'static,
    {
        self.fallback = Some(any(handler));
        self
    }

    /// The most bytes a request body may have, read for each request (spec p1/10 X13): a fixed
    /// value, a [`Live`] setting or a [`BodyLimit::per_request`]. The process takes the first
    /// service's; a process with none uses [`crate::body_limit::MAX_BODY_BYTES`]. axum's own
    /// default limit is off on every service route.
    pub fn body_limit(mut self, limit: impl Into<BodyLimit>) -> Self {
        self.body_limit = Some(limit.into());
        self
    }

    /// The answer to a request whose body passes the [`Service::body_limit`] (core's
    /// `PAYLOAD_TOO_LARGE` envelope); the handler takes
    /// [`PayloadTooLarge`](crate::PayloadTooLarge) for the limit and gets the request's head
    /// with an empty body. The process takes the first service's; a process with none answers a
    /// bare `413`. It runs inside the request-id and trace layers.
    pub fn payload_too_large<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, ()>,
        T: 'static,
    {
        self.payload_too_large = Some(TooLargeAnswer::new(handler));
        self
    }

    /// Whether the service answers unmatched requests ([`Service::fallback`]).
    pub fn has_fallback(&self) -> bool {
        self.fallback.is_some()
    }

    /// Adds work that must succeed before the process is ready.
    pub fn startup_task(mut self, task: StartupTask) -> Self {
        self.startup_tasks.push(task);
        self
    }

    /// Adds long-running work that starts once the process is ready.
    pub fn background_task(mut self, task: BackgroundTask) -> Self {
        self.background_tasks.push(task);
        self
    }

    /// Starts supervised work before startup tasks complete and keeps it running through
    /// readiness. Use for followers that startup tasks in other services depend on; the
    /// follower must wait for its own inputs to be initialized. Supervision, critical exit,
    /// restart backoff and shutdown step 3 are identical to [`Service::background_task`].
    pub fn before_ready_task(mut self, task: BackgroundTask) -> Self {
        self.before_ready_tasks.push(task);
        self
    }

    /// Adds a dependency probe to the aggregate health.
    pub fn health_check(mut self, check: HealthCheck) -> Self {
        self.health_checks.push(check);
        self
    }

    /// Adds a member to `/actuator/info` (a value an operator checks on a running process, such
    /// as kn-identity's direct-login switches). Never a secret: the route needs no token.
    pub fn info(mut self, entry: InfoEntry) -> Self {
        self.info.push(entry);
        self
    }

    /// Adds a step to graceful shutdown (close NATS, close the DB pool).
    pub fn shutdown_step(mut self, step: ShutdownStep) -> Self {
        self.shutdown_steps.push(step);
        self
    }

    /// Adds a listener the service runs itself, beside the process's HTTP listeners (kn-edge's
    /// public listener). See [`Intake`].
    pub fn intake(mut self, intake: Intake) -> Self {
        self.intakes.push(intake);
        self
    }

    /// The service name.
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The service's routes.
    pub fn routes(&self) -> &Routes {
        &self.routes
    }

    /// Names of the startup tasks, in order.
    pub fn startup_task_names(&self) -> Vec<&'static str> {
        self.startup_tasks.iter().map(StartupTask::name).collect()
    }

    /// Names of the supervised tasks that start before readiness, in order.
    pub fn before_ready_task_names(&self) -> Vec<&'static str> {
        self.before_ready_tasks.iter().map(BackgroundTask::name).collect()
    }

    /// Names of the background tasks, in order.
    pub fn background_task_names(&self) -> Vec<&'static str> {
        self.background_tasks.iter().map(BackgroundTask::name).collect()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::Exit;
    use crate::testing::{self, TestProcess};

    /// Each service's info entries join `/actuator/info` on every listener, after `build`.
    #[tokio::test]
    async fn services_add_info_entries() {
        let service = Service::new("test", testing::routes()).info(InfoEntry::new(
            "identity",
            || serde_json::json!({ "directLogin": { "allowed": false } }),
        ));
        let p = TestProcess::start(service, testing::timings()).await;
        p.wait_ready().await;
        let (status, body) = p.get("/actuator/info").await;
        assert_eq!(status, 200);
        assert_eq!(
            body,
            r#"{"build":{"name":"test","version":"0.0.0"},"identity":{"directLogin":{"allowed":false}}}"#
        );
        assert_eq!(p.stop().await, Exit::Clean);
    }

    /// Two services with one info key, or a service that takes `build`, cannot start.
    #[tokio::test]
    async fn a_duplicate_info_key_fails_the_process() {
        let entry = |key| InfoEntry::new(key, || serde_json::Value::Null);
        let p = TestProcess::start_with(
            Service::new("a", testing::routes()).info(entry("shared")),
            testing::timings(),
            |process| process.service(Service::new("b", Routes::new()).info(entry("shared"))),
        )
        .await;
        assert_eq!(p.wait_exit().await, Exit::Failed);
        let p = TestProcess::start(
            Service::new("a", testing::routes()).info(entry("build")),
            testing::timings(),
        )
        .await;
        assert_eq!(p.wait_exit().await, Exit::Failed);
    }
}
