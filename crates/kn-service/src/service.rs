use crate::health::HealthCheck;
use crate::routes::Routes;
use crate::shutdown::ShutdownStep;
use crate::startup::StartupTask;
use crate::tasks::BackgroundTask;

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
    pub(crate) health_checks: Vec<HealthCheck>,
    pub(crate) shutdown_steps: Vec<ShutdownStep>,
}

impl Service {
    /// A service with its routes and nothing else.
    pub fn new(name: &'static str, routes: Routes) -> Self {
        Self {
            name,
            routes,
            startup_tasks: Vec::new(),
            background_tasks: Vec::new(),
            health_checks: Vec::new(),
            shutdown_steps: Vec::new(),
        }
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

    /// Adds a dependency probe to the aggregate health.
    pub fn health_check(mut self, check: HealthCheck) -> Self {
        self.health_checks.push(check);
        self
    }

    /// Adds a step to graceful shutdown (close NATS, close the DB pool).
    pub fn shutdown_step(mut self, step: ShutdownStep) -> Self {
        self.shutdown_steps.push(step);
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

    /// Names of the background tasks, in order.
    pub fn background_task_names(&self) -> Vec<&'static str> {
        self.background_tasks.iter().map(BackgroundTask::name).collect()
    }
}
