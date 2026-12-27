//! The frame every kn service plugs into.
//!
//! A service crate exports one [`Service`] value: its name, its routes, its startup tasks,
//! background tasks, health checks and shutdown steps. A binary builds a [`Process`] from one
//! service (split topology) or several (all-in-one), and [`serve`] runs it: health endpoints on
//! every listener, readiness after every startup task succeeds, and graceful shutdown on
//! SIGTERM/SIGINT. Wiring is explicit in `main()`; nothing registers itself.
//!
//! Contract: `kn-dev/specs/p1/01-workspace-skeleton.md` → Health endpoint contract and Process
//! lifecycle contract.

pub mod assertion;
pub mod body_limit;
pub mod deprecation;
mod health;
mod intake;
mod internal;
pub mod operation_plan;
mod process;
pub mod request_id;
mod router;
mod routes;
mod serve;
mod service;
mod shutdown;
mod startup;
mod tasks;
pub mod tenancy;
pub mod timings;

#[cfg(test)]
mod testing;

use std::future::Future;
use std::pin::Pin;

pub use body_limit::{BodyLimit, PayloadTooLarge};
pub use deprecation::{Deprecations, DeprecationsError};
pub use health::{HealthCheck, HealthStatus, InfoEntry, Readiness};
pub use intake::{Intake, IntakeContext};
pub use internal::is_internal_caller;
pub use process::{BuildInfo, Exit, Process};
pub use request_id::{REQUEST_ID_HEADER, RequestId};
pub use routes::{DuplicateRoute, RouteEntry, Routes, check_api_routes_have_a_policy, check_no_wildcard_under_api};
pub use serve::{ServeOptions, read_bootstrap, read_bootstrap_with, serve, serve_with};
pub use service::Service;
pub use shutdown::{ShutdownPhase, ShutdownStep, SignalSender, Signals};
pub use startup::StartupTask;
pub use tasks::BackgroundTask;
pub use tenancy::{TenantStatus, UnknownTenantStatus};
pub use timings::Timings;

/// Error type of tasks and steps.
pub type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// A boxed, sendable future.
pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;
