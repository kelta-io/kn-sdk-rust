//! The durable job queue (kn-dev spec p3/01 C1, C11, C12, C14; Phase 3 README design call 1):
//! every background job of a service is a row of its `job_queue`, so a job exists if and only if
//! the write that enqueued it committed, and it runs at least once, at most its policy's attempts.
//!
//! - [`JobQueue::enqueue`] writes a job into the write's [`kn_db::TenantTx`]; call
//!   [`JobQueue::wake`] after the commit so this process's workers look at once.
//! - [`Workers`] claims due jobs in one labelled [`kn_db::PlatformTx`] (`job-claim`) that returns
//!   only `(tenant, job id)`, under a lease, at most as many running jobs per tenant as
//!   [`TenantLimits`] answers. Each job then runs in its own tenant's
//!   transactions: its [`Handler`] reads the job in a [`kn_db::TenantTx`], under an enforced
//!   timeout, while the worker renews the lease.
//! - A handler answers [`Outcome::Done`] (the job is removed; [`Job::complete`] removes it inside
//!   the handler's own last transaction, exactly once) or [`Outcome::Retry`] (again after the
//!   policy's backoff, doubled per attempt). The queue gives up with a [`GiveUp`] when the
//!   timeout passes, when a retried job has no attempt left, and when a job whose lease ran out
//!   (its process died) is claimed past its last attempt; the handler's [`Handler::give_up`]
//!   records that in the same transaction that removes the job.
//! - A job the queue cannot hand to a handler (an unknown kind, a tenant this process does not
//!   know, a [`Handler::give_up`] that fails) moves to `job_queue_dead`; [`dead`] lists, replays
//!   and discards it.
//!
//! The tables are in `sql/jobs.sql` (a service's migration writes it out once, in its own schema)
//! and are checked by `testing::check_queue_tables` (feature `testing`). A service that keeps its queue outside
//! `public` names the schema with [`JobQueue::in_schema`].

mod context;
pub mod dead;
mod error;
mod queue;
mod schema;
mod worker;

#[cfg(test)]
mod scans;

#[cfg(any(test, feature = "testing"))]
pub mod testing;

pub use context::{ContextCheck, ContextError, EndReason, NodeContext};
pub use error::{JobError, Result};
pub use queue::{ClaimedJob, JobPolicy, JobQueue, MAX_PAYLOAD_BYTES, NewJob};
pub use worker::{
    CLAIM_LABEL, DEAD_LABEL, GiveUp, Handler, Job, Outcome, RUN_SPAN, TenantLimits, TenantScopes, WorkerSettings,
    Workers, WorkersBuilder,
};
