//! Enqueueing a job, and the one claim path.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use kn_db::{PlatformTx, SchemaName, TenantId, TenantTx};
use tokio::sync::Notify;
use uuid::Uuid;

use crate::context::NodeContext;
use crate::error::{JobError, Result};
use crate::schema::{Statements, statements};
use crate::worker::TenantLimits;

/// The largest payload a job may carry. A payload holds ids, never a record value.
pub const MAX_PAYLOAD_BYTES: usize = 8 * 1024;

/// How many tenants with claimable work one claim looks at.
const CLAIM_CANDIDATES: i64 = 256;

/// One service's queue: its tables and the wake-up its workers wait on. Clones share both.
#[derive(Clone)]
pub struct JobQueue {
    sql: &'static Statements,
    wake: Arc<Notify>,
}

impl JobQueue {
    /// kn-core's queue tables: unqualified names, resolved on the search path (`public`).
    pub fn core() -> Self {
        Self::of(statements(None))
    }

    /// The queue tables in `schema`, a module's own queue.
    pub fn in_schema(schema: &SchemaName) -> Self {
        Self::of(statements(Some(schema)))
    }

    fn of(sql: &'static Statements) -> Self {
        Self {
            sql,
            wake: Arc::new(Notify::new()),
        }
    }

    /// The schema's name: `public` for [`JobQueue::core`].
    pub fn schema_name(&self) -> &'static str {
        self.sql.name
    }

    pub(crate) fn sql(&self) -> &'static Statements {
        self.sql
    }

    pub(crate) fn notified(&self) -> &Notify {
        &self.wake
    }

    /// Writes `job` into the caller's transaction for its tenant, at `context` (kn-dev spec p9/06
    /// R2, R6): the job exists if and only if that transaction commits, and runs at the context's
    /// node. Answers the job's id. There is no form without a context.
    pub async fn enqueue(&self, tx: &mut TenantTx<'_>, context: &NodeContext, job: NewJob) -> Result<Uuid> {
        job.check()?;
        let id = Uuid::now_v7();
        sqlx::query(self.sql.enqueue)
            .bind(id)
            .bind(tx.tenant().as_uuid())
            .bind(&job.kind)
            .bind(&job.payload)
            .bind(job.delay.as_secs_f64())
            .bind(to_i32(u64::from(job.policy.max_attempts)))
            .bind(to_i32(job.policy.backoff.as_secs()))
            .bind(to_i32(job.policy.timeout.as_secs().max(1)))
            .bind(context.node())
            .bind(context.assignment())
            .bind(context.bound_at_micros())
            .execute(tx.conn())
            .await?;
        Ok(id)
    }

    /// Tells this process's workers to look for due jobs now. Call it after the transaction
    /// that enqueued them commits; other replicas find them on their next poll.
    pub fn wake(&self) {
        self.wake.notify_waiters();
        self.wake.notify_one();
    }

    /// The claim (spec p3/01 C1, C14): in the caller's `PlatformTx` (label [`crate::CLAIM_LABEL`]),
    /// takes the claim lock, then leases the oldest claimable job of the first tenant that runs
    /// fewer than `limits` allows, counting one attempt. Answers only the tenant and the job id;
    /// the job is read and run in its tenant's `TenantTx`. `None` when nothing may be claimed.
    pub async fn claim(
        &self,
        tx: &mut PlatformTx<'_>,
        lease: Duration,
        limits: &dyn TenantLimits,
    ) -> Result<Option<ClaimedJob>> {
        sqlx::query(self.sql.claim_lock).execute(tx.conn()).await?;
        let candidates: Vec<(Uuid, i64)> = sqlx::query_as(self.sql.claim_candidates)
            .bind(CLAIM_CANDIDATES)
            .fetch_all(tx.conn())
            .await?;
        for (tenant, running) in candidates {
            let tenant = TenantId::from_uuid(tenant)?;
            if running >= i64::from(limits.max_running(tenant)) {
                continue;
            }
            let lease_id = Uuid::now_v7();
            let claimed: Option<(Uuid, Uuid, Uuid, Option<Uuid>)> = sqlx::query_as(self.sql.claim_one)
                .bind(tenant.as_uuid())
                .bind(lease_id)
                .bind(lease.as_secs_f64())
                .fetch_optional(tx.conn())
                .await?;
            if let Some((tenant_id, id, node, assignment)) = claimed {
                return Ok(Some(ClaimedJob {
                    tenant: TenantId::from_uuid(tenant_id)?,
                    id,
                    node,
                    assignment,
                    lease: lease_id,
                }));
            }
        }
        Ok(None)
    }
}

impl fmt::Debug for JobQueue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "JobQueue({})", self.sql.name)
    }
}

fn to_i32(value: u64) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

/// A job to enqueue.
#[derive(Clone, Debug, PartialEq)]
pub struct NewJob {
    /// What runs it: the kind a [`crate::Handler`] is registered for.
    pub kind: String,
    /// Ids the handler needs, at most [`MAX_PAYLOAD_BYTES`] as JSON.
    pub payload: serde_json::Value,
    /// How long from the commit until it may run.
    pub delay: Duration,
    /// Its attempts, backoff and timeout.
    pub policy: JobPolicy,
}

impl NewJob {
    /// A job of `kind` with `payload`, due at once, under the default policy.
    pub fn new(kind: impl Into<String>, payload: serde_json::Value) -> Self {
        Self {
            kind: kind.into(),
            payload,
            delay: Duration::ZERO,
            policy: JobPolicy::default(),
        }
    }

    /// The same job, due `delay` after the commit.
    #[must_use]
    pub fn after(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }

    /// The same job under `policy`.
    #[must_use]
    pub fn with_policy(mut self, policy: JobPolicy) -> Self {
        self.policy = policy;
        self
    }

    fn check(&self) -> Result<()> {
        if self.kind.is_empty() {
            return Err(JobError::Invalid("a job needs a kind".to_owned()));
        }
        if self.policy.max_attempts == 0 {
            return Err(JobError::Invalid("a job needs at least one attempt".to_owned()));
        }
        if self.policy.timeout.is_zero() {
            return Err(JobError::Invalid("a job needs a timeout".to_owned()));
        }
        let bytes = self.payload.to_string().len();
        if bytes > MAX_PAYLOAD_BYTES {
            return Err(JobError::Invalid(format!(
                "a job's payload is {bytes} bytes, more than {MAX_PAYLOAD_BYTES}"
            )));
        }
        Ok(())
    }
}

/// How a job is retried and how long one attempt may run (spec p3/01 C11, C12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobPolicy {
    /// Attempts in all, at least 1 (1: no retry).
    pub max_attempts: u32,
    /// The wait before the second attempt; it doubles for each one after.
    pub backoff: Duration,
    /// How long one attempt may run before it is cancelled.
    pub timeout: Duration,
}

impl Default for JobPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 1,
            backoff: Duration::ZERO,
            timeout: Duration::from_secs(60),
        }
    }
}

impl JobPolicy {
    /// The wait after a failed `attempt` (1-based): the backoff, doubled for each attempt after
    /// the first.
    pub fn backoff_after(&self, attempt: u32) -> Duration {
        let doublings = attempt.saturating_sub(1).min(20);
        self.backoff.saturating_mul(1 << doublings)
    }
}

/// A job one claim leased: its tenant and its id, nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClaimedJob {
    /// Its tenant: the job runs in this tenant's transactions.
    pub tenant: TenantId,
    /// Its id.
    pub id: Uuid,
    /// The node it runs at (kn-dev spec p9/06 R7): every transaction of the job binds it.
    pub node: Uuid,
    /// The assignment it acts through (kn-dev spec p9/06 R3), `None` for system work: the
    /// worker's first transaction binds it with the node, so R3's check reads its row.
    pub assignment: Option<Uuid>,
    pub(crate) lease: Uuid,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_per_attempt() {
        let policy = JobPolicy {
            max_attempts: 5,
            backoff: Duration::from_secs(10),
            timeout: Duration::from_secs(1),
        };
        assert_eq!(policy.backoff_after(1), Duration::from_secs(10));
        assert_eq!(policy.backoff_after(2), Duration::from_secs(20));
        assert_eq!(policy.backoff_after(3), Duration::from_secs(40));
        assert_eq!(policy.backoff_after(0), Duration::from_secs(10));
    }

    #[test]
    fn a_job_is_checked() {
        assert!(NewJob::new("", serde_json::json!({})).check().is_err());
        let none = NewJob::new("k", serde_json::json!({})).with_policy(JobPolicy {
            max_attempts: 0,
            ..JobPolicy::default()
        });
        assert!(none.check().is_err());
        let big = NewJob::new("k", serde_json::json!({ "x": "a".repeat(MAX_PAYLOAD_BYTES) }));
        assert!(big.check().is_err());
        assert!(NewJob::new("k", serde_json::json!({ "runId": "x" })).check().is_ok());
    }
}
