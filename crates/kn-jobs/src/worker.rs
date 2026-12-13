//! The workers: claim, run under a lease and a timeout, then finish, retry or give up.

use std::collections::HashMap;
use std::fmt;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt as _;
use futures::future::BoxFuture;
use jiff::Timestamp;
use kn_config::Live;
use kn_db::{Db, TenantId, TenantScope, TenantTx};
use sqlx::Row as _;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::context::{ContextCheck, EndReason, NodeContext, micros as context_micros};
use crate::error::{JobError, Result};

/// The span that runs one claimed job in its tenant (kn-dev spec p5/17 C5).
pub const RUN_SPAN: &str = "kn.job.run";
use crate::queue::{ClaimedJob, JobPolicy, JobQueue};
use crate::schema::Statements;

/// The label of the claim's `PlatformTx`.
pub const CLAIM_LABEL: &str = "job-claim";

/// The label of the `PlatformTx` that moves a job the queue cannot run to `job_queue_dead`.
pub const DEAD_LABEL: &str = "job-dead";

/// A leased job, as its handler sees it.
pub struct Job {
    /// Its id.
    pub id: Uuid,
    /// Its tenant: open every transaction of the job with this scope.
    pub tenant: TenantScope,
    /// Its kind.
    pub kind: String,
    /// Its payload.
    pub payload: serde_json::Value,
    /// This attempt, from 1.
    pub attempt: u32,
    /// Its attempts, backoff and timeout.
    pub policy: JobPolicy,
    /// The last attempt's error, after a retry.
    pub last_error: Option<String>,
    /// When it became due.
    pub due_at: Timestamp,
    /// When it was enqueued.
    pub enqueued_at: Timestamp,
    /// The node context it runs at (kn-dev spec p9/06 R7): its handler opens its transactions
    /// with [`Job::binding`], and passes this context, narrowed only through
    /// [`NodeContext::narrowed`], to the work it enqueues.
    context: NodeContext,
    lease: Uuid,
    sql: &'static Statements,
}

impl Job {
    /// Removes the job in the handler's own transaction, so the job's work and its end commit
    /// together, exactly once: a job whose lease is gone fails with [`JobError::LeaseLost`],
    /// and the caller must roll back.
    pub async fn complete(&self, tx: &mut TenantTx<'_>) -> Result<()> {
        if tx.tenant() != self.tenant.id() {
            return Err(JobError::Invalid(
                "a job completes in its own tenant's transaction".to_owned(),
            ));
        }
        let removed = sqlx::query(self.sql.complete)
            .bind(self.id)
            .bind(self.tenant.id().as_uuid())
            .bind(self.lease)
            .execute(tx.conn())
            .await?
            .rows_affected();
        if removed == 1 {
            Ok(())
        } else {
            Err(JobError::LeaseLost(self.id))
        }
    }

    /// The node context the job runs at.
    pub fn context(&self) -> &NodeContext {
        &self.context
    }

    /// The binding every transaction of the job opens with: its node.
    pub fn binding(&self) -> kn_db::NodeBinding {
        self.context.binding()
    }

    /// Whether a retry would have no attempt left.
    pub fn is_last_attempt(&self) -> bool {
        self.attempt >= self.policy.max_attempts
    }
}

impl fmt::Debug for Job {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Job")
            .field("id", &self.id)
            .field("tenant", &self.tenant.id())
            .field("kind", &self.kind)
            .field("attempt", &self.attempt)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

/// What a handler's attempt came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The job is done: the queue removes it (if [`Job::complete`] did not already).
    Done,
    /// A transient failure: the job runs again after its backoff, or, on its last attempt, the
    /// queue gives up with [`GiveUp::Exhausted`].
    Retry(String),
}

/// Why the queue gave up on a job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GiveUp {
    /// The attempt ran past the job's timeout and was cancelled.
    TimedOut,
    /// The last attempt failed with this error.
    Exhausted(String),
    /// The job's lease ran out on its last attempt: the process that ran it died.
    Abandoned,
    /// The job's node context ended before it ran (kn-dev spec p9/06 R3, R4): the job moves to
    /// `job_queue_dead` with the reason after the handler records it.
    ContextEnded(EndReason),
}

/// Runs the jobs of one kind.
pub trait Handler: Send + Sync + 'static {
    /// One attempt. It opens its own transactions with `job.tenant`, and may end its last one
    /// with [`Job::complete`]. The worker drops the future when the timeout passes, the lease
    /// is lost or the process stops.
    fn run<'a>(&'a self, job: &'a Job) -> BoxFuture<'a, Outcome>;

    /// Records that the queue gave up, in `tx`: the transaction that then removes the job. A
    /// failure moves the job to `job_queue_dead`.
    fn give_up<'a, 'db: 'a>(
        &'a self,
        job: &'a Job,
        tx: &'a mut TenantTx<'db>,
        why: GiveUp,
    ) -> BoxFuture<'a, Result<()>>;
}

/// How many jobs of one tenant may run at once in this service (spec p3/01 C14).
pub trait TenantLimits: Send + Sync {
    /// The limit for `tenant`, at least 1.
    fn max_running(&self, tenant: TenantId) -> u32;
}

impl<F: Fn(TenantId) -> u32 + Send + Sync> TenantLimits for F {
    fn max_running(&self, tenant: TenantId) -> u32 {
        self(tenant).max(1)
    }
}

/// The tenants this process knows: a claimed job runs in its tenant's scope.
pub trait TenantScopes: Send + Sync {
    /// `tenant`'s scope, `None` when this process does not know it.
    fn scope(&self, tenant: TenantId) -> Option<TenantScope>;
}

impl<F: Fn(TenantId) -> Option<TenantScope> + Send + Sync> TenantScopes for F {
    fn scope(&self, tenant: TenantId) -> Option<TenantScope> {
        self(tenant)
    }
}

/// The workers' knobs, read again on every loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkerSettings {
    /// Jobs this process runs at once.
    pub workers: usize,
    /// How long a claim holds a job; renewed every third of it while the job runs.
    pub lease: Duration,
    /// How often an idle process looks for due jobs.
    pub poll: Duration,
}

impl Default for WorkerSettings {
    fn default() -> Self {
        Self {
            workers: 4,
            lease: Duration::from_secs(60),
            poll: Duration::from_secs(1),
        }
    }
}

/// A process's job workers.
#[derive(Clone)]
pub struct Workers {
    inner: Arc<Inner>,
}

struct Inner {
    db: Db,
    queue: JobQueue,
    settings: Live<WorkerSettings>,
    scopes: Arc<dyn TenantScopes>,
    limits: Arc<dyn TenantLimits>,
    handlers: HashMap<String, Arc<dyn Handler>>,
    check: Option<Arc<dyn ContextCheck>>,
}

impl fmt::Debug for Workers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Workers")
            .field("queue", &self.inner.queue)
            .field("kinds", &self.inner.handlers.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// Builds [`Workers`].
pub struct WorkersBuilder {
    db: Db,
    queue: JobQueue,
    settings: Live<WorkerSettings>,
    scopes: Arc<dyn TenantScopes>,
    limits: Arc<dyn TenantLimits>,
    handlers: HashMap<String, Arc<dyn Handler>>,
    check: Option<Arc<dyn ContextCheck>>,
}

impl WorkersBuilder {
    /// Runs kn-dev spec p9/06 R3's check on every job before its handler (kn-core's
    /// `core_org_tree::hop`). Without one, a job's context is not checked.
    #[must_use]
    pub fn context_check(mut self, check: Arc<dyn ContextCheck>) -> Self {
        self.check = Some(check);
        self
    }

    /// Runs the jobs of `kind` with `handler`.
    #[must_use]
    pub fn handle(mut self, kind: impl Into<String>, handler: Arc<dyn Handler>) -> Self {
        self.handlers.insert(kind.into(), handler);
        self
    }

    /// The workers.
    pub fn build(self) -> Workers {
        Workers {
            inner: Arc::new(Inner {
                db: self.db,
                queue: self.queue,
                settings: self.settings,
                scopes: self.scopes,
                limits: self.limits,
                handlers: self.handlers,
                check: self.check,
            }),
        }
    }
}

/// How one job's run ended, before the queue acts on it.
enum Ended {
    Outcome(Outcome),
    TimedOut,
    LeaseLost,
    Stopped,
}

impl Workers {
    /// Workers for `queue`'s jobs.
    pub fn builder(
        db: Db,
        queue: JobQueue,
        settings: impl Into<Live<WorkerSettings>>,
        scopes: Arc<dyn TenantScopes>,
        limits: Arc<dyn TenantLimits>,
    ) -> WorkersBuilder {
        WorkersBuilder {
            db,
            queue,
            settings: settings.into(),
            scopes,
            limits,
            handlers: HashMap::new(),
            check: None,
        }
    }

    /// Claims and runs jobs until `cancel`: at most [`WorkerSettings::workers`] at once. On
    /// `cancel` every running job is stopped and handed back without spending its attempt.
    pub async fn run(self, cancel: CancellationToken) {
        let mut running = JoinSet::new();
        loop {
            if cancel.is_cancelled() {
                break;
            }
            let settings = self.inner.settings.get();
            let mut claimed_any = false;
            while running.len() < settings.workers.max(1) {
                match self.claim(settings.lease).await {
                    Ok(Some(claimed)) => {
                        claimed_any = true;
                        let inner = Arc::clone(&self.inner);
                        let stop = cancel.child_token();
                        running.spawn(async move { inner.execute(claimed, stop).await });
                    }
                    Ok(None) => break,
                    Err(e) => {
                        tracing::warn!(error = %e, queue = self.inner.queue.schema_name(), "job claim failed");
                        break;
                    }
                }
            }
            if claimed_any && running.len() < settings.workers.max(1) {
                continue;
            }
            tokio::select! {
                () = cancel.cancelled() => break,
                Some(_) = running.join_next(), if !running.is_empty() => {}
                () = self.inner.queue.notified().notified() => {}
                () = tokio::time::sleep(settings.poll.max(Duration::from_millis(10))) => {}
            }
        }
        while running.join_next().await.is_some() {}
    }

    /// Claims one job and runs it to its end here. `false` when nothing was due. For tests and
    /// one-shot commands.
    pub async fn run_once(&self) -> Result<bool> {
        let lease = self.inner.settings.get().lease;
        match self.claim(lease).await? {
            Some(claimed) => {
                Arc::clone(&self.inner).execute(claimed, CancellationToken::new()).await;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn claim(&self, lease: Duration) -> Result<Option<ClaimedJob>> {
        let mut tx = self.inner.db.begin_platform(CLAIM_LABEL).await?;
        let claimed = self
            .inner
            .queue
            .claim(&mut tx, lease, self.inner.limits.as_ref())
            .await?;
        tx.commit().await?;
        Ok(claimed)
    }
}

impl Inner {
    fn sql(&self) -> &'static Statements {
        self.queue.sql()
    }

    /// Runs one claimed job under its own span, `kn.job.run`, which carries the job's tenant (kn-dev
    /// spec p5/17 C5): the claim before it is platform work and has none.
    async fn execute(self: Arc<Self>, claimed: ClaimedJob, stop: CancellationToken) {
        use tracing::Instrument as _;
        let id = claimed.id;
        let span = tracing::info_span!(parent: None, RUN_SPAN, job.id = %id, job.queue = self.queue.schema_name());
        kn_telemetry::tenant::record_node(&span, claimed.tenant.as_uuid(), claimed.node);
        async move {
            if let Err(e) = self.execute_inner(claimed, stop).await {
                tracing::warn!(job = %id, error = %e, "job run failed");
            }
        }
        .instrument(span)
        .await;
    }

    async fn execute_inner(&self, claimed: ClaimedJob, stop: CancellationToken) -> Result<()> {
        let Some(scope) = self.scopes.scope(claimed.tenant) else {
            return self.move_dead(&claimed, "the tenant is unknown to this process").await;
        };
        let Some((job, ended)) = self.load(&claimed, scope).await? else {
            tracing::info!(job = %claimed.id, "the job's lease was lost before it ran");
            return Ok(());
        };
        let Some(handler) = self.handlers.get(&job.kind).cloned() else {
            let reason = format!("no handler for kind {}", job.kind);
            return self.move_dead(&claimed, &reason).await;
        };
        // Kn-dev spec p9/06 R3, R4: a job whose context ended is not run, not retried and not
        // revived: its handler records the end, and the job moves to dead with the reason.
        if let Some(reason) = ended {
            return self.context_ended(&claimed, &job, handler.as_ref(), reason).await;
        }
        if job.attempt > job.policy.max_attempts {
            return self.give_up(&claimed, &job, handler.as_ref(), GiveUp::Abandoned).await;
        }
        let lease_lost = CancellationToken::new();
        let heartbeat = self.heartbeat(&job, lease_lost.clone());
        let attempt = AssertUnwindSafe(handler.run(&job)).catch_unwind();
        let ended = tokio::select! {
            result = tokio::time::timeout(job.policy.timeout, attempt) => match result {
                Ok(Ok(outcome)) => Ended::Outcome(outcome),
                Ok(Err(_)) => Ended::Outcome(Outcome::Retry("the handler panicked".to_owned())),
                Err(_) => Ended::TimedOut,
            },
            () = heartbeat => Ended::LeaseLost,
            () = stop.cancelled() => Ended::Stopped,
        };
        // Kn-dev spec p5/17 C7: the run's outcome, visible to its tenant (an id and a code, never
        // the handler's error text).
        let status: &'static str = match &ended {
            Ended::Outcome(Outcome::Done) => "succeeded",
            Ended::Outcome(Outcome::Retry(_)) if job.is_last_attempt() => "failed",
            Ended::Outcome(Outcome::Retry(_)) => "retrying",
            Ended::TimedOut => "timed-out",
            Ended::LeaseLost => "lease-lost",
            Ended::Stopped => "stopped",
        };
        kn_telemetry::tenant_event!(
            tracing::Level::INFO,
            "job run ended",
            job.id = job.id,
            job.attempt = job.attempt,
            status = status
        );
        match ended {
            Ended::Outcome(Outcome::Done) => self.finish(&job).await,
            Ended::Outcome(Outcome::Retry(error)) if job.is_last_attempt() => {
                self.give_up(&claimed, &job, handler.as_ref(), GiveUp::Exhausted(error))
                    .await
            }
            Ended::Outcome(Outcome::Retry(error)) => self.retry(&job, &error).await,
            Ended::TimedOut => self.give_up(&claimed, &job, handler.as_ref(), GiveUp::TimedOut).await,
            Ended::LeaseLost => {
                tracing::warn!(job = %job.id, "the job's lease was lost while it ran; another worker may run it");
                Ok(())
            }
            Ended::Stopped => self.release(&job).await,
        }
    }

    /// Reads the job in a transaction bound at its node (kn-dev spec p9/06 R7), and runs R3's
    /// check there before any handler: the job and, when its context ended, why.
    async fn load(&self, claimed: &ClaimedJob, scope: TenantScope) -> Result<Option<(Job, Option<EndReason>)>> {
        // R3: the context's assignment is bound with the node, so the check reads its row.
        let binding = match claimed.assignment {
            Some(assignment) => kn_db::NodeBinding::assigned(claimed.node, assignment),
            None => kn_db::NodeBinding::node(claimed.node),
        };
        let mut tx = self.db.begin_tenant(&scope, binding).await?;
        let row = sqlx::query(self.sql().load)
            .bind(claimed.id)
            .bind(claimed.tenant.as_uuid())
            .bind(claimed.lease)
            .fetch_optional(tx.conn())
            .await?;
        let Some(row) = row else {
            tx.commit().await?;
            return Ok(None);
        };
        let context = NodeContext::stored(
            row.try_get("org_node_id")?,
            row.try_get("org_assignment_id")?,
            context_micros(row.try_get("bound_us")?),
        );
        let ended = match &self.check {
            Some(check) => check.check(&mut tx, &context, None).await?,
            None => None,
        };
        tx.commit().await?;
        let attempts: i32 = row.try_get("attempts")?;
        let max_attempts: i32 = row.try_get("max_attempts")?;
        let backoff: i32 = row.try_get("backoff_seconds")?;
        let timeout: i32 = row.try_get("timeout_seconds")?;
        Ok(Some((
            Job {
                id: claimed.id,
                tenant: scope,
                kind: row.try_get("kind")?,
                payload: row.try_get("payload")?,
                attempt: unsigned(attempts),
                policy: JobPolicy {
                    max_attempts: unsigned(max_attempts),
                    backoff: Duration::from_secs(u64::from(unsigned(backoff))),
                    timeout: Duration::from_secs(u64::from(unsigned(timeout))),
                },
                last_error: row.try_get("last_error")?,
                due_at: micros(row.try_get("run_us")?),
                enqueued_at: micros(row.try_get("created_us")?),
                context,
                lease: claimed.lease,
                sql: self.sql(),
            },
            ended,
        )))
    }

    /// Renews the lease every third of it; returns when a renewal finds the lease gone.
    async fn heartbeat(&self, job: &Job, lease_lost: CancellationToken) {
        loop {
            let lease = self.settings.get().lease;
            tokio::time::sleep(lease / 3).await;
            match self.renew(job, lease).await {
                Ok(true) => {}
                Ok(false) => {
                    lease_lost.cancel();
                    return;
                }
                Err(e) => tracing::warn!(job = %job.id, error = %e, "the job's lease was not renewed"),
            }
        }
    }

    async fn renew(&self, job: &Job, lease: Duration) -> Result<bool> {
        let mut tx = self.db.begin_tenant(&job.tenant, job.binding()).await?;
        let renewed = sqlx::query(self.sql().renew)
            .bind(job.id)
            .bind(job.tenant.id().as_uuid())
            .bind(job.lease)
            .bind(lease.as_secs_f64())
            .execute(tx.conn())
            .await?
            .rows_affected();
        tx.commit().await?;
        Ok(renewed == 1)
    }

    /// Removes a done job, unless its handler already did.
    async fn finish(&self, job: &Job) -> Result<()> {
        let mut tx = self.db.begin_tenant(&job.tenant, job.binding()).await?;
        sqlx::query(self.sql().complete)
            .bind(job.id)
            .bind(job.tenant.id().as_uuid())
            .bind(job.lease)
            .execute(tx.conn())
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn retry(&self, job: &Job, error: &str) -> Result<()> {
        let delay = job.policy.backoff_after(job.attempt);
        let mut tx = self.db.begin_tenant(&job.tenant, job.binding()).await?;
        sqlx::query(self.sql().retry)
            .bind(job.id)
            .bind(job.tenant.id().as_uuid())
            .bind(job.lease)
            .bind(delay.as_secs_f64())
            .bind(error)
            .execute(tx.conn())
            .await?;
        tx.commit().await?;
        tracing::info!(job = %job.id, attempt = job.attempt, delay_s = delay.as_secs(), "job retries");
        Ok(())
    }

    async fn release(&self, job: &Job) -> Result<()> {
        let mut tx = self.db.begin_tenant(&job.tenant, job.binding()).await?;
        sqlx::query(self.sql().release)
            .bind(job.id)
            .bind(job.tenant.id().as_uuid())
            .bind(job.lease)
            .execute(tx.conn())
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The handler records the end and the job is removed, in one transaction; if that fails
    /// the job moves to `job_queue_dead`.
    async fn give_up(&self, claimed: &ClaimedJob, job: &Job, handler: &dyn Handler, why: GiveUp) -> Result<()> {
        tracing::warn!(job = %job.id, kind = %job.kind, reason = ?why, "the queue gives up on a job");
        let recorded = async {
            let mut tx = self.db.begin_tenant(&job.tenant, job.binding()).await?;
            handler.give_up(job, &mut tx, why).await?;
            job.complete(&mut tx).await?;
            tx.commit().await?;
            Ok::<_, JobError>(())
        }
        .await;
        match recorded {
            Ok(()) | Err(JobError::LeaseLost(_)) => Ok(()),
            Err(e) => self.move_dead(claimed, &format!("giving up failed: {e}")).await,
        }
    }

    /// Kn-dev spec p9/06 R4: the handler records the end in a transaction bound at the job's
    /// node, then the job moves to `job_queue_dead` with the reason, so a replay keeps its context.
    async fn context_ended(
        &self,
        claimed: &ClaimedJob,
        job: &Job,
        handler: &dyn Handler,
        reason: EndReason,
    ) -> Result<()> {
        tracing::warn!(job = %job.id, kind = %job.kind, reason = %reason, "the job's node context ended");
        let recorded = async {
            let mut tx = self.db.begin_tenant(&job.tenant, job.binding()).await?;
            handler.give_up(job, &mut tx, GiveUp::ContextEnded(reason)).await?;
            if let Some(check) = &self.check {
                check.ended(&mut tx, job, reason).await?;
            }
            tx.commit().await?;
            Ok::<_, JobError>(())
        }
        .await;
        if let Err(e) = recorded {
            tracing::warn!(job = %job.id, error = %e, "recording the end of the job's context failed");
        }
        self.move_dead(claimed, &format!("org-context-ended: {reason}")).await
    }

    async fn move_dead(&self, claimed: &ClaimedJob, reason: &str) -> Result<()> {
        tracing::error!(job = %claimed.id, tenant = %claimed.tenant, reason, "job moved to job_queue_dead");
        let mut tx = self.db.begin_platform(DEAD_LABEL).await?;
        sqlx::query(self.sql().move_dead)
            .bind(claimed.id)
            .bind(claimed.lease)
            .bind(reason)
            .execute(tx.conn())
            .await?;
        tx.commit().await?;
        Ok(())
    }
}

fn unsigned(value: i32) -> u32 {
    u32::try_from(value).unwrap_or(0)
}

fn micros(us: i64) -> Timestamp {
    Timestamp::from_microsecond(us).unwrap_or(Timestamp::UNIX_EPOCH)
}
