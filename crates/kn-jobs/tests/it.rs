//! Integration tests (kn-dev spec p3/01 §6, C1, C11, C12, C14): each runs on its own
//! `sqlx::test` database with the queue tables (`kn_jobs::testing::TestQueue`).

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures::FutureExt as _;
use futures::future::BoxFuture;
use kn_db::testing::check_catalog;
use kn_db::{TenantId, TenantScope, TenantTx};
use kn_jobs::testing::{TestQueue, check_queue_tables, describe_queue_tables};
use kn_jobs::{
    CLAIM_LABEL, ClaimedJob, GiveUp, Handler, Job, JobPolicy, NewJob, Outcome, TenantLimits, TenantScopes,
    WorkerSettings, Workers, dead,
};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

const KIND: &str = "test.job";

/// What the handler does on each attempt.
#[derive(Clone, Copy)]
enum Behavior {
    Done,
    /// Done, ending with `Job::complete` in its own transaction.
    CompleteInTx,
    Retry,
    Sleep(Duration),
    /// Waits until the test releases it.
    Block,
}

struct Recorder {
    behavior: Behavior,
    runs: AtomicUsize,
    given_up: Mutex<Vec<(Uuid, GiveUp)>>,
    dropped: Arc<AtomicBool>,
    release: tokio::sync::Notify,
    db: kn_db::Db,
}

impl Recorder {
    fn new(t: &TestQueue, behavior: Behavior) -> Arc<Self> {
        Arc::new(Self {
            behavior,
            runs: AtomicUsize::new(0),
            given_up: Mutex::new(Vec::new()),
            dropped: Arc::new(AtomicBool::new(false)),
            release: tokio::sync::Notify::new(),
            db: t.db.clone(),
        })
    }

    fn given_up(&self) -> Vec<(Uuid, GiveUp)> {
        self.given_up.lock().unwrap().clone()
    }
}

/// Sets its flag when the future holding it is dropped.
struct DropFlag(Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl Handler for Recorder {
    fn run<'a>(&'a self, job: &'a Job) -> BoxFuture<'a, Outcome> {
        self.runs.fetch_add(1, Ordering::SeqCst);
        async move {
            match self.behavior {
                Behavior::Done => Outcome::Done,
                Behavior::CompleteInTx => {
                    let mut tx = self
                        .db
                        .begin_tenant(&job.tenant, kn_db::NodeBinding::root("test"))
                        .await
                        .unwrap();
                    job.complete(&mut tx).await.unwrap();
                    tx.commit().await.unwrap();
                    Outcome::Done
                }
                Behavior::Retry => Outcome::Retry(format!("transient failure {}", job.attempt)),
                Behavior::Sleep(d) => {
                    let _flag = DropFlag(Arc::clone(&self.dropped));
                    tokio::time::sleep(d).await;
                    Outcome::Done
                }
                Behavior::Block => {
                    self.release.notified().await;
                    Outcome::Done
                }
            }
        }
        .boxed()
    }

    fn give_up<'a, 'db: 'a>(
        &'a self,
        job: &'a Job,
        _tx: &'a mut TenantTx<'db>,
        why: GiveUp,
    ) -> BoxFuture<'a, kn_jobs::Result<()>> {
        self.given_up.lock().unwrap().push((job.id, why));
        async { Ok(()) }.boxed()
    }
}

fn scopes(known: &[TenantScope]) -> Arc<dyn TenantScopes> {
    let known = known.to_vec();
    Arc::new(move |id: TenantId| known.iter().find(|s| s.id() == id).cloned())
}

fn limit(n: u32) -> Arc<dyn TenantLimits> {
    Arc::new(move |_: TenantId| n)
}

fn settings(workers: usize) -> WorkerSettings {
    WorkerSettings {
        workers,
        lease: Duration::from_secs(30),
        poll: Duration::from_millis(50),
    }
}

fn workers(t: &TestQueue, known: &[TenantScope], handler: Arc<Recorder>, workers: usize) -> Workers {
    Workers::builder(
        t.db.clone(),
        t.queue.clone(),
        settings(workers),
        scopes(known),
        limit(64),
    )
    .handle(KIND, handler)
    .build()
}

fn policy(max_attempts: u32, backoff_s: u64, timeout_s: u64) -> JobPolicy {
    JobPolicy {
        max_attempts,
        backoff: Duration::from_secs(backoff_s),
        timeout: Duration::from_secs(timeout_s),
    }
}

async fn enqueue(t: &TestQueue, scope: &TenantScope, job: NewJob) -> Uuid {
    let mut tx =
        t.db.begin_tenant(scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let context = kn_jobs::NodeContext::system(scope.id(), "test");
    let id = t.queue.enqueue(&mut tx, &context, job).await.unwrap();
    tx.commit().await.unwrap();
    id
}

fn job(n: usize) -> NewJob {
    NewJob::new(KIND, serde_json::json!({ "n": n }))
}

async fn claim(t: &TestQueue, lease: Duration, limits: &dyn TenantLimits) -> Option<ClaimedJob> {
    let mut tx = t.db.begin_platform(CLAIM_LABEL).await.unwrap();
    let claimed = t.queue.claim(&mut tx, lease, limits).await.unwrap();
    tx.commit().await.unwrap();
    claimed
}

fn no_limit(_: TenantId) -> u32 {
    1000
}

// ---------------------------------------------------------------------------------------------
// The tables
// ---------------------------------------------------------------------------------------------

mod schema {
    use super::*;

    #[sqlx::test(migrations = false)]
    async fn queue_tables(pool: PgPoolOptions, connect: PgConnectOptions) {
        let t = TestQueue::provision(pool, connect).await;
        let mut tx = t.db.begin_platform("test: shape").await.unwrap();
        let shape = describe_queue_tables(&mut tx, &t.queue).await;
        insta::assert_snapshot!("queue_tables", shape);
        check_queue_tables(&mut tx, &t.queue).await.unwrap();
        tx.rollback().await.unwrap();
    }

    /// The queue tables follow every schema convention but the tree scope (kn-dev spec p9/03 R12).
    #[sqlx::test(migrations = false)]
    async fn tables_follow_the_conventions(pool: PgPoolOptions, connect: PgConnectOptions) {
        let t = TestQueue::provision(pool, connect).await;
        let mut tx = t.db.begin_platform("test: catalog").await.unwrap();
        // The fixture's closure stands in for kn-core's, which its own catalog test checks.
        sqlx::query("DROP TABLE org_node_closure")
            .execute(tx.conn())
            .await
            .unwrap();
        check_catalog(&mut tx, &["public"], &kn_jobs::testing::catalog_exceptions())
            .await
            .unwrap();
        tx.rollback().await.unwrap();
    }

    /// A tenant transaction sees only its own tenant's jobs.
    #[sqlx::test(migrations = false)]
    async fn a_tenant_sees_only_its_jobs(pool: PgPoolOptions, connect: PgConnectOptions) {
        let t = TestQueue::provision(pool, connect).await;
        let a = t.tenant("a").await;
        let b = t.tenant("b").await;
        enqueue(&t, &a, job(1)).await;
        enqueue(&t, &b, job(2)).await;
        let mut tx = t.db.begin_tenant(&a, kn_db::NodeBinding::root("test")).await.unwrap();
        let seen: i64 = sqlx::query_scalar("SELECT count(*) FROM job_queue")
            .fetch_one(tx.conn())
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        assert_eq!(seen, 1);
    }

    #[sqlx::test(migrations = false)]
    async fn enqueue_is_part_of_the_transaction(pool: PgPoolOptions, connect: PgConnectOptions) {
        let t = TestQueue::provision(pool, connect).await;
        let a = t.tenant("a").await;
        let mut tx = t.db.begin_tenant(&a, kn_db::NodeBinding::root("test")).await.unwrap();
        t.queue
            .enqueue(&mut tx, &kn_jobs::NodeContext::system(a.id(), "test"), job(1))
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        assert_eq!(t.depth().await, (0, 0));
    }
}

// ---------------------------------------------------------------------------------------------
// C1: one claim path
// ---------------------------------------------------------------------------------------------

mod claim {
    use super::*;

    /// Two claimers on one database take every job exactly once.
    #[sqlx::test(migrations = false)]
    async fn skip_locked_claims_each_job_once(pool: PgPoolOptions, connect: PgConnectOptions) {
        let t = TestQueue::provision(pool, connect).await;
        let a = t.tenant("a").await;
        let b = t.tenant("b").await;
        let mut ids = HashSet::new();
        for n in 0..20 {
            let scope = if n % 2 == 0 { &a } else { &b };
            ids.insert(enqueue(&t, scope, job(n)).await);
        }
        let claimer = |t: TestQueue| async move {
            let mut mine = Vec::new();
            while let Some(c) = claim(&t, Duration::from_secs(60), &no_limit).await {
                mine.push(c.id);
            }
            mine
        };
        let (one, two) = tokio::join!(claimer(t.clone()), claimer(t.clone()));
        let mut all: Vec<Uuid> = one.iter().chain(two.iter()).copied().collect();
        assert_eq!(all.len(), 20, "one {} two {}", one.len(), two.len());
        all.sort();
        all.dedup();
        assert_eq!(all.len(), 20);
        assert_eq!(all.into_iter().collect::<HashSet<_>>(), ids);
    }

    /// The claim answers the tenant and the job id; the job is read in the tenant's transaction.
    #[sqlx::test(migrations = false)]
    async fn returns_tenant_and_id_only(pool: PgPoolOptions, connect: PgConnectOptions) {
        let t = TestQueue::provision(pool, connect).await;
        let a = t.tenant("a").await;
        let id = enqueue(&t, &a, job(1)).await;
        let ClaimedJob {
            tenant, id: claimed, ..
        } = claim(&t, Duration::from_secs(60), &no_limit).await.unwrap();
        assert_eq!((tenant, claimed), (a.id(), id));
        let (attempts, _, leased) = t.job(id).await.unwrap();
        assert_eq!((attempts, leased), (1, true));
        // Nothing else is claimable while the lease holds.
        assert!(claim(&t, Duration::from_secs(60), &no_limit).await.is_none());
    }

    /// A job enqueued with a delay is not claimed before it is due.
    #[sqlx::test(migrations = false)]
    async fn a_delayed_job_waits(pool: PgPoolOptions, connect: PgConnectOptions) {
        let t = TestQueue::provision(pool, connect).await;
        let a = t.tenant("a").await;
        let id = enqueue(&t, &a, job(1).after(Duration::from_secs(60))).await;
        assert!(claim(&t, Duration::from_secs(60), &no_limit).await.is_none());
        t.make_due(id).await;
        assert_eq!(claim(&t, Duration::from_secs(60), &no_limit).await.unwrap().id, id);
    }
}

// ---------------------------------------------------------------------------------------------
// C12: leases and retries
// ---------------------------------------------------------------------------------------------

mod lease {
    use super::*;

    /// A job whose process died is claimed again when its lease runs out and counts an attempt;
    /// past its last attempt the queue gives up with `Abandoned`.
    #[sqlx::test(migrations = false)]
    async fn expired_lease_is_reclaimed_and_counts_an_attempt(pool: PgPoolOptions, connect: PgConnectOptions) {
        let t = TestQueue::provision(pool, connect).await;
        let a = t.tenant("a").await;
        let id = enqueue(&t, &a, job(1).with_policy(policy(2, 0, 60))).await;

        let first = claim(&t, Duration::from_secs(60), &no_limit).await.unwrap();
        assert_eq!(first.id, id);
        t.expire_lease(id).await;
        let second = claim(&t, Duration::from_secs(60), &no_limit).await.unwrap();
        assert_eq!(second.id, id);
        assert_eq!(t.job(id).await.unwrap().0, 2);

        // The second holder dies too: the next claim is past the last attempt.
        t.expire_lease(id).await;
        let handler = Recorder::new(&t, Behavior::Done);
        let w = workers(&t, &[a], Arc::clone(&handler), 1);
        assert!(w.run_once().await.unwrap());
        assert_eq!(handler.runs.load(Ordering::SeqCst), 0);
        assert_eq!(handler.given_up(), vec![(id, GiveUp::Abandoned)]);
        assert_eq!(t.depth().await, (0, 0));
    }

    /// A running job's lease is renewed, so a job longer than its lease is not taken twice.
    #[sqlx::test(migrations = false)]
    async fn a_running_job_keeps_its_lease(pool: PgPoolOptions, connect: PgConnectOptions) {
        let t = TestQueue::provision(pool, connect).await;
        let a = t.tenant("a").await;
        let id = enqueue(&t, &a, job(1).with_policy(policy(1, 0, 30))).await;
        let handler = Recorder::new(&t, Behavior::Sleep(Duration::from_millis(2500)));
        let mut s = settings(1);
        s.lease = Duration::from_secs(1);
        let w = Workers::builder(t.db.clone(), t.queue.clone(), s, scopes(&[a]), limit(64))
            .handle(KIND, Arc::clone(&handler) as Arc<dyn Handler>)
            .build();
        let run = tokio::spawn(async move { w.run_once().await.unwrap() });
        tokio::time::sleep(Duration::from_millis(1800)).await;
        assert!(claim(&t, Duration::from_secs(60), &no_limit).await.is_none());
        assert!(run.await.unwrap());
        assert!(t.job(id).await.is_none());
        assert_eq!(handler.runs.load(Ordering::SeqCst), 1);
    }
}

mod retry {
    use super::*;

    /// A transient failure runs again after the backoff, doubled per attempt; the last one gives
    /// up with the handler's error.
    #[sqlx::test(migrations = false)]
    async fn transient_failure_backs_off_and_doubles(pool: PgPoolOptions, connect: PgConnectOptions) {
        let t = TestQueue::provision(pool, connect).await;
        let a = t.tenant("a").await;
        let id = enqueue(&t, &a, job(1).with_policy(policy(3, 10, 60))).await;
        let handler = Recorder::new(&t, Behavior::Retry);
        let w = workers(&t, &[a], Arc::clone(&handler), 1);

        assert!(w.run_once().await.unwrap());
        let (attempts, due_in, leased) = t.job(id).await.unwrap();
        assert_eq!((attempts, leased), (1, false));
        assert!((9.0..=10.5).contains(&due_in), "{due_in}");
        assert!(!w.run_once().await.unwrap(), "not due yet");

        t.make_due(id).await;
        assert!(w.run_once().await.unwrap());
        let (attempts, due_in, _) = t.job(id).await.unwrap();
        assert_eq!(attempts, 2);
        assert!((19.0..=20.5).contains(&due_in), "{due_in}");

        t.make_due(id).await;
        assert!(w.run_once().await.unwrap());
        assert!(t.job(id).await.is_none());
        assert_eq!(
            handler.given_up(),
            vec![(id, GiveUp::Exhausted("transient failure 3".to_owned()))]
        );
        assert_eq!(handler.runs.load(Ordering::SeqCst), 3);
    }
}

// ---------------------------------------------------------------------------------------------
// C11: enforced timeouts
// ---------------------------------------------------------------------------------------------

mod timeout {
    use super::*;

    #[sqlx::test(migrations = false)]
    async fn a_handler_past_its_timeout_is_cancelled(pool: PgPoolOptions, connect: PgConnectOptions) {
        let t = TestQueue::provision(pool, connect).await;
        let a = t.tenant("a").await;
        let id = enqueue(&t, &a, job(1).with_policy(policy(3, 0, 1))).await;
        let handler = Recorder::new(&t, Behavior::Sleep(Duration::from_secs(30)));
        let w = workers(&t, &[a], Arc::clone(&handler), 1);
        let started = Instant::now();
        assert!(w.run_once().await.unwrap());
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
        assert!(
            handler.dropped.load(Ordering::SeqCst),
            "the attempt's future was dropped"
        );
        // A timeout is final, not retried (spec p3/01 C11).
        assert_eq!(handler.given_up(), vec![(id, GiveUp::TimedOut)]);
        assert_eq!(t.depth().await, (0, 0));
    }
}

// ---------------------------------------------------------------------------------------------
// C14: fairness
// ---------------------------------------------------------------------------------------------

mod fairness {
    use super::*;

    /// One tenant's backlog takes at most its limit of running jobs; the next claim goes to
    /// another tenant.
    #[sqlx::test(migrations = false)]
    async fn one_tenant_cannot_take_every_worker(pool: PgPoolOptions, connect: PgConnectOptions) {
        let t = TestQueue::provision(pool, connect).await;
        let busy = t.tenant("busy").await;
        let quiet = t.tenant("quiet").await;
        for n in 0..6 {
            enqueue(&t, &busy, job(n)).await;
        }
        let late = enqueue(&t, &quiet, job(99)).await;
        let two = |_: TenantId| 2;
        let mut by_tenant = Vec::new();
        while let Some(c) = claim(&t, Duration::from_secs(60), &two).await {
            by_tenant.push((c.tenant, c.id));
        }
        let busy_running = by_tenant.iter().filter(|(tenant, _)| *tenant == busy.id()).count();
        assert_eq!(busy_running, 2, "{by_tenant:?}");
        assert!(by_tenant.contains(&(quiet.id(), late)), "{by_tenant:?}");
        assert_eq!(by_tenant.len(), 3);
    }

    /// The same through the workers: four workers, a limit of two, the quiet tenant's job runs
    /// while the busy tenant's backlog waits.
    #[sqlx::test(migrations = false)]
    async fn workers_keep_the_limit(pool: PgPoolOptions, connect: PgConnectOptions) {
        let t = TestQueue::provision(pool, connect).await;
        let busy = t.tenant("busy").await;
        let quiet = t.tenant("quiet").await;
        for n in 0..6 {
            enqueue(&t, &busy, job(n)).await;
        }
        let handler = Recorder::new(&t, Behavior::Block);
        let w = Workers::builder(
            t.db.clone(),
            t.queue.clone(),
            settings(4),
            scopes(&[busy, quiet.clone()]),
            limit(2),
        )
        .handle(KIND, Arc::clone(&handler) as Arc<dyn Handler>)
        .build();
        let cancel = CancellationToken::new();
        let running = tokio::spawn(w.run(cancel.clone()));
        let deadline = Instant::now() + Duration::from_secs(10);
        while handler.runs.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            handler.runs.load(Ordering::SeqCst),
            2,
            "the busy tenant holds two workers"
        );
        let quiet_job = enqueue(&t, &quiet, job(99)).await;
        t.queue.wake();
        while handler.runs.load(Ordering::SeqCst) < 3 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(handler.runs.load(Ordering::SeqCst), 3);
        assert!(t.job(quiet_job).await.unwrap().2, "the quiet tenant's job runs");
        cancel.cancel();
        running.await.unwrap();
        // Stopping handed every running job back without spending an attempt.
        assert_eq!(t.depth().await, (7, 0));
        assert_eq!(t.job(quiet_job).await.unwrap().0, 0);
    }
}

// ---------------------------------------------------------------------------------------------
// Finishing, dead jobs
// ---------------------------------------------------------------------------------------------

mod finish {
    use super::*;

    /// A handler that completes the job in its own transaction ends it exactly once.
    #[sqlx::test(migrations = false)]
    async fn complete_in_the_handlers_transaction(pool: PgPoolOptions, connect: PgConnectOptions) {
        let t = TestQueue::provision(pool, connect).await;
        let a = t.tenant("a").await;
        enqueue(&t, &a, job(1)).await;
        let handler = Recorder::new(&t, Behavior::CompleteInTx);
        let w = workers(&t, &[a], Arc::clone(&handler), 1);
        assert!(w.run_once().await.unwrap());
        assert_eq!(t.depth().await, (0, 0));
        assert!(handler.given_up().is_empty());
    }

    /// The running workers pick up a job as soon as it is enqueued and woken.
    #[sqlx::test(migrations = false)]
    async fn workers_run_what_is_enqueued(pool: PgPoolOptions, connect: PgConnectOptions) {
        let t = TestQueue::provision(pool, connect).await;
        let a = t.tenant("a").await;
        let handler = Recorder::new(&t, Behavior::Done);
        let w = workers(&t, std::slice::from_ref(&a), Arc::clone(&handler), 2);
        let cancel = CancellationToken::new();
        let running = tokio::spawn(w.run(cancel.clone()));
        for n in 0..5 {
            enqueue(&t, &a, job(n)).await;
        }
        t.queue.wake();
        let deadline = Instant::now() + Duration::from_secs(10);
        while t.depth().await.0 > 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        cancel.cancel();
        running.await.unwrap();
        assert_eq!(t.depth().await, (0, 0));
        assert_eq!(handler.runs.load(Ordering::SeqCst), 5);
    }

    /// A job of a kind nobody handles, or of a tenant this process does not know, is dead; an
    /// operator replays or discards it.
    #[sqlx::test(migrations = false)]
    async fn unrunnable_jobs_are_dead_until_replayed(pool: PgPoolOptions, connect: PgConnectOptions) {
        let t = TestQueue::provision(pool, connect).await;
        let a = t.tenant("a").await;
        let stranger = t.tenant("stranger").await;
        let unknown_kind = enqueue(&t, &a, NewJob::new("nobody.handles", serde_json::json!({}))).await;
        let unknown_tenant = enqueue(&t, &stranger, job(1)).await;
        let handler = Recorder::new(&t, Behavior::Done);
        let w = workers(&t, std::slice::from_ref(&a), Arc::clone(&handler), 1);
        assert!(w.run_once().await.unwrap());
        assert!(w.run_once().await.unwrap());
        assert_eq!(t.depth().await, (0, 2));

        let mut tx = t.db.begin_platform("test: dead").await.unwrap();
        let dead = dead::list(&mut tx, &t.queue, 10).await.unwrap();
        let reasons: Vec<(Uuid, &str)> = dead.iter().map(|d| (d.id, d.reason.as_str())).collect();
        assert!(
            reasons.contains(&(unknown_kind, "no handler for kind nobody.handles")),
            "{reasons:?}"
        );
        assert!(
            reasons.contains(&(unknown_tenant, "the tenant is unknown to this process")),
            "{reasons:?}"
        );
        assert!(dead::discard(&mut tx, &t.queue, unknown_kind).await.unwrap());
        assert!(dead::replay(&mut tx, &t.queue, unknown_tenant).await.unwrap());
        assert!(!dead::replay(&mut tx, &t.queue, unknown_tenant).await.unwrap());
        tx.commit().await.unwrap();
        assert_eq!(t.depth().await, (1, 0));
        assert_eq!(
            t.job(unknown_tenant).await.unwrap().0,
            0,
            "a replay starts the attempts again"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// kn-dev spec p9/06 R1–R7: the node context work carries
// ---------------------------------------------------------------------------------------------

mod context {
    use kn_jobs::{ContextCheck, ContextError, EndReason, NodeContext};

    use super::*;

    /// A check that answers what the test sets, and records the contexts it saw.
    struct Fixed {
        answer: Option<EndReason>,
        seen: Mutex<Vec<(Uuid, Option<Uuid>, Uuid)>>,
    }

    impl Fixed {
        fn new(answer: Option<EndReason>) -> Arc<Self> {
            Arc::new(Self {
                answer,
                seen: Mutex::new(Vec::new()),
            })
        }
    }

    impl ContextCheck for Fixed {
        fn check<'a, 'db>(
            &'a self,
            tx: &'a mut TenantTx<'db>,
            context: &'a NodeContext,
            _actor: Option<Uuid>,
        ) -> BoxFuture<'a, Result<Option<EndReason>, sqlx::Error>> {
            self.seen
                .lock()
                .unwrap()
                .push((context.node(), context.assignment(), tx.node()));
            let answer = self.answer;
            async move { Ok(answer) }.boxed()
        }
    }

    async fn enqueue_at(t: &TestQueue, scope: &TenantScope, context: &NodeContext, job: NewJob) -> Uuid {
        let mut tx =
            t.db.begin_tenant(scope, kn_db::NodeBinding::node(context.node()))
                .await
                .unwrap();
        let id = t.queue.enqueue(&mut tx, context, job).await.unwrap();
        tx.commit().await.unwrap();
        id
    }

    #[sqlx::test(migrations = false)]
    async fn system_binds_root(pool: PgPoolOptions, connect: PgConnectOptions) {
        let t = TestQueue::provision(pool, connect).await;
        let a = t.tenant("a").await;
        let context = NodeContext::system(a.id(), "test");
        assert_eq!(context.node(), a.id().as_uuid());
        assert_eq!(context.assignment(), None);
        let id = enqueue_at(&t, &a, &context, job(1)).await;
        let mut tx = t.db.begin_platform("test: read").await.unwrap();
        let (node, assignment): (Uuid, Option<Uuid>) =
            sqlx::query_as("SELECT org_node_id, org_assignment_id FROM job_queue WHERE id = $1")
                .bind(id)
                .fetch_one(tx.conn())
                .await
                .unwrap();
        tx.rollback().await.unwrap();
        assert_eq!((node, assignment), (a.id().as_uuid(), None));
    }

    #[sqlx::test(migrations = false)]
    async fn narrowed_outside_reach_is_refused(pool: PgPoolOptions, connect: PgConnectOptions) {
        let t = TestQueue::provision(pool, connect).await;
        let a = t.tenant("a").await;
        let n1 = t.node(&a, None).await;
        let n1a = t.node(&a, Some(n1)).await;
        let n2 = t.node(&a, None).await;
        let assignment = Some(Uuid::now_v7());
        let mut tx = t.db.begin_tenant(&a, kn_db::NodeBinding::node(n1)).await.unwrap();
        let below = NodeContext::narrowed(&mut tx, n1a, assignment, jiff::Timestamp::now())
            .await
            .unwrap();
        assert_eq!(below.node(), n1a);
        for outside in [n2, a.id().as_uuid()] {
            let refused = NodeContext::narrowed(&mut tx, outside, assignment, jiff::Timestamp::now()).await;
            assert!(
                matches!(refused, Err(ContextError::OutOfReach)),
                "{outside}: {refused:?}"
            );
        }
        // Work with no assignment sits at the root only (R1's check).
        let refused = NodeContext::narrowed(&mut tx, n1a, None, jiff::Timestamp::now()).await;
        assert!(matches!(refused, Err(ContextError::OutOfReach)));
        tx.rollback().await.unwrap();
        // A root binding narrows to any node of its tenant.
        let mut tx = t.db.begin_tenant(&a, kn_db::NodeBinding::root("test")).await.unwrap();
        assert!(
            NodeContext::narrowed(&mut tx, n2, assignment, jiff::Timestamp::now())
                .await
                .is_ok()
        );
        tx.rollback().await.unwrap();
    }

    #[sqlx::test(migrations = false)]
    async fn bound_takes_the_transactions_binding(pool: PgPoolOptions, connect: PgConnectOptions) {
        let t = TestQueue::provision(pool, connect).await;
        let a = t.tenant("a").await;
        let n1 = t.node(&a, None).await;
        let assignment = Uuid::now_v7();
        let check = Fixed::new(None);
        let mut tx = t.db.begin_tenant(&a, kn_db::NodeBinding::node(n1)).await.unwrap();
        let before = jiff::Timestamp::now();
        let context = NodeContext::bound(&mut tx, Some(assignment), None, check.as_ref())
            .await
            .unwrap();
        assert_eq!((context.node(), context.assignment()), (n1, Some(assignment)));
        assert!(context.bound_at() >= before.checked_sub(jiff::SignedDuration::from_secs(5)).unwrap());
        assert_eq!(check.seen.lock().unwrap().as_slice(), &[(n1, Some(assignment), n1)]);
        // Below the root a context always names its assignment.
        let refused = NodeContext::bound(&mut tx, None, None, check.as_ref()).await;
        assert!(matches!(refused, Err(ContextError::Ended(EndReason::AssignmentEnded))));
        tx.rollback().await.unwrap();
    }

    #[sqlx::test(migrations = false)]
    async fn bound_refuses_a_suspended_context(pool: PgPoolOptions, connect: PgConnectOptions) {
        let t = TestQueue::provision(pool, connect).await;
        let a = t.tenant("a").await;
        let n1 = t.node(&a, None).await;
        let check = Fixed::new(Some(EndReason::NodeSuspended));
        let mut tx = t.db.begin_tenant(&a, kn_db::NodeBinding::node(n1)).await.unwrap();
        let refused = NodeContext::bound(&mut tx, Some(Uuid::now_v7()), None, check.as_ref()).await;
        assert!(matches!(refused, Err(ContextError::Ended(EndReason::NodeSuspended))));
        tx.rollback().await.unwrap();
    }

    /// R1: the row and the payload hold the node context, never a list of node ids.
    #[sqlx::test(migrations = false)]
    async fn job_stores_node_not_reach(pool: PgPoolOptions, connect: PgConnectOptions) {
        let t = TestQueue::provision(pool, connect).await;
        let mut tx = t.db.begin_platform("test: columns").await.unwrap();
        let columns: Vec<(String, String)> = sqlx::query_as(
            "SELECT column_name::text, data_type::text FROM information_schema.columns \
             WHERE table_name = 'job_queue' AND column_name LIKE '%node%' ORDER BY column_name",
        )
        .fetch_all(tx.conn())
        .await
        .unwrap();
        tx.rollback().await.unwrap();
        assert_eq!(columns, vec![("org_node_id".to_owned(), "uuid".to_owned())]);
    }

    /// R6: both tables carry the node columns and R1's check.
    #[sqlx::test(migrations = false)]
    async fn assignment_or_root_check(pool: PgPoolOptions, connect: PgConnectOptions) {
        let t = TestQueue::provision(pool, connect).await;
        let a = t.tenant("a").await;
        let n1 = t.node(&a, None).await;
        let mut tx = t.db.begin_platform("test: check").await.unwrap();
        for table in ["job_queue", "job_queue_dead"] {
            let sql = if table == "job_queue" {
                "INSERT INTO job_queue (id, tenant_id, kind, payload, run_at, max_attempts, backoff_seconds, \
                 timeout_seconds, org_node_id, bound_at) VALUES ($1, $2, 'k', '{}', now(), 1, 0, 1, $3, now())"
            } else {
                "INSERT INTO job_queue_dead (id, tenant_id, kind, payload, attempts, max_attempts, backoff_seconds, \
                 timeout_seconds, reason, org_node_id, bound_at) VALUES ($1, $2, 'k', '{}', 1, 1, 0, 1, 'r', $3, now())"
            };
            sqlx::query("SAVEPOINT s").execute(tx.conn()).await.unwrap();
            let refused = sqlx::query(sql)
                .bind(Uuid::now_v7())
                .bind(a.id().as_uuid())
                .bind(n1)
                .execute(tx.conn())
                .await;
            assert!(refused.is_err(), "{table}: node work without an assignment");
            sqlx::query("ROLLBACK TO SAVEPOINT s").execute(tx.conn()).await.unwrap();
        }
        tx.rollback().await.unwrap();
    }

    /// R7: every transaction of the job binds its node, and R3 runs before the handler.
    #[sqlx::test(migrations = false)]
    async fn binds_the_stored_node(pool: PgPoolOptions, connect: PgConnectOptions) {
        let t = TestQueue::provision(pool, connect).await;
        let a = t.tenant("a").await;
        let n1 = t.node(&a, None).await;
        let assignment = Uuid::now_v7();
        let mut tx = t.db.begin_tenant(&a, kn_db::NodeBinding::node(n1)).await.unwrap();
        let context = NodeContext::bound(&mut tx, Some(assignment), None, Fixed::new(None).as_ref())
            .await
            .unwrap();
        t.queue.enqueue(&mut tx, &context, job(1)).await.unwrap();
        tx.commit().await.unwrap();
        let check = Fixed::new(None);
        let handler = Recorder::new(&t, Behavior::Done);
        let w = Workers::builder(
            t.db.clone(),
            t.queue.clone(),
            settings(1),
            scopes(std::slice::from_ref(&a)),
            limit(4),
        )
        .handle(KIND, handler.clone())
        .context_check(check.clone())
        .build();
        assert!(w.run_once().await.unwrap());
        assert_eq!(handler.runs.load(Ordering::SeqCst), 1);
        assert_eq!(check.seen.lock().unwrap().as_slice(), &[(n1, Some(assignment), n1)]);
        assert_eq!(t.depth().await, (0, 0));
    }

    /// R3, R4: a job whose context ended never reaches its handler's `run`; the handler records
    /// the end, and the job is dead with the reason, its context kept for a replay (R5).
    #[sqlx::test(migrations = false)]
    async fn hop_check_before_handler(pool: PgPoolOptions, connect: PgConnectOptions) {
        let t = TestQueue::provision(pool, connect).await;
        let a = t.tenant("a").await;
        let n1 = t.node(&a, None).await;
        let assignment = Uuid::now_v7();
        let mut tx = t.db.begin_tenant(&a, kn_db::NodeBinding::node(n1)).await.unwrap();
        let context = NodeContext::bound(&mut tx, Some(assignment), None, Fixed::new(None).as_ref())
            .await
            .unwrap();
        let id = t.queue.enqueue(&mut tx, &context, job(1)).await.unwrap();
        tx.commit().await.unwrap();
        let handler = Recorder::new(&t, Behavior::Done);
        let w = Workers::builder(
            t.db.clone(),
            t.queue.clone(),
            settings(1),
            scopes(std::slice::from_ref(&a)),
            limit(4),
        )
        .handle(KIND, handler.clone())
        .context_check(Fixed::new(Some(EndReason::NodeSuspended)))
        .build();
        assert!(w.run_once().await.unwrap());
        assert_eq!(handler.runs.load(Ordering::SeqCst), 0, "the handler never ran");
        assert_eq!(
            handler.given_up(),
            vec![(id, GiveUp::ContextEnded(EndReason::NodeSuspended))]
        );
        assert_eq!(t.depth().await, (0, 1));
        let mut tx = t.db.begin_platform("test: dead").await.unwrap();
        let dead = dead::list(&mut tx, &t.queue, 10).await.unwrap();
        assert_eq!(dead[0].reason, "org-context-ended: node-suspended");
        // R5: a replay keeps the stored node and assignment, with a new boundAt.
        assert!(dead::replay(&mut tx, &t.queue, id).await.unwrap());
        let (node, kept, fresh): (Uuid, Option<Uuid>, bool) = sqlx::query_as(
            "SELECT org_node_id, org_assignment_id, bound_at > now() - interval '1 minute' FROM job_queue WHERE id = $1",
        )
        .bind(id)
        .fetch_one(tx.conn())
        .await
        .unwrap();
        tx.commit().await.unwrap();
        assert_eq!((node, kept, fresh), (n1, Some(assignment), true));
    }
}
