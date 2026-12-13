use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures::future::BoxFuture;
use kn_config::Live;
use kn_db::{Db, TenantScope, Timeouts, TxTimeouts};
use sqlx::Row as _;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::error::{OutboxError, Result};
use crate::headers::{MSG_ID, ORG_NODE_ID, OUTBOX_SEQ, TENANT_ID};
use crate::message::Headers;
use crate::metrics::Metrics;
use crate::outbox::{Outbox, Queue};

/// The label of every relay transaction. Its `idle_in_transaction_session_timeout` is
/// [`RelaySettings::idle_in_transaction_timeout`].
pub const RELAY_LABEL: &str = "outbox-relay";

const STATS_LABEL: &str = "outbox-stats";

/// The label of [`Relay::oldest_age`]'s read.
pub const OLDEST_AGE_LABEL: &str = "outbox-oldest-age";

/// The relay's tunables. The defaults are the seeded values of the settings named on each
/// field (spec p1/05 → Settings); slice p1/04 serves them, and [`Relay::new`] takes them as a
/// [`Live`] value read at each use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelaySettings {
    /// Drain tasks in this process (`events.outbox.relay.tasks`, 4; 1–64). A change starts or
    /// stops drain tasks within one poll interval.
    pub tasks: usize,
    /// Rows per drain iteration, both queues together (`events.outbox.relay.batch-size`, 500).
    pub batch_size: u32,
    /// How long an idle drain task waits for a wake-up before it looks again
    /// (`events.outbox.relay.poll-ms`, 100 ms). Rows other processes write are found this way.
    pub poll: Duration,
    /// The limit on each publish and each ack (`events.outbox.relay.ack-timeout-ms`, 5 s).
    pub ack_timeout: Duration,
    /// `idle_in_transaction_session_timeout` of a relay transaction
    /// (`events.outbox.relay.idle-in-transaction-timeout-ms`, 15 s).
    pub idle_in_transaction_timeout: Duration,
    /// How often the depth and oldest-age gauges are read (`events.outbox.stats-interval-ms`,
    /// 15 s).
    pub stats_interval: Duration,
}

impl Default for RelaySettings {
    fn default() -> Self {
        Self {
            tasks: 4,
            batch_size: 500,
            poll: Duration::from_millis(100),
            ack_timeout: Duration::from_secs(5),
            idle_in_transaction_timeout: Duration::from_secs(15),
            stats_interval: Duration::from_secs(15),
        }
    }
}

/// One message as the relay hands it to a [`Publisher`]: the stored subject, headers and body,
/// plus the headers the relay sets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutgoingMessage {
    /// The subject.
    pub subject: String,
    /// Every header, the relay's included (`Nats-Msg-Id`, `X-Tenant-Id` on a tenant event,
    /// `Kelta-Outbox-Seq`).
    pub headers: Vec<(String, String)>,
    /// The body, unchanged.
    pub payload: Bytes,
    /// The message id, also in the `Nats-Msg-Id` header.
    pub id: Uuid,
}

impl OutgoingMessage {
    /// The value of header `name`.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// The stream's acknowledgement of one message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishAck {
    /// The stream already had a message with this `Nats-Msg-Id` inside its duplicate window.
    pub duplicate: bool,
}

/// Why a publish failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishFailure {
    /// The message is larger than the server takes. The only permanent failure: the row moves to
    /// its dead table (spec p1/05 C12).
    MaxPayloadExceeded(String),
    /// Anything else (timeout, no responders, no stream, disconnect): the partition is retried.
    Transient(String),
}

impl fmt::Display for PublishFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PublishFailure::MaxPayloadExceeded(m) => write!(f, "maximum payload exceeded: {m}"),
            PublishFailure::Transient(m) => f.write_str(m),
        }
    }
}

/// Resolves when the stream acknowledges a sent message.
pub type AckFuture = BoxFuture<'static, std::result::Result<PublishAck, PublishFailure>>;

/// Where the relay publishes. `kn-nats` implements it for its JetStream connection; tests use
/// doubles. `send` must not wait for the ack: the relay sends a whole batch, in order, on one
/// connection, then awaits the acks in order.
pub trait Publisher: Send + Sync + 'static {
    /// Sends one message and returns the future of its ack.
    fn send(&self, msg: OutgoingMessage) -> BoxFuture<'_, std::result::Result<AckFuture, PublishFailure>>;
}

/// Most drain tasks one process runs (the maximum of `events.outbox.relay.tasks`).
pub const MAX_RELAY_TASKS: usize = 64;

/// The relay of one process: [`RelaySettings::tasks`] drain tasks and the stats task. Run it
/// as one critical background task (spec p1/01 C18): [`Relay::run`] returns an error only when
/// a task ended on its own, which must stop the process.
#[derive(Clone)]
pub struct Relay {
    db: Db,
    outbox: Outbox,
    publisher: Arc<dyn Publisher>,
    settings: Live<RelaySettings>,
    metrics: Metrics,
    startup_owner: Arc<()>,
}

impl fmt::Debug for Relay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Relay")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

/// A bounded startup prefix: at most one head per queue/partition, not a transaction commit
/// ordering token. Only its creating relay (or a clone) can drain it. No SQL lock/connection
/// is retained while startup waits.
#[derive(Debug)]
pub struct StartupBarrier {
    owner: Arc<()>,
    bounds: Vec<StartupBound>,
}

#[derive(Clone, Copy, Debug)]
struct StartupBound {
    partition: i16,
    tenant: Option<i64>,
    platform: Option<i64>,
}

/// The relay's transaction timeouts: the pool's own, with the relay's idle-in-transaction
/// timeout on its platform transactions.
struct RelayTimeouts {
    inner: Arc<dyn TxTimeouts>,
    settings: Live<RelaySettings>,
}

impl TxTimeouts for RelayTimeouts {
    fn tenant(&self, scope: &TenantScope) -> Timeouts {
        self.inner.tenant(scope)
    }

    fn platform(&self, label: &'static str) -> Timeouts {
        Timeouts {
            idle_in_transaction: self.settings.get().idle_in_transaction_timeout,
            ..self.inner.platform(label)
        }
    }
}

/// What one drain iteration did.
enum Drained {
    /// No partition with rows was free.
    Idle,
    /// Drained some of `partition`; `retry` = stopped at a transient failure.
    Batch { partition: i16, retry: bool },
}

/// One claimed row.
struct Claimed {
    queue: Queue,
    seq: i64,
    id: Uuid,
    tenant: Option<Uuid>,
    org_node: Option<Uuid>,
    subject: String,
    headers: Headers,
    payload: Vec<u8>,
    created_us: i64,
}

/// The name of a row's publish span.
pub const PUBLISH_SPAN: &str = "kn.outbox.publish";

impl Claimed {
    /// The row's publish span: a root of its own, with the row's tenant when it has one.
    fn span(&self) -> tracing::Span {
        let span =
            tracing::info_span!(parent: None, PUBLISH_SPAN, outbox.id = %self.id, outbox.queue = self.queue.as_str());
        if let Some(tenant) = self.tenant {
            kn_telemetry::tenant::record(&span, tenant);
        }
        span
    }

    fn outgoing(&self) -> OutgoingMessage {
        let mut headers: Vec<(String, String)> =
            self.headers.iter().map(|(k, v)| (k.to_owned(), v.to_owned())).collect();
        headers.push((MSG_ID.to_owned(), self.id.to_string()));
        if let Some(tenant) = self.tenant {
            headers.push((TENANT_ID.to_owned(), tenant.to_string()));
            // Kn-dev spec p9/06 R37: the row's node beside its tenant.
            headers.push((ORG_NODE_ID.to_owned(), self.org_node.unwrap_or(tenant).to_string()));
        }
        headers.push((OUTBOX_SEQ.to_owned(), self.seq.to_string()));
        OutgoingMessage {
            subject: self.subject.clone(),
            headers,
            payload: Bytes::copy_from_slice(&self.payload),
            id: self.id,
        }
    }
}

impl Relay {
    /// A relay over `db`'s pool. Its transactions take the pool's timeouts, with
    /// `settings.idle_in_transaction_timeout` as the idle-in-transaction timeout.
    pub fn new(
        db: &Db,
        outbox: Outbox,
        publisher: Arc<dyn Publisher>,
        settings: impl Into<Live<RelaySettings>>,
    ) -> Self {
        let settings = settings.into();
        let db = db.clone().with_timeouts(Arc::new(RelayTimeouts {
            inner: db.timeouts(),
            settings: settings.clone(),
        }));
        let metrics = Metrics::global().for_outbox(outbox.schema());
        Self {
            db,
            outbox,
            publisher,
            settings,
            metrics,
            startup_owner: Arc::new(()),
        }
    }

    /// Captures the currently visible queue heads in one SQL snapshot. Missing partition
    /// metadata is loaded through Outbox::load. Sequence holes/uncommitted rows are not a
    /// commit fence: applications subscribe before loading their repeatable snapshots.
    pub async fn capture_startup(&self) -> Result<StartupBarrier> {
        if self.outbox.partitions().is_none() {
            self.outbox.load(&self.db).await?;
        }
        let mut tx = self.db.begin_platform(RELAY_LABEL).await?;
        let rows: Vec<(i16, Option<i64>, Option<i64>)> = sqlx::query_as(self.outbox.schema().sql().startup_heads)
            .fetch_all(tx.conn())
            .await?;
        tx.rollback().await?;
        let bounds = rows
            .into_iter()
            .filter(|(_, tenant, platform)| tenant.is_some() || platform.is_some())
            .map(|(partition, tenant, platform)| StartupBound {
                partition,
                tenant,
                platform,
            })
            .collect();
        Ok(StartupBarrier {
            owner: self.startup_owner.clone(),
            bounds,
        })
    }

    /// Drains only the captured bounded prefix using the normal publisher, acknowledgement,
    /// dead-letter, partition lock and transaction implementation. Larger concurrent queue
    /// sequences never extend it. A locked/failed captured row cannot count as drained.
    /// Dropping this future cancels startup work; it starts no detached relay task.
    pub async fn drain_startup(&self, barrier: StartupBarrier) -> Result<()> {
        if !Arc::ptr_eq(&barrier.owner, &self.startup_owner) {
            return Err(OutboxError::ForeignStartupBarrier);
        }
        let mut bounds = barrier.bounds;
        let mut backoff = Duration::from_millis(50);
        while !bounds.is_empty() {
            let mut remaining = Vec::new();
            let mut progress = false;
            let mut retry = false;
            for bound in bounds {
                if !self.startup_remaining(bound).await? {
                    continue;
                }
                match self.drain_before(bound).await? {
                    Drained::Idle => {}
                    Drained::Batch { retry: failed, .. } => {
                        progress |= !failed;
                        retry |= failed;
                    }
                }
                if self.startup_remaining(bound).await? {
                    remaining.push(bound);
                }
            }
            bounds = remaining;
            if !bounds.is_empty() && (retry || !progress) {
                tokio::time::sleep(if retry { backoff } else { self.settings.get().poll }).await;
                if retry {
                    backoff = (backoff * 2).min(Duration::from_secs(2));
                }
            } else {
                backoff = Duration::from_millis(50);
            }
        }
        Ok(())
    }

    async fn startup_remaining(&self, bound: StartupBound) -> Result<bool> {
        let mut tx = self.db.begin_platform(RELAY_LABEL).await?;
        let remaining = sqlx::query_scalar(self.outbox.schema().sql().startup_remaining)
            .bind(bound.partition)
            .bind(bound.tenant)
            .bind(bound.platform)
            .fetch_one(tx.conn())
            .await?;
        tx.rollback().await?;
        Ok(remaining)
    }

    async fn drain_before(&self, bound: StartupBound) -> Result<Drained> {
        let mut tx = self.db.begin_platform(RELAY_LABEL).await?;
        let sql = self.outbox.schema().sql();
        let partition: Option<i16> = sqlx::query_scalar(sql.startup_partition)
            .bind(bound.partition)
            .fetch_optional(tx.conn())
            .await?;
        let Some(partition) = partition else {
            tx.rollback().await?;
            return Ok(Drained::Idle);
        };
        let batch = i64::from(self.settings.get().batch_size.max(1));
        let mut rows = claim_before(
            &mut tx,
            sql.claim_tenant_before,
            Queue::Tenant,
            partition,
            batch,
            bound.tenant,
        )
        .await?;
        let room = batch - i64::try_from(rows.len()).unwrap_or(batch);
        if room > 0 {
            rows.extend(
                claim_before(
                    &mut tx,
                    sql.claim_platform_before,
                    Queue::Platform,
                    partition,
                    room,
                    bound.platform,
                )
                .await?,
            );
        }
        self.publish_rows(tx, partition, rows).await
    }

    /// The same relay, recording into `metrics` (named after its outbox's schema).
    #[must_use]
    pub fn with_metrics(self, metrics: Metrics) -> Self {
        let metrics = metrics.for_outbox(self.outbox.schema());
        Self { metrics, ..self }
    }

    /// The age of the oldest queue head, across every partition of both queue tables; `None`
    /// when the queue is empty. One key probe per partition and table, in a read-only platform
    /// transaction that returns ages only, so a pending pass can consume it without opening a
    /// cross-tenant read of its own (spec p2/11 → Durable transfer).
    pub async fn oldest_age(&self) -> Result<Option<Duration>> {
        let mut tx = self.db.begin_platform_read(OLDEST_AGE_LABEL).await?;
        let rows: Vec<(Option<f64>, Option<f64>)> = sqlx::query_as(self.outbox.schema().sql().oldest_heads)
            .fetch_all(tx.conn())
            .await?;
        tx.rollback().await?;
        Ok(rows
            .into_iter()
            .flat_map(|(tenant, platform)| [tenant, platform])
            .flatten()
            .fold(None, |oldest: Option<f64>, age| {
                Some(oldest.map_or(age, |o| o.max(age)))
            })
            .map(|age| Duration::from_secs_f64(age.max(0.0))))
    }

    /// The settings it runs with now.
    pub fn settings(&self) -> RelaySettings {
        self.settings.get()
    }

    /// The drain tasks wanted now.
    fn wanted_tasks(&self) -> usize {
        self.settings.get().tasks.clamp(1, MAX_RELAY_TASKS)
    }

    /// Runs the drain tasks and the stats task until `cancel` fires, then waits for them.
    /// Returns an error when the outbox is not loaded or a task ended before `cancel`.
    pub async fn run(&self, cancel: CancellationToken) -> Result<()> {
        let count = self.outbox.partitions().ok_or(OutboxError::NotLoaded)?;
        let stop = cancel.child_token();
        let mut tasks = JoinSet::new();
        // One stop token per running drain task, newest last; the ids of those told to stop.
        let mut drainers: Vec<CancellationToken> = Vec::new();
        let mut retiring = std::collections::HashSet::new();
        let mut ids = Vec::new();
        let relay = self.clone();
        let stats_stop = stop.clone();
        tasks.spawn(async move { relay.stats_loop(count, stats_stop).await });
        let ended_early = loop {
            // Match the running drain tasks to the setting.
            let wanted = self.wanted_tasks();
            while drainers.len() < wanted {
                let i = drainers.len();
                let relay = self.clone();
                let own = stop.child_token();
                drainers.push(own.clone());
                // Spread the starting partitions so the tasks do not all scan from 0.
                let start = i16::try_from(i * usize::from(count) / wanted).unwrap_or(0);
                ids.push(
                    tasks
                        .spawn(async move { relay.drain_loop(start, count, own).await })
                        .id(),
                );
            }
            while drainers.len() > wanted {
                if let (Some(own), Some(id)) = (drainers.pop(), ids.pop()) {
                    own.cancel();
                    retiring.insert(id);
                }
            }
            tokio::select! {
                () = cancel.cancelled() => break false,
                () = tokio::time::sleep(self.settings.get().poll.max(Duration::from_millis(10))) => {}
                ended = tasks.join_next_with_id() => {
                    match ended {
                        Some(Ok((id, ()))) if retiring.remove(&id) => {}
                        Some(Err(e)) if retiring.remove(&e.id()) => {}
                        _ => break !cancel.is_cancelled(),
                    }
                }
            }
        };
        stop.cancel();
        while tasks.join_next().await.is_some() {}
        if ended_early {
            return Err(OutboxError::RelayEnded);
        }
        Ok(())
    }

    async fn drain_loop(&self, mut start: i16, count: u16, cancel: CancellationToken) {
        let mut wake = self.outbox.wake_ups();
        let first_backoff = Duration::from_millis(50);
        let mut backoff = first_backoff;
        let modulo = i16::try_from(count).unwrap_or(i16::MAX);
        while !cancel.is_cancelled() {
            // Mark the current wake-up as seen before looking, so one that lands between an
            // empty claim and the wait is not lost.
            wake.borrow_and_update();
            let outcome = tokio::select! {
                outcome = self.drain_once(start, count) => outcome,
                () = cancel.cancelled() => break,
            };
            let retry = match outcome {
                Ok(Drained::Batch { partition, retry }) => {
                    start = (partition + 1).rem_euclid(modulo);
                    retry
                }
                Ok(Drained::Idle) => {
                    backoff = first_backoff;
                    wait_for_work(&mut wake, self.settings.get().poll, &cancel).await;
                    continue;
                }
                Err(error) => {
                    tracing::warn!(outbox = self.outbox.schema().name(), %error, "outbox relay iteration failed; retrying");
                    true
                }
            };
            if retry {
                self.metrics.transient_error();
                tokio::select! {
                    () = tokio::time::sleep(backoff) => {}
                    () = cancel.cancelled() => break,
                }
                backoff = (backoff * 2).min(Duration::from_secs(2));
            } else {
                backoff = first_backoff;
            }
        }
    }

    /// One iteration: claim a partition, publish up to a batch of its rows in `seq` order
    /// (tenant queue first, then platform queue), await the acks, delete the acked prefix and
    /// commit, in one `PlatformTx`.
    async fn drain_once(&self, start: i16, count: u16) -> Result<Drained> {
        let mut tx = self.db.begin_platform(RELAY_LABEL).await?;
        let sql = self.outbox.schema().sql();
        let partition: Option<i16> = sqlx::query_scalar(sql.claim_partition)
            .bind(i32::from(start))
            .bind(i32::from(count))
            .fetch_optional(tx.conn())
            .await?;
        let Some(partition) = partition else {
            tx.rollback().await?;
            return Ok(Drained::Idle);
        };
        let batch = i64::from(self.settings.get().batch_size.max(1));
        let mut rows = claim(&mut tx, sql.claim_tenant_rows, Queue::Tenant, partition, batch).await?;
        let room = batch - i64::try_from(rows.len()).unwrap_or(batch);
        if room > 0 {
            rows.extend(claim(&mut tx, sql.claim_platform_rows, Queue::Platform, partition, room).await?);
        }
        self.publish_rows(tx, partition, rows).await
    }

    async fn publish_rows(&self, mut tx: kn_db::PlatformTx<'_>, partition: i16, rows: Vec<Claimed>) -> Result<Drained> {
        let sql = self.outbox.schema().sql();
        if rows.is_empty() {
            tx.rollback().await?;
            return Ok(Drained::Batch {
                partition,
                retry: false,
            });
        }

        // Send the whole batch in order on one connection, so the stream stores it in this
        // order, then await the acks in order.
        let timeout = self.settings.get().ack_timeout;
        let mut acks = Vec::with_capacity(rows.len());
        let mut failure: Option<(usize, PublishFailure)> = None;
        for (i, row) in rows.iter().enumerate() {
            // One span per row, stamped with the row's tenant: the batch's own work stays
            // platform work (kn-dev spec p5/17 C5).
            let span = row.span();
            let send = tokio::time::timeout(timeout, self.publisher.send(row.outgoing()));
            match tracing::Instrument::instrument(send, span).await {
                Ok(Ok(ack)) => acks.push(ack),
                Ok(Err(e)) => {
                    failure = Some((i, e));
                    break;
                }
                Err(_) => {
                    failure = Some((i, PublishFailure::Transient("publish timed out".into())));
                    break;
                }
            }
        }
        let mut acked = 0;
        for (i, ack) in acks.into_iter().enumerate() {
            let outcome = match tokio::time::timeout(timeout, ack).await {
                Ok(outcome) => outcome,
                Err(_) => Err(PublishFailure::Transient("ack timed out".into())),
            };
            match outcome {
                Ok(ack) => {
                    acked += 1;
                    self.metrics
                        .published(rows[i].queue, ack.duplicate, now_us() - rows[i].created_us);
                }
                Err(e) => {
                    // An earlier failure wins: the partition never skips past it.
                    if failure.as_ref().is_none_or(|(j, _)| i < *j) {
                        failure = Some((i, e));
                    }
                    break;
                }
            }
        }

        // Delete only the acked prefix.
        for queue in [Queue::Tenant, Queue::Platform] {
            let seqs: Vec<i64> = rows[..acked]
                .iter()
                .filter(|r| r.queue == queue)
                .map(|r| r.seq)
                .collect();
            if seqs.is_empty() {
                continue;
            }
            let delete = match queue {
                Queue::Tenant => sql.delete_tenant,
                Queue::Platform => sql.delete_platform,
            };
            sqlx::query(delete)
                .bind(partition)
                .bind(seqs)
                .execute(tx.conn())
                .await?;
        }
        let mut retry = false;
        match failure {
            Some((i, PublishFailure::MaxPayloadExceeded(reason))) if i == acked => {
                let row = &rows[i];
                crate::dead::move_to_dead(&mut tx, self.outbox.schema(), row.queue, partition, row.seq, &reason)
                    .await?;
                if row.tenant.is_some() {
                    let _entered = row.span().entered();
                    kn_telemetry::tenant_event!(
                        tracing::Level::ERROR,
                        "outbox event moved to its dead table",
                        event.id = row.id,
                        reason = "max-payload-exceeded",
                    );
                }
                tracing::error!(
                    outbox = self.outbox.schema().name(),
                    id = %row.id,
                    subject = %row.subject,
                    queue = row.queue.as_str(),
                    %reason,
                    "outbox row moved to its dead table"
                );
                self.metrics.dead_lettered(row.queue);
            }
            Some((_, failure)) => {
                tracing::warn!(
                    outbox = self.outbox.schema().name(),
                    %failure,
                    partition,
                    "outbox publish failed; the partition is retried"
                );
                retry = true;
            }
            None => {}
        }
        tx.commit().await?;
        Ok(Drained::Batch { partition, retry })
    }

    async fn stats_loop(&self, count: u16, cancel: CancellationToken) {
        loop {
            if let Err(error) = self.record_stats(count).await {
                tracing::warn!(outbox = self.outbox.schema().name(), %error, "outbox stats failed");
            }
            tokio::select! {
                () = tokio::time::sleep(self.settings.get().stats_interval) => {}
                () = cancel.cancelled() => return,
            }
        }
    }

    async fn record_stats(&self, count: u16) -> Result<()> {
        let mut tx = self.db.begin_platform(STATS_LABEL).await?;
        let sql = self.outbox.schema().sql();
        let rows = sqlx::query(sql.stats_depth).fetch_all(tx.conn()).await?;
        let (dead_tenant, dead_platform): (i64, i64) = sqlx::query_as(sql.stats_dead).fetch_one(tx.conn()).await?;
        tx.commit().await?;
        let parts = usize::from(count);
        let mut depth = [vec![0_u64; parts], vec![0_u64; parts]];
        let mut oldest = [0_f64; 2];
        for row in &rows {
            let queue: String = row.try_get("queue")?;
            let index = usize::from(queue == "platform");
            let partition: i16 = row.try_get("partition")?;
            let n: i64 = row.try_get("depth")?;
            let age: f64 = row.try_get("oldest")?;
            if let Some(slot) = usize::try_from(partition).ok().and_then(|p| depth[index].get_mut(p)) {
                *slot = u64::try_from(n).unwrap_or(0);
            }
            oldest[index] = oldest[index].max(age.max(0.0));
        }
        for (index, queue) in [Queue::Tenant, Queue::Platform].into_iter().enumerate() {
            for (partition, n) in depth[index].iter().enumerate() {
                self.metrics.depth(queue, partition, *n);
            }
            self.metrics.oldest_age(queue, oldest[index]);
        }
        self.metrics
            .dead_rows(Queue::Tenant, u64::try_from(dead_tenant).unwrap_or(0));
        self.metrics
            .dead_rows(Queue::Platform, u64::try_from(dead_platform).unwrap_or(0));
        Ok(())
    }
}

async fn claim(
    tx: &mut kn_db::PlatformTx<'_>,
    sql: &'static str,
    queue: Queue,
    partition: i16,
    limit: i64,
) -> Result<Vec<Claimed>> {
    let rows = sqlx::query(sql)
        .bind(partition)
        .bind(limit)
        .fetch_all(tx.conn())
        .await?;
    claimed_rows(&rows, queue)
}

async fn claim_before(
    tx: &mut kn_db::PlatformTx<'_>,
    sql: &'static str,
    queue: Queue,
    partition: i16,
    limit: i64,
    head: Option<i64>,
) -> Result<Vec<Claimed>> {
    let rows = sqlx::query(sql)
        .bind(partition)
        .bind(limit)
        .bind(head)
        .fetch_all(tx.conn())
        .await?;
    claimed_rows(&rows, queue)
}

fn claimed_rows(rows: &[sqlx::postgres::PgRow], queue: Queue) -> Result<Vec<Claimed>> {
    rows.iter()
        .map(|r| {
            let headers: String = r.try_get("headers")?;
            Ok(Claimed {
                queue,
                seq: r.try_get("seq")?,
                id: r.try_get("id")?,
                tenant: r.try_get("tenant_id")?,
                org_node: r.try_get("org_node_id")?,
                subject: r.try_get("kind")?,
                headers: Headers::from_json(&headers),
                payload: r.try_get("payload")?,
                created_us: r.try_get("created_us")?,
            })
        })
        .collect()
}

async fn wait_for_work(wake: &mut watch::Receiver<u64>, poll: Duration, cancel: &CancellationToken) {
    tokio::select! {
        _ = wake.changed() => {}
        () = tokio::time::sleep(poll) => {}
        () = cancel.cancelled() => {}
    }
}

fn now_us() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn non_envelope_body_is_relayed_unchanged() {
        // A flow-publish body is flat JSON with its own key; the relay adds its headers and
        // never touches the bytes (R24).
        let body = br#"{"eventId":"x","eventType":"workflow.custom.event","data":{"a":1}}"#.to_vec();
        let mut headers = Headers::new();
        headers.insert("Kelta-Message-Key", "t:c").unwrap();
        let tenant = Uuid::now_v7();
        let row = Claimed {
            queue: Queue::Tenant,
            seq: 42,
            id: Uuid::now_v7(),
            tenant: Some(tenant),
            org_node: None,
            subject: "kelta.event.t.topic".into(),
            headers,
            payload: body.clone(),
            created_us: 0,
        };
        let out = row.outgoing();
        assert_eq!(out.payload.as_ref(), body.as_slice());
        assert_eq!(out.subject, "kelta.event.t.topic");
        assert_eq!(out.header("Kelta-Message-Key"), Some("t:c"));
        assert_eq!(out.header(MSG_ID), Some(row.id.to_string().as_str()));
        assert_eq!(out.header(TENANT_ID), Some(tenant.to_string().as_str()));
        // A row without a node of its own is the tenant's root.
        assert_eq!(out.header(ORG_NODE_ID), Some(tenant.to_string().as_str()));
        assert_eq!(out.header(OUTBOX_SEQ), Some("42"));
    }

    /// Kn-dev spec p9/06 R37: the relay sets the row's node as `X-Org-Node-Id` beside its tenant.
    #[test]
    fn tenant_rows_carry_their_node() {
        let (tenant, node) = (Uuid::now_v7(), Uuid::now_v7());
        let row = Claimed {
            queue: Queue::Tenant,
            seq: 1,
            id: Uuid::now_v7(),
            tenant: Some(tenant),
            org_node: Some(node),
            subject: "kelta.record.changed.t.c".into(),
            headers: Headers::new(),
            payload: b"{}".to_vec(),
            created_us: 0,
        };
        let out = row.outgoing();
        assert_eq!(out.header(TENANT_ID), Some(tenant.to_string().as_str()));
        assert_eq!(out.header(ORG_NODE_ID), Some(node.to_string().as_str()));
    }

    #[test]
    fn platform_rows_carry_no_tenant_header() {
        let row = Claimed {
            queue: Queue::Platform,
            seq: 7,
            id: Uuid::now_v7(),
            tenant: None,
            org_node: None,
            subject: "kn.config.tiers.changed".into(),
            headers: Headers::new(),
            payload: b"{}".to_vec(),
            created_us: 0,
        };
        let out = row.outgoing();
        assert_eq!(out.header(TENANT_ID), None);
        assert_eq!(out.header(ORG_NODE_ID), None);
        assert_eq!(out.header(OUTBOX_SEQ), Some("7"));
    }

    #[test]
    fn default_settings_are_the_seeded_values() {
        let s = RelaySettings::default();
        assert_eq!(s.tasks, 4);
        assert_eq!(s.batch_size, 500);
        assert_eq!(s.poll, Duration::from_millis(100));
        assert_eq!(s.ack_timeout, Duration::from_secs(5));
        assert_eq!(s.idle_in_transaction_timeout, Duration::from_secs(15));
    }
}
