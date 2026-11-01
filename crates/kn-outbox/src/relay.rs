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
use crate::headers::{MSG_ID, OUTBOX_SEQ, TENANT_ID};
use crate::message::Headers;
use crate::metrics::Metrics;
use crate::outbox::{Outbox, Queue};

/// The label of every relay transaction. Its `idle_in_transaction_session_timeout` is
/// [`RelaySettings::idle_in_transaction_timeout`].
pub const RELAY_LABEL: &str = "outbox-relay";

const STATS_LABEL: &str = "outbox-stats";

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
}

impl fmt::Debug for Relay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Relay")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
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
    subject: String,
    headers: Headers,
    payload: Vec<u8>,
    created_us: i64,
}

impl Claimed {
    fn outgoing(&self) -> OutgoingMessage {
        let mut headers: Vec<(String, String)> =
            self.headers.iter().map(|(k, v)| (k.to_owned(), v.to_owned())).collect();
        headers.push((MSG_ID.to_owned(), self.id.to_string()));
        if let Some(tenant) = self.tenant {
            headers.push((TENANT_ID.to_owned(), tenant.to_string()));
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

const CLAIM_PARTITION: &str = "SELECT p.partition FROM outbox_partition p \
     WHERE EXISTS (SELECT 1 FROM outbox o WHERE o.partition = p.partition) \
        OR EXISTS (SELECT 1 FROM platform_outbox o WHERE o.partition = p.partition) \
     ORDER BY (p.partition::int - $1::int + $2::int) % $2::int \
     LIMIT 1 FOR UPDATE OF p SKIP LOCKED";

const CLAIM_TENANT_ROWS: &str = "SELECT seq, id, tenant_id, kind, headers::text AS headers, payload, \
            (extract(epoch FROM created_at) * 1000000)::bigint AS created_us \
     FROM outbox WHERE partition = $1 ORDER BY seq LIMIT $2";

const CLAIM_PLATFORM_ROWS: &str = "SELECT seq, id, NULL::uuid AS tenant_id, kind, headers::text AS headers, payload, \
            (extract(epoch FROM created_at) * 1000000)::bigint AS created_us \
     FROM platform_outbox WHERE partition = $1 ORDER BY seq LIMIT $2";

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
        Self {
            db,
            outbox,
            publisher,
            settings,
            metrics: Metrics::global(),
        }
    }

    /// The same relay, recording into `metrics`.
    #[must_use]
    pub fn with_metrics(self, metrics: Metrics) -> Self {
        Self { metrics, ..self }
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
                    tracing::warn!(%error, "outbox relay iteration failed; retrying");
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
        let partition: Option<i16> = sqlx::query_scalar(CLAIM_PARTITION)
            .bind(i32::from(start))
            .bind(i32::from(count))
            .fetch_optional(tx.conn())
            .await?;
        let Some(partition) = partition else {
            tx.rollback().await?;
            return Ok(Drained::Idle);
        };
        let batch = i64::from(self.settings.get().batch_size.max(1));
        let mut rows = claim(&mut tx, CLAIM_TENANT_ROWS, Queue::Tenant, partition, batch).await?;
        let room = batch - i64::try_from(rows.len()).unwrap_or(batch);
        if room > 0 {
            rows.extend(claim(&mut tx, CLAIM_PLATFORM_ROWS, Queue::Platform, partition, room).await?);
        }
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
            match tokio::time::timeout(timeout, self.publisher.send(row.outgoing())).await {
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
            let sql = match queue {
                Queue::Tenant => "DELETE FROM outbox WHERE partition = $1 AND seq = ANY($2)",
                Queue::Platform => "DELETE FROM platform_outbox WHERE partition = $1 AND seq = ANY($2)",
            };
            sqlx::query(sql).bind(partition).bind(seqs).execute(tx.conn()).await?;
        }
        let mut retry = false;
        match failure {
            Some((i, PublishFailure::MaxPayloadExceeded(reason))) if i == acked => {
                let row = &rows[i];
                crate::dead::move_to_dead(&mut tx, row.queue, partition, row.seq, &reason).await?;
                tracing::error!(
                    id = %row.id,
                    subject = %row.subject,
                    queue = row.queue.as_str(),
                    %reason,
                    "outbox row moved to its dead table"
                );
                self.metrics.dead_lettered(row.queue);
            }
            Some((_, failure)) => {
                tracing::warn!(%failure, partition, "outbox publish failed; the partition is retried");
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
                tracing::warn!(%error, "outbox stats failed");
            }
            tokio::select! {
                () = tokio::time::sleep(self.settings.get().stats_interval) => {}
                () = cancel.cancelled() => return,
            }
        }
    }

    async fn record_stats(&self, count: u16) -> Result<()> {
        let mut tx = self.db.begin_platform(STATS_LABEL).await?;
        let rows = sqlx::query(
            "SELECT 'tenant' AS queue, partition, count(*)::bigint AS depth, \
                    extract(epoch FROM now() - min(created_at))::float8 AS oldest \
             FROM outbox GROUP BY partition \
             UNION ALL \
             SELECT 'platform', partition, count(*)::bigint, \
                    extract(epoch FROM now() - min(created_at))::float8 \
             FROM platform_outbox GROUP BY partition",
        )
        .fetch_all(tx.conn())
        .await?;
        let (dead_tenant, dead_platform): (i64, i64) =
            sqlx::query_as("SELECT (SELECT count(*) FROM outbox_dead), (SELECT count(*) FROM platform_outbox_dead)")
                .fetch_one(tx.conn())
                .await?;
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
    rows.iter()
        .map(|r| {
            let headers: String = r.try_get("headers")?;
            Ok(Claimed {
                queue,
                seq: r.try_get("seq")?,
                id: r.try_get("id")?,
                tenant: r.try_get("tenant_id")?,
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
        assert_eq!(out.header(OUTBOX_SEQ), Some("42"));
    }

    #[test]
    fn platform_rows_carry_no_tenant_header() {
        let row = Claimed {
            queue: Queue::Platform,
            seq: 7,
            id: Uuid::now_v7(),
            tenant: None,
            subject: "kn.config.tiers.changed".into(),
            headers: Headers::new(),
            payload: b"{}".to_vec(),
            created_us: 0,
        };
        let out = row.outgoing();
        assert_eq!(out.header(TENANT_ID), None);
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
