use std::fmt;
use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use kn_db::{Db, PlatformTx, TenantId, TenantTx, TxId};
use tokio::sync::watch;
use uuid::Uuid;

use crate::error::{OutboxError, Result};
use crate::message::{EventScope, Headers, OutboxMessage, Subject};
use crate::schema::QueueSchema;

/// Which queue a message is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Queue {
    /// `outbox`: tenant events.
    Tenant,
    /// `platform_outbox`: platform events.
    Platform,
}

impl Queue {
    /// `tenant` or `platform`: the metric attribute and the CLI's column.
    pub fn as_str(self) -> &'static str {
        match self {
            Queue::Tenant => "tenant",
            Queue::Platform => "platform",
        }
    }
}

/// The outbox of one process: the partition count and the wake-up of this process's relay.
/// Cloning is cheap; every clone is the same outbox.
///
/// Enqueue and commit are methods (not free functions, as the spec sketches) because the
/// partition count is read from the database once at startup and lives here, not in a global
/// (spec p1/05 Q3; build 2026-11-01).
#[derive(Clone)]
pub struct Outbox {
    inner: Arc<Inner>,
}

struct Inner {
    schema: QueueSchema,
    partitions: OnceLock<u16>,
    wake: watch::Sender<u64>,
}

impl fmt::Debug for Outbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Outbox")
            .field("schema", &self.inner.schema)
            .field("partitions", &self.inner.partitions.get())
            .finish_non_exhaustive()
    }
}

impl Default for Outbox {
    fn default() -> Self {
        Self::new()
    }
}

impl Outbox {
    /// kn-core's outbox, its partitions not loaded yet: run [`Outbox::load`] as a startup task.
    pub fn new() -> Self {
        Self::in_schema(QueueSchema::core())
    }

    /// The outbox whose queue tables are in `schema` (a module's own outbox, spec p1/09b X3),
    /// its partitions not loaded yet. Its enqueues, its [`crate::Relay`] and its partition count
    /// all use that schema's tables.
    pub fn in_schema(schema: QueueSchema) -> Self {
        Self {
            inner: Arc::new(Inner {
                schema,
                partitions: OnceLock::new(),
                wake: watch::Sender::new(0),
            }),
        }
    }

    /// The schema of its queue tables.
    pub fn schema(&self) -> QueueSchema {
        self.inner.schema
    }

    /// Reads the partition count from `outbox_partition`. The rows must be exactly `0` to
    /// `P - 1`; anything else is an error, which keeps the process not ready (spec p1/05 Q3). A
    /// second load must find the same count.
    pub async fn load(&self, db: &Db) -> Result<u16> {
        let mut tx = db.begin_platform("outbox-partitions").await?;
        let rows: Vec<i16> = sqlx::query_scalar(self.inner.schema.sql().partitions)
            .fetch_all(tx.conn())
            .await?;
        tx.commit().await?;
        let count = check_partitions(&rows)?;
        let loaded = *self.inner.partitions.get_or_init(|| count);
        if loaded != count {
            return Err(OutboxError::Partitions(format!(
                "{count} rows now, {loaded} when this process started; restart every process after changing them"
            )));
        }
        Ok(count)
    }

    /// A loaded outbox, for `migrate` steps and tests.
    pub async fn connect(db: &Db) -> Result<Self> {
        Self::connect_in(db, QueueSchema::core()).await
    }

    /// A loaded outbox over the queue tables in `schema`.
    pub async fn connect_in(db: &Db, schema: QueueSchema) -> Result<Self> {
        let outbox = Self::in_schema(schema);
        outbox.load(db).await?;
        Ok(outbox)
    }

    /// The partition count, once loaded.
    pub fn partitions(&self) -> Option<u16> {
        self.inner.partitions.get().copied()
    }

    fn partition_of(&self, msg: &OutboxMessage) -> Result<i16> {
        let count = self.partitions().ok_or(OutboxError::NotLoaded)?;
        Ok(msg.key.partition(count))
    }

    /// Writes `msg` into `outbox` in `tx`, for `tx`'s tenant: the tenant comes from the
    /// transaction, never from the message, and row-level security refuses any other. The row
    /// stores `msg.org_node`, else the tenant's root (kn-dev spec p9/06 R37); naming a node the
    /// transaction may reach is the emitter's check (R38).
    pub async fn enqueue(&self, tx: &mut TenantTx<'_>, msg: OutboxMessage) -> Result<PendingReceipt> {
        let partition = self.partition_of(&msg)?;
        let tenant = tx.tenant();
        let sql = self.inner.schema.sql().insert_tenant;
        let seq = insert_tenant_row(tx.conn(), sql, partition, tenant, &msg).await?;
        Ok(PendingReceipt::new(
            tx.id(),
            self.clone(),
            msg,
            Some(tenant),
            Queue::Tenant,
            partition,
            seq,
        ))
    }

    /// Writes `msg` in a platform transaction: a tenant event of `scope`'s tenant into
    /// `outbox`, or a platform event (no tenant) into `platform_outbox`. `migrate` and platform
    /// services use this; the transaction's label names the path (spec p1/05 C25).
    pub async fn enqueue_platform(
        &self,
        tx: &mut PlatformTx<'_>,
        scope: EventScope,
        msg: OutboxMessage,
    ) -> Result<PendingReceipt> {
        let partition = self.partition_of(&msg)?;
        let (seq, tenant, queue) = match scope {
            EventScope::Tenant(tenant) => (
                insert_tenant_row(
                    tx.conn(),
                    self.inner.schema.sql().insert_tenant,
                    partition,
                    tenant,
                    &msg,
                )
                .await?,
                Some(tenant),
                Queue::Tenant,
            ),
            EventScope::Platform => {
                let seq = sqlx::query_scalar(self.inner.schema.sql().insert_platform)
                    .bind(partition)
                    .bind(msg.id)
                    .bind(msg.subject.as_str())
                    .bind(msg.headers.to_json())
                    .bind(msg.payload.as_ref())
                    .fetch_one(tx.conn())
                    .await?;
                (seq, None, Queue::Platform)
            }
        };
        tracing::debug!(label = tx.label(), subject = %msg.subject, ?queue, "platform enqueue");
        Ok(PendingReceipt::new(
            tx.id(),
            self.clone(),
            msg,
            tenant,
            queue,
            partition,
            seq,
        ))
    }

    /// Commits `tx`, then turns `pending` into receipts and wakes the relay of each receipt's own
    /// outbox: a write's ordinary events and its audit event share one commit (spec p2/11). A
    /// pending receipt from another transaction is refused, and `tx` is rolled back.
    pub async fn commit(&self, tx: TenantTx<'_>, pending: Vec<PendingReceipt>) -> Result<Vec<OutboxReceipt>> {
        if let Some(foreign) = pending.iter().find(|p| p.tx != tx.id()) {
            let error = OutboxError::ForeignReceipt {
                made_by: foreign.tx,
                committing: tx.id(),
            };
            tx.rollback().await?;
            return Err(error);
        }
        tx.commit().await?;
        Ok(Self::committed(pending))
    }

    /// [`Outbox::commit`] for a platform transaction.
    pub async fn commit_platform(
        &self,
        tx: PlatformTx<'_>,
        pending: Vec<PendingReceipt>,
    ) -> Result<Vec<OutboxReceipt>> {
        if let Some(foreign) = pending.iter().find(|p| p.tx != tx.id()) {
            let error = OutboxError::ForeignReceipt {
                made_by: foreign.tx,
                committing: tx.id(),
            };
            tx.rollback().await?;
            return Err(error);
        }
        tx.commit().await?;
        Ok(Self::committed(pending))
    }

    /// Commits `tx` once for messages of several outboxes (spec p2/11: an action's ordinary
    /// events and its audit event are in one transaction, on two queues), then wakes the relay
    /// of each outbox that has a message. A pending receipt from another transaction is refused,
    /// and `tx` is rolled back.
    pub async fn commit_all(
        tx: TenantTx<'_>,
        parts: Vec<(&Outbox, Vec<PendingReceipt>)>,
    ) -> Result<Vec<OutboxReceipt>> {
        if let Some(foreign) = parts.iter().flat_map(|(_, p)| p).find(|p| p.tx != tx.id()) {
            let error = OutboxError::ForeignReceipt {
                made_by: foreign.tx,
                committing: tx.id(),
            };
            tx.rollback().await?;
            return Err(error);
        }
        tx.commit().await?;
        Ok(parts
            .into_iter()
            .flat_map(|(_, pending)| Self::committed(pending))
            .collect())
    }

    /// [`Outbox::commit_all`] for a platform transaction.
    pub async fn commit_all_platform(
        tx: PlatformTx<'_>,
        parts: Vec<(&Outbox, Vec<PendingReceipt>)>,
    ) -> Result<Vec<OutboxReceipt>> {
        if let Some(foreign) = parts.iter().flat_map(|(_, p)| p).find(|p| p.tx != tx.id()) {
            let error = OutboxError::ForeignReceipt {
                made_by: foreign.tx,
                committing: tx.id(),
            };
            tx.rollback().await?;
            return Err(error);
        }
        tx.commit().await?;
        Ok(parts
            .into_iter()
            .flat_map(|(_, pending)| Self::committed(pending))
            .collect())
    }

    fn committed(pending: Vec<PendingReceipt>) -> Vec<OutboxReceipt> {
        pending
            .into_iter()
            .map(|p| {
                p.origin.wake();
                OutboxReceipt { message: p.message }
            })
            .collect()
    }

    /// Wakes the relay tasks of this process.
    pub(crate) fn wake(&self) {
        self.inner
            .wake
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    /// A receiver of wake-ups, for a drain task.
    pub(crate) fn wake_ups(&self) -> watch::Receiver<u64> {
        self.inner.wake.subscribe()
    }
}

async fn insert_tenant_row<'c, E>(
    conn: E,
    sql: &'static str,
    partition: i16,
    tenant: TenantId,
    msg: &OutboxMessage,
) -> Result<i64>
where
    E: sqlx::Executor<'c, Database = sqlx::Postgres>,
{
    Ok(sqlx::query_scalar(sql)
        .bind(partition)
        .bind(msg.id)
        .bind(tenant.as_uuid())
        .bind(msg.subject.as_str())
        .bind(msg.headers.to_json())
        .bind(msg.payload.as_ref())
        .bind(msg.org_node.unwrap_or_else(|| tenant.as_uuid()))
        .fetch_one(conn)
        .await?)
}

fn check_partitions(rows: &[i16]) -> Result<u16> {
    if rows.is_empty() {
        return Err(OutboxError::Partitions("no rows; run the migrate command".into()));
    }
    for (expected, found) in rows.iter().enumerate() {
        if usize::try_from(*found).ok() != Some(expected) {
            return Err(OutboxError::Partitions(format!(
                "partition {found} where {expected} was expected; the rows must be exactly 0 to P - 1"
            )));
        }
    }
    u16::try_from(rows.len()).map_err(|_| OutboxError::Partitions("too many rows".into()))
}

/// What a receipt says about its message.
#[derive(Clone, Debug)]
struct Committed {
    id: Uuid,
    subject: Subject,
    headers: Headers,
    payload: Bytes,
    tenant: Option<TenantId>,
    queue: Queue,
    partition: i16,
    seq: i64,
}

/// Returned by `enqueue`: a message written in a transaction that has not committed. Only
/// [`Outbox::commit`] / [`Outbox::commit_platform`] of that same transaction turn it into an
/// [`OutboxReceipt`].
#[must_use = "pass it to Outbox::commit with its transaction"]
#[derive(Debug)]
pub struct PendingReceipt {
    tx: TxId,
    origin: Outbox,
    message: Committed,
}

impl PendingReceipt {
    fn new(
        tx: TxId,
        origin: Outbox,
        msg: OutboxMessage,
        tenant: Option<TenantId>,
        queue: Queue,
        partition: i16,
        seq: i64,
    ) -> Self {
        Self {
            tx,
            origin,
            message: Committed {
                id: msg.id,
                subject: msg.subject,
                headers: msg.headers,
                payload: msg.payload,
                tenant,
                queue,
                partition,
                seq,
            },
        }
    }

    /// The message id.
    pub fn id(&self) -> Uuid {
        self.message.id
    }

    /// The transaction that wrote the message.
    pub fn tx(&self) -> TxId {
        self.tx
    }
}

/// Proof that a message's transaction committed: the message will be published. Only
/// [`Outbox::commit`] and [`Outbox::commit_platform`] make one (spec p1/05 C26), so code that
/// needs a committed write, such as `kn_nats::config::local_echo`, takes one.
#[derive(Clone, Debug)]
pub struct OutboxReceipt {
    message: Committed,
}

impl OutboxReceipt {
    /// The message id (`Nats-Msg-Id`, the envelope's `eventId`).
    pub fn id(&self) -> Uuid {
        self.message.id
    }

    /// The subject.
    pub fn subject(&self) -> &Subject {
        &self.message.subject
    }

    /// The stored headers.
    pub fn headers(&self) -> &Headers {
        &self.message.headers
    }

    /// The body.
    pub fn payload(&self) -> &Bytes {
        &self.message.payload
    }

    /// The tenant of a tenant event; `None` for a platform event.
    pub fn tenant(&self) -> Option<TenantId> {
        self.message.tenant
    }

    /// The queue it is in.
    pub fn queue(&self) -> Queue {
        self.message.queue
    }

    /// Its partition.
    pub fn partition(&self) -> i16 {
        self.message.partition
    }

    /// Its `seq`, published as `Kelta-Outbox-Seq`.
    pub fn seq(&self) -> i64 {
        self.message.seq
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partition_rows_must_be_zero_to_p_minus_one() {
        assert_eq!(check_partitions(&[0, 1, 2, 3]).ok(), Some(4));
        assert_eq!(check_partitions(&[0]).ok(), Some(1));
        for bad in [&[][..], &[1, 2], &[0, 2], &[0, 1, 1]] {
            assert!(check_partitions(bad).is_err(), "{bad:?}");
        }
    }
}
