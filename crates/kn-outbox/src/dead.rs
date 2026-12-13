//! Dead rows: messages the relay could not publish because they are larger than the server
//! takes (spec p1/05 C12). They stay in `outbox_dead` / `platform_outbox_dead` until an operator
//! replays (after raising the server's `max_payload`) or discards them with `kn-core outbox
//! dead` (or a module's own command for its outbox). Every function runs in the caller's
//! `PlatformTx`; [`list`], [`replay`] and [`discard`] work on kn-core's queue tables, and
//! [`list_in`], [`replay_in`] and [`discard_in`] on the tables of any [`QueueSchema`].

use jiff::Timestamp;
use kn_db::{PlatformTx, TenantId};
use sqlx::Row as _;
use uuid::Uuid;

use crate::error::Result;
use crate::outbox::Queue;
use crate::schema::QueueSchema;

/// One dead row, without its body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeadRow {
    /// The message id.
    pub id: Uuid,
    /// Its queue.
    pub queue: Queue,
    /// The tenant of a tenant event.
    pub tenant: Option<TenantId>,
    /// The org node of a tenant event (kn-dev spec p9/06 R37), kept on replay.
    pub org_node: Option<Uuid>,
    /// The subject.
    pub subject: String,
    /// Its partition.
    pub partition: i16,
    /// Its `seq` in its queue, kept on replay.
    pub seq: i64,
    /// The body's size in bytes.
    pub payload_bytes: i64,
    /// Why it is dead.
    pub reason: String,
    /// When it was enqueued.
    pub created_at: Timestamp,
    /// When the relay moved it.
    pub dead_at: Timestamp,
}

/// Every dead row of kn-core's queues, oldest first, at most `limit`.
pub async fn list(tx: &mut PlatformTx<'_>, limit: i64) -> Result<Vec<DeadRow>> {
    list_in(tx, QueueSchema::core(), limit).await
}

/// Every dead row of the queues in `schema`, oldest first, at most `limit`.
pub async fn list_in(tx: &mut PlatformTx<'_>, schema: QueueSchema, limit: i64) -> Result<Vec<DeadRow>> {
    let rows = sqlx::query(schema.sql().dead_list)
        .bind(limit)
        .fetch_all(tx.conn())
        .await?;
    rows.iter()
        .map(|r| {
            let queue: String = r.try_get("queue")?;
            let tenant: Option<Uuid> = r.try_get("tenant_id")?;
            Ok(DeadRow {
                id: r.try_get("id")?,
                queue: if queue == "platform" {
                    Queue::Platform
                } else {
                    Queue::Tenant
                },
                tenant: tenant.map(TenantId::from_uuid).transpose()?,
                org_node: r.try_get("org_node_id")?,
                subject: r.try_get("kind")?,
                partition: r.try_get("partition")?,
                seq: r.try_get("seq")?,
                payload_bytes: r.try_get("bytes")?,
                reason: r.try_get("reason")?,
                created_at: micros(r.try_get("created_us")?),
                dead_at: micros(r.try_get("dead_us")?),
            })
        })
        .collect()
}

/// Moves dead row `id` of kn-core's queues back to its queue with its original partition and
/// `seq`, so the relay publishes it next in its partition. `false` when no dead row has that id.
pub async fn replay(tx: &mut PlatformTx<'_>, id: Uuid) -> Result<bool> {
    replay_in(tx, QueueSchema::core(), id).await
}

/// [`replay`] for the queues in `schema`.
pub async fn replay_in(tx: &mut PlatformTx<'_>, schema: QueueSchema, id: Uuid) -> Result<bool> {
    let sql = schema.sql();
    let tenant = sqlx::query(sql.dead_replay_tenant)
        .bind(id)
        .execute(tx.conn())
        .await?
        .rows_affected();
    let platform = sqlx::query(sql.dead_replay_platform)
        .bind(id)
        .execute(tx.conn())
        .await?
        .rows_affected();
    Ok(tenant + platform > 0)
}

/// Deletes dead row `id` of kn-core's queues. `false` when no dead row has that id.
pub async fn discard(tx: &mut PlatformTx<'_>, id: Uuid) -> Result<bool> {
    discard_in(tx, QueueSchema::core(), id).await
}

/// [`discard`] for the queues in `schema`.
pub async fn discard_in(tx: &mut PlatformTx<'_>, schema: QueueSchema, id: Uuid) -> Result<bool> {
    let sql = schema.sql();
    let tenant = sqlx::query(sql.dead_discard_tenant)
        .bind(id)
        .execute(tx.conn())
        .await?
        .rows_affected();
    let platform = sqlx::query(sql.dead_discard_platform)
        .bind(id)
        .execute(tx.conn())
        .await?
        .rows_affected();
    Ok(tenant + platform > 0)
}

/// The relay's move of a row that can never be published.
pub(crate) async fn move_to_dead(
    tx: &mut PlatformTx<'_>,
    schema: QueueSchema,
    queue: Queue,
    partition: i16,
    seq: i64,
    reason: &str,
) -> Result<()> {
    let sql = match queue {
        Queue::Tenant => schema.sql().move_dead_tenant,
        Queue::Platform => schema.sql().move_dead_platform,
    };
    sqlx::query(sql)
        .bind(partition)
        .bind(seq)
        .bind(reason)
        .execute(tx.conn())
        .await?;
    Ok(())
}

fn micros(us: i64) -> Timestamp {
    Timestamp::from_microsecond(us).unwrap_or(Timestamp::UNIX_EPOCH)
}
