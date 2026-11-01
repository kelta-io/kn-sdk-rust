//! Dead rows: messages the relay could not publish because they are larger than the server
//! takes (spec p1/05 C12). They stay in `outbox_dead` / `platform_outbox_dead` until an operator
//! replays (after raising the server's `max_payload`) or discards them with `kn-core outbox
//! dead`. Every function runs in the caller's `PlatformTx`.

use jiff::Timestamp;
use kn_db::{PlatformTx, TenantId};
use sqlx::Row as _;
use uuid::Uuid;

use crate::error::Result;
use crate::outbox::Queue;

/// One dead row, without its body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeadRow {
    /// The message id.
    pub id: Uuid,
    /// Its queue.
    pub queue: Queue,
    /// The tenant of a tenant event.
    pub tenant: Option<TenantId>,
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

/// Every dead row of both queues, oldest first, at most `limit`.
pub async fn list(tx: &mut PlatformTx<'_>, limit: i64) -> Result<Vec<DeadRow>> {
    let rows = sqlx::query(
        "SELECT * FROM ( \
            SELECT 'tenant' AS queue, id, tenant_id, kind, partition, seq, octet_length(payload)::bigint AS bytes, \
                   reason, (extract(epoch FROM created_at) * 1000000)::bigint AS created_us, \
                   (extract(epoch FROM dead_at) * 1000000)::bigint AS dead_us \
            FROM outbox_dead \
            UNION ALL \
            SELECT 'platform', id, NULL::uuid, kind, partition, seq, octet_length(payload)::bigint, \
                   reason, (extract(epoch FROM created_at) * 1000000)::bigint, \
                   (extract(epoch FROM dead_at) * 1000000)::bigint \
            FROM platform_outbox_dead) d \
         ORDER BY dead_us, id LIMIT $1",
    )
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

/// Moves dead row `id` back to its queue with its original partition and `seq`, so the relay
/// publishes it next in its partition. `false` when no dead row has that id.
pub async fn replay(tx: &mut PlatformTx<'_>, id: Uuid) -> Result<bool> {
    let tenant = sqlx::query(
        "WITH moved AS (DELETE FROM outbox_dead WHERE id = $1 \
                        RETURNING partition, seq, id, tenant_id, kind, headers, payload, created_at) \
         INSERT INTO outbox (partition, seq, id, tenant_id, kind, headers, payload, created_at) \
         OVERRIDING SYSTEM VALUE \
         SELECT partition, seq, id, tenant_id, kind, headers, payload, created_at FROM moved",
    )
    .bind(id)
    .execute(tx.conn())
    .await?
    .rows_affected();
    let platform = sqlx::query(
        "WITH moved AS (DELETE FROM platform_outbox_dead WHERE id = $1 \
                        RETURNING partition, seq, id, kind, headers, payload, created_at) \
         INSERT INTO platform_outbox (partition, seq, id, kind, headers, payload, created_at) \
         OVERRIDING SYSTEM VALUE \
         SELECT partition, seq, id, kind, headers, payload, created_at FROM moved",
    )
    .bind(id)
    .execute(tx.conn())
    .await?
    .rows_affected();
    Ok(tenant + platform > 0)
}

/// Deletes dead row `id`. `false` when no dead row has that id.
pub async fn discard(tx: &mut PlatformTx<'_>, id: Uuid) -> Result<bool> {
    let tenant = sqlx::query("DELETE FROM outbox_dead WHERE id = $1")
        .bind(id)
        .execute(tx.conn())
        .await?
        .rows_affected();
    let platform = sqlx::query("DELETE FROM platform_outbox_dead WHERE id = $1")
        .bind(id)
        .execute(tx.conn())
        .await?
        .rows_affected();
    Ok(tenant + platform > 0)
}

/// The relay's move of a row that can never be published.
pub(crate) async fn move_to_dead(
    tx: &mut PlatformTx<'_>,
    queue: Queue,
    partition: i16,
    seq: i64,
    reason: &str,
) -> Result<()> {
    let sql = match queue {
        Queue::Tenant => {
            "WITH moved AS (DELETE FROM outbox WHERE partition = $1 AND seq = $2 \
                            RETURNING partition, seq, id, tenant_id, kind, headers, payload, created_at) \
             INSERT INTO outbox_dead (partition, seq, id, tenant_id, kind, headers, payload, created_at, reason) \
             SELECT partition, seq, id, tenant_id, kind, headers, payload, created_at, $3 FROM moved"
        }
        Queue::Platform => {
            "WITH moved AS (DELETE FROM platform_outbox WHERE partition = $1 AND seq = $2 \
                            RETURNING partition, seq, id, kind, headers, payload, created_at) \
             INSERT INTO platform_outbox_dead (partition, seq, id, kind, headers, payload, created_at, reason) \
             SELECT partition, seq, id, kind, headers, payload, created_at, $3 FROM moved"
        }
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
