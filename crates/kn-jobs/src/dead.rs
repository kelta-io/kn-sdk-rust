//! Dead jobs: jobs the queue could not hand to a handler (an unknown kind, a tenant the process
//! does not know) or whose handler failed to record that the queue gave up. They stay in
//! `job_queue_dead` until an operator replays (a fresh set of attempts, due at once) or discards
//! them. Every function runs in the caller's `PlatformTx`.

use jiff::Timestamp;
use kn_db::{PlatformTx, TenantId};
use sqlx::Row as _;
use uuid::Uuid;

use crate::error::Result;
use crate::queue::JobQueue;

/// One dead job, without its payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeadJob {
    /// The job's id.
    pub id: Uuid,
    /// Its tenant.
    pub tenant: TenantId,
    /// Its kind.
    pub kind: String,
    /// The attempts it had used.
    pub attempts: i32,
    /// Its attempts in all.
    pub max_attempts: i32,
    /// The last attempt's error.
    pub last_error: Option<String>,
    /// Why it is dead.
    pub reason: String,
    /// When it was enqueued.
    pub created_at: Timestamp,
    /// When it moved here.
    pub dead_at: Timestamp,
}

/// The dead jobs of `queue`, oldest first, at most `limit`.
pub async fn list(tx: &mut PlatformTx<'_>, queue: &JobQueue, limit: i64) -> Result<Vec<DeadJob>> {
    let rows = sqlx::query(queue.sql().dead_list)
        .bind(limit)
        .fetch_all(tx.conn())
        .await?;
    rows.iter()
        .map(|r| {
            Ok(DeadJob {
                id: r.try_get("id")?,
                tenant: TenantId::from_uuid(r.try_get("tenant_id")?)?,
                kind: r.try_get("kind")?,
                attempts: r.try_get("attempts")?,
                max_attempts: r.try_get("max_attempts")?,
                last_error: r.try_get("last_error")?,
                reason: r.try_get("reason")?,
                created_at: micros(r.try_get("created_us")?),
                dead_at: micros(r.try_get("dead_us")?),
            })
        })
        .collect()
}

/// Moves dead job `id` back to the queue, due at once with its attempts reset. `false` when no
/// dead job has that id.
pub async fn replay(tx: &mut PlatformTx<'_>, queue: &JobQueue, id: Uuid) -> Result<bool> {
    let moved = sqlx::query(queue.sql().dead_replay)
        .bind(id)
        .execute(tx.conn())
        .await?
        .rows_affected();
    Ok(moved > 0)
}

/// Deletes dead job `id`. `false` when no dead job has that id.
pub async fn discard(tx: &mut PlatformTx<'_>, queue: &JobQueue, id: Uuid) -> Result<bool> {
    let deleted = sqlx::query(queue.sql().dead_discard)
        .bind(id)
        .execute(tx.conn())
        .await?
        .rows_affected();
    Ok(deleted > 0)
}

fn micros(us: i64) -> Timestamp {
    Timestamp::from_microsecond(us).unwrap_or(Timestamp::UNIX_EPOCH)
}
