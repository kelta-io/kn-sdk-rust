use std::collections::HashMap;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Duration;

use kn_db::{PlatformTx, SchemaName, TenantTx};
use uuid::Uuid;

use crate::digest::Digest;
use crate::error::Result;

const INSERT: &str = "INSERT INTO @audit_pending \
    (event_id, tenant_id, lane, producer, schema_version, digest, payload, platform_actor, charged_bytes, next_attempt_at) \
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now() + make_interval(secs => $10))";
const LANES: &str =
    "SELECT lane, COALESCE(sum(charged_bytes), 0)::bigint FROM @audit_pending WHERE tenant_id = $1 GROUP BY lane";
const ASK: &str = "SELECT event_id, digest FROM @audit_pending WHERE tenant_id = $1 \
    ORDER BY next_attempt_at, event_id LIMIT $2";
const DELETE: &str = "DELETE FROM @audit_pending p USING unnest($2::uuid[], $3::bytea[]) AS s(event_id, digest) \
    WHERE p.tenant_id = $1 AND p.event_id = s.event_id AND p.digest = s.digest";
const DUE: &str = "SELECT event_id, producer, schema_version, payload, platform_actor FROM @audit_pending \
    WHERE tenant_id = $1 AND next_attempt_at <= now() ORDER BY next_attempt_at, event_id LIMIT $2 \
    FOR UPDATE SKIP LOCKED";
const MOVE: &str = "UPDATE @audit_pending SET next_attempt_at = now() + make_interval(secs => $3) \
    WHERE tenant_id = $1 AND event_id = ANY($2)";

const PLATFORM_INSERT: &str = "INSERT INTO platform_audit_pending \
    (event_id, producer, schema_version, digest, payload, charged_bytes, next_attempt_at) \
    VALUES ($1, $2, $3, $4, $5, $6, now() + make_interval(secs => $7))";
const PLATFORM_ASK: &str =
    "SELECT event_id, digest FROM platform_audit_pending ORDER BY next_attempt_at, event_id LIMIT $1";
const PLATFORM_DELETE: &str = "DELETE FROM platform_audit_pending p \
    USING unnest($1::uuid[], $2::bytea[]) AS s(event_id, digest) \
    WHERE p.event_id = s.event_id AND p.digest = s.digest";
const PLATFORM_DUE: &str = "SELECT event_id, producer, schema_version, payload, NULL::text AS platform_actor \
    FROM platform_audit_pending WHERE next_attempt_at <= now() ORDER BY next_attempt_at, event_id LIMIT $1 FOR UPDATE SKIP LOCKED";
const PLATFORM_MOVE: &str = "UPDATE platform_audit_pending SET next_attempt_at = now() + make_interval(secs => $2) \
    WHERE event_id = ANY($1)";

#[derive(Debug)]
struct Statements {
    insert: &'static str,
    lanes: &'static str,
    ask: &'static str,
    delete: &'static str,
    due: &'static str,
    moved: &'static str,
}

fn render(prefix: &str) -> &'static Statements {
    let sql = |text: &str| -> &'static str { Box::leak(text.replace('@', prefix).into_boxed_str()) };
    Box::leak(Box::new(Statements {
        insert: sql(INSERT),
        lanes: sql(LANES),
        ask: sql(ASK),
        delete: sql(DELETE),
        due: sql(DUE),
        moved: sql(MOVE),
    }))
}

/// One schema's statements, rendered once and kept for the life of the process, as
/// `kn_outbox::QueueSchema` keeps its own: sqlx sees `&'static str`.
fn statements(prefix: String) -> &'static Statements {
    static RENDERED: OnceLock<Mutex<HashMap<String, &'static Statements>>> = OnceLock::new();
    let rendered = RENDERED.get_or_init(Mutex::default);
    let mut rendered = rendered.lock().unwrap_or_else(PoisonError::into_inner);
    rendered.entry(prefix).or_insert_with_key(|prefix| render(prefix))
}

/// Where a source's pending records live: `audit_pending` on the search path (core) or in the
/// source's own schema.
#[derive(Clone, Copy, Debug)]
pub struct PendingStore {
    sql: &'static Statements,
}

/// A new pending record.
#[derive(Debug)]
pub(crate) struct NewPending<'a> {
    pub(crate) id: Uuid,
    pub(crate) lane: &'static str,
    pub(crate) producer: &'a str,
    pub(crate) schema_version: &'a str,
    pub(crate) digest: &'a [u8],
    pub(crate) payload: &'a [u8],
    pub(crate) platform_actor: Option<&'a str>,
    pub(crate) charged_bytes: i64,
    pub(crate) next_attempt: Duration,
}

/// A due record, as re-published.
#[derive(Debug, sqlx::FromRow)]
pub(crate) struct DueRecord {
    pub(crate) event_id: Uuid,
    pub(crate) producer: String,
    pub(crate) schema_version: String,
    pub(crate) payload: Vec<u8>,
    pub(crate) platform_actor: Option<String>,
}

impl PendingStore {
    /// `audit_pending` on the search path.
    pub fn core() -> Self {
        Self {
            sql: statements(String::new()),
        }
    }

    /// `audit_pending` in `schema`.
    pub fn named(schema: &SchemaName) -> Self {
        Self {
            sql: statements(format!("{}.", schema.quoted())),
        }
    }

    pub(crate) async fn insert(&self, tx: &mut TenantTx<'_>, record: NewPending<'_>) -> Result<()> {
        let tenant = tx.tenant().as_uuid();
        sqlx::query(self.sql.insert)
            .bind(record.id)
            .bind(tenant)
            .bind(record.lane)
            .bind(record.producer)
            .bind(record.schema_version)
            .bind(record.digest)
            .bind(record.payload)
            .bind(record.platform_actor)
            .bind(record.charged_bytes)
            .bind(record.next_attempt.as_secs_f64())
            .execute(tx.conn())
            .await?;
        Ok(())
    }

    /// [`Self::insert`] in a platform transaction writing `tenant`'s rows.
    pub(crate) async fn insert_for(&self, tx: &mut PlatformTx<'_>, tenant: Uuid, record: NewPending<'_>) -> Result<()> {
        sqlx::query(self.sql.insert)
            .bind(record.id)
            .bind(tenant)
            .bind(record.lane)
            .bind(record.producer)
            .bind(record.schema_version)
            .bind(record.digest)
            .bind(record.payload)
            .bind(record.platform_actor)
            .bind(record.charged_bytes)
            .bind(record.next_attempt.as_secs_f64())
            .execute(tx.conn())
            .await?;
        Ok(())
    }

    pub(crate) async fn insert_platform(tx: &mut PlatformTx<'_>, record: NewPending<'_>) -> Result<()> {
        sqlx::query(PLATFORM_INSERT)
            .bind(record.id)
            .bind(record.producer)
            .bind(record.schema_version)
            .bind(record.digest)
            .bind(record.payload)
            .bind(record.charged_bytes)
            .bind(record.next_attempt.as_secs_f64())
            .execute(tx.conn())
            .await?;
        Ok(())
    }

    pub(crate) async fn lanes(&self, tx: &mut TenantTx<'_>) -> Result<Vec<(String, i64)>> {
        let tenant = tx.tenant().as_uuid();
        Ok(sqlx::query_as(self.sql.lanes).bind(tenant).fetch_all(tx.conn()).await?)
    }

    pub(crate) async fn ask(&self, tx: &mut TenantTx<'_>, limit: usize) -> Result<Vec<(Uuid, Digest)>> {
        let tenant = tx.tenant().as_uuid();
        let rows: Vec<(Uuid, Vec<u8>)> = sqlx::query_as(self.sql.ask)
            .bind(tenant)
            .bind(limit as i64)
            .fetch_all(tx.conn())
            .await?;
        Ok(digests(rows))
    }

    pub(crate) async fn delete(&self, tx: &mut TenantTx<'_>, stored: &[(Uuid, Digest)]) -> Result<u64> {
        let tenant = tx.tenant().as_uuid();
        let (ids, bytes) = columns(stored);
        let done = sqlx::query(self.sql.delete)
            .bind(tenant)
            .bind(ids)
            .bind(bytes)
            .execute(tx.conn())
            .await?;
        Ok(done.rows_affected())
    }

    pub(crate) async fn due(&self, tx: &mut TenantTx<'_>, limit: usize) -> Result<Vec<DueRecord>> {
        let tenant = tx.tenant().as_uuid();
        Ok(sqlx::query_as(self.sql.due)
            .bind(tenant)
            .bind(limit as i64)
            .fetch_all(tx.conn())
            .await?)
    }

    pub(crate) async fn moved(&self, tx: &mut TenantTx<'_>, ids: &[Uuid], next: Duration) -> Result<()> {
        let tenant = tx.tenant().as_uuid();
        sqlx::query(self.sql.moved)
            .bind(tenant)
            .bind(ids)
            .bind(next.as_secs_f64())
            .execute(tx.conn())
            .await?;
        Ok(())
    }

    pub(crate) async fn platform_ask(tx: &mut PlatformTx<'_>, limit: usize) -> Result<Vec<(Uuid, Digest)>> {
        let rows: Vec<(Uuid, Vec<u8>)> = sqlx::query_as(PLATFORM_ASK)
            .bind(limit as i64)
            .fetch_all(tx.conn())
            .await?;
        Ok(digests(rows))
    }

    pub(crate) async fn platform_delete(tx: &mut PlatformTx<'_>, stored: &[(Uuid, Digest)]) -> Result<u64> {
        let (ids, bytes) = columns(stored);
        let done = sqlx::query(PLATFORM_DELETE)
            .bind(ids)
            .bind(bytes)
            .execute(tx.conn())
            .await?;
        Ok(done.rows_affected())
    }

    pub(crate) async fn platform_due(tx: &mut PlatformTx<'_>, limit: usize) -> Result<Vec<DueRecord>> {
        Ok(sqlx::query_as(PLATFORM_DUE)
            .bind(limit as i64)
            .fetch_all(tx.conn())
            .await?)
    }

    pub(crate) async fn platform_moved(tx: &mut PlatformTx<'_>, ids: &[Uuid], next: Duration) -> Result<()> {
        sqlx::query(PLATFORM_MOVE)
            .bind(ids)
            .bind(next.as_secs_f64())
            .execute(tx.conn())
            .await?;
        Ok(())
    }
}

fn digests(rows: Vec<(Uuid, Vec<u8>)>) -> Vec<(Uuid, Digest)> {
    rows.into_iter()
        .filter_map(|(id, bytes)| Digest::from_slice(&bytes).map(|digest| (id, digest)))
        .collect()
}

fn columns(stored: &[(Uuid, Digest)]) -> (Vec<Uuid>, Vec<Vec<u8>>) {
    stored
        .iter()
        .map(|(id, digest)| (*id, digest.as_bytes().to_vec()))
        .unzip()
}
