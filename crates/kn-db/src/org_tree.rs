//! The org tree's lock (kn-dev spec p9/01 C3, R17): one transaction-scoped advisory lock per
//! tenant tree, taken by every write of an `org-nodes` row before it locks or reads any node row,
//! and held to commit. Node writes serialize on it, so two concurrent moves can never close a
//! cycle or leave the closure stale (spec p9/00 R8). Readers and record writers never take it.
//!
//! The class and the key are written only here: kn-core takes the lock through
//! [`TenantTx::lock_org_tree`] (or [`PlatformTx::lock_org_tree`] for a platform writer of one
//! tenant), never with its own SQL. The key is [`crate::ddl::ddl_lock_key`]'s folding of the
//! tenant; the class keeps it apart from the DDL lock of the same tenant.
//!
//! Like [`TenantTx::ddl`] and [`TenantTx::lock_row_within`], the wait is bounded by its own
//! `lock_timeout` (capped by what the transaction's deadline leaves), and the `lock_timeout` the
//! transaction had is restored once the lock is held. A wait past it fails with
//! [`DbError::LockTimeout`] (SQLSTATE `55P03`), and the transaction then has only to roll back.
//!
//! This file is a security path (spec p9/01 §8).

use std::time::Duration;

use sqlx::{AssertSqlSafe, Executor as _, PgConnection};
use tokio::time::Instant;
use tracing::Instrument as _;

use crate::ddl::ddl_lock_key;
use crate::error::{DbError, Result};
use crate::options::millis;
use crate::tenant::TenantId;
use crate::tx::{PlatformTx, TenantTx, before_statement, bounded, deadline_error, lock_statement_limit};

/// The first key of the tree lock ("knot" in ASCII): a class of its own, apart from the DDL
/// lock's "kndd" and every other class.
pub const ORG_TREE_LOCK_CLASS: i32 = 0x6B6E_6F74;

/// The second key of `tenant`'s tree lock.
pub fn org_tree_lock_key(tenant: TenantId) -> i32 {
    ddl_lock_key(tenant)
}

/// Takes `tenant`'s tree lock on `conn` with `lock_timeout` set to `timeout`, then restores the
/// `lock_timeout` it found.
async fn take(conn: &mut PgConnection, tenant: TenantId, timeout: Duration) -> std::result::Result<(), sqlx::Error> {
    let found: String = sqlx::query_scalar("SELECT current_setting('lock_timeout')")
        .fetch_one(&mut *conn)
        .await?;
    // Only numbers are interpolated.
    conn.execute(AssertSqlSafe(format!(
        "SET LOCAL lock_timeout = '{}'; SELECT pg_advisory_xact_lock({ORG_TREE_LOCK_CLASS}, {})",
        millis(timeout),
        org_tree_lock_key(tenant)
    )))
    .await?;
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(found)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

impl TenantTx<'_> {
    /// Takes this transaction's tenant's tree lock, waiting at most `timeout` (capped by what the
    /// deadline leaves). Taking it twice in one transaction is harmless: the lock is re-entrant.
    pub async fn lock_org_tree(&mut self, timeout: Duration) -> Result<()> {
        if self.is_poisoned() {
            return Err(DbError::SecurityBoundary("transaction is unusable"));
        }
        let deadline = self.deadline();
        let timeout = match deadline {
            Some(deadline) => timeout.min(
                deadline
                    .checked_duration_since(Instant::now())
                    .ok_or(DbError::Database(deadline_error()))?,
            ),
            None => timeout,
        };
        let tenant = self.tenant();
        let limit = self.statement_limit().map(|limit| lock_statement_limit(limit, timeout));
        let span = self.span().clone();
        // Poisoned until the previous `lock_timeout` is back, so a failure in between leaves a
        // transaction that can only roll back.
        self.set_poisoned(true);
        let conn = self.raw();
        bounded(deadline, async {
            before_statement(&mut *conn, deadline, limit).await?;
            take(conn, tenant, timeout).await
        })
        .instrument(span)
        .await
        .map_err(DbError::from)?;
        self.set_poisoned(false);
        Ok(())
    }
}

impl PlatformTx<'_> {
    /// [`TenantTx::lock_org_tree`] for a platform writer of `tenant`'s rows (a write of
    /// `org-nodes` in a `PlatformTx` for one tenant). A failure leaves a transaction that has
    /// only to roll back.
    pub async fn lock_org_tree(&mut self, tenant: TenantId, timeout: Duration) -> Result<()> {
        take(self.raw(), tenant, timeout).await.map_err(DbError::from)
    }
}
