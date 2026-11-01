use std::time::Duration;

use sqlx::postgres::PgPoolOptions;

use crate::tenant::TenantScope;

/// Pool settings and the default transaction timeouts. The defaults are spec p1/02's (R12, Q4,
/// C21). The pool size is not here: it is `DATABASE_POOL_MAX`. The timeouts a transaction
/// actually gets come from the pool's [`TxTimeouts`] provider, which is these values unless
/// [`crate::Db::with_timeouts`] replaced it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DbOptions {
    /// How long a caller waits for a free pooled connection (R12: 20 s; the default of
    /// `db.pool.acquire-timeout-ms`, enforced per `begin` through [`Timeouts::acquire`]).
    pub acquire_timeout: Duration,
    /// Idle connections above `min_idle` close after this long (R12: 5 min).
    pub idle_timeout: Duration,
    /// Connections are recycled after this long (R12: 20 min).
    pub max_lifetime: Duration,
    /// Connections kept open while idle, at most the pool size (R12: 5).
    pub min_idle: u32,
    /// Default `statement_timeout` of a tenant transaction (Q4: 30 s).
    pub tenant_statement_timeout: Duration,
    /// Default `statement_timeout` of a platform transaction (Q4: 120 s).
    pub platform_statement_timeout: Duration,
    /// Default `idle_in_transaction_session_timeout` of every transaction (Q4: 60 s).
    pub idle_in_transaction_timeout: Duration,
    /// `lock_timeout` while `migrate` applies migrations (Q4: 10 s; no statement timeout).
    pub migrate_lock_timeout: Duration,
    /// A transaction open longer than this logs a warning naming where it began (C21: 30 s).
    pub long_transaction_warning: Duration,
    /// sqlx's per-connection prepared-statement cache (PgBouncer runs with
    /// `max_prepared_statements`, spike a §5.5).
    pub statement_cache_capacity: usize,
}

impl Default for DbOptions {
    fn default() -> Self {
        Self {
            acquire_timeout: Duration::from_secs(20),
            idle_timeout: Duration::from_secs(5 * 60),
            max_lifetime: Duration::from_secs(20 * 60),
            min_idle: 5,
            tenant_statement_timeout: Duration::from_secs(30),
            platform_statement_timeout: Duration::from_secs(120),
            idle_in_transaction_timeout: Duration::from_secs(60),
            migrate_lock_timeout: Duration::from_secs(10),
            long_transaction_warning: Duration::from_secs(30),
            statement_cache_capacity: 100,
        }
    }
}

/// The pool's own acquire limit: the largest `db.pool.acquire-timeout-ms` (spec p1/04). The
/// limit a `begin` gets is [`Timeouts::acquire`], enforced around it, so it can change live.
pub const ACQUIRE_TIMEOUT_CAP: Duration = Duration::from_secs(120);

/// The limits one transaction runs with: `acquire` bounds the wait for a pooled connection and
/// the `BEGIN` round trip, the others are set in its `BEGIN` message (Q4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    /// The wait for a pooled connection plus `BEGIN`; past it, [`crate::DbError::PoolTimeout`].
    /// At most [`ACQUIRE_TIMEOUT_CAP`].
    pub acquire: Duration,
    /// `statement_timeout`.
    pub statement: Duration,
    /// `idle_in_transaction_session_timeout`.
    pub idle_in_transaction: Duration,
}

/// Where a transaction's timeouts come from. [`crate::Db`] asks it at every `begin_tenant` and
/// `begin_platform`, so a value can change between transactions and differ per tenant: slice 04
/// plugs in the settings registry here. [`DbOptions`] is the default provider (Q4's values). A
/// zero duration becomes 1 ms: Postgres reads 0 as "no limit".
pub trait TxTimeouts: Send + Sync + 'static {
    /// The timeouts of a transaction bound to `scope`'s tenant.
    fn tenant(&self, scope: &TenantScope) -> Timeouts;
    /// The timeouts of the platform transaction labelled `label`.
    fn platform(&self, label: &'static str) -> Timeouts;
}

impl TxTimeouts for DbOptions {
    fn tenant(&self, _scope: &TenantScope) -> Timeouts {
        Timeouts {
            acquire: self.acquire_timeout,
            statement: self.tenant_statement_timeout,
            idle_in_transaction: self.idle_in_transaction_timeout,
        }
    }

    fn platform(&self, _label: &'static str) -> Timeouts {
        Timeouts {
            acquire: self.acquire_timeout,
            statement: self.platform_statement_timeout,
            idle_in_transaction: self.idle_in_transaction_timeout,
        }
    }
}

impl DbOptions {
    /// The sqlx pool options for a pool of at most `max_connections`.
    pub(crate) fn pool_options(&self, max_connections: u32) -> PgPoolOptions {
        PgPoolOptions::new()
            .max_connections(max_connections)
            .min_connections(self.min_idle.min(max_connections))
            .acquire_timeout(self.acquire_timeout.max(ACQUIRE_TIMEOUT_CAP))
            .idle_timeout(Some(self.idle_timeout))
            .max_lifetime(Some(self.max_lifetime))
    }
}

/// Milliseconds for a Postgres duration setting, at least 1 (0 would mean "no limit").
pub(crate) fn millis(duration: Duration) -> u128 {
    duration.as_millis().max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_pool_options() {
        let options = DbOptions::default();
        let pool = options.pool_options(10);
        assert_eq!(pool.get_max_connections(), 10);
        assert_eq!(pool.get_min_connections(), 5);
        assert_eq!(pool.get_acquire_timeout(), ACQUIRE_TIMEOUT_CAP);
        assert_eq!(options.acquire_timeout, Duration::from_secs(20));
        assert_eq!(pool.get_idle_timeout(), Some(Duration::from_secs(300)));
        assert_eq!(pool.get_max_lifetime(), Some(Duration::from_secs(1200)));
        assert_eq!(options.tenant_statement_timeout, Duration::from_secs(30));
        assert_eq!(options.platform_statement_timeout, Duration::from_secs(120));
        assert_eq!(options.idle_in_transaction_timeout, Duration::from_secs(60));
        assert_eq!(options.migrate_lock_timeout, Duration::from_secs(10));
        assert_eq!(options.long_transaction_warning, Duration::from_secs(30));
        // DATABASE_POOL_MAX=2 keeps the idle floor inside the pool.
        assert_eq!(options.pool_options(2).get_min_connections(), 2);
        assert_eq!(millis(Duration::ZERO), 1);
    }
}
