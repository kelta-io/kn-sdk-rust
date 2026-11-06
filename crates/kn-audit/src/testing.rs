//! The pending tables for integration tests.

/// `audit_pending`'s DDL with `prefix` before the table name (`""`, or `identity.`).
pub fn pending_sql(prefix: &str) -> String {
    include_str!("../sql/pending.sql").replace('@', prefix)
}

/// `platform_audit_pending`'s DDL.
pub const PLATFORM_PENDING_SQL: &str = include_str!("../sql/platform-pending.sql");
