use std::time::Duration;

use crate::catalog::Lane;

/// Why an audit event was not written. Any of these rolls the caller's action back: an action
/// never commits without its audit event.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    /// The lane is closed: the action answers `503` and commits nothing (Q5).
    #[error("audit lane {0:?} is closed")]
    LaneClosed(Lane),
    /// A member is over `audit.member.max-per-minute`: `429` with `Retry-After`.
    #[error("member audit limit exceeded")]
    MemberLimited {
        /// Until the window's end.
        retry_after: Duration,
    },
    /// The event breaks the payload contract. A coding error, never a caller's.
    #[error("invalid audit event: {0}")]
    Invalid(&'static str),
    /// The queue refused it.
    #[error("audit queue: {0}")]
    Outbox(#[from] kn_outbox::OutboxError),
    /// The database refused it.
    #[error("audit storage: {0}")]
    Db(#[from] kn_db::DbError),
    /// A pending pass's source failed: its settings, tenants or receipt lookup.
    #[error("audit source: {0}")]
    Source(String),
    /// A statement failed.
    #[error("audit storage: {0}")]
    Sql(#[from] sqlx::Error),
}

/// The crate's result.
pub type Result<T> = std::result::Result<T, AuditError>;
