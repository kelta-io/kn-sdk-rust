use kn_db::{DbError, TxId};

/// An error from the outbox.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum OutboxError {
    /// The database refused a statement or the transaction.
    #[error(transparent)]
    Db(#[from] DbError),

    /// [`crate::Outbox::load`] has not run yet, so the partition count is unknown.
    #[error("the outbox partitions are not loaded; run Outbox::load before the first enqueue")]
    NotLoaded,

    /// The `outbox_partition` rows are not exactly `0` to `P - 1` (spec p1/05 Q3).
    #[error("outbox_partition: {0}")]
    Partitions(String),

    /// A relay task ended before shutdown: the process must stop (spec p1/01 C18).
    #[error("a relay task ended before shutdown")]
    RelayEnded,

    /// A startup queue barrier belongs to another relay instance/database wiring.
    #[error("startup outbox barrier belongs to another relay")]
    ForeignStartupBarrier,

    /// A pending receipt from another transaction was passed to `commit` (spec p1/05 Q19).
    #[error("pending receipt from transaction {made_by} passed to the commit of {committing}")]
    ForeignReceipt {
        /// The transaction that enqueued the message.
        made_by: TxId,
        /// The transaction being committed.
        committing: TxId,
    },

    /// A subject an outbox row cannot carry.
    #[error("invalid subject {subject:?}: {reason}")]
    InvalidSubject {
        /// The subject.
        subject: String,
        /// Why it was refused.
        reason: &'static str,
    },

    /// A header an emitter may not set.
    #[error("invalid header {name:?}: {reason}")]
    InvalidHeader {
        /// The header name.
        name: String,
        /// Why it was refused.
        reason: &'static str,
    },
}

/// `Result` with [`OutboxError`].
pub type Result<T, E = OutboxError> = std::result::Result<T, E>;

impl From<sqlx::Error> for OutboxError {
    fn from(error: sqlx::Error) -> Self {
        OutboxError::Db(DbError::from(error))
    }
}
