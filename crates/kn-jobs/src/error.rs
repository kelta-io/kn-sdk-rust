//! The queue's errors.

/// A queue operation that failed.
#[derive(Debug, thiserror::Error)]
pub enum JobError {
    /// A database failure, with its `kn_db` classification.
    #[error(transparent)]
    Db(#[from] kn_db::DbError),
    /// The job's lease is gone: its timeout passed and another worker claimed it, or it was
    /// finished elsewhere. The caller's transaction must not commit what it did for the job.
    #[error("the lease on job {0} is lost")]
    LeaseLost(uuid::Uuid),
    /// A job that cannot be enqueued as given.
    #[error("invalid job: {0}")]
    Invalid(String),
    /// Its node context could not be made or has ended (kn-dev spec p9/06 R2, R3): nothing is
    /// enqueued.
    #[error("the node context has ended: {0}")]
    ContextEnded(crate::EndReason),
}

impl From<crate::ContextError> for JobError {
    fn from(error: crate::ContextError) -> Self {
        match error {
            crate::ContextError::Db(e) => Self::from(e),
            crate::ContextError::Ended(reason) => Self::ContextEnded(reason),
            crate::ContextError::OutOfReach => Self::ContextEnded(crate::EndReason::OutOfReach),
        }
    }
}

impl From<sqlx::Error> for JobError {
    fn from(error: sqlx::Error) -> Self {
        Self::Db(kn_db::DbError::from(error))
    }
}

/// The queue's result.
pub type Result<T, E = JobError> = std::result::Result<T, E>;
