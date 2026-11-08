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
}

impl From<sqlx::Error> for JobError {
    fn from(error: sqlx::Error) -> Self {
        Self::Db(kn_db::DbError::from(error))
    }
}

/// The queue's result.
pub type Result<T, E = JobError> = std::result::Result<T, E>;
