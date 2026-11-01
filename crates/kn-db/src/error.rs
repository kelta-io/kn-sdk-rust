/// An error from the data layer. The variants slice 08 maps to distinct error-envelope codes
/// are kept apart (spec p1/02, Q12); everything else is [`DbError::Database`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DbError {
    /// A tenant id that is empty, nil or not a canonical UUID.
    #[error("invalid tenant id: {0}")]
    InvalidTenantId(&'static str),

    /// A schema, table or role name that is not a safe Postgres identifier.
    #[error("invalid {kind} name: {reason}")]
    InvalidName {
        /// What the name is for.
        kind: &'static str,
        /// Why it was refused.
        reason: &'static str,
    },

    /// `DATABASE_URL` holds an option the Postgres driver refuses.
    #[error("DATABASE_URL: {0}")]
    Config(String),

    /// The statement ran past `statement_timeout` and was cancelled (SQLSTATE `57014`).
    #[error("statement cancelled: it ran past the statement timeout")]
    StatementTimeout,

    /// No pooled connection became free within the acquire timeout.
    #[error("timed out waiting for a database connection")]
    PoolTimeout,

    /// SQLSTATE `42501`: row-level security refused the row (`WITH CHECK`), or the role lacks
    /// a grant.
    #[error("permission denied: {0}")]
    PermissionDenied(String),

    /// SQLSTATE `23503`: the row references a row that does not exist for this tenant, or is
    /// still referenced.
    #[error("foreign key violation on {constraint}")]
    ForeignKey {
        /// The constraint that refused the row.
        constraint: String,
    },

    /// SQLSTATE `55P03`: a lock (a DDL session's advisory lock, or a table lock a DDL statement
    /// needs) was not granted within `lock_timeout` (spec p1/07: `503 SCHEMA_BUSY`).
    #[error("lock not granted within lock_timeout")]
    LockTimeout,

    /// A DDL session was dropped before `finish()`, or failed: the transaction is rolled back
    /// and refuses every statement (spec p1/07 Q4).
    #[error("a DDL session did not finish; the transaction is unusable and rolls back")]
    DdlUnfinished,

    /// Any other database or driver error.
    #[error(transparent)]
    Database(sqlx::Error),
}

/// `Result` with [`DbError`].
pub type Result<T, E = DbError> = std::result::Result<T, E>;

impl From<sqlx::Error> for DbError {
    fn from(error: sqlx::Error) -> Self {
        match &error {
            sqlx::Error::PoolTimedOut => return DbError::PoolTimeout,
            sqlx::Error::Database(db) => match db.code().as_deref() {
                Some("57014") => return DbError::StatementTimeout,
                Some("55P03") => return DbError::LockTimeout,
                Some("42501") => return DbError::PermissionDenied(db.message().to_owned()),
                Some("23503") => {
                    return DbError::ForeignKey {
                        constraint: db.constraint().unwrap_or("unknown").to_owned(),
                    };
                }
                _ => {}
            },
            _ => {}
        }
        DbError::Database(error)
    }
}

impl DbError {
    /// The SQLSTATE code, when the database refused the statement.
    pub fn sqlstate(&self) -> Option<String> {
        match self {
            DbError::StatementTimeout => Some("57014".to_owned()),
            DbError::LockTimeout => Some("55P03".to_owned()),
            DbError::PermissionDenied(_) => Some("42501".to_owned()),
            DbError::ForeignKey { .. } => Some("23503".to_owned()),
            DbError::Database(sqlx::Error::Database(db)) => db.code().map(|c| c.into_owned()),
            _ => None,
        }
    }
}
