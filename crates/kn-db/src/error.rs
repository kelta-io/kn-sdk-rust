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

    /// SQLSTATE `23505`: a unique constraint or index refused the row (spec p1/08 C23:
    /// `409 UNIQUE_VIOLATION`). The engine maps the constraint to its field by computing every
    /// field's constraint name, never by parsing this one.
    #[error("unique violation on {constraint}")]
    UniqueViolation {
        /// The constraint (or unique index) that refused the row.
        constraint: String,
    },

    /// SQLSTATE `40P01`: the transaction was chosen as a deadlock victim (spec p1/08 C23:
    /// `503 DATABASE_BUSY`).
    #[error("deadlock detected")]
    Deadlock,

    /// SQLSTATE `40001`: a serialization failure (spec p1/08 C23: `503 DATABASE_BUSY`).
    #[error("could not serialize access")]
    SerializationFailure,

    /// SQLSTATE `42703`: a column the statement names does not exist (spec p1/08 C21: a stale
    /// definition).
    #[error("undefined column: {0}")]
    UndefinedColumn(String),

    /// SQLSTATE `42P01`: a table the statement names does not exist (spec p1/08 C21: a stale
    /// definition).
    #[error("undefined table: {0}")]
    UndefinedTable(String),

    /// SQLSTATE `22P02`, `22007`, `22008` or `42883`: a value the column cannot take, or an
    /// operator the type does not have. A checked list query never causes one (spec p1/08 C23:
    /// a defect in the grammar check, `500`).
    #[error("data error {sqlstate}: {message}")]
    DataError {
        /// The SQLSTATE.
        sqlstate: String,
        /// The database's message (logged, never served).
        message: String,
    },

    /// SQLSTATE `55P03`: a lock (a DDL session's advisory lock, or a table lock a DDL statement
    /// needs) was not granted within `lock_timeout` (spec p1/07: `503 SCHEMA_BUSY`).
    #[error("lock not granted within lock_timeout")]
    LockTimeout,

    /// A DDL session was dropped before `finish()`, or failed: the transaction is rolled back
    /// and refuses every statement (spec p1/07 Q4).
    #[error("a DDL session did not finish; the transaction is unusable and rolls back")]
    DdlUnfinished,

    /// A purpose-scoped security transaction or its guard protocol was refused.
    #[error("security transaction refused: {0}")]
    SecurityBoundary(&'static str),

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
                Some("23505") => {
                    return DbError::UniqueViolation {
                        constraint: db.constraint().unwrap_or("unknown").to_owned(),
                    };
                }
                Some("40P01") => return DbError::Deadlock,
                Some("40001") => return DbError::SerializationFailure,
                Some("42703") => return DbError::UndefinedColumn(db.message().to_owned()),
                Some("42P01") => return DbError::UndefinedTable(db.message().to_owned()),
                Some(code @ ("22P02" | "22007" | "22008" | "42883")) => {
                    return DbError::DataError {
                        sqlstate: code.to_owned(),
                        message: db.message().to_owned(),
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
            DbError::UniqueViolation { .. } => Some("23505".to_owned()),
            DbError::Deadlock => Some("40P01".to_owned()),
            DbError::SerializationFailure => Some("40001".to_owned()),
            DbError::UndefinedColumn(_) => Some("42703".to_owned()),
            DbError::UndefinedTable(_) => Some("42P01".to_owned()),
            DbError::DataError { sqlstate, .. } => Some(sqlstate.clone()),
            DbError::Database(sqlx::Error::Database(db)) => db.code().map(|c| c.into_owned()),
            _ => None,
        }
    }
}
