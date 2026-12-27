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

    /// SQLSTATE `23P01`: an exclusion constraint refused the row (kn-dev spec p2/48 R9: a range
    /// key's overlap, `409 RANGE_OVERLAP`). The engine maps the constraint to its item by
    /// computing every item's constraint name, never by parsing this one.
    #[error("exclusion violation on {constraint}")]
    ExclusionViolation {
        /// The constraint that refused the row.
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

    /// SQLSTATE `KN409`: the trigger `kn_org_node_frozen` refused a write at an org node an
    /// offboarding froze (kn-dev spec p9/12 R27: `409 ORG_NODE_OFFBOARDING`). The offboarding's id,
    /// from the error's `DETAIL`.
    #[error("the org node is frozen by offboarding {offboarding}")]
    OrgNodeOffboarding {
        /// The freezing offboarding's id, as the trigger names it.
        offboarding: String,
    },

    /// SQLSTATE `P0001` with the ledger guard's message (kn-dev spec p10/04 R3): an update, a
    /// delete or a truncate of a ledger table, or a group that does not balance at commit.
    #[error("ledger refusal: {0:?}")]
    Ledger(LedgerRefusal),

    /// Any other database or driver error.
    #[error(transparent)]
    Database(sqlx::Error),
}

/// What a ledger trigger refused (kn-dev spec p10/04 R2, R9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LedgerRefusal {
    /// An update, delete or truncate of an entry (`409 LEDGER_APPEND_ONLY`).
    AppendOnly,
    /// A group whose currency sums are not zero at commit (`409 LEDGER_UNBALANCED`).
    Unbalanced,
}

/// The ledger trigger refusal `error` carries, when it is one (SQLSTATE `P0001`, a fixed message).
pub fn ledger_refusal(error: &sqlx::Error) -> Option<LedgerRefusal> {
    let db = error.as_database_error()?;
    if db.code().as_deref() != Some("P0001") {
        return None;
    }
    match db.message() {
        crate::ddl::LEDGER_APPEND_ONLY_MESSAGE => Some(LedgerRefusal::AppendOnly),
        crate::ddl::LEDGER_UNBALANCED_MESSAGE => Some(LedgerRefusal::Unbalanced),
        _ => None,
    }
}

/// The SQLSTATE of [`DbError::OrgNodeOffboarding`].
pub const ORG_NODE_OFFBOARDING_SQLSTATE: &str = "KN409";

/// The freezing offboarding's id when `error` is the freeze trigger's refusal (SQLSTATE `KN409`,
/// kn-dev spec p9/12 R27), however it was carried.
pub fn frozen_by(error: &sqlx::Error) -> Option<String> {
    let db = error.as_database_error()?;
    if db.code().as_deref() != Some(ORG_NODE_OFFBOARDING_SQLSTATE) {
        return None;
    }
    let detail = db
        .try_downcast_ref::<sqlx::postgres::PgDatabaseError>()
        .and_then(|pg| pg.detail())
        .unwrap_or_default();
    Some(detail.to_owned())
}

/// `Result` with [`DbError`].
pub type Result<T, E = DbError> = std::result::Result<T, E>;

impl From<sqlx::Error> for DbError {
    fn from(error: sqlx::Error) -> Self {
        match &error {
            sqlx::Error::PoolTimedOut => return DbError::PoolTimeout,
            sqlx::Error::Database(db) => match db.code().as_deref() {
                Some(ORG_NODE_OFFBOARDING_SQLSTATE) => {
                    return DbError::OrgNodeOffboarding {
                        offboarding: frozen_by(&error).unwrap_or_default(),
                    };
                }
                Some("P0001") => {
                    if let Some(refusal) = ledger_refusal(&error) {
                        return DbError::Ledger(refusal);
                    }
                }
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
                Some("23P01") => {
                    return DbError::ExclusionViolation {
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
            DbError::ExclusionViolation { .. } => Some("23P01".to_owned()),
            DbError::Deadlock => Some("40P01".to_owned()),
            DbError::SerializationFailure => Some("40001".to_owned()),
            DbError::UndefinedColumn(_) => Some("42703".to_owned()),
            DbError::UndefinedTable(_) => Some("42P01".to_owned()),
            DbError::DataError { sqlstate, .. } => Some(sqlstate.clone()),
            DbError::OrgNodeOffboarding { .. } => Some(ORG_NODE_OFFBOARDING_SQLSTATE.to_owned()),
            DbError::Ledger(_) => Some("P0001".to_owned()),
            DbError::Database(sqlx::Error::Database(db)) => db.code().map(|c| c.into_owned()),
            _ => None,
        }
    }
}
