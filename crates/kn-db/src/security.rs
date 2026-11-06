//! Purpose-scoped READ COMMITTED security preparation (P2/17). Core owns the closed
//! business write plan; this module proves transaction, guard, role and scope mechanics.
use super::*;

/// Reserved two-int advisory-lock namespace (`knsm`), disjoint from bigint and DDL locks.
pub const SECURITY_METADATA_LOCK_CLASS: i32 = 0x6b6e_736d;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Guard {
    Shared,
    Exclusive,
}

#[derive(Debug, Default)]
pub(super) struct TransactionSecurity {
    pub(super) failed: bool,
    pub(super) no_ddl: bool,
    pub(super) deadline: Option<Instant>,
    pub(super) statement_limit: Option<Duration>,
    guards: BTreeMap<TenantId, Guard>,
    pub(super) export_writes: Option<export_snapshot::ExportWriteProof>,
}
impl TransactionSecurity {
    pub(super) fn with_statement_limit(limit: Duration) -> Self {
        Self {
            statement_limit: Some(limit),
            ..Default::default()
        }
    }
    pub(super) fn failed(&self) -> bool {
        self.failed || self.deadline.is_some_and(|deadline| Instant::now() >= deadline)
    }
    pub(super) fn has_metadata(&self) -> bool {
        !self.guards.is_empty()
    }
    pub(super) fn has(&self, tenant: TenantId) -> bool {
        !self.failed() && self.guards.contains_key(&tenant)
    }
}

/// Dedicated bootstrap authority. Ordinary `Db` clones cannot manufacture it.
/// This is not an authorization decision: only Core's private completed semantic write
/// owner may hold a preparing transaction and consume it after its business checks.
///
/// ```compile_fail
/// use kn_db::{Db, SecurityPreparationAuthority};
/// fn forge(db: &Db) -> SecurityPreparationAuthority { db.security_preparation_authority() }
/// ```
#[derive(Debug)]
pub struct SecurityPreparationAuthority {
    pub(super) db: Db,
}

/// Fresh privileged preparation, with the entire sorted metadata footprint already locked.
/// No public constructor, Clone, commit, arbitrary PlatformTx conversion or target rebinding.
/// Core must keep this inside its private write-plan owner, never pass it to ordinary hooks.
///
/// ```compile_fail
/// use kn_db::{PlatformTx, SecurityPreparingTx};
/// fn convert(tx: PlatformTx<'_>) -> SecurityPreparingTx<'_> { tx.into() }
/// ```
///
/// ```compile_fail
/// use kn_db::SecurityPreparingTx;
/// async fn escaped(mut tx: SecurityPreparingTx<'_>) {
///     let executor = tx.conn();
///     let tenant = tx.narrow().await;
///     sqlx::query("SELECT 1").execute(executor).await;
/// }
/// ```
#[must_use = "an incomplete preparation rolls back when dropped"]
#[derive(Debug)]
pub struct SecurityPreparingTx<'db> {
    tx: PlatformTx<'db>,
    target: TenantScope,
    application_role: String,
    tenant_limits: Timeouts,
}

impl Db {
    /// Explicit bootstrap wiring: construct the normal Db and dedicated preparation authority
    /// over ONE pool. Do not pass the authority to ordinary hooks, middleware or modules.
    pub fn connect_with_security_preparation(
        database: &Database,
        options: DbOptions,
    ) -> Result<(Self, SecurityPreparationAuthority)> {
        let db = Self::connect(database, options)?;
        let authority = SecurityPreparationAuthority { db: db.clone() };
        Ok((db, authority))
    }

    /// Test-only wiring for an already constructed fixture pool (including pool capacity one).
    #[cfg(any(test, feature = "testing"))]
    pub fn security_preparation_for_testing(&self) -> SecurityPreparationAuthority {
        SecurityPreparationAuthority { db: self.clone() }
    }
}

impl SecurityPreparationAuthority {
    /// Apply the same live timeout provider as the Db returned alongside this authority.
    #[must_use]
    pub fn with_timeouts(self, timeouts: Arc<dyn TxTimeouts>) -> Self {
        Self {
            db: self.db.with_timeouts(timeouts),
        }
    }

    /// Fresh RC transaction for one immutable target. The declared footprint must contain
    /// it; all exclusive metadata guards are acquired in UUID order before conn() exists.
    /// The caller's finite monotonic deadline covers acquisition, reads, narrowing and DML.
    #[track_caller]
    pub fn begin<'db>(
        &'db self,
        target: &TenantScope,
        footprint: &[TenantId],
        deadline: Instant,
    ) -> impl Future<Output = Result<SecurityPreparingTx<'db>>> + Send + 'db {
        self.begin_program(target, footprint, deadline, None, Location::caller())
    }

    /// P2/20 migrated writer: acquire its complete utility footprint before P2/17 metadata.
    /// Existing RC semantics are retained; this is never an export read-snapshot upgrade.
    #[track_caller]
    pub fn begin_with_export_guards<'db>(
        &'db self,
        target: &TenantScope,
        catalog: Option<ExportGuardMode>,
        footprint: &[ExportWriteTarget],
        deadline: Instant,
    ) -> impl Future<Output = Result<SecurityPreparingTx<'db>>> + Send + 'db {
        let tenants: Vec<_> = footprint.iter().map(|entry| entry.scope.id()).collect();
        self.begin_program(
            target,
            &tenants,
            deadline,
            Some((catalog, footprint.to_vec())),
            Location::caller(),
        )
    }

    fn begin_program<'db>(
        &'db self,
        target: &TenantScope,
        footprint: &[TenantId],
        deadline: Instant,
        export: Option<(Option<ExportGuardMode>, Vec<ExportWriteTarget>)>,
        began_at: &'static Location<'static>,
    ) -> impl Future<Output = Result<SecurityPreparingTx<'db>>> + Send + 'db + use<'db> {
        let target = target.clone();
        let footprint: std::collections::BTreeSet<_> = footprint.iter().copied().collect();
        async move {
            if !footprint.contains(&target.id()) {
                return Err(DbError::SecurityBoundary("declared footprint omits target"));
            }
            let remaining = remaining(deadline)?;
            let limits = self.db.timeouts.platform("security-prepare");
            let tenant_limits = self.db.timeouts.tenant(&target);
            let span = tracing::info_span!("db.security_prepare", target = %target.id());
            let sql = format!(
                "BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE; SELECT \
                 set_config('statement_timeout', '{}', true), \
                 set_config('idle_in_transaction_session_timeout', '{}', true), \
                 set_config('lock_timeout', '{}', true)",
                millis(limits.statement.min(remaining)),
                millis(limits.idle_in_transaction.min(remaining)),
                millis(remaining)
            );
            let mut tx = tokio::time::timeout(
                limits.acquire.min(remaining),
                crate::tx::begin_detached(&self.db.pool, sql),
            )
            .instrument(span.clone())
            .await
            .map_err(|_| DbError::PoolTimeout)??;
            // Validate the actual session role before elevation. Connection-time role overrides,
            // inheritance, superuser/BYPASSRLS and ownership must never survive as the app role.
            let (application_role, invalid): (String, bool) = bounded(Some(deadline), async {
                sqlx::query_as("SELECT session_user::text, (current_user <> session_user OR r.rolsuper OR r.rolinherit OR r.rolbypassrls OR EXISTS (SELECT 1 FROM pg_database d WHERE d.datname = current_database() AND d.datdba = r.oid) OR EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relowner = r.oid AND n.nspname NOT IN ('pg_catalog', 'information_schema'))) FROM pg_roles r WHERE r.rolname = session_user")
                    .fetch_one(&mut *tx).await
            }).await?;
            if invalid {
                return Err(DbError::SecurityBoundary("application session role is not restricted"));
            }
            bounded(
                Some(deadline),
                sqlx::query("SET LOCAL ROLE kn_platform").execute(&mut *tx),
            )
            .await?;
            let mut platform = PlatformTx {
                tx,
                id: TxId::next(),
                label: "security-prepare",
                span: span.clone(),
                watchdog: Watchdog::start(
                    "security-prepare",
                    "security-prepare",
                    began_at,
                    self.db.options.long_transaction_warning,
                    &span,
                ),
                security: TransactionSecurity {
                    deadline: Some(deadline),
                    statement_limit: Some(limits.statement),
                    ..Default::default()
                },
                _db: PhantomData,
            };
            if let Some((catalog, targets)) = export {
                platform.export_write_guards(catalog, &targets).await?;
            }
            for tenant in footprint {
                platform.security_metadata_exclusive(tenant).await?;
            }
            Ok(SecurityPreparingTx {
                tx: platform,
                target,
                application_role,
                tenant_limits,
            })
        }
    }
}

pub(super) fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or(DbError::SecurityBoundary("security transaction deadline elapsed"))
}

impl<'db> SecurityPreparingTx<'db> {
    /// Physical transaction identity retained through narrowing.
    pub fn id(&self) -> TxId {
        self.tx.id()
    }
    /// The immutable target declared before any locks or reads.
    pub fn target(&self) -> &TenantScope {
        &self.target
    }
    /// Privileged executor, for Core's closed authoritative read phase only. No borrow can
    /// survive consuming narrow(). The SDK cannot prove that Core's business SQL was correct.
    pub fn conn(&mut self) -> SecurityPreparingConn<'_> {
        let poisoned = self.tx.security.failed();
        SecurityPreparingConn {
            inner: TenantConn {
                conn: &mut self.tx.tx,
                poisoned,
                deadline: self.tx.security.deadline,
                statement_limit: self.tx.security.statement_limit,
                failure: Some(&mut self.tx.security.failed),
            },
        }
    }

    /// The platform transaction under this preparation, for a platform event of the write it
    /// prepares (spec p2/11): an audit event scoped `platform` has to commit with a tenant
    /// write that runs narrowed. No borrow can survive consuming narrow(), and nothing can
    /// commit through a reference.
    pub fn platform(&mut self) -> &mut PlatformTx<'db> {
        &mut self.tx
    }

    /// Consume completed Core preparation; no target argument, reverse path or DDL escape.
    /// Failure/cancellation drops the owned transaction, never a half-narrowed usable handle.
    pub async fn narrow(self) -> Result<TenantTx<'db>> {
        self.narrow_after_reset(std::future::ready(())).await
    }

    // Private barrier seam: unit tests pause the real transition after role reset. No
    // operator/test endpoint or cross-crate completion flag is exposed.
    pub(crate) async fn narrow_after_reset(mut self, after_reset: impl Future<Output = ()>) -> Result<TenantTx<'db>> {
        if !self.tx.security.has(self.target.id()) || self.tx.security.failed() {
            return Err(DbError::SecurityBoundary("preparation is incomplete or unusable"));
        }
        let deadline = self
            .tx
            .security
            .deadline
            .ok_or(DbError::SecurityBoundary("missing security deadline"))?;
        let remaining = remaining(deadline)?;
        // Guard ownership is already complete. Set failed before the first transition await;
        // only the fully validated reset below can clear it.
        self.tx.security.failed = true;
        let sql = format!(
            "SET LOCAL ROLE NONE; SELECT \
            set_config('app.current_tenant_id', '{}', true), \
            set_config('statement_timeout', '{}', true), \
            set_config('idle_in_transaction_session_timeout', '{}', true), \
            set_config('lock_timeout', '{}', true), \
            set_config('search_path', 'pg_catalog, public', true), set_config('row_security', 'on', true)",
            self.target.id(),
            millis(self.tenant_limits.statement.min(remaining)),
            millis(self.tenant_limits.idle_in_transaction.min(remaining)),
            millis(self.tenant_limits.statement.min(remaining))
        );
        bounded(Some(deadline), self.tx.tx.execute(AssertSqlSafe(sql))).await?;
        bounded(Some(deadline), async {
            after_reset.await;
            Ok(())
        })
        .await?;
        let (role, isolation, read_only, binding): (String, String, String, String) = bounded(Some(deadline),
            sqlx::query_as("SELECT current_user::text, current_setting('transaction_isolation'), current_setting('transaction_read_only'), current_setting('app.current_tenant_id')")
                .fetch_one(&mut *self.tx.tx)).await?;
        if role != self.application_role
            || isolation != "read committed"
            || read_only != "off"
            || binding != self.target.id().to_string()
        {
            return Err(DbError::SecurityBoundary("role or scope reset verification failed"));
        }
        let PlatformTx {
            tx,
            id,
            span,
            watchdog,
            mut security,
            ..
        } = self.tx;
        security.failed = false;
        security.no_ddl = true;
        security.statement_limit = Some(self.tenant_limits.statement);
        Ok(TenantTx {
            tx: export_snapshot::TenantTransaction::Sqlx(tx),
            id,
            scope: self.target,
            span,
            poisoned: security,
            _watchdog: watchdog,
            _db: PhantomData,
        })
    }
}

fn lock_key(tenant: TenantId) -> i32 {
    let bytes = tenant.as_uuid().into_bytes();
    let (words, _) = bytes.as_chunks::<4>();
    let folded = words.iter().map(|word| u32::from_be_bytes(*word)).fold(0, |a, b| a ^ b);
    i32::from_be_bytes(folded.to_be_bytes())
}

async fn lock(
    conn: &mut PgConnection,
    state: &mut TransactionSecurity,
    tenant: TenantId,
    requested: Guard,
) -> Result<()> {
    if state.failed() {
        state.failed = true;
        return Err(DbError::SecurityBoundary("transaction is unusable"));
    }
    if state
        .export_writes
        .as_ref()
        .is_some_and(|proof| !proof.contains(tenant))
    {
        state.failed = true;
        return Err(DbError::SecurityBoundary(
            "metadata target is outside completed export writer footprint",
        ));
    }
    if let Some(held) = state.guards.get(&tenant) {
        if *held == Guard::Exclusive || requested == Guard::Shared {
            return Ok(());
        }
        state.failed = true;
        return Err(DbError::SecurityBoundary(
            "metadata shared-to-exclusive upgrade forbidden",
        ));
    }
    if requested == Guard::Exclusive
        && state
            .guards
            .iter()
            .any(|(held_tenant, mode)| *mode == Guard::Shared && lock_key(*held_tenant) == lock_key(tenant))
    {
        state.failed = true;
        return Err(DbError::SecurityBoundary(
            "metadata collision shared-to-exclusive upgrade forbidden",
        ));
    }
    if state.guards.keys().next_back().is_some_and(|last| tenant < *last) {
        state.failed = true;
        return Err(DbError::SecurityBoundary("metadata guard footprint is out of order"));
    }
    let sql = match requested {
        Guard::Shared => "SELECT pg_advisory_xact_lock_shared($1, $2)",
        Guard::Exclusive => "SELECT pg_advisory_xact_lock($1, $2)",
    };
    state.failed = true; // cancellation before the await completes must poison the retained handle
    let result = bounded(state.deadline, async {
        before_statement(conn, state.deadline, state.statement_limit).await?;
        sqlx::query(sql)
            .bind(SECURITY_METADATA_LOCK_CLASS)
            .bind(lock_key(tenant))
            .execute(conn)
            .await
    })
    .await;
    match result {
        Ok(_) => {
            state.failed = false;
            state.guards.insert(tenant, requested);
            Ok(())
        }
        Err(error) => {
            state.failed = true;
            Err(error.into())
        }
    }
}

impl TenantTx<'_> {
    /// Acquire a shared metadata fence before any user lock or row access (P2/17 B).
    pub async fn security_metadata_shared(&mut self, tenant: TenantId) -> Result<()> {
        self.security_metadata(tenant, Guard::Shared).await
    }
    /// Ordinary tenant input writer's exclusive fence; never upgrades an existing shared lock.
    pub async fn security_metadata_exclusive(&mut self, tenant: TenantId) -> Result<()> {
        self.security_metadata(tenant, Guard::Exclusive).await
    }
    async fn security_metadata(&mut self, tenant: TenantId, mode: Guard) -> Result<()> {
        if tenant != self.tenant() {
            self.poisoned.failed = true;
            return Err(DbError::SecurityBoundary("foreign tenant metadata guard"));
        }
        lock(&mut self.tx, &mut self.poisoned, tenant, mode).await
    }
    /// Proof for Core-owned same-connection projections; collision keys never confer another
    /// tenant's proof, and a poisoned/expired transaction cannot hold a usable proof.
    pub fn has_security_metadata_guard(&self) -> bool {
        self.poisoned.has(self.tenant())
    }
    /// Apply a finite request deadline; later calls may only shorten it.
    pub fn bound_security_deadline(&mut self, deadline: Instant) -> Result<()> {
        self.poisoned.deadline = Some(self.poisoned.deadline.map_or(deadline, |old| old.min(deadline)));
        if self.poisoned.failed() {
            self.poisoned.failed = true;
            return Err(DbError::SecurityBoundary("security deadline elapsed"));
        }
        Ok(())
    }
}
impl PlatformTx<'_> {
    /// Shared guard for a labelled privileged admission/observation read path.
    pub async fn security_metadata_shared(&mut self, tenant: TenantId) -> Result<()> {
        lock(&mut self.tx, &mut self.security, tenant, Guard::Shared).await
    }
    /// Exclusive guard for an explicitly labelled trusted platform writer.
    pub async fn security_metadata_exclusive(&mut self, tenant: TenantId) -> Result<()> {
        lock(&mut self.tx, &mut self.security, tenant, Guard::Exclusive).await
    }
    /// Whether this exact tenant's guard has been acquired on this usable transaction.
    pub fn has_security_metadata_guard(&self, tenant: TenantId) -> bool {
        self.security.has(tenant)
    }
    /// Apply a finite request deadline; later calls may only shorten it.
    pub fn bound_security_deadline(&mut self, deadline: Instant) -> Result<()> {
        self.security.deadline = Some(self.security.deadline.map_or(deadline, |old| old.min(deadline)));
        if self.security.failed() {
            self.security.failed = true;
            return Err(DbError::SecurityBoundary("security deadline elapsed"));
        }
        Ok(())
    }
}

/// Executor of the private preparation read phase. It refuses transaction control,
/// savepoints, named cursor declarations and multi-statements before narrowing. Core's
/// business queries are fixed SELECTs with bound values, never caller-authored SQL.
#[derive(Debug)]
pub struct SecurityPreparingConn<'c> {
    pub(super) inner: TenantConn<'c>,
}

struct ReadQuery {
    sql: SqlStr,
    statement: Option<PgStatement>,
    arguments: Option<sqlx::postgres::PgArguments>,
    persistent: bool,
}
impl<'q> Execute<'q, Postgres> for ReadQuery {
    fn sql(self) -> SqlStr {
        self.sql
    }
    fn statement(&self) -> Option<&PgStatement> {
        self.statement.as_ref()
    }
    fn take_arguments(&mut self) -> std::result::Result<Option<sqlx::postgres::PgArguments>, sqlx::error::BoxDynError> {
        Ok(self.arguments.take())
    }
    fn persistent(&self) -> bool {
        self.persistent
    }
}
fn read_sql(sql: &SqlStr) -> bool {
    let text: &str = sql.as_ref();
    text.trim_start()
        .split_ascii_whitespace()
        .next()
        .is_some_and(|word| word.eq_ignore_ascii_case("SELECT"))
        && !text.contains(';')
}
fn read_query<'q, E: Execute<'q, Postgres>>(mut query: E) -> std::result::Result<ReadQuery, sqlx::Error> {
    let statement = query.statement().cloned();
    let persistent = query.persistent();
    let arguments = query.take_arguments().map_err(sqlx::Error::Encode)?;
    let sql = query.sql();
    if !read_sql(&sql) {
        return Err(sqlx::Error::InvalidArgument(
            "security preparation accepts fixed single SELECT queries only".into(),
        ));
    }
    Ok(ReadQuery {
        sql,
        statement,
        arguments,
        persistent,
    })
}
impl<'c> Executor<'c> for SecurityPreparingConn<'c> {
    type Database = Postgres;
    fn fetch_many<'e, 'q: 'e, E>(self, query: E) -> BoxStream<'e, Result<Either<PgQueryResult, PgRow>, sqlx::Error>>
    where
        'c: 'e,
        E: 'q + Execute<'q, Postgres>,
    {
        match read_query(query) {
            Ok(query) => self.inner.fetch_many(query),
            Err(error) => {
                if let Some(failed) = self.inner.failure {
                    *failed = true;
                }
                Box::pin(futures::stream::once(async { Err(error) }))
            }
        }
    }
    fn fetch_optional<'e, 'q: 'e, E>(self, query: E) -> BoxFuture<'e, Result<Option<PgRow>, sqlx::Error>>
    where
        'c: 'e,
        E: 'q + Execute<'q, Postgres>,
    {
        match read_query(query) {
            Ok(query) => self.inner.fetch_optional(query),
            Err(error) => {
                if let Some(failed) = self.inner.failure {
                    *failed = true;
                }
                Box::pin(async { Err(error) })
            }
        }
    }
    fn prepare_with<'e>(
        self,
        sql: SqlStr,
        parameters: &'e [PgTypeInfo],
    ) -> BoxFuture<'e, Result<PgStatement, sqlx::Error>>
    where
        'c: 'e,
    {
        if !read_sql(&sql) {
            if let Some(failed) = self.inner.failure {
                *failed = true;
            }
            return Box::pin(async { Err(poisoned_error()) });
        }
        self.inner.prepare_with(sql, parameters)
    }
    fn describe<'e>(self, sql: SqlStr) -> BoxFuture<'e, Result<Describe<Postgres>, sqlx::Error>>
    where
        'c: 'e,
    {
        if !read_sql(&sql) {
            if let Some(failed) = self.inner.failure {
                *failed = true;
            }
            return Box::pin(async { Err(poisoned_error()) });
        }
        self.inner.describe(sql)
    }
}

pub(super) async fn export_shared_metadata(
    conn: &mut PgConnection,
    state: &mut TransactionSecurity,
    tenant: TenantId,
) -> Result<()> {
    lock(conn, state, tenant, Guard::Shared).await
}
