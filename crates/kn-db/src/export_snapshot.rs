//! P2/20: utility fences precede the first repeatable-read MVCC query.
use super::security::{lock_statement_limit, remaining};
use super::*;
use crate::tenant::quote_identifier;

const CATALOG: &str = "public.kn_export_catalog_guard";
const TENANT_GUARD: &str = "_kn_export_snapshot_guard";

/// Strongest required writer mode, chosen before any lower-level lock. Declared from weakest to
/// strongest, as PostgreSQL ranks the lock modes, so `max` keeps the stronger of two.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ExportGuardMode {
    /// Normal protected changes; compatible with other writers.
    RowExclusive,
    /// The catalog guard only (P2/31 C12): holds catalog writers still while admitting exports
    /// and other `SHARE` holders. It fences no export, so it never proves a catalog write
    /// ([`PlatformTx::has_export_catalog_guard`]), and a tenant guard refuses it.
    Share,
    /// Destructive relation/schema lifecycle; never upgrade from RowExclusive.
    AccessExclusive,
}
impl ExportGuardMode {
    fn sql(self) -> &'static str {
        match self {
            Self::RowExclusive => "ROW EXCLUSIVE",
            Self::Share => "SHARE",
            Self::AccessExclusive => "ACCESS EXCLUSIVE",
        }
    }
    /// Whether holding this mode fences exports out of the guarded state, so its holder may
    /// write that state.
    fn fences_exports(self) -> bool {
        self != Self::Share
    }
}

/// Trusted completed writer footprint entry; schema comes from the tenant registry.
#[derive(Clone, Debug)]
pub struct ExportWriteTarget {
    /// Exact tenant and its validated data schema.
    pub(super) scope: TenantScope,
    /// Strongest mode this atomic write will require.
    mode: ExportGuardMode,
    create: bool,
}

impl ExportWriteTarget {
    /// Immutable target declared by the owning completed write plan.
    pub fn scope(&self) -> &TenantScope {
        &self.scope
    }
    /// Strongest mode fixed by this plan entry.
    pub fn mode(&self) -> ExportGuardMode {
        self.mode
    }
    /// Existing migrate-owned guard; never repairs or adopts a relation.
    pub fn existing(scope: TenantScope, mode: ExportGuardMode) -> Self {
        Self {
            scope,
            mode,
            create: false,
        }
    }
    /// New immutable tenant footprint: create its exact schema/fixed guard at the prefix.
    /// Requires a catalog guard; existing schema/guard is an error, never adopted.
    pub fn new_tenant(scope: TenantScope) -> Self {
        Self {
            scope,
            mode: ExportGuardMode::AccessExclusive,
            create: true,
        }
    }
}

#[derive(Debug)]
pub(super) struct ExportWriteProof {
    catalog: Option<ExportGuardMode>,
    targets: BTreeMap<TenantId, (SchemaName, ExportGuardMode)>,
}
impl ExportWriteProof {
    pub(super) fn contains(&self, tenant: TenantId) -> bool {
        self.targets.contains_key(&tenant)
    }
    fn matches(&self, scope: &TenantScope) -> bool {
        self.targets
            .get(&scope.id())
            .is_some_and(|(schema, _)| schema == scope.data_schema())
    }
}

/// Bootstrap-only owner over the same pool as ordinary Db and P2/17 preparation.
/// Ordinary Db clones cannot manufacture this capability.
#[derive(Debug)]
pub struct ExportSnapshotAuthority {
    db: Db,
}

/// Core-private fixed read phase; no commit, role switch, target rebinding or RW conversion.
///
/// ```compile_fail
/// use kn_db::{PlatformTx, ExportPreparingRead};
/// fn forge(tx: PlatformTx<'_>) -> ExportPreparingRead<'_> { tx.into() }
/// ```
///
/// ```compile_fail
/// use kn_db::ExportPreparingRead;
/// async fn escape(mut preparation: ExportPreparingRead<'_>) {
///     let privileged = preparation.conn();
///     let tenant = preparation.narrow().await;
///     sqlx::query("SELECT 1").execute(privileged).await;
/// }
/// ```
/// Core alone owns current-subject, catalog, package and field-visibility validation.
#[must_use = "incomplete snapshot preparation rolls back"]
pub struct ExportPreparingRead<'db> {
    tx: ExportLease,
    id: TxId,
    target: TenantScope,
    application_role: String,
    tenant_limits: Timeouts,
    security: TransactionSecurity,
    span: Span,
    watchdog: Watchdog,
    guard_relations: (i64, i64),
    _db: PhantomData<&'db Db>,
}

impl fmt::Debug for ExportPreparingRead<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportPreparingRead")
            .field("id", &self.id)
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

// An owned lease is armed BEFORE BEGIN. SQLx's transaction-depth accounting is not yet
// established while a multi-statement BEGIN is waiting on LOCK; dropping that future can
// otherwise return a still-privileged transaction to the pool. No uncertain lease is reused.
#[derive(Debug)]
pub(super) struct ExportLease {
    conn: sqlx::pool::PoolConnection<Postgres>,
    open: bool,
}
impl Drop for ExportLease {
    fn drop(&mut self) {
        if self.open {
            self.conn.close_on_drop();
        }
    }
}
impl std::ops::Deref for ExportLease {
    type Target = PgConnection;
    fn deref(&self) -> &Self::Target {
        &self.conn
    }
}
impl std::ops::DerefMut for ExportLease {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.conn
    }
}
impl ExportLease {
    async fn finish(mut self, commit: bool) -> std::result::Result<(), sqlx::Error> {
        sqlx::query(if commit { "COMMIT" } else { "ROLLBACK" })
            .execute(&mut *self.conn)
            .await?;
        self.open = false;
        Ok(())
    }
}

// Ordinary transactions retain SQLx's original behavior. Only this purpose owner needs an
// armed lease across the query-free, potentially blocking initial utility-lock program.
#[derive(Debug)]
pub(super) enum TenantTransaction {
    Sqlx(Transaction<'static, Postgres>),
    Export(ExportLease),
}
impl std::ops::Deref for TenantTransaction {
    type Target = PgConnection;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Sqlx(tx) => tx,
            Self::Export(tx) => tx,
        }
    }
}
impl std::ops::DerefMut for TenantTransaction {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Sqlx(tx) => tx,
            Self::Export(tx) => tx,
        }
    }
}
impl TenantTransaction {
    pub(super) async fn commit(self) -> std::result::Result<(), sqlx::Error> {
        match self {
            Self::Sqlx(tx) => tx.commit().await,
            Self::Export(tx) => tx.finish(true).await,
        }
    }
    pub(super) async fn rollback(self) -> std::result::Result<(), sqlx::Error> {
        match self {
            Self::Sqlx(tx) => tx.rollback().await,
            Self::Export(tx) => tx.finish(false).await,
        }
    }
}

impl SecurityPreparationAuthority {
    /// Bootstrap chooses both distinct purpose owners over the SAME pool. Keep them private
    /// to Core's closed coordinators, never ordinary modules or request hooks.
    pub fn with_export_snapshot(self) -> (Self, ExportSnapshotAuthority) {
        let export = ExportSnapshotAuthority { db: self.db.clone() };
        (self, export)
    }
}
impl ExportSnapshotAuthority {
    /// Install the same live timeout provider as the other owners of this pool.
    #[must_use]
    pub fn with_timeouts(self, timeouts: Arc<dyn TxTimeouts>) -> Self {
        Self {
            db: self.db.with_timeouts(timeouts),
        }
    }

    /// Begin RO-RR and obtain BOTH utility fences before ANY query, including setup SELECTs.
    /// The immutable scope is a routing hint; Core must prove it against this snapshot.
    /// Each fence waits for as long as the deadline leaves.
    #[track_caller]
    pub fn begin<'db>(
        &'db self,
        target: &TenantScope,
        deadline: Instant,
    ) -> impl Future<Output = Result<ExportPreparingRead<'db>>> + Send + 'db {
        self.begin_fenced(target, None, deadline, Location::caller())
    }

    /// [`Self::begin`] with a lock budget apart from the deadline (P2/31 R41): each fence waits
    /// at most `lock_budget`, or what the deadline leaves if that is less, and a fence not
    /// granted in time fails with [`DbError::LockTimeout`]. `lock_timeout` stays at that value
    /// until the transaction narrows.
    #[track_caller]
    pub fn begin_budgeted<'db>(
        &'db self,
        target: &TenantScope,
        lock_budget: Duration,
        deadline: Instant,
    ) -> impl Future<Output = Result<ExportPreparingRead<'db>>> + Send + 'db {
        self.begin_fenced(target, Some(lock_budget), deadline, Location::caller())
    }

    fn begin_fenced<'db>(
        &'db self,
        target: &TenantScope,
        lock_budget: Option<Duration>,
        deadline: Instant,
        began_at: &'static Location<'static>,
    ) -> impl Future<Output = Result<ExportPreparingRead<'db>>> + Send + 'db + use<'db> {
        let target = target.clone();
        async move {
            let budget = remaining(deadline)?;
            let limits = self.db.timeouts.platform("export-snapshot");
            let tenant_limits = self.db.timeouts.tenant(&target);
            let relation = tenant_relation(&target);
            let span = tracing::info_span!("db.export_snapshot", target = %target.id());
            let statement_limit = lock_budget.map_or(limits.statement, |lock_budget| {
                lock_statement_limit(limits.statement, lock_budget)
            });
            // Utility statements only. In particular, neither role validation nor set_config
            // may establish a snapshot before a writer releases either guard.
            let sql = format!(
                "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; \
                 SET LOCAL statement_timeout = '{}'; \
                 SET LOCAL idle_in_transaction_session_timeout = '{}'; \
                 SET LOCAL lock_timeout = '{}'; SET LOCAL ROLE kn_platform; \
                 LOCK TABLE ONLY {CATALOG} IN SHARE MODE; \
                 LOCK TABLE ONLY {relation} IN SHARE MODE",
                millis(statement_limit.min(budget)),
                millis(limits.idle_in_transaction.min(budget)),
                millis(lock_budget.map_or(budget, |lock_budget| lock_budget.min(budget)))
            );
            let conn = tokio::time::timeout(limits.acquire.min(budget), self.db.pool.acquire())
                .instrument(span.clone())
                .await
                .map_err(|_| DbError::PoolTimeout)??;
            let mut tx = ExportLease { conn, open: true };
            bounded(Some(deadline), tx.execute(AssertSqlSafe(sql))).await?;
            // First MVCC query occurs only AFTER both locks. Driver connection initialization
            // runs before BEGIN; no hidden query is injected into this transaction prefix.
            let (application_role, invalid, catalog_oid, tenant_oid): (String, bool, i64, i64) = bounded(Some(deadline),
                sqlx::query_as("SELECT session_user::text, (current_user <> 'kn_platform' OR r.rolsuper OR r.rolinherit OR r.rolbypassrls OR EXISTS (SELECT 1 FROM pg_database d WHERE d.datname=current_database() AND d.datdba=r.oid) OR EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.relowner=r.oid AND n.nspname NOT IN ('pg_catalog','information_schema')) OR EXISTS (SELECT 1 FROM pg_class g JOIN pg_roles owner ON owner.oid=g.relowner WHERE g.oid IN ($1::regclass,$2::regclass) AND (g.relkind<>'r' OR g.relpersistence<>'p' OR owner.rolname<>'kn_platform'))), $1::regclass::oid::bigint, $2::regclass::oid::bigint FROM pg_roles r WHERE r.rolname=session_user")
                    .bind(CATALOG).bind(&relation).fetch_one(&mut *tx)).await?;
            if invalid {
                return Err(DbError::SecurityBoundary(
                    "export application session role is not restricted",
                ));
            }
            let mut security = TransactionSecurity::with_statement_limit(statement_limit);
            security.deadline = Some(deadline);
            Ok(ExportPreparingRead {
                tx,
                id: TxId::next(),
                target,
                application_role,
                tenant_limits,
                security,
                span: span.clone(),
                watchdog: Watchdog::start(
                    "export-snapshot",
                    "export-snapshot",
                    began_at,
                    self.db.options.long_transaction_warning,
                    &span,
                ),
                guard_relations: (catalog_oid, tenant_oid),
                _db: PhantomData,
            })
        }
    }
}
impl<'db> ExportPreparingRead<'db> {
    /// Physical identity remains unchanged through narrowing.
    pub fn id(&self) -> TxId {
        self.id
    }
    /// Immutable route target, to be authoritatively verified by Core.
    pub fn target(&self) -> &TenantScope {
        &self.target
    }
    /// Exact locked catalog/tenant relation OIDs. Core verifies lifecycle/ownership.
    pub fn guard_relations(&self) -> (i64, i64) {
        self.guard_relations
    }
    /// Fixed SELECT phase owned solely by Core's private export coordinator.
    pub fn conn(&mut self) -> SecurityPreparingConn<'_> {
        SecurityPreparingConn {
            inner: TenantConn {
                conn: &mut self.tx,
                poisoned: self.security.failed(),
                deadline: self.security.deadline,
                statement_limit: self.security.statement_limit,
                bound: None,
                failure: Some(&mut self.security.failed),
            },
        }
    }
    /// Acquire P2/17 shared target fence AFTER any required P2/29 UI fence.
    pub async fn security_metadata_shared(&mut self) -> Result<()> {
        security::export_shared_metadata(&mut self.tx, &mut self.security, self.target.id()).await
    }
    /// Irreversibly restore verified application role and bind only the original target.
    /// No write-mode upgrade, DDL or privileged executor survives this consumption.
    /// `node` is the binding the narrowed transaction carries (kn-dev spec p9/03 S1, R4).
    pub async fn narrow(self, node: NodeBinding) -> Result<TenantTx<'db>> {
        self.narrow_after_reset(node, std::future::ready(())).await
    }
    pub(crate) async fn narrow_after_reset(
        mut self,
        node: NodeBinding,
        barrier: impl Future<Output = ()>,
    ) -> Result<TenantTx<'db>> {
        let bound = node.resolve(self.target.id())?;
        if !self.security.has(self.target.id()) || self.security.failed() {
            return Err(DbError::SecurityBoundary(
                "export preparation is incomplete or unusable",
            ));
        }
        let deadline = self
            .security
            .deadline
            .ok_or(DbError::SecurityBoundary("missing export deadline"))?;
        let budget = remaining(deadline)?;
        self.security.failed = true;
        let reset = format!(
            "{}; SELECT {},set_config('statement_timeout','{}',true),set_config('idle_in_transaction_session_timeout','{}',true),set_config('lock_timeout','{}',true),set_config('search_path','pg_catalog, public',true),set_config('row_security','on',true)",
            crate::tx::bound_role_statement(self.target.id(), bound),
            crate::tx::binding_settings(self.target.id(), bound, node.user(), node.assignment()),
            millis(self.tenant_limits.statement.min(budget)),
            millis(self.tenant_limits.idle_in_transaction.min(budget)),
            millis(self.tenant_limits.statement.min(budget))
        );
        bounded(Some(deadline), self.tx.execute(AssertSqlSafe(reset))).await?;
        bounded(Some(deadline), async {
            barrier.await;
            Ok::<_, sqlx::Error>(())
        })
        .await?;
        let (role,isolation,readonly,binding,node_setting):(String,String,String,String,String)=bounded(Some(deadline),sqlx::query_as("SELECT current_user::text,current_setting('transaction_isolation'),current_setting('transaction_read_only'),current_setting('app.current_tenant_id'),current_setting('app.current_org_node')").fetch_one(&mut *self.tx)).await?;
        let expected_role = crate::tx::binding_role(self.target.id(), bound).unwrap_or(&self.application_role);
        if role != expected_role
            || node_setting != bound.hyphenated().to_string()
            || isolation != "repeatable read"
            || readonly != "on"
            || binding != self.target.id().to_string()
        {
            return Err(DbError::SecurityBoundary(
                "export role, isolation or scope reset verification failed",
            ));
        }
        self.security.failed = false;
        self.security.no_ddl = true;
        self.security.statement_limit = Some(self.tenant_limits.statement);
        Ok(TenantTx {
            tx: TenantTransaction::Export(self.tx),
            id: self.id,
            scope: self.target,
            node: bound,
            assignment: node.assignment(),
            span: self.span,
            poisoned: self.security,
            bound: None,
            savepoints: 0,
            _watchdog: self.watchdog,
            _db: PhantomData,
        })
    }
}

/// The narrowing check's seam for tests (kn-dev spec p9/03 R4): the app role the check
/// compares a node binding's `current_user` with.
#[cfg(test)]
impl ExportPreparingRead<'_> {
    pub(crate) fn expect_application_role(&mut self, role: &str) {
        self.application_role = role.to_owned();
    }
}

fn tenant_relation(scope: &TenantScope) -> String {
    format!(
        "{}.{}",
        quote_identifier(scope.data_schema().as_str()),
        quote_identifier(TENANT_GUARD)
    )
}

async fn writer_guards(
    conn: &mut PgConnection,
    state: &mut TransactionSecurity,
    catalog: Option<ExportGuardMode>,
    targets: &[ExportWriteTarget],
    lock_wait: Option<Duration>,
) -> Result<()> {
    if state.failed()
        || state.export_writes.is_some()
        || state.has_metadata()
        || (catalog.is_none() && targets.is_empty())
    {
        state.failed = true;
        return Err(DbError::SecurityBoundary(
            "export footprint must precede metadata and cannot be extended",
        ));
    }
    if targets.iter().any(|target| target.mode == ExportGuardMode::Share) {
        state.failed = true;
        return Err(DbError::SecurityBoundary("SHARE is for the catalog guard only"));
    }
    if catalog.is_none_or(|mode| !mode.fences_exports()) && targets.iter().any(|target| target.create) {
        state.failed = true;
        return Err(DbError::SecurityBoundary(
            "new tenant export guard requires catalog footprint",
        ));
    }
    let mut plan: BTreeMap<TenantId, (&TenantScope, ExportGuardMode, bool)> = BTreeMap::new();
    for target in targets {
        if let Some((scope, mode, create)) = plan.get_mut(&target.scope.id()) {
            if scope.data_schema() != target.scope.data_schema() || *create != target.create {
                state.failed = true;
                return Err(DbError::SecurityBoundary("conflicting export tenant schema"));
            }
            *mode = (*mode).max(target.mode);
        } else {
            plan.insert(target.scope.id(), (&target.scope, target.mode, target.create));
        }
    }
    state.failed = true;
    // A bounded wait is capped by what the deadline leaves, and the statement limit makes room
    // for it, so `lock_timeout` ends the wait first.
    let lock_wait = match (lock_wait, state.deadline) {
        (Some(wait), Some(deadline)) => Some(wait.min(remaining(deadline)?)),
        (wait, _) => wait,
    };
    let statement_limit = match lock_wait {
        Some(wait) => state.statement_limit.map(|limit| lock_statement_limit(limit, wait)),
        None => state.statement_limit,
    };
    let result = bounded(state.deadline, async {
        before_statement(conn, state.deadline, statement_limit).await?;
        let found = match lock_wait {
            Some(wait) => {
                let found: String = sqlx::query_scalar("SELECT current_setting('lock_timeout')")
                    .fetch_one(&mut *conn)
                    .await?;
                // Only a number is interpolated.
                conn.execute(AssertSqlSafe(format!("SET LOCAL lock_timeout = '{}'", millis(wait))))
                    .await?;
                Some(found)
            }
            None => None,
        };
        if let Some(mode) = catalog {
            sqlx::query(AssertSqlSafe(format!(
                "LOCK TABLE ONLY {CATALOG} IN {} MODE",
                mode.sql()
            )))
            .execute(&mut *conn)
            .await?;
        }
        for (scope, mode, create) in plan.values() {
            if *create {
                conn.execute(AssertSqlSafe(format!(
                    "CREATE SCHEMA {} AUTHORIZATION kn_platform; CREATE TABLE {} ()",
                    quote_identifier(scope.data_schema().as_str()),
                    tenant_relation(scope)
                )))
                .await?;
            }
            sqlx::query(AssertSqlSafe(format!(
                "LOCK TABLE ONLY {} IN {} MODE",
                tenant_relation(scope),
                mode.sql()
            )))
            .execute(&mut *conn)
            .await?;
        }
        if let Some(found) = found {
            sqlx::query("SELECT set_config('lock_timeout', $1, true)")
                .bind(found)
                .execute(&mut *conn)
                .await?;
        }
        Ok::<_, sqlx::Error>(())
    })
    .await;
    if result.is_ok() {
        state.failed = false;
        state.export_writes = Some(ExportWriteProof {
            catalog,
            targets: plan
                .into_iter()
                .map(|(id, (scope, mode, _))| (id, (scope.data_schema().clone(), mode)))
                .collect(),
        });
    }
    result.map_err(Into::into)
}
impl PlatformTx<'_> {
    /// Exact completed target/schema proof; a poisoned or expired transaction has none.
    pub fn has_export_write_guard(&self, scope: &TenantScope) -> bool {
        !self.security.failed()
            && self
                .security
                .export_writes
                .as_ref()
                .is_some_and(|proof| proof.matches(scope))
    }
    /// Whether the completed original footprint holds the catalog relation in a mode that lets
    /// this transaction write catalog state. [`ExportGuardMode::Share`] does not: an export runs
    /// beside it.
    pub fn has_export_catalog_guard(&self) -> bool {
        !self.security.failed()
            && self
                .security
                .export_writes
                .as_ref()
                .is_some_and(|proof| proof.catalog.is_some_and(ExportGuardMode::fences_exports))
    }
    /// Complete catalog-then-UUID-sorted utility write footprint before lower locks.
    pub async fn export_write_guards(
        &mut self,
        catalog: Option<ExportGuardMode>,
        targets: &[ExportWriteTarget],
    ) -> Result<()> {
        writer_guards(&mut self.tx, &mut self.security, catalog, targets, None).await
    }
}
impl TenantTx<'_> {
    /// Completed own target/schema writer proof; never inherited from a hash collision.
    pub fn has_export_write_guard(&self) -> bool {
        !self.poisoned.failed()
            && self
                .poisoned
                .export_writes
                .as_ref()
                .is_some_and(|proof| proof.matches(&self.scope))
    }
    /// Own target only; cross-tenant/platform footprints belong to a closed privileged owner.
    pub async fn export_write_guard(&mut self, mode: ExportGuardMode) -> Result<()> {
        writer_guards(
            &mut self.tx,
            &mut self.poisoned,
            None,
            &[ExportWriteTarget::existing(self.scope.clone(), mode)],
            None,
        )
        .await
    }
    /// [`Self::export_write_guard`] with its wait bounded by `timeout` (capped by what the
    /// deadline leaves), then the `lock_timeout` it found restored (kn-dev spec p4/03 C23: a
    /// module's enable and disable take the tenant guard under `config.apply.lock-timeout-ms`).
    /// A guard not granted in time fails with [`DbError::LockTimeout`], and the transaction then
    /// has only to roll back.
    pub async fn export_write_guard_within(&mut self, mode: ExportGuardMode, timeout: Duration) -> Result<()> {
        writer_guards(
            &mut self.tx,
            &mut self.poisoned,
            None,
            &[ExportWriteTarget::existing(self.scope.clone(), mode)],
            Some(timeout),
        )
        .await
    }
}
