//! Purpose-scoped READ COMMITTED security preparation (P2/17). Core owns the closed
//! business write plan; this module proves transaction, guard, role and scope mechanics.
use super::*;

/// Reserved two-int advisory-lock namespace (`knsm`), disjoint from bigint and DDL locks.
pub const SECURITY_METADATA_LOCK_CLASS: i32 = 0x6b6e_736d;

/// Reserved two-int advisory-lock namespace (`knui`) of the view runtime's global UI-input
/// fence (P2/29 annex §3). One fixed key; the universal order is UI input, then tenant metadata,
/// then every lower lock.
pub const UI_INPUT_LOCK_CLASS: i32 = 0x6b6e_7569;
/// The one key of [`UI_INPUT_LOCK_CLASS`]; the API takes no caller key.
pub const UI_INPUT_LOCK_KEY: i32 = 1;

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
    ui_input: Option<Guard>,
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
    fn has_ui_input(&self) -> bool {
        !self.failed() && self.ui_input.is_some()
    }
}

/// How a preparation opens and fences its one transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Program {
    /// P2/17: read write, exclusive metadata footprint, no UI-input fence.
    Security,
    /// P2/29 read: read only, UI input shared, then the target's metadata shared.
    ViewRead,
    /// P2/29 write: read write, UI input shared, then the sorted metadata footprint exclusive.
    ViewWrite,
    /// P2/31 apply: read write, catalog guard `SHARE`, tenant guard `ACCESS EXCLUSIVE`, UI input
    /// shared, then the target's metadata exclusive. The one program that keeps DDL.
    Apply,
}
impl Program {
    fn access(self) -> &'static str {
        match self {
            Self::ViewRead => "READ ONLY",
            Self::Security | Self::ViewWrite | Self::Apply => "READ WRITE",
        }
    }
    fn read_only(self) -> &'static str {
        match self {
            Self::ViewRead => "on",
            Self::Security | Self::ViewWrite | Self::Apply => "off",
        }
    }
}

/// How long a preparation may wait: `lock_budget` caps each lock wait apart from the deadline
/// (none: a lock may wait for what the deadline leaves).
#[derive(Clone, Copy, Debug)]
struct Waits {
    lock_budget: Option<Duration>,
    deadline: Instant,
}
impl From<Instant> for Waits {
    fn from(deadline: Instant) -> Self {
        Self {
            lock_budget: None,
            deadline,
        }
    }
}

/// What `statement_timeout` must leave a statement that waits `lock_wait` for a lock beyond the
/// wait itself, so `lock_timeout` ends the wait first.
const LOCK_WAIT_MARGIN: Duration = Duration::from_secs(1);

/// The statement limit of a statement that may wait `lock_wait` for a lock: `statement`, raised
/// if it would cancel the wait first, since a lock not granted must surface as
/// [`DbError::LockTimeout`] and never as [`DbError::StatementTimeout`].
pub(crate) fn lock_statement_limit(statement: Duration, lock_wait: Duration) -> Duration {
    statement.max(lock_wait.saturating_add(LOCK_WAIT_MARGIN))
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
///
/// ```compile_fail
/// use kn_db::SecurityPreparingTx;
/// async fn escaped(mut tx: SecurityPreparingTx<'_>) {
///     let executor = tx.conn();
///     let tenant = tx.narrow_for_apply().await;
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
    program: Program,
}

/// The view runtime's read capability (P2/29 annex §3, direction B). Distinct from
/// [`ViewWriteAuthority`], with no conversion between them: what it begins is `READ ONLY` for
/// the whole physical transaction, and nothing here can raise it.
///
/// ```compile_fail
/// use kn_db::{ViewReadAuthority, ViewWriteAuthority};
/// fn promote(read: ViewReadAuthority) -> ViewWriteAuthority { read.into() }
/// ```
#[derive(Debug)]
pub struct ViewReadAuthority {
    db: Db,
}

/// The view runtime's write capability: `READ WRITE`, UI input shared, sorted exclusive
/// metadata footprint. Its narrowed session has no DDL.
#[derive(Debug)]
pub struct ViewWriteAuthority {
    db: Db,
}

/// A fenced privileged read phase: the fixed observation program runs on [`Self::conn`], then
/// [`Self::narrow`] consumes it. It cannot commit, and [`SecurityPreparingConn`] takes only
/// single fixed `SELECT`s.
#[must_use = "an incomplete preparation rolls back when dropped"]
#[derive(Debug)]
pub struct ViewReadPreparation<'db>(SecurityPreparingTx<'db>);

/// The write twin of [`ViewReadPreparation`].
#[must_use = "an incomplete preparation rolls back when dropped"]
#[derive(Debug)]
pub struct ViewWritePreparation<'db>(SecurityPreparingTx<'db>);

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

    /// The two view capabilities, over the same pool and timeouts. Only the holder of this
    /// bootstrap authority can make them.
    #[must_use]
    pub fn view_authorities(&self) -> (ViewReadAuthority, ViewWriteAuthority) {
        (
            ViewReadAuthority { db: self.db.clone() },
            ViewWriteAuthority { db: self.db.clone() },
        )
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
        self.begin_program(
            target,
            footprint,
            deadline.into(),
            None,
            Program::Security,
            Location::caller(),
        )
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
            deadline.into(),
            Some((catalog, footprint.to_vec())),
            Program::Security,
            Location::caller(),
        )
    }

    /// The config apply transaction (P2/31 R30): READ COMMITTED READ WRITE, then, in the
    /// universal order, catalog guard `SHARE`, tenant guard `ACCESS EXCLUSIVE`, UI input shared
    /// and the target's metadata exclusive. Each lock waits at most `lock_budget`, or what
    /// `deadline` leaves if that is less, and one not granted in time fails with
    /// [`DbError::LockTimeout`]. That limit stays in force on [`SecurityPreparingTx::conn`], where
    /// Core takes any lock of its own below these, until
    /// [`SecurityPreparingTx::narrow_for_apply`] consumes the preparation.
    #[track_caller]
    pub fn begin_apply<'db>(
        &'db self,
        target: &TenantScope,
        lock_budget: Duration,
        deadline: Instant,
    ) -> impl Future<Output = Result<SecurityPreparingTx<'db>>> + Send + 'db {
        let guard = ExportWriteTarget::existing(target.clone(), ExportGuardMode::AccessExclusive);
        self.begin_program(
            target,
            &[target.id()],
            Waits {
                lock_budget: Some(lock_budget),
                deadline,
            },
            Some((Some(ExportGuardMode::Share), vec![guard])),
            Program::Apply,
            Location::caller(),
        )
    }

    fn begin_program<'db>(
        &'db self,
        target: &TenantScope,
        footprint: &[TenantId],
        waits: Waits,
        export: Option<(Option<ExportGuardMode>, Vec<ExportWriteTarget>)>,
        program: Program,
        began_at: &'static Location<'static>,
    ) -> impl Future<Output = Result<SecurityPreparingTx<'db>>> + Send + 'db + use<'db> {
        begin_preparation(&self.db, target, footprint, waits, export, program, began_at)
    }
}

impl ViewReadAuthority {
    /// READ COMMITTED READ ONLY, then UI input shared, then the target's metadata shared. RC is
    /// deliberate: each statement after the fences has a fresh snapshot, so a reader that waited
    /// for a writer sees its commit (annex G01).
    #[track_caller]
    pub fn begin<'db>(
        &'db self,
        target: &TenantScope,
        deadline: Instant,
    ) -> impl Future<Output = Result<ViewReadPreparation<'db>>> + Send + 'db {
        let prepared = begin_preparation(
            &self.db,
            target,
            &[target.id()],
            deadline.into(),
            None,
            Program::ViewRead,
            Location::caller(),
        );
        async move { prepared.await.map(ViewReadPreparation) }
    }
}

impl ViewWriteAuthority {
    /// READ COMMITTED READ WRITE, then UI input shared, then the sorted footprint exclusive.
    #[track_caller]
    pub fn begin<'db>(
        &'db self,
        target: &TenantScope,
        footprint: &[TenantId],
        deadline: Instant,
    ) -> impl Future<Output = Result<ViewWritePreparation<'db>>> + Send + 'db {
        let prepared = begin_preparation(
            &self.db,
            target,
            footprint,
            deadline.into(),
            None,
            Program::ViewWrite,
            Location::caller(),
        );
        async move { prepared.await.map(ViewWritePreparation) }
    }
    /// [`Self::begin`] for a config write: the export footprint comes first, so the order is
    /// export, UI input, metadata, as for every writer.
    #[track_caller]
    pub fn begin_with_export_guards<'db>(
        &'db self,
        target: &TenantScope,
        footprint: &[ExportWriteTarget],
        deadline: Instant,
    ) -> impl Future<Output = Result<ViewWritePreparation<'db>>> + Send + 'db {
        let tenants: Vec<_> = footprint.iter().map(|entry| entry.scope.id()).collect();
        let prepared = begin_preparation(
            &self.db,
            target,
            &tenants,
            deadline.into(),
            Some((None, footprint.to_vec())),
            Program::ViewWrite,
            Location::caller(),
        );
        async move { prepared.await.map(ViewWritePreparation) }
    }
}

impl<'db> ViewReadPreparation<'db> {
    /// Physical transaction identity, retained through narrowing.
    pub fn id(&self) -> TxId {
        self.0.id()
    }
    /// The fixed observation program's executor: single `SELECT`s only.
    pub fn conn(&mut self) -> SecurityPreparingConn<'_> {
        self.0.conn()
    }
    /// Reset to the bound role and the exact tenant and node; the transaction stays read only.
    pub async fn narrow(self, node: NodeBinding) -> Result<TenantTx<'db>> {
        self.0.narrow(node).await
    }
}

impl<'db> ViewWritePreparation<'db> {
    /// Physical transaction identity, retained through narrowing.
    pub fn id(&self) -> TxId {
        self.0.id()
    }
    /// The fixed observation program's executor: single `SELECT`s only.
    pub fn conn(&mut self) -> SecurityPreparingConn<'_> {
        self.0.conn()
    }
    /// Reset to the bound role and the exact tenant and node, with no DDL and no way back.
    pub async fn narrow(self, node: NodeBinding) -> Result<TenantTx<'db>> {
        self.0.narrow(node).await
    }
}

/// The narrowing check's seam for tests (kn-dev spec p9/03 R4): the app role the check
/// compares a node binding's `current_user` with.
#[cfg(test)]
impl SecurityPreparingTx<'_> {
    pub(crate) fn expect_application_role(&mut self, role: &str) {
        self.application_role = role.to_owned();
    }
}

fn begin_preparation<'db>(
    db: &'db Db,
    target: &TenantScope,
    footprint: &[TenantId],
    waits: Waits,
    export: Option<(Option<ExportGuardMode>, Vec<ExportWriteTarget>)>,
    program: Program,
    began_at: &'static Location<'static>,
) -> impl Future<Output = Result<SecurityPreparingTx<'db>>> + Send + 'db + use<'db> {
    let Waits { lock_budget, deadline } = waits;
    let target = target.clone();
    let footprint: std::collections::BTreeSet<_> = footprint.iter().copied().collect();
    async move {
        if !footprint.contains(&target.id()) {
            return Err(DbError::SecurityBoundary("declared footprint omits target"));
        }
        let remaining = remaining(deadline)?;
        let limits = db.timeouts.platform("security-prepare");
        let tenant_limits = db.timeouts.tenant(&target);
        let statement_limit = lock_budget.map_or(limits.statement, |lock_budget| {
            lock_statement_limit(limits.statement, lock_budget)
        });
        let span = tracing::info_span!("db.security_prepare", target = %target.id());
        let sql = format!(
            "BEGIN ISOLATION LEVEL READ COMMITTED {}; SELECT \
                 set_config('statement_timeout', '{}', true), \
                 set_config('idle_in_transaction_session_timeout', '{}', true), \
                 set_config('lock_timeout', '{}', true)",
            program.access(),
            millis(limits.statement.min(remaining)),
            millis(limits.idle_in_transaction.min(remaining)),
            millis(lock_budget.map_or(remaining, |lock_budget| lock_budget.min(remaining)))
        );
        let mut tx = tokio::time::timeout(limits.acquire.min(remaining), crate::tx::begin_detached(&db.pool, sql))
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
                db.options.long_transaction_warning,
                &span,
            ),
            security: TransactionSecurity {
                deadline: Some(deadline),
                statement_limit: Some(statement_limit),
                ..Default::default()
            },
            _db: PhantomData,
        };
        if let Some((catalog, targets)) = export {
            platform.export_write_guards(catalog, &targets).await?;
        }
        if program != Program::Security {
            platform.ui_input_shared().await?;
        }
        for tenant in footprint {
            match program {
                Program::ViewRead => platform.security_metadata_shared(tenant).await?,
                Program::Security | Program::ViewWrite | Program::Apply => {
                    platform.security_metadata_exclusive(tenant).await?
                }
            }
        }
        Ok(SecurityPreparingTx {
            tx: platform,
            target,
            application_role,
            tenant_limits,
            program,
        })
    }
}

pub(crate) fn remaining(deadline: Instant) -> Result<Duration> {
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
                bound: None,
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

    /// Consume completed Core preparation; no target argument or reverse path, and the
    /// narrowed transaction refuses DDL. An apply preparation is refused: it narrows with
    /// [`Self::narrow_for_apply`], the one narrowing that keeps DDL.
    /// Failure/cancellation drops the owned transaction, never a half-narrowed usable handle.
    /// `node` is the binding the narrowed transaction carries (kn-dev spec p9/03 S1, R4): the
    /// node and its role are set together.
    pub async fn narrow(self, node: NodeBinding) -> Result<TenantTx<'db>> {
        self.narrow_after_reset(node, std::future::ready(())).await
    }

    /// Consume a [`SecurityPreparationAuthority::begin_apply`] preparation, exactly as
    /// [`Self::narrow`] does, except that [`TenantTx::ddl`] stays available: a config apply
    /// changes the tenant's schema in its one transaction (P2/31 C12). A closed purpose, like
    /// [`TenantTx::ddl`] itself: no new role, the session's closed `DdlOp` set on the
    /// transaction's own data schema, and any other program is refused. `lock_timeout` becomes
    /// the tenant statement limit, as in [`Self::narrow`].
    pub async fn narrow_for_apply(self, node: NodeBinding) -> Result<TenantTx<'db>> {
        if self.program != Program::Apply {
            return Err(DbError::SecurityBoundary("only an apply preparation keeps DDL"));
        }
        self.reset_to_tenant(node, std::future::ready(()), false).await
    }

    // Private barrier seam: unit tests pause the real transition after role reset. No
    // operator/test endpoint or cross-crate completion flag is exposed.
    pub(crate) async fn narrow_after_reset(
        self,
        node: NodeBinding,
        after_reset: impl Future<Output = ()>,
    ) -> Result<TenantTx<'db>> {
        if self.program == Program::Apply {
            return Err(DbError::SecurityBoundary(
                "an apply preparation narrows with narrow_for_apply",
            ));
        }
        self.reset_to_tenant(node, after_reset, true).await
    }

    async fn reset_to_tenant(
        mut self,
        node: NodeBinding,
        after_reset: impl Future<Output = ()>,
        no_ddl: bool,
    ) -> Result<TenantTx<'db>> {
        let bound = node.resolve(self.target.id())?;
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
            "{}; SELECT \
            {}, \
            set_config('statement_timeout', '{}', true), \
            set_config('idle_in_transaction_session_timeout', '{}', true), \
            set_config('lock_timeout', '{}', true), \
            set_config('search_path', 'pg_catalog, public', true), set_config('row_security', 'on', true)",
            crate::tx::bound_role_statement(self.target.id(), bound),
            crate::tx::binding_settings(self.target.id(), bound, node.user(), node.assignment()),
            millis(self.tenant_limits.statement.min(remaining)),
            millis(self.tenant_limits.idle_in_transaction.min(remaining)),
            millis(self.tenant_limits.statement.min(remaining))
        );
        bounded(Some(deadline), self.tx.tx.execute(AssertSqlSafe(sql))).await?;
        bounded(Some(deadline), async {
            after_reset.await;
            Ok::<_, sqlx::Error>(())
        })
        .await?;
        let (role, isolation, read_only, binding, node_setting): (String, String, String, String, String) = bounded(Some(deadline),
            sqlx::query_as("SELECT current_user::text, current_setting('transaction_isolation'), current_setting('transaction_read_only'), current_setting('app.current_tenant_id'), current_setting('app.current_org_node')")
                .fetch_one(&mut *self.tx.tx)).await?;
        // Kn-dev spec p9/03 R4: the bound role, `kn_org_root` for a root binding.
        let expected_role = crate::tx::binding_role(self.target.id(), bound).unwrap_or(&self.application_role);
        if role != expected_role
            || isolation != "read committed"
            || read_only != self.program.read_only()
            || binding != self.target.id().to_string()
            || node_setting != bound.hyphenated().to_string()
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
        security.no_ddl = no_ddl;
        security.statement_limit = Some(self.tenant_limits.statement);
        Ok(TenantTx {
            tx: export_snapshot::TenantTransaction::Sqlx(tx),
            id,
            scope: self.target,
            node: bound,
            assignment: node.assignment(),
            span,
            poisoned: security,
            bound: None,
            savepoints: 0,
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

async fn ui_input(conn: &mut PgConnection, state: &mut TransactionSecurity, requested: Guard) -> Result<()> {
    if state.failed() {
        state.failed = true;
        return Err(DbError::SecurityBoundary("transaction is unusable"));
    }
    if let Some(held) = state.ui_input {
        if held == Guard::Exclusive || requested == Guard::Shared {
            return Ok(());
        }
        state.failed = true;
        return Err(DbError::SecurityBoundary(
            "UI-input shared-to-exclusive upgrade forbidden",
        ));
    }
    // The universal order: nothing below this fence may already be held (annex §3). A late
    // acquisition is refused, so the caller replans outside its locks.
    if state.has_metadata() {
        state.failed = true;
        return Err(DbError::SecurityBoundary("UI-input fence after a metadata guard"));
    }
    let sql = match requested {
        Guard::Shared => "SELECT pg_advisory_xact_lock_shared($1, $2)",
        Guard::Exclusive => "SELECT pg_advisory_xact_lock($1, $2)",
    };
    state.failed = true; // cancellation before the await completes must poison the retained handle
    let result = bounded(state.deadline, async {
        before_statement(conn, state.deadline, state.statement_limit).await?;
        sqlx::query(sql)
            .bind(UI_INPUT_LOCK_CLASS)
            .bind(UI_INPUT_LOCK_KEY)
            .execute(conn)
            .await
    })
    .await;
    match result {
        Ok(_) => {
            state.failed = false;
            state.ui_input = Some(requested);
            Ok(())
        }
        Err(error) => {
            state.failed = true;
            Err(error.into())
        }
    }
}

impl TenantTx<'_> {
    /// The UI-input fence of a tenant writer, before its metadata fence (P2/29 annex §3).
    pub async fn ui_input_shared(&mut self) -> Result<()> {
        ui_input(&mut self.tx, &mut self.poisoned, Guard::Shared).await
    }
    /// Whether this usable transaction holds the UI-input fence.
    pub fn has_ui_input_guard(&self) -> bool {
        self.poisoned.has_ui_input()
    }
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
    /// The UI-input fence, shared: a privileged observation or a tenant-scoped writer.
    pub async fn ui_input_shared(&mut self) -> Result<()> {
        ui_input(&mut self.tx, &mut self.security, Guard::Shared).await
    }
    /// The UI-input fence, exclusive: a labelled writer of a global UI input (annex §3).
    pub async fn ui_input_exclusive(&mut self) -> Result<()> {
        ui_input(&mut self.tx, &mut self.security, Guard::Exclusive).await
    }
    /// Whether this usable transaction holds the UI-input fence.
    pub fn has_ui_input_guard(&self) -> bool {
        self.security.has_ui_input()
    }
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
