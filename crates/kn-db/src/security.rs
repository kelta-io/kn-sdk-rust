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
    fn has(&self, tenant: TenantId) -> bool {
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
    db: Db,
}

/// Fresh privileged preparation, with the entire sorted metadata footprint already locked.
/// No public constructor, Clone, commit, arbitrary PlatformTx conversion or target rebinding.
/// Core must keep this inside its private write-plan owner, never pass it to ordinary hooks.
///
/// ```compile_fail
/// use kn_db::{PlatformTx, SecurityPreparingTx};
/// fn convert(tx: PlatformTx<'_>) -> SecurityPreparingTx<'_> { tx.into() }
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
        let target = target.clone();
        let footprint: std::collections::BTreeSet<_> = footprint.iter().copied().collect();
        let began_at = Location::caller();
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
                self.db.pool.begin_with(AssertSqlSafe(sql)),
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

fn remaining(deadline: Instant) -> Result<Duration> {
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
    pub fn conn(&mut self) -> PlatformConn<'_> {
        self.tx.conn()
    }

    /// Consume completed Core preparation; no target argument, reverse path or DDL escape.
    /// Failure/cancellation drops the owned transaction, never a half-narrowed usable handle.
    pub async fn narrow(mut self) -> Result<TenantTx<'db>> {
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
            tx,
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
