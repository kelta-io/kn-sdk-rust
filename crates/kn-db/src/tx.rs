use std::fmt;
use std::future::Future;
use std::marker::PhantomData;
use std::panic::Location;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures::future::BoxFuture;
use futures::stream::BoxStream;
use futures::{StreamExt as _, TryStreamExt as _};
use kn_config::Database;
use sqlx::postgres::{PgConnectOptions, PgPool, PgQueryResult, PgRow, PgStatement, PgTypeInfo};
use sqlx::{AssertSqlSafe, Describe, Either, Execute, Executor, PgConnection, Postgres, SqlStr, Transaction};
use std::collections::BTreeMap;
use tokio::time::Instant;
use tracing::{Instrument as _, Span};
use uuid::Uuid;

use crate::ddl::DdlSession;
use crate::error::{DbError, Result};
use crate::options::{DbOptions, Timeouts, TxTimeouts, millis};
use crate::predicate::{Predicate, TableTenancy, UserTable};
use crate::tenant::{SchemaName, TenantId, TenantScope};

#[path = "export_snapshot.rs"]
mod export_snapshot;
pub use export_snapshot::{ExportGuardMode, ExportPreparingRead, ExportSnapshotAuthority, ExportWriteTarget};

#[path = "security.rs"]
mod security;
use security::TransactionSecurity;
pub use security::{
    SECURITY_METADATA_LOCK_CLASS, SecurityPreparationAuthority, SecurityPreparingConn, SecurityPreparingTx,
    UI_INPUT_LOCK_CLASS, UI_INPUT_LOCK_KEY, ViewReadAuthority, ViewReadPreparation, ViewWriteAuthority,
    ViewWritePreparation,
};
pub(crate) use security::{lock_statement_limit, remaining};

/// The NOLOGIN, BYPASSRLS role that owns the database and every kn table. A platform
/// transaction switches to it with `SET LOCAL ROLE` (spec p1/02, role contract).
pub const PLATFORM_ROLE: &str = "kn_platform";

/// The setting every `tenant_isolation` policy reads.
pub(crate) const BINDING: &str = "app.current_tenant_id";

/// The node a [`TenantTx`] is bound to (kn-dev spec p9/03 R1, R2): every tenant transaction has
/// one, so no path forgets it. [`NodeBinding::node`] binds a verified caller's node;
/// [`NodeBinding::root`] binds the tenant's root (its id is the tenant's, spec p9/01 C2) with a
/// label, for a path with no verified caller (R38). Each service's scan test lists every call site
/// of both (`ROOT_BINDINGS`). No `Default` and no public variant.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NodeBinding(Binding);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Binding {
    /// The node, the bound assignment (p9/06 R56) and the bound user (p9/07 R14).
    Node(Uuid, Option<Uuid>, Option<Uuid>),
    Root(&'static str),
}

impl NodeBinding {
    /// A verified caller's node. The tenant's own id is its root: a root binding, without a label.
    pub fn node(id: Uuid) -> Self {
        Self(Binding::Node(id, None, None))
    }

    /// A verified caller's node and the assignment the caller is bound through (kn-dev spec p9/02
    /// R26): the assertion's `nid` and `aid`, or a hop of work at its node and the assignment the
    /// work acts through (kn-dev spec p9/06 R1). The transaction carries it for its audit events
    /// (R56), and below the root the `BEGIN` message sets it in
    /// [`crate::policy::ASSIGNMENT_SETTING`], which `org_assignment`'s read policy reads so the
    /// binding sees its own assignment row wherever it sits (R3).
    pub fn assigned(id: Uuid, assignment: Uuid) -> Self {
        Self(Binding::Node(id, Some(assignment), None))
    }

    /// A verified caller's node, with the caller's user (kn-dev spec p9/07 R14): the transaction
    /// also sets [`crate::policy::USER_SETTING`], which `org_assignment`'s reach policy reads for
    /// its bound-user branch (a caller sees its own assignments at every node). Nothing else
    /// reads it, and it is never set on a root binding.
    pub fn node_of_user(id: Uuid, user: Uuid) -> Self {
        Self::node(id).with_user(user)
    }

    /// This binding with the caller's user as well (kn-dev spec p9/07 R14), as
    /// [`NodeBinding::node_of_user`] sets it: a bound caller below the root carries both its
    /// assignment and its user. A root label's binding has no user and stays as it is.
    #[must_use]
    pub fn with_user(self, user: Uuid) -> Self {
        match self.0 {
            Binding::Node(id, assignment, _) => Self(Binding::Node(id, assignment, (!user.is_nil()).then_some(user))),
            Binding::Root(_) => self,
        }
    }

    /// The bound user of [`NodeBinding::node_of_user`] and [`NodeBinding::with_user`].
    pub(crate) fn user(&self) -> Option<Uuid> {
        match self.0 {
            Binding::Node(_, _, user) => user,
            Binding::Root(_) => None,
        }
    }

    /// The tenant's root, for a path with no verified caller; `label` names the path.
    pub fn root(label: &'static str) -> Self {
        Self(Binding::Root(label))
    }

    /// The bound assignment, for a [`NodeBinding::assigned`].
    pub fn assignment(&self) -> Option<Uuid> {
        match self.0 {
            Binding::Node(_, assignment, _) => assignment,
            Binding::Root(_) => None,
        }
    }

    /// The root label, for a [`NodeBinding::root`].
    pub fn label(&self) -> Option<&'static str> {
        match self.0 {
            Binding::Root(label) => Some(label),
            Binding::Node(..) => None,
        }
    }

    /// The bound node's id in `tenant`. The nil UUID is never a node.
    pub(crate) fn resolve(self, tenant: TenantId) -> Result<uuid::Uuid> {
        match self.0 {
            Binding::Root(_) => Ok(tenant.as_uuid()),
            Binding::Node(id, ..) if id.is_nil() => Err(DbError::InvalidTenantId("the nil UUID is not a node")),
            Binding::Node(id, ..) => Ok(id),
        }
    }
}

impl fmt::Debug for NodeBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Binding::Node(id, None, None) => write!(f, "NodeBinding::node({})", id.hyphenated()),
            Binding::Node(id, Some(assignment), None) => write!(
                f,
                "NodeBinding::assigned({}, {})",
                id.hyphenated(),
                assignment.hyphenated()
            ),
            Binding::Node(id, None, Some(user)) => write!(
                f,
                "NodeBinding::node_of_user({}, {})",
                id.hyphenated(),
                user.hyphenated()
            ),
            Binding::Node(id, Some(assignment), Some(user)) => write!(
                f,
                "NodeBinding::assigned({}, {}).with_user({})",
                id.hyphenated(),
                assignment.hyphenated(),
                user.hyphenated()
            ),
            Binding::Root(label) => write!(f, "NodeBinding::root({label:?})"),
        }
    }
}

/// The role a binding of `node` in `tenant` runs as (kn-dev spec p9/03 R3): [`crate::policy::ROOT_ROLE`]
/// exactly when the node is the tenant's root, else the application role (`None`). Decided from
/// the two ids alone; no caller passes a role.
pub fn binding_role(tenant: TenantId, node: uuid::Uuid) -> Option<&'static str> {
    (node == tenant.as_uuid()).then_some(crate::policy::ROOT_ROLE)
}

/// The statement that puts a transaction bound to `node` back in its bound role (kn-dev spec
/// p9/03 R4): after a DDL session or a narrowing.
pub(crate) fn bound_role_statement(tenant: TenantId, node: uuid::Uuid) -> String {
    match binding_role(tenant, node) {
        Some(role) => format!("SET LOCAL ROLE {role}"),
        None => "SET LOCAL ROLE NONE".to_owned(),
    }
}

/// The binding's settings: `set_config('app.current_tenant_id', …), set_config('app.current_org_node', …)`,
/// `set_config('app.current_user_id', …)` for a binding below the root that names its user
/// (kn-dev spec p9/07 R14), and `set_config('app.current_org_assignment', …)` for one that names
/// its assignment (kn-dev spec p9/06 R3). Only validated UUIDs are interpolated.
pub(crate) fn binding_settings(
    tenant: TenantId,
    node: uuid::Uuid,
    user: Option<uuid::Uuid>,
    assignment: Option<uuid::Uuid>,
) -> String {
    let mut settings = format!(
        "set_config('{BINDING}', '{tenant}', true), set_config('{}', '{}', true)",
        crate::policy::ORG_NODE_SETTING,
        node.hyphenated()
    );
    if let Some(user) = user.filter(|_| node != tenant.as_uuid()) {
        settings.push_str(&format!(
            ", set_config('{}', '{}', true)",
            crate::policy::USER_SETTING,
            user.hyphenated()
        ));
    }
    if let Some(assignment) = assignment.filter(|_| node != tenant.as_uuid()) {
        settings.push_str(&format!(
            ", set_config('{}', '{}', true)",
            crate::policy::ASSIGNMENT_SETTING,
            assignment.hyphenated()
        ));
    }
    settings
}

/// Identifies one transaction within this process: a counter, never reused while the process
/// runs. `kn_outbox::commit` uses it to refuse a receipt that another transaction made (spec
/// p1/05 Q19). It names nothing in Postgres.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TxId(u64);

impl TxId {
    fn next() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

impl fmt::Display for TxId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tx-{}", self.0)
    }
}

/// The database handle. It owns the pool and never hands it out: the only ways to a connection
/// are [`Db::begin_tenant`] and [`Db::begin_platform`]. Cloning is cheap.
#[derive(Clone)]
pub struct Db {
    pool: PgPool,
    options: DbOptions,
    /// Asked for every transaction's timeouts at its `BEGIN`.
    timeouts: Arc<dyn TxTimeouts>,
}

impl fmt::Debug for Db {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Db")
            .field("pool_size", &self.pool.size())
            .finish_non_exhaustive()
    }
}

/// The driver's connect options for the configured database: `DATABASE_URL` with
/// `DATABASE_PASSWORD` applied.
pub(crate) fn connect_options(database: &Database) -> Result<PgConnectOptions> {
    database
        .connect_url()
        .expose()
        .as_str()
        .parse::<PgConnectOptions>()
        .map_err(|e| DbError::Config(e.to_string()))
}

/// `pool.begin_with(sql)` run to completion on its own task.
///
/// sqlx counts a transaction as open only once `BEGIN` has been answered, so a begin that is
/// dropped while it is in flight (a request the client abandoned, an acquire timeout) returns
/// its connection to the pool inside a transaction nothing will roll back: the next `BEGIN`
/// on it only warns, runs inside the old transaction (its role and settings included), and a
/// failing one leaves the connection aborted for every later user. Detached, a dropped caller
/// leaves the begin to finish, and the transaction's own drop rolls it back.
pub(crate) async fn begin_detached(
    pool: &PgPool,
    sql: String,
) -> std::result::Result<Transaction<'static, Postgres>, sqlx::Error> {
    let pool = pool.clone();
    tokio::spawn(async move { pool.begin_with(AssertSqlSafe(sql)).await }.instrument(Span::current()))
        .await
        .map_err(|_| sqlx::Error::WorkerCrashed)?
}

impl Db {
    /// A pool of at most `DATABASE_POOL_MAX` connections. Nothing connects yet: a database that
    /// is down delays the first transaction, not the process (spec p1/01, C10). Call it inside
    /// a tokio runtime.
    pub fn connect(database: &Database, options: DbOptions) -> Result<Self> {
        let connect = connect_options(database)?.statement_cache_capacity(options.statement_cache_capacity);
        Ok(Self::with_pool(
            options.pool_options(database.pool_max).connect_lazy_with(connect),
            options,
        ))
    }

    pub(crate) fn with_pool(pool: PgPool, options: DbOptions) -> Self {
        let timeouts = Arc::new(options.clone());
        Self {
            pool,
            options,
            timeouts,
        }
    }

    /// The same pool, with every later transaction's timeouts from `timeouts` instead of
    /// [`DbOptions`]' defaults.
    #[must_use]
    pub fn with_timeouts(self, timeouts: Arc<dyn TxTimeouts>) -> Self {
        Self { timeouts, ..self }
    }

    /// The provider later transactions take their timeouts from.
    pub fn timeouts(&self) -> Arc<dyn TxTimeouts> {
        self.timeouts.clone()
    }

    /// The options this pool was built with.
    pub fn options(&self) -> &DbOptions {
        &self.options
    }

    /// Begins a transaction bound to `scope`'s tenant, with the timeouts
    /// [`TxTimeouts::tenant`] gives for it now.
    ///
    /// One simple-query message, so one round trip:
    /// `BEGIN; SELECT set_config('app.current_tenant_id', '<tenant>', true), set_config('app.current_org_node', '<node>', true), set_config('statement_timeout', …), set_config('idle_in_transaction_session_timeout', …)`,
    /// then `; SET LOCAL ROLE kn_org_root` exactly when `node` is the tenant's root (kn-dev spec
    /// p9/03 R1, R3). Every setting is transaction-local: it ends with the transaction, whatever
    /// ends it.
    #[track_caller]
    pub fn begin_tenant<'db>(
        &'db self,
        scope: &TenantScope,
        node: NodeBinding,
    ) -> impl Future<Output = Result<TenantTx<'db>>> + Send + 'db {
        self.begin_tenant_with(scope, node, "BEGIN", Location::caller())
    }

    /// Begins a read snapshot bound to `scope`'s tenant (spec p1/08 C30): `BEGIN ISOLATION LEVEL
    /// REPEATABLE READ READ ONLY`, with the same binding and timeouts as
    /// [`Db::begin_tenant`], in one message. Every statement sees one snapshot, so a page and
    /// its count agree under concurrent writes; a write fails in the database (`25006`).
    #[track_caller]
    pub fn begin_tenant_read<'db>(
        &'db self,
        scope: &TenantScope,
        node: NodeBinding,
    ) -> impl Future<Output = Result<TenantTx<'db>>> + Send + 'db {
        self.begin_tenant_with(
            scope,
            node,
            "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY",
            Location::caller(),
        )
    }

    fn begin_tenant_with<'db>(
        &'db self,
        scope: &TenantScope,
        node: NodeBinding,
        begin: &'static str,
        began_at: &'static Location<'static>,
    ) -> impl Future<Output = Result<TenantTx<'db>>> + Send + 'db {
        let scope = scope.clone();
        let span = tracing::info_span!("db.tenant_tx", tenant = %scope.id(), root = node.label());
        async move {
            let bound = node.resolve(scope.id())?;
            let Timeouts {
                acquire,
                statement,
                idle_in_transaction,
            } = self.timeouts.tenant(&scope);
            // Only validated values are interpolated: a TenantId and a node render as
            // [0-9a-f-]{36}; `begin` is one of two constants, the role a constant.
            let mut sql = format!(
                "{begin}; SELECT {}, \
                 set_config('statement_timeout', '{}', true), \
                 set_config('idle_in_transaction_session_timeout', '{}', true)",
                binding_settings(scope.id(), bound, node.user(), node.assignment()),
                millis(statement),
                millis(idle_in_transaction),
            );
            if let Some(role) = binding_role(scope.id(), bound) {
                sql.push_str(&format!("; SET LOCAL ROLE {role}"));
            }
            let tx = tokio::time::timeout(acquire, begin_detached(&self.pool, sql))
                .instrument(span.clone())
                .await
                .map_err(|_| DbError::PoolTimeout)??;
            let mut tenant = TenantTx::new(
                tx,
                scope,
                bound,
                node.assignment(),
                span,
                began_at,
                self.options.long_transaction_warning,
            );
            tenant.poisoned.statement_limit = Some(statement);
            Ok(tenant)
        }
    }

    /// Begins a platform transaction: `SET LOCAL ROLE kn_platform` (BYPASSRLS), with the
    /// timeouts [`TxTimeouts::platform`] gives for `label` now, in one message. `label` names the platform path on the transaction's
    /// span, so every one shows in traces.
    #[track_caller]
    pub fn begin_platform<'db>(
        &'db self,
        label: &'static str,
    ) -> impl Future<Output = Result<PlatformTx<'db>>> + Send + 'db {
        self.begin_platform_mode(label, false, Location::caller())
    }

    /// Builds the extraction cursor index of `table` for `scope`'s tenant with
    /// `CREATE INDEX CONCURRENTLY` (kn-dev spec p10/17 R20): the job `analytics.index`'s one
    /// statement that cannot run in a transaction. It runs on a connection of its own, as
    /// `kn_platform` (the tables' owner) with no statement timeout, and the connection is closed
    /// after, never returned to the pool with that role. A leftover invalid index of an
    /// interrupted build is dropped first. Writers are not blocked.
    pub async fn build_analytics_cursor_index(&self, scope: &TenantScope, table: &str) -> Result<()> {
        let (invalid, drop, create) = crate::analytics::render_concurrent_cursor_index(scope.data_schema(), table)?;
        let index = format!(
            "{}.{}",
            scope.data_schema().quoted(),
            crate::tenant::quote_identifier(&crate::analytics::cursor_index(table))
        );
        let mut conn = self.pool.acquire().await?.detach();
        let built: std::result::Result<(), sqlx::Error> = async {
            conn.execute(AssertSqlSafe(format!("SET ROLE {PLATFORM_ROLE}"))).await?;
            conn.execute("SET statement_timeout = 0").await?;
            conn.execute("SET lock_timeout = '10s'").await?;
            let broken: Option<i32> = sqlx::query_scalar(AssertSqlSafe(invalid))
                .bind(&index)
                .fetch_optional(&mut conn)
                .await?;
            if broken.is_some() {
                conn.execute(AssertSqlSafe(drop)).await?;
            }
            conn.execute(AssertSqlSafe(create)).await?;
            Ok(())
        }
        .await;
        let _ = sqlx::Connection::close(conn).await;
        Ok(built?)
    }

    /// A labelled administrative observation on one READ COMMITTED READ ONLY transaction.
    /// Access mode and isolation are installed by BEGIN, before role/timeout setup SELECTs.
    /// Uses the same pool/live timeouts as begin_platform; no new privilege is granted.
    #[track_caller]
    pub fn begin_platform_read<'db>(
        &'db self,
        label: &'static str,
    ) -> impl Future<Output = Result<PlatformTx<'db>>> + Send + 'db {
        self.begin_platform_mode(label, true, Location::caller())
    }

    fn begin_platform_mode<'db>(
        &'db self,
        label: &'static str,
        read_only: bool,
        began_at: &'static Location<'static>,
    ) -> impl Future<Output = Result<PlatformTx<'db>>> + Send + 'db {
        let span = tracing::info_span!("db.platform_tx", label, read_only);
        async move {
            let Timeouts {
                acquire,
                statement,
                idle_in_transaction,
            } = self.timeouts.platform(label);
            // Fixed text and numbers only.
            let begin = if read_only {
                "BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY"
            } else {
                "BEGIN"
            };
            let sql = format!(
                "{begin}; SET LOCAL ROLE {PLATFORM_ROLE}; \
                 SELECT set_config('statement_timeout', '{}', true), \
                 set_config('idle_in_transaction_session_timeout', '{}', true)",
                millis(statement),
                millis(idle_in_transaction),
            );
            let tx = tokio::time::timeout(acquire, begin_detached(&self.pool, sql))
                .instrument(span.clone())
                .await
                .map_err(|_| DbError::PoolTimeout)??;
            Ok(PlatformTx {
                tx,
                id: TxId::next(),
                label,
                security: TransactionSecurity::with_statement_limit(statement),
                watchdog: Watchdog::start(
                    "platform",
                    label,
                    began_at,
                    self.options.long_transaction_warning,
                    &span,
                ),
                span,
                _db: PhantomData,
            })
        }
    }

    /// Closes the pool: waits for checked-out connections to come back, then closes them.
    pub async fn close(&self) {
        self.pool.close().await;
    }

    /// Crate-internal: a transaction bound to a tenant as `kn_platform`, for
    /// [`crate::testing::predicate_only_tx`].
    #[cfg(any(test, feature = "testing"))]
    pub(crate) async fn begin_tenant_as_platform(
        &self,
        scope: &TenantScope,
        node: NodeBinding,
    ) -> Result<TenantTx<'_>> {
        let span = tracing::info_span!("db.tenant_tx", tenant = %scope.id(), rls = "off");
        let bound = node.resolve(scope.id())?;
        let sql = format!(
            "BEGIN; SET LOCAL ROLE {PLATFORM_ROLE}; SELECT {}",
            binding_settings(scope.id(), bound, node.user(), node.assignment())
        );
        let tx = begin_detached(&self.pool, sql).await?;
        Ok(TenantTx::new(
            tx,
            scope.clone(),
            bound,
            node.assignment(),
            span,
            Location::caller(),
            self.options.long_transaction_warning,
        ))
    }

    /// Crate-internal: the pool, for white-box tests that inspect what a session carries.
    #[cfg(test)]
    pub(crate) fn raw_pool(&self) -> &PgPool {
        &self.pool
    }
}

/// A transaction bound to one tenant. Every statement in it runs under that tenant's
/// row-level security, with the tenant's statement timeout. [`Db::begin_tenant`] is the only
/// way to get one.
///
/// No `Default`, `Clone`, `Deref`, `From` or `sqlx::Executor` impl and no public constructor:
/// statements go through [`TenantTx::conn`]. Dropping it rolls back.
#[must_use = "a TenantTx rolls back when dropped; call commit()"]
pub struct TenantTx<'db> {
    tx: export_snapshot::TenantTransaction,
    id: TxId,
    scope: TenantScope,
    /// The bound node (kn-dev spec p9/03 R1): the tenant's id for a root binding.
    node: Uuid,
    /// The bound assignment of a [`NodeBinding::assigned`] (kn-dev spec p9/06 R56).
    assignment: Option<Uuid>,
    span: Span,
    /// Set while a [`DdlSession`] is open, and left set when one is dropped unfinished or fails
    /// to open: every later statement and the commit are refused (spec p1/07 Q4).
    poisoned: TransactionSecurity,
    /// [`TenantTx::bound_statements`]: every statement's `statement_timeout` ends by then.
    pub(super) bound: Option<Instant>,
    /// Open savepoints, innermost last ([`TenantTx::savepoint`]).
    pub(super) savepoints: u32,
    _watchdog: Watchdog,
    _db: PhantomData<&'db Db>,
}

/// An open savepoint of a [`TenantTx`] ([`TenantTx::savepoint`]): released or rolled back to,
/// innermost first, in the transaction that opened it. Dropped, it stays open until the
/// transaction ends, which releases or discards it with everything else.
#[derive(Debug)]
#[must_use = "release the savepoint or roll back to it"]
pub struct Savepoint {
    tx: TxId,
    depth: u32,
}

impl Savepoint {
    fn name(&self) -> String {
        // Only a number is interpolated.
        format!("kn_sp_{}", self.depth)
    }
}

impl fmt::Debug for TenantTx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TenantTx")
            .field("scope", &self.scope)
            .field("node", &self.node)
            .finish_non_exhaustive()
    }
}

impl<'db> TenantTx<'db> {
    fn new(
        tx: Transaction<'static, Postgres>,
        scope: TenantScope,
        node: Uuid,
        assignment: Option<Uuid>,
        span: Span,
        began_at: &'static Location<'static>,
        warn_after: Duration,
    ) -> Self {
        Self {
            tx: export_snapshot::TenantTransaction::Sqlx(tx),
            id: TxId::next(),
            _watchdog: Watchdog::start("tenant", "tenant", began_at, warn_after, &span),
            scope,
            node,
            assignment,
            span,
            poisoned: TransactionSecurity::default(),
            bound: None,
            savepoints: 0,
            _db: PhantomData,
        }
    }

    /// This transaction's process-local id.
    pub fn id(&self) -> TxId {
        self.id
    }

    /// The bound tenant.
    pub fn tenant(&self) -> TenantId {
        self.scope.id()
    }

    /// The bound tenant and its data schema.
    pub fn scope(&self) -> &TenantScope {
        &self.scope
    }

    /// The bound node (kn-dev spec p9/03 R2): the tenant's id for a root binding.
    pub fn node(&self) -> Uuid {
        self.node
    }

    /// The bound assignment (kn-dev spec p9/06 R56): the caller's `aid` when the transaction was
    /// begun with [`NodeBinding::assigned`] (a verified caller, or a hop of work acting through it),
    /// else `None` (a root label, system work, a guest).
    pub fn assignment(&self) -> Option<Uuid> {
        self.assignment
    }

    /// Whether the bound node is the tenant's root (kn-dev spec p9/03 R2, R3).
    pub fn is_root(&self) -> bool {
        self.node == self.scope.id().as_uuid()
    }

    /// The explicit reach predicate of a non-root binding (kn-dev spec p9/03 R21, C5): `None` at
    /// the root, which adds no condition (R20). Row-level security stays the guarantee; this
    /// second, independent filter keeps statements inside the reach when RLS is off.
    pub fn node_predicate(&self) -> Option<crate::NodePredicate> {
        (!self.is_root()).then(|| crate::NodePredicate::new(self.scope.id(), self.node, self.assignment))
    }

    /// The node ids the bound assignment's live extra nodes reach (kn-dev spec p10/10 R12, R15):
    /// at most `limit`, ordered; empty without an assignment.
    pub async fn extra_node_ids(&mut self, limit: i64) -> std::result::Result<Vec<Uuid>, sqlx::Error> {
        let Some(assignment) = self.assignment else {
            return Ok(Vec::new());
        };
        let sql = format!(
            "{} ORDER BY c.descendant_id LIMIT $3",
            crate::policy::extras_subquery("$1", "$2", false)
        );
        sqlx::query_scalar(AssertSqlSafe(sql))
            .bind(self.scope.id().as_uuid())
            .bind(assignment)
            .bind(limit)
            .fetch_all(self.conn())
            .await
    }

    /// Whether `node` is reached by a live `write` extra node of the bound assignment (kn-dev spec
    /// p10/10 R13); with `lock`, the node row is also locked `FOR KEY SHARE`.
    pub async fn writes_node_by_extra(&mut self, node: Uuid, lock: bool) -> std::result::Result<bool, sqlx::Error> {
        let Some(assignment) = self.assignment else {
            return Ok(false);
        };
        let extras = crate::policy::extras_subquery("$1", "$2", true);
        let lock = if lock { " FOR KEY SHARE OF n" } else { "" };
        let sql = format!(
            "SELECT n.id FROM public.org_node n WHERE n.tenant_id = $1 AND n.id = $3 AND n.id IN ({extras}){lock}"
        );
        let found: Option<Uuid> = sqlx::query_scalar(AssertSqlSafe(sql))
            .bind(self.scope.id().as_uuid())
            .bind(assignment)
            .bind(node)
            .fetch_optional(self.conn())
            .await?;
        Ok(found.is_some())
    }

    /// The statement that puts this transaction back in its bound role (R4).
    pub(crate) fn bound_role_statement(&self) -> String {
        bound_role_statement(self.scope.id(), self.node)
    }

    /// The tenant's data schema.
    pub fn data_schema(&self) -> &SchemaName {
        self.scope.data_schema()
    }

    /// Flags the rest of this transaction as an erasure's write (kn-dev spec p10/08 R44): the
    /// ledger's append-only guard lets an `UPDATE` through while it is set, nothing else. It is
    /// transaction-local, so it never outlives the erasure's `TenantTx`.
    pub async fn erasure_write(&mut self) -> Result<()> {
        if self.poisoned.failed() {
            self.poisoned.failed = true;
            return Err(DbError::SecurityBoundary("transaction is unusable"));
        }
        sqlx::query("SELECT set_config('kn.erasure_write', 'on', true)")
            .execute(&mut *self.tx)
            .await?;
        Ok(())
    }

    /// The executor for statements in this transaction. Static SQL through it must carry
    /// [`TenantTx::tenant_predicate`] (spec p1/02, R9).
    pub fn conn(&mut self) -> TenantConn<'_> {
        TenantConn {
            conn: &mut self.tx,
            poisoned: self.poisoned.failed(),
            deadline: self.poisoned.deadline,
            statement_limit: self.poisoned.statement_limit,
            bound: self.bound,
            failure: if self.poisoned.deadline.is_some() {
                Some(&mut self.poisoned.failed)
            } else {
                None
            },
        }
    }

    /// Bounds every later statement through [`TenantTx::conn`] by `until` (kn-dev spec p3/06
    /// C13): before each one, `statement_timeout` becomes the smaller of the transaction's own
    /// limit and what is left until `until`, at least 1 ms, so a statement past it fails in the
    /// database with [`DbError::StatementTimeout`] and the connection stays usable (roll back to
    /// a [`Savepoint`] to go on). Nothing is dropped mid-statement and nothing is poisoned:
    /// unlike a security deadline, a failed statement leaves the transaction to its caller.
    /// `None` ends the bound and restores the transaction's own limit now. A security
    /// transaction's deadline, when it has one, keeps deciding.
    pub async fn bound_statements(&mut self, until: Option<Instant>) -> Result<()> {
        if self.poisoned.failed() {
            self.poisoned.failed = true;
            return Err(DbError::SecurityBoundary("transaction is unusable"));
        }
        self.bound = until;
        if until.is_none()
            && self.poisoned.deadline.is_none()
            && let Some(limit) = self.poisoned.statement_limit
        {
            let span = self.span.clone();
            sqlx::query("SELECT set_config('statement_timeout', $1, true)")
                .bind(millis(limit).to_string())
                .execute(&mut *self.tx)
                .instrument(span)
                .await?;
        }
        Ok(())
    }

    /// Opens a savepoint (kn-dev spec p3/06 C7): a part of the transaction that
    /// [`TenantTx::rollback_to_savepoint`] undoes, statements that failed in it included, while
    /// what came before it stays. Savepoints nest; each is released or rolled back to innermost
    /// first.
    pub async fn savepoint(&mut self) -> Result<Savepoint> {
        if self.poisoned.failed() {
            self.poisoned.failed = true;
            return Err(DbError::SecurityBoundary("transaction is unusable"));
        }
        let savepoint = Savepoint {
            tx: self.id,
            depth: self.savepoints + 1,
        };
        let span = self.span.clone();
        self.tx
            .execute(AssertSqlSafe(format!("SAVEPOINT {}", savepoint.name())))
            .instrument(span)
            .await?;
        self.savepoints = savepoint.depth;
        Ok(savepoint)
    }

    /// Releases `savepoint`: what it did joins the transaction.
    pub async fn release_savepoint(&mut self, savepoint: Savepoint) -> Result<()> {
        self.end_savepoint(savepoint, "RELEASE SAVEPOINT {}").await
    }

    /// Rolls back to `savepoint` and releases it: the transaction is as it was when the savepoint
    /// opened, and usable again after a statement in it failed.
    pub async fn rollback_to_savepoint(&mut self, savepoint: Savepoint) -> Result<()> {
        self.end_savepoint(savepoint, "ROLLBACK TO SAVEPOINT {}; RELEASE SAVEPOINT {}")
            .await
    }

    async fn end_savepoint(&mut self, savepoint: Savepoint, statement: &str) -> Result<()> {
        if self.poisoned.failed() {
            self.poisoned.failed = true;
            return Err(DbError::SecurityBoundary("transaction is unusable"));
        }
        if savepoint.tx != self.id || savepoint.depth != self.savepoints {
            return Err(DbError::SecurityBoundary(
                "a savepoint ends innermost first, in its own transaction",
            ));
        }
        let span = self.span.clone();
        self.tx
            .execute(AssertSqlSafe(statement.replace("{}", &savepoint.name())))
            .instrument(span)
            .await?;
        self.savepoints = savepoint.depth - 1;
        Ok(())
    }

    /// Opens a DDL session on the tenant's data schema (spec p1/07 Q4): sets `lock_timeout`,
    /// switches to `kn_platform` for the session only and takes the tenant's advisory lock, so
    /// a tenant's DDL is serialized. A lock not granted within `lock_timeout` fails with
    /// [`DbError::LockTimeout`]. The session borrows this transaction until
    /// [`DdlSession::finish`]; dropped unfinished, it leaves the transaction poisoned, and a
    /// poisoned transaction refuses every statement and its commit.
    ///
    /// On a transaction with a deadline, `lock_timeout` is capped by what the deadline leaves,
    /// and every statement of the session runs inside it; past it the session fails and the
    /// transaction stays poisoned.
    pub async fn ddl(&mut self, lock_timeout: Duration) -> Result<DdlSession<'_, 'db>> {
        if self.poisoned.failed() {
            self.poisoned.failed = true;
            return Err(DbError::SecurityBoundary("transaction is unusable"));
        }
        if self.poisoned.no_ddl {
            self.poisoned.failed = true;
            return Err(DbError::SecurityBoundary(
                "DDL forbidden on a narrowed security transaction",
            ));
        }
        DdlSession::open(self, lock_timeout).await
    }

    /// Runs `statement`, a static row-lock statement (`SELECT … FOR [NO KEY] UPDATE | SHARE`) whose
    /// `$1` is the tenant and `$2` the row's id, with its lock wait bounded by `timeout` (capped
    /// by what the deadline leaves), then restores the `lock_timeout` it found (spec p2/32 §9.5:
    /// a definition write locks its collection row first, and `FOR SHARE` holders that overtake
    /// it must not make it wait without end). Answers whether a row was locked. A lock not
    /// granted in time fails with [`DbError::LockTimeout`], and the transaction then has only to
    /// roll back. The statement must carry [`TenantTx::tenant_predicate`] as `$1`.
    pub async fn lock_row_within(
        &mut self,
        timeout: Duration,
        statement: &'static str,
        id: uuid::Uuid,
    ) -> Result<bool> {
        if self.poisoned.failed() {
            self.poisoned.failed = true;
            return Err(DbError::SecurityBoundary("transaction is unusable"));
        }
        let deadline = self.deadline();
        let timeout = match deadline {
            Some(deadline) => timeout.min(
                deadline
                    .checked_duration_since(Instant::now())
                    .ok_or(DbError::Database(deadline_error()))?,
            ),
            None => timeout,
        };
        let tenant = self.tenant().as_uuid();
        let limit = self
            .statement_limit()
            .map(|limit| security::lock_statement_limit(limit, timeout));
        let span = self.span.clone();
        // Poisoned until the previous `lock_timeout` is back, so a failure in between leaves a
        // transaction that can only roll back.
        self.set_poisoned(true);
        let conn: &mut PgConnection = &mut self.tx;
        let locked = bounded(deadline, async {
            before_statement(&mut *conn, deadline, limit).await?;
            let found: String = sqlx::query_scalar("SELECT current_setting('lock_timeout')")
                .fetch_one(&mut *conn)
                .await?;
            // Only a number is interpolated.
            conn.execute(AssertSqlSafe(format!("SET LOCAL lock_timeout = '{}'", millis(timeout))))
                .await?;
            let row = sqlx::query(AssertSqlSafe(statement))
                .bind(tenant)
                .bind(id)
                .fetch_optional(&mut *conn)
                .await?;
            sqlx::query("SELECT set_config('lock_timeout', $1, true)")
                .bind(found)
                .execute(&mut *conn)
                .await?;
            Ok::<_, sqlx::Error>(row.is_some())
        })
        .instrument(span)
        .await
        .map_err(DbError::from)?;
        self.set_poisoned(false);
        Ok(locked)
    }

    /// Whether a DDL session left this transaction unusable.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned.failed()
    }

    pub(crate) fn set_poisoned(&mut self, poisoned: bool) {
        self.poisoned.failed = poisoned;
    }

    pub(crate) fn span(&self) -> &Span {
        &self.span
    }

    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.poisoned.deadline
    }

    pub(crate) fn statement_limit(&self) -> Option<Duration> {
        self.poisoned.statement_limit
    }

    pub(crate) fn raw(&mut self) -> &mut PgConnection {
        &mut self.tx
    }

    /// The explicit tenant predicate for a table of the given tenancy (R9): `tenant_id = $t`,
    /// or `id = $t` on `tenant`.
    pub fn tenant_predicate(&self, tenancy: TableTenancy) -> Predicate {
        Predicate::new(self.scope.id(), tenancy)
    }

    /// A table in the tenant's data schema. There is no way to name one without a scope, so a
    /// user collection never resolves to `public` (C7).
    pub fn user_table(&self, table: &str) -> Result<UserTable> {
        UserTable::new(self.scope.data_schema(), table)
    }

    /// Commits. A poisoned transaction rolls back instead and fails with
    /// [`DbError::DdlUnfinished`].
    pub async fn commit(self) -> Result<()> {
        let span = self.span.clone();
        if self.poisoned.failed() {
            self.tx.rollback().instrument(span).await?;
            return Err(if self.poisoned.no_ddl || self.poisoned.deadline.is_some() {
                DbError::SecurityBoundary("security transaction is unusable")
            } else {
                DbError::DdlUnfinished
            });
        }
        let deadline = self.poisoned.deadline;
        let mut tx = self.tx;
        bounded(
            deadline,
            before_statement(&mut tx, deadline, self.poisoned.statement_limit),
        )
        .await?;
        bounded(deadline, tx.commit()).instrument(span).await?;
        Ok(())
    }

    /// Rolls back.
    pub async fn rollback(self) -> Result<()> {
        let span = self.span.clone();
        self.tx.rollback().instrument(span).await?;
        Ok(())
    }
}

/// A platform transaction: the session runs as `kn_platform` (BYPASSRLS) until it ends, so it
/// sees every tenant's rows and the platform tables. [`Db::begin_platform`] is the only way to
/// get one. Cross-tenant work uses this or loops tenants with [`Db::begin_tenant`]; there is no
/// third way. Dropping it rolls back.
#[must_use = "a PlatformTx rolls back when dropped; call commit()"]
pub struct PlatformTx<'db> {
    tx: Transaction<'static, Postgres>,
    id: TxId,
    label: &'static str,
    span: Span,
    watchdog: Watchdog,
    security: TransactionSecurity,
    _db: PhantomData<&'db Db>,
}

impl fmt::Debug for PlatformTx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlatformTx")
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}

impl<'db> PlatformTx<'db> {
    /// This transaction's process-local id.
    pub fn id(&self) -> TxId {
        self.id
    }

    /// The label given to [`Db::begin_platform`].
    pub fn label(&self) -> &'static str {
        self.label
    }

    /// The executor for statements in this transaction.
    pub fn conn(&mut self) -> PlatformConn<'_> {
        PlatformConn(TenantConn {
            conn: &mut self.tx,
            poisoned: self.security.failed(),
            deadline: self.security.deadline,
            statement_limit: self.security.statement_limit,
            bound: None,
            failure: if self.security.deadline.is_some() {
                Some(&mut self.security.failed)
            } else {
                None
            },
        })
    }

    /// Narrows this transaction to creating rows of `tenant` (spec p1/08 Q8, C28): the one
    /// platform path that writes a tenant no [`TenantTx`] can bind yet (provisioning). A
    /// [`CreateScope`] has no tenant predicate and no user table, so an update, a delete or a
    /// user-table write cannot be written through it; those take the tenant's own `TenantTx`.
    pub fn create_scope(&mut self, tenant: TenantId) -> CreateScope<'_, 'db> {
        CreateScope { tx: self, tenant }
    }

    /// Commits.
    pub async fn commit(self) -> Result<()> {
        if self.security.failed() {
            self.tx.rollback().await?;
            return Err(DbError::SecurityBoundary("security transaction is unusable"));
        }
        let Self { tx, span, watchdog, .. } = self;
        tx.commit().instrument(span).await?;
        drop(watchdog);
        Ok(())
    }

    /// Rolls back.
    pub async fn rollback(self) -> Result<()> {
        let Self { tx, span, watchdog, .. } = self;
        tx.rollback().instrument(span).await?;
        drop(watchdog);
        Ok(())
    }

    pub(crate) fn raw(&mut self) -> &mut PgConnection {
        &mut self.tx
    }
}

/// A [`PlatformTx`] narrowed to inserting one tenant's rows ([`PlatformTx::create_scope`]).
/// It binds the tenant for the `tenant_id` of each `INSERT` and offers nothing else: no
/// [`Predicate`] and no [`UserTable`], so a statement that must find a tenant's existing rows
/// cannot be written through it (spec p1/08 X10 item 4; `tests/ui/fail/create_scope_*.rs`).
#[derive(Debug)]
pub struct CreateScope<'t, 'db> {
    tx: &'t mut PlatformTx<'db>,
    tenant: TenantId,
}

impl CreateScope<'_, '_> {
    /// The tenant whose rows it creates: bind it as each row's `tenant_id`.
    pub fn tenant(&self) -> TenantId {
        self.tenant
    }

    /// The executor for the inserts.
    pub fn conn(&mut self) -> PlatformConn<'_> {
        self.tx.conn()
    }

    /// The transaction's process-local id (`kn_outbox` checks receipts against it).
    pub fn id(&self) -> TxId {
        self.tx.id()
    }
}

/// The statement executor of a [`TenantTx`]. It forwards statements to the transaction's
/// connection and does nothing else; on a poisoned transaction it refuses them. Only `kn-db` can
/// make one.
#[derive(Debug)]
pub struct TenantConn<'c> {
    conn: &'c mut PgConnection,
    poisoned: bool,
    deadline: Option<Instant>,
    statement_limit: Option<Duration>,
    bound: Option<Instant>,
    failure: Option<&'c mut bool>,
}

/// The statement executor of a [`PlatformTx`]. It forwards statements to the transaction's
/// connection and does nothing else. Only `kn-db` can make one.
#[derive(Debug)]
pub struct PlatformConn<'c>(TenantConn<'c>);

macro_rules! forward_executor {
    ($conn:ident) => {
        impl<'c> Executor<'c> for $conn<'c> {
            type Database = Postgres;

            fn fetch_many<'e, 'q: 'e, E>(
                self,
                query: E,
            ) -> BoxStream<'e, Result<Either<PgQueryResult, PgRow>, sqlx::Error>>
            where
                'c: 'e,
                E: 'q + Execute<'q, Postgres>,
            {
                self.0.fetch_many(query)
            }

            fn fetch_optional<'e, 'q: 'e, E>(self, query: E) -> BoxFuture<'e, Result<Option<PgRow>, sqlx::Error>>
            where
                'c: 'e,
                E: 'q + Execute<'q, Postgres>,
            {
                self.0.fetch_optional(query)
            }

            fn prepare_with<'e>(
                self,
                sql: SqlStr,
                parameters: &'e [PgTypeInfo],
            ) -> BoxFuture<'e, Result<PgStatement, sqlx::Error>>
            where
                'c: 'e,
            {
                self.0.prepare_with(sql, parameters)
            }

            fn describe<'e>(self, sql: SqlStr) -> BoxFuture<'e, Result<Describe<Postgres>, sqlx::Error>>
            where
                'c: 'e,
            {
                self.0.describe(sql)
            }
        }
    };
}

forward_executor!(PlatformConn);

/// What a poisoned transaction answers every statement.
fn poisoned_error() -> sqlx::Error {
    sqlx::Error::InvalidArgument(DbError::DdlUnfinished.to_string())
}

pub(crate) async fn before_statement(
    conn: &mut PgConnection,
    deadline: Option<Instant>,
    statement_limit: Option<Duration>,
) -> std::result::Result<(), sqlx::Error> {
    if let Some(deadline) = deadline {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(deadline_error)?;
        sqlx::query("SELECT set_config('statement_timeout', $1, true)")
            .bind(millis(statement_limit.map_or(remaining, |limit| limit.min(remaining))).to_string())
            .execute(conn)
            .await?;
    }
    Ok(())
}

/// [`TenantTx::bound_statements`]: `statement_timeout` is the smaller of `statement_limit` and
/// what is left until `bound`, at least 1 ms, so a statement past it is cancelled by the
/// database (`57014`) rather than dropped here. Only without a security deadline, which decides
/// on its own.
async fn before_bounded(
    conn: &mut PgConnection,
    deadline: Option<Instant>,
    bound: Option<Instant>,
    statement_limit: Option<Duration>,
) -> std::result::Result<(), sqlx::Error> {
    let (None, Some(bound)) = (deadline, bound) else {
        return Ok(());
    };
    let left = bound
        .checked_duration_since(Instant::now())
        .unwrap_or_default()
        .max(Duration::from_millis(1));
    sqlx::query("SELECT set_config('statement_timeout', $1, true)")
        .bind(millis(statement_limit.map_or(left, |limit| limit.min(left))).to_string())
        .execute(conn)
        .await?;
    Ok(())
}

pub(crate) fn deadline_error() -> sqlx::Error {
    sqlx::Error::InvalidArgument("security transaction deadline elapsed".into())
}

pub(crate) async fn bounded<T, E: From<sqlx::Error>>(
    deadline: Option<Instant>,
    future: impl Future<Output = std::result::Result<T, E>>,
) -> std::result::Result<T, E> {
    match deadline {
        Some(deadline) => tokio::time::timeout_at(deadline, future)
            .await
            .map_err(|_| E::from(deadline_error()))?,
        None => future.await,
    }
}

struct QueryCompletion<'c>(Option<&'c mut bool>);
impl<'c> QueryCompletion<'c> {
    fn new(mut failed: Option<&'c mut bool>) -> Self {
        if let Some(failed) = &mut failed {
            **failed = true;
        }
        Self(failed)
    }
    fn complete(self) {
        if let Some(failed) = self.0 {
            *failed = false;
        }
    }
}

impl<'c> Executor<'c> for TenantConn<'c> {
    type Database = Postgres;

    fn fetch_many<'e, 'q: 'e, E>(self, query: E) -> BoxStream<'e, Result<Either<PgQueryResult, PgRow>, sqlx::Error>>
    where
        'c: 'e,
        E: 'q + Execute<'q, Postgres>,
    {
        if self.poisoned {
            return Box::pin(futures::stream::once(async { Err(poisoned_error()) }));
        }
        let deadline = self.deadline;
        let completion = QueryCompletion::new(self.failure);
        let stream = futures::stream::once(async move {
            bounded(deadline, before_statement(self.conn, deadline, self.statement_limit)).await?;
            before_bounded(self.conn, deadline, self.bound, self.statement_limit).await?;
            Ok::<_, sqlx::Error>(self.conn.fetch_many(query))
        })
        .try_flatten()
        .boxed();
        Box::pin(futures::stream::try_unfold(
            (stream, completion),
            move |(mut stream, completion)| async move {
                match bounded(deadline, stream.try_next()).await? {
                    Some(value) => Ok(Some((value, (stream, completion)))),
                    None => {
                        completion.complete();
                        Ok(None)
                    }
                }
            },
        ))
    }

    fn fetch_optional<'e, 'q: 'e, E>(self, query: E) -> BoxFuture<'e, Result<Option<PgRow>, sqlx::Error>>
    where
        'c: 'e,
        E: 'q + Execute<'q, Postgres>,
    {
        if self.poisoned {
            return Box::pin(async { Err(poisoned_error()) });
        }
        let completion = QueryCompletion::new(self.failure);
        Box::pin(async move {
            let result = bounded(self.deadline, async move {
                before_statement(self.conn, self.deadline, self.statement_limit).await?;
                before_bounded(self.conn, self.deadline, self.bound, self.statement_limit).await?;
                self.conn.fetch_optional(query).await
            })
            .await;
            if result.is_ok() {
                completion.complete();
            }
            result
        })
    }

    fn prepare_with<'e>(
        self,
        sql: SqlStr,
        parameters: &'e [PgTypeInfo],
    ) -> BoxFuture<'e, Result<PgStatement, sqlx::Error>>
    where
        'c: 'e,
    {
        if self.poisoned {
            return Box::pin(async { Err(poisoned_error()) });
        }
        let completion = QueryCompletion::new(self.failure);
        Box::pin(async move {
            let result = bounded(self.deadline, async move {
                before_statement(self.conn, self.deadline, self.statement_limit).await?;
                before_bounded(self.conn, self.deadline, self.bound, self.statement_limit).await?;
                self.conn.prepare_with(sql, parameters).await
            })
            .await;
            if result.is_ok() {
                completion.complete();
            }
            result
        })
    }

    fn describe<'e>(self, sql: SqlStr) -> BoxFuture<'e, Result<Describe<Postgres>, sqlx::Error>>
    where
        'c: 'e,
    {
        if self.poisoned {
            return Box::pin(async { Err(poisoned_error()) });
        }
        let completion = QueryCompletion::new(self.failure);
        Box::pin(async move {
            let result = bounded(self.deadline, async move {
                before_statement(self.conn, self.deadline, self.statement_limit).await?;
                before_bounded(self.conn, self.deadline, self.bound, self.statement_limit).await?;
                self.conn.describe(sql).await
            })
            .await;
            if result.is_ok() {
                completion.complete();
            }
            result
        })
    }
}

/// Logs one warning if a transaction is still open after the threshold (C21). Replaces Hikari's
/// leak detection; ends with the transaction.
pub(crate) struct Watchdog(tokio::task::AbortHandle);

impl Watchdog {
    pub(crate) fn start(
        kind: &'static str,
        label: &'static str,
        began_at: &'static Location<'static>,
        after: Duration,
        span: &Span,
    ) -> Self {
        let span = span.clone();
        let task = tokio::spawn(async move {
            tokio::time::sleep(after).await;
            tracing::warn!(
                parent: &span,
                kind,
                label,
                began_at = %began_at,
                open_for_ms = u64::try_from(after.as_millis()).unwrap_or(u64::MAX),
                "transaction still open"
            );
        });
        Self(task.abort_handle())
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::io::Write;
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Captured {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    #[test]
    fn tx_ids_are_unique_in_the_process() {
        let ids: std::collections::BTreeSet<u64> = (0..1000).map(|_| TxId::next().0).collect();
        assert_eq!(ids.len(), 1000);
        assert_ne!(TxId::next(), TxId::next());
    }

    #[tokio::test(start_paused = true)]
    async fn long_transaction_logs_warning() {
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let at = Location::caller();
        let span = Span::none();

        let short = Watchdog::start("tenant", "tenant", at, Duration::from_secs(30), &span);
        tokio::time::sleep(Duration::from_secs(29)).await;
        drop(short);
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(captured.text(), "", "a transaction that ended in time logs nothing");

        let _long = Watchdog::start("platform", "nightly cleanup", at, Duration::from_secs(30), &span);
        tokio::time::sleep(Duration::from_secs(31)).await;
        let text = captured.text();
        assert!(text.contains("transaction still open"), "{text}");
        assert!(text.contains("nightly cleanup"), "{text}");
        assert!(text.contains(&format!("{}:{}", at.file(), at.line())), "{text}");
    }
}
