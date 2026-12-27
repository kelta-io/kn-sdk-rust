//! The migrate job and the schema check `serve` runs at startup (spec p1/02, migrate contract).
//!
//! [`main`] is a binary's whole `migrate` command; [`run`] is its body. Migrations run on one
//! dedicated connection as `kn_platform`, after the app role's shape is checked; each repo's
//! history lives in `_kn_migrations_<repo>`, a platform table the app role has no privilege
//! on. Post-migrate [`Step`]s then run in the order the binary lists them; each opens its own
//! [`crate::PlatformTx`]s. No listener is ever bound.

use std::collections::BTreeMap;
use std::fmt;
use std::process::ExitCode;
use std::time::Duration;

use futures::future::BoxFuture;
use kn_config::{Database, DatabaseBootstrap, EXIT_CONFIG};
use sqlx::{AssertSqlSafe, Connection as _, Executor as _, PgConnection};

use crate::error::DbError;
use crate::options::{DbOptions, millis};
use crate::tenant::quote_identifier;
use crate::tx::{Db, PLATFORM_ROLE, connect_options};

pub use sqlx::migrate::Migrator;

/// Prefix of every history table: `_kn_migrations_<repo>` (Q5).
pub const HISTORY_TABLE_PREFIX: &str = "_kn_migrations_";

/// Advisory lock every `migrate` run holds while it migrates ("kn_migra" in ASCII). A second
/// run waits for it without a limit, then finds nothing to do (C19); `lock_timeout` applies
/// only to the migrations themselves.
const MIGRATE_LOCK: i64 = 0x6B6E_5F6D_6967_7261;

/// One repo's migrations (`sqlx::migrate!("./migrations")`) and its history table.
pub struct Migrations {
    repo: &'static str,
    migrator: Migrator,
}

impl fmt::Debug for Migrations {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Migrations")
            .field("repo", &self.repo)
            .field("versions", &self.versions().collect::<Vec<_>>())
            .finish()
    }
}

impl Migrations {
    /// `repo` names the history table `_kn_migrations_<repo>`: lower-case letters, digits and
    /// `_`, at most 48 bytes. The migrator takes the advisory lock, refuses a dirty or
    /// checksum-mismatched history, and accepts applied versions it does not know (R19).
    ///
    /// # Panics
    ///
    /// On a `repo` name outside those rules: a programming error any test of the binary hits.
    pub fn new(repo: &'static str, mut migrator: Migrator) -> Self {
        assert!(
            !repo.is_empty()
                && repo.len() <= 63 - HISTORY_TABLE_PREFIX.len()
                && repo.starts_with(|c: char| c.is_ascii_lowercase())
                && repo
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
            "invalid migrations repo name {repo:?}"
        );
        migrator.dangerous_set_table_name(format!("{HISTORY_TABLE_PREFIX}{repo}"));
        migrator.set_locking(true);
        migrator.set_ignore_missing(true);
        Self { repo, migrator }
    }

    /// The repo name.
    pub fn repo(&self) -> &'static str {
        self.repo
    }

    /// `_kn_migrations_<repo>`.
    pub fn history_table(&self) -> String {
        format!("{HISTORY_TABLE_PREFIX}{}", self.repo)
    }

    /// The embedded (up) migrations: version and checksum, for a test database template's name.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn checksums(&self) -> impl Iterator<Item = (i64, &[u8])> {
        self.migrator
            .iter()
            .filter(|m| !m.migration_type.is_down_migration())
            .map(|m| (m.version, m.checksum.as_ref()))
    }

    /// The embedded (up) migrations: version and description.
    pub fn versions(&self) -> impl Iterator<Item = (i64, &str)> {
        self.migrator
            .iter()
            .filter(|m| !m.migration_type.is_down_migration())
            .map(|m| (m.version, m.description.as_ref()))
    }
}

/// A post-migrate step: work `migrate` does after the schema is at head. The step gets the
/// [`Db`] and opens its own transactions, committing each as it finishes: one labelled
/// [`crate::PlatformTx`] per tenant it works on (slice p1/03 installs the core package that
/// way), or one [`crate::TenantTx`] per tenant when the work belongs under the tenant's RLS and
/// data schema (slice p1/07 reconciles user tables that way; agent guide rule 4). Every line a
/// step prints on stdout names the step (`"step": …`).
/// A step that fails part way leaves what it committed, so a step must be safe to rerun: the
/// next `migrate` runs it again. Later slices append theirs in `main()`.
pub struct Step {
    name: &'static str,
    run: Box<StepFn>,
}

type StepFn = dyn for<'a> Fn(&'a Db) -> BoxFuture<'a, Result<(), Failures>> + Send + Sync;

impl fmt::Debug for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Step").field("name", &self.name).finish_non_exhaustive()
    }
}

impl Step {
    /// A named step. `run` gets the database and opens its own transactions:
    /// `Step::new("install packages", |db| Box::pin(async move { let mut tx = db.begin_platform("install packages").await?; … }))`.
    pub fn new<F>(name: &'static str, run: F) -> Self
    where
        F: for<'a> Fn(&'a Db) -> BoxFuture<'a, Result<(), Failures>> + Send + Sync + 'static,
    {
        Self {
            name,
            run: Box::new(run),
        }
    }

    /// The step's name, in logs and in [`MigrateError::Step`].
    pub fn name(&self) -> &'static str {
        self.name
    }
}

/// Every problem one step found. A step that checks many items records each failure and keeps
/// going, then fails once with all of them (R15).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Failures(Vec<String>);

impl Failures {
    /// No failures yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one failure: the item and what is wrong with it.
    pub fn push(&mut self, failure: impl Into<String>) {
        self.0.push(failure.into());
    }

    /// `Ok` when nothing was recorded.
    pub fn into_result(self) -> Result<(), Failures> {
        if self.0.is_empty() { Ok(()) } else { Err(self) }
    }

    /// The failures, in the order they were recorded.
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(String::as_str)
    }
}

impl From<DbError> for Failures {
    fn from(error: DbError) -> Self {
        Self(vec![error.to_string()])
    }
}

impl fmt::Display for Failures {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.join("; "))
    }
}

/// Why `migrate` failed. [`MigrateError::lines`] gives one line per problem.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MigrateError {
    /// The app role or the platform role does not have the contract's shape (C18).
    #[error("role contract: {}", .0.join("; "))]
    RoleContract(Vec<String>),
    /// Connecting, locking or reading the history failed.
    #[error(transparent)]
    Db(#[from] DbError),
    /// The migrator refused or a migration failed.
    #[error("migrations of {repo}: {source}")]
    Migrate {
        /// The repo whose migrations failed.
        repo: &'static str,
        /// What sqlx reported.
        #[source]
        source: sqlx::migrate::MigrateError,
    },
    /// A post-migrate step failed.
    #[error("step {step}: {failures}")]
    Step {
        /// The step's name.
        step: &'static str,
        /// Everything it found.
        failures: Failures,
    },
}

impl MigrateError {
    /// One line per problem, for the job's output.
    pub fn lines(&self) -> Vec<String> {
        match self {
            MigrateError::RoleContract(problems) => problems.iter().map(|p| format!("role contract: {p}")).collect(),
            MigrateError::Step { step, failures } => failures.iter().map(|f| format!("step {step}: {f}")).collect(),
            other => vec![other.to_string()],
        }
    }
}

impl From<sqlx::Error> for MigrateError {
    fn from(error: sqlx::Error) -> Self {
        MigrateError::Db(error.into())
    }
}

/// What one run applied.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    /// `(repo, version, description)` of every migration this run applied, in order.
    pub applied: Vec<(&'static str, i64, String)>,
    /// The steps that ran, in order.
    pub steps: Vec<&'static str>,
}

/// A binary's `migrate` command: reads only the `DATABASE_*` values (exit 78 on a problem),
/// starts telemetry with its logs on stderr (stdout carries only the steps' reports, spec p1/03
/// → Report format), runs [`run`], and returns exit `0` when everything succeeded and `1`
/// otherwise. `sets` are in dependency order (core first).
pub fn main(binary: &'static str, version: &'static str, sets: Vec<Migrations>, steps: Vec<Step>) -> ExitCode {
    main_with(
        binary,
        version,
        sets,
        steps,
        Box::new(|_| Box::pin(async { DbOptions::default() })),
    )
}

/// Decides a migrate run's [`DbOptions`] from the database before anything else runs, e.g. the
/// lock timeout from a setting (spec p1/04, `db.migrate.lock-timeout-ms`). It must fall back to
/// the defaults on its own: the database may be empty.
pub type OptionsFn = Box<dyn FnOnce(Database) -> BoxFuture<'static, DbOptions> + Send>;

/// [`main`] with the run's options from `options`.
pub fn main_with(
    binary: &'static str,
    version: &'static str,
    sets: Vec<Migrations>,
    steps: Vec<Step>,
    options: OptionsFn,
) -> ExitCode {
    main_with_declared(binary, version, sets, steps, options, &[])
}

/// [`main_with`] in a binary whose services read variables of their own: the config read
/// accepts the `KN_*` variables `declared` lists (kn-config's `ServiceVars`), so the
/// all-in-one `kn migrate` starts in a container that holds kn-identity's.
pub fn main_with_declared(
    binary: &'static str,
    version: &'static str,
    sets: Vec<Migrations>,
    steps: Vec<Step>,
    options: OptionsFn,
    declared: &[kn_config::ServiceVars],
) -> ExitCode {
    let config = match DatabaseBootstrap::from_env_with(declared) {
        Ok(config) => config,
        Err(errors) => {
            for line in errors.to_string().lines() {
                eprintln!("config error: {line}");
            }
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    let telemetry = match kn_telemetry::init_to(&config.telemetry, binary, version, kn_telemetry::LogTarget::Stderr) {
        Ok(telemetry) => telemetry,
        Err(e) => {
            eprintln!("telemetry: {e}");
            return ExitCode::FAILURE;
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(e) => {
            tracing::error!(error = %e, "cannot start the tokio runtime");
            return ExitCode::FAILURE;
        }
    };
    let database = config.database.clone();
    let result = runtime.block_on(async move {
        let options = options(database.clone()).await;
        run(&database, &sets, &steps, &options).await
    });
    drop(runtime);
    let code = match result {
        Ok(report) => {
            tracing::info!(
                applied = report.applied.len(),
                steps = report.steps.len(),
                "migrate done"
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            for line in e.lines() {
                tracing::error!(problem = %line, "migrate failed");
            }
            ExitCode::FAILURE
        }
    };
    telemetry.shutdown(Duration::from_secs(5));
    code
}

/// Applies every set's pending migrations, then runs the steps (migrate contract, steps 2–5).
pub async fn run(
    database: &Database,
    sets: &[Migrations],
    steps: &[Step],
    options: &DbOptions,
) -> Result<Report, MigrateError> {
    let mut report = Report::default();
    let mut conn = PgConnection::connect_with(&connect_options(database)?).await?;
    let problems = role_contract_problems(&mut conn).await?;
    if !problems.is_empty() {
        return Err(MigrateError::RoleContract(problems));
    }
    let app_role: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&mut conn)
        .await?;
    // Fixed text: the role is a constant.
    conn.execute(AssertSqlSafe(format!(
        "SET ROLE {PLATFORM_ROLE}; SET statement_timeout = 0; SET lock_timeout = 0"
    )))
    .await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(MIGRATE_LOCK)
        .fetch_one(&mut conn)
        .await?;
    if !locked {
        tracing::info!("another migrate run holds the lock; waiting for it");
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(MIGRATE_LOCK)
            .execute(&mut conn)
            .await?;
    }
    conn.execute(AssertSqlSafe(format!(
        "SET lock_timeout = '{}'",
        millis(options.migrate_lock_timeout)
    )))
    .await?;

    for set in sets {
        let table = set.history_table();
        let before = applied(&mut conn, &table).await?;
        set.migrator
            .run(&mut conn)
            .await
            .map_err(|source| MigrateError::Migrate { repo: set.repo, source })?;
        protect_history(&mut conn, &table, &app_role).await?;
        protect_history(&mut conn, &table, crate::policy::ROOT_ROLE).await?;
        let after = applied(&mut conn, &table).await?;
        for (version, description) in after {
            if !before.contains_key(&version) {
                tracing::info!(repo = set.repo, version, description, "migration applied");
                report.applied.push((set.repo, version, description));
            }
        }
    }
    // Kn-dev spec p9/03 R6: the root role holds exactly the app role's privileges, the default
    // privileges included, so a root binding reads and writes what any binding does.
    mirror_app_grants(&mut conn, &app_role).await?;
    sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(MIGRATE_LOCK)
        .execute(&mut conn)
        .await?;
    conn.close().await?;

    if !steps.is_empty() {
        let db = Db::connect(database, options.clone())?;
        let result = run_steps(&db, steps, &mut report).await;
        db.close().await;
        result?;
    }
    Ok(report)
}

async fn run_steps(db: &Db, steps: &[Step], report: &mut Report) -> Result<(), MigrateError> {
    for step in steps {
        if let Err(failures) = (step.run)(db).await {
            return Err(MigrateError::Step {
                step: step.name,
                failures,
            });
        }
        tracing::info!(step = step.name, "post-migrate step done");
        report.steps.push(step.name);
    }
    Ok(())
}

/// What is wrong with the session's role and the database against the role contract: one
/// entry per problem, empty when the shape is right (C18).
async fn role_contract_problems(conn: &mut PgConnection) -> Result<Vec<String>, sqlx::Error> {
    #[derive(sqlx::FromRow)]
    struct Shape {
        app_role: String,
        superuser: bool,
        bypassrls: bool,
        platform_exists: bool,
        platform_bypassrls: bool,
        platform_login: bool,
        member: bool,
        inherits: bool,
        database: String,
        database_owner: String,
        public_owner: String,
        collate: String,
        ctype: String,
    }
    let shape: Shape = sqlx::query_as(
        "SELECT r.rolname::text AS app_role, r.rolsuper AS superuser, r.rolbypassrls AS bypassrls, \
                p.oid IS NOT NULL AS platform_exists, \
                coalesce(p.rolbypassrls, false) AS platform_bypassrls, \
                coalesce(p.rolcanlogin, false) AS platform_login, \
                CASE WHEN p.oid IS NULL THEN false ELSE pg_has_role(r.oid, p.oid, 'MEMBER') END AS member, \
                CASE WHEN p.oid IS NULL THEN false ELSE pg_has_role(r.oid, p.oid, 'USAGE') END AS inherits, \
                current_database()::text AS database, \
                (SELECT pg_get_userbyid(datdba)::text FROM pg_database WHERE datname = current_database()) \
                    AS database_owner, \
                (SELECT nspowner::regrole::text FROM pg_namespace WHERE nspname = 'public') AS public_owner, \
                (SELECT datcollate::text FROM pg_database WHERE datname = current_database()) AS collate, \
                (SELECT datctype::text FROM pg_database WHERE datname = current_database()) AS ctype \
         FROM pg_roles r LEFT JOIN pg_roles p ON p.rolname = 'kn_platform' \
         WHERE r.rolname = session_user",
    )
    .fetch_one(&mut *conn)
    .await?;

    let app = &shape.app_role;
    let mut problems = Vec::new();
    if shape.superuser {
        problems.push(format!(
            "the app role {app} is a superuser; row-level security does not apply to it"
        ));
    }
    if shape.bypassrls {
        problems.push(format!("the app role {app} has BYPASSRLS; it must be NOBYPASSRLS"));
    }
    if !shape.platform_exists {
        problems.push(format!("the role {PLATFORM_ROLE} does not exist"));
    } else {
        if !shape.platform_bypassrls {
            problems.push(format!("the role {PLATFORM_ROLE} is not BYPASSRLS"));
        }
        if shape.platform_login {
            problems.push(format!("the role {PLATFORM_ROLE} can log in; it must be NOLOGIN"));
        }
        if !shape.member && !shape.superuser {
            problems.push(format!(
                "the app role {app} is not a member of {PLATFORM_ROLE} (GRANT {PLATFORM_ROLE} TO {app})"
            ));
        }
        if shape.inherits && !shape.superuser {
            problems.push(format!(
                "the app role {app} inherits {PLATFORM_ROLE}'s privileges; it must be NOINHERIT"
            ));
        }
    }
    if shape.database_owner != PLATFORM_ROLE {
        problems.push(format!(
            "the database {} is owned by {}; it must be owned by {PLATFORM_ROLE}",
            shape.database, shape.database_owner
        ));
    }
    if let Some(problem) = collation_problem(&shape.database, &shape.collate, &shape.ctype) {
        problems.push(problem);
    }
    problems.extend(root_role_problems(conn, app).await?);
    // Kn-dev spec p10/17 R22: an unsafe analytics role never fails the platform, only analytics
    // (core refuses to publish and answers ANALYTICS_ROLE_UNSAFE); the finding is logged here.
    if let Some(unsafe_role) =
        crate::analytics::analytics_role_problems(conn, crate::analytics::ANALYTICS_READER_ROLE, app)
            .await?
            .filter(|p| !p.is_empty())
    {
        for problem in unsafe_role {
            tracing::warn!(role = crate::analytics::ANALYTICS_READER_ROLE, %problem, "ANALYTICS_ROLE_UNSAFE");
        }
    }
    problems.extend(extension_problems(conn, false).await?);
    if shape.public_owner != PLATFORM_ROLE && shape.public_owner != "pg_database_owner" {
        problems.push(format!(
            "the schema public is owned by {}; it must be owned by {PLATFORM_ROLE} (pg_database_owner)",
            shape.public_owner
        ));
    }
    Ok(problems)
}

/// The extensions the platform needs (kn-dev spec p2/48 R8): `btree_gist`, for a range key's
/// exclusion constraint (equality on key columns inside a gist index).
const REQUIRED_EXTENSIONS: [&str; 1] = ["btree_gist"];

/// What is missing of [`REQUIRED_EXTENSIONS`]. With `installed` false (`migrate`, before its
/// migrations, one of which creates the extension) it must be installable on this server; with
/// `installed` true (`serve`) it must be created in this database.
pub(crate) async fn extension_problems(conn: &mut PgConnection, installed: bool) -> Result<Vec<String>, sqlx::Error> {
    let mut problems = Vec::new();
    for extension in REQUIRED_EXTENSIONS {
        let (available, created): (bool, bool) = sqlx::query_as(
            "SELECT EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = $1), \
                    EXISTS (SELECT 1 FROM pg_extension WHERE extname = $1)",
        )
        .bind(extension)
        .fetch_one(&mut *conn)
        .await?;
        if installed && !created {
            problems.push(format!(
                "the extension {extension} is not created in this database; run the migrate job (or CREATE EXTENSION {extension})"
            ));
        } else if !installed && !available && !created {
            problems.push(format!(
                "the extension {extension} is not installed on this PostgreSQL server (the contrib package); range keys need it"
            ));
        }
    }
    Ok(problems)
}

/// What is wrong with the root role `kn_org_root` (kn-dev spec p9/03 R5): it must exist,
/// `NOLOGIN NOSUPERUSER NOBYPASSRLS`, the app role must be able to `SET ROLE` to it, and it must
/// not be a member of the app role (the reach policies are `TO` the app role, spike 00 C10).
async fn root_role_problems(conn: &mut PgConnection, app: &str) -> Result<Vec<String>, sqlx::Error> {
    let mut problems = root_role_shape_problems(conn, app, crate::policy::ROOT_ROLE).await?;
    problems.extend(tree_policy_role_problems(conn).await?);
    Ok(problems)
}

/// [`root_role_problems`]' checks of the role itself, on the role `root` (always
/// [`crate::policy::ROOT_ROLE`] outside tests: a cluster role, which a test must not alter). The
/// root role holds no other role's privileges: a member of the app role would fall under the
/// reach policies, a member of `kn_platform` would inherit its ownership.
pub(crate) async fn root_role_shape_problems(
    conn: &mut PgConnection,
    app: &str,
    root: &str,
) -> Result<Vec<String>, sqlx::Error> {
    type Shape = (bool, bool, bool, bool, bool, bool, bool, bool, Vec<String>);
    let shape: Option<Shape> = sqlx::query_as(
        "SELECT o.rolcanlogin, o.rolsuper, o.rolbypassrls, o.rolinherit, o.rolcreaterole, o.rolcreatedb, \
                pg_has_role(a.oid, o.oid, 'MEMBER'), pg_has_role(o.oid, a.oid, 'MEMBER'), \
                ARRAY(SELECT m.roleid::regrole::text FROM pg_auth_members m \
                      WHERE m.member = o.oid AND m.roleid <> a.oid ORDER BY 1) \
         FROM pg_roles o, pg_roles a WHERE o.rolname = $1 AND a.rolname = session_user",
    )
    .bind(root)
    .fetch_optional(&mut *conn)
    .await?;
    let mut problems = Vec::new();
    let Some((login, superuser, bypassrls, inherit, create_role, create_db, app_member, root_member, other_roles)) =
        shape
    else {
        problems.push(format!(
            "the role {root} does not exist (CREATE ROLE {root} NOLOGIN NOSUPERUSER NOBYPASSRLS NOINHERIT NOCREATEROLE NOCREATEDB; GRANT {root} TO {app})"
        ));
        return Ok(problems);
    };
    if login {
        problems.push(format!("the role {root} can log in; it must be NOLOGIN"));
    }
    if superuser {
        problems.push(format!(
            "the role {root} is a superuser; row-level security does not apply to it"
        ));
    }
    if bypassrls {
        problems.push(format!("the role {root} has BYPASSRLS; it must be NOBYPASSRLS"));
    }
    // Kn-dev spec p9/03 R5: no other attribute. A NOLOGIN role's INHERIT, CREATEROLE and
    // CREATEDB reach nothing while it is a member of no role, but the contract is the shape.
    for (set, attribute) in [
        (inherit, "INHERIT"),
        (create_role, "CREATEROLE"),
        (create_db, "CREATEDB"),
    ] {
        if set {
            problems.push(format!("the role {root} has {attribute}; it must be NO{attribute}"));
        }
    }
    if !app_member {
        problems.push(format!(
            "the app role {app} is not a member of {root} (GRANT {root} TO {app})"
        ));
    }
    if root_member {
        problems.push(format!(
            "the role {root} is a member of the app role {app}; the reach policies would apply to it"
        ));
    }
    for other in other_roles {
        problems.push(format!(
            "the role {root} is a member of {other}; it must hold only the app role's grants (REVOKE {other} FROM {root})"
        ));
    }
    Ok(problems)
}

/// Kn-dev spec p9/03 R5, R6: where `root`'s privileges differ from the app role's, one entry
/// each. `serve`'s schema check refuses a database with any: `migrate` mirrors them
/// ([`mirror_app_grants`]), so a difference is a grant or revoke made since. Not part of
/// `migrate`'s own role contract, which runs before the migrations and the mirroring.
pub(crate) async fn root_grant_problems(
    conn: &mut PgConnection,
    app: &str,
    root: &str,
) -> Result<Vec<String>, sqlx::Error> {
    Ok(grant_differences(conn, app, root)
        .await?
        .into_iter()
        .map(|d| {
            let (held, lacking) = if d.grant { (app, root) } else { (root, app) };
            format!(
                "the role {held} holds {} that {lacking} does not; {root} must hold exactly the app role's privileges (spec p9/03 R6)",
                d.what
            )
        })
        .collect())
}

/// One privilege the app role and the root role hold differently: [`GrantDifference::statement`]
/// mirrors it.
struct GrantDifference {
    /// The app role holds it and the root role does not; else the other way round.
    grant: bool,
    /// The privilege, for a message: `SELECT on TABLE public.item`, or a default privilege.
    what: String,
    /// The `GRANT` or `REVOKE` that gives the root role what the app role holds.
    statement: String,
}

/// Every (object, privilege) on which the app role and `root` differ, on every schema, table,
/// sequence and function outside the system schemas, and every default privilege `kn_platform`
/// grants. Rendered by the database with `format('%I')`, from catalog names.
async fn grant_differences(
    conn: &mut PgConnection,
    app_role: &str,
    root: &str,
) -> Result<Vec<GrantDifference>, sqlx::Error> {
    // Kinds: r = table (and view), S = sequence, n = schema, f = function.
    let objects: Vec<(bool, String, String, String)> = sqlx::query_as(
        "WITH objects AS ( \
             SELECT 'TABLE' AS kind, format('%I.%I', n.nspname, c.relname) AS name, c.relacl AS acl \
               FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
              WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') AND n.nspname <> 'information_schema' \
                AND n.nspname NOT LIKE 'pg\\_%' \
             UNION ALL \
             SELECT 'SEQUENCE', format('%I.%I', n.nspname, c.relname), c.relacl \
               FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
              WHERE c.relkind = 'S' AND n.nspname <> 'information_schema' AND n.nspname NOT LIKE 'pg\\_%' \
             UNION ALL \
             SELECT 'SCHEMA', format('%I', n.nspname), n.nspacl FROM pg_namespace n \
              WHERE n.nspname <> 'information_schema' AND n.nspname NOT LIKE 'pg\\_%' \
             UNION ALL \
             SELECT 'FUNCTION', format('%I.%I(%s)', n.nspname, p.proname, pg_get_function_identity_arguments(p.oid)), p.proacl \
               FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace \
              WHERE n.nspname <> 'information_schema' AND n.nspname NOT LIKE 'pg\\_%' \
         ), held AS ( \
             SELECT o.kind, o.name, a.privilege_type AS privilege, pg_get_userbyid(a.grantee)::text AS grantee \
               FROM objects o, aclexplode(o.acl) a \
              WHERE o.acl IS NOT NULL AND pg_get_userbyid(a.grantee) IN ($1, $2) \
         ), app AS (SELECT kind, name, privilege FROM held WHERE grantee = $1), \
            root AS (SELECT kind, name, privilege FROM held WHERE grantee = $2) \
         SELECT true, privilege, kind, name FROM (SELECT * FROM app EXCEPT SELECT * FROM root) g \
         UNION ALL \
         SELECT false, privilege, kind, name FROM (SELECT * FROM root EXCEPT SELECT * FROM app) r \
         ORDER BY 4, 3, 2, 1",
    )
    .bind(app_role)
    .bind(root)
    .fetch_all(&mut *conn)
    .await?;
    let role = quote_identifier(root);
    let mut differences: Vec<GrantDifference> = objects
        .into_iter()
        .map(|(grant, privilege, kind, name)| GrantDifference {
            grant,
            what: format!("{privilege} on {kind} {name}"),
            statement: if grant {
                format!("GRANT {privilege} ON {kind} {name} TO {role}")
            } else {
                format!("REVOKE {privilege} ON {kind} {name} FROM {role}")
            },
        })
        .collect();
    // Column-level privileges (`GRANT UPDATE (col) ON t`) live in `pg_attribute.attacl`, which the
    // table ACLs above do not show: mirror them too, so a column-granted write (kn-core's audit
    // tables, spec p10/19 R28) reaches the root role exactly as it is, no wider and no narrower.
    let columns: Vec<(bool, String, String, String)> = sqlx::query_as(
        "WITH held AS ( \
             SELECT format('%I.%I', n.nspname, c.relname) AS name, a.attname AS col, x.privilege_type AS privilege, \
                    pg_get_userbyid(x.grantee)::text AS grantee \
               FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid \
               JOIN pg_namespace n ON n.oid = c.relnamespace, aclexplode(a.attacl) x \
              WHERE a.attacl IS NOT NULL AND NOT a.attisdropped AND c.relkind IN ('r', 'p') \
                AND n.nspname <> 'information_schema' AND n.nspname NOT LIKE 'pg\\_%' \
                AND pg_get_userbyid(x.grantee) IN ($1, $2) \
         ), app AS (SELECT name, col, privilege FROM held WHERE grantee = $1), \
            root AS (SELECT name, col, privilege FROM held WHERE grantee = $2) \
         SELECT true, privilege, col::text, name FROM (SELECT * FROM app EXCEPT SELECT * FROM root) g \
         UNION ALL \
         SELECT false, privilege, col::text, name FROM (SELECT * FROM root EXCEPT SELECT * FROM app) r \
         ORDER BY 4, 3, 2, 1",
    )
    .bind(app_role)
    .bind(root)
    .fetch_all(&mut *conn)
    .await?;
    differences.extend(columns.into_iter().map(|(grant, privilege, col, name)| {
        let column = quote_identifier(&col);
        GrantDifference {
            grant,
            what: format!("{privilege} ({col}) on TABLE {name}"),
            statement: if grant {
                format!("GRANT {privilege} ({column}) ON TABLE {name} TO {role}")
            } else {
                format!("REVOKE {privilege} ({column}) ON TABLE {name} FROM {role}")
            },
        }
    }));
    // Default privileges kn_platform grants, per object type.
    let defaults: Vec<(bool, String, String, String)> = sqlx::query_as(
        "WITH d AS ( \
             SELECT CASE d.defaclobjtype WHEN 'r' THEN 'TABLES' WHEN 'S' THEN 'SEQUENCES' \
                    WHEN 'f' THEN 'FUNCTIONS' WHEN 'n' THEN 'SCHEMAS' WHEN 'T' THEN 'TYPES' END AS kind, \
                    d.defaclnamespace AS ns, a.privilege_type AS privilege, \
                    pg_get_userbyid(a.grantee)::text AS grantee \
               FROM pg_default_acl d, aclexplode(d.defaclacl) a \
              WHERE d.defaclrole = (SELECT oid FROM pg_roles WHERE rolname = $3) \
                AND pg_get_userbyid(a.grantee) IN ($1, $2) \
         ), app AS (SELECT kind, ns, privilege FROM d WHERE grantee = $1), \
            root AS (SELECT kind, ns, privilege FROM d WHERE grantee = $2) \
         SELECT g.adds, g.privilege, g.kind, \
                CASE WHEN g.ns = 0 THEN '' ELSE format('IN SCHEMA %I', g.ns::regnamespace::text) END \
           FROM (SELECT true AS adds, * FROM (SELECT * FROM app EXCEPT SELECT * FROM root) a \
                 UNION ALL SELECT false, * FROM (SELECT * FROM root EXCEPT SELECT * FROM app) r) g \
          ORDER BY 4, 3, 2, 1",
    )
    .bind(app_role)
    .bind(root)
    .bind(PLATFORM_ROLE)
    .fetch_all(&mut *conn)
    .await?;
    differences.extend(defaults.into_iter().map(|(grant, privilege, kind, schema)| {
        let schema_clause = if schema.is_empty() { String::new() } else { format!(" {schema}") };
        GrantDifference {
            grant,
            what: format!("the default privilege {privilege} on {kind}{schema_clause} of {PLATFORM_ROLE}"),
            statement: if grant {
                format!("ALTER DEFAULT PRIVILEGES FOR ROLE {PLATFORM_ROLE}{schema_clause} GRANT {privilege} ON {kind} TO {role}")
            } else {
                format!("ALTER DEFAULT PRIVILEGES FOR ROLE {PLATFORM_ROLE}{schema_clause} REVOKE {privilege} ON {kind} FROM {role}")
            },
        }
    }));
    Ok(differences)
}

/// Kn-dev spec p9/03 R12a: every tree policy names exactly this session's app role (the
/// `TO SESSION_USER` ones) or `kn_org_root`. A changed `DATABASE_URL` login would otherwise run
/// with no reach policy at all.
pub(crate) async fn tree_policy_role_problems(conn: &mut PgConnection) -> Result<Vec<String>, sqlx::Error> {
    // Kn-dev spec p9/05 R26: the `root-write` policies name the app role too.
    let names: Vec<String> = crate::policy::TREE_POLICY_NAMES
        .iter()
        .chain(crate::policy::ROOT_WRITE_POLICY_NAMES.iter())
        .map(|n| (*n).to_owned())
        .collect();
    let root_names: Vec<String> = crate::policy::TREE_POLICY_NAMES
        .iter()
        .filter(|n| n.starts_with("org_node_root_"))
        .map(|n| (*n).to_owned())
        .collect();
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT n.nspname::text, c.relname::text, p.polname::text FROM pg_policy p \
         JOIN pg_class c ON c.oid = p.polrelid JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE p.polname = ANY($1) AND n.nspname NOT LIKE 'pg\\_temp%' \
           AND p.polroles <> ARRAY[(SELECT oid FROM pg_roles WHERE rolname = \
               CASE WHEN p.polname = ANY($2) THEN $3 ELSE session_user::text END)]::oid[] \
         ORDER BY 1, 2, 3",
    )
    .bind(&names)
    .bind(&root_names)
    .bind(crate::policy::ROOT_ROLE)
    .fetch_all(&mut *conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(schema, table, policy)| {
            format!("the tree policy {policy} on {schema}.{table} is not for this session's role (spec p9/03 R12a)")
        })
        .collect())
}

/// Kn-dev spec p9/03 R6: gives `kn_org_root` exactly the app role's privileges, both ways, on
/// every schema, table, sequence and function outside the system schemas, and the same default
/// privileges `kn_platform` grants the app role. Runs as `kn_platform` (the owner) at the end of
/// every `migrate`, so a migration that grants or revokes for the app role is mirrored.
pub(crate) async fn mirror_app_grants(conn: &mut PgConnection, app_role: &str) -> Result<(), sqlx::Error> {
    for difference in grant_differences(conn, app_role, crate::policy::ROOT_ROLE).await? {
        // Rendered from catalog names (format('%I')), the constant roles and catalog privilege
        // and kind keywords.
        conn.execute(AssertSqlSafe(difference.statement)).await?;
    }
    Ok(())
}

/// The collation and ctype every kn database has (spec p1/08 X10): byte order, so text sorts and
/// compares the same on every install.
pub const COLLATION: &str = "C";

/// What is wrong with a database's collation, if anything (spec p1/08 X10).
fn collation_problem(database: &str, collate: &str, ctype: &str) -> Option<String> {
    (collate != COLLATION || ctype != COLLATION).then(|| {
        format!(
            "the database {database} has collation {collate} and ctype {ctype}; both must be {COLLATION} \
             (create it with TEMPLATE template0 LC_COLLATE 'C' LC_CTYPE 'C')"
        )
    })
}

/// `(version, description)` of every successfully applied migration in `table`; empty before
/// the first run creates it.
async fn applied(conn: &mut PgConnection, table: &str) -> Result<BTreeMap<i64, String>, sqlx::Error> {
    let exists: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind(table)
        .fetch_one(&mut *conn)
        .await?;
    if !exists {
        return Ok(BTreeMap::new());
    }
    // `table` is `_kn_migrations_<repo>`, checked by Migrations::new.
    let rows: Vec<(i64, String)> = sqlx::query_as(AssertSqlSafe(format!(
        "SELECT version, description FROM {table} WHERE success ORDER BY version"
    )))
    .fetch_all(&mut *conn)
    .await?;
    Ok(rows.into_iter().collect())
}

/// The history table is a platform table: RLS enabled and forced, no policy, so only
/// `kn_platform` reads or writes it (convention 4). sqlx creates it without; this adds it once.
/// The history is a platform table: RLS enabled and forced, and no privilege for the app role.
/// The default privileges a repo's first migration sets would otherwise grant DML on every
/// history table created after it, so the grant is revoked on every run.
async fn protect_history(conn: &mut PgConnection, table: &str, app_role: &str) -> Result<(), sqlx::Error> {
    let protected: bool =
        sqlx::query_scalar("SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid = to_regclass($1)")
            .bind(table)
            .fetch_one(&mut *conn)
            .await?;
    if !protected {
        conn.execute(AssertSqlSafe(format!(
            "ALTER TABLE {table} ENABLE ROW LEVEL SECURITY; ALTER TABLE ONLY {table} FORCE ROW LEVEL SECURITY"
        )))
        .await?;
    }
    // The table name is `_kn_migrations_` plus a validated repo name; the role is quoted.
    conn.execute(AssertSqlSafe(format!(
        "REVOKE ALL ON {table} FROM {}",
        quote_identifier(app_role)
    )))
    .await?;
    Ok(())
}

/// The schema is behind what this binary embeds, so `serve` must not become ready (C16).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("schema behind: run `{command}` ({})", self.detail())]
pub struct SchemaBehind {
    command: &'static str,
    /// Embedded versions with no successful history row.
    pub missing: Vec<i64>,
    /// Embedded versions applied with a different checksum.
    pub mismatched: Vec<i64>,
}

impl SchemaBehind {
    fn detail(&self) -> String {
        let list = |v: &[i64]| v.iter().map(|n| format!("{n:04}")).collect::<Vec<_>>().join(", ");
        match (self.missing.is_empty(), self.mismatched.is_empty()) {
            (false, true) => format!("missing {}", list(&self.missing)),
            (true, false) => format!("checksum differs for {}", list(&self.mismatched)),
            _ => format!(
                "missing {}; checksum differs for {}",
                list(&self.missing),
                list(&self.mismatched)
            ),
        }
    }
}

/// Why the schema check could not pass.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SchemaCheckError {
    /// The schema is behind.
    #[error(transparent)]
    Behind(#[from] SchemaBehind),
    /// The database's collation or ctype is not `C` (spec p1/08 X10).
    #[error("{0}")]
    Collation(String),
    /// The root role or a tree policy's role is wrong (kn-dev spec p9/03 R5, R12a).
    #[error("role contract: {}", .0.join("; "))]
    RoleContract(Vec<String>),
    /// The history could not be read.
    #[error(transparent)]
    Db(#[from] DbError),
}

/// `serve`'s startup check (C16): the database has collation and ctype `C` (spec p1/08 X10), the
/// root role, its privileges (exactly the app role's) and every tree policy's role are right
/// (kn-dev spec p9/03 R5, R6, R12a),
/// and every embedded migration of `set` is applied with a matching checksum. Versions this binary does not know are fine: a newer release migrated (R19).
/// `command` is the migrate command the error tells an operator to run.
pub async fn check_schema(db: &Db, set: &Migrations, command: &'static str) -> Result<(), SchemaCheckError> {
    let table = set.history_table();
    let mut tx = db.begin_platform("schema check").await?;
    let exists: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind(&table)
        .fetch_one(tx.raw())
        .await
        .map_err(DbError::from)?;
    let (database, collate, ctype): (String, String, String) = sqlx::query_as(
        "SELECT datname::text, datcollate::text, datctype::text FROM pg_database \
         WHERE datname = current_database()",
    )
    .fetch_one(tx.raw())
    .await
    .map_err(DbError::from)?;
    if let Some(problem) = collation_problem(&database, &collate, &ctype) {
        tx.commit().await?;
        return Err(SchemaCheckError::Collation(problem));
    }
    let app: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(tx.raw())
        .await
        .map_err(DbError::from)?;
    let mut roles = root_role_problems(tx.raw(), &app).await.map_err(DbError::from)?;
    roles.extend(
        root_grant_problems(tx.raw(), &app, crate::policy::ROOT_ROLE)
            .await
            .map_err(DbError::from)?,
    );
    roles.extend(extension_problems(tx.raw(), true).await.map_err(DbError::from)?);
    if !roles.is_empty() {
        tx.commit().await?;
        return Err(SchemaCheckError::RoleContract(roles));
    }
    let applied: BTreeMap<i64, Vec<u8>> = if exists {
        // `table` is `_kn_migrations_<repo>`, checked by Migrations::new.
        sqlx::query_as::<_, (i64, Vec<u8>)>(AssertSqlSafe(format!(
            "SELECT version, checksum FROM {table} WHERE success"
        )))
        .fetch_all(tx.raw())
        .await
        .map_err(DbError::from)?
        .into_iter()
        .collect()
    } else {
        BTreeMap::new()
    };
    tx.commit().await?;

    let mut behind = SchemaBehind {
        command,
        missing: Vec::new(),
        mismatched: Vec::new(),
    };
    for migration in set.migrator.iter().filter(|m| !m.migration_type.is_down_migration()) {
        match applied.get(&migration.version) {
            None => behind.missing.push(migration.version),
            Some(checksum) if checksum.as_slice() != migration.checksum.as_ref() => {
                behind.mismatched.push(migration.version);
            }
            Some(_) => {}
        }
    }
    if behind.missing.is_empty() && behind.mismatched.is_empty() {
        Ok(())
    } else {
        Err(behind.into())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

    use super::*;
    use crate::testing::TestDatabase;

    #[test]
    fn failures_collect_then_fail() {
        let mut failures = Failures::new();
        assert_eq!(failures.clone().into_result(), Ok(()));
        failures.push("tenant a: package missing");
        failures.push("tenant b: package missing");
        let error = MigrateError::Step {
            step: "install packages",
            failures: failures.into_result().unwrap_err(),
        };
        assert_eq!(
            error.lines(),
            [
                "step install packages: tenant a: package missing",
                "step install packages: tenant b: package missing"
            ]
        );
    }

    #[test]
    fn schema_behind_names_the_command_and_versions() {
        let behind = SchemaBehind {
            command: "kn-core migrate",
            missing: vec![2, 3],
            mismatched: vec![],
        };
        assert_eq!(
            behind.to_string(),
            "schema behind: run `kn-core migrate` (missing 0002, 0003)"
        );
    }

    #[test]
    #[should_panic(expected = "invalid migrations repo name")]
    fn repo_names_are_checked() {
        let _ = Migrations::new("Core-1", Migrator::DEFAULT);
    }

    // Kn-dev spec p9/03 R5, R6, R12a: the root role's contract. `kn_org_root` is a cluster role
    // every test database's app role is granted, so a test never alters it: the shape cases run
    // on a role of their own, and the grant and policy cases change only this database's ACLs,
    // policies and its own app role's memberships.

    /// Runs `sql` as the database's superuser.
    async fn admin(tdb: &TestDatabase, sql: &str) {
        let mut admin = tdb.admin().await;
        admin.execute(AssertSqlSafe(sql.to_owned())).await.unwrap();
        admin.close().await.unwrap();
    }

    /// This database's own stand-in for `kn_org_root`, shaped as provisioning shapes it and
    /// granted to the app role.
    async fn own_root(tdb: &TestDatabase) -> String {
        // Within 63 bytes, as `testing`'s role names are.
        let role = format!("{}_root", tdb.name().chars().take(40).collect::<String>());
        let quoted = quote_identifier(&role);
        admin(
            tdb,
            &format!(
                "DROP ROLE IF EXISTS {quoted}; \
                 CREATE ROLE {quoted} NOLOGIN NOSUPERUSER NOBYPASSRLS NOINHERIT NOCREATEROLE NOCREATEDB; \
                 GRANT {quoted} TO {}",
                quote_identifier(tdb.app_role())
            ),
        )
        .await;
        role
    }

    async fn shape(tdb: &TestDatabase, root: &str) -> Vec<String> {
        let mut conn = tdb.app_connection().await;
        let problems = root_role_shape_problems(&mut conn, tdb.app_role(), root).await.unwrap();
        conn.close().await.unwrap();
        problems
    }

    /// `migrate`'s role contract, as the app role.
    async fn contract(tdb: &TestDatabase) -> Vec<String> {
        let mut conn = tdb.app_connection().await;
        let problems = role_contract_problems(&mut conn).await.unwrap();
        conn.close().await.unwrap();
        problems
    }

    /// `serve`'s schema check on a database with no migration of its own.
    async fn serve(tdb: &TestDatabase) -> Result<(), SchemaCheckError> {
        let db = tdb.db();
        let result = check_schema(&db, &Migrations::new("test", Migrator::DEFAULT), "kn-test migrate").await;
        db.close().await;
        result
    }

    #[track_caller]
    fn refused(result: Result<(), SchemaCheckError>, expected: &str) {
        match result {
            Err(SchemaCheckError::RoleContract(problems)) => {
                assert!(
                    problems.iter().any(|p| p.contains(expected)),
                    "{expected:?} in {problems:?}"
                );
            }
            other => panic!("expected a role contract refusal naming {expected:?}: {other:?}"),
        }
    }

    /// A table, created as `migrate` creates one: the app role's grants by the default
    /// privileges, mirrored to the root role.
    async fn widget(tdb: &TestDatabase) {
        tdb.run_as_platform(
            "DO $$ BEGIN \
                 EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE kn_platform GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %I', session_user); \
             END $$; \
             CREATE TABLE widget (id uuid PRIMARY KEY, created_at timestamptz NOT NULL DEFAULT now())",
        )
        .await;
    }

    #[sqlx::test(migrations = false)]
    async fn role_contract_refuses_a_root_role_with_bypassrls(pool: PgPoolOptions, connect: PgConnectOptions) {
        let tdb = TestDatabase::provision(pool, connect).await;
        assert_eq!(
            contract(&tdb).await,
            Vec::<String>::new(),
            "the provisioned shape passes"
        );
        let root = own_root(&tdb).await;
        assert_eq!(shape(&tdb, &root).await, Vec::<String>::new());
        admin(&tdb, &format!("ALTER ROLE {} BYPASSRLS", quote_identifier(&root))).await;
        let problems = shape(&tdb, &root).await;
        assert_eq!(
            problems,
            [format!("the role {root} has BYPASSRLS; it must be NOBYPASSRLS")]
        );
        admin(
            &tdb,
            &format!("ALTER ROLE {} NOBYPASSRLS LOGIN", quote_identifier(&root)),
        )
        .await;
        let problems = shape(&tdb, &root).await;
        assert_eq!(problems, [format!("the role {root} can log in; it must be NOLOGIN")]);
        // R5: no other attribute.
        admin(
            &tdb,
            &format!(
                "ALTER ROLE {} NOLOGIN INHERIT CREATEROLE CREATEDB",
                quote_identifier(&root)
            ),
        )
        .await;
        let problems = shape(&tdb, &root).await;
        assert_eq!(
            problems,
            ["INHERIT", "CREATEROLE", "CREATEDB"].map(|a| format!("the role {root} has {a}; it must be NO{a}"))
        );
        admin(&tdb, &format!("DROP ROLE {}", quote_identifier(&root))).await;
        let problems = shape(&tdb, &root).await;
        assert!(problems[0].contains("does not exist"), "{problems:?}");
    }

    /// The shape case for a role that is not there; the cluster's `kn_org_root` is never dropped.
    #[sqlx::test(migrations = false)]
    async fn role_contract_refuses_a_missing_root_role(pool: PgPoolOptions, connect: PgConnectOptions) {
        let tdb = TestDatabase::provision(pool, connect).await;
        let root = own_root(&tdb).await;
        admin(&tdb, &format!("DROP ROLE {}", quote_identifier(&root))).await;
        let app = tdb.app_role();
        assert_eq!(
            shape(&tdb, &root).await,
            [format!(
                "the role {root} does not exist (CREATE ROLE {root} NOLOGIN NOSUPERUSER NOBYPASSRLS NOINHERIT NOCREATEROLE NOCREATEDB; GRANT {root} TO {app})"
            )]
        );
    }

    #[sqlx::test(migrations = false)]
    async fn role_contract_refuses_a_root_role_that_is_a_member_of_the_app_role(
        pool: PgPoolOptions,
        connect: PgConnectOptions,
    ) {
        let tdb = TestDatabase::provision(pool, connect).await;
        let root = own_root(&tdb).await;
        let quoted = quote_identifier(&root);
        let app = tdb.app_role().to_owned();
        let app_quoted = quote_identifier(&app);
        // Postgres refuses a membership loop, so the app role cannot also take the root role.
        admin(
            &tdb,
            &format!("REVOKE {quoted} FROM {app_quoted}; GRANT {app_quoted} TO {quoted}"),
        )
        .await;
        let problems = shape(&tdb, &root).await;
        assert_eq!(
            problems,
            [
                format!("the app role {app} is not a member of {root} (GRANT {root} TO {app})"),
                format!("the role {root} is a member of the app role {app}; the reach policies would apply to it"),
            ]
        );
        // Any other role's privileges are refused too: kn_platform's would be its ownership.
        admin(
            &tdb,
            &format!(
                "REVOKE {app_quoted} FROM {quoted}; GRANT {quoted} TO {app_quoted}; GRANT {PLATFORM_ROLE} TO {quoted}"
            ),
        )
        .await;
        let problems = shape(&tdb, &root).await;
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(
            problems[0].contains(&format!("is a member of {PLATFORM_ROLE}")),
            "{problems:?}"
        );
        admin(&tdb, &format!("DROP ROLE {quoted}")).await;
    }

    /// The root role lacks what the app role holds: a privilege on an object, a default
    /// privilege, or the app role's membership in it.
    #[sqlx::test(migrations = false)]
    async fn role_contract_refuses_a_root_role_with_missing_grants(pool: PgPoolOptions, connect: PgConnectOptions) {
        let tdb = TestDatabase::provision(pool, connect).await;
        widget(&tdb).await;
        serve(&tdb).await.unwrap();
        let app = quote_identifier(tdb.app_role());
        admin(&tdb, "REVOKE SELECT ON widget FROM kn_org_root").await;
        refused(
            serve(&tdb).await,
            &format!(
                "the role {} holds SELECT on TABLE public.widget that kn_org_root does not",
                tdb.app_role()
            ),
        );
        admin(
            &tdb,
            "ALTER DEFAULT PRIVILEGES FOR ROLE kn_platform REVOKE DELETE ON TABLES FROM kn_org_root",
        )
        .await;
        refused(
            serve(&tdb).await,
            "the default privilege DELETE on TABLES of kn_platform",
        );
        // migrate mirrors them back.
        tdb.mirror_grants().await;
        serve(&tdb).await.unwrap();

        admin(&tdb, &format!("REVOKE kn_org_root FROM {app}")).await;
        refused(
            serve(&tdb).await,
            &format!("the app role {} is not a member of kn_org_root", tdb.app_role()),
        );
        assert!(
            contract(&tdb)
                .await
                .iter()
                .any(|p| p.contains("is not a member of kn_org_root")),
            "migrate refuses it too"
        );
        admin(&tdb, &format!("GRANT kn_org_root TO {app}")).await;
        serve(&tdb).await.unwrap();
    }

    /// The root role holds what the app role does not: a privilege on an object or a default
    /// privilege.
    #[sqlx::test(migrations = false)]
    async fn role_contract_refuses_a_root_role_with_extra_grants(pool: PgPoolOptions, connect: PgConnectOptions) {
        let tdb = TestDatabase::provision(pool, connect).await;
        widget(&tdb).await;
        serve(&tdb).await.unwrap();
        admin(&tdb, "GRANT TRUNCATE ON widget TO kn_org_root").await;
        refused(
            serve(&tdb).await,
            &format!(
                "the role kn_org_root holds TRUNCATE on TABLE public.widget that {} does not",
                tdb.app_role()
            ),
        );
        admin(
            &tdb,
            "REVOKE TRUNCATE ON widget FROM kn_org_root; \
             ALTER DEFAULT PRIVILEGES FOR ROLE kn_platform GRANT TRUNCATE ON TABLES TO kn_org_root",
        )
        .await;
        refused(
            serve(&tdb).await,
            "the default privilege TRUNCATE on TABLES of kn_platform",
        );
        tdb.mirror_grants().await;
        serve(&tdb).await.unwrap();
        let mut conn = tdb.app_connection().await;
        assert!(
            root_grant_problems(&mut conn, tdb.app_role(), crate::policy::ROOT_ROLE)
                .await
                .unwrap()
                .is_empty()
        );
        conn.close().await.unwrap();
    }

    /// `serve` refuses a database whose root role breaks the contract (here: the app role cannot
    /// take it), as `migrate` does. The test changes only its own app role's membership: a change
    /// to the cluster's `kn_org_root` itself would reach every test running beside it (the shape
    /// cases use a role of their own, `own_root`).
    #[sqlx::test(migrations = false)]
    async fn serve_refuses_a_bad_root_role(pool: PgPoolOptions, connect: PgConnectOptions) {
        let tdb = TestDatabase::provision(pool, connect).await;
        serve(&tdb).await.unwrap();
        let app = tdb.app_role().to_owned();
        let quoted = quote_identifier(&app);
        admin(&tdb, &format!("REVOKE kn_org_root FROM {quoted}")).await;
        refused(
            serve(&tdb).await,
            &format!("the app role {app} is not a member of kn_org_root"),
        );
        admin(&tdb, &format!("GRANT kn_org_root TO {quoted}")).await;
        serve(&tdb).await.unwrap();
    }

    /// A tree policy `TO` a role that is neither this session's app role nor `kn_org_root`, as
    /// after a `DATABASE_URL` login change. The policy is created as `ReplaceTreePolicies` creates
    /// it (`TO SESSION_USER`), then moved.
    async fn tree_policies(tdb: &TestDatabase) {
        tdb.run_as_platform(
            "CREATE TABLE tree_widget (id uuid PRIMARY KEY, org_node_id uuid NOT NULL); \
             ALTER TABLE tree_widget ENABLE ROW LEVEL SECURITY; \
             CREATE POLICY org_node_reach ON tree_widget AS RESTRICTIVE FOR ALL TO SESSION_USER USING (true); \
             CREATE POLICY org_node_root_insert ON tree_widget AS RESTRICTIVE FOR INSERT TO kn_org_root WITH CHECK (true)",
        )
        .await;
    }

    #[sqlx::test(migrations = false)]
    async fn role_contract_refuses_a_policy_for_another_role(pool: PgPoolOptions, connect: PgConnectOptions) {
        let tdb = TestDatabase::provision(pool, connect).await;
        tree_policies(&tdb).await;
        assert_eq!(contract(&tdb).await, Vec::<String>::new());
        let (other, _) = tdb.create_login_role("other").await;
        admin(
            &tdb,
            &format!(
                "ALTER POLICY org_node_reach ON tree_widget TO {}",
                quote_identifier(&other)
            ),
        )
        .await;
        assert_eq!(
            contract(&tdb).await,
            ["the tree policy org_node_reach on public.tree_widget is not for this session's role (spec p9/03 R12a)"]
        );
        // A root write check for the app role is as wrong as a reach policy for the root role.
        admin(
            &tdb,
            &format!(
                "ALTER POLICY org_node_reach ON tree_widget TO {}; \
                 ALTER POLICY org_node_root_insert ON tree_widget TO {}",
                quote_identifier(tdb.app_role()),
                quote_identifier(tdb.app_role())
            ),
        )
        .await;
        assert_eq!(
            contract(&tdb).await,
            [
                "the tree policy org_node_root_insert on public.tree_widget is not for this session's role (spec p9/03 R12a)"
            ]
        );
        let error = run(&tdb.database(), &[], &[], &DbOptions::default()).await.unwrap_err();
        assert!(matches!(error, MigrateError::RoleContract(_)), "{error:?}");
        admin(&tdb, &format!("DROP ROLE {}", quote_identifier(&other))).await;
    }

    /// Kn-dev spec p2/48 R8: `migrate` needs `btree_gist` installable, `serve` needs it created,
    /// and both name it.
    #[sqlx::test(migrations = false)]
    async fn requires_btree_gist(pool: PgPoolOptions, connect: PgConnectOptions) {
        let tdb = TestDatabase::provision(pool, connect).await;
        // Provisioned as the init script leaves a database.
        assert_eq!(contract(&tdb).await, Vec::<String>::new());
        serve(&tdb).await.unwrap();
        admin(&tdb, "DROP EXTENSION btree_gist").await;
        // Installable on the server: migrate goes on (one of its migrations creates it); serve
        // refuses a database without it.
        assert_eq!(contract(&tdb).await, Vec::<String>::new());
        refused(serve(&tdb).await, "extension btree_gist");
        admin(&tdb, "CREATE EXTENSION btree_gist").await;
        serve(&tdb).await.unwrap();
    }

    #[sqlx::test(migrations = false)]
    async fn serve_refuses_a_policy_for_another_role(pool: PgPoolOptions, connect: PgConnectOptions) {
        let tdb = TestDatabase::provision(pool, connect).await;
        tree_policies(&tdb).await;
        serve(&tdb).await.unwrap();
        let (other, _) = tdb.create_login_role("other").await;
        admin(
            &tdb,
            &format!(
                "ALTER POLICY org_node_reach ON tree_widget TO {}",
                quote_identifier(&other)
            ),
        )
        .await;
        refused(
            serve(&tdb).await,
            "the tree policy org_node_reach on public.tree_widget is not for this session's role",
        );
        admin(&tdb, "ALTER POLICY org_node_reach ON tree_widget TO PUBLIC").await;
        refused(
            serve(&tdb).await,
            "the tree policy org_node_reach on public.tree_widget",
        );
        admin(&tdb, &format!("DROP ROLE {}", quote_identifier(&other))).await;
    }
}
