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
        let after = applied(&mut conn, &table).await?;
        for (version, description) in after {
            if !before.contains_key(&version) {
                tracing::info!(repo = set.repo, version, description, "migration applied");
                report.applied.push((set.repo, version, description));
            }
        }
    }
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
    if shape.public_owner != PLATFORM_ROLE && shape.public_owner != "pg_database_owner" {
        problems.push(format!(
            "the schema public is owned by {}; it must be owned by {PLATFORM_ROLE} (pg_database_owner)",
            shape.public_owner
        ));
    }
    Ok(problems)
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
    /// The history could not be read.
    #[error(transparent)]
    Db(#[from] DbError),
}

/// `serve`'s startup check (C16): the database has collation and ctype `C` (spec p1/08 X10),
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
    use super::*;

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
}
