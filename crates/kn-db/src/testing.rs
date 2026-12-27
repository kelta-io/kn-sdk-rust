//! Test support: databases provisioned like production, the schema conventions check and the
//! RLS-off test double (spec p1/02 §6). Behind the `testing` feature; enable it in
//! `[dev-dependencies]` only.
//!
//! A `#[sqlx::test(migrations = false)]` function that takes `(PgPoolOptions, PgConnectOptions)`
//! gets a fresh database as the `DATABASE_URL` superuser. [`TestDatabase::provision`] gives it
//! the rest of the role contract (owner `kn_platform`, its own NOINHERIT app role), so every
//! statement under test runs as an app role, as in production. Start the cluster with kn-dev's
//! `eval "$(scripts/test-db.sh up)"`; CI's `postgres: true` does the same.
//!
//! A suite that migrates in every test uses [`TestDatabase::provision_from_template`] instead:
//! one migrated template per server, copied for each test.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use kn_config::{Database, DatabaseBootstrap};
use sha2::{Digest as _, Sha256};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, Connection as _, Executor as _, PgConnection, Row as _};

use crate::ddl::{policy_expression, tenant_check_expression};
use crate::error::Result;
use crate::migrate::Migrations;
use crate::options::DbOptions;
use crate::tenant::{TenantId, TenantScope, check_identifier, quote_identifier};
use crate::tx::{Db, PLATFORM_ROLE, PlatformTx, TenantTx};

/// A `sqlx::test` database with the role contract.
#[derive(Debug, Clone)]
pub struct TestDatabase {
    name: String,
    admin: PgConnectOptions,
    app_role: String,
    app_password: String,
}

/// Panics with a pointer to the harness: these are test helpers, a failure is a broken setup.
#[track_caller]
fn setup<T, E: fmt::Display>(result: std::result::Result<T, E>, what: &str) -> T {
    match result {
        Ok(value) => value,
        Err(e) => panic!("test database setup: {what}: {e}"),
    }
}

impl TestDatabase {
    /// Provisions the database `sqlx::test` created: `kn_platform` becomes its owner, and a new
    /// LOGIN NOINHERIT app role, member of `kn_platform`, is created for it.
    ///
    /// # Panics
    ///
    /// When `DATABASE_URL` is not a superuser or the cluster has no `kn_platform`.
    pub async fn provision(_pool: PgPoolOptions, connect: PgConnectOptions) -> Self {
        let name = database_name(&connect);
        let mut admin = setup(PgConnection::connect_with(&connect).await, "connect as DATABASE_URL");
        require_contract_cluster(&mut admin).await;
        require_c_collation(&mut admin, &name).await;
        let app_role = role_name(&name, "app");
        let app_password = uuid::Uuid::new_v4().simple().to_string();
        create_app_role(&mut admin, &name, &app_role, &app_password).await;
        setup(admin.close().await, "close");
        create_extensions(&connect).await;
        Self {
            name,
            admin: connect,
            app_role,
            app_password,
        }
    }

    /// [`TestDatabase::provision`] for a database that starts migrated: the first caller on a
    /// Postgres server runs `build` once on a *template* database, and every caller then gets
    /// the `sqlx::test` database as a `CREATE DATABASE … TEMPLATE` copy of it, a file copy that
    /// takes milliseconds where a migration takes seconds.
    ///
    /// `fingerprint` names the template: it must change whenever what `build` produces would
    /// (hash the migrations and the version of the steps with [`migrations_fingerprint`]). A
    /// template with that fingerprint is never rebuilt, so a stale one outlives the change that
    /// should have replaced it; [`TestDatabase::drop_templates`] clears them.
    ///
    /// `build` gets a database provisioned like [`TestDatabase::provision`]'s and migrates it
    /// (`kn_db::migrate::run(&tdb.database(), …)`, or `run_as_platform`). It runs under a
    /// server-wide advisory lock, so test binaries that start together build one template and
    /// the others wait; a build that panics or dies leaves no template behind. Close the pools
    /// it opens: a copy needs a template nobody is connected to (stray sessions are ended).
    ///
    /// Every database copied from one template shares its app role (`app_role()` is the same
    /// for all of them), because migrations grant privileges to `session_user` by name (kn-core
    /// `0001`'s default privileges). A test must not alter or drop that role. Its password is
    /// derived from the template's name: the test cluster is not a secret store.
    ///
    /// ```ignore
    /// #[sqlx::test(migrations = false)]
    /// async fn a_test(pool: PgPoolOptions, connect: PgConnectOptions) {
    ///     let tdb = TestDatabase::provision_from_template(pool, connect, &FINGERPRINT, async |tdb| {
    ///         kn_db::migrate::run(&tdb.database(), &sets, &steps, &DbOptions::default())
    ///             .await
    ///             .unwrap();
    ///     })
    ///     .await;
    /// }
    /// ```
    ///
    /// # Panics
    ///
    /// As [`TestDatabase::provision`], when `build` panics, or when `DATABASE_URL` is not set.
    pub async fn provision_from_template<B>(
        _pool: PgPoolOptions,
        connect: PgConnectOptions,
        fingerprint: &str,
        build: B,
    ) -> Self
    where
        B: AsyncFnOnce(&TestDatabase),
    {
        let name = database_name(&connect);
        let template = template_name(fingerprint);
        let app_role = format!("{template}_app");
        let app_password = template_password(&template);

        // Advisory locks are per database, so the lock lives on the `DATABASE_URL` database
        // every test binary of the server shares, not on the `sqlx::test` one.
        let master_url = setup(std::env::var("DATABASE_URL"), "DATABASE_URL");
        let master = setup(master_url.parse::<PgConnectOptions>(), "DATABASE_URL");
        let mut admin = setup(PgConnection::connect_with(&master).await, "connect as DATABASE_URL");
        require_contract_cluster(&mut admin).await;
        let (class, key) = template_lock(&template);
        setup(
            sqlx::query("SELECT pg_advisory_lock($1, $2)")
                .bind(class)
                .bind(key)
                .execute(&mut admin)
                .await,
            "take the template lock",
        );
        let built: bool = setup(
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)")
                .bind(&template)
                .fetch_one(&mut admin)
                .await,
            "look for the template",
        );
        if !built {
            let building = format!("{template}_b");
            let drop_stale = format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", quote_identifier(&building));
            setup(
                admin.execute(AssertSqlSafe(drop_stale)).await,
                "drop an unfinished template",
            );
            let create = format!("CREATE DATABASE {}", quote_identifier(&building));
            setup(admin.execute(AssertSqlSafe(create)).await, "create the template");
            require_c_collation(&mut admin, &building).await;
            create_app_role(&mut admin, &building, &app_role, &app_password).await;
            create_extensions(&connect.clone().database(&building)).await;
            let tdb = Self {
                admin: connect.clone().database(&building),
                name: building.clone(),
                app_role: app_role.clone(),
                app_password: app_password.clone(),
            };
            build(&tdb).await;
            tdb.disconnect_others().await;
            let publish = format!(
                "ALTER DATABASE {} RENAME TO {}",
                quote_identifier(&building),
                quote_identifier(&template)
            );
            setup(admin.execute(AssertSqlSafe(publish)).await, "publish the template");
        }
        // The lock ends with the session. Copies need none: they only read the template.
        setup(admin.close().await, "close");

        let mut admin = setup(PgConnection::connect_with(&master).await, "connect as DATABASE_URL");
        // One statement per message: both refuse to run in the transaction a batch makes.
        let (db, template) = (quote_identifier(&name), quote_identifier(&template));
        let drop = format!("DROP DATABASE IF EXISTS {db} WITH (FORCE)");
        setup(admin.execute(AssertSqlSafe(drop)).await, "drop the empty test database");
        let copy = format!("CREATE DATABASE {db} TEMPLATE {template} OWNER {PLATFORM_ROLE}");
        setup(admin.execute(AssertSqlSafe(copy)).await, "copy the template");
        setup(admin.close().await, "close");
        Self {
            name,
            admin: connect,
            app_role,
            app_password,
        }
    }

    /// Drops every template [`TestDatabase::provision_from_template`] built on the server
    /// `connect` names (and keeps the app roles, which other databases may still use), e.g. after
    /// a change its fingerprint did not cover.
    pub async fn drop_templates(connect: &PgConnectOptions) {
        let mut admin = setup(PgConnection::connect_with(connect).await, "connect as DATABASE_URL");
        let names: Vec<String> = setup(
            sqlx::query_scalar("SELECT datname::text FROM pg_database WHERE datname LIKE 'kn\\_tpl\\_%'")
                .fetch_all(&mut admin)
                .await,
            "list the templates",
        );
        for name in names {
            let sql = format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", quote_identifier(&name));
            setup(admin.execute(AssertSqlSafe(sql)).await, "drop a template");
        }
        setup(admin.close().await, "close");
    }

    /// The database's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The app role every statement under test runs as.
    pub fn app_role(&self) -> &str {
        &self.app_role
    }

    /// `DATABASE_*` values for the app role, connecting directly.
    pub fn database(&self) -> Database {
        self.database_as(&self.app_role, &self.app_password)
    }

    /// `DATABASE_*` values for the app role through PgBouncer in transaction mode
    /// (`PGBOUNCER_URL`, host and port).
    ///
    /// # Panics
    ///
    /// When `PGBOUNCER_URL` is not set.
    pub fn database_via_pgbouncer(&self) -> Database {
        let pgbouncer = setup(
            std::env::var("PGBOUNCER_URL"),
            "PGBOUNCER_URL (kn-dev scripts/test-db.sh exports it)",
        );
        let url = format!("{}/{}", pgbouncer.trim_end_matches('/'), self.name).replacen(
            "://",
            &format!("://{}:{}@", self.app_role, self.app_password),
            1,
        );
        database_from_url(&url)
    }

    /// `DATABASE_*` values for another role of this cluster.
    pub fn database_as(&self, role: &str, password: &str) -> Database {
        let host = self.admin.get_host();
        let url = format!(
            "postgres://{role}:{password}@{host}:{port}/{db}",
            port = self.admin.get_port(),
            db = self.name
        );
        database_from_url(&url)
    }

    /// `DATABASE_*` values for the app role on another database `name` of this cluster (a
    /// database a test creates with [`TestDatabase::admin`]).
    pub fn database_named(&self, name: &str) -> Database {
        let host = self.admin.get_host();
        let url = format!(
            "postgres://{role}:{password}@{host}:{port}/{name}",
            role = self.app_role,
            password = self.app_password,
            port = self.admin.get_port(),
        );
        database_from_url(&url)
    }

    /// `DATABASE_*` values for the app role through `host:port` (a test proxy in front of
    /// [`TestDatabase::server`]), without TLS.
    pub fn database_via(&self, host: &str, port: u16) -> Database {
        let url = format!(
            "postgres://{role}:{password}@{host}:{port}/{db}?sslmode=disable",
            role = self.app_role,
            password = self.app_password,
            db = self.name
        );
        database_from_url(&url)
    }

    /// `DATABASE_*` values for the `DATABASE_URL` superuser on this database: the wrong shape
    /// for an app role, for tests of the role-contract check.
    pub fn superuser_database(&self) -> Database {
        let master = setup(std::env::var("DATABASE_URL"), "DATABASE_URL");
        let base = master.split('?').next().unwrap_or_default();
        let (server, _) = setup(base.rsplit_once('/').ok_or("no database"), "DATABASE_URL");
        database_from_url(&format!("{server}/{}", self.name))
    }

    /// The server's host and port, as `DATABASE_URL` names them.
    pub fn server(&self) -> (String, u16) {
        (self.admin.get_host().to_owned(), self.admin.get_port())
    }

    /// A pool for the app role, connecting directly, with no idle floor.
    pub fn db(&self) -> Db {
        self.db_for(&self.database())
    }

    /// A pool for the given database values, with no idle floor.
    pub fn db_for(&self, database: &Database) -> Db {
        let options = DbOptions {
            min_idle: 0,
            ..DbOptions::default()
        };
        setup(Db::connect(database, options), "Db::connect")
    }

    /// A superuser connection to this database, for setup and inspection.
    pub async fn admin(&self) -> PgConnection {
        setup(
            PgConnection::connect_with(&self.admin).await,
            "connect as the superuser",
        )
    }

    /// Ends every other session on this database. PgBouncer keeps its server connections open
    /// after a test; call this at the end of one that used [`TestDatabase::database_via_pgbouncer`]
    /// so the next run of the test can drop and recreate the database.
    pub async fn disconnect_others(&self) {
        let mut admin = self.admin().await;
        setup(
            sqlx::query(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
                 WHERE datname = current_database() AND pid <> pg_backend_pid()",
            )
            .execute(&mut admin)
            .await,
            "end the other sessions",
        );
        setup(admin.close().await, "close");
    }

    /// Runs `sql` as the `DATABASE_URL` superuser and reports the database's refusal instead of
    /// failing the test (a guard test asserts on it; kn-dev spec p10/04 R2): a trigger binds the
    /// superuser like every role.
    pub async fn try_as_superuser(&self, sql: &str) -> Result<(), sqlx::Error> {
        let mut admin = self.admin().await;
        admin.execute(AssertSqlSafe(sql.to_owned())).await.map(|_| ())
    }

    /// Runs the query `sql` as the `DATABASE_URL` superuser and returns every column of every row
    /// as text (`NULL` is `None`): for a test that reads what the database holds, such as a
    /// published analytics view (kn-dev spec p10/17).
    pub async fn rows_as_superuser(&self, sql: &str) -> Vec<Vec<Option<String>>> {
        use sqlx::Row as _;
        let mut admin = self.admin().await;
        let rows = setup(
            admin
                .fetch_all(AssertSqlSafe(format!(
                    "SELECT ARRAY(SELECT e.value FROM json_each_text(row_to_json(q)) e) FROM ({sql}) q"
                )))
                .await,
            "read rows as the superuser",
        );
        rows.iter().map(|row| row.get::<Vec<Option<String>>, _>(0)).collect()
    }

    /// Runs `sql` as `migrate` does: the app role after `SET ROLE kn_platform`. Objects it
    /// creates belong to `kn_platform`, and `session_user` is the app role.
    ///
    /// Then gives `kn_org_root` the app role's privileges, as `migrate` does after its migrations
    /// (kn-dev spec p9/03 R6): a root binding runs as that role.
    pub async fn run_as_platform(&self, sql: &str) {
        let mut conn = self.app_connection().await;
        let sql = format!("SET ROLE {PLATFORM_ROLE}; {sql}");
        setup(conn.execute(AssertSqlSafe(sql)).await, "run SQL as kn_platform");
        self.mirror_grants_on(&mut conn).await;
        setup(conn.close().await, "close");
    }

    /// Gives `kn_org_root` exactly the app role's privileges (kn-dev spec p9/03 R6), for a test
    /// that created objects outside [`TestDatabase::run_as_platform`] and `migrate`.
    pub async fn mirror_grants(&self) {
        let mut conn = self.app_connection().await;
        self.mirror_grants_on(&mut conn).await;
        setup(conn.close().await, "close");
    }

    async fn mirror_grants_on(&self, conn: &mut PgConnection) {
        setup(
            conn.execute(AssertSqlSafe(format!("SET ROLE {PLATFORM_ROLE}"))).await,
            "become kn_platform",
        );
        setup(
            crate::migrate::mirror_app_grants(conn, &self.app_role).await,
            "mirror the app role's grants to kn_org_root",
        );
        setup(conn.execute("RESET ROLE").await, "reset role");
    }

    /// A plain connection as the app role, for probes that must run outside a transaction.
    pub async fn app_connection(&self) -> PgConnection {
        let options = setup(crate::tx::connect_options(&self.database()), "app role connect options");
        setup(PgConnection::connect_with(&options).await, "connect as the app role")
    }

    /// Creates a LOGIN role for this database (no other attribute, no membership) and returns
    /// its name and password. `suffix` tells the roles of one database apart.
    pub async fn create_login_role(&self, suffix: &str) -> (String, String) {
        let role = role_name(&self.name, suffix);
        let password = uuid::Uuid::new_v4().simple().to_string();
        let mut admin = self.admin().await;
        let sql = format!(
            "DROP ROLE IF EXISTS {r}; CREATE ROLE {r} LOGIN PASSWORD '{password}'",
            r = quote_identifier(&role)
        );
        setup(admin.execute(AssertSqlSafe(sql)).await, "create a login role");
        setup(admin.close().await, "close");
        (role, password)
    }
}

fn database_name(connect: &PgConnectOptions) -> String {
    setup(
        connect.get_database().map(str::to_owned).ok_or("no database"),
        "sqlx::test database",
    )
}

/// The cluster must give the test its role contract: a superuser and `kn_platform`.
async fn require_contract_cluster(admin: &mut PgConnection) {
    let (superuser, platform): (bool, bool) = setup(
        sqlx::query_as(
            "SELECT rolsuper, EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kn_platform') \
             FROM pg_roles WHERE rolname = current_user",
        )
        .fetch_one(&mut *admin)
        .await,
        "read the DATABASE_URL role",
    );
    assert!(
        superuser,
        "DATABASE_URL must name a superuser (kn-dev scripts/test-db.sh)"
    );
    assert!(
        platform,
        "the test cluster has no kn_platform role; start it with kn-dev scripts/test-db.sh"
    );
}

async fn require_c_collation(admin: &mut PgConnection, database: &str) {
    let (collate, ctype): (String, String) = setup(
        sqlx::query_as("SELECT datcollate::text, datctype::text FROM pg_database WHERE datname = $1")
            .bind(database)
            .fetch_one(&mut *admin)
            .await,
        "read the database's collation",
    );
    assert!(
        collate == "C" && ctype == "C",
        "the test cluster creates databases with collation {collate} and ctype {ctype}; kn needs C \
         (spec p1/08 X10): restart it with kn-dev scripts/test-db.sh up"
    );
}

/// Creates the app role (LOGIN NOINHERIT, member of `kn_platform` and of `kn_org_root`) and gives
/// `kn_platform` the database. The cluster's `kn_org_root` is created here when it is missing
/// (kn-dev spec p9/03 R5: `scripts/test-db.sh` and CI's test services create it too). Every test
/// database runs this at once on a shared cluster: the role is altered only when it is not yet
/// `NOINHERIT`, and a concurrent alter of the same role (`tuple concurrently updated`) is another
/// test's, which made the same change.
async fn create_app_role(admin: &mut PgConnection, database: &str, role: &str, password: &str) {
    let root = crate::policy::ROOT_ROLE;
    let sql = format!(
        "DO $$ BEGIN CREATE ROLE {root} NOLOGIN NOSUPERUSER NOBYPASSRLS NOINHERIT NOCREATEROLE NOCREATEDB; \
         EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$; \
         DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{root}' AND rolinherit) \
         THEN ALTER ROLE {root} NOINHERIT; END IF; \
         EXCEPTION WHEN internal_error THEN NULL; END $$; \
         DO $$ BEGIN CREATE ROLE {reader} NOLOGIN NOSUPERUSER NOBYPASSRLS NOINHERIT NOCREATEROLE NOCREATEDB NOREPLICATION; \
         EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$; \
         DO $$ BEGIN ALTER ROLE {reader} SET default_transaction_read_only = on; \
         ALTER ROLE {reader} SET statement_timeout = '300s'; \
         ALTER ROLE {reader} SET idle_in_transaction_session_timeout = '60s'; \
         ALTER ROLE {reader} SET lock_timeout = '10s'; \
         EXCEPTION WHEN internal_error OR unique_violation THEN NULL; END $$; \
         DROP ROLE IF EXISTS {role}; \
         CREATE ROLE {role} LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB PASSWORD '{password}'; \
         GRANT {PLATFORM_ROLE} TO {role}; \
         GRANT {root} TO {role}; \
         ALTER DATABASE {db} OWNER TO {PLATFORM_ROLE}",
        role = quote_identifier(role),
        db = quote_identifier(database),
        reader = crate::analytics::ANALYTICS_READER_ROLE,
    );
    setup(admin.execute(AssertSqlSafe(sql)).await, "create the app role");
}

/// Creates the extensions the database init script creates (kn-dev spec p2/48 R8, `btree_gist`
/// for range keys) in the database `connect` names, as the superuser.
async fn create_extensions(connect: &PgConnectOptions) {
    let mut conn = setup(PgConnection::connect_with(connect).await, "connect as DATABASE_URL");
    setup(
        conn.execute("CREATE EXTENSION IF NOT EXISTS btree_gist").await,
        "create btree_gist",
    );
    setup(conn.close().await, "close");
}

/// What a template holds changes with this crate's provisioning: bump it with `create_app_role`.
const TEMPLATE_REVISION: u32 = 4;

fn template_digest(fingerprint: &str) -> [u8; 32] {
    Sha256::digest(format!("kn-db template {TEMPLATE_REVISION}\n{fingerprint}")).into()
}

/// `kn_tpl_` and 32 hex digits of the fingerprint's digest: a valid identifier whatever the
/// fingerprint holds, and short enough for `<name>_app` and `<name>_b`.
pub(crate) fn template_name(fingerprint: &str) -> String {
    format!("kn_tpl_{}", hex(&template_digest(fingerprint)[..16]))
}

fn template_password(template: &str) -> String {
    hex(&Sha256::digest(format!("kn-db template password\n{template}"))[..16])
}

/// Two `int4`s for `pg_advisory_lock`: the class "kntp" and four bytes of the digest.
fn template_lock(template: &str) -> (i32, i32) {
    let digest = Sha256::digest(template);
    (
        0x6b6e_7470,
        i32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]),
    )
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// A fingerprint for [`TestDatabase::provision_from_template`]: every embedded migration of
/// `sets` (repo, version, checksum) and `extra`, for whatever else the build depends on (the
/// version of the post-migrate steps, e.g. `env!("CARGO_PKG_VERSION")`).
pub fn migrations_fingerprint(sets: &[Migrations], extra: &str) -> String {
    let mut digest = Sha256::new();
    for set in sets {
        digest.update(set.repo());
        for (version, checksum) in set.checksums() {
            digest.update(version.to_be_bytes());
            digest.update(checksum);
        }
    }
    digest.update(extra);
    hex(&digest.finalize())
}

/// A role name unique to the database: its name is 63 bytes (sqlx's hash of the test path), the
/// identifier limit, so the role takes its first 40 and the suffix.
fn role_name(database: &str, suffix: &str) -> String {
    let prefix: String = database.chars().take(40).collect();
    let role = format!("{prefix}_{suffix}");
    setup(check_identifier("role", &role, &[]), "role name");
    role
}

fn database_from_url(url: &str) -> Database {
    setup(DatabaseBootstrap::from_vars([("DATABASE_URL", url)]), "DATABASE_URL").database
}

/// The RLS-off test double (§6): a transaction bound to `scope`'s tenant, but running as
/// `kn_platform`, so row-level security does not apply and only the explicit tenant predicate
/// isolates. Every repository test runs once normally and once under this.
///
/// `node` is the transaction's node (kn-dev spec p9/03 C1): with a non-root node only the explicit
/// reach predicate ([`TenantTx::node_predicate`]) keeps its statements inside the reach (R21).
pub async fn predicate_only_tx<'db>(
    db: &'db Db,
    scope: &TenantScope,
    node: crate::NodeBinding,
) -> Result<TenantTx<'db>> {
    db.begin_tenant_as_platform(scope, node).await
}

/// The `tenant_isolation` expression on `column` as it was before kn-dev spec p9/01 C6: the pin
/// alone in a subquery, so the binding was read per row beside a second policy. Only for tests of
/// the rewrite (`rewrite_tenant_isolation`, kn-core's step `rewrite-tenant-isolation`).
pub fn legacy_policy_expression(column: &str) -> String {
    format!(
        "({column} = COALESCE((SELECT kn_pinned_tenant()), \
         NULLIF(current_setting('{}', true), '')::uuid))",
        crate::tx::BINDING
    )
}

/// Puts `schema.table`'s `tenant_isolation` policy back in the form before C6
/// ([`legacy_policy_expression`] on `tenant_id`), as a tenant provisioned before it has. `conn`
/// must own the table or be a superuser ([`TestDatabase::admin`]).
pub async fn write_legacy_policy(
    conn: &mut PgConnection,
    schema: &str,
    table: &str,
) -> std::result::Result<(), sqlx::Error> {
    let old = legacy_policy_expression("tenant_id");
    let statement = format!(
        "ALTER POLICY tenant_isolation ON {}.{} USING {old} WITH CHECK {old}",
        quote_identifier(schema),
        quote_identifier(table)
    );
    conn.execute(AssertSqlSafe(statement)).await.map(|_| ())
}

/// [`crate::policy_expression`] on `column` as this server deparses it (`pg_policies.qual`), from
/// a policy on a scratch temp table in a transaction that is rolled back. `None` when
/// `kn_pinned_tenant()` is missing.
pub async fn deparsed_policy(
    conn: &mut PgConnection,
    column: &str,
) -> std::result::Result<Option<String>, sqlx::Error> {
    check_identifier("column", column, &[]).map_err(|e| sqlx::Error::Protocol(e.to_string()))?;
    let mut tx = conn.begin().await?;
    let expression = policy_expression(column);
    let probe = format!(
        "CREATE TEMP TABLE kn_deparse_probe ({column} uuid) ON COMMIT DROP; \
         CREATE POLICY probe ON pg_temp.kn_deparse_probe USING {expression} WITH CHECK {expression}"
    );
    let found = if (&mut *tx).execute(AssertSqlSafe(probe)).await.is_ok() {
        sqlx::query_scalar(
            "SELECT pg_get_expr(polqual, polrelid) FROM pg_policy \
             WHERE polrelid = 'pg_temp.kn_deparse_probe'::regclass",
        )
        .fetch_optional(&mut *tx)
        .await?
    } else {
        None
    };
    tx.rollback().await?;
    Ok(found)
}

/// A schema convention [`check_catalog`] checks, numbered as in spec p1/02 → Schema
/// conventions (5 is not a catalog check; 8 is kn-dev spec p9/03's tree convention).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Convention {
    /// 1: `uuid` keys with no default.
    Ids,
    /// 2: a tenant table's `tenant_id`, its foreign key (in `public`) or its `CHECK` pinning the
    /// schema's tenant (in a data schema, spec p2/12) and, on a table keyed by `id`,
    /// `UNIQUE (tenant_id, id)` (widened by spec p1/07 Q8).
    TenantTables,
    /// 3: a child references its parent by `(tenant_id, …)`.
    ChildrenCarryTheTenant,
    /// 4: RLS enabled and forced, one policy form.
    OnePolicyForm,
    /// 6: column types, `created_at` and `updated_at`.
    Types,
    /// 7: snake_case, no `kn_` / `kelta_` prefix.
    Names,
    /// 8 (kn-dev spec p9/03 R12): a tenant table is tree-scoped: `org_node_id uuid NOT NULL`, its
    /// node-order index `no_<t>` and exactly one tree policy set (with `ck_<t>_root` for a
    /// `tenant` set), or a `root-write` table (kn-dev spec p9/05 R26: no `org_node_id`, no tree
    /// policy, and exactly the three `org_root_write_*` policies), or an exception says why not.
    TreeScoped,
}

impl Convention {
    /// The convention's number in the spec.
    pub fn number(self) -> u8 {
        match self {
            Convention::Ids => 1,
            Convention::TenantTables => 2,
            Convention::ChildrenCarryTheTenant => 3,
            Convention::OnePolicyForm => 4,
            Convention::Types => 6,
            Convention::Names => 7,
            Convention::TreeScoped => 8,
        }
    }
}

impl fmt::Display for Convention {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "convention {}", self.number())
    }
}

/// A deliberate exception: `table` need not follow `convention`, for `reason`. The repo that
/// owns the table passes its exceptions to [`check_catalog`] next to the migration that needs
/// them, so every exception is data in that repo, named and explained. [`check_catalog`] reports
/// an exception that waives nothing, so a stale one cannot linger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exception {
    table: String,
    convention: Convention,
    reason: String,
}

impl Exception {
    /// `Exception::new("outbox_queue", Convention::Ids, "keyed (partition, seq): spec p1/05 Q29")`.
    pub fn new(table: impl Into<String>, convention: Convention, reason: impl Into<String>) -> Self {
        Self {
            table: table.into(),
            convention,
            reason: reason.into(),
        }
    }
}

/// The exceptions every migration history table (`_kn_migrations_<repo>`, sqlx's shape) needs:
/// a `bigint` version key, `installed_on` instead of `created_at`, and the leading underscore.
/// Convention 4 still applies: `migrate` enables and forces RLS on it.
pub fn history_exceptions(sets: &[Migrations]) -> Vec<Exception> {
    let reason = "sqlx's migration history shape";
    sets.iter()
        .flat_map(|set| {
            let table = set.history_table();
            [Convention::Ids, Convention::Types, Convention::Names]
                .map(|convention| Exception::new(table.clone(), convention, reason))
        })
        .collect()
}

/// One table that breaks a schema convention, or an exception that is wrong.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Violation {
    /// The table.
    pub table: String,
    /// The convention it breaks.
    pub convention: Convention,
    /// What is wrong.
    pub problem: String,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {} ({})", self.table, self.problem, self.convention)
    }
}

/// Every violation [`check_catalog`] found, one per line.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub struct CatalogViolations(pub Vec<Violation>);

impl fmt::Display for CatalogViolations {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, v) in self.0.iter().enumerate() {
            if i > 0 {
                writeln!(f)?;
            }
            write!(f, "{v}")?;
        }
        Ok(())
    }
}

#[derive(Debug)]
struct Column {
    name: String,
    data_type: String,
    is_enum: bool,
    not_null: bool,
    default: Option<String>,
}

#[derive(Debug)]
struct Key {
    name: String,
    kind: char,
    columns: Vec<String>,
    references: Option<String>,
    referenced_columns: Vec<String>,
    on_delete: char,
    expression: Option<String>,
}

#[derive(Debug)]
struct Policy {
    name: String,
    command: char,
    permissive: bool,
    public: bool,
    using: Option<String>,
    check: Option<String>,
}

#[derive(Debug, Default)]
struct Table {
    rls: bool,
    forced: bool,
    columns: Vec<Column>,
    keys: Vec<Key>,
    policies: Vec<Policy>,
}

/// Checks every table in `schemas` against schema conventions 1–4, 6, 7 and 8 and names every
/// violation, except those `exceptions` waive. A table in `public` is named by its name, a table
/// in another schema (a tenant's data schema, spec p1/07 Q7) by `<schema>.<table>`, in
/// violations and exceptions alike. Run it on a migrated test database with the repo's own
/// exceptions plus [`history_exceptions`]. An exception that waives nothing, or gives no reason,
/// is itself a violation.
pub async fn check_catalog(
    tx: &mut PlatformTx<'_>,
    schemas: &[&str],
    exceptions: &[Exception],
) -> std::result::Result<(), CatalogViolations> {
    let mut tables = BTreeMap::new();
    for schema in schemas {
        tables.extend(setup(read_catalog(tx, schema).await, "read the catalog"));
    }
    let expected = setup(expected_policies(tx).await, "deparse the contract policy");
    let tree_forms = setup(
        crate::policy::tree_policy_forms(tx.raw()).await,
        "deparse the tree policies",
    );
    let mut trees = BTreeMap::new();
    for name in tables.keys() {
        trees.insert(
            name.clone(),
            setup(read_tree(tx, name).await, "read a table's tree policies"),
        );
    }
    // Every table of any schema with a tenant_id column: a parent outside `schemas` counts too.
    let tenant_tables: BTreeSet<String> = setup(tenant_tables(tx).await, "list the tenant tables");
    let tenant_tables: BTreeSet<&str> = tenant_tables.iter().map(String::as_str).collect();

    let schema_tenants = setup(data_schema_tenants(tx).await, "read the tenants' data schemas");

    let mut found = Vec::new();
    for (name, table) in &tables {
        let mut violation = |convention: Convention, problem: String| {
            found.push(Violation {
                table: name.clone(),
                convention,
                problem,
            });
        };
        if !(table.rls && table.forced) {
            violation(
                Convention::OnePolicyForm,
                "row-level security is not enabled and forced".into(),
            );
        }
        let scoped_on = if name == "tenant" {
            Some("id")
        } else if tenant_tables.contains(name.as_str()) {
            Some("tenant_id")
        } else {
            None
        };
        match scoped_on {
            Some(column) => check_policy(table, column, &expected, &mut violation),
            None => {
                for policy in &table.policies {
                    violation(
                        Convention::OnePolicyForm,
                        format!("platform table has policy {}; platform tables have none", policy.name),
                    );
                }
            }
        }
        check_names(name.rsplit('.').next().unwrap_or(name), table, &mut violation);
        check_ids(table, &mut violation);
        check_types(table, &mut violation);
        if scoped_on == Some("tenant_id") {
            // A tenant's data schema is the `tenant` row's `data_schema` (`t_<slug>`; a fixture
            // may still name it `t_<id hex>`); a module's own schema (`identity`) keeps the
            // `public` rule.
            let data_schema_tenant = name
                .split_once('.')
                .and_then(|(schema, _)| schema_tenants.get(schema).copied().or_else(|| schema_tenant(schema)));
            check_tenant_table(table, data_schema_tenant, &tenant_tables, &mut violation);
            if let Some(tree) = trees.get(name) {
                check_tree(name, table, tree, &tree_forms, &mut violation);
            }
        }
    }
    let mut found = waive(found, exceptions);
    found.sort();
    if found.is_empty() {
        Ok(())
    } else {
        Err(CatalogViolations(found))
    }
}

/// Drops the violations an exception waives and adds one for every exception that waives
/// nothing or gives no reason.
fn waive(found: Vec<Violation>, exceptions: &[Exception]) -> Vec<Violation> {
    let mut used = vec![false; exceptions.len()];
    let mut kept: Vec<Violation> = found
        .into_iter()
        .filter(|v| {
            let waived_by = exceptions
                .iter()
                .position(|e| e.table == v.table && e.convention == v.convention);
            if let Some(i) = waived_by {
                used[i] = true;
            }
            waived_by.is_none()
        })
        .collect();
    for (exception, used) in exceptions.iter().zip(used) {
        if exception.reason.trim().is_empty() {
            kept.push(Violation {
                table: exception.table.clone(),
                convention: exception.convention,
                problem: "exception gives no reason".into(),
            });
        }
        if !used {
            kept.push(Violation {
                table: exception.table.clone(),
                convention: exception.convention,
                problem: format!("exception waives nothing (\"{}\"); remove it", exception.reason),
            });
        }
    }
    kept
}

/// A table's tree facts: its tree policies, its `root-write` policies and whether `no_<t>` is the
/// node-order index.
struct Tree {
    policies: Vec<crate::policy::PolicyForm>,
    root_write: Vec<crate::policy::PolicyForm>,
    node_order: bool,
}

async fn read_tree(tx: &mut PlatformTx<'_>, qualified_name: &str) -> std::result::Result<Tree, sqlx::Error> {
    let (schema, table) = qualified_name.split_once('.').unwrap_or(("public", qualified_name));
    let conn = tx.raw();
    let oid: Option<i64> = sqlx::query_scalar(
        "SELECT c.oid::bigint FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = $1 AND c.relname = $2",
    )
    .bind(schema)
    .bind(table)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(oid) = oid.and_then(|o| u32::try_from(o).ok()) else {
        return Ok(Tree {
            policies: Vec::new(),
            root_write: Vec::new(),
            node_order: false,
        });
    };
    let policies = crate::policy::read_tree_policies(&mut *conn, oid).await?;
    let root_write = crate::policy::read_policies(&mut *conn, oid, &crate::policy::ROOT_WRITE_POLICY_NAMES).await?;
    let columns: Option<Vec<String>> = sqlx::query_scalar(
        "SELECT ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY u(n, o) \
                JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = u.n ORDER BY u.o) \
         FROM pg_index i JOIN pg_class x ON x.oid = i.indexrelid \
         WHERE i.indrelid = $1::oid AND x.relname = $2",
    )
    .bind(i64::from(oid))
    .bind(crate::ddl::names::node_order(table))
    .fetch_optional(&mut *conn)
    .await?;
    Ok(Tree {
        policies,
        root_write,
        node_order: columns.is_some_and(|c| c == crate::ddl::NODE_ORDER_COLUMNS),
    })
}

/// Convention 8 (kn-dev spec p9/03 R12).
fn check_tree(
    name: &str,
    table: &Table,
    tree: &Tree,
    forms: &[(crate::TreeScope, Vec<crate::policy::PolicyForm>)],
    violation: &mut impl FnMut(Convention, String),
) {
    if !tree.root_write.is_empty() {
        return check_root_write(table, tree, forms, violation);
    }
    let column = crate::policy::ORG_NODE_COLUMN;
    match table.columns.iter().find(|c| c.name == column) {
        Some(c) if c.data_type == "uuid" && c.not_null && c.default.is_none() => {}
        Some(c) => violation(
            Convention::TreeScoped,
            format!(
                "{column} is {} (default {:?}); it must be uuid NOT NULL with no default",
                c.data_type, c.default
            ),
        ),
        None => violation(Convention::TreeScoped, format!("has no {column} uuid NOT NULL")),
    }
    let bare = name.rsplit('.').next().unwrap_or(name);
    if !tree.node_order {
        violation(
            Convention::TreeScoped,
            format!(
                "has no node-order index {} on (tenant_id, org_node_id, created_at, id)",
                crate::ddl::names::node_order(bare)
            ),
        );
    }
    match crate::policy::tree_scope_of(&tree.policies, forms) {
        None if tree.policies.is_empty() => violation(
            Convention::TreeScoped,
            "has no tree policies (org_node_reach and the root write checks, or a tenant set)".into(),
        ),
        None => violation(
            Convention::TreeScoped,
            format!(
                "its tree policies ({}) are not one tree set (spec p9/03 R7–R10)",
                tree.policies
                    .iter()
                    .map(|p| p.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ),
        Some(crate::TreeScope::Tenant) => {
            let check = crate::ddl::names::root_check(bare);
            if !table.keys.iter().any(|k| k.kind == 'c' && k.name == check) {
                violation(Convention::TreeScoped, format!("a tenant-scoped table has no {check}"));
            }
        }
        Some(_) => {}
    }
}

/// Convention 8 for a `root-write` table (kn-dev spec p9/05 R26): no `org_node_id`, no tree
/// policy, and exactly the three `org_root_write_*` policies, restrictive, on the application role
/// (the role the probe's `org_node_reach` names), with one expression: `false`, or one column `IS
/// NOT NULL`.
fn check_root_write(
    table: &Table,
    tree: &Tree,
    forms: &[(crate::TreeScope, Vec<crate::policy::PolicyForm>)],
    violation: &mut impl FnMut(Convention, String),
) {
    let column = crate::policy::ORG_NODE_COLUMN;
    if table.columns.iter().any(|c| c.name == column) {
        violation(Convention::TreeScoped, format!("a root-write table has {column}"));
    }
    if !tree.policies.is_empty() {
        violation(
            Convention::TreeScoped,
            "a root-write table has tree policies beside its root-write set".into(),
        );
    }
    let app_roles = forms
        .iter()
        .find(|(scope, _)| *scope == crate::TreeScope::Node { up: false })
        .and_then(|(_, set)| set.iter().find(|p| p.name == "org_node_reach"))
        .map(|p| p.roles.clone());
    let names: Vec<&str> = tree.root_write.iter().map(|p| p.name.as_str()).collect();
    let rule = tree
        .root_write
        .iter()
        .find_map(|p| p.check.clone().or_else(|| p.using.clone()));
    let rule_ok = rule.as_deref().is_some_and(|rule| {
        rule == crate::policy::root_write_rule(None)
            || table
                .columns
                .iter()
                .any(|c| rule == crate::policy::root_write_rule(Some(&c.name)))
    });
    let shaped = names == crate::policy::ROOT_WRITE_POLICY_NAMES
        && rule_ok
        && tree.root_write.iter().all(|p| {
            let (using, check) = match p.name.as_str() {
                "org_root_write_insert" => (false, true),
                "org_root_write_update" => (true, true),
                _ => (true, false),
            };
            let command = match p.name.as_str() {
                "org_root_write_insert" => "a",
                "org_root_write_update" => "w",
                _ => "d",
            };
            p.restrictive
                && p.command == command
                && app_roles.as_ref() == Some(&p.roles)
                && p.using.is_some() == using
                && p.check.is_some() == check
                && [&p.using, &p.check]
                    .into_iter()
                    .flatten()
                    .all(|e| Some(e) == rule.as_ref())
        });
    if !shaped {
        violation(
            Convention::TreeScoped,
            format!(
                "its root-write policies ({}) are not the root-write set (kn-dev spec p9/05 R26)",
                names.join(", ")
            ),
        );
    }
}

fn check_policy(
    table: &Table,
    column: &str,
    expected: &BTreeMap<&str, String>,
    violation: &mut impl FnMut(Convention, String),
) {
    let Some(policy) = table.policies.iter().find(|p| p.name == "tenant_isolation") else {
        violation(Convention::OnePolicyForm, "has no tenant_isolation policy".into());
        return;
    };
    // Kn-dev spec p9/03 C11: the tree policies sit beside tenant_isolation; convention 8 judges
    // them.
    for other in table.policies.iter().filter(|p| {
        p.name != "tenant_isolation"
            && !crate::policy::TREE_POLICY_NAMES.contains(&p.name.as_str())
            && !crate::policy::ROOT_WRITE_POLICY_NAMES.contains(&p.name.as_str())
    }) {
        violation(
            Convention::OnePolicyForm,
            format!("has policy {}; a tenant table has only tenant_isolation", other.name),
        );
    }
    let form = expected.get(column);
    let contract = policy.command == '*'
        && policy.permissive
        && policy.public
        && form.is_some()
        && policy.using.as_ref() == form
        && policy.check.as_ref() == form;
    if !contract {
        violation(
            Convention::OnePolicyForm,
            format!(
                "tenant_isolation is not the contract form: FOR ALL TO PUBLIC USING and WITH CHECK {}",
                policy_expression(column)
            ),
        );
    }
}

fn check_names(name: &str, table: &Table, violation: &mut impl FnMut(Convention, String)) {
    let snake = |s: &str| {
        s.starts_with(|c: char| c.is_ascii_lowercase())
            && s.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    };
    if !snake(name) {
        violation(Convention::Names, "table name is not snake_case".into());
    }
    if name.starts_with("kn_") || name.starts_with("kelta_") {
        violation(Convention::Names, "table name has a kn_ or kelta_ prefix".into());
    }
    for column in table.columns.iter().filter(|c| !snake(&c.name)) {
        violation(Convention::Names, format!("column {} is not snake_case", column.name));
    }
}

fn check_ids(table: &Table, violation: &mut impl FnMut(Convention, String)) {
    let Some(primary) = table.keys.iter().find(|k| k.kind == 'p') else {
        violation(Convention::Ids, "has no primary key".into());
        return;
    };
    let mut key_columns: BTreeSet<&str> = primary.columns.iter().map(String::as_str).collect();
    for column in table.columns.iter().filter(|c| primary.columns.contains(&c.name)) {
        if column.default.is_some() {
            violation(
                Convention::Ids,
                format!(
                    "primary key column {} has a default; the application generates ids (UUIDv7)",
                    column.name
                ),
            );
        }
    }
    for key in table.keys.iter().filter(|k| k.kind == 'f') {
        key_columns.extend(key.columns.iter().map(String::as_str));
    }
    for column in table.columns.iter().filter(|c| key_columns.contains(c.name.as_str())) {
        if column.data_type != "uuid" {
            violation(
                Convention::Ids,
                format!("key column {} is {}; ids are uuid", column.name, column.data_type),
            );
        }
    }
}

fn check_types(table: &Table, violation: &mut impl FnMut(Convention, String)) {
    for column in &table.columns {
        let t = column.data_type.as_str();
        let refused = if t.starts_with("character") {
            Some("use text, with a CHECK where a length limit matters")
        } else if t.starts_with("timestamp without time zone") || t.starts_with("time without time zone") {
            Some("use timestamptz")
        } else if t == "json" {
            Some("use jsonb")
        } else if t == "money" {
            Some("use numeric")
        } else if column.is_enum {
            Some("no ENUM types: catalog data instead")
        } else {
            None
        };
        if let Some(instead) = refused {
            violation(Convention::Types, format!("column {} is {t}; {instead}", column.name));
        }
    }
    match table.columns.iter().find(|c| c.name == "created_at") {
        Some(c) if c.data_type == "timestamp with time zone" && c.not_null && c.default.as_deref() == Some("now()") => {
        }
        _ => violation(
            Convention::Types,
            "needs created_at timestamptz NOT NULL DEFAULT now()".into(),
        ),
    }
    if let Some(c) = table.columns.iter().find(|c| c.name == "updated_at")
        && !(c.data_type == "timestamp with time zone" && c.not_null)
    {
        violation(Convention::Types, "updated_at must be timestamptz NOT NULL".into());
    }
}

/// The tenant a fixture's data schema names by `t_` and the id's 32 hex digits, for a schema with
/// no `tenant` row (the registry's `data_schema` is `t_<slug>`, spec p1/07 Storage contract 1).
fn schema_tenant(schema: &str) -> Option<TenantId> {
    let hex = schema.strip_prefix("t_")?;
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    uuid::Uuid::try_parse(hex)
        .ok()
        .and_then(|u| TenantId::from_uuid(u).ok())
}

fn check_tenant_table(
    table: &Table,
    data_schema_tenant: Option<TenantId>,
    tenant_tables: &BTreeSet<&str>,
    violation: &mut impl FnMut(Convention, String),
) {
    if let Some(c) = table.columns.iter().find(|c| c.name == "tenant_id")
        && (c.data_type != "uuid" || !c.not_null)
    {
        violation(
            Convention::TenantTables,
            format!("tenant_id is {}; it must be uuid NOT NULL", c.data_type),
        );
    }
    let foreign = || table.keys.iter().filter(|k| k.kind == 'f');
    // Spec p1/07 Q8: a table keyed by `id` is a possible reference target, so composite keys
    // need `UNIQUE (tenant_id, id)` on it.
    let keyed_by_id = table.keys.iter().any(|k| k.kind == 'p' && k.columns == ["id"]);
    let tenant_key = table.keys.iter().any(|k| {
        matches!(k.kind, 'p' | 'u')
            && k.columns.len() == 2
            && ["tenant_id", "id"].iter().all(|c| k.columns.iter().any(|k| k == c))
    });
    if keyed_by_id && !tenant_key {
        violation(
            Convention::TenantTables,
            "has no UNIQUE (tenant_id, id); every tenant table keyed by id needs it".into(),
        );
    }
    let tenant_foreign = foreign().find(|k| k.columns == ["tenant_id"] && k.references.as_deref() == Some("tenant"));
    if let Some(tenant) = data_schema_tenant {
        // Spec p2/12: a user table pins its tenant with a constant CHECK; a foreign key to
        // `tenant` would make every DROP wait for every tenant's writes.
        if let Some(key) = tenant_foreign {
            violation(
                Convention::TenantTables,
                format!(
                    "has foreign key {} to tenant; a data schema's table pins its tenant with a CHECK",
                    key.name
                ),
            );
        }
        let expected = tenant_check_expression(tenant);
        let checks: Vec<&Key> = table
            .keys
            .iter()
            .filter(|k| k.kind == 'c' && k.columns == ["tenant_id"])
            .collect();
        if !checks.iter().any(|k| k.expression.as_ref() == Some(&expected)) {
            violation(
                Convention::TenantTables,
                format!("has no CHECK {expected}; a data schema's table pins its tenant"),
            );
        }
        for key in checks.iter().filter(|k| k.expression.as_ref() != Some(&expected)) {
            violation(
                Convention::TenantTables,
                format!("CHECK {} on tenant_id is not {expected}", key.name),
            );
        }
    } else {
        match tenant_foreign {
            None => violation(
                Convention::TenantTables,
                "has no foreign key tenant_id → tenant(id)".into(),
            ),
            Some(key) if key.on_delete != 'r' => violation(
                Convention::TenantTables,
                format!("foreign key {} to tenant must be ON DELETE RESTRICT", key.name),
            ),
            Some(_) => {}
        }
    }
    for key in foreign() {
        let Some(parent) = key.references.as_deref() else {
            continue;
        };
        if parent == "tenant" || !tenant_tables.contains(parent) {
            continue;
        }
        let composite = key
            .columns
            .iter()
            .zip(&key.referenced_columns)
            .any(|(c, r)| c == "tenant_id" && r == "tenant_id");
        if !composite {
            violation(
                Convention::ChildrenCarryTheTenant,
                format!(
                    "foreign key {} → {parent} is not composite; a child references its parent by (tenant_id, …)",
                    key.name
                ),
            );
        }
    }
}

/// `table`, or `schema.table` outside `public`.
fn qualified(schema: &str, table: &str) -> String {
    if schema == "public" {
        table.to_owned()
    } else {
        format!("{schema}.{table}")
    }
}

/// Every table, in any schema but the system ones, with a `tenant_id` column, as [`qualified`]
/// names it.
/// Each tenant's data schema and its id, from the `tenant` table; empty where there is none.
async fn data_schema_tenants(tx: &mut PlatformTx<'_>) -> std::result::Result<BTreeMap<String, TenantId>, sqlx::Error> {
    let exists: bool = sqlx::query_scalar(
        "SELECT to_regclass('public.tenant') IS NOT NULL AND EXISTS (SELECT 1 FROM pg_attribute \
         WHERE attrelid = to_regclass('public.tenant') AND attname = 'data_schema' AND NOT attisdropped)",
    )
    .fetch_one(tx.raw())
    .await?;
    if !exists {
        return Ok(BTreeMap::new());
    }
    let rows: Vec<(String, uuid::Uuid)> = sqlx::query_as("SELECT data_schema, id FROM public.tenant")
        .fetch_all(tx.raw())
        .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(schema, id)| TenantId::from_uuid(id).ok().map(|t| (schema, t)))
        .collect())
}

async fn tenant_tables(tx: &mut PlatformTx<'_>) -> std::result::Result<BTreeSet<String>, sqlx::Error> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT n.nspname::text, c.relname::text FROM pg_attribute a \
         JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE a.attname = 'tenant_id' AND NOT a.attisdropped AND c.relkind IN ('r', 'p') \
           AND n.nspname <> 'information_schema' AND n.nspname NOT LIKE 'pg\\_%'",
    )
    .fetch_all(tx.raw())
    .await?;
    Ok(rows.into_iter().map(|(s, t)| qualified(&s, &t)).collect())
}

async fn read_catalog(
    tx: &mut PlatformTx<'_>,
    schema: &str,
) -> std::result::Result<BTreeMap<String, Table>, sqlx::Error> {
    let conn = tx.raw();
    let mut tables: BTreeMap<String, Table> = BTreeMap::new();
    for row in sqlx::query(
        "SELECT c.relname::text AS name, c.relrowsecurity AS rls, c.relforcerowsecurity AS forced \
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = $1 AND c.relkind IN ('r', 'p')",
    )
    .bind(schema)
    .fetch_all(&mut *conn)
    .await?
    {
        let name: String = row.try_get("name")?;
        tables.insert(
            qualified(schema, &name),
            Table {
                rls: row.try_get("rls")?,
                forced: row.try_get("forced")?,
                ..Table::default()
            },
        );
    }
    for row in sqlx::query(
        "SELECT c.relname::text AS table_name, a.attname::text AS name, \
                format_type(a.atttypid, a.atttypmod) AS data_type, t.typtype = 'e' AS is_enum, \
                a.attnotnull AS not_null, pg_get_expr(d.adbin, d.adrelid) AS default_value \
         FROM pg_attribute a \
         JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace \
         JOIN pg_type t ON t.oid = a.atttypid \
         LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum \
         WHERE n.nspname = $1 AND c.relkind IN ('r', 'p') AND a.attnum > 0 AND NOT a.attisdropped \
         ORDER BY c.relname, a.attnum",
    )
    .bind(schema)
    .fetch_all(&mut *conn)
    .await?
    {
        let table = qualified(schema, &row.try_get::<String, _>("table_name")?);
        if let Some(t) = tables.get_mut(&table) {
            t.columns.push(Column {
                name: row.try_get("name")?,
                data_type: row.try_get("data_type")?,
                is_enum: row.try_get("is_enum")?,
                not_null: row.try_get("not_null")?,
                default: row.try_get("default_value")?,
            });
        }
    }
    for row in sqlx::query(
        "SELECT c.relname::text AS table_name, k.conname::text AS name, k.contype::text AS kind, \
                ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY u(n, i) \
                      JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = u.n ORDER BY u.i) AS columns, \
                fn.nspname::text AS references_schema, f.relname::text AS references_table, \
                ARRAY(SELECT a.attname::text FROM unnest(coalesce(k.confkey, '{}')) WITH ORDINALITY u(n, i) \
                      JOIN pg_attribute a ON a.attrelid = k.confrelid AND a.attnum = u.n ORDER BY u.i) \
                    AS referenced_columns, \
                k.confdeltype::text AS on_delete, \
                CASE WHEN k.contype = 'c' THEN pg_get_expr(k.conbin, k.conrelid) END AS expression \
         FROM pg_constraint k \
         JOIN pg_class c ON c.oid = k.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace \
         LEFT JOIN pg_class f ON f.oid = k.confrelid \
         LEFT JOIN pg_namespace fn ON fn.oid = f.relnamespace \
         WHERE n.nspname = $1 AND k.contype IN ('p', 'u', 'f', 'c') \
         ORDER BY c.relname, k.conname",
    )
    .bind(schema)
    .fetch_all(&mut *conn)
    .await?
    {
        let table = qualified(schema, &row.try_get::<String, _>("table_name")?);
        let kind: String = row.try_get("kind")?;
        let on_delete: String = row.try_get("on_delete")?;
        let references_schema: Option<String> = row.try_get("references_schema")?;
        let references_table: Option<String> = row.try_get("references_table")?;
        if let Some(t) = tables.get_mut(&table) {
            t.keys.push(Key {
                name: row.try_get("name")?,
                kind: kind.chars().next().unwrap_or(' '),
                columns: row.try_get("columns")?,
                references: references_schema.zip(references_table).map(|(s, t)| qualified(&s, &t)),
                referenced_columns: row.try_get("referenced_columns")?,
                on_delete: on_delete.chars().next().unwrap_or(' '),
                expression: row.try_get("expression")?,
            });
        }
    }
    for row in sqlx::query(
        "SELECT c.relname::text AS table_name, p.polname::text AS name, p.polcmd::text AS command, \
                p.polpermissive AS permissive, p.polroles = '{0}'::oid[] AS public, \
                pg_get_expr(p.polqual, p.polrelid) AS using_expr, \
                pg_get_expr(p.polwithcheck, p.polrelid) AS check_expr \
         FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = $1 ORDER BY c.relname, p.polname",
    )
    .bind(schema)
    .fetch_all(&mut *conn)
    .await?
    {
        let table = qualified(schema, &row.try_get::<String, _>("table_name")?);
        let command: String = row.try_get("command")?;
        if let Some(t) = tables.get_mut(&table) {
            t.policies.push(Policy {
                name: row.try_get("name")?,
                command: command.chars().next().unwrap_or(' '),
                permissive: row.try_get("permissive")?,
                public: row.try_get("public")?,
                using: row.try_get("using_expr")?,
                check: row.try_get("check_expr")?,
            });
        }
    }
    Ok(tables)
}

/// The contract policy on `tenant_id` and on `id`, as this server deparses it: written on a
/// scratch temp table inside a savepoint that is rolled back. Empty when `kn_pinned_tenant()`
/// is missing (every tenant table then fails the policy check).
async fn expected_policies(
    tx: &mut PlatformTx<'_>,
) -> std::result::Result<BTreeMap<&'static str, String>, sqlx::Error> {
    let conn = tx.raw();
    conn.execute("SAVEPOINT kn_catalog_probe").await?;
    let probe = format!(
        "CREATE TEMP TABLE kn_catalog_probe (id uuid, tenant_id uuid); \
         CREATE POLICY on_tenant_id ON pg_temp.kn_catalog_probe USING {t} WITH CHECK {t}; \
         CREATE POLICY on_id ON pg_temp.kn_catalog_probe USING {i} WITH CHECK {i}",
        t = policy_expression("tenant_id"),
        i = policy_expression("id"),
    );
    let mut expected = BTreeMap::new();
    if conn.execute(AssertSqlSafe(probe)).await.is_ok() {
        for row in sqlx::query(
            "SELECT polname::text AS name, pg_get_expr(polqual, polrelid) AS expr FROM pg_policy \
             WHERE polrelid = 'pg_temp.kn_catalog_probe'::regclass",
        )
        .fetch_all(&mut *conn)
        .await?
        {
            let name: String = row.try_get("name")?;
            let column = if name == "on_id" { "id" } else { "tenant_id" };
            expected.insert(column, row.try_get("expr")?);
        }
    }
    conn.execute("ROLLBACK TO SAVEPOINT kn_catalog_probe; RELEASE SAVEPOINT kn_catalog_probe")
        .await?;
    Ok(expected)
}
