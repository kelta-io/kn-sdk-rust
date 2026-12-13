//! Test support (feature `testing`; enable it in `[dev-dependencies]` only): the queue tables'
//! DDL, their catalog exceptions, the check that a migrated database has the tables this crate
//! expects, and [`TestOutbox`], a `sqlx::test` database with the outbox tables.

use std::fmt;

use kn_db::testing::{Convention, Exception, TestDatabase};
use kn_db::{Db, PlatformTx, SchemaName, TenantId, TenantScope};
use sqlx::Row as _;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

use crate::outbox::Outbox;
use crate::schema::QueueSchema;

/// The outbox tables' DDL, the 16 partition rows included: kn-core's outbox migration is this
/// text, written out once (spec p1/05 → Migration).
pub const TABLES_SQL: &str = include_str!("../sql/outbox.sql");

/// The part of kn-core's `0001` the outbox tables reference (`tenant`, `tenant_db_role`,
/// `kn_pinned_tenant()`, the default privileges), for kn-sdk-rust's own test databases.
pub const TENANT_FIXTURE_SQL: &str = include_str!("../sql/test-tenant.sql");

/// The tables this crate owns, in the order [`describe_queue_tables`] prints them.
pub const QUEUE_TABLES: [&str; 5] = [
    "outbox",
    "outbox_dead",
    "outbox_partition",
    "platform_outbox",
    "platform_outbox_dead",
];

/// The expected shape: the reviewed `queue_tables` snapshot of `tests/it.rs`.
const EXPECTED_SNAPSHOT: &str = include_str!("../tests/snapshots/it__queue_tables.snap");

/// The schema-convention exceptions the queue tables need, for
/// `kn_db::testing::check_catalog`: they are keyed by `(partition, seq)`, `seq` or `partition`,
/// not by a `uuid` (spec p1/05 Q29). An explicit list, not a name pattern.
pub fn catalog_exceptions() -> Vec<Exception> {
    catalog_exceptions_in(QueueSchema::core())
}

/// [`catalog_exceptions`] for the queue tables in `schema`: a table outside `public` is named
/// `<schema>.<table>`, as `check_catalog` names it (spec p1/09b X3).
pub fn catalog_exceptions_in(schema: QueueSchema) -> Vec<Exception> {
    let reason = |key: &str| format!("queue table keyed by {key}, its only index (spec p1/05 Q29)");
    let table = |name: &str| {
        if schema == QueueSchema::core() {
            name.to_owned()
        } else {
            format!("{}.{name}", schema.name())
        }
    };
    let platform = "a queue row: read and moved by the relay's labelled platform transaction, \
                    never through a node binding (kn-dev spec p9/03 R12)";
    vec![
        Exception::new(table("outbox"), Convention::Ids, reason("(partition, seq)")),
        Exception::new(table("outbox"), Convention::TreeScoped, platform),
        Exception::new(table("outbox_dead"), Convention::Ids, reason("seq")),
        Exception::new(table("outbox_dead"), Convention::TreeScoped, platform),
        Exception::new(table("outbox_partition"), Convention::Ids, reason("partition")),
        Exception::new(table("platform_outbox"), Convention::Ids, reason("(partition, seq)")),
        Exception::new(table("platform_outbox_dead"), Convention::Ids, reason("seq")),
    ]
}

/// A migrated database whose queue tables differ from what this crate expects: both shapes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub struct QueueTablesMismatch {
    /// What this crate expects.
    pub expected: String,
    /// What the database has.
    pub found: String,
}

impl fmt::Display for QueueTablesMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "the outbox tables differ from what kn-outbox expects")?;
        for (expected, found) in self.expected.lines().zip(self.found.lines()) {
            if expected != found {
                writeln!(f, "  expected: {expected}")?;
                writeln!(f, "  found:    {found}")?;
                break;
            }
        }
        write!(
            f,
            "expected {} lines, found {}",
            self.expected.lines().count(),
            self.found.lines().count()
        )
    }
}

/// Checks kn-core's queue tables of a migrated database against the shape this crate expects:
/// columns, keys, indexes, reloptions, row-level security, policies and grants. Run it in the
/// test of the repo whose migration creates them (kn-core).
///
/// # Panics
///
/// When the catalog cannot be read.
pub async fn check_queue_tables(tx: &mut PlatformTx<'_>) -> Result<(), QueueTablesMismatch> {
    check_queue_tables_in(tx, QueueSchema::core()).await
}

/// [`check_queue_tables`] for the queue tables in `schema`: a module's own outbox has exactly
/// kn-core's shape in its own schema (spec p1/09b X3). Run it in the test of the module whose
/// migration creates them.
///
/// # Panics
///
/// When the catalog cannot be read.
pub async fn check_queue_tables_in(tx: &mut PlatformTx<'_>, schema: QueueSchema) -> Result<(), QueueTablesMismatch> {
    let found = describe_queue_tables_in(tx, schema).await;
    let expected = expected_shape();
    if found == expected {
        Ok(())
    } else {
        Err(QueueTablesMismatch { expected, found })
    }
}

/// The insta snapshot's body: everything after its header.
fn expected_shape() -> String {
    let mut parts = EXPECTED_SNAPSHOT.splitn(3, "---\n");
    let _before = parts.next();
    let _header = parts.next();
    parts.next().unwrap_or_default().trim_end().to_owned()
}

/// The queue tables as the catalog has them, one line per fact. The app role (`session_user`)
/// prints as `app`; `kn_platform`, the owner, is left out.
///
/// # Panics
///
/// When the catalog cannot be read.
pub async fn describe_queue_tables(tx: &mut PlatformTx<'_>) -> String {
    describe_queue_tables_in(tx, QueueSchema::core()).await
}

/// [`describe_queue_tables`] for the queue tables in `schema`.
///
/// # Panics
///
/// When the catalog cannot be read.
pub async fn describe_queue_tables_in(tx: &mut PlatformTx<'_>, schema: QueueSchema) -> String {
    match describe(tx, schema.name()).await {
        Ok(text) => text,
        Err(e) => panic!("read the outbox tables from the catalog: {e}"),
    }
}

async fn describe(tx: &mut PlatformTx<'_>, schema: &str) -> Result<String, sqlx::Error> {
    let names: Vec<String> = QUEUE_TABLES.iter().map(|t| (*t).to_owned()).collect();
    let mut lines = Vec::new();
    for name in &names {
        let table = sqlx::query(
            "SELECT c.relrowsecurity AS rls, c.relforcerowsecurity AS forced, \
                    COALESCE(array_to_string(c.reloptions, ', '), '') AS reloptions \
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = $2 AND c.relname = $1 AND c.relkind = 'r'",
        )
        .bind(name)
        .bind(schema)
        .fetch_optional(tx.conn())
        .await?;
        let Some(table) = table else {
            lines.push(format!("{name}: missing"));
            continue;
        };
        let rls: bool = table.try_get("rls")?;
        let forced: bool = table.try_get("forced")?;
        lines.push(format!(
            "{name}: rls {}, {}",
            on(rls),
            if forced { "forced" } else { "not forced" }
        ));
        for column in sqlx::query(
            "SELECT a.attname::text AS name, format_type(a.atttypid, a.atttypmod) AS type, \
                    a.attnotnull AS not_null, a.attidentity::text AS identity, \
                    pg_get_expr(d.adbin, d.adrelid) AS default_value \
             FROM pg_attribute a \
             LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum \
             WHERE a.attrelid = format('%I.%I', $2::text, $1::text)::regclass AND a.attnum > 0 \
               AND NOT a.attisdropped \
             ORDER BY a.attnum",
        )
        .bind(name)
        .bind(schema)
        .fetch_all(tx.conn())
        .await?
        {
            let col_name: String = column.try_get("name")?;
            let col_type: String = column.try_get("type")?;
            let not_null: bool = column.try_get("not_null")?;
            let identity: String = column.try_get("identity")?;
            let default: Option<String> = column.try_get("default_value")?;
            let mut line = format!("  column {col_name} {col_type}");
            if not_null {
                line.push_str(" not null");
            }
            match identity.as_str() {
                "a" => line.push_str(" generated always as identity"),
                "d" => line.push_str(" generated by default as identity"),
                _ => {}
            }
            if let Some(default) = default {
                line.push_str(&format!(" default {default}"));
            }
            lines.push(line);
        }
        for constraint in sqlx::query(
            "SELECT conname::text AS name, pg_get_constraintdef(oid) AS def FROM pg_constraint \
             WHERE conrelid = format('%I.%I', $2::text, $1::text)::regclass ORDER BY conname",
        )
        .bind(name)
        .bind(schema)
        .fetch_all(tx.conn())
        .await?
        {
            let con_name: String = constraint.try_get("name")?;
            let def: String = constraint.try_get("def")?;
            lines.push(format!("  constraint {con_name}: {def}"));
        }
        for index in sqlx::query_scalar::<_, String>(
            "SELECT indexname::text FROM pg_indexes WHERE schemaname = $2 AND tablename = $1 \
             ORDER BY indexname",
        )
        .bind(name)
        .bind(schema)
        .fetch_all(tx.conn())
        .await?
        {
            lines.push(format!("  index {index}"));
        }
        let reloptions: String = table.try_get("reloptions")?;
        if !reloptions.is_empty() {
            lines.push(format!("  reloptions {reloptions}"));
        }
        for policy in sqlx::query(
            "SELECT polname::text AS name, polcmd::text AS command FROM pg_policy \
             WHERE polrelid = format('%I.%I', $2::text, $1::text)::regclass ORDER BY polname",
        )
        .bind(name)
        .bind(schema)
        .fetch_all(tx.conn())
        .await?
        {
            let pol_name: String = policy.try_get("name")?;
            let command: String = policy.try_get("command")?;
            lines.push(format!("  policy {pol_name} for {command}"));
        }
        for grant in sqlx::query(
            "SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' \
                         WHEN pg_get_userbyid(a.grantee) = session_user THEN 'app' \
                         ELSE pg_get_userbyid(a.grantee)::text END AS grantee, \
                    string_agg(a.privilege_type, ', ' ORDER BY a.privilege_type) AS privileges \
             FROM pg_class c, aclexplode(c.relacl) a \
             WHERE c.oid = format('%I.%I', $2::text, $1::text)::regclass AND a.grantee <> c.relowner \
               AND (a.grantee = 0 OR pg_get_userbyid(a.grantee) <> $3) \
             GROUP BY 1 ORDER BY 1",
        )
        .bind(name)
        .bind(schema)
        // The root role's grants mirror the app role's (kn-dev spec p9/03 R6), which kn-db's
        // role contract checks; the shape names the app role's only.
        .bind(kn_db::policy::ROOT_ROLE)
        .fetch_all(tx.conn())
        .await?
        {
            let grantee: String = grant.try_get("grantee")?;
            let privileges: String = grant.try_get("privileges")?;
            lines.push(format!("  grant {grantee}: {privileges}"));
        }
    }
    Ok(lines.join("\n"))
}

fn on(flag: bool) -> &'static str {
    if flag { "enabled" } else { "disabled" }
}

/// The queue tables' DDL in `schema`, the schema itself and the app role's `USAGE` on it
/// included, for a test database that needs a module's outbox (run it with
/// `TestDatabase::run_as_platform`). A module's real migration writes the same DDL out once.
pub fn tables_sql_in(schema: &SchemaName) -> String {
    let q = schema.quoted();
    format!(
        "CREATE SCHEMA {q}; \
         DO $$ BEGIN EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', '{name}', session_user); END $$; \
         SET search_path = {q}, public; {TABLES_SQL}; RESET search_path;",
        name = schema.as_str()
    )
}

/// A `sqlx::test` database with the role contract, the tenant fixture and the outbox tables,
/// and a loaded [`Outbox`].
#[derive(Debug, Clone)]
pub struct TestOutbox {
    /// The database.
    pub tdb: TestDatabase,
    /// A pool for its app role.
    pub db: Db,
    /// The loaded outbox.
    pub outbox: Outbox,
}

impl TestOutbox {
    /// Provisions the `sqlx::test` database and creates the tables as `migrate` would.
    ///
    /// # Panics
    ///
    /// When the database cannot be set up.
    pub async fn provision(pool: PgPoolOptions, connect: PgConnectOptions) -> Self {
        let tdb = TestDatabase::provision(pool, connect).await;
        tdb.run_as_platform(TENANT_FIXTURE_SQL).await;
        tdb.run_as_platform(TABLES_SQL).await;
        let db = tdb.db();
        let outbox = match Outbox::connect(&db).await {
            Ok(outbox) => outbox,
            Err(e) => panic!("load the outbox partitions: {e}"),
        };
        Self { tdb, db, outbox }
    }

    /// Creates a tenant and returns its scope.
    ///
    /// # Panics
    ///
    /// When the insert fails.
    pub async fn tenant(&self, slug: &str) -> TenantScope {
        let id = TenantId::generate();
        let schema = format!("t_{}", id.as_uuid().simple());
        let scope = match SchemaName::parse(&schema) {
            Ok(schema) => TenantScope::new(id, schema),
            Err(e) => panic!("schema name {schema}: {e}"),
        };
        let result = async {
            let mut tx = self.db.begin_platform("test: create tenant").await?;
            sqlx::query("INSERT INTO tenant (id, slug, data_schema, updated_at) VALUES ($1, $2, $3, now())")
                .bind(id.as_uuid())
                .bind(slug)
                .bind(&schema)
                .execute(tx.conn())
                .await?;
            tx.commit().await?;
            Ok::<_, kn_db::DbError>(())
        }
        .await;
        if let Err(e) = result {
            panic!("create tenant {slug}: {e}");
        }
        scope
    }

    /// Adds the queue tables in `schema` ([`tables_sql_in`]) and answers that schema's loaded
    /// outbox.
    ///
    /// # Panics
    ///
    /// When the tables cannot be created or the partitions loaded.
    pub async fn module_outbox(&self, schema: &SchemaName) -> Outbox {
        self.tdb.run_as_platform(&tables_sql_in(schema)).await;
        match Outbox::connect_in(&self.db, QueueSchema::named(schema)).await {
            Ok(outbox) => outbox,
            Err(e) => panic!("load the partitions of {schema}: {e}"),
        }
    }

    /// Rows waiting in `(outbox, platform_outbox)`.
    ///
    /// # Panics
    ///
    /// When the count fails.
    pub async fn depth(&self) -> (i64, i64) {
        self.depth_in(QueueSchema::core()).await
    }

    /// Rows waiting in the queues of `schema`, as `(tenant, platform)`.
    ///
    /// # Panics
    ///
    /// When the count fails.
    pub async fn depth_in(&self, schema: QueueSchema) -> (i64, i64) {
        let result = async {
            let mut tx = self.db.begin_platform("test: outbox depth").await?;
            let depth: (i64, i64) = sqlx::query_as(schema.sql().depth).fetch_one(tx.conn()).await?;
            tx.commit().await?;
            Ok::<_, kn_db::DbError>(depth)
        }
        .await;
        match result {
            Ok(depth) => depth,
            Err(e) => panic!("count the outbox rows: {e}"),
        }
    }
}
