//! Test support (feature `testing`; enable it in `[dev-dependencies]` only): the queue tables'
//! DDL, the check that a migrated database has the tables this crate expects, and
//! [`TestQueue`], a `sqlx::test` database with the queue tables.

use std::fmt;

use kn_db::testing::TestDatabase;
use kn_db::{Db, PlatformTx, SchemaName, TenantId, TenantScope};
use sqlx::Row as _;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use uuid::Uuid;

use crate::queue::JobQueue;

/// The queue tables' DDL: a service's queue migration is this text, written out once.
pub const TABLES_SQL: &str = include_str!("../sql/jobs.sql");

/// The tables this crate owns.
pub const QUEUE_TABLES: [&str; 2] = ["job_queue", "job_queue_dead"];

/// The expected shape: the reviewed `queue_tables` snapshot of `tests/it.rs`.
const EXPECTED_SNAPSHOT: &str = include_str!("../tests/snapshots/it__schema__queue_tables.snap");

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
        writeln!(f, "the job queue tables differ from what kn-jobs expects")?;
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

/// Checks the queue tables of a migrated database against the shape this crate expects:
/// columns, keys, indexes, row-level security and policies. Run it in the test of the repo whose
/// migration creates them.
///
/// # Panics
///
/// When the catalog cannot be read.
pub async fn check_queue_tables(tx: &mut PlatformTx<'_>, queue: &JobQueue) -> Result<(), QueueTablesMismatch> {
    let found = describe_queue_tables(tx, queue).await;
    let expected = expected_shape();
    if found == expected {
        Ok(())
    } else {
        Err(QueueTablesMismatch { expected, found })
    }
}

fn expected_shape() -> String {
    let mut parts = EXPECTED_SNAPSHOT.splitn(3, "---\n");
    let _before = parts.next();
    let _header = parts.next();
    parts.next().unwrap_or_default().trim_end().to_owned()
}

/// The queue tables as the catalog has them, one line per fact.
///
/// # Panics
///
/// When the catalog cannot be read.
pub async fn describe_queue_tables(tx: &mut PlatformTx<'_>, queue: &JobQueue) -> String {
    match describe(tx, queue.schema_name()).await {
        Ok(text) => text,
        Err(e) => panic!("read the job queue tables from the catalog: {e}"),
    }
}

async fn describe(tx: &mut PlatformTx<'_>, schema: &str) -> Result<String, sqlx::Error> {
    let mut lines = Vec::new();
    for name in QUEUE_TABLES {
        let table = sqlx::query(
            "SELECT c.relrowsecurity AS rls, c.relforcerowsecurity AS forced \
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
            if rls { "enabled" } else { "disabled" },
            if forced { "forced" } else { "not forced" }
        ));
        for column in sqlx::query(
            "SELECT a.attname::text AS name, format_type(a.atttypid, a.atttypmod) AS type, \
                    a.attnotnull AS not_null, pg_get_expr(d.adbin, d.adrelid) AS default_value \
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
            let default: Option<String> = column.try_get("default_value")?;
            let mut line = format!("  column {col_name} {col_type}");
            if not_null {
                line.push_str(" not null");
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
        for index in sqlx::query(
            "SELECT indexname::text AS name, indexdef FROM pg_indexes WHERE schemaname = $2 AND tablename = $1 \
             ORDER BY indexname",
        )
        .bind(name)
        .bind(schema)
        .fetch_all(tx.conn())
        .await?
        {
            let index_name: String = index.try_get("name")?;
            let def: String = index.try_get("indexdef")?;
            let using = def.split_once(" USING ").map_or(def.as_str(), |(_, rest)| rest);
            lines.push(format!("  index {index_name}: {using}"));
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
    }
    Ok(lines.join("\n"))
}

/// The queue tables' DDL in `schema`, the schema itself and the app role's `USAGE` on it
/// included (run it with `TestDatabase::run_as_platform`).
pub fn tables_sql_in(schema: &SchemaName) -> String {
    let q = schema.quoted();
    format!(
        "CREATE SCHEMA IF NOT EXISTS {q}; \
         DO $$ BEGIN EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', '{name}', session_user); END $$; \
         SET search_path = {q}, public; {TABLES_SQL}; RESET search_path;",
        name = schema.as_str()
    )
}

/// A `sqlx::test` database with the role contract, the tenant fixture and the queue tables.
#[derive(Debug, Clone)]
pub struct TestQueue {
    /// The database.
    pub tdb: TestDatabase,
    /// A pool for its app role.
    pub db: Db,
    /// The queue.
    pub queue: JobQueue,
}

impl TestQueue {
    /// Provisions the `sqlx::test` database and creates the tables as a migration would.
    pub async fn provision(pool: PgPoolOptions, connect: PgConnectOptions) -> Self {
        let tdb = TestDatabase::provision(pool, connect).await;
        tdb.run_as_platform(kn_outbox::testing::TENANT_FIXTURE_SQL).await;
        tdb.run_as_platform(TABLES_SQL).await;
        let db = tdb.db();
        Self {
            tdb,
            db,
            queue: JobQueue::core(),
        }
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

    /// Rows in `(job_queue, job_queue_dead)`.
    ///
    /// # Panics
    ///
    /// When the count fails.
    pub async fn depth(&self) -> (i64, i64) {
        let result = async {
            let mut tx = self.db.begin_platform("test: job queue depth").await?;
            let depth: (i64, i64) = sqlx::query_as(self.queue.sql().depth).fetch_one(tx.conn()).await?;
            tx.commit().await?;
            Ok::<_, kn_db::DbError>(depth)
        }
        .await;
        match result {
            Ok(depth) => depth,
            Err(e) => panic!("count the job queue rows: {e}"),
        }
    }

    /// One queued job as `(attempts, seconds until due, leased)`, `None` when it is gone.
    ///
    /// # Panics
    ///
    /// When the read fails.
    pub async fn job(&self, id: Uuid) -> Option<(i32, f64, bool)> {
        let result = async {
            let mut tx = self.db.begin_platform("test: job queue row").await?;
            let row: Option<(i32, f64, bool)> = sqlx::query_as(
                "SELECT attempts, extract(epoch FROM run_at - now())::float8, lease IS NOT NULL \
                 FROM job_queue WHERE id = $1",
            )
            .bind(id)
            .fetch_optional(tx.conn())
            .await?;
            tx.commit().await?;
            Ok::<_, kn_db::DbError>(row)
        }
        .await;
        match result {
            Ok(row) => row,
            Err(e) => panic!("read job {id}: {e}"),
        }
    }

    /// Makes job `id` due now, as if its backoff had passed.
    ///
    /// # Panics
    ///
    /// When the update fails.
    pub async fn make_due(&self, id: Uuid) {
        self.platform("UPDATE job_queue SET run_at = now() WHERE id = $1", id)
            .await;
    }

    /// Ends job `id`'s lease now, as if its process had died.
    ///
    /// # Panics
    ///
    /// When the update fails.
    pub async fn expire_lease(&self, id: Uuid) {
        self.platform(
            "UPDATE job_queue SET leased_until = now() - interval '1 second' WHERE id = $1 AND lease IS NOT NULL",
            id,
        )
        .await;
    }

    async fn platform(&self, sql: &'static str, id: Uuid) {
        let result = async {
            let mut tx = self.db.begin_platform("test: job queue change").await?;
            sqlx::query(sql).bind(id).execute(tx.conn()).await?;
            tx.commit().await?;
            Ok::<_, kn_db::DbError>(())
        }
        .await;
        if let Err(e) = result {
            panic!("change job {id}: {e}");
        }
    }
}
