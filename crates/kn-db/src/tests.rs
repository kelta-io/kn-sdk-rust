//! Integration tests (spec p1/02 §6). Each runs on its own `sqlx::test` database provisioned
//! with the role contract ([`TestDatabase::provision`]); [`FIXTURE`] creates a tenant table and a
//! child table that follow the conventions, as a migration would (app role, `SET ROLE
//! kn_platform`). White-box: some tests reach past the typed API (the crate-private pool) to
//! inspect what an idle session carries.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, Connection as _, Executor, PgConnection, Postgres, Row as _};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use crate::ddl::{CatalogOnDelete, ConstraintKind, names, tenant_check_expression};
use crate::tenant::quote_identifier;
use crate::testing::{Convention, Exception, TestDatabase, check_catalog, history_exceptions, predicate_only_tx};
use crate::tx::connect_options;
use crate::{
    ColumnType, Db, DbError, DbOptions, DdlOp, NodeBinding, OnDelete, ReferenceTarget, SchemaName, TableTenancy,
    TenantId, TenantScope, TenantTx, Timeouts, TreeScope, TxTimeouts,
};

/// The conventions as a migration writes them: `tenant`, `tenant_db_role` and
/// `kn_pinned_tenant()` as kn-core's `0001` has them, a tenant table `item`, its child
/// `item_line` and a platform table `platform_note`.
const FIXTURE: &str = r#"
DO $$ BEGIN
    EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE kn_platform GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %I', session_user);
    EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE kn_platform GRANT USAGE ON SCHEMAS TO %I', session_user);
END $$;

CREATE TABLE tenant (
    id uuid PRIMARY KEY,
    slug text NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL
);
ALTER TABLE tenant ENABLE ROW LEVEL SECURITY;
ALTER TABLE ONLY tenant FORCE ROW LEVEL SECURITY;

CREATE TABLE tenant_db_role (
    id uuid PRIMARY KEY,
    role_name text NOT NULL UNIQUE,
    pinned_tenant_id uuid NOT NULL REFERENCES tenant (id) ON DELETE RESTRICT,
    created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE tenant_db_role ENABLE ROW LEVEL SECURITY;
ALTER TABLE ONLY tenant_db_role FORCE ROW LEVEL SECURITY;

CREATE FUNCTION kn_pinned_tenant() RETURNS uuid
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, public
    AS $$ SELECT pinned_tenant_id FROM public.tenant_db_role WHERE role_name = session_user $$;
REVOKE ALL ON FUNCTION kn_pinned_tenant() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kn_pinned_tenant() TO PUBLIC;

CREATE POLICY tenant_isolation ON tenant FOR ALL
    USING (id = (SELECT COALESCE(kn_pinned_tenant(),
                         NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)))
    WITH CHECK (id = (SELECT COALESCE(kn_pinned_tenant(),
                              NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)));

CREATE TABLE item (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenant (id) ON DELETE RESTRICT,
    name text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL,
    UNIQUE (tenant_id, id)
);
CREATE INDEX item_tenant_name ON item (tenant_id, name);
ALTER TABLE item ENABLE ROW LEVEL SECURITY;
ALTER TABLE ONLY item FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON item FOR ALL
    USING (tenant_id = (SELECT COALESCE(kn_pinned_tenant(),
                                NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)))
    WITH CHECK (tenant_id = (SELECT COALESCE(kn_pinned_tenant(),
                                     NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)));

CREATE TABLE item_line (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenant (id) ON DELETE RESTRICT,
    item_id uuid NOT NULL,
    quantity integer NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, item_id) REFERENCES item (tenant_id, id)
);
ALTER TABLE item_line ENABLE ROW LEVEL SECURITY;
ALTER TABLE ONLY item_line FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON item_line FOR ALL
    USING (tenant_id = (SELECT COALESCE(kn_pinned_tenant(),
                                NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)))
    WITH CHECK (tenant_id = (SELECT COALESCE(kn_pinned_tenant(),
                                     NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)));

CREATE TABLE platform_note (
    id uuid PRIMARY KEY,
    body text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE platform_note ENABLE ROW LEVEL SECURITY;
ALTER TABLE ONLY platform_note FORCE ROW LEVEL SECURITY;
"#;

/// The fixture's tenant tables carry no org tree (kn-dev spec p9/03 R12: convention 8 is waived).
fn untreed(tables: &[&str]) -> Vec<Exception> {
    tables
        .iter()
        .map(|t| Exception::new(*t, Convention::TreeScoped, "a kn-db fixture table without the org tree"))
        .collect()
}

/// [`untreed`] for every table with a `tenant_id` in `schemas`.
async fn untreed_in(tx: &mut crate::PlatformTx<'_>, schemas: &[&str]) -> Vec<Exception> {
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT CASE WHEN n.nspname = 'public' THEN c.relname::text ELSE n.nspname || '.' || c.relname END \
         FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE a.attname = 'tenant_id' AND NOT a.attisdropped AND c.relkind = 'r' AND n.nspname = ANY($1)",
    )
    .bind(schemas.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    .fetch_all(tx.conn())
    .await
    .unwrap();
    untreed(&names.iter().map(String::as_str).collect::<Vec<_>>())
}

struct Fixture {
    tdb: TestDatabase,
    db: Db,
    a: TenantScope,
    b: TenantScope,
}

async fn fixture(pool: PgPoolOptions, connect: PgConnectOptions) -> Fixture {
    let tdb = TestDatabase::provision(pool, connect).await;
    tdb.run_as_platform(FIXTURE).await;
    let db = tdb.db();
    let a = tenant(&db, "a").await;
    let b = tenant(&db, "b").await;
    Fixture { tdb, db, a, b }
}

impl Fixture {
    /// A pool of one connection, so the next transaction reuses the last one's session.
    fn single(&self) -> Db {
        let mut database = self.tdb.database();
        database.pool_max = 1;
        self.tdb.db_for(&database)
    }

    /// A pool of one connection through PgBouncer in transaction mode.
    fn single_via_pgbouncer(&self) -> Db {
        let mut database = self.tdb.database_via_pgbouncer();
        database.pool_max = 1;
        self.tdb.db_for(&database)
    }
}

async fn tenant(db: &Db, slug: &str) -> TenantScope {
    let id = TenantId::generate();
    let mut tx = db.begin_platform("test: create tenant").await.unwrap();
    sqlx::query("INSERT INTO tenant (id, slug, updated_at) VALUES ($1, $2, now())")
        .bind(id.as_uuid())
        .bind(slug)
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let schema = SchemaName::parse(&format!("t_{}", id.as_uuid().simple())).unwrap();
    TenantScope::new(id, schema)
}

async fn insert_item<'c>(
    conn: impl Executor<'c, Database = Postgres>,
    tenant: Uuid,
    name: &str,
) -> Result<Uuid, DbError> {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO item (id, tenant_id, name, updated_at) VALUES ($1, $2, $3, now())")
        .bind(id)
        .bind(tenant)
        .bind(name)
        .execute(conn)
        .await?;
    Ok(id)
}

/// Inserts `count` items for `scope` in its own tenant transaction; returns their ids.
async fn items(db: &Db, scope: &TenantScope, count: usize) -> Vec<Uuid> {
    let mut tx = db.begin_tenant(scope, NodeBinding::root("test")).await.unwrap();
    let tenant = tx.tenant_predicate(TableTenancy::Tenant).value();
    let mut ids = Vec::new();
    for i in 0..count {
        ids.push(insert_item(tx.conn(), tenant, &format!("item {i}")).await.unwrap());
    }
    tx.commit().await.unwrap();
    ids
}

async fn item_tenants<'c>(conn: impl Executor<'c, Database = Postgres>) -> Vec<Uuid> {
    sqlx::query_scalar("SELECT DISTINCT tenant_id FROM item ORDER BY 1")
        .fetch_all(conn)
        .await
        .unwrap()
}

async fn count<'c>(conn: impl Executor<'c, Database = Postgres>, table: &str) -> i64 {
    let sql = format!("SELECT count(*) FROM {}", quote_identifier(table));
    sqlx::query_scalar(AssertSqlSafe(sql)).fetch_one(conn).await.unwrap()
}

/// What a session carries right now.
#[derive(Debug)]
struct Session {
    pid: i32,
    user: String,
    tenant: Option<String>,
    statement_timeout: String,
    idle_timeout: String,
}

async fn session<'c>(conn: impl Executor<'c, Database = Postgres>) -> Session {
    let row = sqlx::query(
        "SELECT pg_backend_pid() AS pid, current_user::text AS user_name, \
                current_setting('app.current_tenant_id', true) AS tenant, \
                current_setting('statement_timeout') AS statement_timeout, \
                current_setting('idle_in_transaction_session_timeout') AS idle_timeout",
    )
    .fetch_one(conn)
    .await
    .unwrap();
    Session {
        pid: row.get("pid"),
        user: row.get("user_name"),
        tenant: row.get("tenant"),
        statement_timeout: row.get("statement_timeout"),
        idle_timeout: row.get("idle_timeout"),
    }
}

/// What an unbound statement on a pooled connection sees: the session between transactions.
async fn idle(db: &Db) -> Session {
    let mut conn = db.raw_pool().acquire().await.unwrap();
    session(&mut *conn).await
}

#[track_caller]
fn assert_clean(session: &Session, app_role: &str) {
    assert!(
        matches!(session.tenant.as_deref(), None | Some("")),
        "an idle session carries no tenant: {session:?}"
    );
    assert_eq!(session.user, app_role, "an idle session is the app role: {session:?}");
    assert_eq!(session.statement_timeout, "0", "{session:?}");
    assert_eq!(session.idle_timeout, "0", "{session:?}");
}

fn sqlstate(error: &DbError) -> String {
    error.sqlstate().unwrap_or_default()
}

/// A plain connection as `role`, outside any kn transaction.
async fn connect_as(tdb: &TestDatabase, role: &str, password: &str) -> PgConnection {
    let options = connect_options(&tdb.database_as(role, password)).unwrap();
    PgConnection::connect_with(&options).await.unwrap()
}

#[sqlx::test(migrations = false)]
async fn check_catalog_names_every_violation(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let mut tx = f.db.begin_platform("test: catalog").await.unwrap();
    check_catalog(&mut tx, &["public"], &untreed(&["item", "item_line"]))
        .await
        .unwrap();
    tx.rollback().await.unwrap();

    f.tdb
        .run_as_platform(
            r#"
            CREATE TABLE no_force (id uuid PRIMARY KEY, created_at timestamptz NOT NULL DEFAULT now());
            ALTER TABLE no_force ENABLE ROW LEVEL SECURITY;

            CREATE TABLE no_policy (
                id uuid PRIMARY KEY,
                tenant_id uuid NOT NULL REFERENCES tenant (id) ON DELETE RESTRICT,
                created_at timestamptz NOT NULL DEFAULT now()
            );
            ALTER TABLE no_policy ENABLE ROW LEVEL SECURITY;
            ALTER TABLE ONLY no_policy FORCE ROW LEVEL SECURITY;

            CREATE TABLE platform_with_policy (id uuid PRIMARY KEY, created_at timestamptz NOT NULL DEFAULT now());
            ALTER TABLE platform_with_policy ENABLE ROW LEVEL SECURITY;
            ALTER TABLE ONLY platform_with_policy FORCE ROW LEVEL SECURITY;
            CREATE POLICY admin_bypass ON platform_with_policy USING (true);

            CREATE TABLE varchar_id (id varchar(36) PRIMARY KEY, created_at timestamptz NOT NULL DEFAULT now());
            ALTER TABLE varchar_id ENABLE ROW LEVEL SECURITY;
            ALTER TABLE ONLY varchar_id FORCE ROW LEVEL SECURITY;

            CREATE TABLE loose_line (
                id uuid PRIMARY KEY,
                tenant_id uuid NOT NULL REFERENCES tenant (id) ON DELETE RESTRICT,
                item_id uuid NOT NULL REFERENCES item (id),
                created_at timestamptz NOT NULL DEFAULT now()
            );
            ALTER TABLE loose_line ENABLE ROW LEVEL SECURITY;
            ALTER TABLE ONLY loose_line FORCE ROW LEVEL SECURITY;
            CREATE POLICY tenant_isolation ON loose_line FOR ALL
                USING (tenant_id = (SELECT COALESCE(kn_pinned_tenant(),
                                            NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)))
                WITH CHECK (tenant_id = (SELECT COALESCE(kn_pinned_tenant(),
                                                 NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)));

            CREATE TABLE queue_entry (
                partition integer NOT NULL,
                seq bigint NOT NULL,
                created_at timestamptz NOT NULL DEFAULT now(),
                PRIMARY KEY (partition, seq)
            );
            ALTER TABLE queue_entry ENABLE ROW LEVEL SECURITY;
            ALTER TABLE ONLY queue_entry FORCE ROW LEVEL SECURITY;
            "#,
        )
        .await;
    // The repo's exceptions: one waives queue_entry's key, one gives no reason, one waives a
    // table that does not exist.
    // Spec p2/12: in a data schema, a tenant table pins its tenant with a CHECK, never a foreign
    // key to `tenant`. `good` passes; the other three each break the rule once.
    let schema = f.a.data_schema().as_str();
    let mine = f.a.id();
    let theirs = f.b.id();
    let data_table = |table: &str, tenant_key: &str| {
        format!(
            r#"
            CREATE TABLE {schema}.{table} (
                id uuid NOT NULL, tenant_id uuid NOT NULL,
                created_at timestamptz NOT NULL DEFAULT now(),
                CONSTRAINT pk_{table} PRIMARY KEY (id),
                CONSTRAINT tk_{table} UNIQUE (tenant_id, id){tenant_key}
            );
            ALTER TABLE {schema}.{table} ENABLE ROW LEVEL SECURITY;
            ALTER TABLE ONLY {schema}.{table} FORCE ROW LEVEL SECURITY;
            CREATE POLICY tenant_isolation ON {schema}.{table} FOR ALL
                USING (tenant_id = (SELECT COALESCE(kn_pinned_tenant(),
                                            NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)))
                WITH CHECK (tenant_id = (SELECT COALESCE(kn_pinned_tenant(),
                                                 NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)));
            "#
        )
    };
    let mut data = format!("CREATE SCHEMA {schema};");
    for (table, tenant_key) in [
        (
            "good",
            format!(", CONSTRAINT ck_good_tenant CHECK (tenant_id = '{mine}'::uuid)"),
        ),
        (
            "with_foreign",
            format!(
                ", CONSTRAINT ck_with_foreign_tenant CHECK (tenant_id = '{mine}'::uuid), \
                 CONSTRAINT fk_with_foreign_tenant FOREIGN KEY (tenant_id) REFERENCES public.tenant (id) ON DELETE RESTRICT"
            ),
        ),
        ("no_check", String::new()),
        (
            "other_tenant",
            format!(", CONSTRAINT ck_other_tenant_tenant CHECK (tenant_id = '{theirs}'::uuid)"),
        ),
    ] {
        data.push_str(&data_table(table, &tenant_key));
    }
    f.tdb.run_as_platform(&data).await;
    let mut tx = f.db.begin_platform("test: catalog").await.unwrap();
    let waived: Vec<String> = ["good", "with_foreign", "no_check", "other_tenant"]
        .iter()
        .map(|t| format!("{schema}.{t}"))
        .collect();
    let waived: Vec<&str> = waived.iter().map(String::as_str).collect();
    let violations = check_catalog(&mut tx, &[schema], &untreed(&waived)).await.unwrap_err();
    tx.rollback().await.unwrap();
    let found: BTreeSet<(String, u8)> = violations
        .0
        .iter()
        .map(|v| (v.table.clone(), v.convention.number()))
        .collect();
    let expected: BTreeSet<(String, u8)> = ["with_foreign", "no_check", "other_tenant"]
        .into_iter()
        .map(|t| (format!("{schema}.{t}"), 2))
        .collect();
    assert_eq!(found, expected, "{violations}");
    let text = violations.to_string();
    for line in [
        format!("{schema}.with_foreign: has foreign key fk_with_foreign_tenant to tenant"),
        format!("{schema}.no_check: has no CHECK (tenant_id = '{mine}'::uuid)"),
        format!("{schema}.other_tenant: CHECK ck_other_tenant_tenant on tenant_id is not (tenant_id = '{mine}'::uuid)"),
    ] {
        assert!(text.contains(&line), "missing {line:?} in:\n{text}");
    }
    f.tdb.run_as_platform(&format!("DROP SCHEMA {schema} CASCADE")).await;

    let mut exceptions = vec![
        Exception::new("queue_entry", Convention::Ids, "keyed (partition, seq)"),
        Exception::new("varchar_id", Convention::Types, " "),
        Exception::new("gone", Convention::Names, "renamed long ago"),
    ];
    exceptions.extend(untreed(&["item", "item_line", "no_policy", "loose_line"]));
    let mut tx = f.db.begin_platform("test: catalog").await.unwrap();
    let violations = check_catalog(&mut tx, &["public"], &exceptions).await.unwrap_err();
    tx.rollback().await.unwrap();

    let found: BTreeSet<(&str, u8)> = violations
        .0
        .iter()
        .map(|v| (v.table.as_str(), v.convention.number()))
        .collect();
    let expected = BTreeSet::from([
        ("gone", 7),
        ("loose_line", 2),
        ("loose_line", 3),
        ("no_force", 4),
        ("no_policy", 2),
        ("no_policy", 4),
        ("platform_with_policy", 4),
        ("varchar_id", 1),
        ("varchar_id", 6),
    ]);
    assert_eq!(found, expected, "{violations}");
    let text = violations.to_string();
    for line in [
        "gone: exception waives nothing (\"renamed long ago\"); remove it (convention 7)",
        "loose_line: foreign key loose_line_item_id_fkey → item is not composite",
        "no_force: row-level security is not enabled and forced",
        "no_policy: has no tenant_isolation policy",
        "no_policy: has no UNIQUE (tenant_id, id); every tenant table keyed by id needs it (convention 2)",
        "platform_with_policy: platform table has policy admin_bypass",
        "varchar_id: key column id is character varying(36); ids are uuid",
        "varchar_id: exception gives no reason (convention 6)",
    ] {
        assert!(text.contains(line), "missing {line:?} in:\n{text}");
    }
    assert!(
        !text.contains("queue_entry"),
        "the exception waives queue_entry's key:\n{text}"
    );
    assert!(
        !text.contains("character varying(36); use text"),
        "the exception waives varchar_id's types, reason or not:\n{text}"
    );

    // Kn-dev spec p9/03 R12, C11: convention 8 on a data schema's tables, and convention 4
    // widened to the tree policies beside tenant_isolation (and no other policy). Each `tree_*`
    // table is made tree-scoped by the DDL ops (`tree_good`, `tree_up` and `tree_shared` pass),
    // then broken once; `plain` has no tree, `plain_excepted` says why.
    f.tdb.run_as_platform(reach::CLOSURE).await;
    for (table, scope) in [
        ("tree_good", TreeScope::Node { up: false }),
        ("tree_up", TreeScope::Node { up: true }),
        ("tree_shared", TreeScope::Tenant),
        ("tree_default", TreeScope::Node { up: false }),
        ("tree_no_index", TreeScope::Node { up: true }),
        ("tree_mixed", TreeScope::Node { up: false }),
        ("tree_no_root_check", TreeScope::Tenant),
        ("tree_extra_policy", TreeScope::Node { up: false }),
    ] {
        reach::tree_table(&f.db, &f.a, table, scope).await;
    }
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let mut ddl = tx.ddl(DDL_LOCK_TIMEOUT).await.unwrap();
    for table in [
        "plain",
        "plain_excepted",
        "root_write_personal",
        "root_write_shared",
        "root_write_partial",
        "root_write_mixed",
        "root_write_with_node",
    ] {
        for op in [
            DdlOp::CreateTable { table: table.into() },
            DdlOp::EnableRls { table: table.into() },
            DdlOp::CreatePolicy { table: table.into() },
        ] {
            ddl.apply(&op).await.unwrap();
        }
    }
    ddl.finish().await.unwrap();
    tx.commit().await.unwrap();
    let schema = f.a.data_schema().as_str();
    f.tdb
        .run_as_platform(&format!(
            "ALTER TABLE {schema}.tree_default ALTER COLUMN org_node_id SET DEFAULT '{mine}'::uuid; \
             DROP INDEX {schema}.no_tree_no_index; \
             CREATE POLICY org_node_tenant_insert ON {schema}.tree_mixed AS RESTRICTIVE FOR INSERT TO SESSION_USER WITH CHECK (false); \
             ALTER TABLE {schema}.tree_no_root_check DROP CONSTRAINT ck_tree_no_root_check_root; \
             CREATE POLICY sneaky ON {schema}.tree_extra_policy USING (true)"
        ))
        .await;
    // Kn-dev spec p9/05 R26: a `root-write` table carries no node and the three
    // `org_root_write_*` policies on its personal column, or `false` with none.
    let root_write = |table: &str, personal: Option<&str>, keep: &[&str]| {
        let qualified = format!("{schema}.{table}");
        let mut sql = format!("ALTER TABLE {qualified} ADD COLUMN owner_id uuid");
        for policy in crate::policy::root_write_policies(personal)
            .iter()
            .filter(|p| keep.is_empty() || keep.contains(&p.name))
        {
            sql.push_str("; ");
            sql.push_str(&policy.create(&qualified));
        }
        sql
    };
    for sql in [
        root_write("root_write_personal", Some("owner_id"), &[]),
        root_write("root_write_shared", None, &[]),
        root_write(
            "root_write_partial",
            Some("owner_id"),
            &["org_root_write_insert", "org_root_write_update"],
        ),
        format!(
            "{}; {}",
            root_write(
                "root_write_mixed",
                Some("owner_id"),
                &["org_root_write_insert", "org_root_write_update"]
            ),
            crate::policy::root_write_policies(None)[2].create(&format!("{schema}.root_write_mixed"))
        ),
        format!(
            "{}; ALTER TABLE {schema}.root_write_with_node ADD COLUMN org_node_id uuid NOT NULL",
            root_write("root_write_with_node", Some("owner_id"), &[])
        ),
    ] {
        f.tdb.run_as_platform(&sql).await;
    }
    let exceptions = [Exception::new(
        format!("{schema}.plain_excepted"),
        Convention::TreeScoped,
        "a kn-db fixture table without the org tree",
    )];
    let mut tx = f.db.begin_platform("test: catalog").await.unwrap();
    let violations = check_catalog(&mut tx, &[schema], &exceptions).await.unwrap_err();
    tx.rollback().await.unwrap();
    let found: BTreeSet<(String, u8)> = violations
        .0
        .iter()
        .map(|v| (v.table.clone(), v.convention.number()))
        .collect();
    let expected: BTreeSet<(String, u8)> = [
        ("tree_default", 8),
        ("tree_no_index", 8),
        ("tree_mixed", 8),
        ("tree_no_root_check", 8),
        ("tree_extra_policy", 4),
        ("plain", 8),
        ("root_write_partial", 8),
        ("root_write_mixed", 8),
        ("root_write_with_node", 8),
    ]
    .into_iter()
    .map(|(t, n)| (format!("{schema}.{t}"), n))
    .collect();
    assert_eq!(found, expected, "{violations}");
    let text = violations.to_string();
    for line in [
        format!("{schema}.tree_default: org_node_id is uuid (default Some("),
        format!(
            "{schema}.tree_no_index: has no node-order index no_tree_no_index on (tenant_id, org_node_id, created_at, id)"
        ),
        format!(
            "{schema}.tree_mixed: its tree policies (org_node_reach, org_node_reach_delete, org_node_reach_update, org_node_root_insert, org_node_root_update, org_node_tenant_insert) are not one tree set"
        ),
        format!("{schema}.tree_no_root_check: a tenant-scoped table has no ck_tree_no_root_check_root"),
        format!("{schema}.tree_extra_policy: has policy sneaky; a tenant table has only tenant_isolation"),
        format!("{schema}.plain: has no org_node_id uuid NOT NULL"),
        format!("{schema}.plain: has no node-order index no_plain"),
        format!("{schema}.plain: has no tree policies"),
        format!(
            "{schema}.root_write_partial: its root-write policies (org_root_write_insert, org_root_write_update) are not the root-write set"
        ),
        format!(
            "{schema}.root_write_mixed: its root-write policies (org_root_write_delete, org_root_write_insert, org_root_write_update) are not the root-write set"
        ),
        format!("{schema}.root_write_with_node: a root-write table has org_node_id"),
    ] {
        assert!(text.contains(&line), "missing {line:?} in:\n{text}");
    }
    assert_eq!(
        violations
            .0
            .iter()
            .filter(|v| v.table == format!("{schema}.tree_extra_policy"))
            .count(),
        1,
        "the tree policies themselves pass convention 4:\n{text}"
    );
}

#[sqlx::test(migrations = false)]
async fn bound_read_returns_only_own_rows(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    items(&f.db, &f.a, 3).await;
    items(&f.db, &f.b, 2).await;

    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    assert_eq!(item_tenants(tx.conn()).await, [f.a.id().as_uuid()]);
    assert_eq!(count(tx.conn(), "item").await, 3);
    let tenants: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM tenant")
        .fetch_all(tx.conn())
        .await
        .unwrap();
    assert_eq!(tenants, [f.a.id().as_uuid()], "tenant is self-scoped");
    tx.commit().await.unwrap();

    let mut tx = f.db.begin_tenant(&f.b, NodeBinding::root("test")).await.unwrap();
    assert_eq!(item_tenants(tx.conn()).await, [f.b.id().as_uuid()]);
    assert_eq!(count(tx.conn(), "item").await, 2);
    tx.commit().await.unwrap();
}

#[sqlx::test(migrations = false)]
async fn cross_tenant_update_delete_affect_zero_rows(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let b_item = items(&f.db, &f.b, 1).await[0];

    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let updated = sqlx::query("UPDATE item SET name = 'taken' WHERE id = $1")
        .bind(b_item)
        .execute(tx.conn())
        .await
        .unwrap();
    assert_eq!(updated.rows_affected(), 0);
    let deleted = sqlx::query("DELETE FROM item WHERE id = $1")
        .bind(b_item)
        .execute(tx.conn())
        .await
        .unwrap();
    assert_eq!(deleted.rows_affected(), 0);
    tx.commit().await.unwrap();

    let mut tx = f.db.begin_tenant(&f.b, NodeBinding::root("test")).await.unwrap();
    let name: String = sqlx::query_scalar("SELECT name FROM item WHERE id = $1")
        .bind(b_item)
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(name, "item 0");
    tx.commit().await.unwrap();
}

#[sqlx::test(migrations = false)]
async fn cross_tenant_insert_fails_42501(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let a_item = items(&f.db, &f.a, 1).await[0];

    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let error = insert_item(tx.conn(), f.b.id().as_uuid(), "foreign").await.unwrap_err();
    assert!(matches!(error, DbError::PermissionDenied(_)), "{error:?}");
    assert_eq!(sqlstate(&error), "42501");
    tx.rollback().await.unwrap();

    // Moving an own row to another tenant is refused by the same WITH CHECK.
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let error: DbError = sqlx::query("UPDATE item SET tenant_id = $1 WHERE id = $2")
        .bind(f.b.id().as_uuid())
        .bind(a_item)
        .execute(tx.conn())
        .await
        .unwrap_err()
        .into();
    assert!(matches!(error, DbError::PermissionDenied(_)), "{error:?}");
    tx.rollback().await.unwrap();
}

#[sqlx::test(migrations = false)]
async fn child_of_other_tenants_parent_fails_23503(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let b_item = items(&f.db, &f.b, 1).await[0];
    let line = "INSERT INTO item_line (id, tenant_id, item_id, quantity) VALUES ($1, $2, $3, 1)";

    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let error: DbError = sqlx::query(line)
        .bind(Uuid::now_v7())
        .bind(f.a.id().as_uuid())
        .bind(b_item)
        .execute(tx.conn())
        .await
        .unwrap_err()
        .into();
    assert!(matches!(error, DbError::ForeignKey { .. }), "{error:?}");
    assert_eq!(sqlstate(&error), "23503");
    tx.rollback().await.unwrap();

    // RLS does not apply to a platform transaction; the composite key still refuses.
    let mut tx = f.db.begin_platform("test: child of another tenant").await.unwrap();
    let error: DbError = sqlx::query(line)
        .bind(Uuid::now_v7())
        .bind(f.a.id().as_uuid())
        .bind(b_item)
        .execute(tx.conn())
        .await
        .unwrap_err()
        .into();
    assert!(matches!(error, DbError::ForeignKey { .. }), "{error:?}");
    tx.rollback().await.unwrap();
}

/// Every way a tenant transaction ends leaves the session as the app role, unbound, with the
/// server's default timeouts.
async fn binding_cleared(db: &Db, a: &TenantScope, app_role: &str, direct: bool) {
    let bound = a.id().to_string();

    let mut tx = db.begin_tenant(a, NodeBinding::root("test")).await.unwrap();
    let inside = session(tx.conn()).await;
    assert_eq!(inside.tenant.as_deref(), Some(bound.as_str()));
    assert_eq!(inside.statement_timeout, "30s");
    assert_eq!(inside.idle_timeout, "1min");
    tx.commit().await.unwrap();
    let after = idle(db).await;
    if direct {
        assert_eq!(after.pid, inside.pid, "a pool of one reuses the session");
    }
    assert_clean(&after, app_role);

    let mut tx = db.begin_tenant(a, NodeBinding::root("test")).await.unwrap();
    session(tx.conn()).await;
    tx.rollback().await.unwrap();
    assert_clean(&idle(db).await, app_role);

    {
        let mut tx = db.begin_tenant(a, NodeBinding::root("test")).await.unwrap();
        session(tx.conn()).await;
    }
    assert_clean(&idle(db).await, app_role);

    let (db2, a2) = (db.clone(), a.clone());
    let panicked = tokio::spawn(async move {
        let mut tx = db2.begin_tenant(&a2, NodeBinding::root("test")).await.unwrap();
        session(tx.conn()).await;
        panic!("a request handler panics with the transaction open");
    })
    .await;
    assert!(panicked.unwrap_err().is_panic());
    assert_clean(&idle(db).await, app_role);

    let cancelled = tokio::time::timeout(Duration::from_millis(200), async {
        let mut tx = db.begin_tenant(a, NodeBinding::root("test")).await.unwrap();
        sqlx::query("SELECT pg_sleep(1)").execute(tx.conn()).await.unwrap();
        tx.commit().await.unwrap();
    })
    .await;
    assert!(cancelled.is_err(), "the future is dropped mid-statement");
    assert_clean(&idle(db).await, app_role);

    let mut tx = db.begin_tenant(a, NodeBinding::root("test")).await.unwrap();
    assert_eq!(session(tx.conn()).await.tenant.as_deref(), Some(bound.as_str()));
    tx.commit().await.unwrap();
}

#[sqlx::test(migrations = false)]
async fn binding_cleared_after_commit_rollback_drop_panic_cancel(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let direct = f.single();
    binding_cleared(&direct, &f.a, f.tdb.app_role(), true).await;
    direct.close().await;
    let pgbouncer = f.single_via_pgbouncer();
    binding_cleared(&pgbouncer, &f.a, f.tdb.app_role(), false).await;
    pgbouncer.close().await;
    f.tdb.disconnect_others().await;
}

#[sqlx::test(migrations = false)]
async fn unbound_statement_reads_zero_rows_on_recycled_connection(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let db = f.single();
    items(&db, &f.a, 2).await;

    let mut tx = db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    assert_eq!(count(tx.conn(), "item").await, 2);
    let pid = session(tx.conn()).await.pid;
    tx.commit().await.unwrap();

    let mut conn = db.raw_pool().acquire().await.unwrap();
    assert_eq!(session(&mut *conn).await.pid, pid, "the same session, recycled");
    assert_eq!(count(&mut *conn, "item").await, 0);
    assert_eq!(count(&mut *conn, "tenant").await, 0);
}

#[sqlx::test(migrations = false)]
async fn non_uuid_binding_errors(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    items(&f.db, &f.a, 1).await;
    let mut conn = f.tdb.app_connection().await;
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SELECT set_config('app.current_tenant_id', 'not-a-uuid', true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    let error: DbError = sqlx::query("SELECT count(*) FROM item")
        .fetch_one(&mut *tx)
        .await
        .unwrap_err()
        .into();
    assert_eq!(
        sqlstate(&error),
        "22P02",
        "the cast fails, so nothing is read: {error:?}"
    );
}

#[sqlx::test(migrations = false)]
async fn platform_tx_sees_every_tenant(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    items(&f.db, &f.a, 2).await;
    items(&f.db, &f.b, 3).await;

    let mut tx = f.db.begin_platform("test: every tenant").await.unwrap();
    assert_eq!(tx.label(), "test: every tenant");
    let mut expected = vec![f.a.id().as_uuid(), f.b.id().as_uuid()];
    expected.sort();
    assert_eq!(item_tenants(tx.conn()).await, expected);
    assert_eq!(count(tx.conn(), "item").await, 5);
    assert_eq!(count(tx.conn(), "tenant").await, 2);
    sqlx::query("INSERT INTO platform_note (id, body) VALUES ($1, 'platform rows')")
        .bind(Uuid::now_v7())
        .execute(tx.conn())
        .await
        .unwrap();
    assert_eq!(count(tx.conn(), "platform_note").await, 1);
    tx.commit().await.unwrap();

    // Platform tables have no policy: a tenant transaction reads nothing from them.
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    assert_eq!(count(tx.conn(), "platform_note").await, 0);
    assert_eq!(count(tx.conn(), "tenant_db_role").await, 0);
    tx.commit().await.unwrap();
}

/// A login role pinned to `scope`'s tenant, with DML on every table, as a tenant's own database
/// login would have.
async fn pinned_role(f: &Fixture, scope: &TenantScope) -> (String, String) {
    let (role, password) = f.tdb.create_login_role("pinned").await;
    let mut admin = f.tdb.admin().await;
    let grant = format!(
        "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {}",
        quote_identifier(&role)
    );
    admin.execute(AssertSqlSafe(grant)).await.unwrap();
    let mut tx = f.db.begin_platform("test: pin role").await.unwrap();
    sqlx::query("INSERT INTO tenant_db_role (id, role_name, pinned_tenant_id) VALUES ($1, $2, $3)")
        .bind(Uuid::now_v7())
        .bind(&role)
        .bind(scope.id().as_uuid())
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    (role, password)
}

#[sqlx::test(migrations = false)]
async fn pinned_role_sees_only_its_tenant(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    items(&f.db, &f.a, 2).await;
    items(&f.db, &f.b, 2).await;
    let (role, password) = pinned_role(&f, &f.a).await;
    let only_a = [f.a.id().as_uuid()];

    // No binding.
    let mut conn = connect_as(&f.tdb, &role, &password).await;
    assert_eq!(item_tenants(&mut conn).await, only_a);
    let tenants: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM tenant")
        .fetch_all(&mut conn)
        .await
        .unwrap();
    assert_eq!(tenants, only_a);

    // Empty binding.
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SELECT set_config('app.current_tenant_id', '', true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert_eq!(item_tenants(&mut *tx).await, only_a);
    tx.rollback().await.unwrap();

    // Another tenant's binding: the pin wins, for reads and writes.
    let pinned = f.tdb.db_for(&f.tdb.database_as(&role, &password));
    // A pinned login is not a member of kn_org_root (kn-dev spec p9/03 B1): it binds a node.
    let mut tx = pinned
        .begin_tenant(&f.b, NodeBinding::node(Uuid::now_v7()))
        .await
        .unwrap();
    assert_eq!(item_tenants(tx.conn()).await, only_a);
    let error = insert_item(tx.conn(), f.b.id().as_uuid(), "through the pin")
        .await
        .unwrap_err();
    assert!(matches!(error, DbError::PermissionDenied(_)), "{error:?}");
    tx.rollback().await.unwrap();
}

#[sqlx::test(migrations = false)]
async fn pinned_role_cannot_read_platform_tables(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let mut tx = f.db.begin_platform("test: platform row").await.unwrap();
    sqlx::query("INSERT INTO platform_note (id, body) VALUES ($1, 'operational state')")
        .bind(Uuid::now_v7())
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (role, password) = pinned_role(&f, &f.a).await;

    let mut conn = connect_as(&f.tdb, &role, &password).await;
    assert_eq!(count(&mut conn, "platform_note").await, 0);
    assert_eq!(count(&mut conn, "tenant_db_role").await, 0);
    let error: DbError = sqlx::query("SET ROLE kn_platform")
        .execute(&mut conn)
        .await
        .unwrap_err()
        .into();
    assert_eq!(
        sqlstate(&error),
        "42501",
        "a pinned role is not a member of kn_platform"
    );

    let pinned = f.tdb.db_for(&f.tdb.database_as(&role, &password));
    let error = pinned.begin_platform("test: pinned platform").await.unwrap_err();
    assert!(matches!(error, DbError::PermissionDenied(_)), "{error:?}");
}

#[sqlx::test(migrations = false)]
async fn empty_binding_reads_and_writes_nothing(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let a_item = items(&f.db, &f.a, 2).await[0];

    for binding in ["", "unset"] {
        let mut conn = f.tdb.app_connection().await;
        let mut tx = conn.begin().await.unwrap();
        if binding.is_empty() {
            sqlx::query("SELECT set_config('app.current_tenant_id', '', true)")
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        assert_eq!(count(&mut *tx, "item").await, 0, "binding {binding:?}");
        assert_eq!(count(&mut *tx, "tenant").await, 0, "binding {binding:?}");
        let updated = sqlx::query("UPDATE item SET name = 'x' WHERE id = $1")
            .bind(a_item)
            .execute(&mut *tx)
            .await
            .unwrap();
        assert_eq!(updated.rows_affected(), 0, "binding {binding:?}");
        let deleted = sqlx::query("DELETE FROM item").execute(&mut *tx).await.unwrap();
        assert_eq!(deleted.rows_affected(), 0, "binding {binding:?}");
        let error = insert_item(&mut *tx, f.a.id().as_uuid(), "unbound").await.unwrap_err();
        assert_eq!(sqlstate(&error), "42501", "binding {binding:?}");
    }
}

#[sqlx::test(migrations = false)]
async fn platform_tx_leaves_no_session_state(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let db = f.single();
    let app_role = f.tdb.app_role();

    let mut tx = db.begin_platform("test: session state").await.unwrap();
    let inside = session(tx.conn()).await;
    assert_eq!(inside.user, "kn_platform");
    assert_eq!(inside.statement_timeout, "2min");
    assert_eq!(inside.idle_timeout, "1min");
    assert!(matches!(inside.tenant.as_deref(), None | Some("")), "{inside:?}");
    tx.commit().await.unwrap();
    let after = idle(&db).await;
    assert_eq!(after.pid, inside.pid, "a pool of one reuses the session");
    assert_clean(&after, app_role);

    let tx = db.begin_platform("test: rollback").await.unwrap();
    tx.rollback().await.unwrap();
    assert_clean(&idle(&db).await, app_role);

    {
        let mut tx = db.begin_platform("test: drop").await.unwrap();
        session(tx.conn()).await;
    }
    assert_clean(&idle(&db).await, app_role);
}

/// Frontend messages as (type byte, body).
type Messages = Arc<Mutex<Vec<(u8, Vec<u8>)>>>;

/// A TCP proxy that records every frontend message after the startup packet.
struct Proxy {
    addr: SocketAddr,
    seen: Messages,
    /// While set, once a `BEGIN` has gone through, the server's answers wait at the proxy: the
    /// `BEGIN` stays in flight.
    hold: Arc<std::sync::atomic::AtomicBool>,
    begun: Arc<std::sync::atomic::AtomicBool>,
}

impl Proxy {
    async fn start(upstream: (String, u16)) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let hold = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let begun = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let held = Arc::clone(&hold);
        let seen_begin = Arc::clone(&begun);
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let Ok(server) = TcpStream::connect((upstream.0.as_str(), upstream.1)).await else {
                    return;
                };
                let (mut from_client, mut to_client) = client.into_split();
                let (mut from_server, to_server) = server.into_split();
                let held = Arc::clone(&held);
                let to_forward = Arc::clone(&seen_begin);
                tokio::spawn(async move {
                    let seen_begin = to_forward;
                    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                    let mut buffer = vec![0_u8; 16 * 1024];
                    while let Ok(read) = from_server.read(&mut buffer).await {
                        if read == 0 {
                            break;
                        }
                        while held.load(std::sync::atomic::Ordering::SeqCst)
                            && seen_begin.load(std::sync::atomic::Ordering::SeqCst)
                        {
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                        if to_client.write_all(&buffer[..read]).await.is_err() {
                            break;
                        }
                    }
                });
                let log = Arc::clone(&log);
                let begun_by_client = Arc::clone(&seen_begin);
                tokio::spawn(async move {
                    let _ = frontend(&mut from_client, to_server, log, begun_by_client).await;
                });
            }
        });
        Self {
            addr,
            seen,
            hold,
            begun,
        }
    }

    fn take(&self) -> Vec<(u8, Vec<u8>)> {
        std::mem::take(&mut *self.seen.lock().unwrap())
    }
}

async fn frontend(
    from: &mut OwnedReadHalf,
    mut to: OwnedWriteHalf,
    log: Messages,
    begun: Arc<std::sync::atomic::AtomicBool>,
) -> std::io::Result<()> {
    // The startup packet, and an SSLRequest or GSSENCRequest before it, have no type byte.
    loop {
        let mut length = [0_u8; 4];
        from.read_exact(&mut length).await?;
        let mut body = vec![0_u8; (u32::from_be_bytes(length) as usize).saturating_sub(4)];
        from.read_exact(&mut body).await?;
        to.write_all(&length).await?;
        to.write_all(&body).await?;
        if !matches!(body.get(..4), Some([0x04, 0xd2, 0x16, 0x2f | 0x30])) {
            break;
        }
    }
    loop {
        let mut head = [0_u8; 5];
        from.read_exact(&mut head).await?;
        let length = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        let mut body = vec![0_u8; length.saturating_sub(4)];
        from.read_exact(&mut body).await?;
        if head[0] == b'Q' && body.starts_with(b"BEGIN") {
            begun.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        log.lock().unwrap().push((head[0], body.clone()));
        to.write_all(&head).await?;
        to.write_all(&body).await?;
    }
}

/// The messages a `begin_*` sent, without the pool's `Sync` ping (`test_before_acquire`).
fn sent(proxy: &Proxy) -> Vec<(char, String)> {
    proxy
        .take()
        .into_iter()
        .filter(|(kind, _)| *kind != b'S')
        .map(|(kind, body)| {
            (
                char::from(kind),
                String::from_utf8_lossy(&body).trim_end_matches('\0').to_owned(),
            )
        })
        .collect()
}

#[sqlx::test(migrations = false)]
async fn begin_is_one_message(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let proxy = Proxy::start(f.tdb.server()).await;
    let mut database = f.tdb.database_via("127.0.0.1", proxy.addr.port());
    database.pool_max = 1;
    let db = f.tdb.db_for(&database);
    db.begin_tenant(&f.a, NodeBinding::root("test"))
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();

    proxy.take();
    let tx = db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let expected = format!(
        "BEGIN; SELECT set_config('app.current_tenant_id', '{t}', true), \
         set_config('app.current_org_node', '{t}', true), \
         set_config('statement_timeout', '30000', true), \
         set_config('idle_in_transaction_session_timeout', '60000', true); \
         SET LOCAL ROLE kn_org_root",
        t = f.a.id()
    );
    assert_eq!(sent(&proxy), [('Q', expected)]);
    tx.commit().await.unwrap();

    // Kn-dev spec p9/03 R1, R3: a non-root node, same message, no role.
    proxy.take();
    let node = Uuid::now_v7();
    let tx = db.begin_tenant(&f.a, NodeBinding::node(node)).await.unwrap();
    let expected = format!(
        "BEGIN; SELECT set_config('app.current_tenant_id', '{}', true), \
         set_config('app.current_org_node', '{node}', true), \
         set_config('statement_timeout', '30000', true), \
         set_config('idle_in_transaction_session_timeout', '60000', true)",
        f.a.id()
    );
    assert_eq!(sent(&proxy), [('Q', expected)]);
    tx.commit().await.unwrap();

    // Kn-dev spec p9/07 R14: a non-root node with its user, the user's setting too; at the root
    // the user is never set.
    proxy.take();
    let user = Uuid::now_v7();
    let tx = db
        .begin_tenant(&f.a, NodeBinding::node_of_user(node, user))
        .await
        .unwrap();
    let expected = format!(
        "BEGIN; SELECT set_config('app.current_tenant_id', '{}', true), \
         set_config('app.current_org_node', '{node}', true), \
         set_config('app.current_user_id', '{user}', true), \
         set_config('statement_timeout', '30000', true), \
         set_config('idle_in_transaction_session_timeout', '60000', true)",
        f.a.id()
    );
    assert_eq!(sent(&proxy), [('Q', expected)]);
    tx.commit().await.unwrap();

    // Kn-dev spec p9/06 R3: a non-root node with its assignment (and its user), each setting;
    // the assignment's follows the user's.
    proxy.take();
    let assignment = Uuid::now_v7();
    let tx = db
        .begin_tenant(&f.a, NodeBinding::assigned(node, assignment).with_user(user))
        .await
        .unwrap();
    let expected = format!(
        "BEGIN; SELECT set_config('app.current_tenant_id', '{}', true), \
         set_config('app.current_org_node', '{node}', true), \
         set_config('app.current_user_id', '{user}', true), \
         set_config('app.current_org_assignment', '{assignment}', true), \
         set_config('statement_timeout', '30000', true), \
         set_config('idle_in_transaction_session_timeout', '60000', true)",
        f.a.id()
    );
    assert_eq!(sent(&proxy), [('Q', expected)]);
    tx.commit().await.unwrap();

    // At the root neither the user nor the assignment is set.
    proxy.take();
    let tx = db
        .begin_tenant(&f.a, NodeBinding::assigned(f.a.id().as_uuid(), assignment))
        .await
        .unwrap();
    let expected = format!(
        "BEGIN; SELECT set_config('app.current_tenant_id', '{t}', true), \
         set_config('app.current_org_node', '{t}', true), \
         set_config('statement_timeout', '30000', true), \
         set_config('idle_in_transaction_session_timeout', '60000', true); \
         SET LOCAL ROLE kn_org_root",
        t = f.a.id()
    );
    assert_eq!(sent(&proxy), [('Q', expected)]);
    tx.commit().await.unwrap();

    proxy.take();
    let tx = db
        .begin_tenant(&f.a, NodeBinding::node_of_user(f.a.id().as_uuid(), user))
        .await
        .unwrap();
    let expected = format!(
        "BEGIN; SELECT set_config('app.current_tenant_id', '{t}', true), \
         set_config('app.current_org_node', '{t}', true), \
         set_config('statement_timeout', '30000', true), \
         set_config('idle_in_transaction_session_timeout', '60000', true); \
         SET LOCAL ROLE kn_org_root",
        t = f.a.id()
    );
    assert_eq!(sent(&proxy), [('Q', expected)]);
    tx.commit().await.unwrap();

    proxy.take();
    let tx = db.begin_tenant_read(&f.a, NodeBinding::root("test")).await.unwrap();
    let expected = format!(
        "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; \
         SELECT set_config('app.current_tenant_id', '{t}', true), \
         set_config('app.current_org_node', '{t}', true), \
         set_config('statement_timeout', '30000', true), \
         set_config('idle_in_transaction_session_timeout', '60000', true); \
         SET LOCAL ROLE kn_org_root",
        t = f.a.id()
    );
    assert_eq!(sent(&proxy), [('Q', expected)]);
    tx.commit().await.unwrap();

    proxy.take();
    let tx = db.begin_platform("test: one message").await.unwrap();
    let expected = "BEGIN; SET LOCAL ROLE kn_platform; \
                    SELECT set_config('statement_timeout', '120000', true), \
                    set_config('idle_in_transaction_session_timeout', '60000', true)";
    assert_eq!(sent(&proxy), [('Q', expected.to_owned())]);
    tx.commit().await.unwrap();
}

/// A caller dropped while its `BEGIN` is in flight (an abandoned request) must not leave a
/// transaction open on the pooled connection: sqlx counts the transaction only once `BEGIN` is
/// answered, so it queues no rollback for it. Every `BEGIN` sent is ended by a `COMMIT` or a
/// `ROLLBACK`.
#[sqlx::test(migrations = false)]
async fn a_dropped_begin_is_rolled_back(pool: PgPoolOptions, connect: PgConnectOptions) {
    use std::sync::atomic::Ordering;
    let f = fixture(pool, connect).await;
    let proxy = Proxy::start(f.tdb.server()).await;
    let mut database = f.tdb.database_via("127.0.0.1", proxy.addr.port());
    database.pool_max = 1;
    let db = f.tdb.db_for(&database);
    db.begin_tenant(&f.a, NodeBinding::root("test"))
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();
    proxy.take();

    // The BEGIN is on the wire and unanswered when its caller goes away.
    proxy.begun.store(false, Ordering::SeqCst);
    proxy.hold.store(true, Ordering::SeqCst);
    let mut begin = Box::pin(db.begin_tenant(&f.a, NodeBinding::root("test")));
    let mut queries = Vec::new();
    for _ in 0..200 {
        let _ = futures::poll!(begin.as_mut());
        queries.extend(sent(&proxy).into_iter().filter(|(kind, _)| *kind == 'Q'));
        if queries.iter().any(|(_, text)| text.starts_with("BEGIN")) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        queries.iter().any(|(_, text)| text.starts_with("BEGIN")),
        "the BEGIN was sent"
    );
    drop(begin);
    proxy.hold.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(300)).await;

    // The pool's one connection works, in a transaction of its own.
    let tx = db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    tx.commit().await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    queries.extend(sent(&proxy).into_iter().filter(|(kind, _)| *kind == 'Q'));
    let began = queries.iter().filter(|(_, q)| q.starts_with("BEGIN")).count();
    let ended = queries.iter().filter(|(_, q)| q == "ROLLBACK" || q == "COMMIT").count();
    assert_eq!(began, ended, "every BEGIN is ended: {queries:?}");
}

#[sqlx::test(migrations = false)]
async fn statement_timeout_cancels_and_frees_connection(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let mut database = f.tdb.database();
    database.pool_max = 1;
    let options = DbOptions {
        min_idle: 0,
        tenant_statement_timeout: Duration::from_millis(300),
        acquire_timeout: Duration::from_secs(5),
        ..DbOptions::default()
    };
    let db = Db::connect(&database, options).unwrap();

    let mut tx = db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let started = Instant::now();
    let error: DbError = sqlx::query("SELECT pg_sleep(30)")
        .execute(tx.conn())
        .await
        .unwrap_err()
        .into();
    assert!(matches!(error, DbError::StatementTimeout), "{error:?}");
    assert!(started.elapsed() < Duration::from_secs(5), "cancelled at the limit");
    drop(tx);

    let started = Instant::now();
    let mut tx = db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the connection is free again"
    );
    assert_eq!(count(tx.conn(), "item").await, 0);
    tx.commit().await.unwrap();

    // Waiting for a pooled connection past acquire_timeout is its own error.
    let options = DbOptions {
        min_idle: 0,
        acquire_timeout: Duration::from_millis(200),
        ..DbOptions::default()
    };
    let db = Db::connect(&database, options).unwrap();
    let held = db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let error = db.begin_tenant(&f.b, NodeBinding::root("test")).await.unwrap_err();
    assert!(matches!(error, DbError::PoolTimeout), "{error:?}");
    drop(held);
}

/// The plan of a by-tenant read in `tx`, with sequential scans priced out.
async fn plan(tx: &mut TenantTx<'_>) -> String {
    sqlx::query("SET LOCAL enable_seqscan = off")
        .execute(tx.conn())
        .await
        .unwrap();
    let predicate = tx.tenant_predicate(TableTenancy::Tenant);
    let sql = format!(
        "EXPLAIN (COSTS OFF) SELECT name FROM item WHERE {} ORDER BY name",
        predicate.sql(1)
    );
    let rows: Vec<String> = sqlx::query_scalar(AssertSqlSafe(sql))
        .bind(predicate.value())
        .fetch_all(tx.conn())
        .await
        .unwrap();
    rows.join("\n")
}

/// Timeouts from a provider that changes between transactions and differs per tenant, as
/// slice 04's settings registry will.
struct TestTimeouts {
    statement_ms: Mutex<u64>,
    b: TenantId,
}

impl TxTimeouts for TestTimeouts {
    fn tenant(&self, scope: &TenantScope) -> Timeouts {
        let ms = *self.statement_ms.lock().unwrap();
        let ms = if scope.id() == self.b { ms * 2 } else { ms };
        Timeouts {
            acquire: Duration::from_secs(5),
            statement: Duration::from_millis(ms),
            idle_in_transaction: Duration::from_millis(ms + 1),
        }
    }

    fn platform(&self, label: &'static str) -> Timeouts {
        assert_eq!(label, "test: timeouts");
        Timeouts {
            acquire: Duration::from_secs(5),
            statement: Duration::from_millis(*self.statement_ms.lock().unwrap() * 3),
            idle_in_transaction: Duration::ZERO,
        }
    }
}

async fn settings(conn: impl Executor<'_, Database = Postgres>) -> (String, String) {
    let row = sqlx::query(
        "SELECT current_setting('statement_timeout') AS statement, \
                current_setting('idle_in_transaction_session_timeout') AS idle",
    )
    .fetch_one(conn)
    .await
    .unwrap();
    (row.get("statement"), row.get("idle"))
}

#[sqlx::test(migrations = false)]
async fn timeouts_are_read_at_every_begin(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let provider = Arc::new(TestTimeouts {
        statement_ms: Mutex::new(1500),
        b: f.b.id(),
    });
    let db = f.db.clone().with_timeouts(provider.clone());

    let mut tx = db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    assert_eq!(settings(tx.conn()).await, ("1500ms".into(), "1501ms".into()));
    tx.rollback().await.unwrap();
    let mut tx = db.begin_tenant(&f.b, NodeBinding::root("test")).await.unwrap();
    assert_eq!(settings(tx.conn()).await, ("3s".into(), "3001ms".into()), "per tenant");
    tx.rollback().await.unwrap();
    let mut tx = db.begin_platform("test: timeouts").await.unwrap();
    assert_eq!(
        settings(tx.conn()).await,
        ("4500ms".into(), "1ms".into()),
        "0 becomes 1 ms"
    );
    tx.rollback().await.unwrap();

    *provider.statement_ms.lock().unwrap() = 2000;
    let mut tx = db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    assert_eq!(settings(tx.conn()).await, ("2s".into(), "2001ms".into()), "read again");
    tx.rollback().await.unwrap();

    // The pool it came from keeps DbOptions' defaults (Q4).
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    assert_eq!(settings(tx.conn()).await, ("30s".into(), "1min".into()));
    tx.rollback().await.unwrap();
}

#[sqlx::test(migrations = false)]
async fn predicate_gives_index_scan(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let mut tx = f.db.begin_platform("test: seed").await.unwrap();
    for scope in [&f.a, &f.b] {
        sqlx::query(
            "INSERT INTO item (id, tenant_id, name, updated_at) \
             SELECT gen_random_uuid(), $1, 'item ' || g, now() FROM generate_series(1, 2000) g",
        )
        .bind(scope.id().as_uuid())
        .execute(tx.conn())
        .await
        .unwrap();
    }
    sqlx::query("ANALYZE item").execute(tx.conn()).await.unwrap();
    tx.commit().await.unwrap();

    let index_cond = |plan: &str| {
        plan.lines()
            .any(|line| line.contains("Index Cond") && line.contains("tenant_id = "))
    };
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let with_rls = plan(&mut tx).await;
    tx.rollback().await.unwrap();
    assert!(index_cond(&with_rls), "RLS and the predicate:\n{with_rls}");

    let mut tx = predicate_only_tx(&f.db, &f.a, NodeBinding::root("test")).await.unwrap();
    let predicate_only = plan(&mut tx).await;
    tx.rollback().await.unwrap();
    assert!(index_cond(&predicate_only), "the predicate alone:\n{predicate_only}");
}

#[sqlx::test(migrations = false)]
async fn predicate_only_tx_isolates_by_the_predicate_alone(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    items(&f.db, &f.a, 2).await;
    items(&f.db, &f.b, 3).await;

    let mut tx = predicate_only_tx(&f.db, &f.a, NodeBinding::root("test")).await.unwrap();
    assert_eq!(tx.tenant(), f.a.id());
    assert_eq!(count(tx.conn(), "item").await, 5, "RLS does not apply");
    let predicate = tx.tenant_predicate(TableTenancy::Tenant);
    let sql = format!("SELECT count(*) FROM item WHERE {}", predicate.sql(1));
    let own: i64 = sqlx::query_scalar(AssertSqlSafe(sql))
        .bind(predicate.value())
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(own, 2, "only the predicate isolates");
    tx.rollback().await.unwrap();
}

/// A migrations directory with `files` (name, SQL), for [`crate::migrate::Migrations`].
struct MigrationsDir(std::path::PathBuf);

impl MigrationsDir {
    fn new(files: &[(&str, &str)]) -> Self {
        let dir = std::env::temp_dir().join(format!("kn-db-migrations-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        for (name, sql) in files {
            std::fs::write(dir.join(name), sql).unwrap();
        }
        Self(dir)
    }

    async fn set(&self, repo: &'static str) -> crate::migrate::Migrations {
        let migrator = crate::migrate::Migrator::new(self.0.as_path()).await.unwrap();
        crate::migrate::Migrations::new(repo, migrator)
    }
}

impl Drop for MigrationsDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const WIDGET: (&str, &str) = (
    "0001_widget.sql",
    "CREATE TABLE widget (id uuid PRIMARY KEY, created_at timestamptz NOT NULL DEFAULT now());
     ALTER TABLE widget ENABLE ROW LEVEL SECURITY;
     ALTER TABLE ONLY widget FORCE ROW LEVEL SECURITY;",
);

const GADGET: (&str, &str) = (
    "0002_gadget.sql",
    "CREATE TABLE gadget (id uuid PRIMARY KEY, created_at timestamptz NOT NULL DEFAULT now());
     ALTER TABLE gadget ENABLE ROW LEVEL SECURITY;
     ALTER TABLE ONLY gadget FORCE ROW LEVEL SECURITY;",
);

#[sqlx::test(migrations = false)]
async fn migrate_applies_as_platform_then_schema_is_current(pool: PgPoolOptions, connect: PgConnectOptions) {
    use crate::migrate::{SchemaCheckError, check_schema, run};

    let tdb = TestDatabase::provision(pool, connect).await;
    let dir = MigrationsDir::new(&[WIDGET]);
    let set = dir.set("test").await;
    let options = DbOptions::default();
    let db = tdb.db();
    let error = check_schema(&db, &set, "kn-test migrate").await.unwrap_err();
    assert_eq!(error.to_string(), "schema behind: run `kn-test migrate` (missing 0001)");

    let report = run(&tdb.database(), std::slice::from_ref(&set), &[], &options)
        .await
        .unwrap();
    assert_eq!(report.applied, [("test", 1, "widget".to_owned())]);
    let again = run(&tdb.database(), std::slice::from_ref(&set), &[], &options)
        .await
        .unwrap();
    assert!(again.applied.is_empty(), "a second run applies nothing: {again:?}");
    check_schema(&db, &set, "kn-test migrate").await.unwrap();

    let mut admin = tdb.admin().await;
    let owners: Vec<String> = sqlx::query_scalar(
        "SELECT pg_get_userbyid(relowner)::text FROM pg_class \
         WHERE relname IN ('widget', '_kn_migrations_test') ORDER BY relname",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    assert_eq!(owners, ["kn_platform", "kn_platform"], "migrations run as kn_platform");
    let mut tx = db.begin_platform("test: catalog").await.unwrap();
    check_catalog(&mut tx, &["public"], &history_exceptions(std::slice::from_ref(&set)))
        .await
        .unwrap();
    tx.rollback().await.unwrap();

    // The history is a platform table: outside a platform transaction the app role reads
    // nothing from it (no rows under RLS, or no grant at all: sqlx creates it before any
    // migration sets default privileges).
    let mut conn = tdb.app_connection().await;
    let read: Result<i64, DbError> = sqlx::query_scalar("SELECT count(*) FROM _kn_migrations_test")
        .fetch_one(&mut conn)
        .await
        .map_err(DbError::from);
    assert!(
        matches!(&read, Ok(0)) || read.as_ref().is_err_and(|e| sqlstate(e) == "42501"),
        "{read:?}"
    );

    // A newer binary embeds 0002: its check fails until migrate runs; the older one's passes.
    let newer_dir = MigrationsDir::new(&[WIDGET, GADGET]);
    let newer = newer_dir.set("test").await;
    let error = check_schema(&db, &newer, "kn-test migrate").await.unwrap_err();
    assert!(
        matches!(&error, SchemaCheckError::Behind(b) if b.missing == [2]),
        "{error:?}"
    );
    let report = run(&tdb.database(), std::slice::from_ref(&newer), &[], &options)
        .await
        .unwrap();
    assert_eq!(report.applied, [("test", 2, "gadget".to_owned())]);
    check_schema(&db, &newer, "kn-test migrate").await.unwrap();
    check_schema(&db, &set, "kn-test migrate").await.unwrap();
    run(&tdb.database(), std::slice::from_ref(&set), &[], &options)
        .await
        .unwrap();
}

#[sqlx::test(migrations = false)]
async fn concurrent_migrate_runs_apply_once(pool: PgPoolOptions, connect: PgConnectOptions) {
    let tdb = TestDatabase::provision(pool, connect).await;
    let dir = MigrationsDir::new(&[WIDGET, GADGET]);
    let (one, two) = (dir.set("test").await, dir.set("test").await);
    let options = DbOptions::default();
    let database = tdb.database();
    let (a, b) = tokio::join!(
        crate::migrate::run(&database, std::slice::from_ref(&one), &[], &options),
        crate::migrate::run(&database, std::slice::from_ref(&two), &[], &options),
    );
    let applied = a.unwrap().applied.len() + b.unwrap().applied.len();
    assert_eq!(applied, 2, "each migration applied once");
    let mut admin = tdb.admin().await;
    assert_eq!(count(&mut admin, "_kn_migrations_test").await, 2);
}

/// Like kn-core's `0001`: every table `kn_platform` creates from now on is the app role's to use.
const DEFAULT_GRANTS: (&str, &str) = (
    "0001_default_grants.sql",
    "DO $$ BEGIN
       EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE kn_platform \
                       GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %I', session_user);
     END $$;",
);

#[sqlx::test(migrations = false)]
async fn app_role_cannot_write_any_history_table(pool: PgPoolOptions, connect: PgConnectOptions) {
    let tdb = TestDatabase::provision(pool, connect).await;
    // `core`'s history exists before its 0001 sets the default privileges; `module`'s is created
    // after, so without the revoke it would get them.
    let core_dir = MigrationsDir::new(&[DEFAULT_GRANTS]);
    let module_dir = MigrationsDir::new(&[WIDGET]);
    let sets = [core_dir.set("core").await, module_dir.set("module").await];
    crate::migrate::run(&tdb.database(), &sets, &[], &DbOptions::default())
        .await
        .unwrap();

    let mut admin = tdb.admin().await;
    let privileged = |table: &str| {
        format!(
            "SELECT has_table_privilege('{}', '{table}', 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE')",
            tdb.app_role()
        )
    };
    let widget: bool = sqlx::query_scalar(AssertSqlSafe(privileged("widget")))
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert!(widget, "the default privileges apply to the module's tables");
    let mut conn = tdb.app_connection().await;
    for table in ["_kn_migrations_core", "_kn_migrations_module"] {
        let any: bool = sqlx::query_scalar(AssertSqlSafe(privileged(table)))
            .fetch_one(&mut admin)
            .await
            .unwrap();
        assert!(!any, "the app role has a privilege on {table}");
        let insert = format!(
            "INSERT INTO {table} (version, description, success, checksum, execution_time) \
             VALUES (9999, 'forged', true, '\\x00'::bytea, 0)"
        );
        let error = conn.execute(AssertSqlSafe(insert)).await.unwrap_err();
        assert_eq!(sqlstate(&DbError::from(error)), "42501", "{table}");
    }
    // Every run revokes again, whatever granted it in between.
    let grant = format!(
        "GRANT ALL ON _kn_migrations_module TO {}",
        quote_identifier(tdb.app_role())
    );
    admin.execute(AssertSqlSafe(grant)).await.unwrap();
    crate::migrate::run(&tdb.database(), &sets, &[], &DbOptions::default())
        .await
        .unwrap();
    let any: bool = sqlx::query_scalar(AssertSqlSafe(privileged("_kn_migrations_module")))
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert!(!any, "a rerun revokes the grant");
}

#[sqlx::test(migrations = false)]
async fn migrate_checks_the_role_contract(pool: PgPoolOptions, connect: PgConnectOptions) {
    use crate::migrate::{MigrateError, run};

    let tdb = TestDatabase::provision(pool, connect).await;
    let dir = MigrationsDir::new(&[WIDGET]);
    let set = dir.set("test").await;
    let options = DbOptions::default();

    let error = run(&tdb.superuser_database(), std::slice::from_ref(&set), &[], &options)
        .await
        .unwrap_err();
    let lines = error.lines();
    assert!(matches!(error, MigrateError::RoleContract(_)), "{error:?}");
    assert!(lines.iter().any(|l| l.contains("is a superuser")), "{lines:?}");

    let (role, password) = tdb.create_login_role("plain").await;
    let error = run(
        &tdb.database_as(&role, &password),
        std::slice::from_ref(&set),
        &[],
        &options,
    )
    .await
    .unwrap_err();
    let lines = error.lines();
    assert!(
        lines.iter().any(|l| l.contains("is not a member of kn_platform")),
        "{lines:?}"
    );

    let mut admin = tdb.admin().await;
    let sql = format!("ALTER ROLE {} INHERIT", quote_identifier(tdb.app_role()));
    admin.execute(AssertSqlSafe(sql)).await.unwrap();
    let error = run(&tdb.database(), std::slice::from_ref(&set), &[], &options)
        .await
        .unwrap_err();
    assert_eq!(
        error.lines(),
        [format!(
            "role contract: the app role {} inherits kn_platform's privileges; it must be NOINHERIT",
            tdb.app_role()
        )]
    );
    let exists: bool = sqlx::query_scalar("SELECT to_regclass('widget') IS NOT NULL")
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert!(!exists, "nothing is migrated when the contract is broken");
}

#[sqlx::test(migrations = false)]
async fn migrate_steps_run_in_order_and_collect_failures(pool: PgPoolOptions, connect: PgConnectOptions) {
    use crate::migrate::{Failures, MigrateError, Step, run};

    let tdb = TestDatabase::provision(pool, connect).await;
    let dir = MigrationsDir::new(&[WIDGET]);
    let set = dir.set("test").await;
    let options = DbOptions::default();
    let insert = Step::new("insert a widget", |db| {
        Box::pin(async move {
            let mut tx = db.begin_platform("insert a widget").await?;
            sqlx::query("INSERT INTO widget (id) VALUES ($1)")
                .bind(Uuid::now_v7())
                .execute(tx.conn())
                .await
                .map_err(DbError::from)?;
            tx.commit().await?;
            Ok(())
        })
    });
    // One platform transaction per item: the first commits, the others fail and roll back, and
    // the step reports every failure.
    let check = Step::new("check every tenant", |db| {
        Box::pin(async move {
            let mut failures = Failures::new();
            for tenant in ["a", "b", "c"] {
                let mut tx = db.begin_platform("check every tenant").await?;
                sqlx::query("INSERT INTO widget (id) VALUES ($1)")
                    .bind(Uuid::now_v7())
                    .execute(tx.conn())
                    .await
                    .map_err(DbError::from)?;
                if tenant == "a" {
                    tx.commit().await?;
                } else {
                    tx.rollback().await?;
                    failures.push(format!("tenant {tenant}: package missing"));
                }
            }
            failures.into_result()
        })
    });

    let error = run(&tdb.database(), std::slice::from_ref(&set), &[insert, check], &options)
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            MigrateError::Step {
                step: "check every tenant",
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(
        error.lines(),
        [
            "step check every tenant: tenant b: package missing",
            "step check every tenant: tenant c: package missing",
        ]
    );
    let mut admin = tdb.admin().await;
    assert_eq!(
        count(&mut admin, "widget").await,
        2,
        "each step keeps what it committed: the first step's row and tenant a's"
    );
}

// ---------------------------------------------------------------------------------------------
// The DDL session (spec p1/07 Q4)

const DDL_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// The ops that create a user table with its row-level security and policy.
fn user_table_ops(table: &str) -> Vec<DdlOp> {
    vec![
        DdlOp::CreateTable { table: table.into() },
        DdlOp::EnableRls { table: table.into() },
        DdlOp::CreatePolicy { table: table.into() },
    ]
}

async fn current_user(tx: &mut TenantTx<'_>) -> String {
    sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(tx.conn())
        .await
        .unwrap()
}

async fn schema_exists(f: &Fixture, schema: &SchemaName) -> bool {
    let mut admin = f.tdb.admin().await;
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = $1)")
        .bind(schema.as_str())
        .fetch_one(&mut admin)
        .await
        .unwrap()
}

/// Spec p1/07 Q4: a session changes only the transaction's own data schema, renders the
/// template, references a user table or a `public` tenant table by `(tenant_id, id)`, and gives
/// the app role back on `finish`. Its tables pass the conventions (Q7: `check_catalog` on a
/// data schema).
#[sqlx::test(migrations = false)]
async fn ddl_session_only_in_own_schema(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let app_role = current_user(&mut tx).await;
    {
        let mut ddl = tx.ddl(DDL_LOCK_TIMEOUT).await.unwrap();
        assert_eq!(ddl.schema(), f.a.data_schema());
        let mut ops = vec![DdlOp::CreateSchema];
        ops.extend(user_table_ops("customers"));
        ops.extend(user_table_ops("orders"));
        ops.extend([
            DdlOp::AddColumn {
                table: "orders".into(),
                column: "title".into(),
                column_type: ColumnType::Text,
            },
            DdlOp::AddColumn {
                table: "orders".into(),
                column: "customer".into(),
                column_type: ColumnType::Uuid,
            },
            DdlOp::AddReference {
                table: "orders".into(),
                column: "customer".into(),
                target: ReferenceTarget::UserTable("customers".into()),
                on_delete: OnDelete::Cascade,
            },
            DdlOp::CreateIndex {
                table: "orders".into(),
                column: "customer".into(),
                unique: false,
                scope: crate::UniqueScope::Tenant,
            },
            DdlOp::AddColumn {
                table: "orders".into(),
                column: "item".into(),
                column_type: ColumnType::Uuid,
            },
            DdlOp::AddReference {
                table: "orders".into(),
                column: "item".into(),
                target: ReferenceTarget::PublicTable("item".into()),
                on_delete: OnDelete::SetNull,
            },
        ]);
        for op in &ops {
            ddl.apply(op).await.unwrap();
        }
        // A name that tries to leave the schema never reaches the database.
        let escape = DdlOp::CreateTable {
            table: "x\".\"public\".\"evil".into(),
        };
        assert!(matches!(ddl.apply(&escape).await, Err(DbError::InvalidName { .. })));

        let catalog = ddl.catalog().await.unwrap();
        assert!(catalog.schema_exists);
        assert_eq!(catalog.tables.keys().collect::<Vec<_>>(), ["customers", "orders"]);
        let orders = &catalog.tables["orders"];
        assert_eq!(orders.owner, "kn_platform");
        assert!(orders.rls_enabled && orders.rls_forced);
        assert!(orders.policy(names::POLICY).unwrap().contract_form);
        let columns: Vec<(&str, &str, bool)> = orders
            .columns
            .iter()
            .map(|c| (c.name.as_str(), c.data_type.as_str(), c.not_null))
            .collect();
        assert_eq!(
            columns,
            [
                ("id", "uuid", true),
                ("tenant_id", "uuid", true),
                ("created_at", "timestamp with time zone", true),
                ("created_by", "uuid", false),
                ("updated_at", "timestamp with time zone", true),
                ("updated_by", "uuid", false),
                ("erased_at", "timestamp with time zone", false),
                ("title", "text", false),
                ("customer", "uuid", false),
                ("item", "uuid", false),
            ]
        );
        // Spec p2/12: no foreign key to `tenant`; the CHECK pins the session's tenant.
        assert!(
            orders
                .constraints
                .iter()
                .all(|c| c.references != Some(("public".to_owned(), "tenant".to_owned()))),
            "{orders:?}"
        );
        let ck = orders.constraint("ck_orders_tenant").unwrap();
        assert_eq!(ck.kind, ConstraintKind::Check);
        assert_eq!(ck.expression, Some(tenant_check_expression(f.a.id())));
        let tk = orders.constraint("tk_orders").unwrap();
        assert_eq!(
            (tk.kind, tk.columns.clone()),
            (ConstraintKind::Unique, vec!["tenant_id".to_owned(), "id".to_owned()])
        );
        let customer = orders.constraint("fk_orders_customer").unwrap();
        assert_eq!(
            customer.references,
            Some((f.a.data_schema().as_str().to_owned(), "customers".to_owned()))
        );
        assert_eq!(customer.on_delete, Some(CatalogOnDelete::Cascade));
        let item = orders.constraint("fk_orders_item").unwrap();
        assert_eq!(item.references, Some(("public".to_owned(), "item".to_owned())));
        assert_eq!(item.on_delete, Some(CatalogOnDelete::SetNull));
        assert_eq!(item.set_null_columns, ["item"]);
        assert!(orders.index("ix_orders_customer").is_some_and(|i| !i.unique));
        ddl.finish().await.unwrap();
    }
    assert!(!tx.is_poisoned());
    assert_eq!(current_user(&mut tx).await, app_role, "finish gives the app role back");
    let orders = tx.user_table("orders").unwrap().quoted();
    let tenant = tx.tenant().as_uuid();
    sqlx::query(AssertSqlSafe(format!(
        "INSERT INTO {orders} (id, tenant_id, updated_at, title) VALUES ($1, $2, now(), 'first')"
    )))
    .bind(Uuid::now_v7())
    .bind(tenant)
    .execute(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(
        !schema_exists(&f, f.b.data_schema()).await,
        "only the bound tenant's schema"
    );

    // Row-level security applies to the user table: tenant b reads none of a's rows.
    let mut tx = f.db.begin_tenant(&f.b, NodeBinding::root("test")).await.unwrap();
    let rows: i64 = sqlx::query_scalar(AssertSqlSafe(format!("SELECT count(*) FROM {orders}")))
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(rows, 0);
    tx.rollback().await.unwrap();

    let mut tx = f.db.begin_platform("test: catalog").await.unwrap();
    let waived = untreed_in(&mut tx, &["public", f.a.data_schema().as_str()]).await;
    check_catalog(&mut tx, &["public", f.a.data_schema().as_str()], &waived)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
}

/// P2.15: closed DDL creates a real native text array; the catalog and bound values preserve
/// null versus empty, ordered elements, duplicates and codes containing commas.
#[sqlx::test(migrations = false)]
async fn ddl_text_array_catalog_and_values(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    {
        let mut ddl = tx.ddl(DDL_LOCK_TIMEOUT).await.unwrap();
        let mut ops = vec![DdlOp::CreateSchema];
        ops.extend(user_table_ops("picklists"));
        ops.push(DdlOp::AddColumn {
            table: "picklists".into(),
            column: "choices".into(),
            column_type: ColumnType::TextArray,
        });
        for op in &ops {
            ddl.apply(op).await.unwrap();
        }
        let catalog = ddl.catalog().await.unwrap();
        let choices = catalog.tables["picklists"].column("choices").unwrap();
        assert_eq!(choices.data_type, "text[]");
        assert_eq!(
            ColumnType::from_catalog(&choices.data_type),
            Some(ColumnType::TextArray)
        );
        ddl.finish().await.unwrap();
    }
    let table = tx.user_table("picklists").unwrap().quoted();
    let tenant = tx.tenant().as_uuid();
    for value in [
        None,
        Some(Vec::new()),
        Some(vec!["a,b".to_owned(), "x".to_owned(), "a,b".to_owned()]),
    ] {
        let id = Uuid::now_v7();
        sqlx::query(AssertSqlSafe(format!(
            "INSERT INTO {table} (id, tenant_id, updated_at, choices) VALUES ($1, $2, now(), $3)"
        )))
        .bind(id)
        .bind(tenant)
        .bind(value.clone())
        .execute(tx.conn())
        .await
        .unwrap();
        let actual: Option<Vec<String>> =
            sqlx::query_scalar(AssertSqlSafe(format!("SELECT choices FROM {table} WHERE id = $1")))
                .bind(id)
                .fetch_one(tx.conn())
                .await
                .unwrap();
        assert_eq!(actual, value);
    }
    tx.commit().await.unwrap();
}

/// Spec p2/05 (Storage contract additions, D6): a `numeric(p,s)` column reads back as
/// `format_type` prints it; a unique key over several columns is the `uc_<t>_<h>` index on
/// `(tenant_id, <columns>)`, refuses a repeated key with `23505` naming the index, lets keys
/// with a null through, refuses to build over rows that repeat a key, and drops by its columns.
#[sqlx::test(migrations = false)]
async fn ddl_numeric_columns_and_unique_keys(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let key = vec!["region".to_owned(), "qty".to_owned()];
    let name = names::unique_key("orders", &key);
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    {
        let mut ddl = tx.ddl(DDL_LOCK_TIMEOUT).await.unwrap();
        let mut ops = vec![DdlOp::CreateSchema];
        ops.extend(user_table_ops("orders"));
        ops.extend([
            DdlOp::AddColumn {
                table: "orders".into(),
                column: "region".into(),
                column_type: ColumnType::Text,
            },
            DdlOp::AddColumn {
                table: "orders".into(),
                column: "qty".into(),
                column_type: ColumnType::numeric(18, 2).unwrap(),
            },
            DdlOp::CreateUniqueKey {
                table: "orders".into(),
                columns: key.clone(),
                scope: crate::UniqueScope::Tenant,
            },
        ]);
        for op in &ops {
            ddl.apply(op).await.unwrap();
        }
        let catalog = ddl.catalog().await.unwrap();
        let orders = &catalog.tables["orders"];
        let qty = orders.column("qty").unwrap();
        assert_eq!(qty.data_type, "numeric(18,2)");
        assert_eq!(
            ColumnType::from_catalog(&qty.data_type),
            Some(ColumnType::Numeric {
                precision: 18,
                scale: 2
            })
        );
        let index = orders.index(&name).unwrap();
        assert!(index.unique && !index.backs_constraint);
        assert_eq!(index.columns, ["tenant_id", "region", "qty"]);
        ddl.finish().await.unwrap();
    }
    let orders = tx.user_table("orders").unwrap().quoted();
    let tenant = tx.tenant().as_uuid();
    let insert =
        format!("INSERT INTO {orders} (id, tenant_id, updated_at, region, qty) VALUES ($1, $2, now(), $3, 1.5)");
    for region in [Some("north"), None, None] {
        sqlx::query(AssertSqlSafe(insert.clone()))
            .bind(Uuid::now_v7())
            .bind(tenant)
            .bind(region)
            .execute(tx.conn())
            .await
            .unwrap();
    }
    sqlx::query("SAVEPOINT dup").execute(tx.conn()).await.unwrap();
    let duplicate = sqlx::query(AssertSqlSafe(insert.clone()))
        .bind(Uuid::now_v7())
        .bind(tenant)
        .bind("north")
        .execute(tx.conn())
        .await
        .unwrap_err();
    match DbError::from(duplicate) {
        DbError::UniqueViolation { constraint } => assert_eq!(constraint, name),
        other => panic!("expected a unique violation, got {other:?}"),
    }
    sqlx::query("ROLLBACK TO SAVEPOINT dup")
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // The key's index drops by its columns.
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    {
        let mut ddl = tx.ddl(DDL_LOCK_TIMEOUT).await.unwrap();
        ddl.apply(&DdlOp::DropUniqueKey {
            table: "orders".into(),
            columns: key.clone(),
            scope: crate::UniqueScope::Tenant,
        })
        .await
        .unwrap();
        assert!(ddl.catalog().await.unwrap().tables["orders"].index(&name).is_none());
        ddl.finish().await.unwrap();
    }
    sqlx::query(AssertSqlSafe(insert.clone()))
        .bind(Uuid::now_v7())
        .bind(tenant)
        .bind("north")
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // Rows that already repeat a key fail the build with 23505; the session's transaction is
    // left unusable and nothing is written.
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    {
        let mut ddl = tx.ddl(DDL_LOCK_TIMEOUT).await.unwrap();
        let error = ddl
            .apply(&DdlOp::CreateUniqueKey {
                table: "orders".into(),
                columns: key.clone(),
                scope: crate::UniqueScope::Tenant,
            })
            .await
            .unwrap_err();
        assert!(matches!(error, DbError::UniqueViolation { .. }), "{error:?}");
        assert!(ddl.finish().await.is_err());
    }
    assert!(matches!(tx.commit().await, Err(DbError::DdlUnfinished)));

    let mut tx = f.db.begin_platform("test: catalog").await.unwrap();
    let waived = untreed_in(&mut tx, &["public", f.a.data_schema().as_str()]).await;
    check_catalog(&mut tx, &["public", f.a.data_schema().as_str()], &waived)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
}

/// Kn-dev spec p2/48 R7, R9, R11: a range key is the `rk_<t>_<h>` exclusion constraint, listed by
/// the catalog as one; an overlapping row fails with `23P01` (`DbError::ExclusionViolation`
/// naming it), a null key or an adjacent date does not; rows that already overlap fail the
/// build; it drops by its item.
#[sqlx::test(migrations = false)]
async fn sqlstate_23p01_maps_to_exclusion_violation(pool: PgPoolOptions, connect: PgConnectOptions) {
    use crate::RangeKind;
    let f = fixture(pool, connect).await;
    let key = vec!["plan".to_owned()];
    let range = |table: &str, key: Vec<String>| DdlOp::CreateRangeKey {
        table: table.into(),
        key,
        from: "valid_from".into(),
        to: "valid_to".into(),
        kind: RangeKind::Date,
        scope: crate::UniqueScope::Tenant,
    };
    let name = names::range_key(
        "prices",
        &key,
        "valid_from",
        "valid_to",
        RangeKind::Date,
        crate::UniqueScope::Tenant,
    );
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    {
        let mut ddl = tx.ddl(DDL_LOCK_TIMEOUT).await.unwrap();
        let mut ops = vec![DdlOp::CreateSchema];
        ops.extend(user_table_ops("prices"));
        ops.extend([
            DdlOp::AddColumn {
                table: "prices".into(),
                column: "plan".into(),
                column_type: ColumnType::Text,
            },
            DdlOp::AddColumn {
                table: "prices".into(),
                column: "valid_from".into(),
                column_type: ColumnType::Date,
            },
            DdlOp::AddColumn {
                table: "prices".into(),
                column: "valid_to".into(),
                column_type: ColumnType::Date,
            },
            range("prices", key.clone()),
        ]);
        for op in &ops {
            ddl.apply(op).await.unwrap();
        }
        let catalog = ddl.catalog().await.unwrap();
        let constraint = catalog.tables["prices"].constraint(&name).unwrap();
        assert_eq!(constraint.kind, crate::ddl::ConstraintKind::Exclusion);
        ddl.finish().await.unwrap();
    }
    let prices = tx.user_table("prices").unwrap().quoted();
    let tenant = tx.tenant().as_uuid();
    let insert = format!(
        "INSERT INTO {prices} (id, tenant_id, updated_at, plan, valid_from, valid_to) \
         VALUES ($1, $2, now(), $3, $4::date, $5::date)"
    );
    let write = |plan: Option<&'static str>, from: &'static str, to: Option<&'static str>| {
        sqlx::query(AssertSqlSafe(insert.clone()))
            .bind(Uuid::now_v7())
            .bind(tenant)
            .bind(plan)
            .bind(from)
            .bind(to)
    };
    // Closed dates: ending 2026-12-31 and starting 2027-01-01 do not overlap; a null key and an
    // open end are fine.
    write(Some("a"), "2026-01-01", Some("2026-12-31"))
        .execute(tx.conn())
        .await
        .unwrap();
    write(Some("a"), "2027-01-01", None).execute(tx.conn()).await.unwrap();
    write(Some("b"), "2026-06-01", None).execute(tx.conn()).await.unwrap();
    write(None, "2026-06-01", None).execute(tx.conn()).await.unwrap();
    write(None, "2026-06-01", None).execute(tx.conn()).await.unwrap();
    for (from, to) in [("2026-12-31", Some("2027-02-01")), ("2028-01-01", None)] {
        sqlx::query("SAVEPOINT dup").execute(tx.conn()).await.unwrap();
        let error = write(Some("a"), from, to).execute(tx.conn()).await.unwrap_err();
        match DbError::from(error) {
            e @ DbError::ExclusionViolation { .. } => {
                assert_eq!(e.sqlstate().as_deref(), Some("23P01"));
                let DbError::ExclusionViolation { constraint } = e else {
                    unreachable!()
                };
                assert_eq!(constraint, name);
            }
            other => panic!("expected an exclusion violation, got {other:?}"),
        }
        sqlx::query("ROLLBACK TO SAVEPOINT dup")
            .execute(tx.conn())
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();

    // It drops by its item; rows that overlap then build no key.
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    {
        let mut ddl = tx.ddl(DDL_LOCK_TIMEOUT).await.unwrap();
        ddl.apply(&DdlOp::DropRangeKey {
            table: "prices".into(),
            key: key.clone(),
            from: "valid_from".into(),
            to: "valid_to".into(),
            kind: RangeKind::Date,
            scope: crate::UniqueScope::Tenant,
        })
        .await
        .unwrap();
        assert!(
            ddl.catalog().await.unwrap().tables["prices"]
                .constraint(&name)
                .is_none()
        );
        ddl.finish().await.unwrap();
    }
    write(Some("a"), "2026-12-31", Some("2027-02-01"))
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    {
        let mut ddl = tx.ddl(DDL_LOCK_TIMEOUT).await.unwrap();
        let error = ddl.apply(&range("prices", key.clone())).await.unwrap_err();
        assert!(matches!(error, DbError::ExclusionViolation { .. }), "{error:?}");
        assert!(ddl.finish().await.is_err());
    }
    assert!(matches!(tx.commit().await, Err(DbError::DdlUnfinished)));
}

/// Spec p1/07 Q4: a session dropped before `finish` poisons its transaction: every statement
/// and the commit fail, and what it did rolls back. The next transaction on the same connection
/// runs as the app role.
#[sqlx::test(migrations = false)]
async fn ddl_session_drop_rolls_back(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let db = f.single();
    let mut tx = db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let app_role = current_user(&mut tx).await;
    {
        let mut ddl = tx.ddl(DDL_LOCK_TIMEOUT).await.unwrap();
        ddl.apply(&DdlOp::CreateSchema).await.unwrap();
        ddl.apply(&DdlOp::CreateTable { table: "orders".into() }).await.unwrap();
        drop(ddl);
    }
    assert!(tx.is_poisoned());
    let refused = sqlx::query("SELECT current_user").execute(tx.conn()).await;
    assert!(refused.is_err(), "a poisoned transaction runs no statement");
    assert!(matches!(tx.commit().await, Err(DbError::DdlUnfinished)));
    assert!(!schema_exists(&f, f.a.data_schema()).await, "the DDL rolled back");

    let mut tx = db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    assert_eq!(current_user(&mut tx).await, app_role);
    tx.rollback().await.unwrap();

    // A failed statement leaves the session's transaction poisoned too.
    let mut tx = db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    {
        let mut ddl = tx.ddl(DDL_LOCK_TIMEOUT).await.unwrap();
        let error = ddl
            .apply(&DdlOp::CreateTable { table: "orders".into() })
            .await
            .unwrap_err();
        assert_eq!(error.sqlstate().as_deref(), Some("3F000"), "{error}");
        assert!(ddl.finish().await.is_err());
    }
    assert!(matches!(tx.commit().await, Err(DbError::DdlUnfinished)));
}

/// Kn-dev spec ops/ui-portability R31: `RenameColumn` renames a field column and keeps its values.
#[sqlx::test(migrations = false)]
async fn rename_column_keeps_its_values(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let mut ddl = tx.ddl(DDL_LOCK_TIMEOUT).await.unwrap();
    ddl.apply(&DdlOp::CreateSchema).await.unwrap();
    for op in user_table_ops("lines") {
        ddl.apply(&op).await.unwrap();
    }
    ddl.apply(&DdlOp::AddColumn {
        table: "lines".into(),
        column: "notes_v1".into(),
        column_type: ColumnType::Jsonb,
    })
    .await
    .unwrap();
    ddl.apply(&DdlOp::RenameColumn {
        table: "lines".into(),
        column: "notes_v1".into(),
        to: "notes".into(),
    })
    .await
    .unwrap();
    let catalog = ddl.catalog().await.unwrap();
    ddl.finish().await.unwrap();
    let columns: Vec<&str> = catalog.tables["lines"]
        .columns
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert!(
        columns.contains(&"notes") && !columns.contains(&"notes_v1"),
        "{columns:?}"
    );
    tx.commit().await.unwrap();
}

/// Spec p2/27: `LockTableShare` waits for a writer in flight no longer than the session's
/// `lock_timeout`, and once granted holds until the transaction ends.
#[sqlx::test(migrations = false)]
async fn lock_table_share_is_bounded_by_the_lock_timeout(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let mut ddl = tx.ddl(DDL_LOCK_TIMEOUT).await.unwrap();
    ddl.apply(&DdlOp::CreateSchema).await.unwrap();
    for op in user_table_ops("lines") {
        ddl.apply(&op).await.unwrap();
    }
    ddl.finish().await.unwrap();
    tx.commit().await.unwrap();
    let lock = DdlOp::LockTableShare { table: "lines".into() };
    let table = format!("{}.lines", f.a.data_schema().quoted());

    let mut writer = f.tdb.admin().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "BEGIN; LOCK TABLE {table} IN ROW EXCLUSIVE MODE"
    )))
    .execute(&mut writer)
    .await
    .unwrap();
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let mut ddl = tx.ddl(Duration::from_millis(200)).await.unwrap();
    let started = Instant::now();
    let error = ddl.apply(&lock).await.unwrap_err();
    assert!(matches!(error, DbError::LockTimeout), "{error:?}");
    assert!(started.elapsed() < Duration::from_secs(3));
    drop(ddl);
    tx.rollback().await.unwrap();
    sqlx::raw_sql("ROLLBACK").execute(&mut writer).await.unwrap();

    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let mut ddl = tx.ddl(DDL_LOCK_TIMEOUT).await.unwrap();
    ddl.apply(&lock).await.unwrap();
    ddl.finish().await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET lock_timeout = '100ms'; LOCK TABLE {table} IN ROW EXCLUSIVE MODE"
    )))
    .execute(&mut writer)
    .await
    .unwrap_err();
    tx.commit().await.unwrap();
}

/// Spec p1/07, DDL engine contract: one tenant's sessions are serialized by the advisory lock;
/// one that waits past `lock_timeout` fails with `LockTimeout`. Another tenant is not blocked.
#[sqlx::test(migrations = false)]
async fn ddl_sessions_of_one_tenant_serialize(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let mut first = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let ddl = first.ddl(DDL_LOCK_TIMEOUT).await.unwrap();

    let mut second = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let started = Instant::now();
    let error = second.ddl(Duration::from_millis(200)).await.unwrap_err();
    assert!(matches!(error, DbError::LockTimeout), "{error:?}");
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(matches!(second.commit().await, Err(DbError::DdlUnfinished)));

    let mut other = f.db.begin_tenant(&f.b, NodeBinding::root("test")).await.unwrap();
    other
        .ddl(Duration::from_millis(200))
        .await
        .unwrap()
        .finish()
        .await
        .unwrap();
    other.commit().await.unwrap();

    ddl.finish().await.unwrap();
    first.commit().await.unwrap();
    let mut again = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    again
        .ddl(Duration::from_millis(200))
        .await
        .unwrap()
        .finish()
        .await
        .unwrap();
    again.commit().await.unwrap();
}

/// Spec p1/08 C30, X10 item 2: a read snapshot sees one snapshot for every statement, is bound
/// to its tenant, and refuses writes in the database (`25006`).
#[sqlx::test(migrations = false)]
async fn read_snapshot_is_repeatable_and_read_only(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    items(&f.db, &f.a, 2).await;
    items(&f.db, &f.b, 1).await;

    let mut read = f.db.begin_tenant_read(&f.a, NodeBinding::root("test")).await.unwrap();
    assert_eq!(count(read.conn(), "item").await, 2, "only the bound tenant's rows");
    // A concurrent commit after the snapshot's first statement is not seen.
    items(&f.db, &f.a, 3).await;
    assert_eq!(count(read.conn(), "item").await, 2, "one snapshot for every statement");
    let tenant = read.tenant_predicate(TableTenancy::Tenant).value();
    let error = insert_item(read.conn(), tenant, "write").await.unwrap_err();
    assert_eq!(sqlstate(&error), "25006", "{error:?}");
    drop(read);

    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    assert_eq!(count(tx.conn(), "item").await, 5);
    tx.commit().await.unwrap();
}

/// Spec p1/08 X10 item 1: the SQLSTATEs slice 08 maps get their own variants.
#[sqlx::test(migrations = false)]
async fn db_error_variants_per_sqlstate(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let id = items(&f.db, &f.a, 1).await[0];
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let tenant = tx.tenant_predicate(TableTenancy::Tenant).value();
    let error: DbError = sqlx::query("INSERT INTO item (id, tenant_id, name, updated_at) VALUES ($1, $2, 'x', now())")
        .bind(id)
        .bind(tenant)
        .execute(tx.conn())
        .await
        .unwrap_err()
        .into();
    assert!(
        matches!(&error, DbError::UniqueViolation { constraint } if constraint == "item_pkey"),
        "{error:?}"
    );
    assert_eq!(error.sqlstate().as_deref(), Some("23505"));
    tx.rollback().await.unwrap();

    type Case = (&'static str, fn(&DbError) -> bool, &'static str);
    let cases: [Case; 8] = [
        (
            "SELECT nope FROM item",
            |e| matches!(e, DbError::UndefinedColumn(_)),
            "42703",
        ),
        (
            "SELECT 1 FROM nope",
            |e| matches!(e, DbError::UndefinedTable(_)),
            "42P01",
        ),
        ("SELECT 'x'::uuid", |e| matches!(e, DbError::DataError { .. }), "22P02"),
        (
            "SELECT 'x'::timestamptz",
            |e| matches!(e, DbError::DataError { .. }),
            "22007",
        ),
        (
            "SELECT '2026-13-45'::date",
            |e| matches!(e, DbError::DataError { .. }),
            "22008",
        ),
        (
            "SELECT true < now()",
            |e| matches!(e, DbError::DataError { .. }),
            "42883",
        ),
        (
            "DO $$ BEGIN RAISE EXCEPTION USING ERRCODE = '40P01'; END $$",
            |e| matches!(e, DbError::Deadlock),
            "40P01",
        ),
        (
            "DO $$ BEGIN RAISE EXCEPTION USING ERRCODE = '40001'; END $$",
            |e| matches!(e, DbError::SerializationFailure),
            "40001",
        ),
    ];
    for (sql, is_variant, code) in cases {
        let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
        let error: DbError = sqlx::query(AssertSqlSafe(sql))
            .execute(tx.conn())
            .await
            .unwrap_err()
            .into();
        assert!(is_variant(&error), "{sql}: {error:?}");
        assert_eq!(error.sqlstate().as_deref(), Some(code), "{sql}");
        tx.rollback().await.unwrap();
    }
}

/// Spec p1/08 X10 item 3: `migrate` and the schema check refuse a database whose collation or
/// ctype is not `C`.
#[sqlx::test(migrations = false)]
async fn refuses_a_database_with_another_collation(pool: PgPoolOptions, connect: PgConnectOptions) {
    use crate::migrate::{MigrateError, SchemaCheckError, check_schema, run};

    let tdb = TestDatabase::provision(pool, connect).await;
    let dir = MigrationsDir::new(&[WIDGET]);
    let set = dir.set("test").await;
    let other = format!("kn_collation_{}", Uuid::new_v4().simple());
    let mut admin = tdb.admin().await;
    let sql = format!(
        "CREATE DATABASE {db} OWNER kn_platform TEMPLATE template0 ENCODING 'UTF8' \
         LC_COLLATE 'en_US.utf8' LC_CTYPE 'en_US.utf8'",
        db = quote_identifier(&other)
    );
    admin.execute(AssertSqlSafe(sql)).await.unwrap();
    let database = tdb.database_named(&other);

    let error = run(&database, std::slice::from_ref(&set), &[], &DbOptions::default())
        .await
        .unwrap_err();
    assert!(matches!(error, MigrateError::RoleContract(_)), "{error:?}");
    assert_eq!(
        error.lines(),
        [format!(
            "role contract: the database {other} has collation en_US.utf8 and ctype en_US.utf8; both must be C \
             (create it with TEMPLATE template0 LC_COLLATE 'C' LC_CTYPE 'C')"
        )]
    );
    let db = tdb.db_for(&database);
    let error = check_schema(&db, &set, "kn-test migrate").await.unwrap_err();
    assert!(matches!(error, SchemaCheckError::Collation(_)), "{error:?}");
    db.close().await;

    let sql = format!("DROP DATABASE {} WITH (FORCE)", quote_identifier(&other));
    admin.execute(AssertSqlSafe(sql)).await.unwrap();
}

#[sqlx::test(migrations = false)]
async fn security_preparation_narrows_one_connection_preserving_identity_locks_and_rls(
    pool: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let f = fixture(pool, connect).await;
    items(&f.db, &f.a, 1).await;
    items(&f.db, &f.b, 1).await;
    for (index, db) in [f.single(), f.single_via_pgbouncer()].into_iter().enumerate() {
        let authority = db.security_preparation_for_testing();
        let mut prepared = authority
            .begin(
                &f.a,
                &[f.b.id(), f.a.id()],
                tokio::time::Instant::now() + Duration::from_secs(10),
            )
            .await
            .unwrap();
        let tx_id = prepared.id();
        let before: (i32, String, i64) = sqlx::query_as("SELECT pg_backend_pid(), current_user::text, (SELECT count(*) FROM pg_locks WHERE pid=pg_backend_pid() AND locktype='advisory' AND granted)")
            .fetch_one(prepared.conn()).await.unwrap();
        assert_eq!(before.1, "kn_platform");
        assert!(before.2 >= 2);
        // First use of this cached statement is privileged; role reset must change its RLS.
        let all: Vec<Uuid> = sqlx::query_scalar("SELECT tenant_id FROM item ORDER BY tenant_id")
            .fetch_all(prepared.conn())
            .await
            .unwrap();
        assert_eq!(all.len(), 2 + index);
        let mut tenant = prepared.narrow(NodeBinding::root("test")).await.unwrap();
        assert_eq!(tenant.id(), tx_id);
        assert_eq!(tenant.tenant(), f.a.id());
        assert!(tenant.has_security_metadata_guard());
        let after: (i32, String, i64) = sqlx::query_as("SELECT pg_backend_pid(), current_user::text, (SELECT count(*) FROM pg_locks WHERE pid=pg_backend_pid() AND locktype='advisory' AND granted)")
            .fetch_one(tenant.conn()).await.unwrap();
        assert_eq!(before.0, after.0);
        assert_ne!(after.1, "kn_platform");
        assert_eq!(before.2, after.2);
        let own: Vec<Uuid> = sqlx::query_scalar("SELECT tenant_id FROM item ORDER BY tenant_id")
            .fetch_all(tenant.conn())
            .await
            .unwrap();
        assert_eq!(own, vec![f.a.id().as_uuid(); 1 + index]);
        let hidden: i64 = sqlx::query_scalar("SELECT count(*) FROM tenant_db_role")
            .fetch_one(tenant.conn())
            .await
            .unwrap();
        assert_eq!(hidden, 0);
        insert_item(tenant.conn(), f.a.id().as_uuid(), "narrowed")
            .await
            .unwrap();
        tenant.commit().await.unwrap();
        let mut borrower = db.begin_tenant(&f.b, NodeBinding::root("test")).await.unwrap();
        assert!(!borrower.has_security_metadata_guard());
        let role: String = sqlx::query_scalar("SELECT current_user::text")
            .fetch_one(borrower.conn())
            .await
            .unwrap();
        assert_eq!(role, after.1);
        let ids: Vec<Uuid> = sqlx::query_scalar("SELECT DISTINCT tenant_id FROM item")
            .fetch_all(borrower.conn())
            .await
            .unwrap();
        assert_eq!(ids, vec![f.b.id().as_uuid()]);
        borrower.rollback().await.unwrap();
        db.close().await;
    }
    f.tdb.disconnect_others().await;
}

/// A view write that also writes config holds the export footprint, and every guard's order
/// is export, UI input, metadata: the footprint cannot be added once metadata is held.
#[sqlx::test(migrations = false)]
async fn view_write_declares_its_export_footprint(pool: PgPoolOptions, connect: PgConnectOptions) {
    use crate::{ExportGuardMode, ExportWriteTarget};
    let f = fixture(pool, connect).await;
    export_guards_fixture(&f).await;
    let authority = f.db.security_preparation_for_testing();
    let (_, write) = authority.view_authorities();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let target = ExportWriteTarget::existing(f.a.clone(), ExportGuardMode::RowExclusive);
    let prepared = write.begin_with_export_guards(&f.a, &[target], deadline).await.unwrap();
    let tx = prepared.narrow(NodeBinding::root("test")).await.unwrap();
    assert!(tx.has_export_write_guard());
    assert!(tx.has_ui_input_guard());
    assert!(tx.has_security_metadata_guard());
    tx.rollback().await.unwrap();

    let prepared = write.begin(&f.a, &[f.a.id()], deadline).await.unwrap();
    let mut tx = prepared.narrow(NodeBinding::root("test")).await.unwrap();
    assert!(!tx.has_export_write_guard());
    assert!(tx.export_write_guard(ExportGuardMode::RowExclusive).await.is_err());
}

#[sqlx::test(migrations = false)]
async fn view_read_sees_a_waited_writer_and_never_writes(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    items(&f.db, &f.a, 1).await;
    let authority = f.db.security_preparation_for_testing();
    let (read, write) = authority.view_authorities();
    let deadline = || tokio::time::Instant::now() + Duration::from_secs(10);

    // Annex G01: the reader waits behind the writer's fence, then its next statement is fresh.
    let writer = write.begin(&f.a, &[f.a.id()], deadline()).await.unwrap();
    let mut writer = writer.narrow(NodeBinding::root("test")).await.unwrap();
    assert!(writer.has_ui_input_guard());
    insert_item(writer.conn(), f.a.id().as_uuid(), "written").await.unwrap();
    let reader = tokio::spawn({
        let db = f.db.clone();
        let target = f.a.clone();
        async move {
            let authority = db.security_preparation_for_testing();
            let (read, _) = authority.view_authorities();
            let prepared = read
                .begin(&target, tokio::time::Instant::now() + Duration::from_secs(10))
                .await
                .unwrap();
            let mut tx = prepared.narrow(NodeBinding::root("test")).await.unwrap();
            let seen: i64 = sqlx::query_scalar("SELECT count(*) FROM item")
                .fetch_one(tx.conn())
                .await
                .unwrap();
            tx.rollback().await.unwrap();
            seen
        }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!reader.is_finished(), "the reader waits for the writer's fence");
    writer.commit().await.unwrap();
    assert_eq!(reader.await.unwrap(), 2);

    // Both fences are held, the role is reset, and the transaction stays read only.
    let mut prepared = read.begin(&f.a, deadline()).await.unwrap();
    let id = prepared.id();
    let locks: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT classid::bigint, objid::bigint FROM pg_locks \
         WHERE pid = pg_backend_pid() AND locktype = 'advisory' AND objsubid = 2 AND mode = 'ShareLock' ORDER BY 1",
    )
    .fetch_all(prepared.conn())
    .await
    .unwrap();
    assert!(locks.contains(&(
        i64::from(crate::UI_INPUT_LOCK_CLASS),
        i64::from(crate::UI_INPUT_LOCK_KEY)
    )));
    assert!(
        locks
            .iter()
            .any(|(class, _)| *class == i64::from(crate::SECURITY_METADATA_LOCK_CLASS))
    );
    let mut tx = prepared.narrow(NodeBinding::root("test")).await.unwrap();
    assert_eq!(tx.id(), id);
    assert!(tx.has_ui_input_guard());
    assert!(tx.has_security_metadata_guard());
    let refused = insert_item(tx.conn(), f.a.id().as_uuid(), "never").await;
    assert!(refused.is_err(), "a read preparation never writes");
    tx.rollback().await.unwrap();
    f.tdb.disconnect_others().await;
}

#[sqlx::test(migrations = false)]
async fn ui_input_fence_comes_first_and_excludes_global_writers(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let authority = f.db.security_preparation_for_testing();
    let (read, _) = authority.view_authorities();

    // A late fence is refused and poisons the transaction: the caller replans outside its locks.
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    tx.security_metadata_shared(f.a.id()).await.unwrap();
    assert!(tx.ui_input_shared().await.is_err());
    assert!(!tx.has_security_metadata_guard());
    drop(tx);

    let mut global = f.db.begin_platform("ui-input-writer").await.unwrap();
    global.ui_input_exclusive().await.unwrap();
    assert!(global.has_ui_input_guard());
    let blocked = read
        .begin(&f.a, tokio::time::Instant::now() + Duration::from_millis(150))
        .await;
    assert!(blocked.is_err(), "a global writer holds every reader off");
    global.rollback().await.unwrap();

    let mut shared = f.db.begin_platform("ui-input-reader").await.unwrap();
    shared.ui_input_shared().await.unwrap();
    assert!(
        shared.ui_input_exclusive().await.is_err(),
        "no shared-to-exclusive upgrade"
    );
    assert!(!shared.has_ui_input_guard());
    drop(shared);

    let next = read
        .begin(&f.a, tokio::time::Instant::now() + Duration::from_secs(10))
        .await
        .unwrap();
    let tx = next.narrow(NodeBinding::root("test")).await.unwrap();
    tx.rollback().await.unwrap();
    f.tdb.disconnect_others().await;
}

#[sqlx::test(migrations = false)]
async fn security_preparation_no_ddl_deadline_and_failed_guard_are_sticky(
    pool: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let f = fixture(pool, connect).await;
    let db = f.single();
    let authority = db.security_preparation_for_testing();
    let mut tx = authority
        .begin(&f.a, &[f.a.id()], tokio::time::Instant::now() + Duration::from_secs(10))
        .await
        .unwrap()
        .narrow(NodeBinding::root("test"))
        .await
        .unwrap();
    assert!(tx.ddl(Duration::from_secs(1)).await.is_err());
    assert!(sqlx::query("SELECT 1").execute(tx.conn()).await.is_err());
    assert!(tx.commit().await.is_err());
    let mut tx = db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    tx.security_metadata_shared(f.a.id()).await.unwrap();
    assert!(tx.security_metadata_exclusive(f.a.id()).await.is_err());
    assert!(!tx.has_security_metadata_guard());
    assert!(
        tx.ddl(Duration::from_secs(1)).await.is_err(),
        "DDL cannot clear a security poison"
    );
    assert!(tx.commit().await.is_err());
    let mut tx = authority
        .begin(&f.a, &[f.a.id()], tokio::time::Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
    assert!(sqlx::query("SELECT pg_sleep(2)").execute(tx.conn()).await.is_err());
    assert!(tx.narrow(NodeBinding::root("test")).await.is_err());
    let mut borrower = db.begin_tenant(&f.b, NodeBinding::root("test")).await.unwrap();
    let role: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(borrower.conn())
        .await
        .unwrap();
    assert_ne!(role, "kn_platform");
    assert!(!borrower.has_security_metadata_guard());
    borrower.rollback().await.unwrap();
}

#[sqlx::test(migrations = false)]
async fn security_guards_refuse_foreign_scope_order_and_collision_upgrades(
    pool: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let f = fixture(pool, connect).await;
    let mut tenant = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    assert!(tenant.security_metadata_shared(f.b.id()).await.is_err());
    assert!(tenant.commit().await.is_err());
    let low = TenantId::from_uuid(Uuid::from_u128(1)).unwrap();
    let high = TenantId::from_uuid(Uuid::from_u128(1 << 32)).unwrap();
    let mut tx = f.db.begin_platform("test: collision guard refusal").await.unwrap();
    tx.security_metadata_shared(low).await.unwrap();
    assert!(!tx.has_security_metadata_guard(high));
    assert!(
        tx.security_metadata_exclusive(high).await.is_err(),
        "colliding shared lock cannot be upgraded under another UUID"
    );
    assert!(sqlx::query("SELECT 1").execute(tx.conn()).await.is_err());
    assert!(tx.commit().await.is_err());
    let mut tx = f.db.begin_platform("test: guard order refusal").await.unwrap();
    tx.security_metadata_exclusive(high).await.unwrap();
    assert!(tx.security_metadata_exclusive(low).await.is_err());
    assert!(tx.commit().await.is_err());
    let authority = f.db.security_preparation_for_testing();
    assert!(
        authority
            .begin(&f.a, &[f.b.id()], tokio::time::Instant::now() + Duration::from_secs(1))
            .await
            .is_err()
    );
}

#[sqlx::test(migrations = false)]
async fn cancelled_metadata_lock_poison_prevents_commit_and_releases_pool(
    pool: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let f = fixture(pool, connect).await;
    let mut held = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    held.security_metadata_exclusive(f.a.id()).await.unwrap();
    let db = f.single();
    let mut blocked = db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), blocked.security_metadata_shared(f.a.id()))
            .await
            .is_err()
    );
    assert!(!blocked.has_security_metadata_guard());
    held.rollback().await.unwrap();
    assert!(sqlx::query("SELECT 1").execute(blocked.conn()).await.is_err());
    assert!(blocked.commit().await.is_err());
    let mut next = db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    next.security_metadata_shared(f.a.id()).await.unwrap();
    next.rollback().await.unwrap();
}

#[sqlx::test(migrations = false)]
async fn security_preparation_refuses_savepoints_and_cancelled_privileged_queries(
    pool: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let f = fixture(pool, connect).await;
    let db = f.single();
    let authority = db.security_preparation_for_testing();
    for statement in [
        "SAVEPOINT privileged",
        "SELECT 1; SAVEPOINT privileged",
        "DECLARE privileged CURSOR FOR SELECT 1",
    ] {
        let mut tx = authority
            .begin(&f.a, &[f.a.id()], tokio::time::Instant::now() + Duration::from_secs(5))
            .await
            .unwrap();
        assert!(sqlx::query(AssertSqlSafe(statement)).execute(tx.conn()).await.is_err());
        assert!(
            tx.narrow(NodeBinding::root("test")).await.is_err(),
            "incomplete/read-phase control cannot narrow"
        );
    }
    let mut tx = authority
        .begin(&f.a, &[f.a.id()], tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(
            Duration::from_millis(50),
            sqlx::query("SELECT pg_sleep(1)").execute(tx.conn())
        )
        .await
        .is_err()
    );
    assert!(
        tx.narrow(NodeBinding::root("test")).await.is_err(),
        "cancelled preparation cannot claim completed reads"
    );
    let mut borrower = db.begin_tenant(&f.b, NodeBinding::root("test")).await.unwrap();
    assert_ne!(
        sqlx::query_scalar::<_, String>("SELECT current_user::text")
            .fetch_one(borrower.conn())
            .await
            .unwrap(),
        "kn_platform"
    );
    borrower.rollback().await.unwrap();
}

#[sqlx::test(migrations = false)]
async fn cancelled_narrowing_after_role_reset_rolls_back_before_pool_reuse(
    pool: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let f = fixture(pool, connect).await;
    let db = f.single();
    let authority = db.security_preparation_for_testing();
    let preparing = authority
        .begin(&f.a, &[f.a.id()], tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(
            Duration::from_millis(100),
            preparing.narrow_after_reset(NodeBinding::root("test"), std::future::pending())
        )
        .await
        .is_err()
    );
    let mut borrower = db.begin_tenant(&f.b, NodeBinding::root("test")).await.unwrap();
    borrower.security_metadata_shared(f.b.id()).await.unwrap();
    let (role, binding): (String, String) =
        sqlx::query_as("SELECT current_user::text, current_setting('app.current_tenant_id')")
            .fetch_one(borrower.conn())
            .await
            .unwrap();
    assert_ne!(role, "kn_platform");
    assert_eq!(binding, f.b.id().to_string());
    borrower.rollback().await.unwrap();
}

/// P2/17 A/subject observations choose RO-RC at BEGIN, before any setup SELECT.
#[sqlx::test(migrations = false)]
async fn labelled_platform_read_is_rc_readonly_and_reuses_clean_pool_one(
    pool: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let f = fixture(pool, connect).await;
    for db in [f.single(), f.single_via_pgbouncer()] {
        let mut tx = db.begin_platform_read("test: readonly observation").await.unwrap();
        let mode: (String, String) =
            sqlx::query_as("SELECT current_setting('transaction_isolation'),current_setting('transaction_read_only')")
                .fetch_one(tx.conn())
                .await
                .unwrap();
        assert_eq!(mode, ("read committed".into(), "on".into()));
        let before = session(tx.conn()).await;
        tx.security_metadata_shared(f.a.id()).await.unwrap();
        assert_eq!(before.pid, session(tx.conn()).await.pid);
        let error = sqlx::query("UPDATE tenant SET slug=slug")
            .execute(tx.conn())
            .await
            .unwrap_err();
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("25006")
        );
        tx.rollback().await.unwrap();
        assert_clean(&idle(&db).await, f.tdb.app_role());
        let mut next = db.begin_platform("test: normal writable path").await.unwrap();
        let readonly: String = sqlx::query_scalar("SELECT current_setting('transaction_read_only')")
            .fetch_one(next.conn())
            .await
            .unwrap();
        assert_eq!(readonly, "off");
        sqlx::query("UPDATE tenant SET slug=slug")
            .execute(next.conn())
            .await
            .unwrap();
        next.commit().await.unwrap();
        assert_clean(&idle(&db).await, f.tdb.app_role());
        db.close().await;
    }
    f.db.close().await;
    f.tdb.disconnect_others().await;
}

#[sqlx::test(migrations = false)]
async fn labelled_platform_read_timeout_cancel_and_acquire_leave_clean_borrower(
    pool: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let f = fixture(pool, connect).await;
    for mut database in [f.tdb.database(), f.tdb.database_via_pgbouncer()] {
        database.pool_max = 1;
        let db = Db::connect(
            &database,
            DbOptions {
                min_idle: 0,
                acquire_timeout: Duration::from_millis(150),
                platform_statement_timeout: Duration::from_millis(200),
                ..DbOptions::default()
            },
        )
        .unwrap();
        let mut tx = db.begin_platform_read("test: readonly timeout").await.unwrap();
        let error: DbError = sqlx::query("SELECT pg_sleep(5)")
            .execute(tx.conn())
            .await
            .unwrap_err()
            .into();
        assert!(matches!(error, DbError::StatementTimeout), "{error:?}");
        tx.rollback().await.unwrap();
        assert_clean(&idle(&db).await, f.tdb.app_role());
        let canceled = tokio::time::timeout(Duration::from_millis(50), async {
            let mut tx = db.begin_platform_read("test: readonly cancel").await.unwrap();
            sqlx::query("SELECT pg_sleep(1)").execute(tx.conn()).await.unwrap();
            tx.commit().await.unwrap();
        })
        .await;
        assert!(canceled.is_err());
        let clean = tokio::time::timeout(Duration::from_secs(3), idle(&db)).await.unwrap();
        assert_clean(&clean, f.tdb.app_role());
        let held = db.begin_platform_read("test: readonly held").await.unwrap();
        let error = db.begin_platform_read("test: readonly pool wait").await.unwrap_err();
        assert!(matches!(error, DbError::PoolTimeout), "{error:?}");
        let canceled_acquire = tokio::time::timeout(
            Duration::from_millis(30),
            db.begin_platform_read("test: readonly canceled wait"),
        )
        .await;
        assert!(canceled_acquire.is_err());
        held.rollback().await.unwrap();
        assert_clean(&idle(&db).await, f.tdb.app_role());
        let mut next = db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
        assert_eq!(session(next.conn()).await.tenant, Some(f.a.id().as_uuid().to_string()));
        next.commit().await.unwrap();
        db.close().await;
    }
    f.db.close().await;
    f.tdb.disconnect_others().await;
}

async fn export_guards_fixture(f: &Fixture) {
    f.tdb.run_as_platform(&format!(
        "CREATE TABLE public.kn_export_catalog_guard (); CREATE SCHEMA {}; CREATE TABLE {}._kn_export_snapshot_guard (); CREATE SCHEMA {}; CREATE TABLE {}._kn_export_snapshot_guard ()",
        quote_identifier(f.a.data_schema().as_str()), quote_identifier(f.a.data_schema().as_str()),
        quote_identifier(f.b.data_schema().as_str()), quote_identifier(f.b.data_schema().as_str())
    )).await;
}

#[sqlx::test(migrations = false)]
async fn export_snapshot_fences_before_first_query_and_retains_readonly_pool_one(
    pool: PgPoolOptions,
    connect: PgConnectOptions,
) {
    use crate::{ExportGuardMode, ExportWriteTarget};
    let f = fixture(pool, connect).await;
    export_guards_fixture(&f).await;
    for db in [f.single(), f.single_via_pgbouncer()] {
        let mut seed = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
        sqlx::query("UPDATE tenant SET slug='before-export' WHERE id=$1")
            .bind(f.a.id().as_uuid())
            .execute(seed.conn())
            .await
            .unwrap();
        seed.commit().await.unwrap();
        // Existing ordinary RO-RR setup SELECT establishes its snapshot before any fence.
        let mut negative = f.db.begin_tenant_read(&f.a, NodeBinding::root("test")).await.unwrap();
        let mut writer = f.db.begin_platform("test: export predecessor").await.unwrap();
        writer
            .export_write_guards(
                None,
                &[ExportWriteTarget::existing(f.a.clone(), ExportGuardMode::RowExclusive)],
            )
            .await
            .unwrap();
        sqlx::query("UPDATE tenant SET slug='after-export' WHERE id=$1")
            .bind(f.a.id().as_uuid())
            .execute(writer.conn())
            .await
            .unwrap();
        let (_, authority) = db.security_preparation_for_testing().with_export_snapshot();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let start = authority.begin(&f.a, deadline);
        let release = async {
            let mut admin = f.tdb.admin().await;
            let stop = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                let waiting: Option<String> = sqlx::query_scalar("SELECT a.query FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid WHERE l.database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND l.relation=$1::regclass AND l.mode='ShareLock' AND NOT l.granted")
                    .bind(format!("{}._kn_export_snapshot_guard", f.a.data_schema().as_str())).fetch_optional(&mut admin).await.unwrap();
                if let Some(prefix) = waiting {
                    assert!(prefix.starts_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY"));
                    assert!(
                        !prefix.contains("SELECT"),
                        "query occurred before utility fences: {prefix}"
                    );
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < stop,
                    "export never waited on actual writer"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            writer.commit().await.unwrap();
        };
        let (prepared, ()) = tokio::join!(start, release);
        let mut prepared = prepared.unwrap();
        let stale: String = sqlx::query_scalar("SELECT slug FROM tenant WHERE id=$1")
            .bind(f.a.id().as_uuid())
            .fetch_one(negative.conn())
            .await
            .unwrap();
        assert_eq!(
            stale, "before-export",
            "negative control must witness stale early snapshot"
        );
        negative.rollback().await.unwrap();
        let fresh: String = sqlx::query_scalar("SELECT slug FROM tenant WHERE id=$1")
            .bind(f.a.id().as_uuid())
            .fetch_one(prepared.conn())
            .await
            .unwrap();
        assert_eq!(fresh, "after-export");
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(prepared.conn())
            .await
            .unwrap();
        let privileged_rows: Vec<String> = sqlx::query_scalar("SELECT slug FROM tenant ORDER BY slug")
            .fetch_all(prepared.conn())
            .await
            .unwrap();
        assert_eq!(privileged_rows.len(), 2);
        let id = prepared.id();
        prepared.security_metadata_shared().await.unwrap();
        let mut narrowed = prepared.narrow(NodeBinding::root("test")).await.unwrap();
        assert_eq!(narrowed.id(), id);
        let scoped_rows: Vec<String> = sqlx::query_scalar("SELECT slug FROM tenant ORDER BY slug")
            .fetch_all(narrowed.conn())
            .await
            .unwrap();
        assert_eq!(
            scoped_rows,
            vec!["after-export".to_owned()],
            "cached privileged statement must enforce narrowed RLS"
        );
        let (after, mode, readonly, role): (i32,String,String,String) = sqlx::query_as("SELECT pg_backend_pid(),current_setting('transaction_isolation'),current_setting('transaction_read_only'),current_user::text").fetch_one(narrowed.conn()).await.unwrap();
        assert_eq!(pid, after);
        assert_eq!(mode, "repeatable read");
        assert_eq!(readonly, "on");
        assert_eq!(
            role,
            crate::ROOT_ROLE,
            "a root binding narrows to kn_org_root (kn-dev spec p9/03 R4)"
        );
        let error = sqlx::query("UPDATE tenant SET slug=slug")
            .execute(narrowed.conn())
            .await
            .unwrap_err();
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("25006")
        );
        assert!(
            narrowed.ddl(Duration::from_secs(1)).await.is_err(),
            "snapshot must be permanently noDDL"
        );
        narrowed.rollback().await.unwrap();
        assert_clean(&idle(&db).await, f.tdb.app_role());
        let mut success = authority
            .begin(&f.a, tokio::time::Instant::now() + Duration::from_secs(5))
            .await
            .unwrap();
        success.security_metadata_shared().await.unwrap();
        success
            .narrow(NodeBinding::root("test"))
            .await
            .unwrap()
            .commit()
            .await
            .unwrap();
        assert_clean(&idle(&db).await, f.tdb.app_role());
        let mut writable = db.begin_tenant(&f.b, NodeBinding::root("test")).await.unwrap();
        sqlx::query("UPDATE tenant SET slug=slug WHERE id=$1")
            .bind(f.b.id().as_uuid())
            .execute(writable.conn())
            .await
            .unwrap();
        writable.commit().await.unwrap();
        db.close().await;
    }
    f.db.close().await;
    f.tdb.disconnect_others().await;
}

#[sqlx::test(migrations = false)]
async fn export_snapshot_cancellation_and_deadline_leave_clean_pool_one(
    pool: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let f = fixture(pool, connect).await;
    export_guards_fixture(&f).await;
    for db in [f.single(), f.single_via_pgbouncer()] {
        let (_, authority) = db.security_preparation_for_testing().with_export_snapshot();
        let deadline = || tokio::time::Instant::now() + Duration::from_secs(5);
        let mut prepared = authority.begin(&f.a, deadline()).await.unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(30),
                sqlx::query("SELECT pg_sleep(5)").execute(prepared.conn())
            )
            .await
            .is_err()
        );
        assert!(
            prepared.narrow(NodeBinding::root("test")).await.is_err(),
            "cancelled SELECT cannot narrow"
        );
        assert_clean(&idle(&db).await, f.tdb.app_role());
        let mut prepared = authority.begin(&f.a, deadline()).await.unwrap();
        prepared.security_metadata_shared().await.unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(30),
                prepared.narrow_after_reset(NodeBinding::root("test"), std::future::pending())
            )
            .await
            .is_err()
        );
        assert_clean(&idle(&db).await, f.tdb.app_role());
        let held = authority.begin(&f.a, deadline()).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(30), authority.begin(&f.b, deadline()))
                .await
                .is_err()
        );
        drop(held);
        assert_clean(&idle(&db).await, f.tdb.app_role());
        let mut prepared = authority
            .begin(&f.a, tokio::time::Instant::now() + Duration::from_millis(80))
            .await
            .unwrap();
        assert!(
            sqlx::query("SELECT pg_sleep(5)")
                .execute(prepared.conn())
                .await
                .is_err()
        );
        assert!(prepared.narrow(NodeBinding::root("test")).await.is_err());
        assert_clean(&idle(&db).await, f.tdb.app_role());
        db.close().await;
    }
    f.db.close().await;
    f.tdb.disconnect_others().await;
}

#[sqlx::test(migrations = false)]
async fn export_writer_footprints_precede_metadata_and_never_upgrade(pool: PgPoolOptions, connect: PgConnectOptions) {
    use crate::{ExportGuardMode, ExportWriteTarget};
    let f = fixture(pool, connect).await;
    export_guards_fixture(&f).await;
    let row = ExportWriteTarget::existing(f.a.clone(), ExportGuardMode::RowExclusive);
    let destructive = ExportWriteTarget::existing(f.a.clone(), ExportGuardMode::AccessExclusive);
    let mut late = f.db.begin_platform("test: late export footprint").await.unwrap();
    late.security_metadata_exclusive(f.a.id()).await.unwrap();
    assert!(
        late.export_write_guards(None, std::slice::from_ref(&row))
            .await
            .is_err()
    );
    assert!(late.commit().await.is_err());
    let mut tx = f.db.begin_platform("test: footprint cannot extend").await.unwrap();
    tx.export_write_guards(None, std::slice::from_ref(&row)).await.unwrap();
    assert!(
        tx.export_write_guards(None, std::slice::from_ref(&destructive))
            .await
            .is_err()
    );
    assert!(tx.commit().await.is_err());
    let mut outside = f.db.begin_platform("test: undeclared metadata target").await.unwrap();
    outside
        .export_write_guards(None, std::slice::from_ref(&row))
        .await
        .unwrap();
    assert!(outside.has_export_write_guard(&f.a));
    assert!(!outside.has_export_write_guard(&f.b));
    assert!(outside.security_metadata_exclusive(f.b.id()).await.is_err());
    assert!(outside.commit().await.is_err());
    let mut foreign = f.db.begin_tenant(&f.b, NodeBinding::root("test")).await.unwrap();
    foreign.export_write_guard(ExportGuardMode::RowExclusive).await.unwrap();
    foreign.security_metadata_exclusive(f.b.id()).await.unwrap();
    foreign.rollback().await.unwrap();
    // The migrated privileged RC owner acquires the same prefix before metadata.
    let authority = f.db.security_preparation_for_testing();
    let prepared = authority
        .begin_with_export_guards(
            &f.a,
            Some(ExportGuardMode::RowExclusive),
            &[destructive.clone(), row],
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await
        .unwrap();
    let id = prepared.id();
    let mut tenant = prepared.narrow(NodeBinding::root("test")).await.unwrap();
    assert_eq!(tenant.id(), id);
    let locks:(bool,bool)=sqlx::query_as("SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=pg_backend_pid() AND relation=$1::regclass AND mode='AccessExclusiveLock' AND granted),EXISTS(SELECT 1 FROM pg_locks WHERE pid=pg_backend_pid() AND relation='public.kn_export_catalog_guard'::regclass AND mode='RowExclusiveLock' AND granted)")
        .bind(format!("{}._kn_export_snapshot_guard",f.a.data_schema().as_str())).fetch_one(tenant.conn()).await.unwrap();
    assert_eq!(
        locks,
        (true, true),
        "duplicate footprint chooses strongest mode before locking"
    );
    tenant.rollback().await.unwrap();
    f.db.close().await;
    f.tdb.disconnect_others().await;
}

#[sqlx::test(migrations = false)]
async fn export_destructive_writer_waits_at_prefix_without_holding_metadata(
    pool: PgPoolOptions,
    connect: PgConnectOptions,
) {
    use crate::{ExportGuardMode, ExportWriteTarget};
    let f = fixture(pool, connect).await;
    export_guards_fixture(&f).await;
    let mut ordinary = f.db.begin_platform("test: ordinary protected writer").await.unwrap();
    ordinary
        .export_write_guards(
            None,
            &[ExportWriteTarget::existing(f.a.clone(), ExportGuardMode::RowExclusive)],
        )
        .await
        .unwrap();
    ordinary.security_metadata_exclusive(f.a.id()).await.unwrap();
    let other = f.single_via_pgbouncer();
    let authority = other.security_preparation_for_testing();
    let start = authority.begin_with_export_guards(
        &f.a,
        None,
        &[ExportWriteTarget::existing(
            f.a.clone(),
            ExportGuardMode::AccessExclusive,
        )],
        tokio::time::Instant::now() + Duration::from_secs(5),
    );
    let release = async {
        let mut admin = f.tdb.admin().await;
        let stop = tokio::time::Instant::now() + Duration::from_secs(4);
        loop {
            let wait:Option<bool>=sqlx::query_scalar("SELECT NOT EXISTS(SELECT 1 FROM pg_locks a WHERE a.pid=l.pid AND a.locktype='advisory') FROM pg_locks l WHERE l.database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND l.relation=$1::regclass AND l.mode='AccessExclusiveLock' AND NOT l.granted")
                .bind(format!("{}._kn_export_snapshot_guard",f.a.data_schema().as_str())).fetch_optional(&mut admin).await.unwrap();
            if let Some(no_lower_locks) = wait {
                assert!(
                    no_lower_locks,
                    "destructive writer held metadata while waiting for prefix"
                );
                break;
            }
            assert!(
                tokio::time::Instant::now() < stop,
                "destructive writer did not reach prefix wait"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        ordinary.commit().await.unwrap();
    };
    let (preparing, ()) = tokio::join!(start, release);
    let preparing = preparing.unwrap();
    let mut tenant = preparing.narrow(NodeBinding::root("test")).await.unwrap();
    assert!(tenant.has_security_metadata_guard());
    sqlx::query("UPDATE tenant SET slug=slug WHERE id=$1")
        .bind(f.a.id().as_uuid())
        .execute(tenant.conn())
        .await
        .unwrap();
    tenant.commit().await.unwrap();
    other.close().await;
    f.db.close().await;
    f.tdb.disconnect_others().await;
}

#[sqlx::test(migrations = false)]
async fn export_cancelled_utility_lock_waits_release_privileged_checkout(
    pool: PgPoolOptions,
    connect: PgConnectOptions,
) {
    use crate::{ExportGuardMode, ExportWriteTarget};
    let f = fixture(pool, connect).await;
    export_guards_fixture(&f).await;
    for db in [f.single(), f.single_via_pgbouncer()] {
        let (_, authority) = db.security_preparation_for_testing().with_export_snapshot();
        for catalog in [true, false] {
            let mut writer = f.db.begin_platform("test: blocked export utility lock").await.unwrap();
            let targets = if catalog {
                vec![]
            } else {
                vec![ExportWriteTarget::existing(f.a.clone(), ExportGuardMode::RowExclusive)]
            };
            writer
                .export_write_guards(catalog.then_some(ExportGuardMode::RowExclusive), &targets)
                .await
                .unwrap();
            {
                let start = authority.begin(&f.a, tokio::time::Instant::now() + Duration::from_secs(5));
                tokio::pin!(start);
                let observe = async {
                    let relation = if catalog {
                        "public.kn_export_catalog_guard".to_owned()
                    } else {
                        format!("{}._kn_export_snapshot_guard", f.a.data_schema().as_str())
                    };
                    let mut admin = f.tdb.admin().await;
                    let stop = tokio::time::Instant::now() + Duration::from_secs(4);
                    loop {
                        let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_locks WHERE database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND relation=$1::regclass AND mode='ShareLock' AND NOT granted)")
                            .bind(&relation).fetch_one(&mut admin).await.unwrap();
                        if waiting {
                            break;
                        }
                        assert!(tokio::time::Instant::now() < stop, "utility lock did not wait");
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                };
                tokio::select! { result=&mut start=>panic!("unexpected completed blocked export: {result:?}"), ()=observe=>{} }
                // Drop the real begin_with future while its privileged backend is blocked.
            }
            writer.rollback().await.unwrap();
            assert_clean(&idle(&db).await, f.tdb.app_role());
            let mut next = db.begin_tenant(&f.b, NodeBinding::root("test")).await.unwrap();
            assert_eq!(session(next.conn()).await.tenant, Some(f.b.id().to_string()));
            next.rollback().await.unwrap();
        }
        db.close().await;
    }
    f.db.close().await;
    f.tdb.disconnect_others().await;
}

#[sqlx::test(migrations = false)]
async fn export_new_tenant_guard_is_atomic_owned_and_never_adopts_existing_schema(
    pool: PgPoolOptions,
    connect: PgConnectOptions,
) {
    use crate::{ExportGuardMode, ExportWriteTarget};
    let f = fixture(pool, connect).await;
    export_guards_fixture(&f).await;
    let scope = TenantScope::new(TenantId::generate(), SchemaName::parse("t_new_export_guard").unwrap());
    let plan = [
        ExportWriteTarget::existing(f.b.clone(), ExportGuardMode::RowExclusive),
        ExportWriteTarget::new_tenant(scope.clone()),
    ];
    let mut invalid = f.db.begin_platform("test: missing catalog footprint").await.unwrap();
    assert!(invalid.export_write_guards(None, &plan).await.is_err());
    assert!(invalid.commit().await.is_err());
    let mut tx = f.db.begin_platform("test: new guard atomic rollback").await.unwrap();
    tx.export_write_guards(Some(ExportGuardMode::RowExclusive), &plan)
        .await
        .unwrap();
    tx.security_metadata_exclusive(scope.id()).await.unwrap();
    tx.rollback().await.unwrap();
    let mut admin = f.tdb.admin().await;
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='t_new_export_guard')")
            .fetch_one(&mut admin)
            .await
            .unwrap();
    assert!(!exists, "schema and guard must roll back with source transaction");
    let mut tx = f.db.begin_platform("test: create owned guard").await.unwrap();
    tx.export_write_guards(Some(ExportGuardMode::RowExclusive), &plan)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let owned:bool=sqlx::query_scalar("SELECT c.relowner='kn_platform'::regrole AND n.nspowner='kn_platform'::regrole FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.oid='t_new_export_guard._kn_export_snapshot_guard'::regclass").fetch_one(&mut admin).await.unwrap();
    assert!(owned);
    let mut refuse = f.db.begin_platform("test: no name-only adoption").await.unwrap();
    assert!(
        refuse
            .export_write_guards(Some(ExportGuardMode::RowExclusive), &plan)
            .await
            .is_err()
    );
    assert!(refuse.commit().await.is_err());
    let (_, authority) = f.db.security_preparation_for_testing().with_export_snapshot();
    let read = authority
        .begin(&scope, tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    assert!(read.guard_relations().0 > 0 && read.guard_relations().1 > 0);
    drop(read);
    f.db.close().await;
    f.tdb.disconnect_others().await;
}

// Plan and apply prerequisites (spec p2/31 R30, R41, R45, C12).

fn soon(duration: Duration) -> tokio::time::Instant {
    tokio::time::Instant::now() + duration
}

fn guard_relation(scope: &TenantScope) -> String {
    format!("{}._kn_export_snapshot_guard", scope.data_schema().as_str())
}

/// The guard and fence locks of the one transaction waiting for a lock in this database, as
/// `<lock>:<mode>`, the lock it waits for first; empty while nothing waits.
async fn waiter_locks(admin: &mut PgConnection, scope: &TenantScope) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT CASE \
             WHEN l.relation = 'public.kn_export_catalog_guard'::regclass THEN 'catalog' \
             WHEN l.relation = $1::regclass THEN 'tenant' \
             WHEN l.locktype = 'advisory' AND l.classid = $2::bigint::oid THEN 'ui' \
             WHEN l.locktype = 'advisory' AND l.classid = $3::bigint::oid THEN 'metadata' \
             END || ':' || l.mode \
         FROM pg_locks l \
         WHERE l.pid = (SELECT w.pid FROM pg_locks w WHERE NOT w.granted AND w.database = \
                        (SELECT oid FROM pg_database WHERE datname = current_database()) LIMIT 1) \
           AND (l.relation IN ('public.kn_export_catalog_guard'::regclass, $1::regclass) \
                OR (l.locktype = 'advisory' AND l.classid IN ($2::bigint::oid, $3::bigint::oid))) \
         ORDER BY l.granted, l.locktype DESC, l.relation",
    )
    .bind(guard_relation(scope))
    .bind(i64::from(crate::UI_INPUT_LOCK_CLASS))
    .bind(i64::from(crate::SECURITY_METADATA_LOCK_CLASS))
    .fetch_all(admin)
    .await
    .unwrap()
}

/// Starts an apply behind `holder` and checks what it waits for and already holds, then releases.
async fn assert_apply_waits(f: &Fixture, holder: crate::PlatformTx<'_>, waits: &str, held: &[&str]) {
    let authority = f.db.security_preparation_for_testing();
    let start = authority.begin_apply(&f.a, Duration::from_secs(20), soon(Duration::from_secs(30)));
    let observe = async {
        let mut admin = f.tdb.admin().await;
        let stop = soon(Duration::from_secs(10));
        loop {
            let mut locks = waiter_locks(&mut admin, &f.a).await;
            if !locks.is_empty() {
                let first = locks.remove(0);
                assert_eq!(first, waits);
                locks.sort();
                assert_eq!(locks, held, "behind {waits}");
                break;
            }
            assert!(tokio::time::Instant::now() < stop, "the apply never waited for {waits}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        holder.rollback().await.unwrap();
    };
    let (preparing, ()) = tokio::join!(start, observe);
    preparing
        .unwrap()
        .narrow_for_apply(NodeBinding::root("test"))
        .await
        .unwrap()
        .rollback()
        .await
        .unwrap();
}

/// A provider whose statement limit is far below any lock budget here.
struct TightStatements;

impl TxTimeouts for TightStatements {
    fn tenant(&self, _scope: &TenantScope) -> Timeouts {
        self.platform("tenant")
    }

    fn platform(&self, _label: &'static str) -> Timeouts {
        Timeouts {
            acquire: Duration::from_secs(5),
            statement: Duration::from_millis(100),
            idle_in_transaction: Duration::from_secs(30),
        }
    }
}

async fn lock_timeout(conn: impl Executor<'_, Database = Postgres>) -> String {
    sqlx::query_scalar("SELECT current_setting('lock_timeout')")
        .fetch_one(conn)
        .await
        .unwrap()
}

#[test]
fn export_guard_modes_rank_as_postgres_does() {
    use crate::ExportGuardMode::{AccessExclusive, RowExclusive, Share};
    assert!(RowExclusive < Share && Share < AccessExclusive);
    assert_eq!(Share.max(AccessExclusive), AccessExclusive);
    assert_eq!(RowExclusive.max(Share), Share);
}

#[sqlx::test(migrations = false)]
async fn share_catalog_guard_admits_share_and_exports_and_blocks_writers(
    pool: PgPoolOptions,
    connect: PgConnectOptions,
) {
    use crate::ExportGuardMode::{RowExclusive, Share};
    let f = fixture(pool, connect).await;
    export_guards_fixture(&f).await;
    let mut first = f.db.begin_platform("test: share").await.unwrap();
    first.export_write_guards(Some(Share), &[]).await.unwrap();
    assert!(
        !first.has_export_catalog_guard(),
        "SHARE fences no export, so it proves no catalog write"
    );
    let mut second = f.db.begin_platform("test: second share").await.unwrap();
    second.export_write_guards(Some(Share), &[]).await.unwrap();

    let (_, export) = f.db.security_preparation_for_testing().with_export_snapshot();
    let read = export.begin(&f.a, soon(Duration::from_secs(5))).await.unwrap();
    drop(read);

    let mut writer = f.db.begin_platform("test: catalog writer").await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '100ms'")
        .execute(writer.conn())
        .await
        .unwrap();
    let error = writer.export_write_guards(Some(RowExclusive), &[]).await.unwrap_err();
    assert!(matches!(error, DbError::LockTimeout), "{error:?}");
    writer.rollback().await.unwrap();

    second.rollback().await.unwrap();
    first.rollback().await.unwrap();
    let mut writer = f.db.begin_platform("test: catalog writer").await.unwrap();
    writer.export_write_guards(Some(RowExclusive), &[]).await.unwrap();
    assert!(writer.has_export_catalog_guard());
    writer.rollback().await.unwrap();
    f.tdb.disconnect_others().await;
}

#[sqlx::test(migrations = false)]
async fn share_is_refused_on_a_tenant_guard(pool: PgPoolOptions, connect: PgConnectOptions) {
    use crate::{ExportGuardMode, ExportWriteTarget};
    let f = fixture(pool, connect).await;
    export_guards_fixture(&f).await;
    let target = ExportWriteTarget::existing(f.a.clone(), ExportGuardMode::Share);

    let mut tx = f.db.begin_platform("test: share on a tenant").await.unwrap();
    let error = tx
        .export_write_guards(None, std::slice::from_ref(&target))
        .await
        .unwrap_err();
    assert!(matches!(error, DbError::SecurityBoundary(_)), "{error:?}");
    assert!(!tx.has_export_write_guard(&f.a));
    assert!(tx.commit().await.is_err());

    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let error = tx.export_write_guard(ExportGuardMode::Share).await.unwrap_err();
    assert!(matches!(error, DbError::SecurityBoundary(_)), "{error:?}");
    assert!(tx.commit().await.is_err());

    // Beside a stronger entry for the same tenant it is still refused, not merged away.
    let authority = f.db.security_preparation_for_testing();
    let strong = ExportWriteTarget::existing(f.a.clone(), ExportGuardMode::AccessExclusive);
    let error = authority
        .begin_with_export_guards(&f.a, None, &[strong, target], soon(Duration::from_secs(5)))
        .await
        .unwrap_err();
    assert!(matches!(error, DbError::SecurityBoundary(_)), "{error:?}");

    // A new tenant writes the catalog, which SHARE does not allow.
    let fresh = tenant(&f.db, "fresh").await;
    let mut tx = f.db.begin_platform("test: new tenant under share").await.unwrap();
    let error = tx
        .export_write_guards(
            Some(ExportGuardMode::Share),
            &[ExportWriteTarget::new_tenant(fresh.clone())],
        )
        .await
        .unwrap_err();
    assert!(matches!(error, DbError::SecurityBoundary(_)), "{error:?}");
    drop(tx);
    assert!(!schema_exists(&f, fresh.data_schema()).await);
    f.tdb.disconnect_others().await;
}

#[sqlx::test(migrations = false)]
async fn apply_takes_its_locks_in_the_universal_order(pool: PgPoolOptions, connect: PgConnectOptions) {
    use crate::{ExportGuardMode, ExportWriteTarget};
    let f = fixture(pool, connect).await;
    export_guards_fixture(&f).await;
    let catalog = "catalog:ShareLock";
    let tenant_guard = "tenant:AccessExclusiveLock";
    let ui = "ui:ShareLock";
    let metadata = "metadata:ExclusiveLock";

    let mut holder = f.db.begin_platform("test: catalog holder").await.unwrap();
    holder
        .export_write_guards(Some(ExportGuardMode::RowExclusive), &[])
        .await
        .unwrap();
    assert_apply_waits(&f, holder, catalog, &[]).await;

    let mut holder = f.db.begin_platform("test: tenant guard holder").await.unwrap();
    let row = ExportWriteTarget::existing(f.a.clone(), ExportGuardMode::RowExclusive);
    holder.export_write_guards(None, &[row]).await.unwrap();
    assert_apply_waits(&f, holder, tenant_guard, &[catalog]).await;

    let mut holder = f.db.begin_platform("test: UI input holder").await.unwrap();
    holder.ui_input_exclusive().await.unwrap();
    assert_apply_waits(&f, holder, ui, &[catalog, tenant_guard]).await;

    let mut holder = f.db.begin_platform("test: metadata holder").await.unwrap();
    holder.security_metadata_exclusive(f.a.id()).await.unwrap();
    assert_apply_waits(&f, holder, metadata, &[catalog, tenant_guard, ui]).await;

    // Another tenant's metadata is no part of this footprint.
    let mut other = f.db.begin_platform("test: other tenant").await.unwrap();
    other.security_metadata_exclusive(f.b.id()).await.unwrap();
    let authority = f.db.security_preparation_for_testing();
    let mut preparing = authority
        .begin_apply(&f.a, Duration::from_secs(2), soon(Duration::from_secs(10)))
        .await
        .unwrap();
    let (isolation, read_only): (String, String) =
        sqlx::query_as("SELECT current_setting('transaction_isolation'), current_setting('transaction_read_only')")
            .fetch_one(preparing.conn())
            .await
            .unwrap();
    assert_eq!((isolation.as_str(), read_only.as_str()), ("read committed", "off"));
    drop(preparing);
    other.rollback().await.unwrap();
    f.tdb.disconnect_others().await;
}

#[sqlx::test(migrations = false)]
async fn lock_budget_expires_before_the_deadline(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    export_guards_fixture(&f).await;
    let budget = Duration::from_millis(200);
    let deadline = Duration::from_secs(30);
    // A statement limit below the budget must not turn a busy lock into a statement timeout.
    let tight = f.db.clone().with_timeouts(Arc::new(TightStatements));
    for db in [f.db.clone(), tight] {
        let authority = db.security_preparation_for_testing();
        let mut holder = f.db.begin_platform("test: tenant guard holder").await.unwrap();
        holder.security_metadata_exclusive(f.a.id()).await.unwrap();
        let started = Instant::now();
        let error = authority.begin_apply(&f.a, budget, soon(deadline)).await.unwrap_err();
        assert!(matches!(error, DbError::LockTimeout), "{error:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
        holder.rollback().await.unwrap();

        // A second apply: the same answer, from the tenant guard.
        let first = authority.begin_apply(&f.a, budget, soon(deadline)).await.unwrap();
        let error = authority.begin_apply(&f.a, budget, soon(deadline)).await.unwrap_err();
        assert!(matches!(error, DbError::LockTimeout), "{error:?}");
        // A plan during an apply waits the same way.
        let (_, export) = db.security_preparation_for_testing().with_export_snapshot();
        let error = export.begin_budgeted(&f.a, budget, soon(deadline)).await.unwrap_err();
        assert!(matches!(error, DbError::LockTimeout), "{error:?}");
        drop(first);
    }
    f.tdb.disconnect_others().await;
}

#[sqlx::test(migrations = false)]
async fn lock_budget_is_capped_by_the_deadline_and_stays_for_core_locks(
    pool: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let f = fixture(pool, connect).await;
    export_guards_fixture(&f).await;
    let authority = f.db.security_preparation_for_testing();

    let mut preparing = authority
        .begin_apply(&f.a, Duration::from_millis(250), soon(Duration::from_secs(10)))
        .await
        .unwrap();
    assert_eq!(lock_timeout(preparing.conn()).await, "250ms");

    // Core's administrator lock, on the preparation's own connection.
    let mut admin = f.tdb.admin().await;
    sqlx::query("BEGIN").execute(&mut admin).await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(4242)")
        .execute(&mut admin)
        .await
        .unwrap();
    let error: DbError = sqlx::query("SELECT pg_advisory_xact_lock(4242)")
        .execute(preparing.conn())
        .await
        .unwrap_err()
        .into();
    assert!(matches!(error, DbError::LockTimeout), "{error:?}");
    drop(preparing);
    sqlx::query("ROLLBACK").execute(&mut admin).await.unwrap();

    let mut preparing = authority
        .begin_apply(&f.a, Duration::from_secs(3600), soon(Duration::from_secs(5)))
        .await
        .unwrap();
    let wait: i64 = sqlx::query_scalar("SELECT setting::bigint FROM pg_settings WHERE name = 'lock_timeout'")
        .fetch_one(preparing.conn())
        .await
        .unwrap();
    assert!((1..=5000).contains(&wait), "{wait}");
    drop(preparing);

    let (_, export) = authority.with_export_snapshot();
    let mut read = export
        .begin_budgeted(&f.a, Duration::from_millis(250), soon(Duration::from_secs(10)))
        .await
        .unwrap();
    assert_eq!(lock_timeout(read.conn()).await, "250ms");
    drop(read);
    let mut read = export.begin(&f.a, soon(Duration::from_secs(5))).await.unwrap();
    let wait: i64 = sqlx::query_scalar("SELECT setting::bigint FROM pg_settings WHERE name = 'lock_timeout'")
        .fetch_one(read.conn())
        .await
        .unwrap();
    assert!((1000..=5000).contains(&wait), "begin keeps the remaining time: {wait}");
    drop(read);
    f.tdb.disconnect_others().await;
}

#[sqlx::test(migrations = false)]
async fn narrow_for_apply_keeps_ddl_on_one_connection(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    export_guards_fixture(&f).await;
    for (index, db) in [f.single(), f.single_via_pgbouncer()].into_iter().enumerate() {
        let authority = db.security_preparation_for_testing();
        let mut preparing = authority
            .begin_apply(&f.a, Duration::from_secs(2), soon(Duration::from_secs(60)))
            .await
            .unwrap();
        let id = preparing.id();
        let backend: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(preparing.conn())
            .await
            .unwrap();
        let mut tx = preparing.narrow_for_apply(NodeBinding::root("test")).await.unwrap();
        assert_eq!(tx.id(), id);
        assert_eq!(tx.tenant(), f.a.id());
        assert!(tx.has_security_metadata_guard());
        assert!(tx.has_ui_input_guard());
        assert!(tx.has_export_write_guard());
        assert_ne!(current_user(&mut tx).await, "kn_platform");
        assert_eq!(lock_timeout(tx.conn()).await, "30s", "the tenant statement limit");
        let same: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(tx.conn())
            .await
            .unwrap();
        assert_eq!(same, backend);

        let table = format!("applied_{index}");
        let mut ddl = tx.ddl(DDL_LOCK_TIMEOUT).await.unwrap();
        for op in user_table_ops(&table) {
            ddl.apply(&op).await.unwrap();
        }
        assert!(ddl.catalog().await.unwrap().tables.contains_key(&table));
        ddl.finish().await.unwrap();
        assert_ne!(current_user(&mut tx).await, "kn_platform");
        tx.commit().await.unwrap();

        // The pool's one connection comes back clean.
        let mut next = db.begin_tenant(&f.b, NodeBinding::root("test")).await.unwrap();
        assert_ne!(current_user(&mut next).await, "kn_platform");
        assert_eq!(lock_timeout(next.conn()).await, "0");
        next.rollback().await.unwrap();
        db.close().await;
    }
    f.tdb.disconnect_others().await;
}

#[sqlx::test(migrations = false)]
async fn each_narrowing_refuses_the_other_program(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    export_guards_fixture(&f).await;
    let authority = f.db.security_preparation_for_testing();

    let preparing = authority
        .begin_apply(&f.a, Duration::from_secs(2), soon(Duration::from_secs(10)))
        .await
        .unwrap();
    let error = preparing.narrow(NodeBinding::root("test")).await.unwrap_err();
    assert!(matches!(error, DbError::SecurityBoundary(_)), "{error:?}");

    let preparing = authority
        .begin(&f.a, &[f.a.id()], soon(Duration::from_secs(10)))
        .await
        .unwrap();
    let error = preparing.narrow_for_apply(NodeBinding::root("test")).await.unwrap_err();
    assert!(matches!(error, DbError::SecurityBoundary(_)), "{error:?}");

    // Both refusals rolled back: the locks are free, and plain narrow still has no DDL.
    let mut tx = authority
        .begin(&f.a, &[f.a.id()], soon(Duration::from_secs(10)))
        .await
        .unwrap()
        .narrow(NodeBinding::root("test"))
        .await
        .unwrap();
    let error = tx.ddl(DDL_LOCK_TIMEOUT).await.unwrap_err();
    assert!(matches!(error, DbError::SecurityBoundary(_)), "{error:?}");
    assert!(tx.is_poisoned());
    assert!(tx.commit().await.is_err());
    f.tdb.disconnect_others().await;
}

#[sqlx::test(migrations = false)]
async fn ddl_under_an_elapsed_deadline_fails_and_poisons(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    tx.bound_security_deadline(soon(Duration::from_millis(50))).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let error = tx.ddl(DDL_LOCK_TIMEOUT).await.unwrap_err();
    assert!(matches!(error, DbError::SecurityBoundary(_)), "{error:?}");
    assert!(tx.is_poisoned());
    assert!(sqlx::query("SELECT 1").execute(tx.conn()).await.is_err());
    assert!(tx.commit().await.is_err());

    // Inside an open session: apply fails, and nothing clears the poison.
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    tx.bound_security_deadline(soon(Duration::from_millis(300))).unwrap();
    let mut ddl = tx.ddl(DDL_LOCK_TIMEOUT).await.unwrap();
    ddl.apply(&DdlOp::CreateSchema).await.unwrap();
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert!(ddl.apply(&DdlOp::CreateTable { table: "late".into() }).await.is_err());
    assert!(ddl.catalog().await.is_err());
    assert!(ddl.lock_public_targets(DDL_LOCK_TIMEOUT).await.is_err());
    assert!(ddl.finish().await.is_err());
    assert!(tx.is_poisoned());
    assert!(tx.commit().await.is_err());

    // Waiting for the DDL lock ends at the deadline, not at the longer lock timeout.
    let mut holder = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let held = holder.ddl(DDL_LOCK_TIMEOUT).await.unwrap();
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    tx.bound_security_deadline(soon(Duration::from_millis(200))).unwrap();
    let started = Instant::now();
    assert!(tx.ddl(Duration::from_secs(60)).await.is_err());
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(tx.is_poisoned());
    drop(tx);
    held.finish().await.unwrap();
    holder.rollback().await.unwrap();
}

#[sqlx::test(migrations = false)]
async fn finish_restores_the_lock_budget_in_force(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    export_guards_fixture(&f).await;
    let authority = f.db.security_preparation_for_testing();
    let mut tx = authority
        .begin_apply(&f.a, Duration::from_secs(2), soon(Duration::from_secs(20)))
        .await
        .unwrap()
        .narrow_for_apply(NodeBinding::root("test"))
        .await
        .unwrap();
    let before = lock_timeout(tx.conn()).await;
    assert_ne!(before, "0");
    let mut ddl = tx.ddl(Duration::from_millis(700)).await.unwrap();
    ddl.lock_public_targets(Duration::from_millis(900)).await.unwrap();
    ddl.finish().await.unwrap();
    assert_eq!(lock_timeout(tx.conn()).await, before);
    tx.rollback().await.unwrap();

    // A deadline set on an ordinary transaction finds no budget, and restores that.
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '1234ms'")
        .execute(tx.conn())
        .await
        .unwrap();
    tx.bound_security_deadline(soon(Duration::from_secs(20))).unwrap();
    tx.ddl(Duration::from_millis(700))
        .await
        .unwrap()
        .finish()
        .await
        .unwrap();
    assert_eq!(lock_timeout(tx.conn()).await, "1234ms");
    tx.rollback().await.unwrap();

    // Without a deadline, the session ends on the default, as it always has.
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '1234ms'")
        .execute(tx.conn())
        .await
        .unwrap();
    tx.ddl(Duration::from_millis(700))
        .await
        .unwrap()
        .finish()
        .await
        .unwrap();
    assert_eq!(lock_timeout(tx.conn()).await, "0");
    tx.rollback().await.unwrap();
    f.tdb.disconnect_others().await;
}

#[sqlx::test(migrations = false)]
async fn public_target_lock_contends_across_tenants(pool: PgPoolOptions, connect: PgConnectOptions) {
    assert_ne!(crate::PUBLIC_DDL_LOCK_CLASS, crate::ddl::DDL_LOCK_CLASS);
    assert_ne!(crate::PUBLIC_DDL_LOCK_CLASS, crate::SECURITY_METADATA_LOCK_CLASS);
    assert_ne!(crate::PUBLIC_DDL_LOCK_CLASS, crate::UI_INPUT_LOCK_CLASS);
    let f = fixture(pool, connect).await;
    export_guards_fixture(&f).await;
    let timeout = Duration::from_millis(200);
    let tight = f.single_via_pgbouncer().with_timeouts(Arc::new(TightStatements));
    for (first_db, second_db) in [
        (f.single(), f.single_via_pgbouncer()),
        (f.single_via_pgbouncer(), tight),
    ] {
        let first_authority = first_db.security_preparation_for_testing();
        let second_authority = second_db.security_preparation_for_testing();
        let deadline = soon(Duration::from_secs(20));
        let mut first = first_authority
            .begin_apply(&f.a, timeout, deadline)
            .await
            .unwrap()
            .narrow_for_apply(NodeBinding::root("test"))
            .await
            .unwrap();
        let mut ddl = first.ddl(DDL_LOCK_TIMEOUT).await.unwrap();
        ddl.lock_public_targets(Duration::from_secs(2)).await.unwrap();
        ddl.lock_public_targets(Duration::from_secs(2)).await.unwrap();

        let mut second = second_authority
            .begin_apply(&f.b, timeout, deadline)
            .await
            .unwrap()
            .narrow_for_apply(NodeBinding::root("test"))
            .await
            .unwrap();
        let mut other = second.ddl(DDL_LOCK_TIMEOUT).await.unwrap();
        let started = Instant::now();
        let error = other.lock_public_targets(timeout).await.unwrap_err();
        assert!(matches!(error, DbError::LockTimeout), "{error:?}");
        assert!(started.elapsed() < Duration::from_secs(3));
        drop(other);
        second.rollback().await.unwrap();

        ddl.finish().await.unwrap();
        first.commit().await.unwrap();

        // The commit released it; the rollback left the one connection usable.
        let mut second = second_db.begin_tenant(&f.b, NodeBinding::root("test")).await.unwrap();
        let mut other = second.ddl(DDL_LOCK_TIMEOUT).await.unwrap();
        other.lock_public_targets(timeout).await.unwrap();
        other.finish().await.unwrap();
        second.commit().await.unwrap();
        first_db.close().await;
        second_db.close().await;
    }
    f.tdb.disconnect_others().await;
}

#[sqlx::test(migrations = false)]
async fn public_target_timeout_governs_later_apply_until_finish(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let mut setup = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let mut ddl = setup.ddl(DDL_LOCK_TIMEOUT).await.unwrap();
    ddl.apply(&DdlOp::CreateSchema).await.unwrap();
    for op in user_table_ops("shared") {
        ddl.apply(&op).await.unwrap();
    }
    ddl.finish().await.unwrap();
    setup.commit().await.unwrap();

    // Someone reads the table, so the ALTER below has to wait for its lock.
    let mut reader = f.tdb.admin().await;
    sqlx::query("BEGIN").execute(&mut reader).await.unwrap();
    let lock = format!("LOCK TABLE {}.shared IN ACCESS SHARE MODE", f.a.data_schema().as_str());
    reader.execute(AssertSqlSafe(lock)).await.unwrap();

    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    tx.bound_security_deadline(soon(Duration::from_secs(30))).unwrap();
    let mut ddl = tx.ddl(Duration::from_secs(20)).await.unwrap();
    ddl.lock_public_targets(Duration::from_millis(200)).await.unwrap();
    let started = Instant::now();
    let error = ddl
        .apply(&DdlOp::AddColumn {
            table: "shared".into(),
            column: "extra".into(),
            column_type: ColumnType::Text,
        })
        .await
        .unwrap_err();
    assert!(matches!(error, DbError::LockTimeout), "{error:?}");
    assert!(started.elapsed() < Duration::from_secs(5));
    drop(ddl);
    tx.rollback().await.unwrap();
    sqlx::query("ROLLBACK").execute(&mut reader).await.unwrap();
}

// Template databases (`TestDatabase::provision_from_template`).

/// A fingerprint no earlier run used, so the first call builds its template.
fn fresh_fingerprint() -> String {
    format!("test-{}", Uuid::new_v4())
}

/// An empty database next to the `sqlx::test` one, for a second copy of a template.
async fn extra_database(connect: &PgConnectOptions) -> (String, PgConnectOptions) {
    let name = format!("kn_tpl_test_{}", Uuid::new_v4().simple());
    let mut admin = PgConnection::connect_with(connect).await.unwrap();
    admin
        .execute(AssertSqlSafe(format!("CREATE DATABASE {}", quote_identifier(&name))))
        .await
        .unwrap();
    admin.close().await.unwrap();
    let options = connect.clone().database(&name);
    (name, options)
}

async fn drop_databases(connect: &PgConnectOptions, names: &[&str]) {
    let mut admin = PgConnection::connect_with(connect).await.unwrap();
    for name in names {
        admin
            .execute(AssertSqlSafe(format!(
                "DROP DATABASE IF EXISTS {} WITH (FORCE)",
                quote_identifier(name)
            )))
            .await
            .unwrap();
    }
    admin.close().await.unwrap();
}

async fn template_exists(connect: &PgConnectOptions, fingerprint: &str) -> bool {
    let mut admin = PgConnection::connect_with(connect).await.unwrap();
    let exists = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)")
        .bind(crate::testing::template_name(fingerprint))
        .fetch_one(&mut admin)
        .await
        .unwrap();
    admin.close().await.unwrap();
    exists
}

#[sqlx::test(migrations = false)]
async fn template_copies_are_migrated_isolated_and_keep_the_role_contract(
    pool: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let fingerprint = fresh_fingerprint();
    let built = AtomicUsize::new(0);
    let first = TestDatabase::provision_from_template(pool.clone(), connect.clone(), &fingerprint, async |tdb| {
        built.fetch_add(1, Ordering::SeqCst);
        tdb.run_as_platform(FIXTURE).await;
        // A pool left open must not block the copy.
        let db = tdb.db();
        let _ = tenant(&db, "built-in-template").await;
    })
    .await;
    let (other, other_connect) = extra_database(&connect).await;
    let second = TestDatabase::provision_from_template(pool, other_connect, &fingerprint, async |_| {
        built.fetch_add(1, Ordering::SeqCst);
    })
    .await;
    assert_eq!(built.load(Ordering::SeqCst), 1, "the second copy reuses the template");
    assert_eq!(first.app_role(), second.app_role());
    assert_ne!(first.name(), second.name());

    // The copies hold the template's rows and run as the NOINHERIT app role with the default
    // privileges the fixture granted to it (`session_user` at build time).
    for tdb in [&first, &second] {
        let db = tdb.db();
        let a = tenant(&db, "a").await;
        let mut tx = db.begin_tenant(&a, NodeBinding::root("test")).await.unwrap();
        let role: String = sqlx::query_scalar("SELECT session_user::text")
            .fetch_one(tx.conn())
            .await
            .unwrap();
        assert_eq!(role, tdb.app_role());
        insert_item(tx.conn(), a.id().as_uuid(), "x").await.unwrap();
        tx.commit().await.unwrap();
        let mut conn = tdb.admin().await;
        assert_eq!(
            count(&mut conn, "tenant").await,
            2,
            "the template's tenant and this test's"
        );
        let owner: String = sqlx::query_scalar(
            "SELECT pg_get_userbyid(datdba)::text FROM pg_database WHERE datname = current_database()",
        )
        .fetch_one(&mut conn)
        .await
        .unwrap();
        assert_eq!(owner, "kn_platform");
        conn.close().await.unwrap();
    }
    // Writes in one copy do not reach the other.
    let mut conn = first.admin().await;
    assert_eq!(count(&mut conn, "item").await, 1);
    conn.close().await.unwrap();
    let mut conn = second.admin().await;
    assert_eq!(count(&mut conn, "item").await, 1);
    conn.close().await.unwrap();
    let mut conn = connect_as_master(&connect).await;
    let template = crate::testing::template_name(&fingerprint);
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE datname = $1")
        .bind(&template)
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(sessions, 0);
    conn.close().await.unwrap();
    drop_databases(&connect, &[&other, &template]).await;
}

async fn connect_as_master(connect: &PgConnectOptions) -> PgConnection {
    PgConnection::connect_with(connect).await.unwrap()
}

#[sqlx::test(migrations = false)]
async fn concurrent_first_callers_build_one_template(pool: PgPoolOptions, connect: PgConnectOptions) {
    let fingerprint = fresh_fingerprint();
    let built = Arc::new(AtomicUsize::new(0));
    let mut names = Vec::new();
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let (name, options) = extra_database(&connect).await;
        names.push(name);
        let (pool, fingerprint, built) = (pool.clone(), fingerprint.clone(), built.clone());
        tasks.push(tokio::spawn(async move {
            let tdb = TestDatabase::provision_from_template(pool, options, &fingerprint, async |tdb| {
                built.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(300)).await;
                tdb.run_as_platform(FIXTURE).await;
            })
            .await;
            let mut conn = tdb.admin().await;
            let tables = count(&mut conn, "tenant").await;
            conn.close().await.unwrap();
            tables
        }));
    }
    for task in tasks {
        assert_eq!(task.await.unwrap(), 0, "every copy has the fixture's tables");
    }
    assert_eq!(built.load(Ordering::SeqCst), 1);
    let template = crate::testing::template_name(&fingerprint);
    let mut all: Vec<&str> = names.iter().map(String::as_str).collect();
    all.push(&template);
    drop_databases(&connect, &all).await;
}

#[sqlx::test(migrations = false)]
async fn a_failed_build_leaves_no_template_and_the_next_caller_builds(pool: PgPoolOptions, connect: PgConnectOptions) {
    let fingerprint = fresh_fingerprint();
    let failed = {
        let (pool, connect, fingerprint) = (pool.clone(), connect.clone(), fingerprint.clone());
        tokio::spawn(async move {
            TestDatabase::provision_from_template(pool, connect, &fingerprint, async |tdb| {
                tdb.run_as_platform("CREATE TABLE half_built (id int)").await;
                panic!("the build fails");
            })
            .await
        })
        .await
    };
    assert!(failed.is_err());
    assert!(!template_exists(&connect, &fingerprint).await);

    let tdb = TestDatabase::provision_from_template(pool, connect.clone(), &fingerprint, async |tdb| {
        tdb.run_as_platform("CREATE TABLE built (id int)").await;
    })
    .await;
    let mut conn = tdb.admin().await;
    let tables: Vec<String> = sqlx::query_scalar("SELECT tablename::text FROM pg_tables WHERE schemaname = 'public'")
        .fetch_all(&mut conn)
        .await
        .unwrap();
    assert_eq!(tables, ["built"], "the unfinished build is gone");
    conn.close().await.unwrap();
    drop_databases(&connect, &[&crate::testing::template_name(&fingerprint)]).await;
}

#[test]
fn template_names_follow_the_fingerprint() {
    use crate::testing::template_name;
    let name = template_name("one");
    assert_eq!(name, template_name("one"));
    assert_ne!(name, template_name("two"));
    assert!(name.starts_with("kn_tpl_") && name.len() == 39);
    assert!(name.len() + "_app".len() <= 63);
}

/// Spec p2/32 §9.5: a bounded row lock waits at most its timeout, fails with `LockTimeout`, and
/// restores the `lock_timeout` it found once it has the row.
#[sqlx::test(migrations = false)]
async fn lock_row_within_is_bounded_and_restores(pool: PgPoolOptions, connect: PgConnectOptions) {
    const LOCK: &str = "SELECT 1 FROM item WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE";
    let f = fixture(pool, connect).await;
    let id = items(&f.db, &f.a, 1).await[0];

    let mut holder = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    sqlx::query("SELECT 1 FROM item WHERE tenant_id = $1 AND id = $2 FOR SHARE")
        .bind(f.a.id().as_uuid())
        .bind(id)
        .execute(holder.conn())
        .await
        .unwrap();

    let mut waiter = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let started = Instant::now();
    let error = waiter
        .lock_row_within(Duration::from_millis(200), LOCK, id)
        .await
        .unwrap_err();
    assert!(matches!(error, DbError::LockTimeout), "{error:?}");
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(waiter.is_poisoned());
    waiter.rollback().await.unwrap();
    holder.commit().await.unwrap();

    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let before: String = sqlx::query_scalar("SELECT current_setting('lock_timeout')")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert!(tx.lock_row_within(Duration::from_millis(200), LOCK, id).await.unwrap());
    assert!(
        !tx.lock_row_within(Duration::from_millis(200), LOCK, Uuid::now_v7())
            .await
            .unwrap()
    );
    let after: String = sqlx::query_scalar("SELECT current_setting('lock_timeout')")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(before, after);
    tx.commit().await.unwrap();
}

/// Kn-dev spec p4/03 C23: a bounded tenant guard waits at most its timeout behind an export,
/// fails with `LockTimeout` and leaves a transaction that only rolls back; once granted, it
/// holds the guard and restores the `lock_timeout` it found.
#[sqlx::test(migrations = false)]
async fn export_write_guard_within_is_bounded_and_restores(pool: PgPoolOptions, connect: PgConnectOptions) {
    use crate::{ExportGuardMode, ExportWriteTarget};
    let f = fixture(pool, connect).await;
    export_guards_fixture(&f).await;

    let mut holder = f.db.begin_platform("test: export holder").await.unwrap();
    holder
        .export_write_guards(
            None,
            &[ExportWriteTarget::existing(
                f.a.clone(),
                ExportGuardMode::AccessExclusive,
            )],
        )
        .await
        .unwrap();
    let mut waiter = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let started = Instant::now();
    let error = waiter
        .export_write_guard_within(ExportGuardMode::RowExclusive, Duration::from_millis(200))
        .await
        .unwrap_err();
    assert!(matches!(error, DbError::LockTimeout), "{error:?}");
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(waiter.is_poisoned());
    assert!(!waiter.has_export_write_guard());
    waiter.rollback().await.unwrap();
    holder.rollback().await.unwrap();

    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let before = lock_timeout(tx.conn()).await;
    tx.export_write_guard_within(ExportGuardMode::RowExclusive, Duration::from_millis(200))
        .await
        .unwrap();
    assert!(tx.has_export_write_guard());
    assert!(!tx.is_poisoned());
    assert_eq!(lock_timeout(tx.conn()).await, before);
    assert!(
        tx.export_write_guard_within(ExportGuardMode::RowExclusive, Duration::from_millis(200))
            .await
            .is_err(),
        "the footprint cannot be extended"
    );
    tx.rollback().await.unwrap();
}

/// Kn-dev spec p3/06 C7: a savepoint undoes its own part only, a failed statement in it
/// included, and savepoints end innermost first.
#[sqlx::test(migrations = false)]
async fn savepoints_undo_their_own_part(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let tenant = tx.tenant_predicate(TableTenancy::Tenant).value();
    insert_item(tx.conn(), tenant, "kept").await.unwrap();

    let undone = tx.savepoint().await.unwrap();
    insert_item(tx.conn(), tenant, "undone").await.unwrap();
    tx.rollback_to_savepoint(undone).await.unwrap();
    assert_eq!(count(tx.conn(), "item").await, 1, "the rolled-back part is gone");

    let failed = tx.savepoint().await.unwrap();
    let error = sqlx::query("SELECT 1 / 0").execute(tx.conn()).await.unwrap_err();
    assert!(matches!(DbError::from(error), DbError::Database(_)));
    tx.rollback_to_savepoint(failed).await.unwrap();
    assert_eq!(
        count(tx.conn(), "item").await,
        1,
        "usable again after a failed statement"
    );

    let outer = tx.savepoint().await.unwrap();
    insert_item(tx.conn(), tenant, "released").await.unwrap();
    let inner = tx.savepoint().await.unwrap();
    let refused = tx.release_savepoint(outer).await.unwrap_err();
    assert!(matches!(refused, DbError::SecurityBoundary(_)), "{refused:?}");
    tx.rollback_to_savepoint(inner).await.unwrap();
    // The outer savepoint was consumed by the refused call; the transaction still commits it.
    tx.commit().await.unwrap();

    let mut read = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    assert_eq!(count(read.conn(), "item").await, 2, "kept and released");
    read.commit().await.unwrap();
}

/// Kn-dev spec p3/06 C13: a bound cancels a statement in the database at what is left of it,
/// the connection stays usable, and ending the bound restores the transaction's own limit.
#[sqlx::test(migrations = false)]
async fn bounded_statements_time_out_in_the_database(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let mut database = f.tdb.database();
    database.pool_max = 1;
    let options = DbOptions {
        min_idle: 0,
        tenant_statement_timeout: Duration::from_secs(30),
        acquire_timeout: Duration::from_secs(5),
        ..DbOptions::default()
    };
    let db = Db::connect(&database, options).unwrap();
    let mut tx = db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();

    tx.bound_statements(Some(tokio::time::Instant::now() + Duration::from_millis(300)))
        .await
        .unwrap();
    let step = tx.savepoint().await.unwrap();
    let started = Instant::now();
    let error: DbError = sqlx::query("SELECT pg_sleep(30)")
        .execute(tx.conn())
        .await
        .unwrap_err()
        .into();
    assert!(matches!(error, DbError::StatementTimeout), "{error:?}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "cancelled at the bound, not the limit"
    );
    tx.rollback_to_savepoint(step).await.unwrap();

    // Past the bound, a statement gets 1 ms and fails the same way.
    let late = tx.savepoint().await.unwrap();
    let error: DbError = sqlx::query("SELECT pg_sleep(1)")
        .execute(tx.conn())
        .await
        .unwrap_err()
        .into();
    assert!(matches!(error, DbError::StatementTimeout), "{error:?}");
    tx.rollback_to_savepoint(late).await.unwrap();

    tx.bound_statements(None).await.unwrap();
    let limit: String = sqlx::query_scalar("SELECT current_setting('statement_timeout')")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(limit, "30s", "the transaction's own limit is back");
    tx.commit().await.unwrap();
}

/// Kn-dev spec p9/01 C3: the tree lock is a class of its own ("knot"), keyed by the tenant: one
/// tenant's holder makes that tenant's next writer wait, never another tenant's, and never a
/// holder of the same tenant's DDL lock.
#[sqlx::test(migrations = false)]
async fn org_tree_lock_is_its_own_class(pool: PgPoolOptions, connect: PgConnectOptions) {
    assert_eq!(crate::ORG_TREE_LOCK_CLASS, 0x6B6E_6F74);
    assert_ne!(crate::ORG_TREE_LOCK_CLASS, crate::ddl::DDL_LOCK_CLASS);
    assert_ne!(crate::ORG_TREE_LOCK_CLASS, crate::PUBLIC_DDL_LOCK_CLASS);
    assert_eq!(crate::org_tree_lock_key(f_id()), crate::ddl::ddl_lock_key(f_id()));
    let f = fixture(pool, connect).await;

    let mut holder = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    holder.lock_org_tree(Duration::from_secs(1)).await.unwrap();
    // Re-entrant in the same transaction.
    holder.lock_org_tree(Duration::from_secs(1)).await.unwrap();
    let (class, key): (i32, i32) = sqlx::query_as(
        "SELECT classid::int, objid::int FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid() LIMIT 1",
    )
    .fetch_one(holder.conn())
    .await
    .unwrap();
    assert_eq!(
        (class, key),
        (crate::ORG_TREE_LOCK_CLASS, crate::org_tree_lock_key(f.a.id()))
    );

    // Another tenant's tree is free.
    let mut other = f.db.begin_tenant(&f.b, NodeBinding::root("test")).await.unwrap();
    other.lock_org_tree(Duration::from_millis(200)).await.unwrap();
    other.rollback().await.unwrap();

    // The same tenant's DDL lock is another class: a DDL session opens beside the tree lock.
    let mut ddl = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let session = ddl.ddl(Duration::from_millis(200)).await.unwrap();
    session.finish().await.unwrap();
    ddl.rollback().await.unwrap();

    // The same tenant's tree waits, and a wait past the timeout is LockTimeout.
    let mut waiter = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let started = Instant::now();
    let error = waiter.lock_org_tree(Duration::from_millis(200)).await.unwrap_err();
    assert!(matches!(error, DbError::LockTimeout), "{error:?}");
    assert!(started.elapsed() >= Duration::from_millis(150));
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(waiter.is_poisoned());
    waiter.rollback().await.unwrap();

    // Released at commit.
    holder.commit().await.unwrap();
    let mut next = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    next.lock_org_tree(Duration::from_millis(200)).await.unwrap();
    next.rollback().await.unwrap();

    // A platform writer of tenant A takes the same lock.
    let mut tenant_holder = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    tenant_holder.lock_org_tree(Duration::from_secs(1)).await.unwrap();
    let mut platform = f.db.begin_platform("test: tree lock").await.unwrap();
    let error = platform
        .lock_org_tree(f.a.id(), Duration::from_millis(200))
        .await
        .unwrap_err();
    assert!(matches!(error, DbError::LockTimeout), "{error:?}");
    platform.rollback().await.unwrap();
    tenant_holder.rollback().await.unwrap();
}

fn f_id() -> TenantId {
    TenantId::from_uuid(Uuid::from_u128(0x0192_f1a2_b3c4_d5e6_f708_192a_3b4c_5d6e)).unwrap()
}

/// Kn-dev spec p9/01 C3: the tree lock sets its own `lock_timeout` for the wait and restores the
/// one the transaction had, so a later statement of the write keeps its own.
#[sqlx::test(migrations = false)]
async fn org_tree_lock_restores_lock_timeout(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '7s'")
        .execute(tx.conn())
        .await
        .unwrap();
    tx.lock_org_tree(Duration::from_millis(250)).await.unwrap();
    let after: String = sqlx::query_scalar("SELECT current_setting('lock_timeout')")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(after, "7s");
    assert!(!tx.is_poisoned());
    tx.commit().await.unwrap();

    let mut platform = f.db.begin_platform("test: tree lock").await.unwrap();
    let before: String = sqlx::query_scalar("SELECT current_setting('lock_timeout')")
        .fetch_one(platform.conn())
        .await
        .unwrap();
    platform
        .lock_org_tree(f.a.id(), Duration::from_millis(250))
        .await
        .unwrap();
    let after: String = sqlx::query_scalar("SELECT current_setting('lock_timeout')")
        .fetch_one(platform.conn())
        .await
        .unwrap();
    assert_eq!(before, after);
    platform.rollback().await.unwrap();
}

/// Kn-dev spec p9/01 C6: the rewrite of a tenant data schema changes only the policies not yet
/// in the contract form, and a repeat changes nothing.
#[sqlx::test(migrations = false)]
async fn rewrite_tenant_isolation_is_idempotent(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    {
        let mut ddl = tx.ddl(DDL_LOCK_TIMEOUT).await.unwrap();
        let mut ops = vec![DdlOp::CreateSchema];
        ops.extend(user_table_ops("current"));
        ops.extend(user_table_ops("legacy"));
        for op in &ops {
            ddl.apply(op).await.unwrap();
        }
        ddl.finish().await.unwrap();
    }
    tx.commit().await.unwrap();
    let schema = f.a.data_schema().as_str().to_owned();
    let mut admin = f.tdb.admin().await;
    crate::testing::write_legacy_policy(&mut admin, &schema, "legacy")
        .await
        .unwrap();

    let mut platform = f.db.begin_platform("test: rewrite isolation").await.unwrap();
    let rewritten = platform.rewrite_tenant_isolation(f.a.data_schema()).await.unwrap();
    platform.commit().await.unwrap();
    assert_eq!(rewritten, ["legacy"]);

    let contract = crate::testing::deparsed_policy(&mut admin, "tenant_id")
        .await
        .unwrap()
        .unwrap();
    let forms: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT tablename::text, qual, with_check FROM pg_policies \
         WHERE schemaname = $1 AND policyname = 'tenant_isolation' ORDER BY tablename",
    )
    .bind(&schema)
    .fetch_all(&mut admin)
    .await
    .unwrap();
    assert_eq!(forms.len(), 2);
    for (table, qual, check) in forms {
        assert_eq!(qual, contract, "{table}");
        assert_eq!(check, contract, "{table}");
    }

    let mut platform = f.db.begin_platform("test: rewrite isolation").await.unwrap();
    assert!(
        platform
            .rewrite_tenant_isolation(f.a.data_schema())
            .await
            .unwrap()
            .is_empty()
    );
    // A tenant without a data schema has nothing to rewrite.
    assert!(
        platform
            .rewrite_tenant_isolation(f.b.data_schema())
            .await
            .unwrap()
            .is_empty()
    );
    platform.rollback().await.unwrap();
}

mod analytics;
mod binding;
mod migrate;
mod reach;
