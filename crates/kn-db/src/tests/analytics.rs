//! Kn-dev spec p10/17: the analytics role contract (R21, R22, R23), the published views (R13,
//! R15, R16) and the catalog self-check (R38), against a real database. The reader roles here
//! are this test database's own: the cluster's `kn_analytics_reader` is never altered.

use super::*;
use crate::analytics::{
    AnalyticsColumn, AnalyticsOp, AnalyticsView, DataView, ExpectedSchema, MetaRows, MetaValue, Redaction,
    analytics_role_problems, published_schema_problems, schema_name,
};
use crate::ddl::ColumnType;
use crate::tx::PLATFORM_ROLE;

async fn admin(tdb: &TestDatabase, sql: &str) {
    let mut admin = tdb.admin().await;
    admin.execute(AssertSqlSafe(sql.to_owned())).await.unwrap();
    admin.close().await.unwrap();
}

/// A reader role of this database, shaped as provisioning shapes it.
async fn own_reader(tdb: &TestDatabase) -> String {
    let role = format!("{}_rdr", tdb.name().chars().take(40).collect::<String>());
    let q = quote_identifier(&role);
    admin(
        tdb,
        &format!(
            "DROP ROLE IF EXISTS {q}; \
             CREATE ROLE {q} NOLOGIN NOSUPERUSER NOBYPASSRLS NOINHERIT NOCREATEROLE NOCREATEDB NOREPLICATION; \
             ALTER ROLE {q} SET default_transaction_read_only = on; ALTER ROLE {q} SET statement_timeout = '300s'; \
             ALTER ROLE {q} SET idle_in_transaction_session_timeout = '60s'; ALTER ROLE {q} SET lock_timeout = '10s'"
        ),
    )
    .await;
    role
}

async fn problems(tdb: &TestDatabase, reader: &str) -> Option<Vec<String>> {
    let mut conn = tdb.app_connection().await;
    let found = analytics_role_problems(&mut conn, reader, tdb.app_role())
        .await
        .unwrap();
    conn.close().await.unwrap();
    found
}

/// Spec p10/17 R21, R22.
#[sqlx::test(migrations = false)]
async fn analytics_role_must_have_the_exact_flags(pool: PgPoolOptions, connect: PgConnectOptions) {
    let tdb = TestDatabase::provision(pool, connect).await;
    assert_eq!(
        problems(&tdb, "no_such_reader_role").await,
        None,
        "no role: analytics is off"
    );
    let reader = own_reader(&tdb).await;
    assert_eq!(problems(&tdb, &reader).await, Some(vec![]));
    let q = quote_identifier(&reader);
    for (alter, flag) in [
        ("LOGIN", "LOGIN"),
        ("INHERIT", "INHERIT"),
        ("CREATEROLE", "CREATEROLE"),
        ("CREATEDB", "CREATEDB"),
    ] {
        admin(&tdb, &format!("ALTER ROLE {q} {alter}")).await;
        let found = problems(&tdb, &reader).await.unwrap();
        assert_eq!(found, [format!("the role {reader} has {flag}; it must be NO{flag}")]);
        admin(&tdb, &format!("ALTER ROLE {q} NO{alter}")).await;
    }
    // A membership, an owned object, a stray privilege and a missing setting.
    admin(&tdb, &format!("GRANT {} TO {q}", quote_identifier(tdb.app_role()))).await;
    assert!(problems(&tdb, &reader).await.unwrap()[0].contains("is a member of"));
    admin(&tdb, &format!("REVOKE {} FROM {q}", quote_identifier(tdb.app_role()))).await;
    tdb.run_as_platform("CREATE TABLE widget (id int)").await;
    admin(&tdb, &format!("GRANT SELECT ON widget TO {q}")).await;
    let found = problems(&tdb, &reader).await.unwrap();
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("holds SELECT on TABLE public.widget"), "{found:?}");
    admin(
        &tdb,
        &format!("REVOKE SELECT ON widget FROM {q}; ALTER ROLE {q} RESET statement_timeout"),
    )
    .await;
    assert!(problems(&tdb, &reader).await.unwrap()[0].contains("has no statement_timeout"));
    admin(&tdb, &format!("ALTER ROLE {q} SET default_transaction_read_only = off")).await;
    assert!(
        problems(&tdb, &reader)
            .await
            .unwrap()
            .iter()
            .any(|p| p.contains("lacks default_transaction_read_only"))
    );
}

/// Spec p10/17 R22.
#[sqlx::test(migrations = false)]
async fn member_login_must_not_bypass_rls(pool: PgPoolOptions, connect: PgConnectOptions) {
    let tdb = TestDatabase::provision(pool, connect).await;
    let reader = own_reader(&tdb).await;
    let (login, _) = tdb.create_login_role("wh").await;
    let (ql, qr) = (quote_identifier(&login), quote_identifier(&reader));
    admin(&tdb, &format!("GRANT {qr} TO {ql}")).await;
    assert_eq!(problems(&tdb, &reader).await, Some(vec![]));
    admin(&tdb, &format!("ALTER ROLE {ql} BYPASSRLS")).await;
    assert_eq!(
        problems(&tdb, &reader).await.unwrap(),
        [format!(
            "the login {login} (a member of {reader}) has BYPASSRLS; it must be NOBYPASSRLS"
        )]
    );
    admin(
        &tdb,
        &format!("ALTER ROLE {ql} NOBYPASSRLS; GRANT {PLATFORM_ROLE} TO {ql}"),
    )
    .await;
    assert!(
        problems(&tdb, &reader)
            .await
            .unwrap()
            .iter()
            .any(|p| p.contains("is also a member of kn_platform"))
    );
}

/// Spec p10/17 R22.
#[sqlx::test(migrations = false)]
async fn member_must_not_hold_create(pool: PgPoolOptions, connect: PgConnectOptions) {
    let tdb = TestDatabase::provision(pool, connect).await;
    let reader = own_reader(&tdb).await;
    let (login, _) = tdb.create_login_role("wh").await;
    admin(
        &tdb,
        &format!("GRANT {} TO {}", quote_identifier(&reader), quote_identifier(&login)),
    )
    .await;
    admin(
        &tdb,
        &format!(
            "CREATE SCHEMA scratch; GRANT CREATE ON SCHEMA scratch TO {}",
            quote_identifier(&login)
        ),
    )
    .await;
    let found = problems(&tdb, &reader).await.unwrap();
    assert_eq!(
        found,
        [format!(
            "the login {login} (a member of {reader}) holds CREATE on schema scratch"
        )]
    );
}

const TOMBSTONES: &str = "CREATE TABLE record_tombstone (tenant_id uuid NOT NULL, collection text NOT NULL, record_id uuid NOT NULL, \
     node_id uuid, deleted_at timestamptz NOT NULL, deleted_by uuid, erasure_mode text); \
     CREATE TABLE analytics_schema_change (id uuid PRIMARY KEY, tenant_id uuid NOT NULL, schema_name text NOT NULL, at timestamptz NOT NULL, \
     kind text NOT NULL, view_name text, column_name text, detail text)";

fn view() -> DataView {
    let col = |name: &str, ty, redaction| AnalyticsColumn {
        name: name.into(),
        source: Some(name.into()),
        ty,
        redaction,
    };
    DataView {
        name: "items".into(),
        table: "item".into(),
        public: false,
        collection: "item".into(),
        columns: vec![
            col("id", ColumnType::Uuid, Redaction::None),
            col("updated_at", ColumnType::Timestamptz, Redaction::None),
            col("title", ColumnType::Text, Redaction::None),
            col("secret_note", ColumnType::Text, Redaction::Null),
        ],
        filter_sql: None,
        subtree: None,
        filter_exit_markers: false,
        declaration: "sales".into(),
    }
}

/// Spec p10/17 R13, R15, R16, R23, R24, R38: a reader sees its tenant's rows and tombstones only,
/// cannot write, and the self-check passes, then fails on a planted cross-tenant view.
#[sqlx::test(migrations = false)]
async fn published_views_are_read_only_and_tenant_scoped(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let reader = own_reader(&f.tdb).await;
    // A login the grant names: lower case, as R24's role grammar says.
    let login = format!("an_wh_{}", Uuid::new_v4().simple());
    let password = Uuid::new_v4().simple().to_string();
    admin(
        &f.tdb,
        &format!(
            "CREATE ROLE {login} LOGIN PASSWORD '{password}'; GRANT {} TO {login}",
            quote_identifier(&reader)
        ),
    )
    .await;
    f.tdb.run_as_platform(TOMBSTONES).await;
    let schema = schema_name(f.a.data_schema(), "sales", 1, None).unwrap();
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    let mut ddl = tx.ddl(DDL_LOCK_TIMEOUT).await.unwrap();
    ddl.apply(&DdlOp::CreateSchema).await.unwrap();
    ddl.apply(&DdlOp::CreateTable { table: "item".into() }).await.unwrap();
    ddl.apply(&DdlOp::EnableRls { table: "item".into() }).await.unwrap();
    ddl.apply(&DdlOp::CreatePolicy { table: "item".into() }).await.unwrap();
    ddl.apply(&DdlOp::AddColumn {
        table: "item".into(),
        column: "title".into(),
        column_type: ColumnType::Text,
    })
    .await
    .unwrap();
    ddl.apply(&DdlOp::AddColumn {
        table: "item".into(),
        column: "secret_note".into(),
        column_type: ColumnType::Text,
    })
    .await
    .unwrap();
    ddl.apply(&DdlOp::Analytics(AnalyticsOp::CreateSchema(schema.clone())))
        .await
        .unwrap();
    ddl.apply(&DdlOp::Analytics(AnalyticsOp::ReplaceView {
        schema: schema.clone(),
        view: AnalyticsView::Data(view()),
    }))
    .await
    .unwrap();
    ddl.apply(&DdlOp::Analytics(AnalyticsOp::ReplaceView {
        schema: schema.clone(),
        view: AnalyticsView::Meta(MetaRows {
            name: "_meta".into(),
            columns: vec![("watermark".into(), ColumnType::Timestamptz)],
            rows: vec![vec![MetaValue::WatermarkLag(60)]],
        }),
    }))
    .await
    .unwrap();
    ddl.apply(&DdlOp::Analytics(AnalyticsOp::ReplaceView {
        schema: schema.clone(),
        view: AnalyticsView::Changes,
    }))
    .await
    .unwrap();
    ddl.apply(&DdlOp::Analytics(AnalyticsOp::Grant {
        schema: schema.clone(),
        role: login.clone(),
    }))
    .await
    .unwrap();
    ddl.finish().await.unwrap();
    tx.commit().await.unwrap();
    // One live row for each tenant, a tombstone for each.
    let (a, b) = (f.a.id(), f.b.id());
    let row = Uuid::now_v7();
    let gone = Uuid::now_v7();
    f.tdb
        .run_as_platform(&format!(
            "INSERT INTO {}.item (id, tenant_id, updated_at, title, secret_note) VALUES ('{row}', '{a}', now(), 'mine', 'hidden'); \
             INSERT INTO record_tombstone VALUES ('{a}', 'item', '{gone}', NULL, now(), NULL); \
             INSERT INTO record_tombstone VALUES ('{b}', 'item', '{}', NULL, now(), NULL)",
            f.a.data_schema().quoted(),
            Uuid::now_v7()
        ))
        .await;

    let database = f.tdb.database_as(&login, &password);
    let options = crate::tx::connect_options(&database).unwrap();
    let mut conn = PgConnection::connect_with(&options).await.unwrap();
    type Row = (Uuid, Option<String>, Option<String>, bool, String);
    let rows: Vec<Row> = sqlx::query_as(AssertSqlSafe(format!(
        "SELECT id, title, secret_note, \"_deleted\", \"_change_kind\" FROM {}.items ORDER BY \"_deleted\"",
        schema.quoted()
    )))
    .fetch_all(&mut conn)
    .await
    .unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(
        (rows[0].0, rows[0].1.as_deref(), rows[0].2.as_deref(), rows[0].3),
        (row, Some("mine"), None, false)
    );
    assert_eq!(
        (rows[1].0, rows[1].1.as_deref(), rows[1].3, rows[1].4.as_str()),
        (gone, None, true, "D")
    );
    let watermark: bool = sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT watermark < now() FROM {}._meta",
        schema.quoted()
    )))
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert!(watermark, "the watermark lags now()");
    // R23: every write, DDL, role switch and base-table read is refused.
    let t = f.a.data_schema().quoted();
    for statement in [
        format!("INSERT INTO {}.items (id) VALUES (gen_random_uuid())", schema.quoted()),
        format!("UPDATE {}.items SET title = 'x'", schema.quoted()),
        format!("DELETE FROM {}.items", schema.quoted()),
        format!("TRUNCATE {}.items", schema.quoted()),
        "CREATE TABLE sneaky (x int)".to_owned(),
        format!("CREATE VIEW {}.sneaky AS SELECT 1", schema.quoted()),
        format!("DROP VIEW {}.items", schema.quoted()),
        "SET ROLE kn_platform".to_owned(),
        "SET app.current_tenant_id = 'x'; SELECT * FROM public.tenant".to_owned(),
        format!("SELECT * FROM {t}.item"),
        "SELECT * FROM public.record_tombstone".to_owned(),
        "COPY (SELECT 1) TO PROGRAM 'true'".to_owned(),
    ] {
        let refused = conn.execute(AssertSqlSafe(statement.clone())).await;
        assert!(refused.is_err(), "{statement} must be refused");
        conn.execute("ROLLBACK").await.ok();
    }
    conn.close().await.unwrap();

    let expected = [ExpectedSchema {
        schema: schema.as_str().to_owned(),
        tenant: a,
    }];
    let mut conn = f.tdb.app_connection().await;
    let clean = published_schema_problems(&mut conn, f.tdb.app_role(), &expected)
        .await
        .unwrap();
    assert!(clean.is_empty(), "{clean:?}");
    // R38: an orphan schema, a view with a table of its own, a view over two tables and a
    // missing tenant literal are each named.
    conn.close().await.unwrap();
    f.tdb
        .run_as_platform(&format!(
            "CREATE SCHEMA an_orphan; CREATE SCHEMA IF NOT EXISTS {bs}; CREATE TABLE {bs}.item (id uuid, tenant_id uuid); \
             CREATE VIEW {}.cross AS SELECT id FROM {t}.item; \
             CREATE VIEW {}.two AS SELECT i.id FROM {t}.item i, {}.item j WHERE i.tenant_id = '{a}'::uuid",
            schema.quoted(),
            schema.quoted(),
            f.b.data_schema().quoted(),
            bs = f.b.data_schema().quoted()
        ))
        .await;
    let mut conn = f.tdb.app_connection().await;
    let found = published_schema_problems(&mut conn, f.tdb.app_role(), &expected)
        .await
        .unwrap();
    conn.close().await.unwrap();
    let text = found.join("\n");
    assert!(text.contains("an_orphan is not a declared"), "{text}");
    assert!(text.contains(".cross does not carry its tenant's literal"), "{text}");
    assert!(text.contains(".two reads 2 data tables"), "{text}");
}
