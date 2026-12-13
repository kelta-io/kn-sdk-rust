use std::time::Duration;

use kn_db::{ColumnType, Db, DdlOp, TableTenancy, TenantScope};
use sea_query::{Alias, PostgresQueryBuilder, Query};

#[allow(dead_code)]
async fn run(db: &Db, scope: &TenantScope) -> kn_db::Result<()> {
    let mut p = db.begin_platform("intended usage").await?;
    sqlx::query("SELECT count(*) FROM tenant").execute(p.conn()).await?;
    // Provisioning inserts a new tenant's rows through its create scope.
    let mut create = p.create_scope(scope.id());
    let tenant = create.tenant().as_uuid();
    sqlx::query("INSERT INTO item (id, tenant_id, name) VALUES (gen_random_uuid(), $1, 'x')")
        .bind(tenant)
        .execute(create.conn())
        .await?;
    p.commit().await?;

    // A read snapshot: one snapshot for every statement, writes refused by the database.
    let mut read = db.begin_tenant_read(scope, kn_db::NodeBinding::root("test")).await?;
    sqlx::query("SELECT 1").execute(read.conn()).await?;
    read.commit().await?;

    let mut tx = db.begin_tenant(scope, kn_db::NodeBinding::root("test")).await?;
    let predicate = tx.tenant_predicate(TableTenancy::Tenant);
    let sql = format!("SELECT name FROM item WHERE {}", predicate.sql(1));
    sqlx::query(sqlx::AssertSqlSafe(sql)).bind(predicate.value()).fetch_all(tx.conn()).await?;
    let orders = tx.user_table("orders")?;
    let (sql, _values) = Query::select()
        .column(Alias::new("id"))
        .from(orders.table_ref())
        .and_where(predicate.expr())
        .build(PostgresQueryBuilder);
    assert!(sql.contains(orders.schema().as_str()));

    // DDL on the data schema: only through a session, only the closed op set.
    let mut ddl = tx.ddl(Duration::from_secs(5)).await?;
    ddl.apply(&DdlOp::AddColumn {
        table: "orders".into(),
        column: "due_on".into(),
        column_type: ColumnType::Date,
    })
    .await?;
    let _catalog = ddl.catalog().await?;
    ddl.finish().await?;
    tx.commit().await
}

fn main() {}
