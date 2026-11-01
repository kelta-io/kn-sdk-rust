use kn_db::{Db, TableTenancy, TenantScope};
use sea_query::{Alias, PostgresQueryBuilder, Query};

#[allow(dead_code)]
async fn run(db: &Db, scope: &TenantScope) -> kn_db::Result<()> {
    let mut p = db.begin_platform("intended usage").await?;
    sqlx::query("SELECT count(*) FROM tenant").execute(p.conn()).await?;
    p.commit().await?;

    let mut tx = db.begin_tenant(scope).await?;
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
    tx.commit().await
}

fn main() {}
