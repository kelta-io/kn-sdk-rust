use kn_db::{Db, DbOptions, ExportSnapshotAuthority, TenantScope};
use kn_config::Database;
use tokio::time::Instant;

async fn intended(authority: &ExportSnapshotAuthority, scope: &TenantScope, deadline: Instant) -> kn_db::Result<()> {
    let mut preparing=authority.begin(scope,deadline).await?;
    let _: i32=sqlx::query_scalar("SELECT 1").fetch_one(preparing.conn()).await?;
    preparing.security_metadata_shared().await?;
    let mut tx=preparing.narrow(kn_db::NodeBinding::root("test")).await?;
    let _: i32=sqlx::query_scalar("SELECT 1").fetch_one(tx.conn()).await?;
    tx.commit().await
}
fn wiring(database: &Database) {
    let (_db,security)=Db::connect_with_security_preparation(database,DbOptions::default()).unwrap();
    let (_security,export)=security.with_export_snapshot();
    let _=export;
}
fn main() {}
