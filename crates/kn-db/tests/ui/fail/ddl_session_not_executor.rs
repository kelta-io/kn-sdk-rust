// A DdlSession runs only the closed DdlOp set: it is no executor for free SQL (spec p1/07 Q4).
use std::time::Duration;

use kn_db::{Db, TenantScope};

async fn run(db: &Db, scope: &TenantScope) {
    let mut tx = db.begin_tenant(scope, kn_db::NodeBinding::root("test")).await.unwrap();
    let mut ddl = tx.ddl(Duration::from_secs(1)).await.unwrap();
    sqlx::query("DELETE FROM item").execute(&mut ddl).await.unwrap();
    ddl.finish().await.unwrap();
}

fn main() {}
