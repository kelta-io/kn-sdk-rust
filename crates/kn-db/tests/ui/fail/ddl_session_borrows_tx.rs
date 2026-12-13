// A DdlSession borrows its TenantTx until finish(): nothing else runs on the transaction while
// it runs as kn_platform (spec p1/07 Q4).
use std::time::Duration;

use kn_db::{Db, TenantScope};

async fn run(db: &Db, scope: &TenantScope) {
    let mut tx = db.begin_tenant(scope, kn_db::NodeBinding::root("test")).await.unwrap();
    let ddl = tx.ddl(Duration::from_secs(1)).await.unwrap();
    sqlx::query("DELETE FROM item").execute(tx.conn()).await.unwrap();
    ddl.finish().await.unwrap();
    tx.commit().await.unwrap();
}

fn main() {}
