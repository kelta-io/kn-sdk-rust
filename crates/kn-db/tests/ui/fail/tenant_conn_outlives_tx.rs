// A TenantConn borrows its TenantTx: it cannot be used after the transaction ends.
use kn_db::{Db, TenantScope};

async fn run(db: &Db, scope: &TenantScope) {
    let mut tx = db.begin_tenant(scope, kn_db::NodeBinding::root("test")).await.unwrap();
    let conn = tx.conn();
    tx.commit().await.unwrap();
    sqlx::query("SELECT 1").execute(conn).await.unwrap();
}

fn main() {}
