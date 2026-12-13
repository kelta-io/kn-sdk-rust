// A TenantTx is not a sqlx Executor and does not deref to a connection, so SQL runs only
// through TenantTx::conn().
use kn_db::{Db, TenantScope};

async fn run(db: &Db, scope: &TenantScope) {
    let mut tx = db.begin_tenant(scope, kn_db::NodeBinding::root("test")).await.unwrap();
    sqlx::query("SELECT 1").execute(&mut tx).await.unwrap();
    sqlx::query("SELECT 1").execute(&mut *tx).await.unwrap();
}

fn main() {}
