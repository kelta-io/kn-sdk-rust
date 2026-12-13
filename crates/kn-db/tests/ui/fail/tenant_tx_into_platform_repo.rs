// The reverse: platform functions (DDL, cross-tenant reads) must not accept a TenantTx.
use kn_db::{Db, PlatformTx, TenantScope};

async fn every_tenant(_tx: &mut PlatformTx<'_>) -> kn_db::Result<()> {
    Ok(())
}

async fn run(db: &Db, scope: &TenantScope) {
    let mut tx = db.begin_tenant(scope, kn_db::NodeBinding::root("test")).await.unwrap();
    every_tenant(&mut tx).await.unwrap();
}

fn main() {}
