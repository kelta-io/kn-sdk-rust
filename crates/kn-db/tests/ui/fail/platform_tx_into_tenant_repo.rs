// A tenant repository function must not accept a PlatformTx.
use kn_db::{Db, PlatformTx, TenantTx};

async fn list_items(_tx: &mut TenantTx<'_>) -> kn_db::Result<()> {
    Ok(())
}

async fn run(db: &Db) {
    let mut p: PlatformTx<'_> = db.begin_platform("nightly").await.unwrap();
    list_items(&mut p).await.unwrap();
}

fn main() {}
