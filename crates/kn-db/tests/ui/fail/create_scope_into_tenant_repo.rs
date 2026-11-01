// A create scope is not a TenantTx: a tenant repository function (which may update or delete)
// does not accept one.
use kn_db::{Db, TenantId, TenantTx};

async fn rename_items(_tx: &mut TenantTx<'_>) -> kn_db::Result<()> {
    Ok(())
}

async fn run(db: &Db, tenant: TenantId) {
    let mut tx = db.begin_platform("tenant-provision").await.unwrap();
    let mut scope = tx.create_scope(tenant);
    rename_items(&mut scope).await.unwrap();
}

fn main() {}
