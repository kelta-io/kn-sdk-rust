// A PlatformTx's create scope inserts one tenant's rows and nothing else (spec p1/08 X10 item
// 4): it has no tenant predicate, so an update or delete of existing rows cannot be written
// through it, and no user table.
use kn_db::{Db, TableTenancy, TenantId};

async fn run(db: &Db, tenant: TenantId) {
    let mut tx = db.begin_platform("tenant-provision").await.unwrap();
    let scope = tx.create_scope(tenant);
    let _ = scope.tenant_predicate(TableTenancy::Tenant);
    let _ = scope.user_table("orders");
}

fn main() {}
