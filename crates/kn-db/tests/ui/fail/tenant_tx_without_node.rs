// Kn-dev spec p9/03 R1, C1: there is no TenantTx without a node. `begin_tenant` takes a
// NodeBinding, which has no Default, no public variant and no From<Uuid>.
use kn_db::{Db, NodeBinding, TenantScope};

async fn unbound(db: &Db, scope: &TenantScope) {
    let _tx = db.begin_tenant(scope).await;
    let _default = NodeBinding::default();
    let _variant = NodeBinding::Node(uuid::Uuid::nil());
    let _from: NodeBinding = uuid::Uuid::nil().into();
}

fn main() {}
