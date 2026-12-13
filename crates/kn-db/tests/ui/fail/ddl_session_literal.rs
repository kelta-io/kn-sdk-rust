// Only TenantTx::ddl opens a DdlSession: there is no other way to run as kn_platform inside a
// tenant transaction (spec p1/07 Q4).
use kn_db::{DdlSession, Db, TenantScope};

async fn run(db: &Db, scope: &TenantScope) {
    let mut tx = db.begin_tenant(scope, kn_db::NodeBinding::root("test")).await.unwrap();
    let _ddl = DdlSession { tx: &mut tx };
}

fn main() {}
