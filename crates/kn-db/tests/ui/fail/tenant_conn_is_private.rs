// The executors wrap a transaction's connection, and only kn-db can make one: no tuple
// constructor around a raw connection.
use kn_db::{PlatformConn, TenantConn};
use sqlx::PgConnection;

fn wrap(conn: &mut PgConnection) {
    let _t = TenantConn(conn);
    let _p = PlatformConn(conn);
}

fn main() {}
