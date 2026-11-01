// The pool never escapes Db: no field access, no accessor, so no unbound connection.
use kn_db::Db;

async fn run(db: &Db) {
    let _conn = db.pool.acquire().await.unwrap();
    let _pool = db.raw_pool();
    let _pool = db.pool();
}

fn main() {}
