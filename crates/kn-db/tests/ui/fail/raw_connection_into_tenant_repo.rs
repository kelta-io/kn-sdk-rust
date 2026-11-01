// A tenant repository function must not accept a raw connection or a plain sqlx transaction.
use kn_db::TenantTx;
use sqlx::{Connection, PgConnection};

async fn list_items(_tx: &mut TenantTx<'_>) -> kn_db::Result<()> {
    Ok(())
}

async fn run() {
    let mut conn = PgConnection::connect("postgres://localhost/x").await.unwrap();
    list_items(&mut conn).await.unwrap();
    let mut tx = conn.begin().await.unwrap();
    list_items(&mut tx).await.unwrap();
}

fn main() {}
