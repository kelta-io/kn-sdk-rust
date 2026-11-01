// No conversion from a plain sqlx transaction (or connection) into a TenantTx.
use kn_db::TenantTx;

fn convert(tx: sqlx::Transaction<'static, sqlx::Postgres>) -> TenantTx<'static> {
    TenantTx::from(tx)
}

fn main() {}
