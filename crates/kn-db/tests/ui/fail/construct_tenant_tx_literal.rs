// No public constructor yields a TenantTx without binding: the fields are private, so a struct
// literal cannot wrap an unbound sqlx transaction.
use kn_db::{TenantScope, TenantTx};

fn forge(tx: sqlx::Transaction<'static, sqlx::Postgres>, scope: TenantScope) -> TenantTx<'static> {
    TenantTx { tx, scope }
}

fn main() {}
