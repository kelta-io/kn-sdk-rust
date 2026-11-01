// A user collection's table is named only through a TenantTx (C7): there is no constructor
// that takes a bare table name, or a schema the caller picked, so it never resolves to public.
use kn_db::{SchemaName, UserTable};

fn resolve(schema: &SchemaName) {
    let _a = UserTable::new(schema, "orders");
    let _b = UserTable::from("orders");
}

fn main() {}
