// A TenantId can only come from a validating constructor: no tuple literal, no Default,
// no From<Uuid>, no From<&str>.
use kn_db::TenantId;

fn forge() {
    let _a = TenantId(uuid::Uuid::nil());
    let _b = TenantId::default();
    let _c: TenantId = uuid::Uuid::nil().into();
    let _d: TenantId = "".into();
}

fn main() {}
