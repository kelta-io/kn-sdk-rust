// No Default, new or Clone either: begin_tenant and begin_platform are the only ways in.
use kn_db::{PlatformTx, TenantTx};

fn defaulted(tx: &TenantTx<'_>) -> (TenantTx<'static>, PlatformTx<'static>) {
    let _copy = TenantTx::clone(tx);
    (TenantTx::default(), PlatformTx::new())
}

fn main() {}
