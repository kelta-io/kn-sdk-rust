use kn_db::{Result, SecurityPreparationAuthority, TenantScope, TenantTx};
use std::time::Duration;

async fn completed_core_owner<'db>(authority: &'db SecurityPreparationAuthority, scope: &TenantScope) -> Result<TenantTx<'db>> {
    let mut preparing = authority.begin(scope, &[scope.id()], tokio::time::Instant::now() + Duration::from_secs(5)).await?;
    let _: i64 = sqlx::query_scalar("SELECT 1::bigint").fetch_one(preparing.conn()).await?;
    preparing.narrow(kn_db::NodeBinding::root("test")).await
}
fn main() {}
