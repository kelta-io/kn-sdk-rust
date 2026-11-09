//! Typed database access over Postgres row-level security.
//!
//! Every statement a kn service runs is in a [`TenantTx`] (bound to one tenant; RLS applies) or
//! a [`PlatformTx`] (`kn_platform`, BYPASSRLS; sees every tenant and the platform tables).
//! [`Db`] hides the pool, so there is no third way to a connection. The tenant binding and the
//! timeouts are transaction-local and set in the same message as `BEGIN`, so a pooled
//! connection never carries a tenant from one transaction to the next, through PgBouncer
//! included.
//!
//! [`TenantTx::ddl`] opens the one scoped elevation: a [`DdlSession`] that changes the tenant's
//! data schema through a closed [`DdlOp`] set (spec p1/07 Q4).
//!
//! [`migrate`] is the migrate job every kn binary with a schema runs (`kn-core migrate`), and
//! the schema check its `serve` runs at startup. `testing` (feature `testing`) holds the test
//! databases, the schema conventions check and the RLS-off test double.
//!
//! Contract: `kn-dev/specs/p1/02-kn-db.md` → Schema conventions, `kn-db` API contract, Database
//! and role contract, Policy contract and Migrate contract.

pub mod ddl;
mod error;
pub mod migrate;
mod options;
mod predicate;
mod tenant;
mod tx;

#[cfg(any(test, feature = "testing"))]
pub mod testing;

#[cfg(test)]
mod tests;

pub use ddl::{
    ColumnType, DataCatalog, DdlOp, DdlSession, OnDelete, PUBLIC_DDL_LOCK_CLASS, PUBLIC_DDL_LOCK_KEY, ReferenceTarget,
    SystemColumn, TableKey,
};
pub use error::{DbError, Result};
pub use options::{ACQUIRE_TIMEOUT_CAP, DbOptions, Timeouts, TxTimeouts};
pub use predicate::{Predicate, TableTenancy, UserTable};
pub use tenant::{SchemaName, TenantId, TenantScope};
pub use tx::{
    CreateScope, Db, ExportGuardMode, ExportPreparingRead, ExportSnapshotAuthority, ExportWriteTarget, PLATFORM_ROLE,
    PlatformConn, PlatformTx, SECURITY_METADATA_LOCK_CLASS, Savepoint, SecurityPreparationAuthority,
    SecurityPreparingConn, SecurityPreparingTx, TenantConn, TenantTx, TxId, UI_INPUT_LOCK_CLASS, UI_INPUT_LOCK_KEY,
    ViewReadAuthority, ViewReadPreparation, ViewWriteAuthority, ViewWritePreparation,
};
