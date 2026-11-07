
### P2/17 security preparation

Bootstrap may explicitly create `(Db, SecurityPreparationAuthority)` with
`Db::connect_with_security_preparation`. Keep the authority inside Core's private semantic
write coordinator. Its `begin(target, footprint, deadline)` acquires one pool connection and
all exclusive metadata guards in UUID order before returning `SecurityPreparingTx`.
The read-phase executor accepts fixed single SELECTs only; no savepoints, named cursor
control, multi-statements or DML. Core must complete its business authorization/last-admin
checks before consuming `narrow()`. This returns the exact declared target TenantTx with
application role/RLS restored and sticky no-DDL state (`begin_apply` and `narrow_for_apply`, spec p2/31, are the one path that keeps DDL), preserving TxId, physical transaction,
locks, original deadline and watchdog. Neither an arbitrary PlatformTx nor ordinary Db clone
can manufacture this conversion. The SDK does not prove that Core's business SQL is correct.

Normal TenantTx and explicitly labelled PlatformTx support shared/exclusive metadata guards.
`has_security_metadata_guard` proves actual tracked ownership, never just a hash collision.
A shared lock cannot be upgraded; new footprints must remain UUID ordered. Guard and executor
cancellation poison security work; a fully successful operation is required before continuing.
A network error while COMMIT is in flight still has the ordinary ambiguous-commit semantics;
this API does not promise distributed exactly-once effects. No tags/releases or P2/20 read-only
snapshot mode are introduced.
