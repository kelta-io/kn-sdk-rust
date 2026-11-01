# kn-sdk-rust — agent guide

Shared rules for every `kn-*` repo: [`kn-dev/CLAUDE.md`](https://github.com/kelta-io/kn-dev/blob/main/CLAUDE.md).
Read it first. This file adds what is specific to this repo.

## Package map

| Crate | Owns | Spec |
|---|---|---|
| `crates/kn-config` | `Bootstrap` (the only environment variables any kn binary reads), `Secret<T>`, `SCHEMA` | p1/01 |
| `crates/kn-telemetry` | the global `tracing` subscriber; OTLP/HTTP span export | p1/01 |
| `crates/kn-service` | `Service`, `Process`, `serve()`, health routes, `Readiness`, `StartupTask`, `BackgroundTask`, `HealthCheck`, `ShutdownStep`, `Routes`, `timings` | p1/01 |
| `crates/kn-db` | `Db`, `TenantTx`/`PlatformTx`, `TenantConn`/`PlatformConn`, `TenantId`/`TenantScope`/`SchemaName`, `Predicate`/`UserTable`, `DbError`, `DbOptions`, `migrate` (the job and `check_schema`), `testing` | p1/02 |

## Idioms

- **No new environment variables.** A value a binary needs before the settings service is
  reachable goes into `kn-config` `SCHEMA` plus its parser, its tests and the snapshot, and the
  spec that wants it says why. Everything else is a setting.
- **Secrets are `Secret<T>`** (no `Serialize`, redacted `Debug`). A URL that can carry a
  password is a `RedactedUrl`. Config errors name the variable and never print the value.
- **Explicit wiring.** A service crate exports one function that returns its `Service`. Nothing
  registers itself: no `inventory`, `linkme`, `ctor`, `#[distributed_slice]`, no Cargo feature
  that changes wiring. `deny.toml` bans the crates; CI greps for the attributes.
- **Routes through `Routes`.** Add routes with `Routes::get/post/put/patch/delete` so the table
  can be snapshot-tested; no catch-all under `/api` (`check_no_wildcard_under_api`).
- **Timings** stay in `kn_service::timings` until slice 04 turns them into settings.
- **tokio stays below 1.54** for Pingora (ROADMAP → Library picks). Do not widen the range.
- **Every statement in a `TenantTx` or `PlatformTx`.** `Db` never hands out its pool; the only
  `Executor`s are `TenantConn`/`PlatformConn` from `tx.conn()`. The trybuild fixtures in
  `crates/kn-db/tests/ui` pin that; add one when a new type must not cross. Regenerate the
  `.stderr` files with `TRYBUILD=overwrite` after a toolchain bump, and read the diff.
- **Tenant SQL stays in kn-db.** `AssertSqlSafe`, `set_config`, `app.current_tenant_id` and
  `SET ROLE` appear only under `crates/kn-db` (CI's sql guard, `sql-guard-allow: crates/kn-db`).
  Interpolate only validated values (`TenantId`, `SchemaName`, numbers, constants).
- **One message per `begin_*`.** Both `BEGIN` messages are in the README and pinned by
  `begin_is_one_message`; every setting in them is transaction-local (`set_config(…, true)`,
  `SET LOCAL`). Never add a session-level `SET`.
- **Schema conventions** (spec 02 → Schema conventions) are checked by
  `kn_db::testing::check_catalog`; a new rule goes there with a case in
  `check_catalog_names_every_violation`. kn-db holds no table list: a deliberate exception is an
  `Exception` (table, convention, reason) that the owning repo passes in.
- **Timeouts come from `TxTimeouts`**, asked at every `BEGIN`; never fix them at connect.
- **Steps open their own transactions.** A `migrate::Step` gets `&Db`; keep it rerunnable.
- **`testing` is a dev-dependency feature.** `predicate_only_tx` opens a tenant transaction with
  RLS off; nothing outside tests may enable it.

## Tests

`/verify` runs everything. kn-db's integration tests (`crates/kn-db/src/tests.rs`) need
Postgres and PgBouncer: `eval "$(~/GitHub/kn-dev/scripts/test-db.sh up)"` first. Each test gets
its own `#[sqlx::test(migrations = false)]` database, provisioned by
`kn_db::testing::TestDatabase`. Unit tests sit next to the code (`#[cfg(test)] mod tests`);
`kn_service::testing::TestProcess` runs a `Process` on a loopback port with a signal channel.
Time-based tests use `#[tokio::test(start_paused = true)]` where no socket is involved.
The spec 01 test map names each test; keep the names when moving code.

## Releases

Consumers pin a tag (`vX.Y.Z`). Tag after a merge to `main`; CI runs `cargo semver-checks`
against the latest tag, so a breaking change needs a major (or, before 1.0, minor) bump.
