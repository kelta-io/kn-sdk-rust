# kn-sdk-rust

Shared Rust crates for Kelta Next services and first-party modules. Plan:
[`kn-dev/ROADMAP.md`](https://github.com/kelta-io/kn-dev/blob/main/ROADMAP.md) → Repos.

| Crate | What | Since |
|---|---|---|
| [`kn-config`](crates/kn-config) | The typed bootstrap config every binary reads once in `main()` | p1/01 |
| [`kn-telemetry`](crates/kn-telemetry) | stdout logs (`KN_LOG`) and OTLP/HTTP trace export | p1/01 |
| [`kn-service`](crates/kn-service) | The `Service` value, health endpoints, startup and background tasks, graceful shutdown | p1/01 |
| [`kn-db`](crates/kn-db) | Typed tenant and platform transactions over Postgres RLS, the migrate job, the schema conventions check | p1/02 |

Planned: `kn-nats` (p1/05), `kn-jsonapi`, `kn-module`.

Consumers depend on a release tag:

```toml
kn-service = { git = "https://github.com/kelta-io/kn-sdk-rust", tag = "v0.3.0" }
kn-db = { git = "https://github.com/kelta-io/kn-sdk-rust", tag = "v0.3.0" }

[dev-dependencies]
kn-db = { git = "https://github.com/kelta-io/kn-sdk-rust", tag = "v0.3.0", features = ["testing"] }
```

## Bootstrap config (`kn-config`)

The values a binary needs before the settings service is reachable. Everything else is a
runtime setting. A `KN_*` variable not listed here is an error, so a typo fails loudly.
`Debug` and `Display` print secrets as `<redacted>`.

| Variable | Required | Default | Format |
|---|---|---|---|
| `DATABASE_URL` | yes | — | libpq URI, `postgres://` or `postgresql://`, host and database present; query parameters allowed. JDBC URLs are refused. |
| `DATABASE_PASSWORD` | no | — | text; replaces the URL's password |
| `DATABASE_POOL_MAX` | no | `10` | integer 1–200 |
| `NATS_URL` | yes | — | one or more `nats://` / `tls://` URLs, comma-separated |
| `KELTA_ENCRYPTION_KEY` | yes | — | Base64 of exactly 32 bytes |
| `KELTA_MODULE_SIGNING_KEY` | no | blank | blank, or one or more PKCS#8 PEM P-256 private keys (literal `\n` allowed); blank = external modules cannot be installed |
| `SERVER_PORT` | no | `8080` | integer 1–65535 |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | no | unset = no export | `http://` or `https://` base URL; spans go to `<url>/v1/traces` |
| `OTEL_SERVICE_NAME` | no | the binary name | text |
| `KN_LOG` | no | `info` | `tracing` EnvFilter directives |

Every problem is reported in one run, one line per variable (`config error: NAME: problem`),
never with the value, and the process exits `78`. The snapshot
`crates/kn-config/src/snapshots/kn_config__tests__bootstrap_schema.snap` pins the table.

## Process lifecycle (`kn-service`)

Health endpoints, served on every listener with no token, no tenant, no request log and no
trace:

| Request | Not ready / failing | Ready / healthy |
|---|---|---|
| `GET /actuator/health/liveness` | — | `200 {"status":"UP"}` |
| `GET /actuator/health/readiness` | `503 {"status":"OUT_OF_SERVICE"}` before startup completes and during shutdown | `200 {"status":"UP"}` |
| `GET /actuator/health` | `503 {"status":"DOWN","groups":["liveness","readiness"]}` when not ready or any check is not UP | `200 {"status":"UP","groups":["liveness","readiness"]}` |
| `GET /actuator/info` | — | `200 {"build":{"name":"<binary>","version":"<semver>"}}` |
| any other `/actuator/**` | `404` | — |

Startup: parse arguments (usage error → exit `2`), read the bootstrap config (exit `78`),
start telemetry, bind (exit `1`), serve with readiness `503`, run every startup task
concurrently with backoff 1 s → 30 s until each succeeds, then start background tasks and
answer ready. Readiness never goes back to `503` until shutdown.

Shutdown on the first SIGTERM/SIGINT: readiness `503` while listeners still serve for the drain
delay (5 s); stop accepting and let in-flight requests finish; cancel and await background
tasks; run the `Messaging`, then `Storage`, then `Telemetry` shutdown steps. Exit `0` when all of
it fits in the deadline (30 s, drain included), else `1`. A second signal exits `1` at once.
A critical background task that ends or panics starts the same shutdown with exit `1`.

The timings live in `kn_service::timings` until slice 04 makes them settings. Keep each pod's
`terminationGracePeriodSeconds` above the deadline (40 s).

`serve(build, &bootstrap, services)` builds the services inside the runtime; `services` returns
`Result<Vec<Service>, BoxError>`, and an error exits `1` before anything binds.

## Database access (`kn-db`)

Contract: [`kn-dev/specs/p1/02-kn-db.md`](https://github.com/kelta-io/kn-dev/blob/main/specs/p1/02-kn-db.md).
Every statement a service runs is in one of two transactions. `Db` hides the pool, so there is
no third way to a connection.

| Transaction | Opened by | Runs as | Sees |
|---|---|---|---|
| `TenantTx` | `db.begin_tenant(&TenantScope)` | the app role, bound to one tenant | that tenant's rows (RLS) |
| `PlatformTx` | `db.begin_platform("label")` | `kn_platform` (BYPASSRLS) | every tenant's rows and the platform tables |

Statements go through `tx.conn()` (`TenantConn` / `PlatformConn`, the only `sqlx::Executor`s
outside the crate). Drop rolls back. Each `begin_*` is one simple-query message, and every
setting in it is transaction-local, so a pooled connection (PgBouncer in transaction mode
included) never carries a tenant into the next transaction:

```sql
BEGIN; SELECT set_config('app.current_tenant_id', '<tenant uuid>', true),
              set_config('statement_timeout', '<ms>', true),
              set_config('idle_in_transaction_session_timeout', '<ms>', true);

BEGIN; SET LOCAL ROLE kn_platform;
       SELECT set_config('statement_timeout', '<ms>', true),
              set_config('idle_in_transaction_session_timeout', '<ms>', true);
```

Static SQL in a `TenantTx` also carries the explicit predicate,
`tx.tenant_predicate(TableTenancy::Tenant)` (`tenant_id = $n`, or `id = $n` on `tenant`), for
sea-query (`expr()`) or text (`sql(n)` plus `value()`). A user collection's table comes only from
`tx.user_table(name)`, qualified with the tenant's schema. Errors: `DbError::StatementTimeout`
(57014), `PoolTimeout`, `PermissionDenied` (42501, RLS refused a write), `ForeignKey` (23503).

`DbOptions` defaults: pool acquire 20 s, idle 5 min, lifetime 20 min, 5 idle connections;
statement timeout 30 s (tenant) and 120 s (platform); idle in transaction 60 s; a transaction
open over 30 s logs one warning naming where it began. The pool size is `DATABASE_POOL_MAX`.
The timeouts are read at every `BEGIN` from the pool's `TxTimeouts` provider
(`tenant(&TenantScope)`, `platform(label)`); `DbOptions` is the default provider, and
`db.with_timeouts(Arc::new(provider))` swaps in another (slice 04's settings, per tenant).

**Migrate.** `kn_db::migrate::main(binary, version, sets, steps)` is a binary's whole `migrate`
command. It reads only `DATABASE_*`, checks the role contract (app role not superuser, not
BYPASSRLS, NOINHERIT member of `kn_platform`; `kn_platform` NOLOGIN BYPASSRLS and owner of the
database), takes an advisory lock, runs each set's `sqlx::migrate!` migrations as `kn_platform`
with history in `_kn_migrations_<repo>` (RLS forced, every privilege of the app role revoked on
each run), then runs the post-migrate `Step`s in order. A step gets the `Db` and opens its own
`PlatformTx`s (one per tenant, say), so it must be safe to rerun after a failure. It exits `0`,
`1`, or `78` on a config problem. `serve` runs
`kn_db::migrate::check_schema` as a startup task: "schema behind: run `<binary> migrate`" until
every embedded migration is applied.

**Testing** (feature `testing`, dev-dependencies only). `TestDatabase::provision` turns a
`#[sqlx::test(migrations = false)]` database into the role contract's shape with its own app
role. `check_catalog(&mut platform_tx, &exceptions)` names every table that breaks the schema
conventions (RLS forced; one `tenant_isolation` policy on tenant tables, none on platform tables;
`uuid` ids without defaults; composite child keys; `text`/`timestamptz`/`jsonb`, no enums;
`created_at`; snake_case). A deliberate exception is data in the repo that owns the table:
`Exception::new(table, Convention::Ids, reason)`; an exception that waives nothing or gives no
reason is a violation too. `history_exceptions(&sets)` gives the migration history tables'. `predicate_only_tx` opens a tenant-bound transaction with RLS off, so
a repository test shows its explicit predicate alone isolates.

## Develop

kn-db's tests need Postgres and PgBouncer. kn-dev's `scripts/test-db.sh` starts both, as CI's
`postgres: true` does, and prints the `DATABASE_URL` and `PGBOUNCER_URL` exports:

```bash
eval "$(~/GitHub/kn-dev/scripts/test-db.sh up)"
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check
~/GitHub/kn-dev/scripts/test-db.sh down
```

## License

MIT (see `LICENSE`), like `kn-protocol` and `kn-sdk-web`, so a third-party module can use these
crates (kelta-io/kelta#2131).
