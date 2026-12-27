> **Mirror of [kelta-io/kn-dev](https://github.com/kelta-io/kn-dev) `kn-sdk-rust/`.** Every commit
> here is `mirror: kn-dev@<sha>`, written by kn-dev's `scripts/monorepo/export.sh`. Open issues
> and pull requests on kn-dev; this repository takes none.

# kn-sdk-rust

Shared Rust crates for Kelta Next services and first-party modules. Plan:
[`kn-dev/ROADMAP.md`](https://github.com/kelta-io/kn-dev/blob/main/ROADMAP.md) → Repos.

| Crate | What | Since |
|---|---|---|
| [`kn-config`](crates/kn-config) | The typed bootstrap config every binary reads once in `main()` | p1/01 |
| [`kn-telemetry`](crates/kn-telemetry) | stdout logs (`KN_LOG`) and OTLP/HTTP trace export | p1/01 |
| [`kn-service`](crates/kn-service) | The `Service` value, health endpoints, startup and background tasks, graceful shutdown, the `Kn-Assertion` verifier | p1/01, p1/06 |
| [`kn-db`](crates/kn-db) | Typed tenant and platform transactions over Postgres RLS, the migrate job, the schema conventions check | p1/02 |
| [`kn-audit`](crates/kn-audit) | Audit events: payload, catalog, digest, the source's enqueue, capacity view and pending pass | p2/11 |
| [`kn-outbox`](crates/kn-outbox) | The transactional outbox: enqueue in the write's transaction, the relay, dead rows | p1/05 |
| [`kn-nats`](crates/kn-nats) | The NATS connection, the event envelope, stream declarations and provisioning, the broadcast consumer, the config broadcast | p1/05 |
| [`kn-template`](crates/kn-template) | Strict standalone email templates, HTML escaping, instruction fuel and streamed output limits; shared by Core validation and kn-notify | p2/07 |
| [`kn-extension`](crates/kn-extension) | The Rust guest SDK of the WIT world `kn:extension/write`: a module's write hooks and validators as a WebAssembly component; the conformance stubs | p4/11 |
| [`kn-js-engine`](crates/kn-js-engine) | kn's JavaScript engine, the component kn-core vendors: the world `kn:extension/js-engine` on QuickJS. Its own workspace; [`BUILD.md`](crates/kn-js-engine/BUILD.md) pins the build | p4/11 |

Planned: `kn-module`.

Consumers depend on a release tag:

```toml
kn-service = { git = "https://github.com/kelta-io/kn-sdk-rust", tag = "v0.11.1" }
kn-db = { git = "https://github.com/kelta-io/kn-sdk-rust", tag = "v0.11.1" }
kn-outbox = { git = "https://github.com/kelta-io/kn-sdk-rust", tag = "v0.11.1" }
kn-nats = { git = "https://github.com/kelta-io/kn-sdk-rust", tag = "v0.11.1" }

[dev-dependencies]
kn-db = { git = "https://github.com/kelta-io/kn-sdk-rust", tag = "v0.11.1", features = ["testing"] }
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
| `NATS_CREDS_FILE` | no | unset = no NATS authentication | path of a readable NATS credentials file (JWT and NKey seed), read once at connect; a rotated file takes effect on restart |
| `KELTA_ENCRYPTION_KEY` | yes | — | Base64 of exactly 32 bytes |
| `KN_INTERNAL_TOKEN` | yes | — | 32–512 characters without whitespace, the same in every process of one deployment; `Authorization: Bearer` on `/internal/**` |
| `KN_ASSERTION_PUBLIC_KEYS` | yes | — | one or more SPKI PEM P-256 public keys (`PUBLIC KEY` blocks, literal `\n` allowed): the keys kn-edge signs `Kn-Assertion` with. Not secret. List a new key here before the edge signs with it |
| `SERVER_PORT` | no | `8080` | integer 1–65535 |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | no | unset = no export | `http://` or `https://` base URL; spans go to `<url>/v1/traces`, metrics to `<url>/v1/metrics` every 60 s |
| `OTEL_SERVICE_NAME` | no | the binary name | text |
| `KN_LOG` | no | `info` | `tracing` EnvFilter directives |

`KELTA_MODULE_SIGNING_KEY` is gone (kn-dev spec p4/02 C1): core generates its module signing keys
itself and keeps them sealed in the credentials vault, so no private key is an environment value.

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
`Service::before_ready_task` starts an explicitly registered `BackgroundTask` before startup
completes, for dependency followers needed by other services' startup tasks. It uses the same
critical/restartable supervisor and runs through readiness and HTTP draining, then stops with
background tasks at shutdown step 3. Followers wait for their own initial inputs; registering
one does not by itself make the service ready.

Shutdown on the first SIGTERM/SIGINT: readiness `503` while listeners still serve for the drain
delay (5 s); stop accepting and let in-flight requests finish; cancel and await background
tasks; run the `Messaging`, then `Storage`, then `Telemetry` shutdown steps. Exit `0` when all of
it fits in the deadline (30 s, drain included), else `1`. A second signal exits `1` at once.
A critical background task that ends or panics starts the same shutdown with exit `1`.

The timings live in `kn_service::timings` until slice 04 makes them settings. Keep each pod's
`terminationGracePeriodSeconds` above the deadline (40 s).

`serve(build, &bootstrap, services)` builds the services inside the runtime; `services` returns
`Result<Vec<Service>, BoxError>`, and an error exits `1` before anything binds.

## Caller identity (`kn_service::assertion`)

Contract: [`kn-dev/specs/p1/06-tenants-users-me.md`](https://github.com/kelta-io/kn-dev/blob/main/specs/p1/06-tenants-users-me.md)
→ Caller identity contract. The edge signs a short-lived ES256 JWT for every request it forwards
and sends it in `Kn-Assertion`; a service learns its caller only from it. `Verifier::verify`
checks, in order, and every failure is `401`: one header value; a compact JWS with `alg`
`ES256` and a `kid`; a listed `kid`; the signature; `iss` = `kn-edge`; `aud` = the service's
name; `exp - iat` ≤ 60 s; `exp` and `iat` within 5 s of skew; `tid` a UUID; `sub` and `amr`
(`oidc`, `pat` or `service`: `Amr`) together or not at all; `htm` = the request method; `htu` = the request's
path and query, exactly. The `kid` is the RFC 7638 thumbprint of the public key.

Rotate a key in three steps: list the new public key in `KN_ASSERTION_PUBLIC_KEYS` everywhere,
switch the edge's signing key, then remove the old public key. Tests sign with
`kn_service::assertion::testing::TestSigner` (feature `testing`, dev-dependencies only).

A rule that limits a PAT limits a module's service principal too (kn-dev spec p4/02 C18): write
it as `amr != Some(Amr::Oidc)`, never `amr == Some(Amr::Pat)`. `TestSigner::for_request_as` signs
for a `pat` or `service` caller.

## Signed module calls (`kn-jose`)

Contract: [`kn-dev/specs/p4/02-service-principals.md`](https://github.com/kelta-io/kn-dev/blob/main/specs/p4/02-service-principals.md)
and kn-protocol `module/openapi.yaml` → Authenticating the platform; the native calls and the
system call are [`kn-dev/specs/p4/07-ports-notify.md`](https://github.com/kelta-io/kn-dev/blob/main/specs/p4/07-ports-notify.md)
(C9, C15, C18). On `aws-lc-rs`: ES256 for module calls and grants, RS256 for system calls:

- `SigningKey::generate` makes a P-256 key and its PKCS#8 document as a `Secret<Vec<u8>>` to
  seal; `SigningKey::from_pkcs8` reads one back. The `kid` is the RFC 7638 thumbprint, derived
  from the private key, never stored apart from it.
- `KeySet` keeps the usable keys of a JWK set (`EC`, `P-256`, `use` `sig` or absent, `alg`
  `ES256` or absent; at most 64 KiB) and writes the document core serves.
- `JwksCache` (over a `KeySource` that enforces the deadline, no redirect and the cap): a stale
  set refreshes before use, an unknown `kid` refreshes at most once per `Intervals::min_refresh`
  and single-flight, a failed fetch keeps the old set, and an unknown `kid` while the last fetch
  failed is `KeyLookup::Unavailable` (`503`).
- `call::CallClaims::bind` and `sign` make a module-call assertion; `call::normalize_base_url`
  and `call::path_escapes` are C9's rules. A native module's base is `call::native_base(id)`,
  `kn-native://<id>`: core signs for it with `aud` the native base, `htu` the native base and
  the path below the native address (`call::native_request_url`), `sub` the module id and no
  access token. `CallClaims::bind_platform` makes the one platform-scope call, a native
  `POST /credential-tests/{type}` with `scope: "platform"` and no tenant claims.
- `verify::CallVerifier` runs a module's checks M1–M14 in order (`verify` with a cache,
  `verify_with` with a fixed set) and refuses with the first failing check (`401`) or
  `Unavailable` (`503`). With a native base as its audience it is a native module's verifier:
  no `Kn-Access-Token` (M10), `sub` the module id, and `scope` only on its credential tests
  (M13's claims part, after M14). The tests run kn-protocol's `module-call-vectors.json`, vendored
  in `crates/kn-jose/tests/fixtures/`.
- `system_call` is the `Kn-System-Call` of core's `POST /internal/port-calls` (kn-dev spec p4/07
  C9): kn-identity signs it with its access-token ring (`SystemCallKey::from_pkcs1_der`,
  `system_call::sign`: a fresh UUID `jti`, 30 s), and core checks S1–S9 with
  `SystemCallVerifier` (`admit` checks the header before any key lookup; `finish` with the
  identity key for its `kid`, or `verify_with` an `RsaKeySet`) and gets the caller's `sub` and
  `tenant_id`. The tests run kn-protocol's `system-call-vectors.json`.
- `grant` is core's principal grant request: `GrantClaims::sign`, and `grant::verify` (C20's
  header, key and signature checks) for kn-identity.

## Database access (`kn-db`)

Contract: [`kn-dev/specs/p1/02-kn-db.md`](https://github.com/kelta-io/kn-dev/blob/main/specs/p1/02-kn-db.md).
Every statement a service runs is in one of two transactions. `Db` hides the pool, so there is
no third way to a connection.

| Transaction | Opened by | Runs as | Sees |
|---|---|---|---|
| `TenantTx` | `db.begin_tenant(&TenantScope)` | the app role, bound to one tenant | that tenant's rows (RLS) |
| `TenantTx` (read snapshot) | `db.begin_tenant_read(&TenantScope)` | the app role, bound to one tenant, `REPEATABLE READ READ ONLY` | that tenant's rows, one snapshot for every statement; writes fail (`25006`) |
| `PlatformTx` | `db.begin_platform("label")` | `kn_platform` (BYPASSRLS) | every tenant's rows and the platform tables |
| `CreateScope` | `platform_tx.create_scope(TenantId)` | `kn_platform`, inserting one tenant's rows | nothing to update or delete through: no predicate, no user table (provisioning) |

Statements go through `tx.conn()` (`TenantConn` / `PlatformConn`, the only `sqlx::Executor`s
outside the crate). Drop rolls back. Each `begin_*` is one simple-query message, and every
setting in it is transaction-local, so a pooled connection (PgBouncer in transaction mode
included) never carries a tenant into the next transaction:

```sql
BEGIN; SELECT set_config('app.current_tenant_id', '<tenant uuid>', true),
              set_config('statement_timeout', '<ms>', true),
              set_config('idle_in_transaction_session_timeout', '<ms>', true);

BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
       SELECT set_config('app.current_tenant_id', '<tenant uuid>', true), …;   -- begin_tenant_read

BEGIN; SET LOCAL ROLE kn_platform;
       SELECT set_config('statement_timeout', '<ms>', true),
              set_config('idle_in_transaction_session_timeout', '<ms>', true);
```

Static SQL in a `TenantTx` also carries the explicit predicate,
`tx.tenant_predicate(TableTenancy::Tenant)` (`tenant_id = $n`, or `id = $n` on `tenant`), for
sea-query (`expr()`) or text (`sql(n)` plus `value()`). A user collection's table comes only from
`tx.user_table(name)`, qualified with the tenant's schema. Errors: `DbError::StatementTimeout`
(57014), `PoolTimeout`, `PermissionDenied` (42501, RLS refused a write), `ForeignKey` (23503),
`UniqueViolation` (23505), each with its constraint; `Deadlock` (40P01), `SerializationFailure`
(40001), `UndefinedColumn` (42703), `UndefinedTable` (42P01), `DataError` (22P02, 22007, 22008,
42883), `LockTimeout` (55P03); `sqlstate()` gives the code of any of them.

`DbOptions` defaults: pool acquire 20 s, idle 5 min, lifetime 20 min, 5 idle connections;
statement timeout 30 s (tenant) and 120 s (platform); idle in transaction 60 s; a transaction
open over 30 s logs one warning naming where it began. The pool size is `DATABASE_POOL_MAX`.
The timeouts are read at every `BEGIN` from the pool's `TxTimeouts` provider
(`tenant(&TenantScope)`, `platform(label)`); `DbOptions` is the default provider, and
`db.with_timeouts(Arc::new(provider))` swaps in another (slice 04's settings, per tenant).

**Migrate.** `kn_db::migrate::main(binary, version, sets, steps)` is a binary's whole `migrate`
command. It reads only `DATABASE_*`, checks the role contract (app role not superuser, not
BYPASSRLS, NOINHERIT member of `kn_platform`; `kn_platform` NOLOGIN BYPASSRLS and owner of the
database; the database's collation and ctype `C`), takes an advisory lock, runs each set's `sqlx::migrate!` migrations as `kn_platform`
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

## Events (`kn-outbox`, `kn-nats`)

Contract: [`kn-dev/specs/p1/05-outbox-events.md`](https://github.com/kelta-io/kn-dev/blob/main/specs/p1/05-outbox-events.md).
Every event goes through the transactional outbox, so a committed write's event is never lost
and a rolled-back write's event is never published.

**Publish.** Build an `OutboxMessage` (subject, body, `PartitionKey`, and the envelope's
`eventId` as its id), enqueue it in the write's own transaction, and commit through the outbox:

```rust
let mut tx = db.begin_tenant(&scope).await?;
// ... the write ...
let pending = outbox.enqueue(&mut tx, msg).await?;           // tenant from the transaction
let receipts = outbox.commit(tx, vec![pending]).await?;     // OutboxReceipt only after COMMIT
```

`enqueue_platform(&mut platform_tx, EventScope::Tenant(id) | EventScope::Platform, msg)` is the
platform path (`migrate`, platform services); a platform event has no tenant. `commit` refuses
a pending receipt from another transaction. Messages with one `PartitionKey` (FNV-1a of its
parts, mod the partition count) publish in commit order.

**Tables** (kn-core's migration creates them; `kn_outbox::testing::TABLES_SQL` is the DDL):
`outbox` (tenant events, `tenant_isolation` policy) and `platform_outbox` (platform events, no
policy), each keyed by `(partition, seq)` and nothing else; their dead tables `outbox_dead` and
`platform_outbox_dead`; `outbox_partition`, one row per partition (16). The reviewed shape is
the snapshot `crates/kn-outbox/tests/snapshots/it__queue_tables.snap`;
`testing::check_queue_tables` compares a migrated database with it, and
`testing::catalog_exceptions()` are the tables' `check_catalog` exceptions.

**Relay.** `Relay::new(&db, outbox, Arc::new(nats), settings).run(cancel)` is one critical
background task per process: `tasks` drain loops claim a partition with
`FOR UPDATE SKIP LOCKED`, send up to `batch_size` rows of both queues in `seq` order, await the
acks (each send and ack limited by `ack_timeout`), delete the acked prefix and commit. A commit
in the same process wakes them; rows from other processes are found by the `poll`. Headers:
`Nats-Msg-Id` (the message id), `X-Tenant-Id` (tenant events only), `Kelta-Outbox-Seq`, plus the
stored ones. Only `MaxPayloadExceeded` is permanent: that row moves to its dead table
(`dead::list`, `replay`, `discard`); every other failure retries that partition only, with
backoff 50 ms → 2 s. Metrics: `kn.outbox.depth`, `kn.outbox.oldest_age_seconds`,
`kn.outbox.dead_rows`, `kn.outbox.lag_seconds`, `kn.outbox.published`,
`kn.outbox.duplicates`, `kn.outbox.transient_errors`, `kn.outbox.dead_letters`.

| `RelaySettings` | Setting | Default |
|---|---|---|
| `tasks` | `events.outbox.relay.tasks` | 4 |
| `batch_size` | `events.outbox.relay.batch-size` | 500 |
| `poll` | `events.outbox.relay.poll-ms` | 100 ms |
| `ack_timeout` | `events.outbox.relay.ack-timeout-ms` | 5 s |
| `idle_in_transaction_timeout` | `events.outbox.relay.idle-in-transaction-timeout-ms` | 15 s |
| `stats_interval` | `events.outbox.stats-interval-ms` | 15 s |

**NATS.** `Nats::connect(&config.nats, binary, NatsOptions::default())` returns at once, makes its
first attempt at once and reconnects forever (2 s apart), named after the binary, with `NATS_CREDS_FILE` when set.
`streams::provision(&nats, &decls, values)` creates missing streams and updates subjects, max
age and duplicate window (`migrate` runs it); a storage or retention mismatch fails and names
both values. `streams::check(&nats, &decls, migrate_command)` is `serve`'s startup check; its
error names the migrate command to run. A stream is a `StreamDecl` constant:
name, subjects, the tenancy of each subject pattern (`Tenant`, `Platform`, `TenantOrPlatform`,
`Ingest { tenant_token }`), max age and duplicate window (at least 2 minutes or the max age).
Core declares `KELTA_RECORDS` (`kelta.record.changed.>`, `kelta.record.purged.>`,
`kelta.record.erased.>`), `KN_CONFIG` and `KN_INVAL` (`CORE_STREAMS`).

**Consume.** `Broadcast::subscribe(&nats, decl, filters, name, settings, &cancel)` gives every
process every message: an ephemeral pull consumer with no acks, starting after the stream's
last message, recreated after a reconnect, a missed heartbeat or a skipped sequence, after
which the handler gets `Delivery::Reloaded` (rebuild from the database). Every message passes
`check_tenant` first: `X-Tenant-Id` and the envelope's `tenantId` agree, or the subject's
declared tenancy says otherwise; anything else is discarded and counted. `StaleFilter` drops an
event older (by `Kelta-Outbox-Seq`) than one already applied for the same record. The work
consumer (durable, acked, dead-lettered) comes with its first user.

**Config broadcast** (`kn_nats::config`). A `ConfigRegistry<T>` changes only through
`apply(&ConfigDelivery, update)`. Deliveries come from a `ConfigDispatcher` (handlers per
collection, subscribed to `kn.config.<collection>.>`) or from `local_echo(&OutboxReceipt)`, the
writer's own committed event; one `eventId` applies once inside the duplicate window, and
`Reloaded` always applies. An operator's `kn config refresh` (kn-dev spec p2/41) enqueues
`kn.config.reload` (`{collection, tenantId|null}`, on the one subject `kn.config.reload`) with
`enqueue_reload` / `enqueue_platform_reload`; the dispatcher (which subscribes to it beside
`kn.config.<collection>.>`) hands it to that collection's handlers only, as a `Reloaded`
delivery (`requested_reload()` names the collection and tenant). `KN_CONFIG`'s `kn.config.>`
already holds the subject, so no `kn streams sync` is needed before the first publish.

**Testing** (feature `testing`). `kn_outbox::testing::TestOutbox` is a `sqlx::test` database with
the outbox tables and a tenant fixture; `kn_nats::testing::NatsServer` runs `nats-server -js` in
Docker on the network gateway address, with `stop`, `kill`, `start_again` and `restart`.

## Develop

kn-db's and kn-outbox's tests need Postgres and PgBouncer. kn-dev's `scripts/test-db.sh` starts
both, as CI's `postgres: true` does, and prints the `DATABASE_URL` and `PGBOUNCER_URL` exports.
kn-nats' and kn-outbox's tests also start NATS containers on the local Docker daemon:

```bash
eval "$(~/GitHub/kn-dev/scripts/test-db.sh up)"
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check
~/GitHub/kn-dev/scripts/test-db.sh down
```

The outbox crash suite (relays, writers and NATS killed under load; slow) runs nightly:
`cargo test -p kn-outbox --features testing --test crash -- --ignored --test-threads=1`.

## License

Apache-2.0 (see `LICENSE`), like the rest of Kelta Next, so a third-party module can use these
crates.

## Email templates (`kn-template`)

Core validates and kn-notify renders the same standalone subset: interpolated names/dotted
attributes, `if`/`elif`/`else` and `for` over context arrays, and the `default`, `length`, `upper`,
`lower`, and `trim` filters. The `defined`, `undefined`, and `none` tests support optional values.
HTML parts escape interpolated values; subjects and text stay plain. Subjects reject CR/LF.
There are no callable globals, loaders, imports, inheritance, arithmetic/concatenation,
recursive loops, output captures, macros or escape overrides. Unsupported operations fail save
validation, so native range/list/string-repeat/filter allocations cannot bypass the output cap.

The engine's lexer enforces that subset; MiniJinja is pinned to the reviewed patch because its
lexer API is unstable. Source is capped at 512 KiB and serialized context at the protocol's
256 KiB variables maximum plus 2 KiB reserved context. Retained native filters have work/output
bounded by these inputs; instruction fuel bounds template loops and the streaming writer bounds
final UTF-8 output. Outputs are `Secret<String>` and runtime errors never contain source/context.

A config follower can use `ConfigSubscription::with_initial_reload()` together with
`ConfigSubscription::with_resynchronized` to signal its initial
before-ready load only after all handlers of a `reloaded` delivery succeed. Failed reloads
never invoke it, and ordinary row deliveries do not invoke it. The callback is synchronous
and does not itself restore authorization or certify transactional-outbox catch-up.

A service that must discard historical outbox delivery before its initial snapshot can capture
`Relay::capture_startup()` and await `drain_startup(barrier)` before subscribing and reading
that snapshot. The barrier is bound to that relay and contains fixed visible queue heads for
each partition; newer sequences do not extend it. Locked captured rows and transient publish
failures keep the drain pending, using the normal relay acknowledgement/dead-letter rules.
Sequence allocation is not commit order: an uncommitted lower sequence is not a commit fence.
Subscribe before the repeatable snapshot, and supervise the ordinary relay for later commits.
`ConfigRegistry::has_applied_or_pending` recognizes exact duplicate event IDs so a pre-handler
can avoid cancelling the same local-echo work twice. Failed or cancelled updates are not
remembered; a `reloaded` delivery always rebuilds.

### P2/20 export snapshot prerequisite

Bootstrap may split `SecurityPreparationAuthority::with_export_snapshot` into distinct
writable RC and read-only RR owners over the same pool. Keep both owners inside Core's
private closed coordinators. `ExportSnapshotAuthority::begin` issues utility-only BEGIN,
local timeouts/role and catalog/target SHARE relation locks before its first SELECT; ordinary
`begin_tenant_read` intentionally retains its original paging-snapshot behavior. The export
owner exposes only a fixed SELECT phase and consumes into the original exact target with
verified application role, RR/RO, retained backend/TxId/locks/deadline and permanent no-DDL.
An owned lease is armed before BEGIN: uncertain/cancelled preparation or finish discards
the backend; only acknowledged COMMIT/ROLLBACK permits reuse. Existing ordinary SQLx
transactions retain their behavior. Core still owns current subject, complete bundle/field visibility, package/catalog fingerprint,
registered guard identities and bounded materialization checks. This SDK primitive alone does
not make an export safe or implemented.

Migrated writers declare their complete strongest-mode footprint before lower locks:
`PlatformTx::export_write_guards`, `TenantTx::export_write_guard`, or
`SecurityPreparationAuthority::begin_with_export_guards`. Catalog precedes UUID-sorted tenant
guards, then UI/metadata/last-admin/row fences. Destructive lifecycle uses ACCESS EXCLUSIVE at
this original prefix; normal writes use ROW EXCLUSIVE. Repeated/late footprints poison the
transaction. Core migration/lifecycle and every writer (including Identity) must participate
before export readiness. Existing P2/17 APIs retain their original behavior for unmigrated
consumers. No filesystem publication, cross-service readiness or completed P2/20 claim follows
from these mechanics; native Linux/macOS/Windows and deployed proof remain required.

`ExportWriteTarget::existing` records a trusted existing tenant/schema and strongest mode;
`::new_tenant` is a closed infrastructure entry requiring catalog participation. It creates
only the exact new schema and reserved guard, choosing ACCESS EXCLUSIVE at the original
prefix; existing names fail instead of being adopted. Creation rolls back with the source
transaction. Completed per-target/schema proofs survive narrowing; a later metadata target
outside that declared footprint fails closed. Core owns durable guard registration, lifecycle
validation and readiness, not an SDK name-based existence repair.

### Guarded egress response heads

`kn-egress` provides `Egress::validate_destination` for a DNS/address preflight without a
connection. Subsequent requests resolve again and pin only their own checked addresses.
`Egress::send_head` uses the same guarded TLS client and connect/total deadlines as `send`,
returns `ResponseHead` with status and headers, and discards the body without reading it.
`Request::private_path` redacts capability URL paths in Debug. Existing callers retain their
buffered, streaming or upgrade contracts. These additive APIs are available to in-tree callers
without an SDK version or pin change. An out-of-tree caller requires the normal SDK release.
