# kn-sdk-rust — agent guide

Shared rules for every `kn-*` repo: [`kn-dev/CLAUDE.md`](https://github.com/kelta-io/kn-dev/blob/main/CLAUDE.md).
Read it first. This file adds what is specific to this repo.

**Security paths** (`crates/kn-service/src/assertion.rs`, `crates/kn-service/src/internal.rs`,
`crates/kn-config/src/lib.rs`, `crates/kn-egress/`, `crates/kn-jose/` (among them `src/system_call.rs`, kn-dev spec p4/07 C9), `crates/kn-module/`, `crates/kn-routes/`, `crates/kn-js-engine/` and its build `scripts/build-wasm-guests.sh` (kn-dev spec p4/11), `.github/`; see `.github/CODEOWNERS`): human review, never
auto-merge. Check a PR that touches them ~10 minutes after creating it.

## Package map

| Crate | Owns | Spec |
|---|---|---|
| `crates/kn-config` | `Bootstrap` (the environment variables every kn binary reads; `KN_INTERNAL_TOKEN`, `KN_ASSERTION_PUBLIC_KEYS`; no private key: `KELTA_MODULE_SIGNING_KEY` was removed, kn-dev spec p4/02 C1), `ServiceVars` (a service's own variables, declared as data), `Secret<T>`, `Live<T>` (a runtime setting read at each use), `SCHEMA` | p1/01, p1/04, p1/06 |
| `crates/kn-telemetry` | the global `tracing` subscriber (`init`: logs on stdout; `init_to(…, LogTarget::Stderr)`: `migrate`, whose stdout is for step reports); OTLP/HTTP span export; `controls()` (`TelemetryControls`: the reloadable log filter and the live trace sample ratio) | p1/01, p1/03, p1/04 |
| `crates/kn-service` | `Service`, `Process`, `serve()`, health routes, `Readiness`, `StartupTask`, `BackgroundTask`, `HealthCheck`, `ShutdownStep`, `InfoEntry` (`Service::info`: a service's live member of `/actuator/info`, never a secret), `Routes` (`method_not_allowed_fallback`, `route_layer`: middleware scoped to routes registered so far, preserving the table and JSON:API policies), `Service::fallback`, `body_limit` (`BodyLimit`, `PayloadTooLarge`: the live body limit on every service route, through `Service::body_limit` and `Service::payload_too_large`), `request_id` (`RequestId`: the `X-Request-Id` layer on every service route), `timings` (live through `Service::timings`), `is_internal_caller`, `TenantStatus` (`is_routable`: the one routable rule core and the edge share), `assertion` (`Verifier`, `AssertionKeys`, `Assertion`, `Amr` (`Oidc`, `Pat`, `Service`: a module's service principal, kn-dev spec p4/02 C23; a PAT rule binds `Service` too, written `amr != Some(Amr::Oidc)`), `Credential` (a `ws` handshake's `cexp`/`cjti`, spec p2/02), `thumbprint`; feature `testing`: `testing::TestSigner`, `for_request`, `for_request_as` (a `pat` or `service` caller), `for_socket`), `Intake`/`IntakeContext` (a listener a service runs itself: kn-edge's Pingora loop), `serve_with`/`ServeOptions` (chosen listeners and worker threads) | p1/01, p1/04, p1/06, p1/08, p1/10 |
| `crates/kn-db` | `Db`, `TenantTx`/`PlatformTx` (and their `TxId`), `begin_tenant_read` (the read snapshot), `CreateScope`, `TenantConn`/`PlatformConn`, `TenantId`/`TenantScope`/`SchemaName`, `Predicate`/`UserTable`, `DbError`, `DbOptions`, the view runtime's `ViewReadAuthority`/`ViewWriteAuthority` (made only from a `SecurityPreparationAuthority`: `READ COMMITTED`, read only or read write, global UI-input fence class `knui`, then tenant metadata, spec p2/29 annex §3), the config apply transaction (`SecurityPreparationAuthority::begin_apply`, `SecurityPreparingTx::narrow_for_apply`, `ExportSnapshotAuthority::begin_budgeted`, `ExportGuardMode::Share`, spec p2/31), `ddl` (`DdlSession` with `lock_public_targets`, `PUBLIC_DDL_LOCK_CLASS`/`PUBLIC_DDL_LOCK_KEY`, the closed `DdlOp` set, `ColumnType`, `names`), `TenantTx::savepoint` / `release_savepoint` / `rollback_to_savepoint` (`Savepoint`, innermost first; a failed statement inside is undone too, kn-dev spec p3/06 C7) and `TenantTx::bound_statements` (each later statement's `statement_timeout` is the smaller of the transaction's limit and what is left until the bound, at least 1 ms: cancelled by the database as `StatementTimeout`, nothing dropped or poisoned, spec p3/06 C13), `migrate` (the job and `check_schema`), `testing` (`TestDatabase::provision`; `provision_from_template` + `migrations_fingerprint`: a migrated template copied per test, below) | p1/02, p1/07, p1/08, p2/05, p2/29, p2/31, p3/06 |
| `crates/kn-outbox` | `Outbox` (`enqueue`, `enqueue_platform`, `commit`, `commit_all`/`commit_all_platform`: one transaction across two queues, waking each relay; `in_schema`/`connect_in`: a module's own outbox), `QueueSchema` (where the queue tables live: `core()` or `named(schema)`), `OutboxMessage`/`Subject`/`Headers`/`PartitionKey`/`EventScope`, `PendingReceipt`/`OutboxReceipt`, `Relay` (`oldest_age`: the queue head's age)/`RelaySettings`/`Publisher`, `dead` (`list`/`replay`/`discard` and their `*_in(schema)` forms), `Metrics` (attribute `outbox`: the schema), `testing` (DDL, `tables_sql_in`, `TestOutbox` and `module_outbox`, `check_queue_tables[_in]`, `catalog_exceptions[_in]`) | p1/05, p1/09b |
| `crates/kn-jobs` | the durable job queue (kn-dev spec p3/01 C1, C11, C12, C14): `JobQueue` (`core()`/`in_schema`; `enqueue` in the write's `TenantTx`, `wake` after commit; `claim`: the one claim path, a `PlatformTx` `job-claim` under an advisory lock that returns only `ClaimedJob { tenant, id }`), `NewJob`/`JobPolicy` (attempts, doubling backoff, timeout), `Workers` (`builder(db, queue, Live<WorkerSettings>, TenantScopes, TenantLimits).handle(kind, handler)`, `run(cancel)`, `run_once`), `Handler` (`run` → `Outcome::{Done, Retry}`; `give_up(job, tx, GiveUp::{TimedOut, Exhausted, Abandoned})`), `Job::complete` (the job ends in the handler's own transaction), `dead` (`list`/`replay`/`discard` of `job_queue_dead`, `PlatformTx` `job-dead`), `testing` (DDL, `TestQueue`, `check_queue_tables`) | kn-dev p3/01 |
| `crates/kn-rate` | rate admission's shared mechanism: `gcra` (exact whole-nanosecond GCRA, `Rate`), `policy` (the strict budget readers, `rule_problems`, each policy's `revision()`), `keys` (which keys a bundle holds; `Cidr`, `ClientKey`), `wire` (the private admission contract). Pure: no I/O | kn-dev p2/18 |
| `crates/kn-nats` | `Nats` (connection, `Publisher` impl), `PlatformEvent`/`EventContext`, `streams` (`StreamDecl`, `CORE_STREAMS`, `provision`, `check`; `audit`: `KN_AUDIT`'s no-expiry WorkQueue), `work` (`Work`, `WorkHandler`: an explicit-ack pull consumer with redelivery, nak delay, handler timeout and a dead letter on the last delivery, spec p1/05, p2/11), `buckets` (`KvDecl`, `KN_REVOCATIONS`, `CORE_BUCKETS`, `provision`, `check`), `Nats::connects` (changes on every reconnect), `check_tenant`, `Broadcast`, `StaleFilter`, `ConsumerMetrics`, `config` (`ConfigChanged`, `ConfigRegistry`, `ConfigDelivery`, `ConfigDispatcher`, `ConfigSubscription::with_backstop`, `local_echo`; `ConfigReload`, `RELOAD_SUBJECT`, `reload_message`, `enqueue_reload`/`enqueue_platform_reload`: `kn.config.reload`, a `Reloaded` delivery to one collection's handlers, spec p2/41), `testing` (`NatsServer` (a container per test), `SharedNats` (one JetStream account of the host's shared server per test), `config_delivery`, `reloaded_delivery`, `requested_reload_delivery`) | p1/05, p1/04, p1/10, p2/41 |
| `crates/kn-jsonapi` | JSON:API 1.1 for every API route (agent guide rule 2): `negotiate` (`Policy`: families, implementation parameters, `ext`; `check_accept` `406`, `check_content_type` `415`, `admit` `400`; `Negotiate`, the tower layer), `QueryParams` (the admitted parameters, an extractor), `document` (`Resource`, `Relationship`, `Identifier`, `Document`, `ErrorObject`/`Source`, `errors`, `render`, `Rendered`: the one renderer, `application/vnd.api+json` and `jsonapi.version` `1.1`), `links` (`LinkBuilder`: `/{slug}/api/…` percent-encoded, `page_links`, `page_meta`), `check` (the document validator services use in tests) | p2/40 |
| `crates/kn-routes` | the edge route table (`RouteTable`, `Route`, `RoutesFile`, `Pattern`) and the one validator `kn migrate` and kn-edge share (`validate`, `ApiPrefixes`, `top_level_segments`; a `ws` route is GET-only, a service target, auth `required`, cors `edge`, spec p2/02 E1; a `guest` route is `core`-owned, tenant-scoped, untagged `admin`, spec p2/25; an owner is a package name or `module:<moduleId>`, the only owner with a colon; the handler `module-routes`: at most one route, `tenant: true`, a path ending `/**`, kn-dev spec p4/06 C3, C9; the base `isolated-ui` (`Base::IsolatedUi`, the isolated host of `edge.isolated-ui.origin`, kn-dev spec p4/14 C3): a `core` route, `tenant: true`, methods `GET`/`HEAD` only, target `kn-core`, auth `public`, no `forwardCredentials`, cors `upstream`, kind `http`, profile `isolated-ui`; a module route is never on it); `module` (kn-dev spec p4/06 C1, C3, C4: `check`/`check_value` of a module version's `module-routes.json`, every `FileProblem` with kn-protocol's `constraint` and a JSON `pointer`; `ModuleRoutesFile`/`ModuleRoute`/`Access`; `compile(module_id, &file)`, the derived routes sorted by id: owner `module:<moduleId>`, target `kn-core`, cors `edge`, profile `module`, `readMs` `timeoutMs + 5000`, a stream's `idleMs` the maximum; `check_set` over a tenant's installs, in core's apply; `check_document` over the tenant document's flat `moduleRoutes`, in the edge; `find`: the best match for a path and method). `Service` names `kn-cli` (kn-cli's static files, kn-dev spec p5/19 C25), `kn-core`, `kn-identity`, `kn-notify` and `kn-shell`, and stays closed: a module route targets `kn-core`, and the edge has no module upstream (C12); `policies` (the route-check Cedar schema, a copy of kn-protocol's `cedar/edge-route.cedarschema`, and `compile`: strict validation; the `route` action's context `{amr}` (`oidc`, `pat` or `service`, spec p2/01, kn-dev spec p4/02): an evaluator must set it, or the request does not validate) | p1/10, p2/01, p2/25, kn-dev p4/06, p4/14, p5/19 |
| `crates/kn-audit` | audit events: `AuditEvent::builder`, `AuditEnvelope`, `details` (typed `details`, `problems_for(producer)` against the catalog), `catalog` (64 entries, kn-protocol's file vendored; the module entries of kn-dev spec p4/01 C20, p4/02 C16, C25, p4/03 C31 (`tenant-module.*`) and p4/04 C20, C31 (`tenant-module.degraded`, `.recovered`, `.settings-changed`; `vault-credential.read`'s module fields, C24); `audit.retention-applied`, kn-dev spec p3/04 C10; `config-git.push-requested`, `config-git.content-sent`, `config-git.pushed`, kn-dev spec p3/15 C14; `FileEntry`'s `triggerable`, `read_permission` and `input_schema`, kn-dev spec p3/09 C2), `digest`, `AuditQueue` with `enqueue` / `enqueue_decided` / `enqueue_platform` / `enqueue_intake`, `CapacityView` (lanes, storage states, member limit; memory only), `PendingStore`, `pending::PendingPass` over a `PassSource`, `receipts` (the lookup's wire form), `check_received` (the writer's semantic check), `testing` (pending DDL) | p2/11 |
| `crates/kn-egress` | the outbound guard for a destination a tenant chose (kn-dev spec p3/05 C18): `Egress::send(&Policy, Request, Limits)` (`https` only, no userinfo, `net.egress.allowed-ports`; one lookup through `Lookup`, every address checked as itself and, for IPv6, as the IPv4 it embeds, against `net.egress.denied-cidrs`, Teredo refused; an exact `host:port` of `net.egress.allowed-hosts` skips both checks; connects only to the checked addresses; no proxy, no redirect, no pooled connection; connect and total timeouts and the body cap), `Egress::send_streaming(&Policy, Request, StreamLimits)` (the same guard; answers at the response head within `head`; `Streamed::body` yields each chunk unbuffered and ends with one `Err` at the `idle` timeout between chunks, the optional `total` deadline or the `max_body` cap counted while streaming; a `Content-Length` over the cap is refused first) and `Egress::upgrade` (an HTTP/1.1 upgrade request under the same guard and address pinning: `Upgrade::Switched` gives the `101`'s raw headers and the connection as `UpgradedIo`, and the caller checks `Sec-WebSocket-Accept`, the subprotocol and extensions itself; any other status is `Upgrade::Answered`, a streamed answer; kn-dev spec p4/06 C14), `EgressError::code` (the credential-test codes), `Policy`/`Cidr`, `Roots` (webpki plus `KN_TLS_EXTRA_CA_FILE`, `EXTRA_CA_VAR` for a service's `ServiceVars`; `client_config`, `extra` for another TLS stack). A security path (CODEOWNERS) | kn-dev p3/05, p4/06 |
| `crates/kn-jose` | ES256 and RS256 JWS on `aws-lc-rs` for the calls the platform signs (kn-dev spec p4/02, p4/07): `SigningKey` (`generate`: a P-256 key and its PKCS#8 as `Secret<Vec<u8>>` to seal; `from_pkcs8`; the `kid` is the RFC 7638 thumbprint, derived from the private key), `jwk` (`PublicKey`, `KeySet`: M3's usable keys of a JWK set, 64 KiB cap, and the document core serves), `jws` (`decode`, `check_header`: `typ`, then `alg` `ES256` before any key lookup, no `crit`, a `kid`), `cache` (`JwksCache` over a `KeySource`, spec p1/10 → Keys: staleness, unknown-`kid` single flight at most once per `Intervals::min_refresh`, a failed fetch keeps the old set, `KeyLookup::Unavailable` `503`), `call` (`CallClaims::bind`/`sign`, `normalize_base_url`, `path_escapes`: C7–C10; `RouteClaim` (`key`, `url`, `client` on a public route), `CallSubject::route`, `is_route_path`, `CallClaims::route_matches_path`: the `route` claim of a route call, kn-dev spec p4/06 C14; a native module's base, kn-dev spec p4/07 C15: `native_base`/`native_module_id`/`is_native_base` (`kn-native://<module id>`), `native_request_url` (`htu`: the native base and what follows the native address), `CallClaims::bind_platform` (the one platform-scope call, `POST /credential-tests/{type}`: `scope: "platform"`, no `tenant_id`/`tenant_slug`, which are `Option`s), `USER_TYPE_SYSTEM`/`SOURCE_PORT`: a port call's `caller`), `verify` (`CallVerifier`: a module's M1–M12 and M14 in order (M14, kn-dev spec p4/06 C15: a `route` claim exactly on a call at or below `{base path}/routes`, after M12), `VerifiedCall::route`, `ReplayGuard` (async, boxed `AdmitFuture`, `admit -> Result<Admitted, Refused>`: `Seen` is M12's `401`, `Full` is `CallError::Unavailable` `503`; `MemoryReplayGuard::new(bound)`, default `DEFAULT_MAX_REPLAY_ENTRIES` 100000, evicts only expired entries, kn-dev spec p4/10 C10; `verify` and `verify_with` are async); a native base as the audience (kn-dev spec p4/07 C18): no `Kn-Access-Token` or `ath` (M10), then after M14 M13's claims part, `scope` only on a native credential test (`VerifiedCall::is_platform_scope`), the tenant claims everywhere else, a native `sub` its module id; tests run kn-protocol's `module-call-vectors.json`, vendored in `tests/fixtures/`), `grant` (core's principal grant request: `GrantClaims::sign`, `grant::verify` for kn-identity, C20), `system_call` (kn-dev spec p4/07 C9: the `Kn-System-Call` of core's `POST /internal/port-calls`, RS256 with kn-identity's access-token ring, `aud` the fixed `kn-internal://kn-core/internal/port-calls`; kn-identity signs with `SystemCallKey::from_pkcs1_der` and `system_call::sign` or `SystemCallClaims::bind`/`sign`; core checks S1–S9 with `SystemCallVerifier` (`admit`: S1, S2 before any key lookup; async `finish` and `verify_with`, answering `SystemCallError::{Refused, Unavailable}` (a full replay guard is `503`); `finish` with the key it found for `kid`, or `verify_with` an `RsaKeySet`; the `jti` in a `ReplayGuard`), answering `VerifiedSystemCall { sub, tenant_id, .. }`; tests run kn-protocol's `system-call-vectors.json`, vendored in `tests/fixtures/`, and reproduce its token byte for byte). A security path (CODEOWNERS) | kn-dev p4/02, p4/06, p4/07 |
| `crates/kn-extension` | the Rust guest SDK of the WIT world `kn:extension/write@1.0.0` (kn-dev spec p4/11): `Extension` (`before_save`, `before_delete`, `validate`, each with a default: allow, no problems), `export!`, `Write` (`before`/`after`/`settings` as `serde_json::Value`), `Problem`, `SaveVerdict`, `DeleteVerdict`, `records::get`/`find` and `ReadError`, `log`; wit-bindgen's output in `bindings` (the WIT is vendored in `wit/` at `wit/KN_PROTOCOL_COMMIT`, `scripts/vendor-wit.sh`). Its own version (`0.1.0`), not the workspace's (→ Guest crates). The conformance stubs `stub/` (`kn-extension-stub.wasm`) and `stub-net/` (`kn-extension-net.wasm`, imports `wasi:sockets`) are members too, built for `wasm32-wasip2` with the profile `wasm-guest` | kn-dev p4/11 |
| `crates/kn-js-engine` | kn's JavaScript engine, a workspace of its own: the guest (`wasm32-wasip1`, javy's QuickJS) that implements `kn:extension/js-engine@1.0.0` (`engine`: the runtime and its globals; `binding`: the `write` object and the verdict forms; `compile`: bytecode and the export list, read without running the bundle), and `host/` (`kn-js-engine-host`: the build tool, wizer then the preview1 reactor adapter, and a wasmtime test sandbox; `host/tests/` run the built engine and stubs). `BUILD.md` pins every build input, `kn-js-engine.wasm.sha256` is the committed digest. A security path (CODEOWNERS): kn-core vendors and runs the built component | kn-dev p4/11 |
| `crates/kn-module` | the module SDK (kn-dev spec p4/10; author's guide `crates/kn-module/README.md`): `ModuleConfig` (`from_env`: every `KN_MODULE_*` variable, an unknown one refused, C4), `Module::builder(config, VersionFiles)` with one `impl Builder` block per kind (`on_lifecycle`, `action`/`async_action` (`AsyncAnswer::accept`, `TaskHandle`), `job`, `subscription`, `port_op`, `route`/`sse`/`ws`, `health`; stores `install_store` (`FileInstallStore`), `tenant_check` (native), `answer_cache`, `replay_guard`) and `build()` → `Module` (`router`, `probe_router`, `serve`), refusing every handler/manifest mismatch (C5); the call pipeline (`router.rs`, C9: version files unsigned, `404`, body caps `413`, kn-jose `CallVerifier` `401`/`503`, M13 through the install store, `idempotency::once`, the handler, `answer::capped`, one access log line); `Call<B>` (claims, `settings_as`, `deadline`, `platform()`: `PlatformClient`, the call's tenant and token, C24); `pack` (`VersionFiles`, `Packed`, `check_manifest`/`Source`; `kn-module-pack`; `package/**`, `ui/**`, `wasm/**`; bytes equal kn-protocol's `module-packages.mjs`, C6); `protocol` (typify types of the vendored contracts in `protocol/`, `scripts/vendor-module-protocol.sh`: inbound lenient, outbound strict, C3); feature `testing` (`TestPlatform`, `SignedCall`, `Fault`: the kit's own signer and recording API, C26). A security path (CODEOWNERS) | kn-dev p4/10 |
| `crates/kn-conformance` | the conformance kit (kn-dev spec p4/10 C27–C31): `kn-conformance run` (plays the platform at `--listen` for `--issuer`, signs every call with an ephemeral key, runs the C30 checks in order, `--report` per kn-protocol `conformance-report.v1`, exit `0`/`1`/`2`; `--native <id>`; `--fixtures` `kn-conformance.json`, `conformance-fixtures.v1`) and `kn-conformance version <dir\|url>`; image `ghcr.io/kelta-io/kn-conformance` (`Images` workflow, on a `v*` tag); kn-dev's `module-conformance.yml` runs it. README lists the checks | kn-dev p4/10 |
| `crates/kn-module-stub` | the stub module (kn-dev spec p4/10 C33, C34; not published): every capability once, each handler recording its call through the platform API; two versions (`version/`, and the wasm-only `version-wasm/` at `/wasm/kn-module.json` with no `baseUrl`, where p4/11's component goes under `wasm/`); `kn-conformance.json`; image `ghcr.io/kelta-io/kn-module-stub` (`Images` workflow). The gate's module cases and the kit's own test run against it | kn-dev p4/10 |
| `crates/kn-revocation` | revocation markers in `KN_REVOCATIONS` (`Marker`, `jwt_key`, `pat_key`); the writer (`enqueue_access_revoked` on the revoker's own outbox in the revoking `TenantTx`, `access_revoked_message`, `marker_ttl`: max(1, ceil(exp + 120 s − db now)) s, capped at `max_age`; `enqueue_pat_revoked` / `pat_revoked_message` for `pat.<sha256>` with the PAT's `expiresAt`, spec p2/01; `sha256_hex`); the edge's `RevocationView` (`replay`, then `Follower::run`; entries end at `expiresAtMs` on the edge's clock; `staleness`). A security path (CODEOWNERS) | p1/09b, p1/10 |
| `crates/kn-settings` | `Settings` (registry, tenant snapshot cache, `apply` config handler, `load`), `View` (`get`, `effective`, `chain`, `tier`), `Registry`, `Definition` (`guard`: a PAT may not write the setting, spec p2/31 R49; `local`: the values stay in their environment, in no tree, export or plan, kn-dev spec p3/15 C2), `TenantSnapshot`, the layers wire types, `LayerSource`, `HttpLayers` (client of core's `/internal/settings/layers`), `testing` (`StaticLayers`) | p1/04 |

## Idioms

- **No new environment variables.** A value a binary needs before the settings service is
  reachable goes into `kn-config` `SCHEMA` plus its parser, its tests and the snapshot, and the
  spec that wants it says why. Everything else is a setting. A value only one service reads
  (kn-identity's issuer and keys) stays in that service: its crate exports a
  `kn_config::ServiceVars` declaration, tests it with `kn_config::check_declared`, and `main()`
  passes the declarations of the services it runs to `Bootstrap::from_env_with`,
  `DatabaseBootstrap::from_env_with`, `kn_service::read_bootstrap_with` and
  `kn_db::migrate::main_with_declared`. kn-config keeps no list of them; an undeclared `KN_*`
  variable is still refused as a typo.
- **Secrets are `Secret<T>`** (no `Serialize`, redacted `Debug`). A URL that can carry a
  password is a `RedactedUrl`. Config errors name the variable and never print the value.
- **Explicit wiring.** A service crate exports one function that returns its `Service`. Nothing
  registers itself: no `inventory`, `linkme`, `ctor`, `#[distributed_slice]`, no Cargo feature
  that changes wiring. `deny.toml` bans the crates; CI greps for the attributes.
- **API routes are JSON:API routes** (spec p2/40). Every route under `/api` (and each other
  JSON:API path, kn-identity's) is added with `Routes::get_api/post_api/patch_api/delete_api`
  and a `const` `kn_jsonapi::Policy`; the route's `Negotiate` layer answers `406`, `415` and
  `400` before the handler, which takes `kn_jsonapi::QueryParams`. A service's route-table test
  calls `check_api_routes_have_a_policy`. Answers go through `kn_jsonapi::Rendered`.
- **Routes through `Routes`.** Add routes with `Routes::get/post/put/patch/delete/options` so the table
  can be snapshot-tested; no catch-all under `/api` (`check_no_wildcard_under_api`). An
  unmatched path is the first service's `Service::fallback`, a wrong method its routes'
  `method_not_allowed_fallback` (call it after the last route). Every service route and the
  fallback run inside the request-id layer: take `RequestId` as an extractor, never read the
  header (spec p1/08 C4).
- **Body limits are live** (spec p1/10 X13). axum's fixed `DefaultBodyLimit` (2 MiB) is off on
  every service route; never set it on a route. The process bounds every body at the first
  service's `Service::body_limit` (a `Live<u64>`, or `BodyLimit::per_request` when the limit
  depends on the request; default `body_limit::MAX_BODY_BYTES`, 10 MiB): a `Content-Length` over
  it is refused before the route runs, a streamed body as soon as it passes it. The answer is
  the first service's `Service::payload_too_large` handler (core's `PAYLOAD_TOO_LARGE`
  envelope; it takes `PayloadTooLarge` for the limit), else a bare `413`.
- **Collation `C`** (spec p1/08 X10). `migrate`'s role-contract check and `serve`'s schema check
  refuse a database whose collation or ctype is not `C`; `TestDatabase::provision` refuses a
  test cluster that is not (kn-dev `scripts/test-db.sh up` makes one).
- **Knobs are settings, read live.** A library that takes a runtime knob takes it as
  `impl Into<kn_config::Live<T>>` and reads it at each use (`RelaySettings`,
  `BroadcastSettings`, `Timings`, `TxTimeouts`); a fixed value converts with `.into()`. Only
  the service's `main()` builds a `Live` from `kn_settings::Settings`, so no library depends on
  kn-settings. `kn_service::timings` keeps the seeded defaults.
- **Settings (kn-settings).** Bind `Settings::apply` to every name in `CONFIG_NAMES` on the
  config dispatcher, subscribe (with `with_backstop`), then `load()` in a startup task. Read
  platform knobs with `settings.platform()`, a tenant's with `settings.tenant(id).await` (or
  the memory-only `cached_tenant`). Only `apply` and the read-through tenant load change the
  caches (agent guide rule 3; `tests/ui/fail/request_code_cannot_mutate.rs`). kn-edge and
  kn-identity load with `HttpLayers` (bootstrap `KN_CORE_URL` and `KN_INTERNAL_TOKEN`, their
  own prefixes) and resolve with the same code as core. A warm lookup stays under 2 µs p99
  (`bench::resolve_warm`, gated in release builds).
  A caller's context (spec p2/23): `View::with_profile` reads that profile's values from the
  tenant snapshot; `View::with_user` takes the values the caller read in its transaction, and
  nothing caches them. The layers wire stays scope `tenant`: `to_layer` leaves profile values out.
- **Internal calls** carry `Authorization: Bearer <KN_INTERNAL_TOKEN>`; an `/internal/**`
  handler calls `kn_service::is_internal_caller` first.
- **The caller comes only from `Kn-Assertion`** (spec p1/06 C22). A service builds one
  `kn_service::assertion::Verifier` in `main()` from
  `AssertionKeys::from_pems(&bootstrap.assertion_public_keys)` and its own name as the audience,
  and calls `verify(headers, method, original_uri)` on every edge-forwarded route (health and
  `/internal/**` excepted). Never read `X-User-*`, `X-Tenant-*` or any other identity header;
  no assertion means 401, never "internal". `htu` is compared with the path and query exactly,
  so pass axum's `OriginalUri` under a nested router. Tests sign with
  `assertion::testing::TestSigner` (dev-dependency feature `testing`) and list its
  `public_key_pem()` in `KN_ASSERTION_PUBLIC_KEYS` or pass its `keys()`.
- **Assertion key rotation**, in this order: list the new public key in every service's
  `KN_ASSERTION_PUBLIC_KEYS` and roll them out; switch the edge's signing key; remove the old
  public key. The `kid` is the RFC 7638 thumbprint, so nothing else is configured.
- **tokio has no cap.** kn-edge's Pingora fork carries the tokio 1.54 fix (spec p1/10 → Pingora
  M1); libraries keep `tokio = "1.48"`.
- **Buckets are declared like streams.** A KV bucket is a `kn_nats::buckets::KvDecl` const with its
  values fixed in code; `kn-core migrate` provisions `CORE_BUCKETS`, `serve` only checks them.
- **Route rules live in `kn-routes`.** A new route rule goes into `validate` with a case in
  `tests/it.rs`; `kn migrate` and the edge then refuse the same tables. Copy kn-protocol's
  `cedar/edge-route.cedarschema` and the package `routes.json` fixtures when they change.
  A module's routes are checked by `kn_routes::module` (kn-dev spec p4/06): its vectors are
  kn-protocol's `schemas/module/examples/module-routes/`, copied whole to
  `crates/kn-routes/tests/module-routes/` (each invalid file has exactly the problem
  `expectations.json` names; each valid file compiles to the routes it lists). Copy them again
  when they change. A module declares nothing the platform derives: a new derived field goes
  into `compile` and `check_set`'s shape check together.
- **Every statement in a `TenantTx` or `PlatformTx`.** `Db` never hands out its pool; the only
  `Executor`s are `TenantConn`/`PlatformConn` from `tx.conn()`. The trybuild fixtures in
  `crates/kn-db/tests/ui` pin that; add one when a new type must not cross. Regenerate the
  `.stderr` files with `TRYBUILD=overwrite` after a toolchain bump, and read the diff.
- **Tenant SQL stays in kn-db.** `AssertSqlSafe`, `set_config`, `app.current_tenant_id` and
  `SET ROLE` appear only under `crates/kn-db` (CI's sql guard, `sql-guard-allow: crates/kn-db`).
  Interpolate only validated values (`TenantId`, `SchemaName`, numbers, constants).
- **DDL only through `TenantTx::ddl`** (spec p1/07 Q4). The session is the one scoped
  elevation: `SET LOCAL ROLE kn_platform` for the session, the tenant's advisory lock, only the
  transaction's own data schema, only the closed `DdlOp` set rendered here (`ddl::render`). No
  DML and no free SQL in a session; `finish()` gives the app role back, and a session dropped
  unfinished poisons the transaction (every statement and the commit fail). A new op is a new
  `DdlOp` variant with a `render` case, a `ddl::tests` case and an integration test.
  The ops: `CreateSchema`, `CreateTable`, `AddSystemColumn`, `AddKey`, `AddColumn` (a
  `ColumnType`: the Phase 1 types, native `TextArray` (`text[]`, p2/15) and `Numeric { precision, scale }`, `numeric(p,s)` with precision
  1–38 and scale 0–precision, spec p2/05), `DropColumn`, `AddReference`, `CreateIndex`/`DropIndex`
  (`ix_<t>_<c>`, `uq_<t>_<c>`), `CreateUniqueKey`/`DropUniqueKey` (1–31 field or audit columns,
  index `uc_<t>_<h>` on `(tenant_id, <columns>)`, spec p2/05 D6), `DropTable`, `EnableRls`,
  `CreatePolicy`, `LockTableShare` (spec p2/27: `LOCK TABLE … IN SHARE MODE`, held to the transaction's end). Object names come from `ddl::names` (`names::unique_key(table, columns)` for a
  `uc_` index): callers compute a name from the definition to find an object or map a `23505`,
  never parse one.
  The template's keys (`TableKey::ALL`) are `pk_<t>`, `tk_<t>` and `ck_<t>_tenant`, a constant
  `CHECK (tenant_id = '<tenant id>'::uuid)` rendered from the session's own tenant
  (`ddl::render(&TenantScope, …)`); a user table has **no foreign key to `public.tenant`** (spec
  p2/12: that key made every `DROP` wait for every tenant's writes). A catalog's check
  expression (`CatalogConstraint::expression`) compares with `ddl::tenant_check_expression`.
- **One message per `begin_*`.** Both `BEGIN` messages are in the README and pinned by
  `begin_is_one_message`; every setting in them is transaction-local (`set_config(…, true)`,
  `SET LOCAL`). Never add a session-level `SET`.
- **Schema conventions** (spec 02 → Schema conventions) are checked by
  `kn_db::testing::check_catalog` over a list of schemas (`public`, and a tenant's data schema
  for user tables, named `<schema>.<table>`); a new rule goes there with a case in
  `check_catalog_names_every_violation`. Convention 2 includes `UNIQUE (tenant_id, id)` on every
  tenant table keyed by `id` (spec p1/07 Q8). A `public` tenant table has its foreign key
  `tenant_id → tenant (id) ON DELETE RESTRICT`, as does one in a module's own schema
  (`identity`); a data schema's table (a schema named `t_<tenant id hex>`) has none, and one `CHECK` equal to `ddl::tenant_check_expression` of that schema's tenant (spec
  p2/12). kn-db holds no table list: a deliberate exception is an
  `Exception` (table, convention, reason) that the owning repo passes in.
- **Timeouts come from `TxTimeouts`**, asked at every `BEGIN`; never fix them at connect.
- **Steps open their own transactions.** A `migrate::Step` gets `&Db`: `PlatformTx`s, or one
  `TenantTx` per tenant for per-tenant work under RLS (spec p1/02 §9, Q9). Keep it rerunnable;
  its stdout report lines carry `"step"`.
- **Publish an event only through the outbox.** Enqueue it in the write's own transaction
  (`outbox.enqueue(&mut tenant_tx, msg)`, or `enqueue_platform` with an explicit `EventScope`)
  and commit with `outbox.commit(tx, pending)`; the `OutboxReceipt` it returns is the only proof
  of a committed event (`local_echo` takes one). Never publish to a stream subject with the NATS
  client: the relay is the only publisher. The message id is the envelope's `eventId`.
- **Add a stream** by declaring a `StreamDecl` constant (subjects, the tenancy of each pattern,
  max age, duplicate window ≥ 2 min) in the crate that owns it and adding it to that service's
  `migrate` step list; `migrate` provisions it and `serve` checks it. Nothing creates streams at
  `serve` time.
- **Consumers.** Broadcast (every process, no acks, `Reloaded` after a recreate) for caches and
  registries; the work consumer (durable, one process per message) comes with its first user
  (spec 05 Q11). Every consumer runs `check_tenant` before its handler.
- **Queue SQL is static.** kn-outbox's SQL never binds a tenant itself: the tenant comes from the
  `TenantTx`, and the relay works in one labelled `PlatformTx` (`outbox-relay`). Its DDL with
  policies lives in `.sql` files (`include_str!`), out of the SQL guard's reach in `.rs` files.
  A module that keeps its own outbox (kn-identity's revocation markers, spec p1/09b X3) names
  its schema with `QueueSchema::named`: each schema's statements are rendered once from a
  validated `SchemaName` and kept as `&'static str` for the process, so no `AssertSqlSafe` is
  needed and nothing else is interpolated. Its migration writes the same DDL into its schema;
  `testing::check_queue_tables_in` and `catalog_exceptions_in` check it. kn-jobs follows the
  same rule: `sql/jobs.sql`, statements rendered once per schema, every `TenantTx` statement
  names its tenant (`tenant_id = $2`); only the claim and the move to `job_queue_dead` run in a
  labelled `PlatformTx` (`job-claim`, `job-dead`).
- **`testing` is a dev-dependency feature.** `predicate_only_tx` opens a tenant transaction with
  RLS off, and `TestSigner` signs assertions any verifier listing its key accepts; nothing
  outside tests may enable it.

## Pitfalls

- **Publishing outside the outbox.** A direct `jetstream.publish` after commit loses the event on
  a crash, a full buffer or a failed async publish (today's Kelta). Enqueue and commit instead.
- **A core subscription on a stream subject.** It receives re-published duplicates and misses
  everything while disconnected (spike h). Consume a stream with `Broadcast` (or the work
  consumer), never `client.subscribe` on its subjects; tests may use one as a reader only.

## Tests

`/verify` runs everything. kn-db's integration tests (`crates/kn-db/src/tests.rs`) need
Postgres and PgBouncer: `eval "$(~/GitHub/kn-dev/scripts/test-db.sh up)"` first. Each test gets
its own `#[sqlx::test(migrations = false)]` database, provisioned by
`kn_db::testing::TestDatabase`. Unit tests sit next to the code (`#[cfg(test)] mod tests`);
`kn_service::testing::TestProcess` runs a `Process` on a loopback port with a signal channel.
Time-based tests use `#[tokio::test(start_paused = true)]` where no socket is involved.
The spec 01 test map names each test; keep the names when moving code.

kn-outbox's integration tests (`crates/kn-outbox/tests/it.rs`) use `TestOutbox` and a publisher
double, or a real NATS server; kn-nats' tests start `NatsServer` (Docker, `nats-server -js`,
published on the network gateway like the CI databases). kn-outbox's dev-dependency on kn-nats
is a cycle Cargo allows. `tests/crash.rs` is the crash suite (spec p1/05 C1–C3): `#[ignore]`, so
pull requests skip it. `.github/workflows/nightly.yml` runs it every night at 03:37 UTC and on
demand (`gh workflow run nightly.yml`): the org template with `run-ignored: only` runs every
ignored test of the workspace, and `.config/nextest.toml` runs each crash scenario alone. Locally,
after `test-db.sh up`: `cargo nextest run -p kn-outbox --test crash --run-ignored only`. Its child
processes are the test binary itself (`KN_OUTBOX_CRASH_ROLE`). A new `#[ignore]`d test runs in
the nightly job too. The queue tables' shape is the insta snapshot
`it__queue_tables.snap`, which `testing::check_queue_tables` also reads: a DDL change updates
the snapshot (review it) and kn-core's migration together.

kn-jobs' integration tests (`crates/kn-jobs/tests/it.rs`, test-db only) use `TestQueue`; the
spec p3/01 test map names them `claim::…`, `lease::…`, `retry::…`, `timeout::…` and
`fairness::…`. Its tables' shape is `it__schema__queue_tables.snap`, read the same way by
`kn_jobs::testing::check_queue_tables`.

Timing tests (`lag_p99_at_1k_per_second`) run alone: `.config/nextest.toml` gives them every
test thread. A new timing test joins that filter.

## Fast test fixtures

Two per-test costs dominate a consumer's suite: migrating a fresh database, and a NATS
container. Both have an opt-in shared form; `provision` and `NatsServer::start` are unchanged.

**A migrated template database** (`kn_db::testing::TestDatabase::provision_from_template`). The
first test on a Postgres server runs the `build` closure once, under a server-wide advisory
lock (on the `DATABASE_URL` database), on a template named from the fingerprint; every test
then gets its `sqlx::test` database as `CREATE DATABASE … TEMPLATE …`, a file copy. A build that
panics leaves no template. The fingerprint must change when the build's result would: use
`migrations_fingerprint(&sets, env!("CARGO_PKG_VERSION"))`; `TestDatabase::drop_templates`
clears stale ones. Copies of one template share its app role (migrations grant default
privileges to `session_user` by name), so a test must not alter that role. In kn-core:

```rust
pub(crate) async fn migrated(pool: PgPoolOptions, connect: PgConnectOptions) -> TestDatabase {
    let sets = [crate::schema::migrations()];
    let fingerprint = kn_db::testing::migrations_fingerprint(&sets, env!("CARGO_PKG_VERSION"));
    TestDatabase::provision_from_template(pool, connect, &fingerprint, async |tdb| migrate(tdb).await).await
}
```

**A shared NATS server** (`kn_nats::testing::SharedNats::acquire().await`). One container per
host and image (named from the hostname, labelled, on the fixture bridge), 128 JetStream
accounts `s0`…`s127`. A test leases an account (a file lock in the temp directory, so it holds
across nextest's process-per-test) and the account is emptied at the lease: core's streams and
buckets keep their real names and nothing leaks between tests. `url()`/`config()` carry the
account's user and password in the URL; `Nats::connect` authenticates with a URL's userinfo
when there is no creds file. No `stop`/`kill`/`restart`: a test of an outage keeps
`NatsServer::start()`. `monitor_get` answers for the whole server. Raise the nextest
`docker-fixtures` group's `max-threads` only for tests that still start their own containers.

## Releases

The Phase 2 release hold ended 2026-11-06 (Craig). After a merge to `main`, tag it (`vX.Y.Z`,
the workspace version) and create the GitHub release; consumers pin that tag. Pin an exact
commit only for something unreleased. CI runs `cargo semver-checks`
against the latest tag, so a breaking change needs a major (or, before 1.0, minor) bump.

**The wasm guests are release assets** (kn-dev spec p4/11): after the tag, build them from the
tagged commit and attach them, so kn-core vendors the engine and the stubs from the release:

```bash
git checkout vX.Y.Z && scripts/build-wasm-guests.sh all
diff target/wasm-guests/kn-js-engine.wasm.sha256 crates/kn-js-engine/kn-js-engine.wasm.sha256
gh release upload vX.Y.Z target/wasm-guests/*.wasm target/wasm-guests/*.wasm.sha256
```

The engine's digest is the committed one, and the stubs' digests move only when `kn-extension`,
a stub, the root lock file's entries for them or the toolchain do.

NATS connection readiness: `Nats::wait_connected` checks the client's actual state on events
and a bounded timer, within the caller's original deadline. In async-nats 0.51 the Connected
callback can precede the state update; an event-only waiter can lose that transition. Paused
clock tests cover that ordering, an unreachable connection's deadline and a closed channel.


NATS test endpoints use IANA dynamic/private host ports (49152–65535), outside Kubernetes'
default NodePort range. Readiness requires JetStream health and a real client-port INFO
greeting whose server ID matches the monitor's /varz. Monitor health alone cannot prove
that node gateway traffic reaches the client endpoint. The existing 30 s readiness and
caller connection deadlines remain unchanged; container restart keeps its chosen ports.


## Phase 2 API-prefix contract

`kn_routes::ApiPrefixes::contract()` parses the vendored kn-protocol ownership list once.
Map values are package owner names, including future services not represented by the current
`Service` enum. Both edge and migrate must validate against this same list; Core's reserved
collection names use its keys. Refresh with `scripts/vendor-api-prefixes.sh <checkout> <ref>`;
the YAML copy remains byte-identical to the contract. Parsing rejects malformed version,
fields, names, duplicate/unsorted segments and empty descriptions.

The source workspace version is 0.16.0 because the public map's value type changed from
`Service` to `String`. Consumers pin one tag or exact commit for all shared SDK crates.

`HttpLayers::set_timeout(Live<Duration>)` reads the timeout on every request. Build the live
value from `Settings::live_platform()` when configuring the source itself: that view holds a
weak settings reference, so there is no settings/source ownership cycle. Before load and after
drop, it reads the compiled fallback. Deadline-aware shutdown uses
`ShutdownStep::with_deadline`: each step gets the process's one absolute deadline, including
time already spent draining intake and previous steps. Old `ShutdownStep::new` callers keep
their existing behavior.

## P2/14 authenticated tenant policy bindings

`kn-routes` mirrors kn-protocol PR #56's strict route schema. User `tenant`/`profile`
attributes are optional for platform compatibility; tenant policy sets explicitly require
both, bind the expected tenant identity and compare the profile tenant. Profile permissions
come from the current usable tenant snapshot, never the cached principal permission names.
The edge applies platform and tenant sets together and supplies current grants to both.
This schema delivery does not enable the tenant runtime compiler or claim acceptance success.

P2/14's `ConfigSubscription::with_invalidation` / `Broadcast::with_invalidation` hooks close
security admission synchronously on an observed NATS disconnect, consumer gap/stream failure,
or failed handler before retry/reload. The callback only invalidates; authoritative lifecycle
handlers alone restore state. Nats weakly holds callbacks, so dropping the owning follower
removes its hook. Callbacks must remain short and never perform remote I/O.

Source version 0.18.0 adds the closed `ColumnType::TextArray` variant for p2/15. This
extends an exhaustively matchable enum; Consumers pin one SDK tag or exact source for all
crates.

## P2/17 prepared security transactions

`kn-db::Db::connect_with_security_preparation` returns the ordinary Db and a dedicated
`SecurityPreparationAuthority` over that same pool. Only bootstrap wiring and Core's private
semantic write coordinator receive the authority/preparing owner; ordinary hooks/modules do
not. Preparation is fresh READ COMMITTED, locks its declared sorted metadata footprint before
Core's fixed SELECT read phase and consumes into one immutable target TenantTx. SDK verifies
role/scope/guard mechanics; Core's completed owner proves its business checks ran. Never
convert arbitrary PlatformTx, expose a generic completion boolean or promote Actor::User.
The narrowed transaction preserves TxId/backend/locks/deadline and permanently refuses DDL
(`narrow_for_apply`, below, is the one exception).
Metadata guards use reserved two-int class `0x6b6e736d`; shared→exclusive upgrades, late ordering,
foreign tenant proofs and collision upgrades fail closed. Deadlines include every executor
await; canceled/incomplete operations stay poisoned and cannot commit. Tests exercise actual
PostgreSQL/PgBouncer pool1, RLS, cached statements, role reset, cancellation and clean borrowers.
This is not a SQL sandbox against malicious trusted service code. P2/20 uses the distinct
read-only snapshot owner below; never substitute this writable RC preparation for it.


NATS fixtures share one owned, labelled bridge per Docker daemon rather than allocating a
subnet for every test process. Each server still owns its container, JetStream storage,
random private host ports and verified client/monitor server identity. Drop removes only that
container; the bounded shared bridge stays for concurrent or later users. Creation races
reinspect and validate ownership/driver/gateway, never delete or alter a foreign same-name
network. Real fixture tests cover concurrent starts, independent streams, restart, drop and
replacement without disrupting a sibling. Readiness and connection deadlines are unchanged.

Docker-backed NATS/outbox integration fixtures share nextest's two-slot docker-fixtures group
so container/JetStream startup is bounded without changing request/readiness deadlines or
skipping tests. The CPU-only suite and existing fully isolated timing/crash policies remain.

`Db::begin_platform_read(label)` installs labelled READ COMMITTED READ ONLY in BEGIN before
setup SELECTs, on the existing pool/live timeout provider. Use it for P2/17 admission, subject,
policy and receipt observations. `begin_platform` retains its existing writable behavior. This
administrative observation helper grants no new privilege and is neither20's proposed RO-RR
snapshot nor29's purpose-scoped UI preparation.

## P2/31 apply transaction

`SecurityPreparationAuthority::begin_apply(target, lock_budget, deadline)` is READ COMMITTED READ
WRITE and locks in the universal order: catalog guard `SHARE`, tenant guard `ACCESS EXCLUSIVE`, UI
input shared, the target's metadata exclusive. `preparing.conn()` then takes Core's administrator
lock. `lock_budget` caps each lock wait apart from the deadline; a lock not granted in time is
`DbError::LockTimeout` (`503 SCHEMA_BUSY`). A statement limit below the budget is raised for those
waits (`lock_statement_limit`), so a busy lock never surfaces as `StatementTimeout`.
`ExportSnapshotAuthority::begin_budgeted` gives a plan the same budget.

`narrow_for_apply` is `narrow` that keeps `TenantTx::ddl`, accepted only for this program, and
plain `narrow` refuses this program: a closed purpose, no new role. `ExportGuardMode::Share` is for
the catalog guard only: a tenant guard refuses it, and it fences no export, so it neither proves
a catalog write (`has_export_catalog_guard` is false) nor admits a new tenant.

A `DdlSession` on a transaction with a deadline runs every statement inside it, caps
`lock_timeout` by what it leaves, and `finish` restores the `lock_timeout` it found; without a
deadline nothing changes. `lock_public_targets(timeout)` takes the one platform lock
(`PUBLIC_DDL_LOCK_CLASS`, "kndp") before DDL on a shared `public` target and keeps `timeout` for
later `apply` calls until `finish`. kn-db cannot know a target, so the caller decides.

## P2/20 snapshot prerequisite

The dedicated `ExportSnapshotAuthority` is obtained only by explicit same-pool bootstrap
splitting of `SecurityPreparationAuthority`; keep it inside Core's private export owner.
Unlike ordinary paging RO-RR, it takes fixed catalog and target utility SHARE locks before
ANY SELECT (including setup). Narrowing preserves the exact target/backend/TxId and RR/RO,
restores verified application role and makes no-DDL permanent. Core must prove current
subject/field authority, bundle, owned guard identities, package/schema coherence and bounds.
Writer `export_write_guard(s)` / `begin_with_export_guards` predeclare strongest modes before
metadata; destructive lifecycle never upgrades late. `TenantTx::export_write_guard_within(mode,
timeout)` bounds the tenant guard's wait like `lock_row_within` bounds a row's: `LockTimeout`
after `timeout` (capped by the deadline), the found `lock_timeout` restored once granted (kn-dev
spec p4/03 C23: a module's enable and disable). Core/Identity writer migration and all
native/deployed P2/20 proofs are separate prerequisites; this is not a complete export feature.

## P4/06 module routes

Source version 0.30.0 (kn-dev spec p4/06): `kn_routes::Handler` gains `ModuleRoutes` and
`kn_jose::call::CallClaims`/`CallSubject` gain `route`, so exhaustive matches and struct literals
in consumers change with the pin. The derived routes of a module's `module-routes.json` always
target `kn-core`: core makes the signed module call through `kn-egress`, whose streaming send and
upgrade carry SSE and WebSocket routes, and the edge never resolves or connects to a module.
kn-service's assertion verifier is unchanged: it already accepts `cexp`/`cjti` whenever `amr` is
`oidc`, which the edge now also signs on `sse` routes.

## P4/05 module events

Source version 0.31.0 (kn-dev spec p4/05 C9, C10, C13, C18): `kn_nats::work` gains
`OwnedSubscription` and `Work::owned` (a consumer group named at run time: one durable per module
install), `WorkSettings::max_ack_pending` (the broker's in-flight cap, shared by every process of
the group), `WorkFailure::Retry { error, after }` (a handler-chosen redelivery delay) and
`Backoff` (a delay list: `delay(n)` after failed attempt `n`, `max_deliver()` = length + 1), and
the free functions `work::delete` (a durable) and `work::durables` (a stream's durables by name
prefix). `DeadLetter::consumer` is a `String`, so a consumer binding it in SQL takes `&letter.consumer`.
`kn_nats::streams` gains `KN_MODULE_DELIVERIES`, its WorkQueue declaration `streams::deliveries`
(`config`, `provision`, `check`) and `purge_subject`. `kn-audit` vendors kn-protocol's catalog
with `tenant-module.dead-letter-replayed` and `.dead-letter-discarded` (66 audit entries). New
fields and a new enum variant change public types, so the workspace version is 0.31.0.

## P4/07 ports and native modules

Source version 0.32.0 (kn-dev spec p4/07 C7, C9, C15, C18): `kn_jose::call::CallClaims`'s
`tenant_id` and `tenant_slug` become `Option<String>` and it gains `scope`, so a consumer reading
or building the claims changes with the pin (`CallSubject` is unchanged: `CallClaims::bind` still
fills both tenant claims). A native module's base is `kn-native://<module id>`
(`call::native_base`), never an `https` URL, so the two kinds of assertion never cross (M6);
`CallVerifier::new` takes it as the audience, and `verify::Check` gains `M13` (the claims' part,
after M14). `kn_jose::system_call` is new: kn-identity builds a `Kn-System-Call` with its ring's
RSA key, and core verifies it before it parses the body. The vendored `module-call-vectors.json`
and `system-call-vectors.json` are kn-protocol 9083502's. A changed field type and a new enum
variant change public types, so the workspace version is 0.32.0.

## Guest crates (kn-dev spec p4/11)

`crates/kn-extension`, its stubs and `crates/kn-js-engine` are **guests of kn-core's wasm
sandbox**: they compile to WebAssembly and run inside it, never in a host process. Source
version 0.34.0 adds them; no other crate changes.

- **Layout.** `kn-extension` and its two stubs are members of the root workspace, so `/verify`
  builds, lints and tests them for the build machine. There, wit-bindgen's imports are stubs (a
  host function panics) and `export!` only checks the type, so an extension's own logic is
  unit-tested without a host. The stubs are built as guests with the root profile `wasm-guest`
  (`panic = "abort"`, LTO, one codegen unit). They are members, not workspaces of their own,
  because cargo hashes the absolute path of a path dependency outside the workspace into every
  symbol: the stub's digest would differ per checkout. The engine **is** a workspace of its own
  (`Cargo.toml` → `exclude`), with its own `Cargo.lock` and release profile: it depends on no
  crate of this repo, and its `host/` links wasmtime.
- **The lint rule.** The workspace's `unsafe_code = "forbid"` binds every host crate. A guest
  cannot keep it: wit-bindgen's output is `unsafe` (the canonical ABI's raw pointers and exported
  `extern "C"` functions). So a guest crate sets its own `[lints]` with `unsafe_code = "deny"` and
  allows it only where it must, each with a reason: on the generated `bindings` module, on the
  `export!` call (its expansion is the world's exported functions), and in the engine on the
  pre-initialization export and on QuickJS's bytecode load. Everything else of the workspace's
  lint list is repeated as it is. The sandbox contains a guest's memory safety: a guest can
  corrupt only its own instance, which lives for one call.
- **`kn-extension` and the stubs have their own versions** (`0.1.0`, `0.0.0`), not the
  workspace's. A component's digest covers the version of every crate in it (it is part of the
  symbol names), so a guest SDK that moved with every release would move every module's digest
  with it. Bump `kn-extension` (semver) only when the crate changes.
- **Build and test.** `scripts/build-wasm-guests.sh [stubs|engine|all]` builds into
  `target/wasm-guests/`, reproducibly: the pinned toolchain, `--locked`, remapped paths, wasi-sdk
  by digest. `scripts/build-wasm-guests.sh clippy` lints the guest workspaces, and
  `cargo test --release --locked --manifest-path crates/kn-js-engine/Cargo.toml -p kn-js-engine-host`
  runs the built engine and stubs in wasmtime (`KN_WASM_GUESTS` names another directory). The
  root `/verify` does not run these (its skill lists them); `.github/workflows/wasm-guests.yml`
  does, on every PR that touches a guest, a root manifest or lock file, the toolchain or
  `deny.toml`: two builds in two directories with one digest, the engine's equal to the committed
  one, then clippy, the tests, and `cargo deny` on the engine's workspace.
- **The engine's digest is committed** (`crates/kn-js-engine/kn-js-engine.wasm.sha256`). A change
  that moves it (the engine's source, its lock file, the toolchain, wasi-sdk, the WIT) commits the
  new one in the same PR, or CI fails. `crates/kn-js-engine/BUILD.md` lists the inputs and what
  the platform sees when a bundle runs out of fuel, stack or memory.
- **The stubs' behaviors are a contract** with kn-dev's black-box cases and kn-core's tests
  (`crates/kn-extension/README.md` → The conformance stubs). Change one only with the spec.

## Module SDK (kn-dev spec p4/10)

Source version 0.35.0 adds `crates/kn-module`, `crates/kn-conformance` and `crates/kn-module-stub`;
no other crate's public API changes (0.33.0's async, bounded kn-jose replay guard is what
`kn-module` verifies with).

- **Contracts.** `crates/kn-module/protocol/` and `crates/kn-conformance/protocol/` are vendored
  from kn-protocol (`SOURCE` names the commit; `scripts/vendor-module-protocol.sh`). The typify
  types in `kn-module/src/protocol/generated.rs` are checked in; a test regenerates and compares.
- **Images.** `.github/workflows/images.yml` calls kn-dev's `rust-ci.yml` twice with `image: true`
  and `image-context: ../..` (each Dockerfile builds from the workspace root): on a `v*` tag it
  pushes `ghcr.io/kelta-io/kn-conformance` and `ghcr.io/kelta-io/kn-module-stub` as `:<version>`
  and `:<commit>`. Locally: `docker build -f crates/kn-conformance/Dockerfile .`.
- **The kit's own test.** `kn_conformance::tests::stub_passes_every_check` runs every check
  against the stub in process; `each_check_fails_against_a_module_that_breaks_it` breaks one
  property per case. A change to the stub, a check or the protocol runs both.

## P4/14 isolated module UI

Source version 0.36.0 (kn-dev spec p4/14 C3): `kn_routes::Base` gains `IsolatedUi`
(`"isolated-ui"`), so an exhaustive match on `Base` in a consumer changes with the pin. `validate`
holds a route of that base to core's `core.ui.isolated` shape: owner `core`, `tenant: true`,
`methods` listed and only `GET`/`HEAD`, target `kn-core`, auth `public`, `forwardCredentials`
false, cors `upstream` (core sets `Access-Control-Allow-Origin` itself, spec C6), kind `http`,
`responseHeaders` `isolated-ui`. `module::compile` always derives `root` routes and
`check_set`/`check_document` refuse any other base, so no module route reaches the isolated host
(`kn_routes::tests::isolated_ui_base_validates`,
`kn_routes::module::tests::check_set_refuses_a_route_outside_its_prefix`).

## P4/12 redirect answers, `route.ui`, `route.settings`, `stripe-v1`

Source version 0.37.0 (kn-dev spec p4/12; kn-protocol `d859775`). Struct literals of
`kn_routes::module::ModuleRoute`, `kn_jose::call::RouteClaim` and `kn_conformance::fixtures::Sign`
in consumers change with the pin.

- **`kn_routes::module`** (C19): a route may declare `answer: {kind: "redirect", hosts}`.
  `ModuleRoute.answer` is `Option<Answer>` (`Answer::Redirect { hosts }`, `Answer::hosts()`).
  `check` refuses it (`notAllowed` at `/routes/<n>/answer`) on a `public` route, on an `sse` or
  `ws` route, and when `methods` are not exactly `[POST]`; a host is `is_answer_host`: a lower-case
  DNS name of two or more labels, no port, wildcard or address literal, 1 to 8 of them, unique.
  `compile` is unchanged: the derived edge route never carries `answer`, and core reads it from
  the installed version's file (`kn_routes::module::tests::redirect_answer_rules`, the vendored
  `answer-*` vectors in `schema_vectors`).
- **`kn_jose::call::RouteClaim`** gains two optional members core signs on a route call: `ui`
  (C33: the tenant's shell base, `{platform.ui-base-url, else platform.public-base-url}/{slug}`)
  and `settings` (the install's resolved settings, when the version declares any). A route call's
  body is its caller's, so both travel in the claim. The verifier accepts a claim with or without
  them (vector `route-required-with-ui-base`).
- **`kn-module`**: `RouteCall::ui()`, `RouteCall::settings()` and `settings_as::<S>()` (the claim's
  settings, `{}` without the member; never the body's). The `testing` stand-in: a route call
  carries `ui` (`{api base}/{slug}`; `CallOptions.route_ui`, `omit_route_ui`) and
  `CallOptions.settings` as `route.settings`; the record API's `filter[field]` and
  `filter[field][eq]` also match a to-one relationship's id (any other operator is
  `400 INVALID_QUERY`), an update merges `relationships`, and `TestPlatform::set_unique(collection,
  field)` makes a second holder `409 UNIQUE_VIOLATION`.
- **`kn-conformance`**: the fixture scheme `stripe-v1` (C26: `t=<now>,v1=<hex HMAC-SHA256 of
  "<t>.<body>">`, `fixtures::tests::stripe_v1_signs_as_stripe`) and the check `route.ui-claim` (a
  module serves a route call whose claim carries `ui`; a strict claim parser answers `401` and
  fails it). Route calls carry the fixtures' `settings` in the claim.

