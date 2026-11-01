# kn-sdk-rust

Shared Rust crates for Kelta Next services and first-party modules. Plan:
[`kn-dev/ROADMAP.md`](https://github.com/kelta-io/kn-dev/blob/main/ROADMAP.md) → Repos.

| Crate | What | Since |
|---|---|---|
| [`kn-config`](crates/kn-config) | The typed bootstrap config every binary reads once in `main()` | p1/01 |
| [`kn-telemetry`](crates/kn-telemetry) | stdout logs (`KN_LOG`) and OTLP/HTTP trace export | p1/01 |
| [`kn-service`](crates/kn-service) | The `Service` value, health endpoints, startup and background tasks, graceful shutdown | p1/01 |

Planned: `kn-db` (`TenantTx`/`PlatformTx`, p1/02), `kn-nats` (p1/05), `kn-jsonapi`, `kn-module`.

Consumers depend on a release tag:

```toml
kn-service = { git = "https://github.com/kelta-io/kn-sdk-rust", tag = "v0.1.0" }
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

## Develop

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check
```

## License

MIT (see `LICENSE`), like `kn-protocol` and `kn-sdk-web`, so a third-party module can use these
crates (kelta-io/kelta#2131).
