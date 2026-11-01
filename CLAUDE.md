# kn-sdk-rust — agent guide

Shared rules for every `kn-*` repo: [`kn-dev/CLAUDE.md`](https://github.com/kelta-io/kn-dev/blob/main/CLAUDE.md).
Read it first. This file adds what is specific to this repo.

## Package map

| Crate | Owns | Spec |
|---|---|---|
| `crates/kn-config` | `Bootstrap` (the only environment variables any kn binary reads), `Secret<T>`, `SCHEMA` | p1/01 |
| `crates/kn-telemetry` | the global `tracing` subscriber; OTLP/HTTP span export | p1/01 |
| `crates/kn-service` | `Service`, `Process`, `serve()`, health routes, `Readiness`, `StartupTask`, `BackgroundTask`, `HealthCheck`, `ShutdownStep`, `Routes`, `timings` | p1/01 |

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

## Tests

`/verify` runs everything. Unit tests sit next to the code (`#[cfg(test)] mod tests`);
`kn_service::testing::TestProcess` runs a `Process` on a loopback port with a signal channel.
Time-based tests use `#[tokio::test(start_paused = true)]` where no socket is involved.
The spec 01 test map names each test; keep the names when moving code.

## Releases

Consumers pin a tag (`vX.Y.Z`). Tag after a merge to `main`; CI runs `cargo semver-checks`
against the latest tag, so a breaking change needs a major (or, before 1.0, minor) bump.
