---
name: verify
description: Run kn-sdk-rust's full local check (fmt, clippy, tests, cargo-deny) until it is green.
---

Run from the repo root, in order. Fix and re-run until every step passes. kn-db's tests need
Postgres and PgBouncer: start them once per session (kn-dev `scripts/test-db.sh`, the same step
CI runs for `postgres: true`), and stop them with `test-db.sh down` when done.

```bash
eval "$(~/GitHub/kn-dev/scripts/test-db.sh up)"
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo nextest run --workspace --locked || cargo test --workspace --locked
cargo test --doc --workspace --locked
cargo deny check
```

A changed snapshot fails `insta` tests: review it with `cargo insta review`, or move the
`.snap.new` file over the `.snap` once the new output is right. CI (`kn-dev`
`.github/workflows/rust-ci.yml`) runs the same steps plus the wiring grep and
`cargo semver-checks` against the latest tag.
