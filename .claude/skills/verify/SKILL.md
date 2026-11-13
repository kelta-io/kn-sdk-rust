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

**The wasm guests** (`crates/kn-extension`'s stubs, `crates/kn-js-engine`; CLAUDE.md → Guest
crates). The steps above build the stubs for this machine only, and do not reach the engine, a
workspace of its own. After a change to a guest, `kn-extension`, a lock file, the toolchain or
`deny.toml`, run these too (`.github/workflows/wasm-guests.yml` runs the same, and builds
everything twice):

```bash
cargo fmt --all --check --manifest-path crates/kn-js-engine/Cargo.toml
scripts/build-wasm-guests.sh all
diff target/wasm-guests/kn-js-engine.wasm.sha256 crates/kn-js-engine/kn-js-engine.wasm.sha256
scripts/build-wasm-guests.sh clippy
cargo test --release --locked --manifest-path crates/kn-js-engine/Cargo.toml -p kn-js-engine-host \
  --target-dir target/wasm-guests-build/host
cargo deny --manifest-path crates/kn-js-engine/Cargo.toml --workspace --config deny.toml check
```

When the engine's digest moved on purpose, copy the new one over the committed file in the same PR
(`crates/kn-js-engine/BUILD.md`).
