# Building `kn-js-engine.wasm`

kn-core vendors the built engine and runs every module's JavaScript on it (kn-dev spec p4/11 →
JavaScript). So the binary must be provably this source: **one commit gives one `sha256`, on any
machine, in any directory.** This file pins every input of that build. Change an input here, in
`scripts/build-wasm-guests.sh` and in the lock file together, and commit the new digest.

```bash
scripts/build-wasm-guests.sh engine      # target/wasm-guests/kn-js-engine.wasm and .wasm.sha256
```

The digest of the engine this commit builds is [`kn-js-engine.wasm.sha256`](kn-js-engine.wasm.sha256).
CI (`.github/workflows/wasm-guests.yml`) builds the engine twice, in two directories, and fails
unless both builds give that digest. kn-core's CI rebuilds it from the tag it vendors and compares
again. Each release carries `kn-js-engine.wasm` and its `.sha256` as assets.

## Inputs

| Input | Pin | Where |
|---|---|---|
| Rust toolchain | 1.99.1, targets `wasm32-wasip1` (the engine) and the build machine's (the build tool) | `rust-toolchain.toml` at the repo root |
| Crates | every version and checksum | [`Cargo.lock`](Cargo.lock), built `--locked` |
| rquickjs | crate `rquickjs` 0.15.0, features `array-buffer`, `bindgen`, `disable-assertions`, `loader` | `Cargo.toml`, exact |
| QuickJS | quickjs-ng 0.18.0, the source inside `rquickjs-sys` 0.15.0 | `Cargo.toml`, exact (`rquickjs`) |
| wasi-sdk | 34.0, `wasi-sdk-34.0-x86_64-linux.tar.gz`, sha256 `b761e3a0721dbae9c09a0059e5fdb2bf917d1b4a8a7b430fb3b5aafb0984b2c4` | the script downloads it from the wasi-sdk release and checks the digest; it compiles QuickJS's C (`clang`, `ar`, the sysroot) and reads its header for bindgen (`libclang`, and `clang` for the compiler's own headers), so no clang of the build machine is used |
| wit-bindgen | 0.57.1 | `Cargo.toml`, exact |
| The WIT | kn-protocol's `wit/kn-extension/` at the same kn-dev commit | read through the link `../kn-extension/wit` |
| Pre-initializer | `wasmtime-wizer` 50.0.5, as a library of the build tool `host/` | `Cargo.lock` |
| Preview1 adapter | the reactor adapter of `wasi-preview1-component-adapter-provider` 50.0.2 (WASI 0.2.12) | `Cargo.lock` |
| Component encoder | `wit-component` 0.261.0 | `Cargo.lock` |
| Release profile | `opt-level = 3`, `lto = true`, `codegen-units = 1`, `strip = "debuginfo"`, `panic = "abort"` | `Cargo.toml` |

No tool is installed with `cargo install`: the pre-initializer, the adapter and the encoder are
crates of the build tool, pinned by the same lock file as the engine, and `cargo deny` checks them
with it. On a machine that is not x86-64 Linux, set `WASI_SDK` to wasi-sdk 34.0 for that machine.

## Steps

`scripts/build-wasm-guests.sh engine` runs exactly these:

1. **Compile** the crate for `wasm32-wasip1`, a core module:

   ```bash
   WASI_SDK=<wasi-sdk> LIBCLANG_PATH=<wasi-sdk>/lib CLANG_PATH=<wasi-sdk>/bin/clang \
   BINDGEN_EXTRA_CLANG_ARGS="-resource-dir=<wasi-sdk>/lib/clang/23" \
   CFLAGS_wasm32_wasip1="--sysroot=<wasi-sdk>/share/wasi-sysroot -ffile-prefix-map=…" \
   RUSTFLAGS="--remap-path-prefix=<checkout>=/kn-sdk-rust --remap-path-prefix=<cargo home>=/cargo \
              --remap-path-prefix=<rustup home>=/rustup --remap-path-prefix=<build dir>=/build" \
   cargo +1.99.1 build --release --locked -p kn-js-engine --target wasm32-wasip1
   ```

   The pre-initializer snapshots a core module, not a `wasm32-wasip2` component, and
   QuickJS's C needs wasi-libc's preview1 calls either way. The spec allows this path
   (kn-dev spec p4/11 → Guest SDKs).

2. **Pre-initialize** (`host/`, `kn_js_engine_host::componentize`): instantiate the module, run
   `_initialize` and the export `kn-js-engine-initialize`, and write the instance's memory and
   globals back as the module's initial state. The QuickJS runtime, its context and the engine's
   globals are then in the snapshot, so a call starts from them.

   The initialization gets no host. Every import is a trap, except two that answer constants:
   `random_get` (the byte `0x6b`, repeated: the hash keys of Rust's own tables) and
   `clock_time_get` (0: QuickJS seeds its built-in `Math.random` from the clock, and the engine
   replaces that function). So nothing of the build machine or the build's moment is in the
   snapshot, and an engine change that reads a file or the environment while it initializes fails
   the build.

3. **Make it a component**: `wit-component`'s encoder with the WASI preview1 **reactor** adapter.
   The component's world is `kn:extension/js-engine@1.0.0`; its WASI imports are what the adapter
   needs for the preview1 calls the module makes.

## What the component imports

```
kn:extension/types@1.0.0         kn:extension/log@1.0.0              kn:extension/records@1.0.0
kn:extension/write-context@1.0.0
wasi:cli/environment@0.2.12      wasi:cli/exit@0.2.12                wasi:cli/stdin@0.2.12
wasi:cli/stdout@0.2.12           wasi:cli/stderr@0.2.12              wasi:cli/terminal-input@0.2.12
wasi:cli/terminal-output@0.2.12  wasi:cli/terminal-stdin@0.2.12      wasi:cli/terminal-stdout@0.2.12
wasi:cli/terminal-stderr@0.2.12  wasi:clocks/monotonic-clock@0.2.12  wasi:clocks/wall-clock@0.2.12
wasi:filesystem/types@0.2.12     wasi:filesystem/preopens@0.2.12     wasi:io/error@0.2.12
wasi:io/streams@0.2.12           wasi:random/random@0.2.12
```

Every one is in the platform's allow-list (kn-protocol `wit/README.md` → Allowed imports). The
test `the_engine_imports_only_what_the_platform_allows` holds that, and
`the_engine_fits_the_platforms_maxima` holds the component under kn-core's per-component maxima
and default static caps: 1 memory (20 pages to start), 2 tables, 27 core instances, about 1.1 MB
of code in about 1700 functions, 1.4 MB in all.

## Limits: what the platform sees

The engine sets no limit of its own. The sandbox's limits end a bundle, and this is what each
looks like to the host (the test `a_runaway_bundle_ends_as_the_sandbox_ends_it`):

| A bundle that | Ends as |
|---|---|
| loops | wasmtime's `OutOfFuel` trap |
| recurses without end (a function, a getter, a proxy, `toString`), or makes the engine do so (source or JSON nested too deep, at `compile` too) | wasmtime's `StackOverflow` trap. **The engine turns QuickJS's own stack check off** (`set_max_stack_size(0)`), so there is no `InternalError: stack overflow` and a bundle cannot catch its overflow. With the sandbox's 1 MiB wasm stack, the wasm stack ends before the module's own 1 MiB shadow stack does. |
| allocates without end | The memory cap refuses a `memory.grow`, QuickJS's allocation fails, and it throws `InternalError: out of memory`. Uncaught, the call returns `exception("InternalError: out of memory")`. A bundle **can** catch that error and may then return a verdict, and when the refused allocation is the engine's own Rust the call traps (`unreachable`) instead. So the host must not go by the answer: **a call whose limiter refused a growth ran out of memory**, whatever it returned. |
| throws | `exception("<name>: <message>")`; a thrown value that is no `Error` is `String(value)`. At most 1000 characters. |

`Math.random` takes 8 bytes from `wasi:random/random` at its first use in a call; a bundle that
never asks for a random number makes no such host call. `Date` reads `wasi:clocks/wall-clock`.

## Checking a build by hand

```bash
scripts/build-wasm-guests.sh engine --out /tmp/a
KN_WASM_GUESTS_WORK=/tmp/b-work scripts/build-wasm-guests.sh engine --out /tmp/b
cmp /tmp/a/kn-js-engine.wasm /tmp/b/kn-js-engine.wasm
diff /tmp/a/kn-js-engine.wasm.sha256 crates/kn-js-engine/kn-js-engine.wasm.sha256
KN_WASM_GUESTS=/tmp/a cargo test --release --locked --manifest-path crates/kn-js-engine/Cargo.toml -p kn-js-engine-host
```

## Upgrading an input

A new rquickjs, QuickJS, wasi-sdk, toolchain, wizer or adapter changes the digest. In one PR: change
the pin (the table above, the script, `Cargo.toml` or `cargo update -p <crate> --precise <version>`),
rebuild, run the tests, and commit the new `kn-js-engine.wasm.sha256`. kn-core then vendors the
new engine from the release, and its release note says that fuel use may have moved (kn-dev spec
p4/11 → Determinism). `cargo deny` checks the engine's graph on every PR; QuickJS and rquickjs
advisories are tracked with wasmtime's (kn-core's runbook).
