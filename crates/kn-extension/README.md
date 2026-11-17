# kn-extension

The Rust guest SDK of the WIT world `kn:extension/write@1.0.0` (kn-dev spec p4/11): the code a
module runs inside a record write. A module's `runtime: wasm` capability names a WebAssembly
component; this crate is how to write one in Rust.

The contract is kn-protocol's `wit/kn-extension/`, read in place: [`wit/`](wit/) is a link to
kn-protocol's `wit/` in kn-dev (the SDK mirror holds a copy). kn-protocol's `wit/README.md` says what WIT cannot: the JSON forms, the
protocol constants, what a guest can rely on.

## Write an extension

```toml
[lib]
crate-type = ["cdylib"]

[dependencies]
kn-extension = { git = "https://github.com/kelta-io/kn-sdk-rust", tag = "v0.34.0" }   # a release tag
serde_json = "1"
```

```rust
use kn_extension::{DeleteVerdict, Extension, Problem, SaveVerdict, Write, log, records};

struct Orders;

impl Extension for Orders {
    fn before_save(write: &Write) -> SaveVerdict {
        let Some(customer) = write.after_field("customer").and_then(|id| id.as_str()) else {
            return SaveVerdict::Allow;
        };
        match records::get("customers", customer) {
            Ok(Some(found)) if found["blocked"] == true => {
                SaveVerdict::reject(Problem::new("This customer is blocked").at("customer").code("BLOCKED"))
            }
            Ok(_) => SaveVerdict::set("checkedAt", write.now.clone()),
            Err(error) => {
                log::warn(&format!("customers could not be read: {error}"));
                SaveVerdict::Allow
            }
        }
    }

    fn before_delete(write: &Write) -> DeleteVerdict {
        if write.before_field("status").and_then(|s| s.as_str()) == Some("paid") {
            DeleteVerdict::reject(Problem::new("A paid order cannot be deleted"))
        } else {
            DeleteVerdict::Allow
        }
    }
}

kn_extension::export!(Orders);
```

- **`Extension`** has three methods, each with a default: `before_save` and `before_delete` allow,
  `validate` finds no problem. One component always exports the whole world, and
  `Write::capability` (the capability's `key` in the manifest) says which capability a call is
  for.
- **`Write`** is one record write as the capability sees it. `before`, `after` and `settings` are
  `serde_json::Value`s: a record is the JSON:API `attributes` object plus `id`, in wire form, with
  only the fields the module's service principal may read.
- **`SaveVerdict`**: `Allow`, `Change` (fields to set; only those the hook's `writes` names),
  `Reject` (problems, `422`) or `Conflict` (`409`). **`DeleteVerdict`** has no `Change`.
- **`Problem`**: a `message` (1 to 1000 characters), and optionally a `field` of the collection
  and the module's own `code` (`^[A-Z][A-Z0-9_]{0,62}$`). At most 100 in one verdict. The platform
  refuses a verdict outside these (`422 MODULE_FAILED`, `invalid-verdict`).
- **`records::get`** and **`records::find`** read as the module's service principal, inside the
  write's transaction, and only the collections the capability's `reads` declares. A read that
  cannot run answers a `ReadError`; it never traps.
- **`log`** writes lines for the platform operator.
- The wall clock (`std::time::SystemTime::now()`) reads the write's time, and a sleep returns at
  once. There is no network, no file system and no environment. Nothing survives a call.

`kn_extension::export!` expands to the component's exported functions, which are
`unsafe extern "C"`. A crate that forbids `unsafe_code` lowers it to `deny` and allows it on that
one call (`stub/src/lib.rs` shows how).

Unit tests of an extension's logic run on the build machine (`cargo test`): build a `Write`, call
the method. Off WebAssembly `export!` only checks the type, and a host function panics: only they
need the platform.

Depend on the crate by a release tag (or a registry), never by a path outside your workspace:
cargo hashes such a path into every symbol, and the digest would differ per checkout.

## Build it reproducibly

A manifest pins a component by its `sha256`, so two builds of one commit must give the same
bytes.

```toml
# rust-toolchain.toml: pin the compiler
[toolchain]
channel = "1.99.1"
targets = ["wasm32-wasip2"]
```

```toml
# Cargo.toml
[profile.release]
opt-level = "s"
lto = true
codegen-units = 1
strip = "debuginfo"   # keeps function names: the platform logs them when a call traps
panic = "abort"
```

```bash
RUSTFLAGS="--remap-path-prefix=$PWD=/src --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=${RUSTUP_HOME:-$HOME/.rustup}=/rustup" \
  cargo build --release --locked --target wasm32-wasip2

sha256sum target/wasm32-wasip2/release/my_extension.wasm     # the manifest's `sha256`
```

Commit `Cargo.lock` and build with `--locked`. `--remap-path-prefix` keeps the paths of the build
machine out of the binary. The output is a component already: the `wasm32-wasip2` target links one.

## The conformance stubs

Two components built from this crate exercise the platform's sandbox (kn-dev spec p4/11 → The
conformance stub). `scripts/build-wasm-guests.sh stubs` builds both into `target/wasm-guests/`,
and each release carries them with their `.sha256`.

**`stub/` → `kn-extension-stub.wasm`.** Its hooks and validator act on the written record's
`name` (`after.name`; `before.name` on delete):

| `name` | Before save |
|---|---|
| `allow`, or anything not listed | allows |
| `change` | sets `note` to `"set by the stub"` |
| `reject` | rejects at `name`, code `STUB_REJECTED`, message `"The stub rejects this record"` |
| `conflict` | a conflict, code `STUB_CONFLICT`, message `"The stub has a conflict"` |
| `loop` | loops forever |
| `bomb` | allocates until refused, then aborts |
| `deep` | recurses without end |
| `trap` | panics with the message `"stub panic"` |
| `bad-verdict` | rejects at `no_such_field`, a field the collection lacks |
| `read` | `find`s (no filter, limit 10) on the collection the record's `code` names; rejects with `"found <n>"`, or with the read error's name (`not-declared`, `forbidden`, `limit-exceeded`, `invalid-filter`, `unavailable`) |
| `clock` | sets `note` to the wall clock's time, RFC 3339 UTC with microseconds |
| `log` | writes one `log` line at each level (`"stub debug"`, `"stub info"`, `"stub warn"`, `"stub error"`), then allows |
| `keep` | allows |

Before delete: `keep` is refused (code `STUB_KEPT`, message `"The stub keeps this record"`),
`conflict` is a conflict, `trap` panics, and every other record is allowed. The validator flags
`code: "bad"` at `code` (code `STUB_BAD_CODE`, message `"The code is bad"`).

**`stub-net/` → `kn-extension-net.wasm`.** It implements the world and opens a TCP socket, so it
imports `wasi:sockets`. The platform must refuse it (`WASM_IMPORT_NOT_ALLOWED`); that import is
its only fault.

The stubs' tests are `crates/kn-js-engine/host/tests/kn_extension_stub.rs`: they run the built
files in wasmtime. The stub as a JavaScript bundle is kn-sdk-web's; the engine's tests keep a
copy of its behaviors in `crates/kn-js-engine/host/tests/fixtures/stub.js`.

## Changing the WIT

Change kn-protocol's `wit/kn-extension/` in kn-dev; this crate reads it through the link. Then
rebuild the guests and commit the engine's new digest (`crates/kn-js-engine/BUILD.md`).
