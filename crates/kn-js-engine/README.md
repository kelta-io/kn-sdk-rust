# kn-js-engine

kn's JavaScript engine: a WebAssembly component of the world `kn:extension/js-engine@1.0.0`, on
javy's QuickJS (kn-dev spec p4/11 → JavaScript). A module's JavaScript capability is a **bundle**,
one ES module with no `import`. The platform compiles it and runs it here, in its wasm sandbox,
one fresh instance per call.

**A security path** (`.github/CODEOWNERS`): kn-core vendors the built component and runs it for
every tenant. [`BUILD.md`](BUILD.md) pins the build; its digest is
[`kn-js-engine.wasm.sha256`](kn-js-engine.wasm.sha256).

| Path | What |
|---|---|
| `src/` | The guest (`wasm32-wasip1`): `engine` (the runtime and its globals), `binding` (the `write` object in, a verdict out), `compile` (bytecode and the export list) |
| `host/` | The build tool (pre-initialize, then make a component) and a test sandbox on wasmtime. It runs on the build machine. |
| `host/tests/` | `kn_js_engine` (the engine) and `kn_extension_stub` (the conformance stubs), on the built files |
| `host/tests/fixtures/stub.js` | The conformance stub as a bundle |

## The world

```wit
compile: func(source: string) -> result<compiled, js-error>;
before-save: func(code: list<u8>, write: write) -> result<save-verdict, js-error>;
before-delete: func(code: list<u8>, write: write) -> result<delete-verdict, js-error>;
validate: func(code: list<u8>, write: write) -> result<list<problem>, js-error>;
```

- **`compile`** parses the source as an ES module and returns QuickJS bytecode and which of
  `beforeSave`, `beforeDelete` and `validate` it exports. It runs none of the bundle. A static
  `import`, or source that is no module, is `syntax`; the text says where. The same source gives
  the same bytecode.
- **A call** loads the bytecode, evaluates the module, calls the export with the `write` record
  and maps what it returns. `code` must be what this engine's `compile` returned: QuickJS does not
  verify bytecode, and the sandbox is the boundary.

## The JavaScript binding

The contract is kn-protocol `wit/README.md` → JavaScript.

- **The argument** is the `write` record as a plain object with camelCase keys (`tenantId`,
  `recordId`, `changeSource`, `caller.userId`, …). `before`, `after` and `settings` are parsed
  JSON. An absent option is not there (`undefined`). Enum values are their WIT names (`create`,
  `platform-admin`).
- **`beforeSave`** returns `undefined`, `{allow: true}`, `{change: {...}}`,
  `{reject: [{field?, code?, message}, …]}` or `{conflict: {field?, code?, message}}`: exactly
  one of the four keys. **`beforeDelete`** the same without `change`. **`validate`** an array of
  problems.
- A missing export answers `allow`, or `[]`.
- Any other value is `invalid-result`, and the text says what was wrong, never the value. Over
  100 problems is `invalid-result` too.
- A thrown value is `exception`: `<name>: <message>` for an `Error`, `String(value)` otherwise.
- **A function may be `async`**, or return a promise: the engine runs the job queue and takes
  what the promise settles to. A promise that never settles is `invalid-result`. A module may
  use top-level `await`.
- Work a function queues and does not await (a `then` it never returns) does not run: the call
  ends with its answer.

## What a bundle finds

- ECMAScript's built-ins as QuickJS has them: no `Intl`, locale arguments ignored, UTC.
- `kn.log(level, message)`; `level` is `debug`, `info`, `warn` or `error`, and anything else
  throws a `TypeError`.
- `console.log` and `console.info` (lines at `info`), `console.debug`, `console.warn` and
  `console.error`. Arguments are joined by a space: a string as it is, an `Error` as
  `name: message`, any other object as JSON.
- `kn.records.get(collection, id)`: the record, or `undefined`.
  `kn.records.find(collection, filter, limit)`: an array; without `filter` every record matches,
  without `limit` the platform's applies. Both are synchronous. A read error is thrown as an
  `Error` whose `name` is `notDeclared`, `forbidden`, `limitExceeded`, `invalidFilter` (its
  `message` says why) or `unavailable`.
- `Date.now()` and `new Date()` read the host's wall clock, which the platform sets to the
  write's time. `Math.random` is seeded from the host's randomness in each call.
- **Absent:** `fetch`, `XMLHttpRequest`, `WebSocket`, `require`, `process`, `Javy`,
  `WebAssembly`, `setTimeout`, `setInterval`, `performance`, `Intl`. There is no module loader:
  `import()` rejects with a `TypeError`.

The test `globals_are_absent` holds the whole list of globals, so a new one is a seen change.

## Build and test

```bash
scripts/build-wasm-guests.sh                 # from the repo root: the engine and the stubs
cargo test --release --locked --manifest-path crates/kn-js-engine/Cargo.toml -p kn-js-engine-host
```

The tests run the built files of `target/wasm-guests/` (or `$KN_WASM_GUESTS`).
