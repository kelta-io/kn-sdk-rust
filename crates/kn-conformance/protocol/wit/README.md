# `kn:extension`: code a module runs inside a record write

The WIT package [`kn-extension/`](kn-extension/) is the contract between the platform's sandbox
(kn-core `core-wasm`) and a module's `runtime: wasm` capabilities: before-save hooks, before-delete
hooks and validators (kn-dev spec p4/11). This file holds what WIT cannot say. `vectors/` holds
code with the result the sandbox's check gives for it.

| File | What |
|---|---|
| `kn-extension/types.wit` | `write` (one record write as one capability sees it), `problem`, `save-verdict`, `delete-verdict` |
| `kn-extension/log.wit` | `log.write`: lines for the platform operator |
| `kn-extension/records.wit` | `records.get` and `records.find`: reads as the install's service principal |
| `kn-extension/write-context.wit` | `dry-run`: whether this invocation is a rolled-back write preview |
| `kn-extension/hooks.wit`, `validators.wit` | the exports |
| `kn-extension/calculator.wit`, `calculation.wit` | the calculator export and the world `calculation` (kn-dev spec p10/06 R3): `calculate(input: string) -> calculation-verdict`, imports `log` only |
| `kn-extension/write.wit` | the world `write`, the only world a module implements |
| `kn-extension/javascript.wit`, `js-engine.wit` | the world of kn's JavaScript engine; not for modules |

A manifest's `wasmComponents[].world` names the world and its version: `kn:extension/write@1.0.0`
(`schemas/module/manifest.v2.schema.json`).

## One world

A component exports both `hooks` and `validators`. The guest SDKs default an export the author does
not write: `allow`, or no problems. A capability's `wasm` entry names only its component; the
capability's kind and the write's event pick the function:

| Capability | Write | Function |
|---|---|---|
| a hook with `beforeCreate` or `beforeUpdate` | create, update | `hooks.before-save` |
| a hook with `beforeDelete` | delete | `hooks.before-delete` |
| a validator | create, update | `validators.validate` |

`write.capability` is the capability's `key`, so one component may serve several.

## JSON forms

`types.json` is a JSON text (RFC 8259, I-JSON).

- **A record** (`write.before`, `write.after`, a `records` result) is the JSON:API `attributes`
  object the API would answer for it, plus `id`. Values are in wire form: numbers, dates as
  `YYYY-MM-DD`, date-times as RFC 3339, references as id strings. It holds only the fields the
  install's service principal may read, and never a protected field (encrypted, secret or
  server-only).
- **`write.settings`** is a JSON object: the install's resolved module settings, key to value.
- **A `change`** is a JSON object of field name to value, in the same wire form. It may set only
  fields the hook's `writes` names.
- **`write.now`** is RFC 3339 UTC with microseconds (`2026-11-12T09:30:00.123456Z`).
- **`write.change-source`** is `API`, `WORKFLOW` or `APPROVAL`.
- **`records.find`'s `filter`** is the record list's `filter[…]` query parameters, URL-encoded and
  joined with `&` (`filter[status]=open&filter[total][gt]=10`). An empty filter matches every
  record. Results are in id order. There is no sort and no include.

## Protocol constants

These are the contract, not settings.

| Constant | Value |
|---|---|
| A problem's `message` | 1 to 1000 characters |
| A problem's `code` | `^[A-Z][A-Z0-9_]{0,62}$` |
| Problems in one verdict | at most 100 |
| A collection name or record id passed to `records` | at most 64 bytes |
| A `find` filter | at most 4096 bytes |

A verdict outside them is refused: the write answers `422 MODULE_FAILED` with the reason
`invalid-verdict` (`errors.yaml`).

## What a guest can rely on

- **Time is the write's time.** The wall clock reads `write.now`. The monotonic clock reads 0 and
  never moves; a sleep returns at once. Every call of one write sees one time.
- **The time zone is UTC**, and the caller's locale is `write.locale`.
- **Randomness is real**: fresh from the operating system on every call.
- **Nothing survives a call**: every call runs in a fresh instance.
- **There is no network, no file system and no environment.** The host functions are `log` and
  `records`, and `records` reads only the collections the capability's `reads` declares.
- **A host function never traps the guest.** `records` answers a `read-error`; the guest decides.

## Allowed imports

A component may import only these. Any other import is refused when the module version is fetched
(`INVALID_WASM_COMPONENT`, `meta.problem` `WASM_IMPORT_NOT_ALLOWED`).

- `kn:extension/types`, `kn:extension/log` and `kn:extension/records`, at `1.x`.
- WASI `0.2.x`, any patch up to the host's:
  - `wasi:cli/environment`, `exit`, `stdin`, `stdout`, `stderr`, `terminal-input`,
    `terminal-output`, `terminal-stdin`, `terminal-stdout`, `terminal-stderr`;
  - `wasi:clocks/wall-clock` and `monotonic-clock`;
  - `wasi:random/random`, `insecure` and `insecure-seed`;
  - `wasi:io/error`, `poll` and `streams`;
  - `wasi:filesystem/types` and `preopens`.

The WASI interfaces are there so a standard library links. The platform gives them nothing to
reach:

| Interface | What the guest gets |
|---|---|
| `wasi:cli/environment` | no variables, no arguments, no working directory |
| `wasi:cli/stdin` | empty |
| `wasi:cli/stdout`, `stderr` | `log` lines at `info` and `warn`, under the same caps |
| `wasi:cli/exit` | ends the call as a trap |
| `wasi:cli/terminal-*` | no terminal |
| `wasi:clocks/*` | the write's time; pollables are ready at once |
| `wasi:filesystem/preopens` | no directory, so no path can be opened |

Never offered: `wasi:sockets/*` and `wasi:http/*`.

## JavaScript

A JavaScript capability (`wasmComponents[].type: "javascript"`) is a **bundle**: one UTF-8 ES
module with no `import` declaration, pinned by its `sha256` like a component. The platform runs it
on its own engine (QuickJS). A bundle exports one or more of `beforeSave`, `beforeDelete` and
`validate`.

- **The argument** is the `write` record as a plain object with camelCase keys (`recordId`,
  `changeSource`, `tenantId`, `caller.userId`, …). `before`, `after` and `settings` are parsed
  objects; an absent option is `undefined`. Enum values are their WIT names (`create`,
  `platform-admin`).
- **`beforeSave` returns** one of:
  - `undefined` or `{allow: true}`;
  - `{change: {...}}`;
  - `{reject: [{field?, code?, message}]}`;
  - `{conflict: {field?, code?, message}}`.
- **`beforeDelete` returns** the same, without `change`.
- **`validate` returns** an array of problems `{field?, code?, message}`.
- A missing export answers `allow`, or `[]`.
- Any other returned value is an invalid verdict. A thrown value fails the call as a trap.
- **Globals.** `kn.log(level, message)`, and `console.log`, `info`, `warn` and `error`, write
  `log` lines. `kn.records.get(collection, id)` and `kn.records.find(collection, filter, limit)`
  are synchronous. They return a value, or throw an `Error` whose `name` is the `read-error` case
  in camelCase (`notDeclared`, `forbidden`, `limitExceeded`, `invalidFilter`, `unavailable`).
- **Absent:** `fetch`, `XMLHttpRequest`, `WebSocket`, `require`, `process`, `WebAssembly`,
  `setTimeout`, `performance`, `Intl`. `import()` rejects with a `TypeError`.
- `Date.now()` and `new Date()` read the write's time. `Math.random` is seeded per call.

## Versioning

`1.0.0` is the first version.

- A minor version only adds: optional record fields, variant cases a guest may ignore, or new
  interfaces.
- A component built against `1.x` runs on every `1.y` with `y ≥ x`.
- A major version is a new world. The platform keeps running the old one for at least one phase.
- A `world` the platform does not offer is refused (`WASM_WORLD_UNSUPPORTED`).

## Check vectors

[`vectors/vectors.json`](vectors/vectors.json) lists each file of `vectors/` with its `sha256`, the
manifest entry it is checked under (`declared`: `world` and `type`) and `expect`: `ok`, or the
check code. `detail`, when present, is text the refusal's detail contains.

| Vector | Expect |
|---|---|
| `write.wasm` | `ok` |
| `hooks-only.wasm`, `wrong-export-type.wasm`, `world-2-declared-1.wasm` | `WASM_WORLD_MISMATCH` |
| `unknown-import.wasm`, `wasi-http.wasm`, `wasi-sockets.wasm` | `WASM_IMPORT_NOT_ALLOWED` |
| `world-2.wasm` (declared `kn:extension/write@2.0.0`) | `WASM_WORLD_UNSUPPORTED` |
| `core-module.wasm`, `not-wasm.wasm`, `bundle-with-import.js`, `bundle-not-utf8.js` | `WASM_COMPONENT_INVALID` |
| `kn-extension-stub.wasm`, `stub.js` (the conformance stubs) | `ok` |
| `kn-extension-net.wasm` (the stub that opens a socket) | `WASM_IMPORT_NOT_ALLOWED` |

`scripts/wit-vectors.mjs` builds them from the WIT (`wasm-tools component embed --dummy`, then
`component new`): each component has its world's imports and exports and no behavior, which is all
the check reads. Run `node scripts/wit-vectors.mjs` after a WIT change.

The last three are the guest SDK's real stubs, vendored as kn-sdk-rust built them (each entry's
`from` names the release) and pinned by digest in the script: a component on `kn-extension`, the
same with `wasi:sockets`, and the stub as a JavaScript bundle. A bundle's check outside a sandbox
is its text only (UTF-8, no `import` declaration); whether it compiles is the engine's answer,
which only the platform gives.
kn-core's `core_wasm::check` tests and kn-conformance's `wasm-components` check run every vector.
