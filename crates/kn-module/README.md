# kn-module

The Rust SDK for a Kelta Next module service (kn-dev spec `specs/p4/10-module-sdk.md`). A module
is an HTTP service the platform calls: lifecycle notices, actions, jobs, event deliveries, port
operations, routes and health. kn-module verifies every call (protocol v2, kn-dev spec p4/02
M1–M14) before a handler runs, decodes the body into your types, gives the handler a client of the
platform's API bound to the call, and answers in the protocol's shapes. You write the handlers and
the version files; the SDK does the rest.

Depend on it by git tag, as every `kn-*` repo does:

```toml
kn-module = { git = "https://github.com/kelta-io/kn-sdk-rust", tag = "v0.35.0" }
```

The stub module `crates/kn-module-stub` uses every capability once: read it as the worked example.

## A module in one file

```rust
use kn_module::{Call, Module, ModuleConfig, VersionFiles};
use kn_module::actions::ActionError;
use kn_module::installs::FileInstallStore;
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
struct EchoIn { word: String }

#[derive(Serialize)]
struct EchoOut { echo: String }

async fn echo(call: Call<EchoIn>) -> Result<EchoOut, ActionError> {
    Ok(EchoOut { echo: call.body().word.clone() })
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let config = match ModuleConfig::from_env() {
        Ok(config) => config,
        Err(error) => { eprintln!("{error}"); return std::process::ExitCode::from(78) }
    };
    let version = VersionFiles::from_dir("version").expect("version files");
    let module = Module::builder(config, version)
        .install_store(FileInstallStore::new("/var/lib/my-module").expect("store"))
        .action("echo", echo)
        .build()
        .expect("handlers match the manifest");
    module.serve(async { let _ = tokio::signal::ctrl_c().await; }).await.expect("serve");
    std::process::ExitCode::SUCCESS
}
```

`build()` fails, listing every problem, when the handlers and the version disagree (C5): a declared
action, job, subscription, port operation or route with no handler, a handler nothing declares, a
sync handler for an `async` action, a route handler of another kind. You find out at your first
run, not at an install's plan.

## The version files (C6, C7)

A version's sources are a directory:

- `kn-module.src.json`: the manifest (`manifest.v2`) without digests;
- `package/**`: the metadata package (tool rows, job types, collections, `module-routes.json`,
  `module-settings.json`, …);
- no `ui/**`: a module's UI is catalog views in `package/**`; the packer refuses a `ui/`
  directory or a manifest `ui` member (`INVALID_MANIFEST`, `uiCodeRetired`, kn-dev spec p4/16);
- `wasm/**`: wasm components and JavaScript bundles named by `wasmComponents[].path`, optional
  (spec p4/11).

The packer (`kn_module::pack::pack`, also the binary `kn-module-pack <src> <out>`) builds the
package document `kn-package.json` (RFC 8785 canonical, byte for byte what kn-protocol's builder
makes), fills `package.sha256` and each `wasmComponents[].sha256`, and
refuses what the platform would refuse: the manifest schema and its cross-references, the reserved
ids, `module-routes.json` (`kn_routes::module::check`), `module-settings.json` and the digests. `check_manifest(manifest, Source::Fetched)` gives the answer a tenant admin's fetch
would.

A service packs at startup with its own base URL, so the manifest it serves names the base it
verifies against. It serves the version files unauthenticated: `/.well-known/kn-module.json`,
the package document and `/wasm/**`, with fixed types and `Cache-Control: no-cache`.
Nothing else is unauthenticated.

## Configuration (C4)

`ModuleConfig::from_env()` reads these, once, in `main()`. An unknown `KN_MODULE_*` name or a bad
value is refused, naming the variable and never its value; exit `78`.

| Variable | Meaning |
|---|---|
| `KN_MODULE_ISSUER` | The platform's module-call issuer, `https://…/api/modules` (`http` only for a local kit). Required |
| `KN_MODULE_BASE_URL` | The module's base URL, the calls' audience (`https`). Required for an `http` module |
| `KN_MODULE_NATIVE_ID` | A native module's id instead: audience `kn-native://<id>`, no token (spec p4/07 C15) |
| `KN_MODULE_JWKS_URL`, `KN_MODULE_JWKS_TOKEN_FILE` | Another route to the issuer's JWKS (`iss` is still checked); a native module's internal JWKS and its token |
| `KN_MODULE_API_BASE` | The platform's API base, when it differs from the issuer's origin (`https`; a native module may use `http` on `localhost`, a loopback or a private IP literal) |
| `KN_MODULE_LISTEN`, `KN_MODULE_PROBE_LISTEN` | The call listener and the probe listener (`/livez`, `/readyz`) |
| `KN_MODULE_SKEW_SECONDS` | Clock skew allowed on `iat`/`exp` |
| `KN_MODULE_MAX_CALL_BYTES`, `_NOTICE_BYTES`, `_DELIVERY_BYTES`, `_PORT_BYTES` | Body caps per kind (C20); a larger body is `413` before verification |
| `KN_MODULE_MAX_REPLAY_ENTRIES` | The replay guard's bound; full is `503`, never a silent eviction (C10) |
| `KN_MODULE_ANSWER_TTL_SECONDS`, `KN_MODULE_ANSWER_CACHE_BYTES` | The idempotent answer cache (C23) |
| `KN_MODULE_API_TIMEOUT_MS` | The platform client's timeout |
| `KN_MODULE_SSE_KEEPALIVE_MS` | An `sse` route's keep-alive comment interval |

## What the SDK checks on every call (C9, C10)

1. Version files are answered unsigned (`GET`/`HEAD`).
2. A path the protocol does not define is `404`; a body over its kind's cap `413`.
3. The call is verified by kn-jose's `CallVerifier`: signature (ES256 from the issuer's JWKS),
   `typ`, `iss`, `aud` (your base URL), `iat`/`exp` with skew and a short lifetime, method, URL with
   query, body and content-type hashes, `Idempotency-Key`, `Kn-Access-Token` (`ath`), a replayed
   `jti`, the `route` claim (M14). A refusal is `401` with a generic body; the reason is logged at
   `debug` only. An unknown `kid` refetches the JWKS at most once per 10 s; a fetch failure with no
   matching key is `503` with `Retry-After: 1`, so the platform retries.
4. The install must be one the module was told about (M13): your `InstallStore` keeps the installs
   the lifecycle notices introduced; after `uninstalled` a call is `401`. A native module has no
   store: its own calls carry its id as `sub` and no token, and an installed native call (a
   `tier: tenant` native version's route call, kn-dev spec p5/14 C3) carries the install id, a
   `Kn-Access-Token` bound by `ath` and the tenant claims. Each kind fails the other's check; core's
   route admission is the install check, and the `TenantCheck` still runs.
5. A repeated `Idempotency-Key` gets the first answer again, without running the handler (C23).
6. Your handler runs; its answer is mapped to the protocol and capped.
7. One access log line: method, path, status, duration. Never the query, a header or a body.

Identity comes from the signed claims only (R3): `call.tenant_id()`, `call.install_id()`,
`call.caller()`. A route's forwarded headers are `RouteHeaders`, untrusted, and no API reads
identity from them.

## Handlers

Each takes a `Call<B>` (claims, `settings()` / `settings_as::<S>()` from the call's resolved
settings, `deadline()`, `run_id()`) and returns a `Result`. A route call's `deadline()` is the
earlier of its declared timeout and the signed `route.deadline` (epoch milliseconds, kn-dev spec
p5/14 C18), counted from when the call arrived; `call.platform()` never waits past it:

- **Lifecycle** `on_lifecycle`: `installed`, `upgraded`, `enabled`, `disabled`, `uninstalled`.
  Repeats and stale `sequence`s are absorbed by the store before your handler sees them.
- **Actions** `action::<P, O>(key, f)`: `Ok(O)` is `{"output": O}`;
  `Err(ActionError::business(name, cause))` is `{"error": {name, cause}}` (a reserved prefix
  `States.`, `Flow.`, `Port.`, `Module.` is the author's bug, `500`); `Unavailable` is `503`.
- **Long-running actions** `async_action`: answer `AsyncAnswer::accept(|task: TaskHandle| async { … })`
  for `202`; the SDK heartbeats for a fresh token and completes or fails the task when your future
  ends. Or answer at once like a sync action.
- **Jobs** `job::<P, O>(key, f)`: `{"output"}`, `422` with an error `code`, or `503`.
- **Events** `subscription(key, f)` with a `Delivery` (one event or a record change).
- **Ports** `port_op::<I, O>(port, op, f)` for a port the module `provides`.
- **Routes** `route(key, f)` (`RouteAnswer`), `sse(key, f)` (a stream of `SseEvent`; an early
  `Err(Box<RouteAnswer>)` answers as a plain route), `ws(key, protocols, f)` (the SDK does the
  handshake). A `public` route's body arrives byte for byte as the client sent it. A route call's
  body is its caller's, so what the platform says travels in the signed `route` claim:
  `call.ui()` is the tenant's shell base (build a return URL from it and a path of your own, never
  from the caller's input), and `call.settings()` / `settings_as::<S>()` are the install's resolved
  settings. A route that answers with a page the browser must open declares
  `answer: {kind: "redirect", hosts: […]}` in `module-routes.json` and answers a JSON:API document
  with `data.attributes.url` on one of those hosts; the platform checks it.
  A download answers `RouteAnswer::stream(status, content_type, content_length, body)` (a byte
  stream with its exact length; `.header(...)` adds `Content-Disposition`) on a `GET` route that
  declares `responseMode: "stream"`; a body that runs over or short of the length aborts.
- **Health** `health(f)`: default `200 {"status": "ok"}`.

### Bounding work in flight (kn-dev spec p8/21 R11)

A module that must shed load before it runs out of memory gives the builder an `InFlight`
limiter: `builder.in_flight(InFlight::new(receiver))`, where `receiver` is a
`watch::Receiver<InFlightLimits>` your `ConfigChanged` handler writes (rule 3: the limits change
only there). `InFlightLimits` holds a per-process bound, a per-caller bound and how long a call
waits for a process slot. In a route handler, `call.admit(per_caller, |busy| body)` takes a slot:
the caller is the assertion's tenant and `sub`; past the per-caller bound it answers `429` at
once, past the process bound and its wait `503`, both with `Retry-After: 1` and the body your
closure gives for the `Busy` reason. Hold the returned `Slot` for the work's life: for an `sse`
route, `slot.hold(stream)` frees it when the stream ends or the client drops it. A module that
sets no limiter gets `Slot::unbounded()`, so nothing changes. kn-mcp is the first user.

## Calling the platform (C24)

`call.platform()` is a `PlatformClient` bound to the call's tenant and token: `list`, `get`,
`create`, `update`, `delete` records (JSON:API), `update_if_match` (a conditional `PATCH` with
`If-Match`; `409 STALE_WRITE` is `ClientError::Stale`, so read again and recompute; `etag_of` gives
a resource's tag: its `meta.etag`, else the record API's `ETag` rule over `attributes.updatedAt`,
kn-dev spec p6/02 C21), `read_credential` / `read_credential_as` (the secret) and `read_credential_full` (its `properties` too, kn-dev spec p6/05 C20),
`publish_event`, `port_call`, `consume_quota` (one of the version's declared `quotas[]`; a
`409 QUOTA_EXCEEDED` consumed nothing, and `QuotaRefusal::of` gives its `limit` and `used`, kn-dev
spec p6/08 C16), and for a task `complete_task`, `fail_task`, `heartbeat_task`. `request`
(`method` of `/{slug}/api/{segments…}`, each segment percent-encoded) and `request_path` (`method`
of `/{slug}{path}` for a percent-encoded `path` such as `/connected-app-grants`: the whole tenant
base, kn-identity's issuer routes too, kn-dev spec p8/06 R18) send one request, no paging. The
token goes only to `KN_MODULE_API_BASE`'s origin and no redirect is followed; `request_path`
refuses before any request a path that is not absolute, has an empty, `.` or `..` segment (also
`%2e`), an encoded `/` or `\` (`%2F`, `%5C`), a `\`, `?`, `#` or control character, or begins with
`/modules/`. `module_get(module, path, query)` and `module_bytes(module, path, query, max_bytes)`
send a `GET` to another module's route, `/{slug}/modules/{module}{path}` (kn-dev spec p8/05 C9,
p8/06 R7): JSON:API for `module_get`, any body for `module_bytes` (`ModuleBytes {content_type,
body}`, read up to `max_bytes`, a longer answer refused). They send only `GET`, check the module
id and the path like `request_path`, and the platform admits a delegated token only on a route
that declares `delegatedCallers` and that the calling install consented to
(`permissions.delegated.moduleRoutes`). The
token is valid for this call only and is never stored or logged. `None` when the call carries no
token (health, `ws`, `disabled`, `uninstalled`, a native module's own call). An installed native
call carries one. The client's deadline is the least of `KN_MODULE_API_TIMEOUT_MS` and the call's.

## Testing your module

Feature `testing` gives `kn_module::testing::TestPlatform`: a JWKS and a recording platform API on
`127.0.0.1`, which signs calls exactly as core does (`SignedCall`, with `Fault`s to break one
property) and records what the module sent. It is the code the conformance kit uses. Its record
API filters by an attribute or a lookup's id (`filter[field]`, and `filter[field][op]` with `eq`,
`neq`, `in`, `isnull`, `gt`, `gte`, `lt` or `lte`), merges an
update's attributes and relationships, and answers `409 UNIQUE_VIOLATION` for a field a test
declares with `set_unique(collection, field)`. Every write gives the record a fresh `meta.etag`,
and a `PATCH` with `If-Match` naming another tag answers `409 STALE_WRITE`
(`ClientError::Stale`, kn-dev spec p6/02 C21). A route call carries `route.ui` and
`CallOptions.settings` (`route_ui`, `omit_route_ui` change or drop the base). For a native module,
`SignedCall::installed_native()` or `CallOptions.installed_native` signs an installed native call
(`sub` the install id, with a token); `CallOptions.route_deadline` sets `route.deadline`. A port call
(`TestPlatform::port_call`) signs the `caller` claim core's broker sends for an install (`SERVICE`,
`source: "port"`, kn-dev spec p4/07 C7), or `CallOptions.caller` when set.

## Conformance (C26–C32)

Run `kn-conformance` (crate `crates/kn-conformance`, image `ghcr.io/kelta-io/kn-conformance`)
against your built module, or call kn-dev's reusable workflow `module-conformance.yml` from your
CI. Every check is listed in that crate's README.
