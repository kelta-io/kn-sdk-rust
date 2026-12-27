# Config type schemas

Conventions for the JSON Schema of every config type (kn-dev spec
[p2/08](https://github.com/kelta-io/kn-dev/blob/main/specs/p2/08-config-schemas-graph.md)). A
config type is a system collection with `kind: "config"` and `tenancy: "tenant"`; a config item
is one of its rows in one tenant. kn-core generates one schema per type from its collection
definition. That schema is the one source for the write validator, the admin editor, the config
tree's file format, the MCP and CLI descriptors, the `@kn/sdk` types and the dependency graph.

| File | What |
|---|---|
| `config-type-schema.v1.schema.json` | The meta-schema: what a generated config type schema may contain. Its `examples` are two generated schemas |
| `config-graph.v1.schema.json` | The config read API's JSON:API documents (spec p2/40 S4–S6, S9): the `config-graphs` singleton (root), the dependants and dependencies collections, the `config-types` and `config-items` resources, provenance, node, edge |
| `config-field-change.v1.schema.json` | P2/19 current-authorized historical difference with closed explicit presence; absent and present-null differ. Wire shape only; editor/history runtime and current projection are still pending |
| `config-plan.v1.schema.json` | The plan, apply and approval documents of `openapi/core/config-plans.yaml` (spec p2/31) |
| `31-plan-digest-vectors.json` | Test vectors of the plan and base digests (below) |
| `canonical-vectors.json` | Test vectors of the canonical serialization (compact and pretty) |
| `types/<type>.v<N>.schema.json` | The generated schema of each core config type (added when kn-core builds slice p2/08; kn-core's test fails when one differs from the generator's output) |

## The item form

An item outside the database (the items API, a config-tree file, a bundle, a plan) is its
**item form**:

1. Attributes only: no `id`, `type`, `tenantId`, `relationships` or JSON:API wrapper.
2. Left out: the four audit fields, every system-maintained (`readOnly`) and derived
   (`x-kn-derived`) value. A config type has no server-only field, so no secret is ever in an
   item.
3. A reference holds its target's **natural key**, never a UUID.
4. A `null` attribute is left out; a `null` inside a JSON value is kept.
5. Explicit values are kept, even when equal to the default.
6. It validates against its type's schema.

An item is addressed by `(type, natural key)`. The natural key is the `x-kn-natural-key` parts
joined by `x-kn-natural-key-separator`; a reference part contributes its target's key; an array
part is its elements sorted and joined by `,` (spec p1/03 R30). Keys are compared, never parsed.

## Schema shape

`$schema` 2020-12; `$id` `https://schemas.kelta.io/<repo>/…/<type>.v<N>.schema.json` (core:
`…/kn-protocol/schemas/config/types/<type>.v<N>.schema.json`); `title` and `description` from
the definition; `type: object`; `additionalProperties: false`; `required`; one property per
field; `readOnly: true` at the root when the API refuses writes. Field types map to JSON Schema
types (`STRING` → `string`, `INTEGER` / `LONG` → `integer` with their bounds, `DOUBLE` →
`number`, `BOOLEAN` → `boolean`, `DATE` / `DATETIME` → `string` with `format`, `JSON` → any
value or a `$ref`, `LOOKUP` / `MASTER_DETAIL` → `string` with `x-kn-ref`). Later field types map
through their storage type.

**Self-contained.** A schema embeds every kn-protocol schema its properties `$ref` under
`$defs`, keyed by file name without `.schema.json`, with its own `$id`; the `$ref` keeps the
`$id` URI. Any 2020-12 validator compiles a type's schema alone. Schemas reached through
`x-kn-schema-from` belong to the referenced row and are not embedded.

## The `x-kn-` vocabulary

Annotations only: none changes what validates. Any of them may appear at any depth, including
inside the embedded schemas. `validate.mjs` registers them with ajv.

| Keyword | Where | Value | Meaning |
|---|---|---|---|
| `x-kn-type` | root | type name | the config type |
| `x-kn-package` | root | `core`, `module:<id>` | the package that defines the type |
| `x-kn-natural-key` | root | field names | the natural key's parts |
| `x-kn-natural-key-separator` | root | string | joins the parts (always written) |
| `x-kn-display-field` | root | field name | the label field |
| `x-kn-personal` | root | field name | an item with a non-null value here is one user's: never in a config tree |
| `x-kn-node` | root | field name | an item with a non-null value here is one org node's (kn-dev spec p9/08 C14): never in a config tree |
| `x-kn-order` | property | integer | the field's position in its definition (canonical serialization sorts keys) |
| `x-kn-field-type` | property | field-type key | the field-types catalog entry |
| `x-kn-ref` | string property or array items | `{type, by, scope, onDelete}`, optionally `within: "self"` | a reference: the natural key of an item of `type` (`scope: platform`: a platform row); `by: id` stored as its UUID, `by: key` stored as the key; `onDelete` `restrict` (a delete of the target answers `409 IN_USE`) or `cascade`. `within: "self"`: the value is only the last part of the target's key, the referencing item being the rest (a collection naming its own field, `<collection>.<value>`) |
| `x-kn-schema-from` | property | `{ref, pointer}` | the value validates against the schema at `pointer` in the row the sibling reference `ref` names |
| `x-kn-immutable` | property | `true` | refused if changed after create |
| `x-kn-unique` | property | `true` | unique within the type |
| `x-kn-derived` | property | `true` | computed from other attributes; never in the item form |
| `x-kn-env` | any property or subschema | `true` | environment-specific: the tree keeps it in the per-environment overlay |
| `x-kn-replace-on-change` | property | `true` | a plan replaces the item when this attribute changes (spec p2/31 R16); read only by the plan, never by a write |
| `x-kn-filled` | property | `true` | a hook fills this attribute: omitted from a file, a plan keeps the stored value (spec p2/31 R12) |
| `x-kn-access` | property | `true`, or `{when: {pointer, in}}` | a change of this attribute changes access: an access step of a plan (spec p2/31 R21), and a PAT writes it only with the tenant's consent (kn-dev spec p3/05 C10). The object form counts only a change where the old or the new value has one of the `in` values at the RFC 6901 `pointer` into it: a flow's `trigger` is an access attribute when either side's `/type` is `webhook` (kn-dev spec p3/14 C1) |
| `x-kn-grants` | root | `true` | every item of this type is an access grant: an access step of a plan (spec p2/31 R21) |
| `x-kn-widget` | property | control key | an editor control other than the field type's renderer: `formula.boolean` (spec p2/16), `field-names` (a string array: a multi-select of the context collection's fields), `field-map` (an object keyed by the context collection's field names, one generated control each; kn-dev spec p3/13 C10), `template-key` (a string: a select of the tenant's `message-templates` keys, one option per key labelled with the `name` of the variant the tenant's default locale chooses, and a "New template" link to the generic editor; kn-dev spec p3/10 C15) and `template-variables` (an object: one generated control per variable of that variant of the key its `x-kn-template-from` sibling names, with its schema and `required`; a JSON object editor while the key is dynamic) |
| `x-kn-collection-from` | property with `x-kn-widget` `field-names` or `field-map` | sibling member name | the sibling whose value names the context collection of that widget (kn-dev spec p3/13 C10); without it the context is the form's own (a trigger's collection) |
| `x-kn-template-from` | property with `x-kn-widget` `template-variables` | sibling member name | the sibling whose value is the template key whose variables the widget generates (kn-dev spec p3/10 C15) |
| `x-kn-contrast-pairs` | root of `ui-theme-tokens.v1` | `[{fg, bg, min}]` | the token pairs a theme must keep at a WCAG 2.x contrast of at least `min` in each mode (kn-dev spec p2/23); kn-core reads it from the schema, @kn/ui's `CONTRAST_PAIRS` equal it |
| `x-kn-chart-contrast` | root of `ui-theme-tokens.v1` | `{bg, min}` | the contrast every colour of a theme's optional `chart` palette must reach against that mode's `bg` token (kn-dev spec p2/43 R34, WCAG 1.4.11); kn-core reads it from the schema, @kn/ui's `CHART_MIN_CONTRAST` equals it |
| `x-kn-check`, `x-kn-placeholder` | setting definition schemas | — | spec p1/04 (unchanged) |

Not keywords, on purpose:

- **Provenance** (`core`, `module:<id>`, `bundle:<name>`, `tenant`, `platform`) belongs to an
  item, not to a type: the items API and the graph serve it per item, with `modified`,
  `personal` and `inTree`.
- **Secret references** are `x-kn-ref` to the vault's `credentials` config type (Phase 3), `by:
  key`: the tree holds credentials by name, the secret stays in the vault.
- **Discriminators**: a reference whose target depends on a sibling value sits inside a
  `oneOf` / `if`-`then` branch; only the branches the value matches count.

## Plan and base digests

Spec p2/31 R24. Each is the lower-case hex SHA-256 of an ASCII domain followed by the canonical
compact JSON of one object: nothing frames the two, the domain ends in NUL.

- **Plan** (`kn-config-plan\0v1\0`): `{tenantId, treeDigest, baseDigest, environment, mode,
  touchesAdministrators, steps}`, plus `bundleDigest` for a bundle plan. A step is `{action, type,
  key, itemHash, destructive, blocked, sharedLock, ddlHash, cascadeHash}`: `itemHash` the SHA-256
  of the canonical compact desired item form (empty string for a delete), `ddlHash` and
  `cascadeHash` the SHA-256 of the canonical compact `ddl` and `cascade` lists. No displayed
  value is hashed, and `selfLockout` and `unwritable` depend on the caller, so they stay out.
- **Base** (`kn-config-base\0v1\0`): `{items, schemas, sources, packages}`: `items` every
  non-personal item as `{type, key, provenance, modified, contentHash}`, `contentHash` the SHA-256
  of the canonical compact item form; `schemas` each type's `{type, schemaHash}`; `sources` the
  resolved schema closure of schema-from sources, setting definitions included; `packages` each
  install's `{key, version, hash}`. Every list is sorted by its natural order. Records are not
  covered.

`31-plan-digest-vectors.json` fixes the framing.

## Bundles

Kn-dev spec p2/36; `bundle.v1.schema.json`, `36-bundle-vectors.json`.

- **Container** (R1, R4): a gzip-compressed POSIX ustar, `*.kn-bundle.tgz`, of regular files only:
  `bundle.json`, `tree/<sealed config tree>` (with `tree/config-tree.json`) and
  `seed/<collection>/k~<seed key>.json`. A reader refuses any other entry type (symlink, hard
  link, device, FIFO, a pax global header), a pax extended header with a record other than one
  `path` or with no regular file after it, an absolute path, a `..` or `.` segment, a duplicate, and a path outside
  those three, and stops while it reads once the unpacked bytes pass `bundle.max-unpacked-bytes`
  or the entries pass `bundle.max-files`, so a gzip bomb ends early. Directory entries are
  accepted and ignored.
- **Pack** (R21): entries sorted by unsigned UTF-8 path bytes; one 512-byte ustar header each
  (name, or prefix and name split at a `/` past 100 bytes; a path no split holds gets a pax
  extended header first: type `x`, name `PaxHeader`, one record `<length> path=<path>\n`, and the
  entry's own name is the path's first 100 bytes; mode `0000644`, uid and gid `0000000`,
  mtime `00000000000`, type `0`, magic `ustar\0`, version `00`, empty link, user and group
  names, device numbers `0000000`, the checksum as six octal digits, NUL, space), the content
  padded to 512, then two zero blocks. gzip with no name, mtime 0, XFL 0 and OS 255.
  `bundle.json` and seed files are canonical pretty JSON with a final newline. One input gives one
  tar and, per writer, one file hash: the vectors fix the uncompressed tar's SHA-256, since two
  deflate implementations need not agree byte for byte.
- **Bundle digest** (`kn-config-bundle\0v1\0`): the canonical compact JSON of `{manifest,
  seed}`, `seed` the request's records sorted by `collection`, then `key` (empty without seeds).
  A bundle plan adds it to the plan digest as `bundleDigest`.
- **Seed id** (R17): the RFC 9562 UUIDv5 of namespace `f8264738-a946-42b9-87f1-c5c6fdb2c4e4` and
  the UTF-8 bytes `<bundle name> NUL <collection> NUL <seed key>`.

## Canonical serialization

Keys sorted by Unicode code point at every level (not by UTF-16 unit), arrays in order, strings
escaped as Jackson does (`\"`, `\\`, `\b`, `\t`, `\n`, `\f`, `\r`, other control characters as
upper-case `\u00XX`, everything else as is, UTF-8), integers as digits, other numbers as Java's
`Double.toString` (`100.0`, `0.5`, `1.0E7`, `1.0E-4`). This is kn-core's `core_model::canonical`
(the provenance content hash). Two layouts:

- **compact**: no whitespace (the hash input);
- **pretty**: compact re-indented: a newline and two more spaces after `{` and `[`, a newline
  after `,`, a newline before `}` and `]`, `": "` between key and value, `{}` and `[]` when
  empty, LF line ends and one final newline. Nothing else differs from compact.

Schemas are served and published in pretty form; config-tree files use it. `canonical-vectors.json`
holds the shared vectors.

## Versioning

`N` in `$id` starts at 1 and increments on a breaking change: a property removed or renamed; a
type, `enum`, length or range narrowed; an optional property made required; a reference's
target changed; the natural key changed. Additive changes keep `N`. A server serves the current
schema of each type; a config tree's manifest records the `$id` of each type it holds.

## Adding a config type

1. Declare the collection with `kind: "config"`, its natural key and every reference
   (`LOOKUP` / `MASTER_DETAIL` by id, `STRING` with `reference` by key, `x-kn-ref` inside a JSON
   field's schema).
2. No server-only field (a secret is a vault credential, referenced by key); a per-user field is
   the collection's `personalField`; environment-specific values are marked; computed values
   are `derived`.
3. kn-core generates the schema here under `types/` (`KN_UPDATE_DOCS=1`; `kn-core/schemas` is
   a link to this directory's parent) and its test fails when its generated schema differs, so
   the change to the type and to this file land in one PR.
4. A writable type adds its builder to kn-dev's `acceptance/metadata-contract/`.

### Picklists (p2/15)

`fields.picklist` embeds `metadata/picklist-options.v1`: either ordered local `values`
with optional `restricted`, or a tenant natural-key `global` reference to `global-picklists`.
Global sources allow no local overrides. Labels default to machine values, `active` and
`restricted` default true. Option machine values are exact, case-sensitive and unique;
config validation enforces uniqueness and source/dependency membership. Config edits do
not rewrite records. Record updates may retain their own inactive selections but cannot
newly select inactive values. Dependency checks use the merged record and reject a
controller-only change atomically if dependent selections would become invalid.

`x-kn-ref.within` also accepts `{ "attribute": "collectionId" }`: resolve that reference
attribute of the owning item to the first natural-key part of the target, then combine
with the supplied final part using the target's key composer. Never split composed keys.
Only tenant references by key allow `within`; package validation verifies the named
attribute references the first key part's type. Existing `within: "self"` is unchanged.

`x-kn-ref.within` also accepts `{ "member": "collection" }` (kn-dev spec p3/07 C2): the first
natural-key part is the value of that sibling member, in the object that holds the reference
or, for an array item, in the object that holds the array. The member is itself a tenant
reference by key to the first part's type (a record trigger's `config.collection`, whose
`fields` items are field names of that collection). An absent member is skipped: the config
schema's `required` answers for it. A member that names no row leaves the reference
unresolved, so it is `400 reference` like a missing target.

`PICKLIST` uses string storage (`picklist` alias/renderer, exact search).
`MULTI_PICKLIST` uses string storage with `storageConfig.many: true`
(`multi_picklist` alias/renderer, exact search), retaining array order and rejecting
nonstring or duplicate record items. Its operator/operand matrix is published on field
descriptors and documented in `openapi/core/records.yaml`.


## P2/20 configuration export wire

`config-export.v1.schema.json` publishes the approved20 operation result, request, manifest,
file records, env overlays/placeholders and effective annotation plan. kn-core implements
snapshot admission and the codec; `kn config export` verifies and publishes the tree.
`openapi/core/config-exports.yaml` pins the
authenticated POST; current active nonportal VIEW_SETUP AND CUSTOMIZE_APPLICATION AND all
selected READ/exposure/field authority are required. No complete visibility means whole
refusal. Current missing/foreign/hidden root behavior remains authoritative;422
ROOT_NOT_EXPORTABLE applies ONLY to an existing already-disclosable non-tree root.

Request closure is absent when roots is omitted (whole tree); explicit roots[] means none.
Explicit roots default exact. Canonical Manifest.selection always records the effective
closure, environment(default `default`), sorted excludes and roots when explicit; no extra
root expansion from shared dependencies. dependants-with-dependencies freezes reverse closure
from roots FIRST, then adds forward closure; never reverse again from newly added shared
nodes. Missing/deferred package dependencies become authorized externalRequirements. No
undeclared type enum or UUID fallback; future registered CONFIG types use the same mechanism.

Manifest fields are CLOSED: formatVersion, selection, types(type→{schemaId,schemaHash}),
items(type,key,file), externalRequirements(type,key), files(path,bytes,sha256), annotations.
No tenant/source-instance UUID, timestamps, aggregate digest or own-file metadata is portable.
Data inventory excludes config-tree.json; aggregate digest INCLUDES it once. Manifest-only is
semantic empty export, not an empty frame. API id==attributes.digest. Files are complete UTF8
texts including manifest, sorted unsigned UTF8 path bytes, bytes count actual UTF8 octets;
raw sidecars preserve CRLF/empty strings. Generic JSON Schema cannot enforce cross-file byte
counts/digests, exact inventory, uniqueness/case-fold/prefix collisions, graph closure or
annotation resolution: the production strict codec MUST, before response/CLI publication.

Digest: SHA256(exact ASCII `kn-config-tree` NUL `v1` NUL, BE-u64 filecount, then per sorted file
BE-u64 path-byte-length/pathbytes + BE-u64 content-byte-length/contentbytes). Hash raw bytes,
not hashes/hex or JSON:API wrapper. No normalization, newline conversion, locale ordering,
second decoding or checked-integer overflow. The copied20-export-codec-vectors.json is BYTE
IDENTICAL to approved Dev224: its digest vectors prove hash framing ONLY, not semantic trees.
20-sidecar-hash-vectors.json separately binds ASCII `kn-config-sidecar` NUL `v1` NUL then three
BE-u64-length/UTF8 fields(type,key,pointer). No hashed natural item key substitutes.

Short item paths use `<type>/k~<key>.json` with literal ASCII letters, digits, `_`, `-` and
`.`; remaining UTF8 bytes use uppercase `%HH`. Keys with uppercase ASCII letters append `~`
and a lowercase hexadecimal bitmap of uppercase ASCII letter positions (first ASCII letter
is bit0, ignoring nonletters). This preserves case-fold uniqueness. If the payload exceeds180
bytes, use the original encoding (only lowercase ASCII/digits/_/- literal) in maximal
180-byte token-aligned chunks: `<type>/k~<chunk1>/.../k~<chunkN>/item.json` for multiple chunks.
Readers also accept the original short paths. Each chunk is prefixed, with max8192 ASCII
bytes/64chunks; never split an escape, normalize Unicode or permit a device/traversal alias.
Type directories also need reserved-name validation. Env leaf `environments/e~<label>.json`, label lowercase
`[a-z][a-z0-9-]{0,62}`. Sidecars `sidecars/s~<64lowerhex>.EXT`, EXT lowercasealnum1..12.
The coarse wire path regex alone is NOT canonical-path or filesystem admission.

FieldSpec.sidecar:{extension} and generated x-kn-sidecar use the SAME bounded annotation.
Only resolved authored string values externalize, ALWAYS including empty; actual null is not
a string. Core owns actual template html→html/text→txt and formula.expression→formula producer
annotations plus generated-schema conformance in the same implementation change; current
unmodified generated config types do not falsely claim that producer already exists. No
per-type exporter switch, content-length heuristic, rendered template/Cedar or future engine.
Schema-from/conditional branches are resolved on ORIGINAL logical values. First extract
outermost x-kn-env preserving root/array/property presence, then sidecar externalization;
literal marker-shaped data outside the declared plan remains data. Hydrate exact existing
positions once, restore env before sidecars inside it, never invent array slots/object paths
or recursively interpret restored marker-shaped authored JSON.

Annotation {type,key,pointer,kind:'env'|'sidecar',schemaHash,resolvedSources,sidecarPath?} is
closed. sidecarPath exists IFF kind=sidecar. Both kinds at one pointer are allowed in env→
sidecar order, same-kind duplicates refuse. schemaHash is DISTINCT from static08 types[type]
.schemaHash: SHA256 over08 canonical compact {typeSchemaHash,resolvedSources}. Sources contain
closed(type,key,pointer,schemaHash,contentHash) entries sorted unsigned UTF8 tuple, complete
same-snapshot bounded transitive closure, no duplicates/cycles/unauthorized source; contentHash
hashes canonical logical source JSON. Rehydrate then validate08 logical schema/natural key,
recompute the identical effective hash and plan; changing source annotations cannot reuse an
old plan. No raw server-only data or UUID lookup fallback. No change to08 top-level null elision.

Eight `export.*` platform-only definitions are published in `packages/core/platform/setting-definitions.json`
with a Core manifest namespace excerpt (not an invented system module or replacement full manifest); they
match approved20 minimum/default/ceiling exactly and introduce no authority. Runtime must
count bounded source/graph/schema/item/file work and final JSON-escaped response, not fetch_all
then truncate; limit failures503 EXPORT_LIMIT_EXCEEDED with only safe limit key. Typed errors
also include422 unresolved-reference/path and403 incomplete-visibility, never hidden labels
or partial files. New definitions/Protocol do not claim current Core runtime reads them.

The CLI must verify whole file set before ONE exclusive same-volume native publication,
using anchored handles/private container+inner tree and identity-safe cleanup. Linux/macOS/
Windows remain REQUIRED; NEW safe Windows capability/dependency work and native race/flush/
reparse/long-path/ambiguous-outcome proof are pending. No existing-destination replacement,
path-joined fallback, recursive cleanup of substituted path, secret args or retry of ambiguous
publication. SDK purpose-scoped RO-RR/no-query-before-utility-guards/current-field authority
and universal all-writer/destructive ACCESS EXCLUSIVE prefix remain mandatory prerequisites;
these wire schemas do not implement or dilute X01–X12/PG/PgBouncer/pool1/deployed proofs.
