# kn-audit

Audit events for every Kelta Next service (kn-dev spec p2/11, p10/19): the payload and catalog types, the
digest, the capacity view, the pending records and the source's `enqueue`, plus the tamper-evident store's
pure functions.

- `event`: `AuditEvent`, `Actor` (`Actor::from_credential` is the one constructor a request-driven producer
  uses: the `actor.kind` follows the verified `amr`), `Target` (`Target::record`, `Target::flow_run`), and the
  checks a received event passes (`check_received`).
- `catalog`: the audit entries of kn-protocol's `event-types`; a tenant's `custom.*` name resolves to the
  `CUSTOM` template (`catalog::resolve`), its facts being the tenant's row.
- `leaf`, `merkle`, `block`, `canonical`: the leaf hash of a stored row, RFC 6962 roots, the block hash and
  signature, RFC 8785 canonical JSON. Golden vectors: kn-protocol `schemas/events/examples/audit-leaf.golden.json`.
- `verify`: bytes in, a verdict out, no database and no network (`verify_chain`, `Walker` with `sample_rows`,
  `verify_bundle`). `kn audit verify <dir>` runs it over an export; build it from source to verify as an auditor.

Security path: changes here need a code owner's review (`.github/security-paths.yaml`).
