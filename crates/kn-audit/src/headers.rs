//! The audit headers of an outbox message (`kn-protocol` `asyncapi/internal.v1.yaml`, `auditEvent`).

/// The service that emitted the event; required, and in the entry's `producers`.
pub const PRODUCER: &str = "Kelta-Audit-Producer";
/// The payload's contract; required.
pub const SCHEMA_VERSION: &str = "Kelta-Audit-Schema-Version";
/// `<homeTenantId>:<userId>` of a platform admin acting in a tenant.
pub const PLATFORM_ACTOR: &str = "Kelta-Audit-Platform-Actor";
