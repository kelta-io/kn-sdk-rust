//! The message headers the relay sets (spec p1/05 → Headers contract). An emitter never sets
//! them: [`crate::Headers`] refuses these names.

/// The message id: the event's `eventId` (a UUIDv7 for messages without an envelope). JetStream
/// drops a second message with the same id inside the stream's duplicate window.
pub const MSG_ID: &str = "Nats-Msg-Id";

/// The outbox row's tenant, on every tenant event; absent on a platform event.
pub const TENANT_ID: &str = "X-Tenant-Id";

/// The outbox row's org node, on every tenant event; absent on a platform event (kn-dev spec
/// p9/06 R37). A consumer refuses a message whose value differs from the envelope's `orgNodeId`.
pub const ORG_NODE_ID: &str = "X-Org-Node-Id";

/// The outbox row's `seq`, decimal. Internal: compare two values for the same record only.
pub const OUTBOX_SEQ: &str = "Kelta-Outbox-Seq";

/// The names the relay sets on every message it publishes.
pub const RELAY_SET: [&str; 4] = [MSG_ID, TENANT_ID, ORG_NODE_ID, OUTBOX_SEQ];
