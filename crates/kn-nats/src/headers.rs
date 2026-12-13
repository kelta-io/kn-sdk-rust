//! Header names (spec p1/05 → Headers contract). The relay sets the first four; emitters
//! store the others with the message.

pub use kn_outbox::headers::{MSG_ID, ORG_NODE_ID, OUTBOX_SEQ, RELAY_SET, TENANT_ID};

/// W3C trace context of the writing request.
pub const TRACEPARENT: &str = "traceparent";

/// W3C trace state of the writing request.
pub const TRACESTATE: &str = "tracestate";

/// `<tenantId>:<collectionId>`, on `flow-publish` messages only (R24).
pub const MESSAGE_KEY: &str = "Kelta-Message-Key";
