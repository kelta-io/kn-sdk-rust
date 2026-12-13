use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The envelope of every event except `kv` writes and `flow-publish` bodies (spec p1/05 →
/// Envelope contract; `kn-protocol/schemas/events/platform-event.v1.schema.json`). The fields
/// serialize in this order.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformEvent<T> {
    /// A UUIDv7; also the message's `Nats-Msg-Id`.
    pub event_id: Uuid,
    /// `record.created`, `kn.config.changed`, … (the `event-types` catalog).
    pub event_type: String,
    /// The tenant of a tenant event; `None` (`null`) only on a platform event.
    pub tenant_id: Option<Uuid>,
    /// The org node the event is about (kn-dev spec p9/06 R36): `None` (`null`) exactly when
    /// `tenant_id` is; a tenant event always names a node of its tenant, the root (the tenant's
    /// own id) unless its emitter names another. Equal to the relay's `X-Org-Node-Id` (R37).
    #[serde(default)]
    pub org_node_id: Option<Uuid>,
    /// The writing request's id, or the flow execution's correlation id.
    pub correlation_id: Option<String>,
    /// The acting principal; `None` when none acts (never `system`).
    pub user_id: Option<Uuid>,
    /// When the event was made: RFC 3339 UTC with `Z`.
    pub timestamp: Timestamp,
    /// The family's payload.
    pub payload: T,
}

/// Who and why: the envelope fields an emitter supplies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventContext {
    /// The writing request's id (`meta.requestId` of its error bodies).
    pub correlation_id: Option<String>,
    /// The acting principal.
    pub user_id: Option<Uuid>,
    /// The org node the event is about (kn-dev spec p9/06 R36), filled by the emitter from its
    /// transaction; `None`: the tenant's root. Ignored on a platform event, which names none.
    pub org_node: Option<Uuid>,
}

impl<T: Serialize> PlatformEvent<T> {
    /// A new event with a UUIDv7 id, stamped now. A tenant event names `context.org_node`, else
    /// the tenant's root; a platform event names no node.
    pub fn new(event_type: &str, tenant_id: Option<Uuid>, context: &EventContext, payload: T) -> Self {
        Self {
            event_id: Uuid::now_v7(),
            event_type: event_type.to_owned(),
            tenant_id,
            org_node_id: tenant_id.map(|tenant| context.org_node.unwrap_or(tenant)),
            correlation_id: context.correlation_id.clone(),
            user_id: context.user_id,
            timestamp: Timestamp::now(),
            payload,
        }
    }

    /// The JSON bytes, keys in contract order.
    pub fn to_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }
}

/// Event types this crate's families use (`kn-protocol/schemas/events/event-types.v1.yaml`).
pub mod event_types {
    /// A record was created.
    pub const RECORD_CREATED: &str = "record.created";
    /// A record was updated.
    pub const RECORD_UPDATED: &str = "record.updated";
    /// A record was deleted.
    pub const RECORD_DELETED: &str = "record.deleted";
    /// A config row or platform resource changed.
    pub const CONFIG_CHANGED: &str = "kn.config.changed";
    /// An operator asked every process to rebuild one config collection (spec p2/41).
    pub const CONFIG_RELOAD: &str = "kn.config.reload";
    /// A cache entry must be evicted.
    pub const CACHE_INVALIDATED: &str = "kn.cache.invalidated";
}

/// The payload of `kn.cache.invalidated` on `kn.inval.<cache>.<key>`
/// (`kn-protocol/schemas/events/cache-invalidated.v1.schema.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheInvalidated {
    /// The cache.
    pub cache: String,
    /// The entry.
    pub key: String,
}

/// The server's `max_payload` the slim limit assumes until the process has connected once.
pub const DEFAULT_SERVER_MAX_PAYLOAD: usize = 1024 * 1024;

/// Room left under the server's `max_payload` for headers.
pub const PAYLOAD_HEADROOM: usize = 64 * 1024;

/// The largest event body an emitter may enqueue: `events.max-payload-bytes` when it is above
/// zero, else the server's `max_payload` minus 65 536 bytes, and 983 040 until the process has
/// connected once (spec p1/05 → Slim rule, Q23).
pub fn payload_limit(setting: u64, server_max_payload: Option<usize>) -> usize {
    if setting > 0 {
        return usize::try_from(setting).unwrap_or(usize::MAX);
    }
    server_max_payload
        .unwrap_or(DEFAULT_SERVER_MAX_PAYLOAD)
        .saturating_sub(PAYLOAD_HEADROOM)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::collections::BTreeMap;

    use super::*;
    use crate::config::{ConfigChange, ConfigChanged};

    /// kn-protocol's golden `examples/config-changed.tenant.json`, byte for byte.
    const CONFIG_TENANT_GOLDEN: &str = include_str!("../tests/golden/config-changed.tenant.json");
    /// kn-protocol's golden `examples/config-changed.platform.json`, byte for byte.
    const CONFIG_PLATFORM_GOLDEN: &str = include_str!("../tests/golden/config-changed.platform.json");
    /// kn-protocol's golden `examples/cache-invalidated.tenant.json`, byte for byte.
    const INVAL_GOLDEN: &str = include_str!("../tests/golden/cache-invalidated.tenant.json");

    #[test]
    fn envelope_matches_the_protocol_goldens() {
        for golden in [CONFIG_TENANT_GOLDEN, CONFIG_PLATFORM_GOLDEN] {
            let event: PlatformEvent<ConfigChanged> = serde_json::from_str(golden).unwrap();
            let bytes = event.to_bytes().unwrap();
            assert_eq!(String::from_utf8(bytes).unwrap(), golden.trim_end());
        }
        let event: PlatformEvent<CacheInvalidated> = serde_json::from_str(INVAL_GOLDEN).unwrap();
        assert_eq!(
            String::from_utf8(event.to_bytes().unwrap()).unwrap(),
            INVAL_GOLDEN.trim_end()
        );
    }

    #[test]
    fn new_event_is_v7_with_null_tenant_for_platform() {
        let payload = ConfigChanged {
            collection: "tiers".into(),
            record_id: Uuid::now_v7(),
            change: ConfigChange::Updated,
            version: None,
            changed_fields: vec!["name".into()],
            parents: BTreeMap::new(),
        };
        let event = PlatformEvent::new(event_types::CONFIG_CHANGED, None, &EventContext::default(), payload);
        assert_eq!(event.event_id.get_version_num(), 7);
        let json = String::from_utf8(event.to_bytes().unwrap()).unwrap();
        assert!(json.starts_with(r#"{"eventId":""#), "{json}");
        assert!(
            json.contains(r#""tenantId":null,"orgNodeId":null,"correlationId":null,"userId":null,"timestamp":""#),
            "{json}"
        );
        assert!(json.contains('Z'), "{json}");
    }

    /// Kn-dev spec p9/06 R36: a tenant event names the context's node, else the root; a platform
    /// event names none, whatever the context says; the key follows `tenantId`.
    #[test]
    fn org_node_round_trips() {
        let tenant = Uuid::now_v7();
        let node = Uuid::now_v7();
        let at = |org_node| EventContext {
            org_node,
            ..EventContext::default()
        };
        let named = PlatformEvent::new("record.updated", Some(tenant), &at(Some(node)), 1);
        assert_eq!(named.org_node_id, Some(node));
        let json = String::from_utf8(named.to_bytes().unwrap()).unwrap();
        assert!(
            json.contains(&format!(
                r#""tenantId":"{tenant}","orgNodeId":"{node}","correlationId""#
            )),
            "{json}"
        );
        let back: PlatformEvent<i32> = serde_json::from_str(&json).unwrap();
        assert_eq!(back, named);
        let root = PlatformEvent::new("record.updated", Some(tenant), &at(None), 1);
        assert_eq!(root.org_node_id, Some(tenant));
        let platform = PlatformEvent::new("kn.config.changed", None, &at(Some(node)), 1);
        assert_eq!(platform.org_node_id, None);
    }

    #[test]
    fn limit_default_from_server_info() {
        assert_eq!(payload_limit(0, None), 983_040);
        assert_eq!(payload_limit(0, Some(8 * 1024 * 1024)), 8 * 1024 * 1024 - 65_536);
        assert_eq!(payload_limit(4096, Some(8 * 1024 * 1024)), 4096);
    }
}
