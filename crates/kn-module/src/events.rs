//! Event deliveries (`POST /events/{key}`, kn-dev spec p4/10 C14; spec p4/05 C11–C13, Annex A).
//!
//! Delivery is at least once and order is not promised: the SDK dedupes on the delivery id that is
//! the `Idempotency-Key` (C23); a module orders by [`RecordEvent::occurred_at`].

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::answer;
use crate::call::{Call, CallContext, CallMeta};
use crate::endpoint::{Endpoint, Incoming};

/// One delivery of one event to a subscription (kn-dev spec p4/10 C14).
#[derive(Clone, Debug)]
pub struct Delivery {
    /// The delivery: the same on every attempt and on a replay (the `Idempotency-Key`).
    pub delivery_id: Uuid,
    /// This attempt's number, from 1; a replayed dead letter starts at 1 again.
    pub attempt: u32,
    /// The event.
    pub event: Event,
}

/// The event of a delivery, decided by its `type` (`record.*`), never by a member's presence
/// (kn-dev spec p4/10 C14).
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)] // One per call, moved into the handler once.
pub enum Event {
    /// `record.created`, `record.updated` or `record.deleted`.
    Record(RecordEvent),
    /// Any other `event-types` entry.
    Catalog(CatalogEvent),
}

/// A record entry's event (kn-protocol `event-delivery.v1` `$defs/recordEvent`, C14).
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordEvent {
    /// The event's id.
    pub id: Uuid,
    /// The event's type: `record.created`, `record.updated` or `record.deleted`.
    #[serde(rename = "type")]
    pub event_type: String,
    /// When it happened.
    pub occurred_at: jiff::Timestamp,
    /// Who caused it; `None` when the platform did.
    pub user_id: Option<Uuid>,
    /// The record as the install's principal reads it (on a slim event, only `type` and `id`).
    pub record: EventRecord,
    /// `created`, `updated` or `deleted`.
    pub change: Change,
    /// The fields an update changed that the principal reads.
    #[serde(default)]
    pub changed_fields: Vec<String>,
    /// Before an update, the values the principal reads.
    #[serde(default)]
    pub previous: Option<RecordValues>,
    /// `true` when the event was too large for the stream: read the record with the call's token.
    #[serde(default)]
    pub payload_omitted: bool,
    /// The record's node after the write; a delete names the node it had (kn-dev spec p9/06
    /// R40, R47). `None` from a platform that does not name it yet.
    #[serde(default)]
    pub org_node_id: Option<Uuid>,
}

/// A catalog entry's event (kn-protocol `event-delivery.v1` `$defs/catalogEvent`, C14).
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogEvent {
    /// The event's id.
    pub id: Uuid,
    /// The event's type: an `event-types` entry.
    #[serde(rename = "type")]
    pub event_type: String,
    /// When it happened.
    pub occurred_at: jiff::Timestamp,
    /// Who caused it; `None` when the platform did.
    pub user_id: Option<Uuid>,
    /// The payload the entry's `inputSchema` describes.
    #[serde(default)]
    pub payload: Value,
    /// The node the event is about (kn-dev spec p9/06 R40); `None` from a platform that does not
    /// name it yet.
    #[serde(default)]
    pub org_node_id: Option<Uuid>,
}

/// A record in a record event (C14).
#[derive(Clone, Debug, Deserialize)]
pub struct EventRecord {
    /// The collection name.
    #[serde(rename = "type")]
    pub collection: String,
    /// The record's id.
    pub id: String,
    /// The fields the principal reads (absent on a slim event).
    #[serde(default)]
    pub attributes: Option<Map<String, Value>>,
    /// The to-one references the principal reads (absent on a slim event).
    #[serde(default)]
    pub references: Option<Map<String, Value>>,
}

/// A record's values before an update (C14).
#[derive(Clone, Debug, Deserialize)]
pub struct RecordValues {
    /// The fields.
    #[serde(default)]
    pub attributes: Map<String, Value>,
    /// The to-one references.
    #[serde(default)]
    pub references: Map<String, Value>,
}

/// What a record event did (C14).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Change {
    /// `created`.
    Created,
    /// `updated`.
    Updated,
    /// `deleted`.
    Deleted,
}

/// Why a delivery was not handled (kn-dev spec p4/10 C14).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryError {
    /// Try again later: `503`, the platform retries.
    Retry,
    /// Never: `422`, a dead letter at once (spec p4/05 C13).
    Refuse,
}

impl crate::module::Builder {
    /// Registers the handler of the `http` subscription `key` (kn-dev spec p4/10 C14). A delivery
    /// for a key with no handler is `404` (C9 (1)).
    #[must_use]
    pub fn subscription<F, Fut>(mut self, key: impl Into<String>, handler: F) -> Self
    where
        F: Fn(Call<Delivery>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), DeliveryError>> + Send + 'static,
    {
        let key = key.into();
        let handler = Arc::new(handler);
        let endpoint: Endpoint = Arc::new(move |incoming: Incoming| {
            let handler = handler.clone();
            Box::pin(async move { delivery_call(incoming.ctx, &incoming.body, &*handler).await })
        });
        match self.registry.subscriptions.entry(key) {
            std::collections::btree_map::Entry::Occupied(entry) => {
                let key = entry.key();
                self.problems.push(format!("subscription `{key}` is registered twice"));
            }
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(endpoint);
            }
        }
        self
    }
}

/// The members of a delivery the SDK reads (kn-protocol `event-delivery.v1`), leniently (C3).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeliveryBody {
    delivery_id: Uuid,
    attempt: u32,
    event: Value,
    #[serde(default)]
    settings: Option<Map<String, Value>>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

/// The event of `value`, by its `type`.
fn event_of(value: Value) -> Option<Event> {
    let is_record = value.get("type")?.as_str()?.starts_with("record.");
    if is_record {
        serde_json::from_value(value).ok().map(Event::Record)
    } else {
        serde_json::from_value(value).ok().map(Event::Catalog)
    }
}

async fn delivery_call<F, Fut>(ctx: Arc<CallContext>, body: &[u8], handler: &F) -> Response
where
    F: Fn(Call<Delivery>) -> Fut,
    Fut: Future<Output = Result<(), DeliveryError>>,
{
    let Ok(parsed) = serde_json::from_slice::<DeliveryBody>(body) else {
        return answer::empty(StatusCode::BAD_REQUEST);
    };
    let Some(event) = event_of(parsed.event) else {
        return answer::empty(StatusCode::BAD_REQUEST);
    };
    let delivery = Delivery {
        delivery_id: parsed.delivery_id,
        attempt: parsed.attempt,
        event,
    };
    let meta = CallMeta {
        settings: parsed.settings.unwrap_or_default(),
        timeout: parsed.timeout_ms.map(Duration::from_millis),
        run_id: None,
        visit_id: None,
        ..CallMeta::default()
    };
    match handler(Call::new(ctx, meta, delivery)).await {
        Ok(()) => answer::empty(StatusCode::NO_CONTENT),
        Err(DeliveryError::Retry) => answer::retry_later(),
        Err(DeliveryError::Refuse) => answer::empty(StatusCode::UNPROCESSABLE_ENTITY),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::json;

    use super::*;
    use crate::actions::test_support::install_context;
    use crate::endpoint::Target;
    use crate::module::Registry;

    fn delivery_body(event: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "deliveryId": "7d0e7c0a-3b1f-5c58-9a44-0c8f6c1f2b10",
            "subscription": "orders-changed",
            "attempt": 2,
            "event": event,
            "settings": {"region": "eu"},
            "timeoutMs": 10000,
            "laterMember": "ignored",
        }))
        .unwrap()
    }

    fn record_event() -> Value {
        json!({
            "id": "0193f5a2-7c1e-7b3a-9f10-2d4c5e6f7a8b",
            "type": "record.updated",
            "occurredAt": "2026-11-12T10:00:00.123Z",
            "userId": "0193f59f-0000-7000-8000-000000000001",
            "orgNodeId": "0193f59f-0000-7000-8000-0000000000aa",
            "record": {"type": "orders", "id": "o-1", "attributes": {"status": "paid"}, "references": {}},
            "change": "updated",
            "changedFields": ["status"],
            "previous": {"attributes": {"status": "open"}, "references": {}},
            "payloadOmitted": false
        })
    }

    async fn seen(body: Vec<u8>) -> (StatusCode, Option<Delivery>) {
        let slot = Arc::new(std::sync::Mutex::new(None));
        let keep = slot.clone();
        let response = delivery_call(install_context(), &body, &move |call: Call<Delivery>| {
            *keep.lock().unwrap() = Some(call.into_body());
            async { Ok(()) }
        })
        .await;
        let delivery = slot.lock().unwrap().take();
        (response.status(), delivery)
    }

    /// C14: the event's kind follows its `type`, never a member's presence.
    #[tokio::test]
    async fn record_and_catalog_by_type() {
        let (status, delivery) = seen(delivery_body(record_event())).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let delivery = delivery.unwrap();
        assert_eq!(delivery.attempt, 2);
        let Event::Record(record) = delivery.event else {
            panic!("a record event")
        };
        assert_eq!(record.change, Change::Updated);
        assert_eq!(record.record.collection, "orders");
        assert_eq!(record.changed_fields, vec!["status".to_owned()]);

        // A catalog event that happens to carry a `record` member is still a catalog event.
        let catalog = json!({
            "id": "0193f5a3-1111-7222-8333-444455556666",
            "type": "acc-billing.invoice-paid",
            "occurredAt": "2026-11-12T10:00:01Z",
            "userId": null,
            "orgNodeId": "0193f59f-0000-7000-8000-0000000000aa",
            "record": {"type": "orders", "id": "o-1"},
            "change": "updated",
            "payload": {"invoice": "INV-17"}
        });
        let (status, delivery) = seen(delivery_body(catalog)).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let Event::Catalog(catalog) = delivery.unwrap().event else {
            panic!("a catalog event")
        };
        assert_eq!(catalog.payload, json!({"invoice": "INV-17"}));
        assert_eq!(catalog.user_id, None);

        // A `record.*` type without the record members is not a record event: 400.
        let mut slim = record_event();
        slim.as_object_mut().unwrap().remove("record");
        assert_eq!(seen(delivery_body(slim)).await.0, StatusCode::BAD_REQUEST);
    }

    /// C14, C9 (1): a key with no handler names no endpoint, so the router answers `404`.
    #[test]
    fn unknown_key_is_404() {
        let mut registry = Registry::default();
        let endpoint: Endpoint = Arc::new(|_incoming| Box::pin(async { answer::empty(StatusCode::NO_CONTENT) }));
        registry.subscriptions.insert("orders-changed".to_owned(), endpoint);
        let known = Target::parse(&http::Method::POST, "/events/orders-changed").unwrap();
        let unknown = Target::parse(&http::Method::POST, "/events/other").unwrap();
        let lookup = |target: &Target| match target {
            Target::Delivery(key) => registry.subscriptions.contains_key(key),
            _ => false,
        };
        assert!(lookup(&known));
        assert!(!lookup(&unknown));
    }

    /// C14: `Ok` `204`, `Retry` `503`, `Refuse` `422`; a malformed body `400`.
    #[tokio::test]
    async fn answer_mapping() {
        for (outcome, status) in [
            (Ok(()), StatusCode::NO_CONTENT),
            (Err(DeliveryError::Retry), StatusCode::SERVICE_UNAVAILABLE),
            (Err(DeliveryError::Refuse), StatusCode::UNPROCESSABLE_ENTITY),
        ] {
            let response = delivery_call(
                install_context(),
                &delivery_body(record_event()),
                &move |_call: Call<Delivery>| async move { outcome },
            )
            .await;
            assert_eq!(response.status(), status);
        }
        let response = delivery_call(install_context(), b"[]", &|_call: Call<Delivery>| async { Ok(()) }).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
}
