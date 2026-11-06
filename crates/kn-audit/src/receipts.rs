//! The read-only receipt lookup (`kn-protocol` `schemas/internal/audit-receipt-lookup.v1.schema.json`).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::capacity::StorageState;
use crate::digest::Digest;

/// The most items of one lookup.
pub const MAX_ITEMS: usize = 500;

/// One event asked about.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LookupItem {
    /// The event.
    pub event_id: Uuid,
    /// Its digest, lower-case hex.
    pub digest: String,
}

/// `POST /internal/audit-receipts/lookup`: one tenant, one source, at most [`MAX_ITEMS`] items. An
/// empty one asks for the storage states alone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LookupRequest {
    /// The tenant.
    pub tenant_id: Uuid,
    /// The producer asking.
    pub source: String,
    /// The events.
    pub items: Vec<LookupItem>,
}

/// An event's state: STORED only for a committed receipt with the same source and digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReceiptState {
    /// Committed.
    Stored,
    /// Anything else: pending is not acceptance.
    Missing,
}

/// One answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LookupAnswer {
    /// The event.
    pub event_id: Uuid,
    /// Its state.
    pub state: ReceiptState,
}

/// The storage states on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StorageAnswer {
    /// At the watermark.
    pub at_watermark: bool,
    /// Past the containment margin.
    pub past_containment_margin: bool,
}

/// The lookup's answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LookupResponse {
    /// One per item.
    pub items: Vec<LookupAnswer>,
    /// The tenant's storage states.
    pub storage: StorageAnswer,
}

/// What a pending pass reads from a lookup.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lookup {
    /// The state of each event asked about.
    pub states: HashMap<Uuid, ReceiptState>,
    /// The tenant's storage states.
    pub storage: StorageState,
}

impl From<LookupResponse> for Lookup {
    fn from(response: LookupResponse) -> Self {
        Self {
            states: response
                .items
                .into_iter()
                .map(|item| (item.event_id, item.state))
                .collect(),
            storage: StorageState {
                at_watermark: response.storage.at_watermark,
                past_margin: response.storage.past_containment_margin,
                intake_closed: false,
            },
        }
    }
}

/// Reads a digest from a lookup item: 64 lower-case hex characters.
pub fn parse_digest(hex: &str) -> Option<Digest> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let mut bytes = [0; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(Digest(bytes))
}
