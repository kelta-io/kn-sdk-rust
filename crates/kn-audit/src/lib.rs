//! Audit events (spec p2/11): what every service that records one shares.
//!
//! - [`AuditEvent`] and its builder hold the validated `audit-event.v1` payload; [`details`] holds
//!   the typed `details` of each catalog entry, and [`catalog`] the entries' scope and lane.
//! - [`enqueue`], [`enqueue_decided`], [`enqueue_platform`] and [`enqueue_intake`] write, in the
//!   caller's transaction, the event on the source's own audit queue and its pending record: the
//!   source's durable handoff authority until core answers STORED for its digest.
//! - [`capacity`] is the in-memory view each source checks before a request does any work: lanes
//!   per tenant, the storage states and the member limit.
//! - [`pending`] is the supervised pass that sums the lanes, asks for receipts, deletes what is
//!   STORED and re-publishes what is due.
//! - [`receipts`] is the wire form of the read-only receipt lookup.
//!
//! Contract: `kn-dev/specs/p2/11-security-audit-log.md`; `kn-protocol`
//! `schemas/events/audit-event.v1.schema.json`, `event-types.v1.yaml`, `asyncapi/internal.v1.yaml`.

pub mod block;
pub mod canonical;
pub mod capacity;
pub mod catalog;
pub mod details;
mod digest;
mod error;
mod event;
pub mod headers;
pub mod leaf;
pub mod merkle;
mod metrics;
pub mod pending;
mod queue;
pub mod receipts;
mod store;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
#[cfg(test)]
mod tests;
pub mod verify;

pub use capacity::{CapacitySettings, CapacityView, LaneDecided, Levels, StorageState};
pub use catalog::{CatalogEntry, Lane, Scope};
pub use digest::{Digest, digest};
pub use error::{AuditError, Result};
pub use event::{
    Actor, ActorKind, ActorType, AuditEnvelope, AuditEvent, AuditEventBuilder, AuditPayload, Client, PlatformActor,
    PlatformAuditEvent, SCHEMA_VERSION, SecurityLine, Target, Via, ViaKind, ViaType, check_received, subject_of,
};
pub use metrics::Metrics;
pub use queue::{AuditQueue, Intake, enqueue, enqueue_decided, enqueue_for, enqueue_intake, enqueue_platform};
pub use store::PendingStore;
