//! The transactional outbox: every event Kelta Next publishes leaves through it, so an event
//! exists if and only if its write committed.
//!
//! - [`Outbox::enqueue`] writes a message into the write's [`kn_db::TenantTx`];
//!   [`Outbox::enqueue_platform`] does the same in a [`kn_db::PlatformTx`], with an explicit
//!   [`EventScope`]. Both return a [`PendingReceipt`].
//! - [`Outbox::commit`] / [`Outbox::commit_platform`] commit the transaction, turn the pending
//!   receipts into [`OutboxReceipt`]s (which have no other constructor) and wake this process's
//!   relay.
//! - [`Relay`] drains both queues to JetStream through a [`Publisher`], one partition at a time,
//!   in commit order per partition key, de-duplicated by `Nats-Msg-Id`. `kn-nats` implements
//!   [`Publisher`]; this crate has no NATS dependency.
//! - [`dead`] lists, replays and discards the rows the relay could not publish.
//!
//! The tables are in `sql/outbox.sql` (kn-core's outbox migration) and `docs/schema.md`. A
//! module that keeps its own outbox holds the same tables in its own schema and builds its
//! [`Outbox`] with [`Outbox::in_schema`] and a [`QueueSchema`] (spec p1/09b X3); its relay,
//! [`dead`] and [`testing::check_queue_tables_in`] take the same schema.
//! Contract: `kn-dev/specs/p1/05-outbox-events.md` → Outbox contract and Headers contract.

pub mod dead;
mod error;
pub mod headers;
mod message;
mod metrics;
mod outbox;
mod relay;
mod schema;

#[cfg(any(test, feature = "testing"))]
pub mod testing;

pub use error::{OutboxError, Result};
pub use message::{EventScope, Headers, OutboxMessage, PartitionKey, Subject};
pub use metrics::Metrics;
pub use outbox::{Outbox, OutboxReceipt, PendingReceipt, Queue};
pub use relay::{
    AckFuture, MAX_RELAY_TASKS, OLDEST_AGE_LABEL, OutgoingMessage, PUBLISH_SPAN, PublishAck, PublishFailure, Publisher,
    RELAY_LABEL, Relay, RelaySettings, StartupBarrier,
};
pub use schema::QueueSchema;
