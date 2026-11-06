//! The NATS side of Kelta Next's events (spec p1/05): the connection every process opens, the
//! event envelope, stream declarations and their provisioning, the consumers' tenant check, the
//! broadcast consumer, the stale filter, and the config broadcast (`kn_nats::config`).
//!
//! Publishing goes through the transactional outbox (`kn-outbox`): [`Nats`] implements
//! [`kn_outbox::Publisher`] for the relay, and nothing else publishes to a stream subject.

mod broadcast;
pub mod buckets;
pub mod config;
mod connection;
mod consumer;
mod envelope;
mod error;
pub mod headers;
mod metrics;
mod stale;
pub mod streams;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod work;

pub use broadcast::{Broadcast, BroadcastSettings, Delivery};
pub use connection::{Nats, NatsOptions};
pub use consumer::{Owner, Received, Verdict, check_tenant};
pub use envelope::{
    CacheInvalidated, DEFAULT_SERVER_MAX_PAYLOAD, EventContext, PAYLOAD_HEADROOM, PlatformEvent, event_types,
    payload_limit,
};
pub use error::{NatsError, Result};
pub use metrics::ConsumerMetrics;
pub use stale::{DEFAULT_MAX_RECORDS, StaleFilter};
pub use streams::{StreamDecl, Tenancy};

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::time::Duration;

    use super::*;
    use crate::testing::NatsServer;

    #[tokio::test(flavor = "multi_thread")]
    async fn connection_name_is_binary_name() {
        // C23: the server's connection list names each process by its binary, so per-service
        // permissions and the monitoring pages can tell them apart.
        let server = NatsServer::start();
        let nats = Nats::connect(&server.config(), "kn-test-binary", NatsOptions::default()).unwrap();
        nats.wait_connected(Duration::from_secs(10)).await.unwrap();
        assert_eq!(nats.name(), "kn-test-binary");
        let connz = server.monitor_get("/connz").unwrap();
        let connz: serde_json::Value = serde_json::from_str(&connz).unwrap();
        let names: Vec<&str> = connz["connections"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c["name"].as_str())
            .collect();
        assert_eq!(names, ["kn-test-binary"]);
    }
}
