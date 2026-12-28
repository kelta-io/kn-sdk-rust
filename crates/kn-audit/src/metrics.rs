use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Gauge, Meter};
use uuid::Uuid;

use crate::catalog::Lane;

/// The source-side audit instruments (spec p2/11 → Audit capacity).
#[derive(Clone, Debug)]
pub struct Metrics {
    member_limited: Counter<u64>,
    containment_refused: Counter<u64>,
    pending_bytes: Gauge<u64>,
    pending_malformed: Counter<u64>,
}

impl Metrics {
    /// The instruments on `meter`.
    pub fn new(meter: &Meter) -> Self {
        Self {
            member_limited: meter
                .u64_counter("kn.audit.member_limited")
                .with_description("Actions refused by the member limit")
                .build(),
            containment_refused: meter
                .u64_counter("kn.audit.containment_refused")
                .with_description("Containment actions refused because their audit lane was closed")
                .build(),
            pending_bytes: meter
                .u64_gauge("kn.audit.pending_bytes")
                .with_description("Charged bytes of a tenant's lane on this source")
                .build(),
            pending_malformed: meter
                .u64_counter("kn.audit.pending_malformed")
                .with_description("Due pending records this version cannot re-publish, once per interval each")
                .build(),
        }
    }

    pub(crate) fn member_limited(&self) {
        self.member_limited.add(1, &[]);
    }

    pub(crate) fn containment_refused(&self) {
        self.containment_refused.add(1, &[]);
    }

    pub(crate) fn pending_malformed(&self) {
        self.pending_malformed.add(1, &[]);
    }

    pub(crate) fn pending(&self, tenant: Uuid, lane: Lane, bytes: u64) {
        self.pending_bytes.record(
            bytes,
            &[
                KeyValue::new("tenant", tenant.to_string()),
                KeyValue::new("lane", lane.as_str()),
            ],
        );
    }
}
