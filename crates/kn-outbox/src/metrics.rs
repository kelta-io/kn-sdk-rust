use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Gauge, Histogram, Meter};

use crate::outbox::Queue;

/// The outbox's OpenTelemetry instruments (spec p1/05 → Metrics contract). Every one counts
/// what its name says; none is registered and left idle.
#[derive(Clone, Debug)]
pub struct Metrics {
    depth: Gauge<u64>,
    oldest_age: Gauge<f64>,
    dead_rows: Gauge<u64>,
    lag: Histogram<f64>,
    published: Counter<u64>,
    duplicates: Counter<u64>,
    transient_errors: Counter<u64>,
    dead_letters: Counter<u64>,
}

/// Lag buckets in seconds: the 1 s propagation budget sits in the middle.
const LAG_BUCKETS: [f64; 12] = [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 10.0, 60.0];

impl Metrics {
    /// The instruments on `meter`.
    pub fn new(meter: &Meter) -> Self {
        Self {
            depth: meter
                .u64_gauge("kn.outbox.depth")
                .with_description("Rows waiting in the outbox, per queue and partition")
                .build(),
            oldest_age: meter
                .f64_gauge("kn.outbox.oldest_age_seconds")
                .with_description("Age of the oldest waiting row, per queue")
                .with_unit("s")
                .build(),
            dead_rows: meter
                .u64_gauge("kn.outbox.dead_rows")
                .with_description("Rows in the dead tables, per queue; alert when above zero")
                .build(),
            lag: meter
                .f64_histogram("kn.outbox.lag_seconds")
                .with_description("Time from the enqueueing transaction to the stream's ack")
                .with_unit("s")
                .with_boundaries(LAG_BUCKETS.to_vec())
                .build(),
            published: meter
                .u64_counter("kn.outbox.published")
                .with_description("Messages the stream acknowledged")
                .build(),
            duplicates: meter
                .u64_counter("kn.outbox.duplicates")
                .with_description("Acks flagged duplicate: a re-publish the stream dropped")
                .build(),
            transient_errors: meter
                .u64_counter("kn.outbox.transient_errors")
                .with_description("Drain iterations that stopped on a retryable error")
                .build(),
            dead_letters: meter
                .u64_counter("kn.outbox.dead_letters")
                .with_description("Rows moved to a dead table")
                .build(),
        }
    }

    /// The instruments on the global meter provider (`kn-telemetry` installs it).
    pub fn global() -> Self {
        Self::new(&opentelemetry::global::meter("kn-outbox"))
    }

    pub(crate) fn published(&self, queue: Queue, duplicate: bool, lag_us: i64) {
        let attrs = [KeyValue::new("queue", queue.as_str())];
        self.published.add(1, &attrs);
        if duplicate {
            self.duplicates.add(1, &attrs);
        }
        // Microseconds to seconds; an f64 holds any lag exactly enough.
        #[allow(clippy::cast_precision_loss)]
        let seconds = lag_us.max(0) as f64 / 1_000_000.0;
        self.lag.record(seconds, &attrs);
    }

    pub(crate) fn transient_error(&self) {
        self.transient_errors.add(1, &[]);
    }

    pub(crate) fn dead_lettered(&self, queue: Queue) {
        self.dead_letters.add(1, &[KeyValue::new("queue", queue.as_str())]);
    }

    pub(crate) fn depth(&self, queue: Queue, partition: usize, rows: u64) {
        let partition = i64::try_from(partition).unwrap_or(i64::MAX);
        self.depth.record(
            rows,
            &[
                KeyValue::new("queue", queue.as_str()),
                KeyValue::new("partition", partition),
            ],
        );
    }

    pub(crate) fn oldest_age(&self, queue: Queue, seconds: f64) {
        self.oldest_age
            .record(seconds, &[KeyValue::new("queue", queue.as_str())]);
    }

    pub(crate) fn dead_rows(&self, queue: Queue, rows: u64) {
        self.dead_rows.record(rows, &[KeyValue::new("queue", queue.as_str())]);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
    use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};

    use super::*;

    /// The value of every exported counter, gauge and histogram count, by instrument name,
    /// summed over attributes.
    fn exported(exporter: &InMemoryMetricExporter) -> std::collections::BTreeMap<String, f64> {
        let mut values = std::collections::BTreeMap::new();
        for resource in exporter.get_finished_metrics().unwrap() {
            for scope in resource.scope_metrics() {
                for metric in scope.metrics() {
                    #[allow(clippy::cast_precision_loss)]
                    let value = match metric.data() {
                        AggregatedMetrics::U64(MetricData::Sum(s)) => s.data_points().map(|p| p.value() as f64).sum(),
                        AggregatedMetrics::U64(MetricData::Gauge(g)) => g.data_points().map(|p| p.value() as f64).sum(),
                        AggregatedMetrics::F64(MetricData::Gauge(g)) => g.data_points().map(|p| p.value()).sum(),
                        AggregatedMetrics::F64(MetricData::Histogram(h)) => {
                            h.data_points().map(|p| p.count() as f64).sum()
                        }
                        _ => continue,
                    };
                    values.insert(metric.name().to_owned(), value);
                }
            }
        }
        values
    }

    #[test]
    fn instruments_count() {
        let exporter = InMemoryMetricExporter::default();
        let provider = SdkMeterProvider::builder()
            .with_reader(PeriodicReader::builder(exporter.clone()).build())
            .build();
        let metrics = Metrics::new(&provider.meter("test"));
        metrics.published(Queue::Tenant, false, 1_500);
        metrics.published(Queue::Platform, true, 2_000);
        metrics.transient_error();
        metrics.dead_lettered(Queue::Tenant);
        metrics.depth(Queue::Tenant, 3, 7);
        metrics.oldest_age(Queue::Tenant, 1.5);
        metrics.dead_rows(Queue::Platform, 2);
        provider.force_flush().unwrap();
        let values = exported(&exporter);
        assert_eq!(values["kn.outbox.published"], 2.0);
        assert_eq!(values["kn.outbox.duplicates"], 1.0);
        assert_eq!(values["kn.outbox.transient_errors"], 1.0);
        assert_eq!(values["kn.outbox.dead_letters"], 1.0);
        assert_eq!(values["kn.outbox.lag_seconds"], 2.0);
        assert_eq!(values["kn.outbox.depth"], 7.0);
        assert_eq!(values["kn.outbox.oldest_age_seconds"], 1.5);
        assert_eq!(values["kn.outbox.dead_rows"], 2.0);
        provider.shutdown().unwrap();
    }
}
