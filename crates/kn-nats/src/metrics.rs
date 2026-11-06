use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Gauge, Histogram, Meter};

/// The consumers' OpenTelemetry instruments (spec p1/05 → Metrics contract), each recorded with
/// the `consumer` attribute.
#[derive(Clone, Debug)]
pub struct ConsumerMetrics {
    lag: Gauge<u64>,
    processed: Counter<u64>,
    failed: Counter<u64>,
    discarded: Counter<u64>,
    dead_lettered: Counter<u64>,
    reloaded: Counter<u64>,
    latency: Histogram<f64>,
}

const LATENCY_BUCKETS: [f64; 11] = [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 10.0];

impl ConsumerMetrics {
    /// The instruments on `meter`.
    pub fn new(meter: &Meter) -> Self {
        Self {
            lag: meter
                .u64_gauge("kn.events.consumer.lag")
                .with_description("Messages the consumer has not received yet")
                .build(),
            processed: meter
                .u64_counter("kn.events.consumer.processed")
                .with_description("Messages the handler took")
                .build(),
            failed: meter
                .u64_counter("kn.events.consumer.failed")
                .with_description("Messages whose handler failed")
                .build(),
            discarded: meter
                .u64_counter("kn.events.consumer.discarded")
                .with_description("Messages the tenant check discarded")
                .build(),
            dead_lettered: meter
                .u64_counter("kn.events.consumer.dead_lettered")
                .with_description("Messages moved to a durable dead letter")
                .build(),
            reloaded: meter
                .u64_counter("kn.events.consumer.reloaded")
                .with_description("Recreations that handed the handler a reloaded delivery")
                .build(),
            latency: meter
                .f64_histogram("kn.events.consumer.latency_seconds")
                .with_description("Handler duration")
                .with_unit("s")
                .with_boundaries(LATENCY_BUCKETS.to_vec())
                .build(),
        }
    }

    /// The instruments on the global meter provider.
    pub fn global() -> Self {
        Self::new(&opentelemetry::global::meter("kn-nats"))
    }

    pub(crate) fn lag(&self, consumer: &str, pending: u64) {
        self.lag
            .record(pending, &[KeyValue::new("consumer", consumer.to_owned())]);
    }

    /// A handler finished: `ok` or failed, after `seconds`.
    pub fn handled(&self, consumer: &str, ok: bool, seconds: f64) {
        let attrs = [KeyValue::new("consumer", consumer.to_owned())];
        if ok {
            self.processed.add(1, &attrs);
        } else {
            self.failed.add(1, &attrs);
        }
        self.latency.record(seconds, &attrs);
    }

    pub(crate) fn discarded(&self, consumer: &str, reason: &'static str) {
        self.discarded.add(
            1,
            &[
                KeyValue::new("consumer", consumer.to_owned()),
                KeyValue::new("reason", reason),
            ],
        );
    }

    pub(crate) fn dead_lettered(&self, consumer: &str) {
        self.dead_lettered
            .add(1, &[KeyValue::new("consumer", consumer.to_owned())]);
    }

    pub(crate) fn reloaded(&self, consumer: &str) {
        self.reloaded.add(1, &[KeyValue::new("consumer", consumer.to_owned())]);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
    use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};

    use super::*;

    #[test]
    fn consumer_instruments() {
        let exporter = InMemoryMetricExporter::default();
        let provider = SdkMeterProvider::builder()
            .with_reader(PeriodicReader::builder(exporter.clone()).build())
            .build();
        let metrics = ConsumerMetrics::new(&provider.meter("test"));
        metrics.handled("config", true, 0.002);
        metrics.handled("config", true, 0.004);
        metrics.handled("config", false, 0.1);
        metrics.discarded("config", "tenant on one side only");
        metrics.reloaded("config");
        metrics.lag("config", 3);
        provider.force_flush().unwrap();
        let mut values = std::collections::BTreeMap::new();
        for resource in exporter.get_finished_metrics().unwrap() {
            for scope in resource.scope_metrics() {
                for metric in scope.metrics() {
                    #[allow(clippy::cast_precision_loss)]
                    let value: f64 = match metric.data() {
                        AggregatedMetrics::U64(MetricData::Sum(s)) => s.data_points().map(|p| p.value() as f64).sum(),
                        AggregatedMetrics::U64(MetricData::Gauge(g)) => g.data_points().map(|p| p.value() as f64).sum(),
                        AggregatedMetrics::F64(MetricData::Histogram(h)) => {
                            h.data_points().map(|p| p.count() as f64).sum()
                        }
                        _ => continue,
                    };
                    values.insert(metric.name().to_owned(), value);
                }
            }
        }
        assert_eq!(values["kn.events.consumer.processed"], 2.0);
        assert_eq!(values["kn.events.consumer.failed"], 1.0);
        assert_eq!(values["kn.events.consumer.discarded"], 1.0);
        assert_eq!(values["kn.events.consumer.reloaded"], 1.0);
        assert_eq!(values["kn.events.consumer.latency_seconds"], 3.0);
        assert_eq!(values["kn.events.consumer.lag"], 3.0);
        provider.shutdown().unwrap();
    }
}
