//! OTLP log records (kn-dev spec p5/17 C6): every `tracing` event that passes the log filter is
//! also a log record, beside the stdout line. A record carries its span's trace and span ids, its
//! level as `severity_text`/`severity_number`, its target, its fields as attributes, the tenant of
//! its span ([`crate::tenant`]) and, for a [`tenant_event!`](crate::tenant_event), `kn.visible`.
//!
//! The queue in front of the exporter is bounded ([`QUEUE`] records): when it is full the oldest
//! record is dropped and `kn_telemetry_logs_dropped_total` counts it. One exporter thread sends
//! batches of at most [`BATCH`] records, each export bounded by the exporter's timeout.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::time::{Duration, SystemTime};

use opentelemetry::logs::{AnyValue, LogRecord as _, Logger as _, LoggerProvider as _, Severity};
use opentelemetry::trace::TraceFlags;
use opentelemetry::{InstrumentationScope, Key};
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::logs::{LogBatch, LogExporter, LogProcessor, SdkLogRecord, SdkLogger, SdkLoggerProvider};
use tracing::field::{Field, Visit};
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::LookupSpan;

use crate::tenant::{self, Tenancy};

/// Records the queue holds before it drops the oldest.
pub const QUEUE: usize = 2048;

/// Records one export sends at most.
pub const BATCH: usize = 512;

/// How long the exporter thread waits for a full batch.
const DELAY: Duration = Duration::from_secs(1);

static DROPPED: AtomicU64 = AtomicU64::new(0);

/// Records this process dropped because the queue was full.
pub fn dropped() -> u64 {
    DROPPED.load(Ordering::Relaxed)
}

fn count_dropped() {
    static COUNTER: OnceLock<opentelemetry::metrics::Counter<u64>> = OnceLock::new();
    DROPPED.fetch_add(1, Ordering::Relaxed);
    COUNTER
        .get_or_init(|| {
            opentelemetry::global::meter("kn-telemetry")
                .u64_counter("kn_telemetry_logs_dropped_total")
                .build()
        })
        .add(1, &[]);
}

/// The bounded queue between the layer and the exporter thread.
#[derive(Debug, Default)]
struct Queue {
    records: Mutex<VecDeque<(SdkLogRecord, InstrumentationScope)>>,
    ready: Condvar,
    closed: AtomicBool,
}

impl Queue {
    fn push(&self, record: SdkLogRecord, scope: InstrumentationScope, capacity: usize) {
        let mut records = self.records.lock().unwrap_or_else(PoisonError::into_inner);
        if records.len() >= capacity {
            records.pop_front();
            count_dropped();
        }
        records.push_back((record, scope));
        if records.len() >= BATCH {
            self.ready.notify_one();
        }
    }

    /// Waits up to [`DELAY`] for a batch, then takes what is there.
    fn take(&self) -> Vec<(SdkLogRecord, InstrumentationScope)> {
        let records = self.records.lock().unwrap_or_else(PoisonError::into_inner);
        let (mut records, _) = self
            .ready
            .wait_timeout_while(records, DELAY, |r| {
                r.len() < BATCH && !self.closed.load(Ordering::Relaxed)
            })
            .unwrap_or_else(PoisonError::into_inner);
        let n = records.len().min(BATCH);
        records.drain(..n).collect()
    }

    fn is_empty(&self) -> bool {
        self.records.lock().unwrap_or_else(PoisonError::into_inner).is_empty()
    }
}

/// The SDK log processor: queues each record for the exporter thread.
#[derive(Debug)]
pub(crate) struct QueueProcessor {
    queue: Arc<Queue>,
    capacity: usize,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl QueueProcessor {
    /// A processor with its exporter thread.
    pub(crate) fn start<E: LogExporter + 'static>(exporter: E, capacity: usize) -> Self {
        let queue = Arc::new(Queue::default());
        let worker = queue.clone();
        let thread = std::thread::Builder::new()
            .name("kn-otlp-logs".to_owned())
            .spawn(move || {
                loop {
                    let batch = worker.take();
                    if !batch.is_empty() {
                        let refs: Vec<(&SdkLogRecord, &InstrumentationScope)> =
                            batch.iter().map(|(r, s)| (r, s)).collect();
                        // An export failure loses the batch; the exporter already timed out.
                        let _ = futures::executor::block_on(exporter.export(LogBatch::new(&refs)));
                    }
                    if worker.closed.load(Ordering::Relaxed) && worker.is_empty() {
                        let _ = exporter.shutdown();
                        return;
                    }
                }
            })
            .ok();
        Self {
            queue,
            capacity,
            thread: Mutex::new(thread),
        }
    }
}

impl LogProcessor for QueueProcessor {
    fn emit(&self, data: &mut SdkLogRecord, instrumentation: &InstrumentationScope) {
        self.queue.push(data.clone(), instrumentation.clone(), self.capacity);
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.queue.ready.notify_one();
        Ok(())
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.queue.closed.store(true, Ordering::Relaxed);
        self.queue.ready.notify_one();
        let thread = self.thread.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(thread) = thread {
            let deadline = std::time::Instant::now() + timeout;
            while !thread.is_finished() && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        Ok(())
    }
}

/// The `tracing` layer that turns events into log records.
#[derive(Debug)]
pub(crate) struct LogLayer {
    logger: SdkLogger,
}

impl LogLayer {
    pub(crate) fn new(provider: &SdkLoggerProvider, binary: &'static str) -> Self {
        Self {
            logger: provider.logger(binary),
        }
    }
}

fn severity(level: tracing::Level) -> (Severity, &'static str) {
    match level {
        tracing::Level::TRACE => (Severity::Trace, "trace"),
        tracing::Level::DEBUG => (Severity::Debug, "debug"),
        tracing::Level::INFO => (Severity::Info, "info"),
        tracing::Level::WARN => (Severity::Warn, "warn"),
        tracing::Level::ERROR => (Severity::Error, "error"),
    }
}

/// Collects an event's message and fields.
struct Fields<'a> {
    record: &'a mut SdkLogRecord,
    visible: bool,
}

impl Fields<'_> {
    fn attribute(&mut self, field: &Field, value: AnyValue) {
        let name = field.name();
        if name == tenant::VISIBLE_FIELD {
            self.visible = matches!(value, AnyValue::Boolean(true));
            return;
        }
        if tenant::is_reserved(name) || name.starts_with("log.") {
            return;
        }
        if name == "message" {
            self.record.set_body(value);
            return;
        }
        self.record.add_attribute(Key::new(name.to_owned()), value);
    }
}

impl Visit for Fields<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.attribute(field, AnyValue::String(format!("{value:?}").into()));
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        self.attribute(field, AnyValue::String(value.to_owned().into()));
    }
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.attribute(field, AnyValue::Int(value));
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.attribute(field, AnyValue::Int(i64::try_from(value).unwrap_or(i64::MAX)));
    }
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.attribute(field, AnyValue::Double(value));
    }
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.attribute(field, AnyValue::Boolean(value));
    }
}

impl<S> tracing_subscriber::Layer<S> for LogLayer
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_event(&self, event: &tracing::Event<'_>, ctx: Context<'_, S>) {
        let meta = event.metadata();
        let mut record = self.logger.create_log_record();
        let now = SystemTime::now();
        record.set_timestamp(now);
        record.set_observed_timestamp(now);
        let (number, text) = severity(*meta.level());
        record.set_severity_number(number);
        record.set_severity_text(text);
        record.set_target(Cow::Owned(meta.target().to_owned()));
        let mut fields = Fields {
            record: &mut record,
            visible: false,
        };
        event.record(&mut fields);
        let visible = fields.visible;

        let span = ctx.event_span(event);
        let (tenancy, ids) = span.as_ref().map_or((Tenancy::None, None), tenant::tenancy_of);
        if let Some((trace_id, span_id)) = ids {
            record.set_trace_context(trace_id, span_id, Some(TraceFlags::SAMPLED));
        }
        if let Some(tenant) = tenancy.tenant() {
            record.add_attribute(Key::from_static_str(tenant::ATTRIBUTE), tenant.to_string());
        }
        if visible {
            record.add_attribute(Key::from_static_str(tenant::VISIBLE_ATTRIBUTE), true);
        }
        self.logger.emit(record);
    }
}

/// The trace and span ids a record carries, for tests.
#[cfg(test)]
fn ids_of(record: &SdkLogRecord) -> Option<(opentelemetry::trace::TraceId, opentelemetry::trace::SpanId)> {
    record.trace_context().map(|t| (t.trace_id, t.span_id))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use opentelemetry_sdk::logs::InMemoryLogExporter;
    use tracing_subscriber::layer::SubscriberExt as _;
    use uuid::Uuid;

    use super::*;

    fn attribute<'a>(record: &'a SdkLogRecord, key: &str) -> Option<&'a AnyValue> {
        record
            .attributes_iter()
            .find(|(k, _)| k.as_str() == key)
            .map(|(_, v)| v)
    }

    #[test]
    fn log_records_carry_trace_span_and_tenant() {
        let (base, spans, _tracer) = crate::tenant::tests::traced();
        let logs = InMemoryLogExporter::default();
        let provider = SdkLoggerProvider::builder().with_simple_exporter(logs.clone()).build();
        let subscriber = base.with(LogLayer::new(&provider, "test"));
        let tenant = Uuid::from_u128(0xa);
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("unit");
            crate::tenant::record(&span, tenant);
            span.in_scope(|| {
                tracing::info!(kn.tenant.id = "forged", count = 3_u64, "inside");
                crate::tenant_event!(tracing::Level::WARN, "visible line", status = "failed");
            });
            tracing::info!("outside");
        });
        let records = logs.get_emitted_logs().unwrap();
        assert_eq!(records.len(), 3);
        let span = &spans.get_finished_spans().unwrap()[0];
        let inside = &records[0].record;
        assert_eq!(
            ids_of(inside),
            Some((span.span_context.trace_id(), span.span_context.span_id()))
        );
        assert_eq!(inside.severity_text(), Some("info"));
        assert_eq!(inside.target().map(AsRef::as_ref), Some("kn_telemetry::logs::tests"));
        assert_eq!(
            attribute(inside, "kn.tenant.id"),
            Some(&AnyValue::String(tenant.to_string().into()))
        );
        assert_eq!(attribute(inside, "count"), Some(&AnyValue::Int(3)));
        assert_eq!(attribute(inside, "kn.visible"), None);
        let visible = &records[1].record;
        assert_eq!(visible.severity_number(), Some(Severity::Warn));
        assert_eq!(attribute(visible, "kn.visible"), Some(&AnyValue::Boolean(true)));
        assert_eq!(attribute(visible, "kn_telemetry_visible"), None);
        let outside = &records[2].record;
        assert_eq!(ids_of(outside), None);
        assert_eq!(attribute(outside, "kn.tenant.id"), None);
    }

    #[test]
    fn tenant_event_marks_visible_and_takes_only_typed_fields() {
        let logs = InMemoryLogExporter::default();
        let provider = SdkLoggerProvider::builder().with_simple_exporter(logs.clone()).build();
        let subscriber = tracing_subscriber::registry().with(LogLayer::new(&provider, "test"));
        tracing::subscriber::with_default(subscriber, || {
            crate::tenant_event!(
                tracing::Level::INFO,
                "job run finished",
                job.id = Uuid::nil(),
                status = "succeeded",
                attempts = 2_u32,
                elapsed = Duration::from_millis(5),
            );
            tracing::info!(kn.visible = true, "a plain event cannot mark itself");
        });
        let records = logs.get_emitted_logs().unwrap();
        let event = &records[0].record;
        assert_eq!(attribute(event, "kn.visible"), Some(&AnyValue::Boolean(true)));
        assert_eq!(
            attribute(event, "job.id"),
            Some(&AnyValue::String(Uuid::nil().to_string().into()))
        );
        assert_eq!(attribute(event, "attempts"), Some(&AnyValue::Int(2)));
        assert_eq!(event.body(), Some(&AnyValue::String("job run finished".into())));
        assert_eq!(attribute(&records[1].record, "kn.visible"), None);
    }

    #[test]
    fn log_queue_is_bounded_and_counted() {
        let queue = Queue::default();
        let provider = SdkLoggerProvider::builder().build();
        let logger = provider.logger("test");
        let before = dropped();
        for n in 0..10 {
            let mut record = logger.create_log_record();
            record.set_body(AnyValue::Int(n));
            queue.push(record, InstrumentationScope::builder("test").build(), 4);
        }
        assert_eq!(dropped() - before, 6);
        let left: Vec<_> = queue
            .records
            .lock()
            .unwrap()
            .iter()
            .map(|(r, _)| r.body().cloned())
            .collect();
        assert_eq!(
            left,
            (6..10).map(|n| Some(AnyValue::Int(n))).collect::<Vec<_>>(),
            "the oldest records go first"
        );
    }
}
