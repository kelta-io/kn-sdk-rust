//! Logging, trace export and metric export for kn binaries.
//!
//! [`init`] runs once in `main()`, right after the bootstrap config is read and before the
//! tokio runtime starts (the OTLP exporter owns a blocking HTTP client on its own thread).
//! Logs go to stdout ([`init`]) or stderr ([`init_to`] with [`LogTarget::Stderr`]: `migrate`,
//! whose stdout carries only step reports): JSON lines when that stream is not a terminal,
//! compact text when it is.
//! Spans and metrics go to `OTEL_EXPORTER_OTLP_ENDPOINT` over OTLP/HTTP when that is set: the
//! global meter provider is installed then, so instruments made with
//! `opentelemetry::global::meter` export (slice p1/05's outbox and consumer metrics). Without an
//! endpoint the global meter is the no-op one. OTLP logs join when the first slice that needs
//! them lands.
//!
//! The log filter and the trace sample ratio are runtime settings (spec p1/04:
//! `service.log-filter`, `telemetry.traces.sample-ratio`): [`controls`] hands the settings
//! handler the process's [`TelemetryControls`], which it calls on every change. Like the
//! `tracing` subscriber they act on, they are process-wide. `KN_LOG`, when set, is a startup
//! override that wins over the setting.

use std::io::IsTerminal as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::WithExportConfig as _;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::metrics::SdkMeterProvider;
use opentelemetry_sdk::trace::{Sampler, SamplingResult, SdkTracerProvider, ShouldSample};
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;
use tracing_subscriber::{EnvFilter, Registry, reload};

/// Timeout of one OTLP export request.
const EXPORT_TIMEOUT: Duration = Duration::from_secs(10);

/// How often metrics are exported (the OpenTelemetry default).
const METRIC_INTERVAL: Duration = Duration::from_secs(60);

/// The controls of the subscriber [`init`] installed.
static CONTROLS: OnceLock<TelemetryControls> = OnceLock::new();

/// The runtime knobs of this process's telemetry; `None` before [`init`] (tests, tools).
pub fn controls() -> Option<TelemetryControls> {
    CONTROLS.get().cloned()
}

/// Running telemetry. Call [`Telemetry::shutdown`] last, to flush buffered spans.
#[derive(Debug)]
pub struct Telemetry {
    tracer_provider: Option<SdkTracerProvider>,
    meter_provider: Option<SdkMeterProvider>,
    controls: TelemetryControls,
}

/// The runtime knobs of running telemetry: the log filter and the trace sample ratio. Clone it
/// into the settings handler, which calls the setters with each new effective value.
#[derive(Clone, Debug)]
pub struct TelemetryControls {
    filter: LogFilter,
    ratio: SampleRatio,
}

impl TelemetryControls {
    /// Replaces the log filter with `directives` (`tracing` EnvFilter syntax). Returns `false`
    /// when nothing changed: the directives are the current ones, or `KN_LOG` overrides them.
    pub fn set_log_filter(&self, directives: &str) -> Result<bool, TelemetryError> {
        self.filter.set(directives)
    }

    /// Sets the share of new root traces that are sampled, clamped to 0–1. A span with a
    /// sampled parent follows its parent.
    pub fn set_sample_ratio(&self, ratio: f64) {
        self.ratio.set(ratio);
    }

    /// The current sample ratio.
    pub fn sample_ratio(&self) -> f64 {
        self.ratio.get()
    }
}

/// A reloadable `EnvFilter`.
#[derive(Clone)]
struct LogFilter {
    handle: reload::Handle<EnvFilter, Registry>,
    current: Arc<Mutex<String>>,
    overridden: bool,
}

impl std::fmt::Debug for LogFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let current = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("LogFilter")
            .field("current", &*current)
            .field("overridden", &self.overridden)
            .finish()
    }
}

impl LogFilter {
    /// The filter layer for `directives` and its handle. `overridden` makes [`LogFilter::set`]
    /// a no-op (`KN_LOG` was set).
    fn new(directives: &str, overridden: bool) -> (reload::Layer<EnvFilter, Registry>, Self) {
        let filter = EnvFilter::builder()
            .parse(directives)
            .unwrap_or_else(|_| EnvFilter::new("info"));
        let (layer, handle) = reload::Layer::new(filter);
        let this = Self {
            handle,
            current: Arc::new(Mutex::new(directives.to_owned())),
            overridden,
        };
        (layer, this)
    }

    fn set(&self, directives: &str) -> Result<bool, TelemetryError> {
        if self.overridden {
            return Ok(false);
        }
        let mut current = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        if *current == directives {
            return Ok(false);
        }
        let filter = EnvFilter::builder()
            .parse(directives)
            .map_err(|e| TelemetryError::LogFilter(e.to_string()))?;
        self.handle
            .reload(filter)
            .map_err(|e| TelemetryError::LogFilter(e.to_string()))?;
        directives.clone_into(&mut current);
        Ok(true)
    }
}

/// The live sample ratio, as `f64` bits.
#[derive(Clone, Debug)]
struct SampleRatio(Arc<AtomicU64>);

impl SampleRatio {
    fn new(ratio: f64) -> Self {
        Self(Arc::new(AtomicU64::new(ratio.to_bits())))
    }

    fn get(&self) -> f64 {
        f64::from_bits(self.0.load(Ordering::Relaxed))
    }

    fn set(&self, ratio: f64) {
        let ratio = if ratio.is_nan() { 1.0 } else { ratio.clamp(0.0, 1.0) };
        self.0.store(ratio.to_bits(), Ordering::Relaxed);
    }
}

/// Parent-based sampling with a trace-id ratio for root spans, the ratio read at every span.
#[derive(Clone, Debug)]
struct LiveSampler(SampleRatio);

impl ShouldSample for LiveSampler {
    fn should_sample(
        &self,
        parent_context: Option<&opentelemetry::Context>,
        trace_id: opentelemetry::trace::TraceId,
        name: &str,
        span_kind: &opentelemetry::trace::SpanKind,
        attributes: &[opentelemetry::KeyValue],
        links: &[opentelemetry::trace::Link],
    ) -> SamplingResult {
        Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(self.0.get()))).should_sample(
            parent_context,
            trace_id,
            name,
            span_kind,
            attributes,
            links,
        )
    }
}

/// Telemetry could not start.
#[derive(Debug, thiserror::Error)]
pub enum TelemetryError {
    /// The OTLP exporter could not be built.
    #[error("OTLP exporter: {0}")]
    Exporter(String),
    /// Another global `tracing` subscriber is already installed.
    #[error("a global tracing subscriber is already installed")]
    AlreadyInstalled,
    /// A new log filter was refused.
    #[error("log filter: {0}")]
    LogFilter(String),
}

/// Where log lines go.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LogTarget {
    /// Standard output: `serve` and the operator commands.
    #[default]
    Stdout,
    /// Standard error: `migrate`, whose stdout carries only step reports (spec p1/03 → Loader
    /// contract, Report format), so a log line can never look like a report line.
    Stderr,
}

/// Installs the global subscriber: stdout logs filtered by `KN_LOG`, plus OTLP span export when
/// an endpoint is configured.
pub fn init(
    config: &kn_config::Telemetry,
    binary: &'static str,
    version: &'static str,
) -> Result<Telemetry, TelemetryError> {
    init_to(config, binary, version, LogTarget::Stdout)
}

/// [`init`] with the logs on `target`.
pub fn init_to(
    config: &kn_config::Telemetry,
    binary: &'static str,
    version: &'static str,
    target: LogTarget,
) -> Result<Telemetry, TelemetryError> {
    // The filter was checked by kn-config; parsing it again cannot fail.
    let (filter, log_filter) = LogFilter::new(&config.log_filter, config.log_filter_override);
    let ratio = SampleRatio::new(1.0);

    let service_name = config.service_name.as_deref().unwrap_or(binary);
    let (tracer_provider, meter_provider) = match &config.otlp_endpoint {
        Some(endpoint) => (
            Some(tracer_provider(endpoint, service_name, version, ratio.clone())?),
            Some(meter_provider(endpoint, service_name, version)?),
        ),
        None => (None, None),
    };
    let otel_layer = tracer_provider
        .as_ref()
        .map(|p| tracing_opentelemetry::layer().with_tracer(p.tracer(binary)));

    let writer = match target {
        LogTarget::Stdout => BoxMakeWriter::new(std::io::stdout),
        LogTarget::Stderr => BoxMakeWriter::new(std::io::stderr),
    };
    let terminal = match target {
        LogTarget::Stdout => std::io::stdout().is_terminal(),
        LogTarget::Stderr => std::io::stderr().is_terminal(),
    };
    let (json, text) = if terminal {
        (
            None,
            Some(tracing_subscriber::fmt::layer().compact().with_writer(writer)),
        )
    } else {
        (
            Some(
                tracing_subscriber::fmt::layer()
                    .json()
                    .flatten_event(true)
                    .with_writer(writer),
            ),
            None,
        )
    };

    tracing_subscriber::registry()
        .with(filter)
        .with(json)
        .with(text)
        .with(otel_layer)
        .try_init()
        .map_err(|_| TelemetryError::AlreadyInstalled)?;
    if let Some(provider) = &meter_provider {
        opentelemetry::global::set_meter_provider(provider.clone());
    }

    let controls = TelemetryControls {
        filter: log_filter,
        ratio,
    };
    let _ = CONTROLS.set(controls.clone());
    Ok(Telemetry {
        tracer_provider,
        meter_provider,
        controls,
    })
}

fn resource(service_name: &str, version: &'static str) -> Resource {
    Resource::builder_empty()
        .with_service_name(service_name.to_owned())
        .with_attribute(opentelemetry::KeyValue::new("service.version", version))
        .build()
}

fn meter_provider(
    endpoint: &url::Url,
    service_name: &str,
    version: &'static str,
) -> Result<SdkMeterProvider, TelemetryError> {
    let metrics = format!("{}/v1/metrics", endpoint.as_str().trim_end_matches('/'));
    let exporter = opentelemetry_otlp::MetricExporter::builder()
        .with_http()
        .with_endpoint(metrics)
        .with_timeout(EXPORT_TIMEOUT)
        .build()
        .map_err(|e| TelemetryError::Exporter(e.to_string()))?;
    let reader = opentelemetry_sdk::metrics::PeriodicReader::builder(exporter)
        .with_interval(METRIC_INTERVAL)
        .build();
    Ok(SdkMeterProvider::builder()
        .with_resource(resource(service_name, version))
        .with_reader(reader)
        .build())
}

fn tracer_provider(
    endpoint: &url::Url,
    service_name: &str,
    version: &'static str,
    ratio: SampleRatio,
) -> Result<SdkTracerProvider, TelemetryError> {
    // A programmatic endpoint is used as given, so add the signal path that the
    // OTEL_EXPORTER_OTLP_ENDPOINT convention implies.
    let traces = format!("{}/v1/traces", endpoint.as_str().trim_end_matches('/'));
    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .with_endpoint(traces)
        .with_timeout(EXPORT_TIMEOUT)
        .build()
        .map_err(|e| TelemetryError::Exporter(e.to_string()))?;
    Ok(SdkTracerProvider::builder()
        .with_resource(resource(service_name, version))
        .with_sampler(LiveSampler(ratio))
        .with_batch_exporter(exporter)
        .build())
}

impl Telemetry {
    /// The runtime knobs, for the settings handler.
    pub fn controls(&self) -> TelemetryControls {
        self.controls.clone()
    }

    /// Flushes buffered spans and stops the exporter. Blocks for up to `timeout`; call it from
    /// a blocking context.
    pub fn shutdown(self, timeout: Duration) {
        if let Some(provider) = self.meter_provider
            && let Err(e) = provider.shutdown_with_timeout(timeout)
        {
            tracing::warn!(error = %e, "metric flush did not finish");
        }
        if let Some(provider) = self.tracer_provider
            && let Err(e) = provider.shutdown_with_timeout(timeout)
        {
            tracing::warn!(error = %e, "telemetry flush did not finish");
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::atomic::AtomicUsize;

    use opentelemetry::trace::{SpanKind, TraceId};
    use opentelemetry_sdk::trace::SamplingDecision;
    use tracing_subscriber::Layer;

    use super::*;

    /// Counts the events that pass the filter.
    struct Count(Arc<AtomicUsize>);

    impl<S: tracing::Subscriber> Layer<S> for Count {
        fn on_event(&self, _: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn log_filter_reloads_on_change() {
        let count = Arc::new(AtomicUsize::new(0));
        let (layer, filter) = LogFilter::new("info", false);
        let subscriber = tracing_subscriber::registry().with(layer).with(Count(count.clone()));
        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!("hidden");
            tracing::info!("shown");
            assert_eq!(count.load(Ordering::Relaxed), 1);

            assert!(filter.set("debug").unwrap());
            tracing::debug!("shown now");
            assert_eq!(count.load(Ordering::Relaxed), 2);

            assert!(!filter.set("debug").unwrap(), "the same directives change nothing");
            assert!(matches!(filter.set("[{bad"), Err(TelemetryError::LogFilter(_))));
            tracing::debug!("still shown: a bad filter keeps the current one");
            assert_eq!(count.load(Ordering::Relaxed), 3);
        });
    }

    #[test]
    fn kn_log_overrides_the_setting() {
        let (_layer, filter) = LogFilter::new("warn", true);
        assert!(!filter.set("debug").unwrap());
        assert_eq!(*filter.current.lock().unwrap(), "warn");
    }

    #[test]
    fn sample_ratio_is_read_at_every_root_span() {
        let ratio = SampleRatio::new(1.0);
        let sampler = LiveSampler(ratio.clone());
        let decide = |id: u128| {
            sampler
                .should_sample(None, TraceId::from(id), "s", &SpanKind::Server, &[], &[])
                .decision
        };
        assert_eq!(decide(u128::MAX), SamplingDecision::RecordAndSample);
        ratio.set(0.0);
        assert_eq!(decide(1), SamplingDecision::Drop);
        ratio.set(7.0);
        assert!((ratio.get() - 1.0).abs() < f64::EPSILON, "clamped to 1");
    }
}
