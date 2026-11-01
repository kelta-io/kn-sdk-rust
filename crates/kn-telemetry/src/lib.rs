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

use std::io::IsTerminal as _;
use std::time::Duration;

use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::WithExportConfig as _;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::metrics::SdkMeterProvider;
use opentelemetry_sdk::trace::SdkTracerProvider;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

/// Timeout of one OTLP export request.
const EXPORT_TIMEOUT: Duration = Duration::from_secs(10);

/// How often metrics are exported (the OpenTelemetry default).
const METRIC_INTERVAL: Duration = Duration::from_secs(60);

/// Running telemetry. Call [`Telemetry::shutdown`] last, to flush buffered spans.
#[derive(Debug)]
pub struct Telemetry {
    tracer_provider: Option<SdkTracerProvider>,
    meter_provider: Option<SdkMeterProvider>,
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
    let filter = EnvFilter::builder()
        .parse(&config.log_filter)
        .unwrap_or_else(|_| EnvFilter::new("info"));

    let service_name = config.service_name.as_deref().unwrap_or(binary);
    let (tracer_provider, meter_provider) = match &config.otlp_endpoint {
        Some(endpoint) => (
            Some(tracer_provider(endpoint, service_name, version)?),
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

    Ok(Telemetry {
        tracer_provider,
        meter_provider,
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
        .with_batch_exporter(exporter)
        .build())
}

impl Telemetry {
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
