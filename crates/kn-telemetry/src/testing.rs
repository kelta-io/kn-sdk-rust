//! Test support (feature `testing`): a subscriber with the OpenTelemetry layer and the tenant
//! layer that exports finished spans to memory, so a service's tests can check which tenant and
//! attributes its spans carry (kn-dev spec p5/17 C1–C5). Never enable it outside tests.

use opentelemetry::trace::TracerProvider as _;
use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider, SimpleSpanProcessor, SpanData};
use tracing_subscriber::layer::SubscriberExt as _;

use crate::tenant::{ATTRIBUTE, TenantLayer, TenantSpanProcessor};

/// A tracing dispatcher that exports every finished span to memory, through the same tenant
/// processor `init` installs.
pub struct Traced {
    dispatch: tracing::Dispatch,
    exporter: InMemorySpanExporter,
    provider: SdkTracerProvider,
}

impl Traced {
    /// A new dispatcher with an always-on sampler.
    #[must_use]
    pub fn new() -> Self {
        let exporter = InMemorySpanExporter::default();
        let (layer, stamps) = TenantLayer::new();
        let provider = SdkTracerProvider::builder()
            .with_span_processor(TenantSpanProcessor::new(
                SimpleSpanProcessor::new(exporter.clone()),
                stamps,
            ))
            .build();
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("test")))
            .with(layer);
        Self {
            dispatch: tracing::Dispatch::new(subscriber),
            exporter,
            provider,
        }
    }

    /// The dispatcher: run the code under test with `tracing::dispatcher::with_default` or
    /// `WithDispatch`.
    #[must_use]
    pub fn dispatch(&self) -> &tracing::Dispatch {
        &self.dispatch
    }

    /// Every span finished so far.
    ///
    /// # Panics
    /// When the in-memory exporter's lock is poisoned.
    #[must_use]
    pub fn spans(&self) -> Vec<SpanData> {
        let _ = self.provider.force_flush();
        #[allow(clippy::expect_used)]
        self.exporter.get_finished_spans().expect("in-memory exporter")
    }

    /// The first finished span named `name`.
    ///
    /// # Panics
    /// When no such span finished.
    #[must_use]
    pub fn span(&self, name: &str) -> SpanData {
        #[allow(clippy::panic)]
        self.spans()
            .into_iter()
            .find(|span| span.name == name)
            .unwrap_or_else(|| panic!("no finished span {name}"))
    }

    /// The attribute `key` of the first finished span named `name`, as a string.
    ///
    /// # Panics
    /// When no such span finished.
    #[must_use]
    pub fn attribute(&self, name: &str, key: &str) -> Option<String> {
        self.span(name)
            .attributes
            .iter()
            .find(|kv| kv.key.as_str() == key)
            .map(|kv| kv.value.to_string())
    }

    /// The exported tenant (`kn.tenant.id`) of the first finished span named `name`.
    ///
    /// # Panics
    /// When no such span finished, or it carries the attribute twice.
    #[must_use]
    pub fn tenant(&self, name: &str) -> Option<String> {
        let span = self.span(name);
        let values: Vec<_> = span
            .attributes
            .iter()
            .filter(|kv| kv.key.as_str() == ATTRIBUTE)
            .map(|kv| kv.value.to_string())
            .collect();
        assert!(values.len() <= 1, "one tenant attribute at most: {values:?}");
        values.into_iter().next()
    }
}

impl Default for Traced {
    fn default() -> Self {
        Self::new()
    }
}
