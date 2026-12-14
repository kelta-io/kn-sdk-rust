//! The tenant context of a signal (kn-dev spec p5/17 C1, C7). A security path: this file is the
//! one place a span, a log record or a stdout line gets its `kn.tenant.id`.
//!
//! - [`record`] gives a span a tenant. It is the only writer: no other code names the attribute.
//!   Every descendant span created after it, and every event inside it, inherits that tenant.
//! - A span that records a tenant different from the one it inherited (or recorded before) is
//!   **conflicted**: it and every descendant export no tenant at all, the event
//!   `kn_telemetry::tenant` logs `warn` with both ids, and
//!   `kn_telemetry_tenant_conflicts_total` counts it.
//! - The exported attribute is added by [`TenantSpanProcessor`] when a span ends, from the
//!   context this layer kept. It first removes any `kn.tenant.id` or `kn_tenant_id` attribute a
//!   span carries, so a field written any other way never reaches the backends.
//! - The context is never read from or written to baggage, `tracestate` or any header.
//! - Work that outlives its unit starts under [`spawn_detached`]: a new root span, no tenant.
//! - [`tenant_event!`](crate::tenant_event) marks a log record as visible to its tenant
//!   (`kn.visible`): a literal message and typed fields only ([`Visible`]).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use opentelemetry::trace::{SpanContext, SpanId, TraceContextExt as _, TraceId};
use opentelemetry::{Context as OtelContext, KeyValue};
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::trace::{SpanData, SpanProcessor};
use tracing::Span;
use tracing::span::{Attributes, Id};
use tracing_subscriber::Registry;
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::{LookupSpan, SpanData as _};
use uuid::Uuid;

/// The attribute that names a signal's tenant (kn-protocol `docs/telemetry.md`).
pub const ATTRIBUTE: &str = "kn.tenant.id";

/// The attribute that names the org-tree node a signal's work was bound to (kn-dev spec p9/06
/// R62): exported only beside [`ATTRIBUTE`], written only by [`record_node`].
pub const NODE_ATTRIBUTE: &str = "kn.org_node.id";

/// The Loki and Prometheus form of [`ATTRIBUTE`] (dots become underscores): Loki's label and
/// the span metrics' label (kn-protocol `docs/telemetry.md`); stripped as well.
pub const LOKI_ATTRIBUTE: &str = "kn_tenant_id";

/// The attribute that marks a log record as visible to its tenant (C7).
pub const VISIBLE_ATTRIBUTE: &str = "kn.visible";

/// The field [`tenant_event!`](crate::tenant_event) writes. The log bridge turns it into
/// [`VISIBLE_ATTRIBUTE`]; an event field named `kn.visible` is stripped.
#[doc(hidden)]
pub const VISIBLE_FIELD: &str = "kn_telemetry_visible";

/// A span's tenant context, kept in its extensions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Tenancy {
    /// No tenant: platform work, or a root span nothing recorded on.
    #[default]
    None,
    /// The span's work is this tenant's.
    Tenant(Uuid),
    /// Two tenants met in this span or above it: nothing is exported.
    Conflicted,
}

impl Tenancy {
    /// The tenant to stamp, when there is exactly one.
    pub(crate) fn tenant(self) -> Option<Uuid> {
        match self {
            Self::Tenant(tenant) => Some(tenant),
            Self::None | Self::Conflicted => None,
        }
    }
}

/// What the layer keeps per span.
#[derive(Clone, Copy, Debug, Default)]
struct SpanTenancy {
    tenancy: Tenancy,
    /// The node the work is bound to (kn-dev spec p9/06 R62), kept like the tenant: inherited,
    /// and conflicted when a second node is recorded.
    node: Tenancy,
    /// The OpenTelemetry ids, once the span started and was sampled.
    otel: Option<(TraceId, SpanId)>,
}

/// The tenancy of every live sampled span, by span id, which [`TenantSpanProcessor`] reads when
/// the span ends.
#[derive(Debug, Default)]
pub(crate) struct Stamps {
    spans: Mutex<HashMap<SpanId, (Tenancy, Tenancy)>>,
}

impl Stamps {
    fn set(&self, span: SpanId, tenancy: Tenancy, node: Tenancy) {
        self.spans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(span, (tenancy, node));
    }

    /// Gives `span` its parent's tenancy and node unless it has one of its own: the stamp of a span the
    /// program never enters (one only used as a parent, such as the edge's
    /// `edge.upstream.connect`), which [`TenantLayer`] never sees start.
    fn inherit(&self, span: SpanId, parent: SpanId) {
        let mut spans = self.spans.lock().unwrap_or_else(PoisonError::into_inner);
        if spans.contains_key(&span) {
            return;
        }
        if let Some(tenancy) = spans.get(&parent).copied() {
            spans.insert(span, tenancy);
        }
    }

    fn take(&self, span: SpanId) -> (Tenancy, Tenancy) {
        self.spans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&span)
            .unwrap_or_default()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.spans.lock().unwrap_or_else(PoisonError::into_inner).len()
    }
}

/// Counts of the tenant layer, also exported as metrics.
static CONFLICTS: AtomicU64 = AtomicU64::new(0);

/// Conflicts seen by this process (`kn_telemetry_tenant_conflicts_total`).
pub fn conflicts() -> u64 {
    CONFLICTS.load(Ordering::Relaxed)
}

fn count_conflict() {
    static COUNTER: OnceLock<opentelemetry::metrics::Counter<u64>> = OnceLock::new();
    CONFLICTS.fetch_add(1, Ordering::Relaxed);
    COUNTER
        .get_or_init(|| {
            opentelemetry::global::meter("kn-telemetry")
                .u64_counter("kn_telemetry_tenant_conflicts_total")
                .build()
        })
        .add(1, &[]);
}

/// The `tracing` layer that carries the tenant context. [`crate::init`] installs it after the
/// OpenTelemetry layer, so a span's OpenTelemetry context exists when this layer sees it enter.
#[derive(Debug, Clone)]
pub struct TenantLayer {
    stamps: Arc<Stamps>,
}

impl TenantLayer {
    /// A layer for a test subscriber, without the processor: [`current`] answers, and nothing is
    /// exported.
    pub fn for_tests() -> Self {
        Self::new().0
    }

    /// A layer and the processor that stamps what it records.
    pub(crate) fn new() -> (Self, Arc<Stamps>) {
        let stamps = Arc::new(Stamps::default());
        (Self { stamps: stamps.clone() }, stamps)
    }
}

impl<S> tracing_subscriber::Layer<S> for TenantLayer
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let parent = if attrs.is_root() {
            None
        } else if let Some(parent) = attrs.parent() {
            ctx.span(parent)
        } else {
            ctx.lookup_current()
        };
        let (tenancy, node) = parent
            .and_then(|parent| parent.extensions().get::<SpanTenancy>().map(|t| (t.tenancy, t.node)))
            .unwrap_or_default();
        if let Some(span) = ctx.span(id) {
            span.extensions_mut().insert(SpanTenancy {
                tenancy,
                node,
                otel: None,
            });
        }
    }

    fn on_enter(&self, id: &Id, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(id) else { return };
        let known = span.extensions().get::<SpanTenancy>().copied();
        let Some(known) = known else { return };
        if known.otel.is_some() {
            return;
        }
        // The OpenTelemetry layer started the span's context on this enter; read its ids. Never
        // hold the extensions while asking for it.
        let Some(cx) = tracing::dispatcher::get_default(|d| tracing_opentelemetry::get_otel_context(id, d)) else {
            return;
        };
        let span_context: SpanContext = cx.span().span_context().clone();
        if !span_context.is_valid() || !span_context.is_sampled() {
            return;
        }
        let ids = (span_context.trace_id(), span_context.span_id());
        let (tenancy, node) = {
            let mut extensions = span.extensions_mut();
            let Some(state) = extensions.get_mut::<SpanTenancy>() else {
                return;
            };
            state.otel = Some(ids);
            (state.tenancy, state.node)
        };
        self.stamps.set(ids.1, tenancy, node);
    }
}

/// The tenancy of the span `id` in `dispatch`, for the log bridge and the stdout lines.
pub(crate) fn tenancy_of<S>(span: &tracing_subscriber::registry::SpanRef<'_, S>) -> (Tenancy, Option<(TraceId, SpanId)>)
where
    S: for<'a> LookupSpan<'a>,
{
    span.extensions()
        .get::<SpanTenancy>()
        .map_or((Tenancy::None, None), |t| (t.tenancy, t.otel))
}

/// The tenant of a span a `tracing` layer holds, if exactly one (a layer cannot use [`current`]:
/// inside a subscriber callback `tracing` hands out no dispatcher).
pub fn of_span_ref<S>(span: &tracing_subscriber::registry::SpanRef<'_, S>) -> Option<Uuid>
where
    S: for<'a> LookupSpan<'a>,
{
    tenancy_of(span).0.tenant()
}

/// Gives `span` (and every span created inside it afterwards) the tenant `tenant`: the one way a
/// signal gets a tenant (C1). Call it only with a tenant from a verified source: the edge's route
/// plan, a verified assertion or module call, a claimed job, a checked consumer delivery.
///
/// When the span already carries a different tenant, the span becomes conflicted: it and its
/// later descendants export no tenant. A span outside the subscriber (no layer installed) is
/// left as it is.
///
/// Recording starts the span's OpenTelemetry context when it is not started yet. Set a remote
/// parent (`set_remote_parent`, `OpenTelemetrySpanExt::set_parent`) **before** this call: a
/// started span takes no parent.
pub fn record(span: &Span, tenant: Uuid) {
    stamp(span, tenant, None);
}

/// [`record`], and the org-tree node the span's work is bound to (kn-dev spec p9/06 R62): a
/// verified assertion's `nid`, a module call's `caller.nid`, a claimed job's binding. The node is
/// inherited like the tenant and exported as [`NODE_ATTRIBUTE`] beside the tenant only; a second,
/// different node in one span exports none.
pub fn record_node(span: &Span, tenant: Uuid, node: Uuid) {
    stamp(span, tenant, Some(node));
}

/// Merges `recorded` into `before`: the first value is kept, a different one conflicts.
fn merged(before: Tenancy, recorded: Uuid) -> Tenancy {
    match before {
        Tenancy::None => Tenancy::Tenant(recorded),
        Tenancy::Tenant(existing) if existing == recorded => before,
        Tenancy::Tenant(_) | Tenancy::Conflicted => Tenancy::Conflicted,
    }
}

fn stamp(span: &Span, tenant: Uuid, node: Option<Uuid>) {
    let conflict = span
        .with_subscriber(|(id, dispatch)| {
            let layer = dispatch.downcast_ref::<TenantLayer>()?;
            let registry = dispatch.downcast_ref::<Registry>()?;
            let data = registry.span_data(id)?;
            let (before, after, otel) = {
                let mut extensions = data.extensions_mut();
                let state = extensions.get_mut::<SpanTenancy>()?;
                let before = state.tenancy;
                state.tenancy = merged(before, tenant);
                if let Some(node) = node {
                    state.node = merged(state.node, node);
                }
                (before, state.tenancy, state.otel)
            };
            // A span never entered yet (the edge's entry span) has no ids: start its context
            // now, with no extensions held, so the exported span carries the tenant too.
            let otel = otel.or_else(|| {
                let cx = tracing_opentelemetry::get_otel_context(id, dispatch)?;
                let span_context: SpanContext = cx.span().span_context().clone();
                if !span_context.is_valid() || !span_context.is_sampled() {
                    return None;
                }
                let ids = (span_context.trace_id(), span_context.span_id());
                let mut extensions = data.extensions_mut();
                let state = extensions.get_mut::<SpanTenancy>()?;
                state.otel = Some(ids);
                Some(ids)
            });
            if let Some((_, span_id)) = otel {
                let node = data
                    .extensions()
                    .get::<SpanTenancy>()
                    .map(|t| t.node)
                    .unwrap_or_default();
                layer.stamps.set(span_id, after, node);
            }
            match (before, after) {
                (Tenancy::Tenant(existing), Tenancy::Conflicted) => Some(Some(existing)),
                (Tenancy::Conflicted, Tenancy::Conflicted) => Some(None),
                _ => None,
            }
        })
        .flatten();
    // Logged after every lock is released: the event's own layers read this span.
    if let Some(existing) = conflict {
        count_conflict();
        tracing::warn!(
            target: "kn_telemetry::tenant",
            existing = existing.map(|t| t.to_string()),
            recorded = %tenant,
            "two tenants in one span: its signals carry no tenant"
        );
    }
}

/// The tenant `span` carries, if exactly one; `None` outside the subscriber.
pub fn current(span: &Span) -> Option<Uuid> {
    span.with_subscriber(|(id, dispatch)| {
        let registry = dispatch.downcast_ref::<Registry>()?;
        let data = registry.span_data(id)?;
        let tenancy = data.extensions().get::<SpanTenancy>()?.tenancy;
        tenancy.tenant()
    })
    .flatten()
}

/// Spawns `future` as long-lived work under a new root span named by `task`, with no tenant
/// context: a worker loop, a refresher or a pool task must never inherit the tenant of whatever
/// started it (C1). Work that ends with its unit uses `tokio::spawn` with `in_current_span`.
pub fn spawn_detached<F>(task: &'static str, future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    use tracing::Instrument as _;
    let span = tracing::info_span!(parent: None, "kn.detached", task);
    tokio::spawn(future.instrument(span))
}

/// The span processor that stamps each ending span with the tenant [`TenantLayer`] kept, after
/// removing any tenant attribute the span recorded itself.
#[derive(Debug)]
pub(crate) struct TenantSpanProcessor<P> {
    inner: P,
    stamps: Arc<Stamps>,
}

impl<P> TenantSpanProcessor<P> {
    pub(crate) fn new(inner: P, stamps: Arc<Stamps>) -> Self {
        Self { inner, stamps }
    }
}

/// Removes every attribute a span or record must not carry unless this module put it there.
pub(crate) fn is_reserved(key: &str) -> bool {
    key == ATTRIBUTE
        || key == LOKI_ATTRIBUTE
        || key == NODE_ATTRIBUTE
        || key == VISIBLE_ATTRIBUTE
        || key == VISIBLE_FIELD
}

/// `kn.entry`: the edge's entry span marker. Like the tenant, it is never a resource attribute.
pub const ENTRY_ATTRIBUTE: &str = "kn.entry";

/// The attributes a process's OpenTelemetry resource keeps (kn-dev spec p5/18 C21): every one of
/// `attributes` but the tenant ([`is_reserved`]) and `kn.entry`, each dropped with a `warn`. A
/// metrics generator that falls back from span to resource attributes would otherwise stamp
/// every span of the process with one tenant, or mark every span an entry span.
pub(crate) fn resource_attributes(attributes: Vec<KeyValue>) -> Vec<KeyValue> {
    attributes
        .into_iter()
        .filter(|kv| {
            let key = kv.key.as_str();
            let refused = is_reserved(key) || key == ENTRY_ATTRIBUTE;
            if refused {
                tracing::warn!(
                    target: "kn_telemetry::tenant",
                    attribute = key,
                    "a resource attribute that names a tenant or an entry span is dropped"
                );
            }
            !refused
        })
        .collect()
}

impl<P: SpanProcessor> SpanProcessor for TenantSpanProcessor<P> {
    fn on_start(&self, span: &mut opentelemetry_sdk::trace::Span, cx: &OtelContext) {
        // A span starts under its parent's tenancy (C1: every descendant span carries it). The
        // layer's stamp, written when the span is entered or recorded, replaces this one; a span
        // that is never entered keeps it. A remote parent has no stamp, so it gives nothing.
        let own = opentelemetry::trace::Span::span_context(span).span_id();
        let parent = cx.span().span_context().clone();
        if parent.is_valid() && !parent.is_remote() {
            self.stamps.inherit(own, parent.span_id());
        }
        self.inner.on_start(span, cx);
    }

    fn on_end(&self, mut span: SpanData) {
        span.attributes.retain(|kv| !is_reserved(kv.key.as_str()));
        let (tenancy, node) = self.stamps.take(span.span_context.span_id());
        if let Some(tenant) = tenancy.tenant() {
            span.attributes.push(KeyValue::new(ATTRIBUTE, tenant.to_string()));
            if let Some(node) = node.tenant() {
                span.attributes.push(KeyValue::new(NODE_ATTRIBUTE, node.to_string()));
            }
        }
        self.inner.on_end(span);
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.inner.force_flush()
    }

    fn shutdown_with_timeout(&self, timeout: std::time::Duration) -> OTelSdkResult {
        self.inner.shutdown_with_timeout(timeout)
    }

    fn set_resource(&mut self, resource: &opentelemetry_sdk::Resource) {
        self.inner.set_resource(resource);
    }
}

/// A field value [`tenant_event!`](crate::tenant_event) accepts: an id, a code, a count, a
/// duration or a flag, never text a caller sent. `&'static str` is a code the program wrote;
/// a `String` or a borrowed `&str` does not qualify.
///
/// ```compile_fail
/// let caller_text = String::from("from a request");
/// kn_telemetry::tenant_event!(tracing::Level::INFO, "seen", value = caller_text);
/// ```
pub trait Visible {
    /// What the event records.
    type Field: tracing::Value;
    /// The value as a `tracing` field.
    fn field(&self) -> Self::Field;
}

impl Visible for Uuid {
    type Field = tracing::field::DisplayValue<Uuid>;
    fn field(&self) -> Self::Field {
        tracing::field::display(*self)
    }
}

impl Visible for &'static str {
    type Field = &'static str;
    fn field(&self) -> Self::Field {
        self
    }
}

impl Visible for std::time::Duration {
    type Field = f64;
    fn field(&self) -> Self::Field {
        self.as_secs_f64() * 1000.0
    }
}

macro_rules! visible_number {
    ($($t:ty => $as:ty),*) => {$(
        impl Visible for $t {
            type Field = $as;
            fn field(&self) -> Self::Field {
                <$as>::from(*self)
            }
        }
    )*};
}

visible_number!(u8 => u64, u16 => u64, u32 => u64, u64 => u64, i32 => i64, i64 => i64, bool => bool, f64 => f64);

/// A log event its tenant may read (kn-dev spec p5/17 C7): a literal message and typed fields
/// ([`tenant::Visible`](crate::tenant::Visible)). Every other event stays with the operator.
///
/// ```
/// let job = uuid::Uuid::nil();
/// kn_telemetry::tenant_event!(tracing::Level::INFO, "job run finished", job.id = job, status = "succeeded");
/// ```
#[macro_export]
macro_rules! tenant_event {
    ($level:expr, $message:literal $(, $($key:ident).+ = $value:expr)* $(,)?) => {
        ::tracing::event!(
            $level,
            kn_telemetry_visible = true,
            $($($key).+ = $crate::tenant::Visible::field(&$value),)*
            $message
        )
    };
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used)]

    /// Spec p5/18 C21: the tenant and `kn.entry` never reach a resource.
    #[test]
    fn resource_tenant_and_entry_are_dropped() {
        let kept = resource_attributes(vec![
            KeyValue::new("service.name", "kn-core"),
            KeyValue::new(ATTRIBUTE, "0193b1d2-0000-7000-8000-000000000001"),
            KeyValue::new(LOKI_ATTRIBUTE, "x"),
            KeyValue::new(ENTRY_ATTRIBUTE, true),
            KeyValue::new(VISIBLE_ATTRIBUTE, true),
            KeyValue::new("service.version", "1"),
        ]);
        let keys: Vec<&str> = kept.iter().map(|kv| kv.key.as_str()).collect();
        assert_eq!(keys, ["service.name", "service.version"]);
    }

    use opentelemetry::trace::TracerProvider as _;
    use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider, SimpleSpanProcessor};
    use tracing_subscriber::layer::SubscriberExt as _;

    use super::*;

    /// A subscriber with the OpenTelemetry layer and the tenant layer, exporting to memory.
    pub(crate) fn traced() -> (
        impl tracing::Subscriber + for<'a> LookupSpan<'a> + Send + Sync,
        InMemorySpanExporter,
        SdkTracerProvider,
    ) {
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
        (subscriber, exporter, provider)
    }

    fn tenant_of(exporter: &InMemorySpanExporter, name: &str) -> Option<String> {
        let spans = exporter.get_finished_spans().unwrap();
        let span = spans
            .iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("no span {name}"));
        let values: Vec<_> = span
            .attributes
            .iter()
            .filter(|kv| kv.key.as_str() == ATTRIBUTE)
            .map(|kv| kv.value.to_string())
            .collect();
        assert!(values.len() <= 1, "one tenant attribute at most: {values:?}");
        values.into_iter().next()
    }

    fn a() -> Uuid {
        Uuid::from_u128(0xa)
    }

    fn b() -> Uuid {
        Uuid::from_u128(0xb)
    }

    #[test]
    fn descendants_and_events_inherit_the_tenant() {
        let (subscriber, exporter, _provider) = traced();
        tracing::subscriber::with_default(subscriber, || {
            let root = tracing::info_span!("root");
            record(&root, a());
            root.in_scope(|| {
                let child = tracing::info_span!("child");
                child.in_scope(|| {
                    let grandchild = tracing::info_span!("grandchild");
                    assert_eq!(current(&grandchild), Some(a()));
                    grandchild.in_scope(|| {});
                });
            });
        });
        for name in ["root", "child", "grandchild"] {
            assert_eq!(tenant_of(&exporter, name), Some(a().to_string()), "{name}");
        }
    }

    fn node_of(exporter: &InMemorySpanExporter, name: &str) -> Option<String> {
        let spans = exporter.get_finished_spans().unwrap();
        let span = spans.iter().find(|s| s.name == name).unwrap();
        span.attributes
            .iter()
            .find(|kv| kv.key.as_str() == NODE_ATTRIBUTE)
            .map(|kv| kv.value.to_string())
    }

    /// Kn-dev spec p9/06 R62: `record_node` stamps the node beside the tenant, inherited; a
    /// span with only a tenant carries no node, a second node exports none, and a field written
    /// any other way is stripped.
    #[test]
    fn stamps_org_node() {
        let (subscriber, exporter, _provider) = traced();
        let node = Uuid::from_u128(0xc);
        tracing::subscriber::with_default(subscriber, || {
            let plain = tracing::info_span!("plain", "kn.org_node.id" = "forged");
            record(&plain, a());
            plain.in_scope(|| {});
            let root = tracing::info_span!("root");
            record_node(&root, a(), node);
            root.in_scope(|| {
                let child = tracing::info_span!("child");
                child.in_scope(|| {});
                let other = tracing::info_span!("other");
                record_node(&other, a(), Uuid::from_u128(0xd));
                other.in_scope(|| {});
            });
        });
        assert_eq!(tenant_of(&exporter, "plain"), Some(a().to_string()));
        assert_eq!(node_of(&exporter, "plain"), None);
        for name in ["root", "child"] {
            assert_eq!(tenant_of(&exporter, name), Some(a().to_string()), "{name}");
            assert_eq!(node_of(&exporter, name), Some(node.to_string()), "{name}");
        }
        assert_eq!(tenant_of(&exporter, "other"), Some(a().to_string()));
        assert_eq!(node_of(&exporter, "other"), None, "two nodes export none");
    }

    #[test]
    fn a_descendant_never_entered_exports_the_tenant() {
        // The edge's `edge.upstream.connect`: made under the entry span, used only as a parent and
        // recorded, never entered. Its entered child must not be the only one with the tenant.
        let (subscriber, exporter, _provider) = traced();
        tracing::subscriber::with_default(subscriber, || {
            let root = tracing::info_span!("root");
            record(&root, a());
            let parent = tracing::info_span!(parent: &root, "never-entered", reused = tracing::field::Empty);
            let child = tracing::info_span!(parent: &parent, "entered");
            child.in_scope(|| {});
            drop(child);
            parent.record("reused", true);
        });
        for name in ["root", "never-entered", "entered"] {
            assert_eq!(tenant_of(&exporter, name), Some(a().to_string()), "{name}");
        }
    }

    #[test]
    fn a_conflicted_parent_gives_a_never_entered_child_no_tenant() {
        let (subscriber, exporter, _provider) = traced();
        tracing::subscriber::with_default(subscriber, || {
            let root = tracing::info_span!("root");
            record(&root, a());
            record(&root, b());
            let child = tracing::info_span!(parent: &root, "never-entered");
            drop(child);
        });
        assert_eq!(tenant_of(&exporter, "root"), None);
        assert_eq!(tenant_of(&exporter, "never-entered"), None);
    }

    #[test]
    fn conflict_exports_no_tenant_and_is_counted() {
        let (subscriber, exporter, _provider) = traced();
        let before = conflicts();
        tracing::subscriber::with_default(subscriber, || {
            let root = tracing::info_span!("root");
            record(&root, a());
            root.in_scope(|| {
                let unit = tracing::info_span!("unit");
                unit.in_scope(|| {
                    record(&Span::current(), b());
                    let below = tracing::info_span!("below");
                    below.in_scope(|| {});
                    record(&Span::current(), a());
                });
            });
        });
        assert_eq!(
            tenant_of(&exporter, "root"),
            Some(a().to_string()),
            "the parent keeps its own"
        );
        assert_eq!(tenant_of(&exporter, "unit"), None);
        assert_eq!(tenant_of(&exporter, "below"), None);
        assert!(conflicts() >= before + 2, "both conflicting records count");
    }

    #[tokio::test]
    async fn spawned_worker_does_not_inherit() {
        let (subscriber, exporter, _provider) = traced();
        let _guard = tracing::subscriber::set_default(subscriber);
        let unit = tracing::info_span!("unit");
        record(&unit, a());
        let handle = {
            let _entered = unit.enter();
            spawn_detached("worker", async {
                let inside = tracing::info_span!("worker.step");
                let tenant = current(&inside);
                inside.in_scope(|| {});
                tenant
            })
        };
        assert_eq!(handle.await.unwrap(), None);
        drop(unit);
        assert_eq!(tenant_of(&exporter, "worker.step"), None);
        assert_eq!(tenant_of(&exporter, "kn.detached"), None);
        assert_eq!(tenant_of(&exporter, "unit"), Some(a().to_string()));
    }

    #[test]
    fn colliding_field_names_are_stripped() {
        let (subscriber, exporter, _provider) = traced();
        tracing::subscriber::with_default(subscriber, || {
            let forged = tracing::info_span!("forged", kn.tenant.id = %b(), kn_tenant_id = %b());
            forged.in_scope(|| {});
            let stamped = tracing::info_span!("stamped", kn.tenant.id = %b());
            record(&stamped, a());
            stamped.in_scope(|| {});
        });
        assert_eq!(tenant_of(&exporter, "forged"), None);
        let spans = exporter.get_finished_spans().unwrap();
        let forged = spans.iter().find(|s| s.name == "forged").unwrap();
        assert!(forged.attributes.iter().all(|kv| !is_reserved(kv.key.as_str())));
        assert_eq!(tenant_of(&exporter, "stamped"), Some(a().to_string()));
    }

    #[test]
    fn no_context_exports_no_attribute() {
        let (subscriber, exporter, _provider) = traced();
        tracing::subscriber::with_default(subscriber, || {
            let platform = tracing::info_span!("platform");
            assert_eq!(current(&platform), None);
            platform.in_scope(|| {});
        });
        assert_eq!(tenant_of(&exporter, "platform"), None);
    }

    #[test]
    fn baggage_and_tracestate_never_set_the_tenant() {
        use opentelemetry::baggage::BaggageExt as _;
        use opentelemetry::trace::{TraceFlags, TraceState};
        use tracing_opentelemetry::OpenTelemetrySpanExt as _;

        let (subscriber, exporter, _provider) = traced();
        tracing::subscriber::with_default(subscriber, || {
            let state = TraceState::from_key_value([("kn", b().simple().to_string())]).unwrap();
            let remote = SpanContext::new(
                TraceId::from(7_u128),
                SpanId::from(7_u64),
                TraceFlags::SAMPLED,
                true,
                state,
            );
            let parent = OtelContext::new()
                .with_remote_span_context(remote)
                .with_baggage([KeyValue::new(ATTRIBUTE, b().to_string())]);
            let span = tracing::info_span!("joined");
            span.set_parent(parent).unwrap();
            span.in_scope(|| {});
        });
        assert_eq!(tenant_of(&exporter, "joined"), None);
    }

    #[test]
    fn unsampled_spans_leave_no_entry() {
        let exporter = InMemorySpanExporter::default();
        let (layer, stamps) = TenantLayer::new();
        let provider = SdkTracerProvider::builder()
            .with_sampler(opentelemetry_sdk::trace::Sampler::AlwaysOff)
            .with_span_processor(TenantSpanProcessor::new(
                SimpleSpanProcessor::new(exporter.clone()),
                stamps.clone(),
            ))
            .build();
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("test")))
            .with(layer);
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("dropped");
            record(&span, a());
            span.in_scope(|| {});
        });
        assert_eq!(stamps.len(), 0);
    }
}
