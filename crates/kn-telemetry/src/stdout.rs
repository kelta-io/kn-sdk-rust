//! The stdout JSON line of an event, with its span's tenant as a `kn.tenant.id` member (kn-dev
//! spec p5/17 C6). The line is `tracing-subscriber`'s JSON line otherwise unchanged.

use tracing_subscriber::fmt::FmtContext;
use tracing_subscriber::fmt::format::{self, FormatEvent, Json, JsonFields, Writer};
use tracing_subscriber::registry::LookupSpan;

use crate::tenant;

/// The JSON event format with the tenant member.
pub(crate) struct TenantJson {
    inner: format::Format<Json>,
}

impl TenantJson {
    pub(crate) fn new() -> Self {
        Self {
            inner: format::format().json().flatten_event(true),
        }
    }
}

impl<S> FormatEvent<S, JsonFields> for TenantJson
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, JsonFields>,
        mut writer: Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        let mut line = String::new();
        self.inner.format_event(ctx, Writer::new(&mut line), event)?;
        let tenant = ctx
            .event_scope()
            .and_then(|mut scope| scope.next())
            .and_then(|span| tenant::tenancy_of(&span).0.tenant());
        if let Some(tenant) = tenant {
            let end = line.trim_end_matches('\n');
            if let Some(body) = end.strip_suffix('}') {
                let separator = if body.ends_with('{') { "" } else { "," };
                let newline = if line.ends_with('\n') { "\n" } else { "" };
                return write!(
                    writer,
                    "{body}{separator}\"{}\":\"{tenant}\"}}{newline}",
                    tenant::ATTRIBUTE
                );
            }
        }
        writer.write_str(&line)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::{Arc, Mutex};

    use tracing_subscriber::layer::SubscriberExt as _;
    use uuid::Uuid;

    use super::*;

    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn stdout_lines_carry_the_tenant() {
        let sink = Sink::default();
        let writer = sink.clone();
        let (layer, _stamps) = tenant::TenantLayer::new();
        let subscriber = tracing_subscriber::registry().with(layer).with(
            tracing_subscriber::fmt::layer()
                .json()
                .flatten_event(true)
                .event_format(TenantJson::new())
                .with_writer(move || writer.clone()),
        );
        let tenant = Uuid::from_u128(0xa);
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("unit");
            tenant::record(&span, tenant);
            span.in_scope(|| tracing::info!(n = 1, "inside"));
            tracing::info!("outside");
        });
        let out = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<serde_json::Value> = out.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["kn.tenant.id"], tenant.to_string());
        assert_eq!(lines[0]["message"], "inside");
        assert!(lines[1].get("kn.tenant.id").is_none());
    }
}
