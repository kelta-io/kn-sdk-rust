//! Deprecated operations of the public API (kn-dev spec p10/15 R27, R28): a response of an
//! operation that kn-protocol marks `deprecated` carries `Deprecation: true` (RFC 9745's boolean
//! form), `Sunset: <HTTP-date>` (RFC 8594) and, with a replacement, `Link: <path>;
//! rel="successor-version"`, and is counted in `kn_api_deprecated_calls_total{operation}`.
//!
//! The table is data: kn-protocol's generated `deprecations.json`, parsed once by
//! [`Deprecations::parse`] and handed to the process with [`crate::Service::deprecations`]. An
//! empty table (nothing is deprecated) costs one map lookup of an empty list. The metric carries
//! no tenant, user or app label; the operation id is the only one, and the request span names it
//! (`kn.api.deprecated`), so an operator finds which apps still call it from the request log.

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderName, HeaderValue, Method};
use axum::middleware::Next;
use axum::response::Response;
use opentelemetry::KeyValue;
use opentelemetry::metrics::Counter;
use serde::Deserialize;

/// The counter's name.
pub const METRIC: &str = "kn_api_deprecated_calls_total";

const DEPRECATION: HeaderName = HeaderName::from_static("deprecation");
const SUNSET: HeaderName = HeaderName::from_static("sunset");

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Document {
    operations: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    method: String,
    path: String,
    operation_id: String,
    sunset: String,
    replaced_by: Option<Replacement>,
}

#[derive(Deserialize)]
struct Replacement {
    path: Option<String>,
}

/// One deprecated operation, ready to answer.
#[derive(Debug)]
struct Deprecated {
    operation: String,
    sunset: HeaderValue,
    link: Option<HeaderValue>,
}

/// The deprecated operations of the contract, by method and route pattern.
#[derive(Debug, Default)]
pub struct Deprecations {
    by_route: HashMap<(Method, String), Deprecated>,
}

/// A table that cannot be read.
#[derive(Debug, thiserror::Error)]
#[error("deprecations: {0}")]
pub struct DeprecationsError(String);

/// `Sunset`'s HTTP-date (RFC 9110 §5.6.7) of the date `YYYY-MM-DD`, at 00:00:00 GMT.
fn http_date(day: &str) -> Option<String> {
    let mut parts = day.split('-');
    let (year, month, date): (i64, i64, i64) = (
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    );
    if parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&date) {
        return None;
    }
    // Days since the epoch (Howard Hinnant's civil-from-days, inverted), then the weekday.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + date - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let weekday = WEEKDAYS[usize::try_from(days.rem_euclid(7)).ok()?];
    let month_name = MONTHS[usize::try_from(month - 1).ok()?];
    Some(format!("{weekday}, {date:02} {month_name} {year:04} 00:00:00 GMT"))
}

impl Deprecations {
    /// The table of kn-protocol's `generated/deprecations.json`.
    pub fn parse(json: &str) -> Result<Self, DeprecationsError> {
        let document: Document = serde_json::from_str(json).map_err(|e| DeprecationsError(e.to_string()))?;
        let mut by_route = HashMap::new();
        for entry in document.operations {
            let bad = |what: &str| DeprecationsError(format!("{}: {what}", entry.operation_id));
            let method = entry.method.parse::<Method>().map_err(|_| bad("not a method"))?;
            let sunset = http_date(&entry.sunset)
                .and_then(|date| HeaderValue::from_str(&date).ok())
                .ok_or_else(|| bad("sunset is not a date"))?;
            let link = entry
                .replaced_by
                .and_then(|replacement| replacement.path)
                .and_then(|path| HeaderValue::from_str(&format!("<{path}>; rel=\"successor-version\"")).ok());
            by_route.insert(
                (method, entry.path),
                Deprecated {
                    operation: entry.operation_id,
                    sunset,
                    link,
                },
            );
        }
        Ok(Self { by_route })
    }

    /// Whether nothing is deprecated.
    pub fn is_empty(&self) -> bool {
        self.by_route.is_empty()
    }

    /// The operation id of the deprecated route `method` `pattern`, if it is one.
    pub fn operation(&self, method: &Method, pattern: &str) -> Option<&str> {
        self.by_route
            .get(&(method.clone(), pattern.to_owned()))
            .map(|d| d.operation.as_str())
    }
}

/// The table and its counter.
#[derive(Clone, Debug)]
pub(crate) struct DeprecationState {
    table: Arc<Deprecations>,
    calls: Counter<u64>,
}

impl DeprecationState {
    pub(crate) fn new(table: Arc<Deprecations>) -> Self {
        let calls = opentelemetry::global::meter("kn-service")
            .u64_counter(METRIC)
            .with_description("Calls of deprecated operations (kn-dev spec p10/15 R28).")
            .build();
        Self { table, calls }
    }
}

/// The layer: adds the headers to a deprecated operation's response and counts the call.
pub(crate) async fn layer(State(state): State<DeprecationState>, request: Request, next: Next) -> Response {
    let deprecated = request.extensions().get::<MatchedPath>().and_then(|path| {
        state
            .table
            .by_route
            .get(&(request.method().clone(), path.as_str().to_owned()))
    });
    let Some(deprecated) = deprecated else {
        return next.run(request).await;
    };
    state
        .calls
        .add(1, &[KeyValue::new("operation", deprecated.operation.clone())]);
    tracing::Span::current().record("kn.api.deprecated", deprecated.operation.as_str());
    let (sunset, link) = (deprecated.sunset.clone(), deprecated.link.clone());
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(DEPRECATION, HeaderValue::from_static("true"));
    headers.insert(SUNSET, sunset);
    if let Some(link) = link {
        headers.append(axum::http::header::LINK, link);
    }
    response
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use axum::Router;
    use axum::body::Body;
    use axum::routing::get;
    use tower::ServiceExt as _;

    use super::*;

    const TABLE: &str = r#"{"operations": [{"method": "GET", "path": "/api/old/{id}", "operationId": "getOld",
        "sunset": "2027-06-30", "replacedBy": {"operationId": "getNew", "path": "/api/new/{id}"}}]}"#;

    /// Kn-dev spec p10/15 R27: RFC 8594's date, with the right weekday.
    #[test]
    fn the_sunset_is_an_http_date() {
        assert_eq!(
            http_date("2027-06-30").as_deref(),
            Some("Wed, 30 Jun 2027 00:00:00 GMT")
        );
        assert_eq!(
            http_date("1994-11-06").as_deref(),
            Some("Sun, 06 Nov 1994 00:00:00 GMT")
        );
        assert!(http_date("2027-13-01").is_none());
        assert!(
            Deprecations::parse(
                r#"{"operations": [{"method": "GET", "path": "/x", "operationId": "x", "sunset": "soon"}]}"#
            )
            .is_err()
        );
    }

    fn app(table: &str) -> Router {
        let state = DeprecationState::new(Arc::new(Deprecations::parse(table).unwrap()));
        Router::new()
            .route("/api/old/{id}", get(|| async { "old" }))
            .route("/api/new/{id}", get(|| async { "new" }))
            .layer(axum::middleware::from_fn_with_state(state, layer))
    }

    /// Kn-dev spec p10/15 R27: a deprecated operation answers `Deprecation`, `Sunset` and `Link`;
    /// its replacement and every other route answer none.
    #[tokio::test]
    async fn a_deprecated_operation_carries_its_headers() {
        let old = app(TABLE)
            .oneshot(Request::get("/api/old/7").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(old.headers()["deprecation"], "true");
        assert_eq!(old.headers()["sunset"], "Wed, 30 Jun 2027 00:00:00 GMT");
        assert_eq!(old.headers()["link"], "</api/new/{id}>; rel=\"successor-version\"");
        let new = app(TABLE)
            .oneshot(Request::get("/api/new/7").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert!(new.headers().get("deprecation").is_none());
        assert!(new.headers().get("sunset").is_none());
    }

    #[test]
    fn an_empty_table_is_empty() {
        assert!(Deprecations::parse(r#"{"operations": []}"#).unwrap().is_empty());
    }
}
