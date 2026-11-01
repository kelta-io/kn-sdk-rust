//! The request id (spec p1/08 C4, Q15): one id per HTTP request, set before routing on every
//! service route (and the fallback), sent back as `X-Request-Id` on every response, and put on
//! the request's span. The edge sets it (spec p1/10); a service accepts the header when it is 1–64
//! characters of `[A-Za-z0-9._-]`, else makes a UUIDv7, so a malformed or injected value never
//! reaches logs or answers.

use std::convert::Infallible;
use std::fmt;
use std::sync::Arc;

use axum::extract::{FromRequestParts, Request};
use axum::http::request::Parts;
use axum::http::{HeaderName, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;

/// `X-Request-Id`.
pub const REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");

/// The longest request id accepted from the header.
pub const MAX_LEN: usize = 64;

/// One request's id. Handlers take it as an extractor; outside the request-id layer (a unit
/// test calling a handler directly) the extractor makes a fresh one.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RequestId(Arc<str>);

impl RequestId {
    /// A new UUIDv7 id.
    pub fn generate() -> Self {
        Self(uuid::Uuid::now_v7().to_string().into())
    }

    /// The header's value when it is a valid id, else a new one.
    pub fn from_header(value: Option<&HeaderValue>) -> Self {
        value
            .and_then(|v| v.to_str().ok())
            .and_then(Self::parse)
            .unwrap_or_else(Self::generate)
    }

    /// `value` when it is 1–64 characters of `[A-Za-z0-9._-]`.
    pub fn parse(value: &str) -> Option<Self> {
        let valid = !value.is_empty()
            && value.len() <= MAX_LEN
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        valid.then(|| Self(value.into()))
    }

    /// The id.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<S: Send + Sync> FromRequestParts<S> for RequestId {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(parts
            .extensions
            .get::<RequestId>()
            .cloned()
            .unwrap_or_else(Self::generate))
    }
}

/// The layer: takes or makes the id, stores it in the request's extensions (before the trace
/// layer names the span) and sets it on the response.
pub(crate) async fn layer(mut request: Request, next: Next) -> Response {
    let id = RequestId::from_header(request.headers().get(&REQUEST_ID_HEADER));
    request.extensions_mut().insert(id.clone());
    let mut response = next.run(request).await;
    if let Ok(value) = HeaderValue::from_str(id.as_str()) {
        response.headers_mut().insert(REQUEST_ID_HEADER, value);
    }
    response
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// Spec p1/08 C4, Q15.
    #[test]
    fn accepts_valid_header_else_uuid_v7() {
        let ok = HeaderValue::from_static("edge-0190.a_b");
        assert_eq!(RequestId::from_header(Some(&ok)).as_str(), "edge-0190.a_b");
        let max = "a".repeat(MAX_LEN);
        assert_eq!(RequestId::parse(&max).unwrap().as_str(), max);
        for bad in [
            "",
            "has space",
            "semi;colon",
            "slash/",
            "ünicode",
            &"a".repeat(MAX_LEN + 1),
        ] {
            assert!(RequestId::parse(bad).is_none(), "{bad:?}");
        }
        let made = RequestId::from_header(Some(&HeaderValue::from_static("bad value")));
        let uuid = uuid::Uuid::parse_str(made.as_str()).unwrap();
        assert_eq!(uuid.get_version_num(), 7);
        let missing = RequestId::from_header(None);
        assert_eq!(uuid::Uuid::parse_str(missing.as_str()).unwrap().get_version_num(), 7);
    }
}
