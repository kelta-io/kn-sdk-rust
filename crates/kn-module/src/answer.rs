//! Responses the SDK builds itself.

use axum::body::Body;
use axum::response::Response;
use http::{HeaderValue, StatusCode, header};
use serde::Serialize;

/// `status` with no body.
pub(crate) fn empty(status: StatusCode) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}

/// `503` with `Retry-After: 1` (C9 (3), C10, C23).
pub(crate) fn retry_later() -> Response {
    let mut response = empty(StatusCode::SERVICE_UNAVAILABLE);
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

/// `status` with `value` as `application/json`. A value that does not serialize is the author's
/// bug: `500`, logged.
pub(crate) fn json(status: StatusCode, value: &impl Serialize) -> Response {
    match serde_json::to_vec(value) {
        Ok(bytes) => bytes_as(status, "application/json", bytes),
        Err(error) => author_bug("answer does not serialize", &error),
    }
}

/// `status` with `bytes` as `content_type`.
pub(crate) fn bytes_as(status: StatusCode, content_type: &'static str, bytes: Vec<u8>) -> Response {
    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
}

/// A JSON:API error document with one error of `code` (C13's `422`, C23's reused key).
pub(crate) fn error_document(status: StatusCode, code: &str, detail: &str) -> Response {
    let document = serde_json::json!({
        "errors": [{ "status": status.as_u16().to_string(), "code": code, "detail": detail }]
    });
    match serde_json::to_vec(&document) {
        Ok(bytes) => bytes_as(status, "application/vnd.api+json", bytes),
        Err(error) => author_bug("error document", &error),
    }
}

/// `500` for something the module's author got wrong (an answer outside the protocol): the reason
/// is logged at `error`, never sent.
pub(crate) fn author_bug(what: &str, reason: &dyn std::fmt::Display) -> Response {
    tracing::error!(what, %reason, "the module's answer breaks the protocol");
    empty(StatusCode::INTERNAL_SERVER_ERROR)
}

/// C20: an answer the SDK built is at most `cap` bytes; a larger one is the author's bug (`500`).
/// A streamed or upgraded answer is never buffered here: only the kinds whose answers are JSON
/// documents call it.
pub(crate) async fn capped(response: Response, cap: usize) -> Response {
    let (parts, body) = response.into_parts();
    match axum::body::to_bytes(body, cap).await {
        Ok(bytes) => Response::from_parts(parts, Body::from(bytes)),
        Err(error) => author_bug("answer over the configured cap", &error),
    }
}
