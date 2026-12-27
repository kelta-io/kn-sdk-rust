//! Negotiation (spec p2/40 → The rule, as checks, 2; D2, D3, D4, D9): `Accept` (`406`), then
//! `Content-Type` on a `POST` or `PATCH` (`415`), then the query parameters (`400`), before
//! authentication, routing to a handler, or reading the body.

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::response::{IntoResponse, Response};
use http::{Extensions, HeaderMap, Method, Request, StatusCode, header};
use tower::{Layer, Service};

use crate::MEDIA_TYPE;
use crate::document::{ErrorMeta, ErrorObject, Source, errors};
use crate::query::{QueryParams, admit};

/// The JSON:API families a route admits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Families {
    /// `include`.
    pub include: bool,
    /// `fields[TYPE]`.
    pub fields: bool,
    /// `sort`.
    pub sort: bool,
    /// `page[number]`, `page[size]`.
    pub page: bool,
    /// Cursor pages: `page[after]`, `page[size]` (the JSON:API cursor pagination profile's
    /// names). A route admits number pages, cursor pages or both; one that admits both refuses
    /// `page[after]` with `page[number]` itself (kn-dev spec ops/db-query-load C1).
    pub cursor: bool,
    /// `filter[…]`.
    pub filter: bool,
    /// `select[<key>]`: one selector key's value (kn-dev spec p10/11 R35).
    pub select: bool,
}

/// One route's negotiation policy: the families it admits, its implementation parameters
/// (each with a character outside `a-z`), and the extensions it supports (none in Phase 2;
/// D9). Built as a `const`:
///
/// ```
/// use kn_jsonapi::Policy;
/// const LIST: Policy = Policy::new().fields().sort().page().filter();
/// const DIFF: Policy = Policy::new().params(&["fromVersion", "toVersion"]);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Policy {
    /// The families admitted.
    pub families: Families,
    /// The implementation parameters admitted.
    pub params: &'static [&'static str],
    /// The extension URIs supported (`ext`).
    pub ext: &'static [&'static str],
}

impl Policy {
    /// No family, no parameter, no extension.
    pub const NONE: Self = Self::new();

    /// No family, no parameter, no extension.
    pub const fn new() -> Self {
        Self {
            families: Families {
                include: false,
                fields: false,
                sort: false,
                page: false,
                cursor: false,
                filter: false,
                select: false,
            },
            params: &[],
            ext: &[],
        }
    }

    /// Admits `include`.
    #[must_use]
    pub const fn include(mut self) -> Self {
        self.families.include = true;
        self
    }

    /// Admits `fields[TYPE]`.
    #[must_use]
    pub const fn fields(mut self) -> Self {
        self.families.fields = true;
        self
    }

    /// Admits `sort`.
    #[must_use]
    pub const fn sort(mut self) -> Self {
        self.families.sort = true;
        self
    }

    /// Admits `page[number]` and `page[size]`.
    #[must_use]
    pub const fn page(mut self) -> Self {
        self.families.page = true;
        self
    }

    /// Admits `page[after]` and `page[size]`: cursor pages, for a collection whose order is a
    /// stable key (`page[number]` is then refused).
    #[must_use]
    pub const fn cursor(mut self) -> Self {
        self.families.cursor = true;
        self
    }

    /// Admits `filter[…]`.
    #[must_use]
    pub const fn filter(mut self) -> Self {
        self.families.filter = true;
        self
    }

    /// Admits `select[<key>]`, one parameter per selector key (kn-dev spec p10/11 R35).
    #[must_use]
    pub const fn select(mut self) -> Self {
        self.families.select = true;
        self
    }

    /// Admits these implementation parameters.
    #[must_use]
    pub const fn params(mut self, params: &'static [&'static str]) -> Self {
        self.params = params;
        self
    }

    /// Supports these extensions.
    #[must_use]
    pub const fn ext(mut self, ext: &'static [&'static str]) -> Self {
        self.ext = ext;
        self
    }
}

/// Splits `text` at `sep` outside double-quoted strings.
fn split_unquoted(text: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut start, mut quoted, mut escaped) = (0, false, false);
    for (i, c) in text.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            c if c == sep && !quoted => {
                parts.push(&text[start..i]);
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(&text[start..]);
    parts
}

/// A media type's essence (lower case) and its parameters (names lower case, values unquoted).
fn media_type(text: &str) -> (String, Vec<(String, String)>) {
    let mut parts = split_unquoted(text, ';').into_iter();
    let essence = parts.next().unwrap_or("").trim().to_ascii_lowercase();
    let params = parts
        .filter_map(|p| {
            let (name, value) = p.split_once('=')?;
            let value = value.trim();
            let value = value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .unwrap_or(value);
            Some((name.trim().to_ascii_lowercase(), value.replace("\\\"", "\"")))
        })
        .collect();
    (essence, params)
}

fn exts_supported(value: &str, ext: &[&str]) -> Result<(), String> {
    match value.split_whitespace().find(|uri| !ext.contains(uri)) {
        Some(uri) => Err(uri.to_owned()),
        None => Ok(()),
    }
}

/// Rule 2.1: an `Accept` with JSON:API instances, none of which has only `ext` (supported) and
/// `profile` parameters (and the weight `q`), is `406`. Any other `Accept` (absent, `*/*`,
/// `application/json`) passes: the answer is JSON:API anyway.
pub fn check_accept(headers: &HeaderMap, ext: &[&str]) -> Result<(), ErrorObject> {
    let mut instances = 0;
    for value in headers.get_all(header::ACCEPT) {
        let text = String::from_utf8_lossy(value.as_bytes());
        for range in split_unquoted(&text, ',') {
            let (essence, params) = media_type(range);
            if essence != MEDIA_TYPE {
                continue;
            }
            instances += 1;
            let acceptable = params.iter().all(|(name, value)| match name.as_str() {
                "profile" | "q" => true,
                "ext" => exts_supported(value, ext).is_ok(),
                _ => false,
            });
            if acceptable {
                return Ok(());
            }
        }
    }
    if instances == 0 {
        return Ok(());
    }
    Err(ErrorObject::new(
        StatusCode::NOT_ACCEPTABLE,
        "NOT_ACCEPTABLE",
        "The Accept header allows no supported JSON:API media type",
    )
    .with_source(Source::Header("Accept".into())))
}

fn unsupported(detail: impl Into<String>) -> ErrorObject {
    ErrorObject::new(StatusCode::UNSUPPORTED_MEDIA_TYPE, "UNSUPPORTED_MEDIA_TYPE", detail)
        .with_source(Source::Header("Content-Type".into()))
}

/// Rule 2.2, D2: a request body is `application/vnd.api+json` with no parameter but `ext`
/// (supported values) and `profile`; anything else, a missing header included, is `415`.
pub fn check_content_type(headers: &HeaderMap, ext: &[&str]) -> Result<(), ErrorObject> {
    let Some(value) = headers.get(header::CONTENT_TYPE) else {
        return Err(unsupported("Content-Type must be application/vnd.api+json"));
    };
    let (essence, params) = media_type(&String::from_utf8_lossy(value.as_bytes()));
    if essence != MEDIA_TYPE {
        return Err(unsupported("Content-Type must be application/vnd.api+json"));
    }
    for (name, value) in &params {
        match name.as_str() {
            "profile" => {}
            "ext" => exts_supported(value, ext).map_err(|uri| unsupported(format!("Unsupported extension '{uri}'")))?,
            _ => {
                return Err(unsupported(
                    "Content-Type must be application/vnd.api+json without parameters other than ext or profile",
                ));
            }
        }
    }
    Ok(())
}

/// Every check of rule 2 in order, for a request with `method`, `headers` and `query`.
pub fn check(
    method: &Method,
    headers: &HeaderMap,
    query: Option<&str>,
    policy: &Policy,
) -> Result<QueryParams, ErrorObject> {
    check_accept(headers, policy.ext)?;
    if method == Method::POST || method == Method::PATCH {
        check_content_type(headers, policy.ext)?;
    }
    admit(query, policy)
}

/// Reads a request's id from its extensions (kn-service's `RequestId`), for `meta.requestId`.
pub type RequestIdOf = fn(&Extensions) -> Option<String>;

/// The tower layer of rule 2 for one route: it answers `406`, `415` and `400` itself, and hands
/// the handler the [`QueryParams`] as a request extension.
#[derive(Clone, Copy, Debug)]
pub struct Negotiate {
    policy: &'static Policy,
    request_id: RequestIdOf,
}

impl Negotiate {
    /// The layer for a route with `policy`.
    pub fn new(policy: &'static Policy) -> Self {
        Self {
            policy,
            request_id: |_| None,
        }
    }

    /// Reads `meta.requestId` with `request_id`.
    #[must_use]
    pub fn request_id(mut self, request_id: RequestIdOf) -> Self {
        self.request_id = request_id;
        self
    }

    /// The route's policy.
    pub fn policy(&self) -> &'static Policy {
        self.policy
    }
}

impl<S> Layer<S> for Negotiate {
    type Service = NegotiateService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        NegotiateService { layer: *self, inner }
    }
}

/// The service [`Negotiate`] wraps a route in.
#[derive(Clone, Debug)]
pub struct NegotiateService<S> {
    layer: Negotiate,
    inner: S,
}

impl<S> Service<Request<Body>> for NegotiateService<S>
where
    S: Service<Request<Body>, Response = Response, Error = Infallible> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request<Body>) -> Self::Future {
        let checked = check(
            request.method(),
            request.headers(),
            request.uri().query(),
            self.layer.policy,
        );
        match checked {
            Ok(params) => {
                request.extensions_mut().insert(params);
                // The clone serves the next call; this one was polled ready.
                let clone = self.inner.clone();
                let mut inner = std::mem::replace(&mut self.inner, clone);
                Box::pin(async move { inner.call(request).await })
            }
            Err(error) => {
                let request_id = (self.layer.request_id)(request.extensions());
                let rendered = errors(
                    error.status(),
                    &[error],
                    &ErrorMeta {
                        request_id: request_id.as_deref(),
                        path: None,
                    },
                );
                Box::pin(async move { Ok(rendered.into_response()) })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use http::HeaderValue;

    use super::*;

    fn headers(name: header::HeaderName, values: &[&'static str]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for v in values {
            map.append(name.clone(), HeaderValue::from_static(v));
        }
        map
    }

    const ATOMIC: &str = "https://jsonapi.org/ext/atomic";

    /// R2: `406` only when every JSON:API instance has a foreign parameter or an unsupported
    /// `ext`; `profile`, `q`, wildcards and other types pass.
    #[test]
    fn accept_rules() {
        for ok in [
            &[][..],
            &["*/*"],
            &["application/json"],
            &["application/vnd.api+json"],
            &["application/vnd.api+json; profile=\"https://example.com/p\""],
            &["application/vnd.api+json;q=0.9"],
            &["application/vnd.api+json; charset=utf-8, application/vnd.api+json"],
            &["application/vnd.api+json; charset=utf-8", "APPLICATION/VND.API+JSON"],
            &["text/html; charset=utf-8"],
            &["application/vnd.api+json; profile=\"a, b; c\""],
        ] {
            assert!(check_accept(&headers(header::ACCEPT, ok), &[]).is_ok(), "{ok:?}");
        }
        for bad in [
            &["application/vnd.api+json; charset=utf-8"][..],
            &["application/vnd.api+json; ext=\"https://example.com/x\""],
            &["application/vnd.api+json; charset=utf-8, text/html"],
        ] {
            let error = check_accept(&headers(header::ACCEPT, bad), &[]).unwrap_err();
            assert_eq!(error.status(), StatusCode::NOT_ACCEPTABLE, "{bad:?}");
            assert_eq!(error.code(), "NOT_ACCEPTABLE");
            assert_eq!(error.source(), Some(&Source::Header("Accept".into())));
        }
        let atomic = headers(
            header::ACCEPT,
            &["application/vnd.api+json; ext=\"https://jsonapi.org/ext/atomic\""],
        );
        assert!(check_accept(&atomic, &[ATOMIC]).is_ok());
        assert!(check_accept(&atomic, &[]).is_err());
    }

    /// R3, D2: only `application/vnd.api+json`, with `ext` (supported) and `profile` only; a
    /// missing header is `415` too.
    #[test]
    fn content_type_rules() {
        let ct = |v: &'static str| headers(header::CONTENT_TYPE, &[v]);
        for ok in [
            "application/vnd.api+json",
            "Application/Vnd.Api+Json",
            "application/vnd.api+json; profile=\"https://example.com/p\"",
        ] {
            assert!(check_content_type(&ct(ok), &[]).is_ok(), "{ok}");
        }
        let detail = |h: &HeaderMap| check_content_type(h, &[]).unwrap_err().detail().to_owned();
        assert_eq!(
            detail(&HeaderMap::new()),
            "Content-Type must be application/vnd.api+json"
        );
        assert_eq!(
            detail(&ct("application/json")),
            "Content-Type must be application/vnd.api+json"
        );
        assert_eq!(
            detail(&ct("application/vnd.api+json; charset=utf-8")),
            "Content-Type must be application/vnd.api+json without parameters other than ext or profile"
        );
        assert_eq!(
            detail(&ct("application/vnd.api+json; ext=\"https://example.com/x\"")),
            "Unsupported extension 'https://example.com/x'"
        );
        let error = check_content_type(&ct("text/plain"), &[]).unwrap_err();
        assert_eq!(error.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(error.source(), Some(&Source::Header("Content-Type".into())));
        assert!(
            check_content_type(
                &ct("application/vnd.api+json; ext=\"https://jsonapi.org/ext/atomic\""),
                &[ATOMIC]
            )
            .is_ok()
        );
    }

    /// R4, R15, D4: families per policy, declared implementation parameters, everything else
    /// `400` with `source.parameter` the name as sent; repeats refused except filters.
    #[test]
    fn query_admission() {
        const LIST: Policy = Policy::new().fields().sort().page().filter();
        const DIFF: Policy = Policy::new().params(&["fromVersion", "toVersion"]);
        let params = admit(
            Some("filter[name][in]=a&filter[name][in]=b%20c&fields%5Bgadgets%5D=name,size&sort=-name&page[number]=2&page[size]=1"),
            &LIST,
        )
        .unwrap();
        assert_eq!(
            params.filters().collect::<Vec<_>>(),
            [("[name][in]", "a"), ("[name][in]", "b c")]
        );
        assert_eq!(params.fields()["gadgets"], ["name", "size"].into());
        assert_eq!(params.sort(), Some("-name"));
        assert_eq!(params.page_number(), Some("2"));
        assert_eq!(params.page_size(), Some("1"));
        assert_eq!(
            admit(Some("fromVersion=1&toVersion=2"), &DIFF)
                .unwrap()
                .get("toVersion"),
            Some("2")
        );
        assert!(admit(None, &Policy::NONE).unwrap().pairs().is_empty());

        let refused = |q: &str, policy: &Policy| {
            let e = admit(Some(q), policy).unwrap_err();
            assert_eq!(e.status(), StatusCode::BAD_REQUEST, "{q}");
            assert_eq!(e.code(), "INVALID_QUERY");
            match e.source() {
                Some(Source::Parameter(p)) => (p.clone(), e.detail().to_owned()),
                other => panic!("{q}: {other:?}"),
            }
        };
        assert_eq!(
            refused("foo=1", &LIST),
            ("foo".into(), "Unknown query parameter 'foo'".into())
        );
        assert_eq!(refused("fooBar=1", &LIST).0, "fooBar");
        assert_eq!(refused("from=1", &DIFF).0, "from");
        assert_eq!(refused("fields=name", &LIST).0, "fields");
        assert_eq!(refused("fields[]=name", &LIST).0, "fields[]");
        assert_eq!(refused("page[offset]=1", &LIST).0, "page[offset]");
        assert_eq!(refused("filter=1", &LIST).0, "filter");
        assert_eq!(
            refused("include=owner", &LIST),
            (
                "include".into(),
                "Query parameter 'include' is not supported by this endpoint".into()
            )
        );
        assert_eq!(refused("sort=a", &Policy::NONE).0, "sort");
        assert_eq!(refused("page%5Bsize%5D=1", &Policy::NONE).0, "page[size]");
        assert_eq!(refused("filter[a]=1", &Policy::NONE).0, "filter[a]");
        assert_eq!(refused("fields[t]=a", &Policy::NONE).0, "fields[t]");
        assert_eq!(
            refused("sort=a&sort=b", &LIST),
            ("sort".into(), "Query parameter 'sort' is given more than once".into())
        );
        assert_eq!(refused("x=%FF", &LIST).0, "x");
    }

    /// The layer answers its own errors as JSON:API documents with `meta.requestId`, and hands
    /// the handler the parameters.
    #[tokio::test]
    async fn layer_answers_and_passes() {
        use tower::ServiceExt as _;

        static LIST: Policy = Policy::new().page();
        let inner = tower::service_fn(|request: Request<Body>| async move {
            let params = request.extensions().get::<QueryParams>().cloned().unwrap_or_default();
            Ok::<_, Infallible>(params.page_size().unwrap_or("-").to_owned().into_response())
        });
        let service = Negotiate::new(&LIST).request_id(|_| Some("rid".into())).layer(inner);
        let ok = Request::get("/t/api/x?page[size]=3").body(Body::empty()).unwrap();
        let response = service.clone().oneshot(ok).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(&body[..], b"3");

        let bad = Request::post("/t/api/x")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/vnd.api+json; charset=utf-8")
            .body(Body::empty())
            .unwrap();
        let response = service.clone().oneshot(bad).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_ACCEPTABLE);
        assert_eq!(response.headers()[header::CONTENT_TYPE], MEDIA_TYPE);
        let body: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["errors"][0]["meta"]["requestId"], "rid");

        let bad = Request::post("/t/api/x")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::empty())
            .unwrap();
        let response = service.clone().oneshot(bad).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let bad = Request::get("/t/api/x?foo=1").body(Body::empty()).unwrap();
        assert_eq!(service.oneshot(bad).await.unwrap().status(), StatusCode::BAD_REQUEST);
    }

    /// Cursor pages admit `page[after]` and `page[size]` only; number pages refuse `page[after]`.
    #[test]
    fn cursor_pages_admit_after_and_size_only() {
        const CURSOR: Policy = Policy::NONE.filter().cursor();
        let params = admit(Some("filter[x]=1&page[after]=abc&page[size]=2"), &CURSOR).unwrap();
        assert_eq!(params.page_after(), Some("abc"));
        assert_eq!(params.page_size(), Some("2"));
        let e = admit(Some("page[number]=2"), &CURSOR).unwrap_err();
        assert_eq!(e.source(), Some(&Source::Parameter("page[number]".into())));
        let e = admit(Some("page[after]=abc"), &Policy::NONE.page()).unwrap_err();
        assert_eq!(e.source(), Some(&Source::Parameter("page[after]".into())));
        assert!(admit(Some("page[size]=2"), &Policy::NONE.page()).is_ok());
        assert!(admit(Some("page[size]=2"), &Policy::NONE).is_err());
    }

    /// Kn-dev spec p10/11 R35: `select[<key>]` is a family of its own, one parameter per selector
    /// key, admitted only by `Policy::select`; a malformed member is reserved, a repeat refused.
    #[test]
    fn select_is_a_family_one_parameter_per_key() {
        const RESOLVE: Policy = Policy::NONE.select().params(&["asOf", "orgNode"]);
        let params = admit(
            Some("select%5Bcountry%5D=DE&select[site]=a%20b&asOf=2026-01-01"),
            &RESOLVE,
        )
        .unwrap();
        assert_eq!(params.get("select[country]"), Some("DE"));
        assert_eq!(params.get("select[site]"), Some("a b"));
        assert_eq!(params.get("asOf"), Some("2026-01-01"));
        let e = admit(Some("select[country]=DE"), &Policy::NONE).unwrap_err();
        assert_eq!(e.source(), Some(&Source::Parameter("select[country]".into())));
        for malformed in ["select[]=x", "select[a][b]=x", "select[a=x", "select=x"] {
            let e = admit(Some(malformed), &RESOLVE).unwrap_err();
            assert!(matches!(e.source(), Some(Source::Parameter(_))), "{malformed}");
        }
        let e = admit(Some("select[country]=DE&select[country]=FR"), &RESOLVE).unwrap_err();
        assert_eq!(e.source(), Some(&Source::Parameter("select[country]".into())));
    }
}
