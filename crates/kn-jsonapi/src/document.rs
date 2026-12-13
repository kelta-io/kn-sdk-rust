//! Documents, resources and error objects (spec p2/40 → The rule, as checks, 3, 4, 7), and
//! [`Rendered`], the one renderer of every answer of an API route.
//!
//! The constructors keep the member rules: a resource has a non-empty `type` and `id`, no
//! attribute or relationship named `type` or `id`, no name that is both, and no `links` or
//! `relationships` member inside an attribute value (D7); an error object has exactly one kind
//! of `source`. The renderer adds `jsonapi` and, on errors, `meta.requestId` (and `meta.path` when
//! the error has no `source`).

use axum::body::Body;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::{MEDIA_TYPE, VERSION};

/// A resource or document that breaks a member rule. A programming error in the service, or
/// data the write path should have refused (D7); the caller answers `500`.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DocumentError {
    /// A resource without a `type` or `id`.
    #[error("a resource needs a non-empty type and id")]
    MissingIdentity,
    /// An attribute or relationship named `type` or `id`.
    #[error("'{0}' is reserved: a resource field may not be named type or id")]
    ReservedName(String),
    /// A name used both as an attribute and as a relationship.
    #[error("'{0}' is both an attribute and a relationship")]
    AttributeAndRelationship(String),
    /// An object inside an attribute value with a `links` or `relationships` member.
    #[error("the attribute value at {0} has a member reserved by JSON:API")]
    ReservedMember(String),
}

/// A resource identifier object: `type` and `id`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct Identifier {
    /// The resource type.
    #[serde(rename = "type")]
    pub kind: String,
    /// The resource id.
    pub id: String,
}

impl Identifier {
    /// `{type, id}`.
    pub fn new(kind: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            id: id.into(),
        }
    }
}

/// A relationship's `data`: to-one (an identifier or `null`) or to-many.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Linkage {
    /// An identifier, or `null` for an empty to-one relationship.
    One(Option<Identifier>),
    /// Identifiers, possibly none.
    Many(Vec<Identifier>),
}

impl Linkage {
    fn to_value(&self) -> Value {
        match self {
            Self::One(None) => Value::Null,
            Self::One(Some(id)) => json!(id),
            Self::Many(ids) => json!(ids),
        }
    }

    /// The identifiers this linkage names.
    pub fn identifiers(&self) -> Vec<&Identifier> {
        match self {
            Self::One(id) => id.iter().collect(),
            Self::Many(ids) => ids.iter().collect(),
        }
    }
}

/// A relationship object: at least one of `data`, `links`, `meta`.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Relationship {
    data: Option<Linkage>,
    links: Map<String, Value>,
    meta: Map<String, Value>,
}

impl Relationship {
    /// A to-one relationship (`data` an identifier or `null`).
    pub fn to_one(target: Option<Identifier>) -> Self {
        Self {
            data: Some(Linkage::One(target)),
            ..Self::default()
        }
    }

    /// A to-many relationship.
    pub fn to_many(targets: Vec<Identifier>) -> Self {
        Self {
            data: Some(Linkage::Many(targets)),
            ..Self::default()
        }
    }

    /// A relationship known only by its `related` link.
    pub fn related(url: impl Into<String>) -> Self {
        Self::default().with_related(url)
    }

    /// Adds `links.related`.
    #[must_use]
    pub fn with_related(mut self, url: impl Into<String>) -> Self {
        self.links.insert("related".into(), Value::String(url.into()));
        self
    }

    /// Adds a `meta` member.
    #[must_use]
    pub fn with_meta(mut self, key: impl Into<String>, value: Value) -> Self {
        self.meta.insert(key.into(), value);
        self
    }

    /// The linkage, when the relationship has `data`.
    pub fn linkage(&self) -> Option<&Linkage> {
        self.data.as_ref()
    }

    fn to_value(&self) -> Value {
        let mut object = Map::new();
        if let Some(data) = &self.data {
            object.insert("data".into(), data.to_value());
        }
        if !self.links.is_empty() {
            object.insert("links".into(), Value::Object(self.links.clone()));
        }
        if !self.meta.is_empty() || object.is_empty() {
            object.insert("meta".into(), Value::Object(self.meta.clone()));
        }
        Value::Object(object)
    }
}

/// A resource object under construction.
#[derive(Clone, Debug, PartialEq)]
pub struct Resource {
    kind: String,
    id: String,
    attributes: Map<String, Value>,
    relationships: Vec<(String, Relationship)>,
    links: Map<String, Value>,
    meta: Map<String, Value>,
}

impl Resource {
    /// A resource of `kind` with `id`.
    pub fn new(kind: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            id: id.into(),
            attributes: Map::new(),
            relationships: Vec::new(),
            links: Map::new(),
            meta: Map::new(),
        }
    }

    /// Adds (or replaces) one attribute.
    #[must_use]
    pub fn attribute(mut self, name: impl Into<String>, value: impl Into<Value>) -> Self {
        self.attributes.insert(name.into(), value.into());
        self
    }

    /// Adds every member of `attributes`.
    #[must_use]
    pub fn attributes(mut self, attributes: Map<String, Value>) -> Self {
        self.attributes.extend(attributes);
        self
    }

    /// Adds (or replaces) one relationship.
    #[must_use]
    pub fn relationship(mut self, name: impl Into<String>, relationship: Relationship) -> Self {
        let name = name.into();
        self.relationships.retain(|(n, _)| *n != name);
        self.relationships.push((name, relationship));
        self
    }

    /// Sets `links.self`.
    #[must_use]
    pub fn self_link(mut self, url: impl Into<String>) -> Self {
        self.links.insert("self".into(), Value::String(url.into()));
        self
    }

    /// Adds a `meta` member.
    #[must_use]
    pub fn meta(mut self, key: impl Into<String>, value: Value) -> Self {
        self.meta.insert(key.into(), value);
        self
    }

    /// The identifier of this resource.
    pub fn identifier(&self) -> Identifier {
        Identifier::new(self.kind.clone(), self.id.clone())
    }

    /// The resource object, or the rule it breaks.
    pub fn build(self) -> Result<Value, DocumentError> {
        if self.kind.is_empty() || self.id.is_empty() {
            return Err(DocumentError::MissingIdentity);
        }
        for name in self.attributes.keys().chain(self.relationships.iter().map(|(n, _)| n)) {
            if name == "type" || name == "id" {
                return Err(DocumentError::ReservedName(name.clone()));
            }
        }
        for (name, _) in &self.relationships {
            if self.attributes.contains_key(name) {
                return Err(DocumentError::AttributeAndRelationship(name.clone()));
            }
        }
        for (name, value) in &self.attributes {
            reserved_members(value, &format!("/attributes/{}", escape(name)))?;
        }
        let mut object = Map::new();
        object.insert("type".into(), Value::String(self.kind));
        object.insert("id".into(), Value::String(self.id));
        if !self.attributes.is_empty() {
            object.insert("attributes".into(), Value::Object(self.attributes));
        }
        if !self.relationships.is_empty() {
            let relationships = self
                .relationships
                .iter()
                .map(|(name, r)| (name.clone(), r.to_value()))
                .collect();
            object.insert("relationships".into(), Value::Object(relationships));
        }
        if !self.links.is_empty() {
            object.insert("links".into(), Value::Object(self.links));
        }
        if !self.meta.is_empty() {
            object.insert("meta".into(), Value::Object(self.meta));
        }
        Ok(Value::Object(object))
    }
}

/// A JSON Pointer reference token.
pub(crate) fn escape(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

/// `Err` at the first object inside `value` with a `links` or `relationships` member (D7).
pub fn reserved_members(value: &Value, at: &str) -> Result<(), DocumentError> {
    match value {
        Value::Object(map) => {
            if map.contains_key("links") || map.contains_key("relationships") {
                return Err(DocumentError::ReservedMember(at.to_owned()));
            }
            for (k, v) in map {
                reserved_members(v, &format!("{at}/{}", escape(k)))?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for (i, v) in items.iter().enumerate() {
                reserved_members(v, &format!("{at}/{i}"))?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// A top-level document with primary `data` (rule 3). Errors have their own renderer,
/// [`errors`], so a document never holds both.
#[derive(Clone, Debug, PartialEq)]
pub struct Document {
    data: Value,
    included: Vec<Value>,
    meta: Map<String, Value>,
    links: Map<String, Value>,
}

impl Document {
    /// A document whose primary data is one resource object (already built), or `null`.
    pub fn resource(data: Value) -> Self {
        Self::with_data(data)
    }

    /// A document whose primary data is a list of resource objects.
    pub fn collection(data: Vec<Value>) -> Self {
        Self::with_data(Value::Array(data))
    }

    /// A document with only top-level `meta` (a successful `DELETE` that says something).
    pub fn meta_only(meta: Map<String, Value>) -> Self {
        Self {
            data: Value::Null,
            included: Vec::new(),
            meta,
            links: Map::new(),
        }
    }

    fn with_data(data: Value) -> Self {
        Self {
            data,
            included: Vec::new(),
            meta: Map::new(),
            links: Map::new(),
        }
    }

    /// Adds included resources; one already in `data` or `included` is skipped (rule 8:
    /// each `(type, id)` once).
    #[must_use]
    pub fn include(mut self, resources: impl IntoIterator<Item = Value>) -> Self {
        for resource in resources {
            let key = identity(&resource);
            let primary = match &self.data {
                Value::Array(items) => items.iter().any(|r| identity(r) == key),
                other => identity(other) == key,
            };
            if key.is_some() && !primary && !self.included.iter().any(|r| identity(r) == key) {
                self.included.push(resource);
            }
        }
        self
    }

    /// Adds a top-level `meta` member.
    #[must_use]
    pub fn meta(mut self, key: impl Into<String>, value: Value) -> Self {
        self.meta.insert(key.into(), value);
        self
    }

    /// Sets the top-level `links` (`self`, pagination links).
    #[must_use]
    pub fn links(mut self, links: Map<String, Value>) -> Self {
        self.links.extend(links);
        self
    }

    /// The document as JSON, with `jsonapi`.
    pub fn to_value(&self) -> Value {
        let mut object = Map::new();
        object.insert("jsonapi".into(), json!({ "version": VERSION }));
        let meta_only = self.data.is_null() && !self.meta.is_empty() && self.included.is_empty();
        if !meta_only {
            object.insert("data".into(), self.data.clone());
        }
        if !self.included.is_empty() {
            object.insert("included".into(), Value::Array(self.included.clone()));
        }
        if !self.meta.is_empty() {
            object.insert("meta".into(), Value::Object(self.meta.clone()));
        }
        if !self.links.is_empty() {
            object.insert("links".into(), Value::Object(self.links.clone()));
        }
        Value::Object(object)
    }

    /// The answer with `status`.
    pub fn render(&self, status: StatusCode) -> Rendered {
        Rendered::json(status, &self.to_value())
    }
}

fn identity(resource: &Value) -> Option<(&str, &str)> {
    Some((resource.get("type")?.as_str()?, resource.get("id")?.as_str()?))
}

/// Where an error came from: exactly one of a request-document pointer, a query parameter, or
/// a request header (rule 7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// A JSON Pointer into the request document (body errors only).
    Pointer(String),
    /// A query parameter, as sent.
    Parameter(String),
    /// A request header.
    Header(String),
}

impl Source {
    fn to_value(&self) -> Value {
        match self {
            Self::Pointer(p) => json!({ "pointer": p }),
            Self::Parameter(p) => json!({ "parameter": p }),
            Self::Header(h) => json!({ "header": h }),
        }
    }
}

/// One error object: `status`, `code`, `title`, `detail`, optional `source` and `meta`.
#[derive(Clone, Debug, PartialEq)]
pub struct ErrorObject {
    status: StatusCode,
    code: String,
    title: String,
    detail: String,
    source: Option<Source>,
    meta: Map<String, Value>,
}

impl ErrorObject {
    /// An error with the status's reason phrase as its title.
    pub fn new(status: StatusCode, code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            title: status.canonical_reason().unwrap_or("Error").to_owned(),
            detail: detail.into(),
            source: None,
            meta: Map::new(),
        }
    }

    /// Replaces the title.
    #[must_use]
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = title.into();
        self
    }

    /// Sets the source (replacing any earlier one: one kind per error).
    #[must_use]
    pub fn with_source(mut self, source: Source) -> Self {
        self.source = Some(source);
        self
    }

    /// Adds a `meta` member.
    #[must_use]
    pub fn with_meta(mut self, key: impl Into<String>, value: Value) -> Self {
        self.meta.insert(key.into(), value);
        self
    }

    /// Adds every member of `meta`.
    #[must_use]
    pub fn with_meta_map(mut self, meta: Map<String, Value>) -> Self {
        self.meta.extend(meta);
        self
    }

    /// The status.
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// The code.
    pub fn code(&self) -> &str {
        &self.code
    }

    /// The title.
    pub fn title(&self) -> &str {
        &self.title
    }

    /// The detail.
    pub fn detail(&self) -> &str {
        &self.detail
    }

    /// The source.
    pub fn source(&self) -> Option<&Source> {
        self.source.as_ref()
    }

    /// The `meta` members of its own.
    pub fn meta_members(&self) -> &Map<String, Value> {
        &self.meta
    }

    /// Mutable `source`, for a caller that rewrites a pointer.
    pub fn source_mut(&mut self) -> &mut Option<Source> {
        &mut self.source
    }

    /// The error object as JSON with the request's `meta`.
    pub fn to_value(&self, request: &ErrorMeta<'_>) -> Value {
        let mut object = Map::new();
        object.insert("status".into(), Value::String(self.status.as_str().to_owned()));
        object.insert("code".into(), Value::String(self.code.clone()));
        object.insert("title".into(), Value::String(self.title.clone()));
        object.insert("detail".into(), Value::String(self.detail.clone()));
        if let Some(source) = &self.source {
            object.insert("source".into(), source.to_value());
        }
        let mut meta = self.meta.clone();
        if let Some(id) = request.request_id {
            meta.insert("requestId".into(), Value::String(id.to_owned()));
        }
        if self.source.is_none()
            && let Some(path) = request.path
        {
            meta.insert("path".into(), Value::String(path.to_owned()));
        }
        if !meta.is_empty() {
            object.insert("meta".into(), Value::Object(meta));
        }
        Value::Object(object)
    }
}

/// What every error of one request carries in `meta`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ErrorMeta<'a> {
    /// `meta.requestId`.
    pub request_id: Option<&'a str>,
    /// `meta.path` (the request path as the service names it), on an error without `source`.
    pub path: Option<&'a str>,
}

/// The error document of `errors` with `status` (the status of a single error, or the most
/// general one of several).
pub fn errors(status: StatusCode, errors: &[ErrorObject], request: &ErrorMeta<'_>) -> Rendered {
    let errors: Vec<Value> = errors.iter().map(|e| e.to_value(request)).collect();
    Rendered::json(status, &json!({ "jsonapi": { "version": VERSION }, "errors": errors }))
}

/// A whole top-level document already built as JSON (a service's own builder), with
/// `jsonapi` added. Prefer [`Document`].
pub fn render(status: StatusCode, document: &Value) -> Rendered {
    render_owned(status, document.clone())
}

/// [`render`] of a document the caller gives up, so a large one is not copied.
pub fn render_owned(status: StatusCode, mut document: Value) -> Rendered {
    if let Value::Object(map) = &mut document {
        map.insert("jsonapi".into(), json!({ "version": VERSION }));
    }
    Rendered::json(status, &document)
}

/// An answer: status, headers and body bytes. `IntoResponse` for axum; [`Rendered::into_parts`]
/// for a service that writes bytes itself (kn-edge's Pingora loop).
#[derive(Clone, Debug)]
pub struct Rendered {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Rendered {
    fn json(status: StatusCode, value: &Value) -> Self {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE));
        Self {
            status,
            headers,
            body: Bytes::from(value.to_string()),
        }
    }

    /// `204 No Content`: no body, no `Content-Type`.
    pub fn no_content() -> Self {
        Self {
            status: StatusCode::NO_CONTENT,
            headers: HeaderMap::new(),
            body: Bytes::new(),
        }
    }

    /// Adds a header (`Location`, `ETag`, `Retry-After`, `Allow`).
    #[must_use]
    pub fn header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.insert(name, value);
        self
    }

    /// The status.
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// The headers.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// The body bytes.
    pub fn to_bytes(&self) -> Bytes {
        self.body.clone()
    }

    /// Status, headers and body.
    pub fn into_parts(self) -> (StatusCode, HeaderMap, Bytes) {
        (self.status, self.headers, self.body)
    }
}

impl IntoResponse for Rendered {
    fn into_response(self) -> Response {
        let mut response = Response::new(Body::from(self.body));
        *response.status_mut() = self.status;
        response.headers_mut().extend(self.headers);
        response
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::check;

    /// Rule 3: `jsonapi` on every document; `data` xor `errors`; `included` only with `data`; a
    /// meta-only document has no `data`; an included resource already in `data` is not repeated.
    #[test]
    fn top_level_members() {
        let primary = Resource::new("gadgets", "1")
            .attribute("name", "a")
            .self_link("/t/api/gadgets/1");
        let doc = Document::resource(primary.build().unwrap())
            .include([
                Resource::new("gadgets", "1").build().unwrap(),
                Resource::new("users", "u").self_link("/t/api/users/u").build().unwrap(),
                Resource::new("users", "u").build().unwrap(),
            ])
            .meta("etag", json!("\"x\""))
            .to_value();
        assert_eq!(doc["jsonapi"], json!({"version": "1.1"}));
        assert_eq!(doc["included"].as_array().unwrap().len(), 1);
        assert!(doc.get("errors").is_none());
        let members: Vec<&str> = doc.as_object().unwrap().keys().map(String::as_str).collect();
        for m in &members {
            assert!(["jsonapi", "data", "included", "meta", "links"].contains(m), "{m}");
        }
        let meta_only = Document::meta_only(Map::from_iter([("deleted".into(), json!(1))])).to_value();
        assert!(meta_only.get("data").is_none());
        let error = errors(
            StatusCode::NOT_FOUND,
            &[ErrorObject::new(StatusCode::NOT_FOUND, "NOT_FOUND", "x")],
            &ErrorMeta::default(),
        );
        let body: Value = serde_json::from_slice(&error.to_bytes()).unwrap();
        assert!(body.get("data").is_none());
        assert_eq!(body["jsonapi"]["version"], "1.1");
        assert_eq!(error.headers()[header::CONTENT_TYPE], MEDIA_TYPE);
        assert!(check::document(&body).is_empty());
        let empty = Rendered::no_content();
        assert!(empty.headers().get(header::CONTENT_TYPE).is_none());
        assert!(empty.to_bytes().is_empty());
    }

    /// Rule 4, D7: reserved names, a name both attribute and relationship, reserved members in
    /// attribute values, a missing identity; an empty relationship still has a member.
    #[test]
    fn resource_names() {
        assert_eq!(
            Resource::new("t", "1").attribute("id", 1).build(),
            Err(DocumentError::ReservedName("id".into()))
        );
        assert_eq!(
            Resource::new("t", "1")
                .relationship("type", Relationship::to_one(None))
                .build(),
            Err(DocumentError::ReservedName("type".into()))
        );
        assert_eq!(
            Resource::new("t", "1")
                .attribute("owner", "u")
                .relationship("owner", Relationship::to_one(None))
                .build(),
            Err(DocumentError::AttributeAndRelationship("owner".into()))
        );
        assert_eq!(
            Resource::new("t", "1")
                .attribute("doc", json!({"a": [{"links": {}}]}))
                .build(),
            Err(DocumentError::ReservedMember("/attributes/doc/a/0".into()))
        );
        assert_eq!(Resource::new("", "1").build(), Err(DocumentError::MissingIdentity));
        let ok = Resource::new("t", "1")
            .attribute("doc", json!({"$schema": "x", "nested": {"k": 1}}))
            .relationship("owner", Relationship::to_one(Some(Identifier::new("users", "u"))))
            .relationship("tags", Relationship::to_many(vec![]))
            .relationship("permissions", Relationship::related("/t/api/me/permissions"))
            .self_link("/t/api/t/1")
            .build()
            .unwrap();
        assert_eq!(
            ok["relationships"]["owner"]["data"],
            json!({"type": "users", "id": "u"})
        );
        assert_eq!(ok["relationships"]["tags"]["data"], json!([]));
        assert!(ok["relationships"]["permissions"].get("data").is_none());
        assert!(check::document(&Document::resource(ok).to_value()).is_empty());
        let bare = Relationship::default().to_value();
        assert_eq!(bare, json!({"meta": {}}));
    }

    /// Rule 7: one source kind; `meta.requestId` always, `meta.path` only without a source;
    /// `status` a string.
    #[test]
    fn error_sources() {
        let request = ErrorMeta {
            request_id: Some("r1"),
            path: Some("/api/x"),
        };
        let e = ErrorObject::new(StatusCode::BAD_REQUEST, "INVALID_QUERY", "d")
            .with_source(Source::Pointer("/data".into()))
            .with_source(Source::Parameter("foo".into()));
        let v = e.to_value(&request);
        assert_eq!(v["source"], json!({"parameter": "foo"}));
        assert_eq!(v["status"], "400");
        assert_eq!(v["title"], "Bad Request");
        assert_eq!(v["meta"], json!({"requestId": "r1"}));
        let v = ErrorObject::new(StatusCode::NOT_FOUND, "NOT_FOUND", "d")
            .with_meta("field", json!("f"))
            .to_value(&request);
        assert_eq!(v["meta"], json!({"field": "f", "requestId": "r1", "path": "/api/x"}));
        let v = ErrorObject::new(StatusCode::NOT_ACCEPTABLE, "NOT_ACCEPTABLE", "d")
            .with_source(Source::Header("Accept".into()))
            .to_value(&ErrorMeta::default());
        assert_eq!(v["source"], json!({"header": "Accept"}));
        assert!(v.get("meta").is_none());
    }
}
