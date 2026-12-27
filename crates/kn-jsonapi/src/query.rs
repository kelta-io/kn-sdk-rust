//! Query-parameter admission (spec p2/40 → The rule, as checks, 2.3; D4) and the parsed
//! families, the input of a service's own grammar (core-query).

use std::collections::{BTreeMap, BTreeSet};

use axum::extract::FromRequestParts;
use http::StatusCode;
use http::request::Parts;
use percent_encoding::percent_decode_str;

use crate::document::{ErrorMeta, ErrorObject, Rendered, Source, errors};
use crate::negotiate::Policy;

/// The `400` code of every query error.
pub const INVALID_QUERY: &str = "INVALID_QUERY";

/// What a parameter name is.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Name<'a> {
    Include,
    Sort,
    Fields,
    Page,
    /// `page[after]`.
    Cursor,
    /// `page[size]`, of number pages and cursor pages alike.
    Size,
    Filter,
    /// `select[<key>]`.
    Select,
    /// A name with a character outside `a-z` that is not a family.
    Implementation(&'a str),
    /// An all-lowercase name that is not a family, or a malformed family member.
    Reserved,
}

fn classify(name: &str) -> Name<'_> {
    match name {
        "include" => return Name::Include,
        "sort" => return Name::Sort,
        "page[number]" => return Name::Page,
        "page[after]" => return Name::Cursor,
        "page[size]" => return Name::Size,
        _ => {}
    }
    if let Some(kind) = name.strip_prefix("fields[").and_then(|r| r.strip_suffix(']')) {
        return if kind.is_empty() || kind.contains(['[', ']']) {
            Name::Reserved
        } else {
            Name::Fields
        };
    }
    if let Some(rest) = name.strip_prefix("filter[") {
        return if rest.starts_with(']') || !rest.contains(']') {
            Name::Reserved
        } else {
            Name::Filter
        };
    }
    if let Some(rest) = name.strip_prefix("select[") {
        return if rest.starts_with(']') || !rest.ends_with(']') || rest[..rest.len() - 1].contains(['[', ']']) {
            Name::Reserved
        } else {
            Name::Select
        };
    }
    if name.is_empty()
        || name.bytes().all(|b| b.is_ascii_lowercase())
        || ["fields", "page", "filter", "include", "sort"]
            .iter()
            .any(|family| name.starts_with(family) && name[family.len()..].starts_with('['))
    {
        return Name::Reserved;
    }
    Name::Implementation(name)
}

fn decode(text: &str) -> Option<String> {
    percent_decode_str(&text.replace('+', " "))
        .decode_utf8()
        .ok()
        .map(|s| s.into_owned())
}

fn refused(name: &str, detail: String) -> ErrorObject {
    ErrorObject::new(StatusCode::BAD_REQUEST, INVALID_QUERY, detail).with_source(Source::Parameter(name.to_owned()))
}

/// The query string's parameters, admitted by `policy`, or the `400` of the first one refused:
/// a name that is no JSON:API family and no declared implementation parameter, a family the
/// route does not admit, or a name other than a filter's given twice.
pub fn admit(query: Option<&str>, policy: &Policy) -> Result<QueryParams, ErrorObject> {
    let mut pairs = Vec::new();
    for raw in query.unwrap_or("").split('&').filter(|p| !p.is_empty()) {
        let (raw_name, raw_value) = raw.split_once('=').unwrap_or((raw, ""));
        let (Some(name), Some(value)) = (decode(raw_name), decode(raw_value)) else {
            return Err(refused(
                raw_name,
                format!("Query parameter '{raw_name}' could not be decoded"),
            ));
        };
        let admitted = match classify(&name) {
            Name::Include => policy.families.include,
            Name::Sort => policy.families.sort,
            Name::Fields => policy.families.fields,
            Name::Page => policy.families.page,
            Name::Cursor => policy.families.cursor,
            Name::Size => policy.families.page || policy.families.cursor,
            Name::Filter => policy.families.filter,
            Name::Select => policy.families.select,
            Name::Implementation(n) => policy.params.contains(&n),
            Name::Reserved => return Err(refused(&name, format!("Unknown query parameter '{name}'"))),
        };
        if !admitted {
            let detail = if matches!(classify(&name), Name::Implementation(_)) {
                format!("Unknown query parameter '{name}'")
            } else {
                format!("Query parameter '{name}' is not supported by this endpoint")
            };
            return Err(refused(&name, detail));
        }
        if classify(&name) != Name::Filter && pairs.iter().any(|(n, _): &(String, String)| *n == name) {
            return Err(refused(
                &name,
                format!("Query parameter '{name}' is given more than once"),
            ));
        }
        pairs.push((name, value));
    }
    Ok(QueryParams { pairs })
}

/// The admitted query parameters of one request, decoded, in the order sent. Handlers take it
/// as an extractor behind [`crate::Negotiate`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueryParams {
    pairs: Vec<(String, String)>,
}

impl QueryParams {
    /// Every `(name, value)`, in order, repeats included.
    pub fn pairs(&self) -> &[(String, String)] {
        &self.pairs
    }

    /// The value of a parameter given once (every name but a filter's).
    pub fn get(&self, name: &str) -> Option<&str> {
        self.pairs.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    /// `include`'s relationship paths, when sent.
    pub fn include(&self) -> Option<Vec<&str>> {
        self.get("include")
            .map(|v| v.split(',').filter(|p| !p.is_empty()).collect())
    }

    /// `sort`, as sent.
    pub fn sort(&self) -> Option<&str> {
        self.get("sort")
    }

    /// `page[number]`, as sent.
    pub fn page_number(&self) -> Option<&str> {
        self.get("page[number]")
    }

    /// `page[after]`, as sent: the cursor a previous page's `links.next` carried.
    pub fn page_after(&self) -> Option<&str> {
        self.get("page[after]")
    }

    /// `page[size]`, as sent.
    pub fn page_size(&self) -> Option<&str> {
        self.get("page[size]")
    }

    /// `fields[TYPE]` by type: the named fields (an empty value names none).
    pub fn fields(&self) -> BTreeMap<&str, BTreeSet<&str>> {
        self.pairs
            .iter()
            .filter_map(|(n, v)| {
                let kind = n.strip_prefix("fields[")?.strip_suffix(']')?;
                Some((kind, v.split(',').filter(|f| !f.is_empty()).collect()))
            })
            .collect()
    }

    /// Every `filter[…]` parameter, in order: the name after `filter`, (`[name][op]`), and the
    /// value.
    pub fn filters(&self) -> impl Iterator<Item = (&str, &str)> {
        self.pairs.iter().filter_map(|(n, v)| {
            n.strip_prefix("filter")
                .filter(|r| r.starts_with('['))
                .map(|r| (r, v.as_str()))
        })
    }
}

impl<S: Send + Sync> FromRequestParts<S> for QueryParams {
    type Rejection = Rendered;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts.extensions.get::<QueryParams>().cloned().ok_or_else(|| {
            errors(
                StatusCode::INTERNAL_SERVER_ERROR,
                &[ErrorObject::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "INTERNAL_ERROR",
                    "An unexpected error occurred",
                )],
                &ErrorMeta::default(),
            )
        })
    }
}
