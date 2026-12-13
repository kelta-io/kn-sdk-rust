//! Links (spec p2/40 D8, rule 5, rule 10): path-absolute references with the tenant slug,
//! `/{slug}/api/…`, never relative to `/api` and never with a host (the public origin is the
//! edge's). Path segments and query names and values are percent-encoded: everything but
//! RFC 3986's unreserved characters, brackets included.

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Map, Value, json};

/// Every character but RFC 3986's unreserved ones (`A-Z a-z 0-9 - . _ ~`).
const ENCODE: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');

fn encode(text: &str) -> String {
    utf8_percent_encode(text, ENCODE).to_string()
}

/// Builds one tenant's links.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkBuilder {
    base: String,
}

impl LinkBuilder {
    /// Links under `/{slug}/api`.
    pub fn new(slug: &str) -> Self {
        Self {
            base: format!("/{}/api", encode(slug)),
        }
    }

    /// Links under a base that is not a tenant's API (kn-identity's issuer base, `/{prefix}`).
    /// `base` is used as given: path-absolute, already encoded, no trailing `/`.
    pub fn with_base(base: impl Into<String>) -> Self {
        Self { base: base.into() }
    }

    /// The base, `/{slug}/api`.
    pub fn base(&self) -> &str {
        &self.base
    }

    /// `/{slug}/api/<s1>/<s2>…`, each segment percent-encoded.
    pub fn path<S: AsRef<str>>(&self, segments: &[S]) -> String {
        let mut path = self.base.clone();
        for segment in segments {
            path.push('/');
            path.push_str(&encode(segment.as_ref()));
        }
        path
    }

    /// A record's `links.self`: `/{slug}/api/<type>/<id>`.
    pub fn resource(&self, kind: &str, id: &str) -> String {
        self.path(&[kind, id])
    }

    /// `path` with a query of `params` in order, names and values percent-encoded.
    pub fn with_query<K: AsRef<str>, V: AsRef<str>>(path: &str, params: &[(K, V)]) -> String {
        if params.is_empty() {
            return path.to_owned();
        }
        let query: Vec<String> = params
            .iter()
            .map(|(k, v)| format!("{}={}", encode(k.as_ref()), encode(v.as_ref())))
            .collect();
        format!("{path}?{}", query.join("&"))
    }

    /// The links of a cursor page at `path` (kn-dev spec ops/db-query-load C3): `self` (this
    /// page's `page[after]`), `first` (`page[after]=`) and, while a next row may exist, `next`
    /// (`page[after]` the cursor `next`). Each repeats every parameter of `params` but
    /// `page[after]`, `page[number]` and `page[size]`, in order, then the page. No `last` or
    /// `prev`: a cursor page counts nothing.
    pub fn cursor_links<K: AsRef<str>, V: AsRef<str>>(
        path: &str,
        params: &[(K, V)],
        size: u64,
        next: Option<&str>,
    ) -> Map<String, Value> {
        let link = |after: &str| {
            let mut all: Vec<(&str, String)> = params
                .iter()
                .filter(|(k, _)| !matches!(k.as_ref(), "page[after]" | "page[number]" | "page[size]"))
                .map(|(k, v)| (k.as_ref(), v.as_ref().to_owned()))
                .collect();
            all.push(("page[after]", after.to_owned()));
            all.push(("page[size]", size.to_string()));
            Value::String(Self::with_query(path, &all))
        };
        let current = params
            .iter()
            .rev()
            .find(|(k, _)| k.as_ref() == "page[after]")
            .map_or("", |(_, v)| v.as_ref());
        let mut links = Map::new();
        links.insert("self".into(), link(current));
        links.insert("first".into(), link(""));
        if let Some(next) = next {
            links.insert("next".into(), link(next));
        }
        links
    }

    /// The pagination links of a paged collection at `path` (rule 10): `self`, `first`, `last`,
    /// `prev` and `next` (`null` at the ends). Each repeats every parameter of `params` but
    /// `page[number]` and `page[size]`, in order, then the page. `last` of an empty collection
    /// is page 1.
    pub fn page_links<K: AsRef<str>, V: AsRef<str>>(
        path: &str,
        params: &[(K, V)],
        number: u64,
        size: u64,
        total_pages: u64,
    ) -> Map<String, Value> {
        let link = |n: u64| {
            let mut all: Vec<(&str, String)> = params
                .iter()
                .filter(|(k, _)| k.as_ref() != "page[number]" && k.as_ref() != "page[size]")
                .map(|(k, v)| (k.as_ref(), v.as_ref().to_owned()))
                .collect();
            all.push(("page[number]", n.to_string()));
            all.push(("page[size]", size.to_string()));
            Value::String(Self::with_query(path, &all))
        };
        let last = total_pages.max(1);
        let mut links = Map::new();
        links.insert("self".into(), link(number));
        links.insert("first".into(), link(1));
        links.insert("last".into(), link(last));
        links.insert(
            "prev".into(),
            if number > 1 {
                link(number.saturating_sub(1).min(last))
            } else {
                Value::Null
            },
        );
        links.insert(
            "next".into(),
            if number < total_pages {
                link(number.saturating_add(1))
            } else {
                Value::Null
            },
        );
        links
    }
}

/// `meta.page` of a paged collection (D5): `number`, `size`, `total`, `totalPages`, and
/// `requestedSize` with `clamped: true` when the requested size was over the maximum.
pub fn page_meta(number: u64, size: u64, total: u64, total_pages: u64, requested: Option<u64>) -> Value {
    let mut page = json!({
        "number": number,
        "size": size,
        "total": total,
        "totalPages": total_pages,
    });
    if let (Some(requested), Value::Object(map)) = (requested, &mut page) {
        map.insert("requestedSize".into(), json!(requested));
        map.insert("clamped".into(), Value::Bool(true));
    }
    page
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// D8: the slug is in every link; segments and query characters are percent-encoded, so a
    /// value cannot add parameters.
    #[test]
    fn slug_and_encoding() {
        let links = LinkBuilder::new("acme");
        assert_eq!(links.base(), "/acme/api");
        assert_eq!(links.resource("gadgets", "1"), "/acme/api/gadgets/1");
        assert_eq!(
            links.path(&["admin", "config", "types", "t", "items", "a/b c"]),
            "/acme/api/admin/config/types/t/items/a%2Fb%20c"
        );
        let url = LinkBuilder::with_query(
            "/acme/api/admin/tenants",
            &[("filter[slug]", "x&page[size]=1"), ("sort", "-createdAt")],
        );
        assert_eq!(
            url,
            "/acme/api/admin/tenants?filter%5Bslug%5D=x%26page%5Bsize%5D%3D1&sort=-createdAt"
        );
        assert!(!url.contains('[') && !url.contains(' '));
        assert_eq!(LinkBuilder::with_query::<&str, &str>("/a", &[]), "/a");
    }

    /// Rule 10: `self`, `first`, `last`, `prev`, `next`; ends are `null`; the page goes last and
    /// every other parameter (repeats included) is kept.
    #[test]
    fn page_links() {
        let params = [
            ("filter[name][in]", "a"),
            ("filter[name][in]", "b c"),
            ("page[number]", "2"),
            ("page[size]", "1"),
        ];
        let links = LinkBuilder::page_links("/t/api/gadgets", &params, 2, 1, 3);
        assert_eq!(
            links["next"],
            "/t/api/gadgets?filter%5Bname%5D%5Bin%5D=a&filter%5Bname%5D%5Bin%5D=b%20c&page%5Bnumber%5D=3&page%5Bsize%5D=1"
        );
        assert!(links["prev"].as_str().unwrap().contains("page%5Bnumber%5D=1&"));
        assert!(links["first"].as_str().unwrap().contains("page%5Bnumber%5D=1&"));
        assert!(links["last"].as_str().unwrap().contains("page%5Bnumber%5D=3&"));
        let last = LinkBuilder::page_links("/t/api/g", &params, 3, 1, 3);
        assert_eq!(last["next"], Value::Null);
        let empty = LinkBuilder::page_links::<&str, &str>("/t/api/g", &[], 1, 20, 0);
        assert_eq!(empty["prev"], Value::Null);
        assert_eq!(empty["next"], Value::Null);
        assert_eq!(empty["last"], "/t/api/g?page%5Bnumber%5D=1&page%5Bsize%5D=20");
        let beyond = LinkBuilder::page_links::<&str, &str>("/t/api/g", &[], 9, 1, 3);
        assert_eq!(beyond["prev"], "/t/api/g?page%5Bnumber%5D=3&page%5Bsize%5D=1");
        assert_eq!(
            page_meta(1, 200, 0, 0, Some(500)),
            json!({"number": 1, "size": 200, "total": 0, "totalPages": 0, "requestedSize": 500, "clamped": true})
        );
    }

    /// Kn-dev spec ops/db-query-load C3: `self`, `first`, and `next` only while one may exist;
    /// no `last` or `prev`.
    #[test]
    fn cursor_links() {
        let params = [("sort", "-createdAt"), ("page[after]", "abc"), ("page[size]", "2")];
        let links = LinkBuilder::cursor_links("/t/api/g", &params, 2, Some("def"));
        assert_eq!(
            links["self"],
            "/t/api/g?sort=-createdAt&page%5Bafter%5D=abc&page%5Bsize%5D=2"
        );
        assert_eq!(
            links["first"],
            "/t/api/g?sort=-createdAt&page%5Bafter%5D=&page%5Bsize%5D=2"
        );
        assert_eq!(
            links["next"],
            "/t/api/g?sort=-createdAt&page%5Bafter%5D=def&page%5Bsize%5D=2"
        );
        assert!(!links.contains_key("last") && !links.contains_key("prev"));
        let end = LinkBuilder::cursor_links("/t/api/g", &params, 2, None);
        assert!(!end.contains_key("next"));
    }
}
