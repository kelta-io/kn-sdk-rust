//! The type-erased endpoint a registration becomes, and what the pipeline hands it.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::response::Response;
use bytes::Bytes;

use crate::call::CallContext;

/// A boxed, sendable future.
pub(crate) type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A verified request, after M13 (C9 (4)): the endpoint's shape check and its handler run on it.
pub(crate) struct Incoming {
    /// The module: its configuration, stores and registrations.
    pub state: Arc<crate::module::State>,
    /// What the claims and the protocol headers say.
    pub ctx: Arc<CallContext>,
    /// The request head (a `ws` route upgrades with it).
    pub parts: http::request::Parts,
    /// The raw body, read up to the endpoint's cap before verification (C20).
    pub body: Bytes,
}

/// One registered handler, erased: the shape check, the handler and the answer mapping of its
/// kind (C11–C19). It never fails: every outcome is a response.
pub(crate) type Endpoint = Arc<dyn Fn(Incoming) -> BoxFuture<'static, Response> + Send + Sync>;

/// What a request path names below the base path (C7, C9 (1)).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Target {
    /// `POST /lifecycle`.
    Lifecycle,
    /// `GET /health`.
    Health,
    /// `POST /actions/{key}`.
    Action(String),
    /// `POST /jobs/{key}`.
    Job(String),
    /// `POST /events/{key}`.
    Delivery(String),
    /// `POST /ports/{port}/{op}`.
    Port(String, String),
    /// `{method} /routes{rest}`: the route is the signed `route.key` claim's (C17).
    Route,
    /// `POST /credential-tests/{type}` (a native module, spec p4/07 C15).
    CredentialTest(String),
}

/// The endpoint kind of a target, for the body caps (C20), idempotency (C23) and the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Lifecycle,
    Health,
    Action,
    Job,
    Delivery,
    Port,
    Route,
    CredentialTest,
}

impl Target {
    pub(crate) fn kind(&self) -> Kind {
        match self {
            Self::Lifecycle => Kind::Lifecycle,
            Self::Health => Kind::Health,
            Self::Action(_) => Kind::Action,
            Self::Job(_) => Kind::Job,
            Self::Delivery(_) => Kind::Delivery,
            Self::Port(..) => Kind::Port,
            Self::Route => Kind::Route,
            Self::CredentialTest(_) => Kind::CredentialTest,
        }
    }

    /// The target of `path` (raw, below the base path) for `method`, or `None` for a path the
    /// protocol does not define. A segment is taken as received: no percent-decoding, so a key
    /// with an escape names no registration.
    pub(crate) fn parse(method: &http::Method, path: &str) -> Option<Self> {
        use http::Method;
        if path == "/routes" || path.starts_with("/routes/") {
            return Some(Self::Route);
        }
        let segments: Vec<&str> = path.strip_prefix('/')?.split('/').collect();
        let one = |s: &&str| !s.is_empty();
        match (method, segments.as_slice()) {
            (&Method::POST, ["lifecycle"]) => Some(Self::Lifecycle),
            (&Method::GET, ["health"]) => Some(Self::Health),
            (&Method::POST, ["actions", key]) if one(key) => Some(Self::Action((*key).to_owned())),
            (&Method::POST, ["jobs", key]) if one(key) => Some(Self::Job((*key).to_owned())),
            (&Method::POST, ["events", key]) if one(key) => Some(Self::Delivery((*key).to_owned())),
            (&Method::POST, ["ports", port, op]) if one(port) && one(op) => {
                Some(Self::Port((*port).to_owned(), (*op).to_owned()))
            }
            (&Method::POST, ["credential-tests", kind]) if one(kind) => Some(Self::CredentialTest((*kind).to_owned())),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use http::Method;

    use super::*;

    #[test]
    fn targets_parse_as_received() {
        assert_eq!(
            Target::parse(&Method::POST, "/actions/echo"),
            Some(Target::Action("echo".into()))
        );
        assert_eq!(Target::parse(&Method::GET, "/actions/echo"), None);
        assert_eq!(Target::parse(&Method::POST, "/actions/"), None);
        assert_eq!(Target::parse(&Method::POST, "/actions/a/b"), None);
        assert_eq!(
            Target::parse(&Method::POST, "/ports/kn-notify.send/send"),
            Some(Target::Port("kn-notify.send".into(), "send".into()))
        );
        assert_eq!(Target::parse(&Method::GET, "/routes"), Some(Target::Route));
        assert_eq!(Target::parse(&Method::PUT, "/routes/a/b"), Some(Target::Route));
        assert_eq!(Target::parse(&Method::GET, "/routesx"), None);
        assert_eq!(Target::parse(&Method::GET, "/health"), Some(Target::Health));
        assert_eq!(Target::parse(&Method::POST, "/lifecycle"), Some(Target::Lifecycle));
        assert_eq!(Target::parse(&Method::POST, "/nope"), None);
    }
}
