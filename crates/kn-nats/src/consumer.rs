//! What every consumer does to a message before its handler sees it: the tenant check (spec
//! p1/05 → Consumer contract, C20, R12, R25), with the org node's (kn-dev spec p9/06 R37), and
//! reading the outbox headers.

use bytes::Bytes;
use kn_db::TenantId;
use serde::Deserialize;
use uuid::Uuid;

use crate::headers::{MSG_ID, ORG_NODE_ID, OUTBOX_SEQ, TENANT_ID};
use crate::streams::{StreamDecl, Tenancy};

/// Whose message it is, as the tenant check found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// A tenant's message.
    Tenant(TenantId),
    /// A platform event: no tenant.
    Platform,
}

/// The tenant check's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Hand it to the handler.
    Accept(Owner),
    /// Ack it, drop it and count it (`kn.events.consumer.discarded`): never applied, never
    /// retried.
    Discard(&'static str),
}

#[derive(Deserialize)]
struct TenantProbe {
    #[serde(rename = "tenantId", default)]
    tenant_id: Option<String>,
    #[serde(rename = "orgNodeId", default)]
    org_node_id: Option<String>,
}

/// Checks one message against the tenancy its stream declaration gives `subject`.
///
/// - Envelope patterns: `X-Tenant-Id` and the envelope `tenantId` must be equal (a tenant
///   event), or both absent on a pattern declared to take platform events. A mismatch, one side
///   only, or no tenant on a tenant-only pattern is discarded. `X-Org-Node-Id` and the envelope
///   `orgNodeId` must not differ either (kn-dev spec p9/06 R37): on a tenant event both name the
///   same node (a message from before the node existed names it on neither side), and a platform
///   event names it on neither.
/// - Ingest patterns carry no envelope: the tenant is the declared subject token.
/// - A subject no pattern of the declaration matches is discarded.
pub fn check_tenant(
    decl: &StreamDecl,
    subject: &str,
    tenant_header: Option<&str>,
    node_header: Option<&str>,
    payload: &[u8],
) -> Verdict {
    let Some(tenancy) = decl.tenancy_of(subject) else {
        return Verdict::Discard("subject not declared by its stream");
    };
    if let Tenancy::Ingest { tenant_token } = tenancy {
        return match subject.split('.').nth(tenant_token).map(TenantId::parse) {
            Some(Ok(tenant)) => Verdict::Accept(Owner::Tenant(tenant)),
            _ => Verdict::Discard("ingest subject without a tenant token"),
        };
    }
    let (body, body_node) = match serde_json::from_slice::<TenantProbe>(payload) {
        Ok(probe) => (probe.tenant_id, probe.org_node_id),
        Err(_) => return Verdict::Discard("body is not an envelope"),
    };
    let header = tenant_header.filter(|h| !h.is_empty());
    let takes_tenant = matches!(tenancy, Tenancy::Tenant | Tenancy::TenantOrPlatform);
    let takes_platform = matches!(tenancy, Tenancy::Platform | Tenancy::TenantOrPlatform);
    let verdict = match (header, body.as_deref()) {
        (Some(h), Some(b)) if takes_tenant => match (TenantId::parse(h), TenantId::parse(b)) {
            (Ok(h), Ok(b)) if h == b => Verdict::Accept(Owner::Tenant(h)),
            (Ok(_), Ok(_)) => Verdict::Discard("X-Tenant-Id and tenantId differ"),
            _ => Verdict::Discard("tenant id is not a UUID"),
        },
        (None, None) if takes_platform => Verdict::Accept(Owner::Platform),
        (None, None) => Verdict::Discard("no tenant on a tenant-only subject"),
        (Some(_), Some(_)) => Verdict::Discard("tenant event on a platform-only subject"),
        _ => Verdict::Discard("tenant on one side only"),
    };
    match verdict {
        Verdict::Accept(owner) => match check_node(owner, node_header, body_node.as_deref()) {
            Some(reason) => Verdict::Discard(reason),
            None => Verdict::Accept(owner),
        },
        discard => discard,
    }
}

/// R37's half of the check, once the tenant is accepted: why the node header and the envelope's
/// `orgNodeId` disagree, if they do.
fn check_node(owner: Owner, header: Option<&str>, body: Option<&str>) -> Option<&'static str> {
    let header = header.filter(|h| !h.is_empty());
    match owner {
        Owner::Platform if header.is_some() || body.is_some() => Some("a platform event names no org node"),
        Owner::Platform => None,
        Owner::Tenant(_) => match (header, body) {
            (None, None) => None,
            (Some(h), Some(b)) => match (Uuid::parse_str(h), Uuid::parse_str(b)) {
                (Ok(h), Ok(b)) if h == b => None,
                (Ok(_), Ok(_)) => Some("X-Org-Node-Id and orgNodeId differ"),
                _ => Some("org node id is not a UUID"),
            },
            _ => Some("org node on one side only"),
        },
    }
}

/// A message a consumer accepted.
#[derive(Clone, Debug)]
pub struct Received {
    /// The subject.
    pub subject: String,
    /// The body.
    pub payload: Bytes,
    /// Whose it is.
    pub owner: Owner,
    /// `Nats-Msg-Id`, when it is a UUID.
    pub message_id: Option<Uuid>,
    /// `Kelta-Outbox-Seq`, when present: compare two values for the same record only.
    pub outbox_seq: Option<i64>,
    /// The stream sequence.
    pub stream_seq: u64,
}

/// The outbox headers a consumer reads.
pub(crate) struct OutboxHeaders {
    /// `X-Tenant-Id`.
    pub(crate) tenant: Option<String>,
    /// `X-Org-Node-Id`.
    pub(crate) node: Option<String>,
    /// `Nats-Msg-Id`, when it is a UUID.
    pub(crate) message_id: Option<Uuid>,
    /// `Kelta-Outbox-Seq`.
    pub(crate) outbox_seq: Option<i64>,
}

/// Reads a message's headers into what consumers use.
pub(crate) fn outbox_headers(headers: Option<&async_nats::HeaderMap>) -> OutboxHeaders {
    let get = |name: &str| headers.and_then(|h| h.get(name)).map(|v| v.as_str().to_owned());
    OutboxHeaders {
        tenant: get(TENANT_ID),
        node: get(ORG_NODE_ID),
        message_id: get(MSG_ID).and_then(|v| Uuid::parse_str(&v).ok()),
        outbox_seq: get(OUTBOX_SEQ).and_then(|v| v.parse().ok()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::streams::{KELTA_RECORDS, KN_CONFIG, KN_INVAL};

    const T1: &str = "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0a00";
    const T2: &str = "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0a01";

    fn body(tenant: Option<&str>) -> Vec<u8> {
        match tenant {
            Some(t) => format!(r#"{{"eventId":"x","tenantId":"{t}","orgNodeId":"{t}","payload":{{}}}}"#).into_bytes(),
            None => br#"{"eventId":"x","tenantId":null,"orgNodeId":null,"payload":{}}"#.to_vec(),
        }
    }

    fn with_node(tenant: &str, node: Option<&str>) -> Vec<u8> {
        match node {
            Some(n) => {
                format!(r#"{{"eventId":"x","tenantId":"{tenant}","orgNodeId":"{n}","payload":{{}}}}"#).into_bytes()
            }
            None => format!(r#"{{"eventId":"x","tenantId":"{tenant}","orgNodeId":null,"payload":{{}}}}"#).into_bytes(),
        }
    }

    fn tenant(id: &str) -> Verdict {
        Verdict::Accept(Owner::Tenant(TenantId::parse(id).unwrap_or_else(|e| panic!("{e}"))))
    }

    #[test]
    fn tenant_header_mismatch_is_discarded() {
        let subject = format!("kelta.record.changed.{T1}.orders");
        assert_eq!(
            check_tenant(&KELTA_RECORDS, &subject, Some(T1), Some(T1), &body(Some(T1))),
            tenant(T1)
        );
        assert!(matches!(
            check_tenant(&KELTA_RECORDS, &subject, Some(T2), Some(T2), &body(Some(T1))),
            Verdict::Discard(_)
        ));
    }

    #[test]
    fn missing_tenant_header_is_discarded() {
        let subject = format!("kelta.record.changed.{T1}.orders");
        assert!(matches!(
            check_tenant(&KELTA_RECORDS, &subject, None, None, &body(Some(T1))),
            Verdict::Discard(_)
        ));
        // A record event is never a platform event.
        assert!(matches!(
            check_tenant(&KELTA_RECORDS, &subject, None, None, &body(None)),
            Verdict::Discard(_)
        ));
    }

    #[test]
    fn platform_event_only_on_declared_pattern() {
        assert_eq!(
            check_tenant(&KN_CONFIG, "kn.config.tiers.changed", None, None, &body(None)),
            Verdict::Accept(Owner::Platform)
        );
        assert_eq!(
            check_tenant(&KN_INVAL, "kn.inval.c.k", None, None, &body(None)),
            Verdict::Accept(Owner::Platform)
        );
        // The tenant pattern of KN_CONFIG takes no platform event.
        let tenant_subject = format!("kn.config.fields.changed.{T1}");
        assert!(matches!(
            check_tenant(&KN_CONFIG, &tenant_subject, None, None, &body(None)),
            Verdict::Discard(_)
        ));
        // And the platform pattern takes no tenant event.
        assert!(matches!(
            check_tenant(
                &KN_CONFIG,
                "kn.config.tiers.changed",
                Some(T1),
                Some(T1),
                &body(Some(T1))
            ),
            Verdict::Discard(_)
        ));
    }

    #[test]
    fn tenant_on_one_side_only_is_discarded() {
        for (header, tenant_in_body) in [(Some(T1), None), (None, Some(T1))] {
            assert!(
                matches!(
                    check_tenant(&KN_INVAL, "kn.inval.c.k", header, header, &body(tenant_in_body)),
                    Verdict::Discard(_)
                ),
                "{header:?} {tenant_in_body:?}"
            );
        }
        assert_eq!(
            check_tenant(&KN_INVAL, "kn.inval.c.k", Some(T1), Some(T1), &body(Some(T1))),
            tenant(T1)
        );
    }

    #[test]
    fn tenancy_comes_from_stream_declaration() {
        // A module declares an ingest stream; kn-nats needs no change to check it.
        const POLLER: StreamDecl = StreamDecl {
            name: "KELTA_AVAILABILITY",
            subjects: &["kelta.availability.>"],
            tenancy: &[("kelta.availability.event.>", Tenancy::Ingest { tenant_token: 3 })],
            max_age: std::time::Duration::from_secs(3600),
            duplicate_window: std::time::Duration::from_secs(120),
        };
        let subject = format!("kelta.availability.event.{T1}.poller");
        assert_eq!(check_tenant(&POLLER, &subject, None, None, b"[1, 2]"), tenant(T1));
        assert!(matches!(
            check_tenant(&POLLER, "kelta.availability.matched", None, None, b"{}"),
            Verdict::Discard(_)
        ));
    }

    #[test]
    fn ingest_tenant_from_subject() {
        const TRIGGERS: StreamDecl = StreamDecl {
            name: "KELTA_TRIGGERS",
            subjects: &["kelta.trigger.>"],
            tenancy: &[("kelta.trigger.>", Tenancy::Ingest { tenant_token: 2 })],
            max_age: std::time::Duration::from_secs(86_400),
            duplicate_window: std::time::Duration::from_secs(120),
        };
        let subject = format!("kelta.trigger.{T2}.topic");
        // No envelope, arbitrary JSON, no header: the subject token is the tenant.
        assert_eq!(
            check_tenant(&TRIGGERS, &subject, None, None, br#"{"any":"thing"}"#),
            tenant(T2)
        );
        assert!(matches!(
            check_tenant(&TRIGGERS, "kelta.trigger.not-a-uuid.topic", None, None, b"{}"),
            Verdict::Discard(_)
        ));
    }

    /// Kn-dev spec p9/06 R37: a tenant event whose `X-Org-Node-Id` differs from its envelope's
    /// `orgNodeId`, or names it on one side only, is discarded; a platform event names neither.
    #[test]
    fn org_node_header_mismatch_is_refused() {
        const N1: &str = "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0e01";
        let subject = format!("kelta.record.changed.{T1}.orders");
        let check = |node_header, body: Vec<u8>| check_tenant(&KELTA_RECORDS, &subject, Some(T1), node_header, &body);
        assert_eq!(check(Some(N1), with_node(T1, Some(N1))), tenant(T1));
        assert_eq!(
            check(Some(T1), with_node(T1, Some(N1))),
            Verdict::Discard("X-Org-Node-Id and orgNodeId differ")
        );
        assert_eq!(
            check(None, with_node(T1, Some(N1))),
            Verdict::Discard("org node on one side only")
        );
        assert_eq!(
            check(Some(N1), with_node(T1, None)),
            Verdict::Discard("org node on one side only")
        );
        assert_eq!(
            check(Some("x"), with_node(T1, Some(N1))),
            Verdict::Discard("org node id is not a UUID")
        );
        // A message from before the node existed names it on neither side.
        assert_eq!(check(None, with_node(T1, None)), tenant(T1));
        assert_eq!(
            check_tenant(&KN_CONFIG, "kn.config.tiers.changed", None, Some(N1), &body(None)),
            Verdict::Discard("a platform event names no org node")
        );
        let platform_with_node = format!(r#"{{"eventId":"x","tenantId":null,"orgNodeId":"{N1}","payload":{{}}}}"#);
        assert_eq!(
            check_tenant(
                &KN_CONFIG,
                "kn.config.tiers.changed",
                None,
                None,
                platform_with_node.as_bytes()
            ),
            Verdict::Discard("a platform event names no org node")
        );
    }
}
