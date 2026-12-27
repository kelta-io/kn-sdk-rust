//! The private admission contract (kn-protocol `openapi/internal/rate-admission.yaml`). Closed
//! shapes: no field carries a rate, an exemption or a ledger key.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::keys::KeyKind;
use crate::policy::Surface;

/// `POST`: creates a context.
pub const CONTEXTS_PATH: &str = "/internal/rate-admission/contexts";
/// `POST`: renews a context.
pub const RENEW_PATH: &str = "/internal/rate-admission/contexts/renew";
/// `POST`: closes a realm's sequences.
pub const CLOSE_PATH: &str = "/internal/rate-admission/close-through";
/// `POST`: one bundle.
pub const ADMIT_PATH: &str = "/internal/rate-admission";
/// The largest request body.
pub const MAX_BODY_BYTES: usize = 32 * 1024;
/// Sequences open at once per context and realm.
pub const WINDOW: u64 = 4096;
/// A context's lifetime in the authority's clock.
pub const CONTEXT_LIFETIME_MS: u64 = 60_000;
/// When a context asks to be renewed.
pub const RENEW_AFTER_MS: u64 = 20_000;

/// One body's `kind`, a field of its own. Serde's `tag` on a struct only writes the field: reading
/// it back under `deny_unknown_fields` fails, and without that nothing checks it.
macro_rules! kind {
    ($name:ident, $value:literal) => {
        #[doc = concat!("The `kind` `", $value, "`.")]
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
        pub enum $name {
            /// The one value.
            #[default]
            #[serde(rename = $value)]
            Kind,
        }
    };
}

kind!(ContextCreateKind, "context-create");
kind!(ContextRenewKind, "context-renew");
kind!(ContextKind, "context");
kind!(CloseThroughKind, "close-through");
kind!(DecisionKind, "decision");

/// The body of [`CONTEXTS_PATH`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContextCreate {
    /// `context-create`.
    pub kind: ContextCreateKind,
    /// The edge process's incarnation.
    pub incarnation_id: Uuid,
}

/// The body of [`RENEW_PATH`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContextRenew {
    /// `context-renew`.
    pub kind: ContextRenewKind,
    /// The context.
    pub context_id: Uuid,
}

/// A context.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Context {
    /// `context`.
    pub kind: ContextKind,
    /// The context.
    pub context_id: Uuid,
    /// The clock epoch it belongs to.
    pub clock_epoch: Uuid,
    /// [`CONTEXT_LIFETIME_MS`].
    pub lifetime_ms: u64,
    /// [`WINDOW`].
    pub window: u64,
    /// [`RENEW_AFTER_MS`].
    pub renew_after_ms: u64,
}

impl Context {
    /// A context with the fixed lifetimes.
    pub fn new(context_id: Uuid, clock_epoch: Uuid) -> Self {
        Self {
            kind: ContextKind::Kind,
            context_id,
            clock_epoch,
            lifetime_ms: CONTEXT_LIFETIME_MS,
            window: WINDOW,
            renew_after_ms: RENEW_AFTER_MS,
        }
    }
}

/// A sequence realm; core derives it, a caller never names a free string.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum Realm {
    /// Every preauth bundle.
    Ip,
    /// One target tenant.
    Tenant {
        /// The tenant.
        #[serde(rename = "tenantId")]
        tenant_id: Uuid,
    },
}

/// The body of [`CLOSE_PATH`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CloseThrough {
    /// `close-through`.
    pub kind: CloseThroughKind,
    /// The context.
    pub context_id: Uuid,
    /// The realm.
    pub realm: Realm,
    /// Every sequence at or below this is terminal at the edge.
    pub closed_through: u64,
}

/// What every admission body holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Preauth {
    /// The context.
    pub context_id: Uuid,
    /// The operation.
    pub sequence: u64,
    /// The cumulative watermark, below `sequence`.
    pub closed_through: u64,
    /// The revision the edge's view computed.
    pub policy_revision: String,
    /// The call's whole deadline.
    pub timeout_ms: u64,
    /// The method.
    pub method: String,
    /// `app` or `issuer`.
    pub surface: Surface,
    /// The path relative to `surface`.
    pub path: String,
    /// The path from the origin.
    pub origin_path: String,
    /// The trusted address.
    pub client_ip: String,
    /// `GET` or `HEAD` of the canonical sign-in page.
    pub login_get: bool,
    /// The request would reach a real PAT lookup.
    pub pat_lookup: bool,
    /// An authorization request of a URL client (kn-dev spec p8/07 C17): a `GET` or `HEAD` whose
    /// `client_id` is an `https` URL, or any `POST`. Absent is `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub url_client: bool,
}

/// A verified member's bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Postauth {
    /// The context.
    pub context_id: Uuid,
    /// The operation.
    pub sequence: u64,
    /// The cumulative watermark, below `sequence`.
    pub closed_through: u64,
    /// The revision the edge's view computed.
    pub policy_revision: String,
    /// The call's whole deadline.
    pub timeout_ms: u64,
    /// The method.
    pub method: String,
    /// `app` or `issuer`.
    pub surface: Surface,
    /// The path relative to `surface`.
    pub path: String,
    /// The target tenant.
    pub tenant_id: Uuid,
    /// The verified user.
    pub user_id: Uuid,
    /// The credential's verified `nid` (kn-dev spec p9/11 R21): core forms the node key from the
    /// nearest share at or above it. Absent forms no node key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_node_id: Option<Uuid>,
    /// The client id of the connected app an `amr` `app` token was issued to (kn-dev spec p10/15
    /// R17): core forms the app key from its own registry's budget, else from
    /// `edge.rate-limit.app-per-minute`. Absent for every other credential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
}

/// An anonymous bundle: a tenant and no user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Guest {
    /// The context.
    pub context_id: Uuid,
    /// The operation.
    pub sequence: u64,
    /// The cumulative watermark, below `sequence`.
    pub closed_through: u64,
    /// The revision the edge's view computed.
    pub policy_revision: String,
    /// The call's whole deadline.
    pub timeout_ms: u64,
    /// The method; it alone decides the key set.
    pub method: String,
    /// `app`.
    pub surface: Surface,
    /// The path relative to `surface`.
    pub path: String,
    /// The target tenant.
    pub tenant_id: Uuid,
}

/// The body of [`ADMIT_PATH`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Admission {
    /// The address bundle.
    Preauth(Preauth),
    /// The tenant and member bundle.
    Postauth(Postauth),
    /// The guest bundle.
    Guest(Guest),
}

impl Admission {
    /// The context.
    pub fn context_id(&self) -> Uuid {
        match self {
            Self::Preauth(body) => body.context_id,
            Self::Postauth(body) => body.context_id,
            Self::Guest(body) => body.context_id,
        }
    }

    /// The operation.
    pub fn sequence(&self) -> u64 {
        match self {
            Self::Preauth(body) => body.sequence,
            Self::Postauth(body) => body.sequence,
            Self::Guest(body) => body.sequence,
        }
    }

    /// The watermark.
    pub fn closed_through(&self) -> u64 {
        match self {
            Self::Preauth(body) => body.closed_through,
            Self::Postauth(body) => body.closed_through,
            Self::Guest(body) => body.closed_through,
        }
    }

    /// The expected revision.
    pub fn policy_revision(&self) -> &str {
        match self {
            Self::Preauth(body) => &body.policy_revision,
            Self::Postauth(body) => &body.policy_revision,
            Self::Guest(body) => &body.policy_revision,
        }
    }

    /// The deadline in milliseconds.
    pub fn timeout_ms(&self) -> u64 {
        match self {
            Self::Preauth(body) => body.timeout_ms,
            Self::Postauth(body) => body.timeout_ms,
            Self::Guest(body) => body.timeout_ms,
        }
    }

    /// The realm core derives.
    pub fn realm(&self) -> Realm {
        match self {
            Self::Preauth(_) => Realm::Ip,
            Self::Postauth(body) => Realm::Tenant {
                tenant_id: body.tenant_id,
            },
            Self::Guest(body) => Realm::Tenant {
                tenant_id: body.tenant_id,
            },
        }
    }

    /// The decision's phase: a guest bundle stands in the postauth place.
    pub fn phase(&self) -> Phase {
        match self {
            Self::Preauth(_) => Phase::Preauth,
            Self::Postauth(_) | Self::Guest(_) => Phase::Postauth,
        }
    }
}

/// A bundle's place in the pipeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    /// Before authentication.
    Preauth,
    /// After it.
    Postauth,
}

/// Allow or deny.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// Every key debited.
    Allow,
    /// No key debited.
    Deny,
}

/// The key a decision reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LimitingKey {
    /// An allow.
    None,
    /// See [`KeyKind::GenericIp`].
    GenericIp,
    /// See [`KeyKind::LoginIp`].
    LoginIp,
    /// See [`KeyKind::PatIp`].
    PatIp,
    /// See [`KeyKind::Tenant`].
    Tenant,
    /// See [`KeyKind::User`].
    User,
    /// See [`KeyKind::Node`].
    Node,
    /// See [`KeyKind::App`].
    App,
    /// See [`KeyKind::GuestCalls`].
    GuestCalls,
    /// See [`KeyKind::GuestRecords`].
    GuestRecords,
}

impl From<KeyKind> for LimitingKey {
    fn from(kind: KeyKind) -> Self {
        match kind {
            KeyKind::GenericIp => Self::GenericIp,
            KeyKind::LoginIp => Self::LoginIp,
            KeyKind::PatIp => Self::PatIp,
            KeyKind::Tenant => Self::Tenant,
            KeyKind::User => Self::User,
            KeyKind::Node => Self::Node,
            KeyKind::App => Self::App,
            KeyKind::GuestCalls => Self::GuestCalls,
            KeyKind::GuestRecords => Self::GuestRecords,
        }
    }
}

/// The body of a `200` from [`ADMIT_PATH`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Decision {
    /// `decision`.
    pub kind: DecisionKind,
    /// Echoed.
    pub context_id: Uuid,
    /// Echoed.
    pub sequence: u64,
    /// The exact revision matched.
    pub policy_revision: String,
    /// The decision.
    pub decision: Verdict,
    /// The denying key, or `none`.
    pub limiting_key: LimitingKey,
    /// The reported key's burst; `0` on a budget of zero.
    pub burst: Option<u64>,
    /// How many more would pass now.
    pub remaining: Option<u64>,
    /// A finite wait, rounded up; `None` on an allow or a budget of zero.
    pub retry_after_ms: Option<u64>,
    /// Echoed.
    pub phase: Phase,
    /// Echoed.
    pub realm: Realm,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const ID: &str = "018f0000-0000-7000-8000-000000000001";

    #[test]
    fn the_wire_matches_the_contract() {
        let body = json!({
            "kind": "guest", "contextId": ID, "sequence": 1, "closedThrough": 0,
            "policyRevision": "a", "timeoutMs": 250, "method": "POST", "surface": "app",
            "path": "/api/x", "tenantId": ID,
        });
        let parsed: Admission = serde_json::from_value(body.clone()).unwrap_or_else(|e| panic!("{e}"));
        assert!(matches!(parsed, Admission::Guest(_)));
        assert_eq!(serde_json::to_value(&parsed).ok(), Some(body));
    }

    fn round_trips<T>(body: serde_json::Value)
    where
        T: serde::Serialize + serde::de::DeserializeOwned + std::fmt::Debug,
    {
        let parsed: T = serde_json::from_value(body.clone()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(serde_json::to_value(&parsed).ok(), Some(body.clone()));
        let mut wrong = body.clone();
        wrong["kind"] = json!("other");
        assert!(serde_json::from_value::<T>(wrong).is_err(), "another kind");
        let mut missing = body.clone();
        missing.as_object_mut().map(|object| object.remove("kind"));
        assert!(serde_json::from_value::<T>(missing).is_err(), "no kind");
        let mut extra = body;
        extra["extra"] = json!(1);
        assert!(serde_json::from_value::<T>(extra).is_err(), "an unknown field");
    }

    #[test]
    fn every_body_reads_back_what_it_writes() {
        round_trips::<ContextCreate>(json!({"kind": "context-create", "incarnationId": ID}));
        round_trips::<ContextRenew>(json!({"kind": "context-renew", "contextId": ID}));
        round_trips::<Context>(json!({
            "kind": "context", "contextId": ID, "clockEpoch": ID, "lifetimeMs": 60000,
            "window": 4096, "renewAfterMs": 20000,
        }));
        round_trips::<CloseThrough>(json!({
            "kind": "close-through", "contextId": ID, "realm": {"kind": "ip"}, "closedThrough": 3,
        }));
        round_trips::<Decision>(json!({
            "kind": "decision", "contextId": ID, "sequence": 1, "policyRevision": "a",
            "decision": "allow", "limitingKey": "none", "burst": 10, "remaining": 9,
            "retryAfterMs": null, "phase": "postauth", "realm": {"kind": "tenant", "tenantId": ID},
        }));
    }

    /// Kn-dev spec p9/11 R21: the postauth body carries the binding's node; `limitingKey` names
    /// the node key.
    #[test]
    fn postauth_carries_the_node() {
        let body = json!({
            "kind": "postauth", "contextId": ID, "sequence": 1, "closedThrough": 0,
            "policyRevision": "a", "timeoutMs": 250, "method": "GET", "surface": "app",
            "path": "/api/x", "tenantId": ID, "userId": ID, "orgNodeId": ID,
        });
        let parsed: Admission = serde_json::from_value(body.clone()).unwrap_or_else(|e| panic!("{e}"));
        assert!(matches!(&parsed, Admission::Postauth(p) if p.org_node_id.is_some()));
        assert_eq!(serde_json::to_value(&parsed).ok(), Some(body));
        assert_eq!(serde_json::to_value(LimitingKey::Node).ok(), Some(json!("node")));
    }

    #[test]
    fn a_guest_cannot_name_a_user() {
        let body = json!({
            "kind": "guest", "contextId": ID, "sequence": 1, "closedThrough": 0,
            "policyRevision": "a", "timeoutMs": 250, "method": "POST", "surface": "app",
            "path": "/api/x", "tenantId": ID, "userId": ID,
        });
        assert!(serde_json::from_value::<Admission>(body).is_err());
    }

    #[test]
    fn a_realm_serializes_as_the_contract_says() {
        let realm = Realm::Tenant { tenant_id: Uuid::nil() };
        assert_eq!(
            serde_json::to_value(realm).ok(),
            Some(json!({"kind": "tenant", "tenantId": "00000000-0000-0000-0000-000000000000"}))
        );
        assert_eq!(serde_json::to_value(Realm::Ip).ok(), Some(json!({"kind": "ip"})));
    }
}
