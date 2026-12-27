use bytes::Bytes;
use jiff::Timestamp;
use jiff::fmt::temporal::DateTimePrinter;
use kn_outbox::{Headers, OutboxMessage, PartitionKey, Subject};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use uuid::Uuid;

use crate::catalog::{self, CatalogEntry, Scope};
use crate::digest::{Digest, digest};
use crate::error::{AuditError, Result};
use crate::headers;

/// The value of `Kelta-Audit-Schema-Version`.
pub const SCHEMA_VERSION: &str = "audit-event.v1";

const MAX_LOGIN_CHARS: usize = 320;
const MAX_USER_AGENT_BYTES: usize = 512;
const MAX_TARGET_ID_CHARS: usize = 200;
const MAX_TARGET_NAME_CHARS: usize = 320;
const MAX_IP_CHARS: usize = 45;
/// The largest body: a bounded pending record, far above any valid event.
const MAX_BODY_BYTES: usize = 16 * 1024;

/// Who acted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActorType {
    /// A user of the event's tenant.
    User,
    /// A platform admin: no ids on a tenant event.
    PlatformAdmin,
    /// `kn bootstrap`.
    Operator,
    /// The platform's own work.
    System,
    /// Nobody signed in.
    Anonymous,
}

impl ActorType {
    /// The stored name.
    pub fn as_str(self) -> &'static str {
        match self {
            ActorType::User => "user",
            ActorType::PlatformAdmin => "platform-admin",
            ActorType::Operator => "operator",
            ActorType::System => "system",
            ActorType::Anonymous => "anonymous",
        }
    }
}

/// How an actor acted (kn-dev spec p10/19 R1), beside [`ActorType`] (who it is): a function of the
/// type and the verified credential, never chosen freely by a producer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActorKind {
    /// A user signed in (`amr` `oidc`).
    Person,
    /// The user's personal access token (`amr` `pat`).
    Token,
    /// A connected app's user token (`amr` `app`, spec p5/08).
    App,
    /// A service principal's own token (`amr` `service`).
    Service,
    /// A module install acting for the user (`amr` `delegated`, spec p5/01).
    Delegated,
    /// As [`ActorKind::Delegated`], where the install's kind is `agent` (R3).
    Agent,
    /// A platform admin.
    PlatformAdmin,
    /// `kn bootstrap`.
    Operator,
    /// The platform's own work.
    System,
    /// Nobody signed in.
    Anonymous,
}

impl ActorKind {
    /// Every kind, in the schema's order.
    pub const ALL: [ActorKind; 10] = [
        ActorKind::Person,
        ActorKind::Token,
        ActorKind::App,
        ActorKind::Service,
        ActorKind::Delegated,
        ActorKind::Agent,
        ActorKind::PlatformAdmin,
        ActorKind::Operator,
        ActorKind::System,
        ActorKind::Anonymous,
    ];

    /// The stored and wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            ActorKind::Person => "person",
            ActorKind::Token => "token",
            ActorKind::App => "app",
            ActorKind::Service => "service",
            ActorKind::Delegated => "delegated",
            ActorKind::Agent => "agent",
            ActorKind::PlatformAdmin => "platform-admin",
            ActorKind::Operator => "operator",
            ActorKind::System => "system",
            ActorKind::Anonymous => "anonymous",
        }
    }

    /// The kind of the assertion's `amr` claim (`kn-assertion.v1`): the one mapping a
    /// request-driven producer uses (R1). `None` for a value the schema does not list. `agent`
    /// is a `delegated` credential whose install is an agent: [`Actor::from_credential`].
    pub fn of_amr(amr: &str) -> Option<ActorKind> {
        match amr {
            "oidc" => Some(ActorKind::Person),
            "pat" => Some(ActorKind::Token),
            "app" => Some(ActorKind::App),
            "service" => Some(ActorKind::Service),
            "delegated" => Some(ActorKind::Delegated),
            // A staff user acting as the user: the actor is the user, `via` names the staff.
            "impersonation" => Some(ActorKind::Person),
            _ => None,
        }
    }

    /// The kinds an actor of `actor_type` may carry.
    fn fits(self, actor_type: ActorType) -> bool {
        match actor_type {
            ActorType::User => matches!(
                self,
                ActorKind::Person
                    | ActorKind::Token
                    | ActorKind::App
                    | ActorKind::Service
                    | ActorKind::Delegated
                    | ActorKind::Agent
            ),
            ActorType::PlatformAdmin => self == ActorKind::PlatformAdmin,
            ActorType::Operator => self == ActorKind::Operator,
            ActorType::System => self == ActorKind::System,
            ActorType::Anonymous => self == ActorKind::Anonymous,
        }
    }
}

/// `actor`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Actor {
    /// The type.
    #[serde(rename = "type")]
    pub actor_type: ActorType,
    /// How it acted (kn-dev spec p10/19 R1): required, checked against the type.
    pub kind: ActorKind,
    /// A user's id, or a platform admin's on a platform event.
    pub user_id: Option<Uuid>,
    /// A platform admin's home tenant, on a platform event only.
    pub tenant_id: Option<Uuid>,
    /// Only on `sign-in.failed`.
    pub login: Option<String>,
    /// The module a `user` acted through: only on an event caused by a delegated token (kn-dev
    /// spec p5/01 C18). Absent otherwise, which the schema reads as `null`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<Via>,
    /// The org node the actor acted at (kn-dev spec p9/06 R56): a user's bound node, the root
    /// (the tenant's id) for every other actor. A tenant event always carries it once enqueued:
    /// [`crate::enqueue`] fills it from the transaction's binding when the producer left it out.
    /// Absent on a platform event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_node: Option<Uuid>,
    /// The assignment a user acted through (R56): the binding's `aid`. Absent at a root binding
    /// with no assignment, for a run and for every actor but a user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_assignment: Option<Uuid>,
}

/// `actor.via` (kn-dev spec p5/01 C18): the install's service principal that acted for the user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Via {
    /// Always `module`.
    #[serde(rename = "type")]
    pub via_type: ViaType,
    /// The service principal.
    pub user_id: Uuid,
    /// The install's module id (kn-dev spec p10/19 R3). A producer that does not know it leaves
    /// it out: core's audit writer fills it from the install of `user_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// The install's kind (R3), filled with `module`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ViaKind>,
}

/// The kind of module install an actor acted through (kn-dev spec p10/19 R3): the distribution
/// version's manifest `actorKind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ViaKind {
    /// An integration (the default).
    Integration,
    /// An AI agent (kn-mcp).
    Agent,
}

impl ViaKind {
    /// The stored and wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            ViaKind::Integration => "integration",
            ViaKind::Agent => "agent",
        }
    }

    /// From the stored name.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "integration" => Some(ViaKind::Integration),
            "agent" => Some(ViaKind::Agent),
            _ => None,
        }
    }
}

/// The kind of [`Via`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ViaType {
    /// A module install's service principal.
    Module,
    /// A staff user acting as the `user` actor through an impersonation token (kn-dev spec
    /// p10/14 R49).
    Staff,
}

impl Actor {
    fn of(actor_type: ActorType) -> Self {
        Self {
            actor_type,
            kind: match actor_type {
                ActorType::User => ActorKind::Person,
                ActorType::PlatformAdmin => ActorKind::PlatformAdmin,
                ActorType::Operator => ActorKind::Operator,
                ActorType::System => ActorKind::System,
                ActorType::Anonymous => ActorKind::Anonymous,
            },
            user_id: None,
            tenant_id: None,
            login: None,
            via: None,
            org_node: None,
            org_assignment: None,
        }
    }

    /// This actor at `node`, bound through `assignment` (kn-dev spec p9/06 R56): a producer that
    /// knows the caller's binding outside a transaction bound to it (kn-identity, kn-files).
    #[must_use]
    pub fn at(self, node: Uuid, assignment: Option<Uuid>) -> Self {
        Self {
            org_node: Some(node),
            org_assignment: assignment,
            ..self
        }
    }

    /// Fills the node and assignment the producer left out (R56): a user takes the
    /// transaction's binding, every other actor the root, with no assignment.
    pub(crate) fn place(&mut self, tenant: Uuid, node: Uuid, assignment: Option<Uuid>) {
        if self.org_node.is_some() {
            return;
        }
        if self.actor_type == ActorType::User {
            self.org_node = Some(node);
            self.org_assignment = assignment;
        } else {
            self.org_node = Some(tenant);
            self.org_assignment = None;
        }
    }

    /// A user of the event's tenant.
    pub fn user(id: Uuid) -> Self {
        Self {
            user_id: Some(id),
            ..Self::of(ActorType::User)
        }
    }

    /// A user of the event's tenant acting through a module install's service principal
    /// `principal` (kn-dev spec p5/01 C18).
    pub fn user_via(id: Uuid, principal: Uuid) -> Self {
        Self {
            kind: ActorKind::Delegated,
            via: Some(Via {
                via_type: ViaType::Module,
                user_id: principal,
                module: None,
                kind: None,
            }),
            ..Self::user(id)
        }
    }

    /// A user of the event's tenant whom the staff user `staff` acts as, through an impersonation
    /// token (kn-dev spec p10/14 R49): a `person` whose `via` is `{type: staff, userId}`.
    pub fn user_via_staff(id: Uuid, staff: Uuid) -> Self {
        Self {
            via: Some(Via {
                via_type: ViaType::Staff,
                user_id: staff,
                module: None,
                kind: None,
            }),
            ..Self::user(id)
        }
    }

    /// A user of the event's tenant, as the verified credential says (kn-dev spec p10/19 R1):
    /// `amr` is the assertion's claim (`oidc`, `pat`, `app`, `service`, `delegated`) and `via` the
    /// install's principal when the request is delegated. This is the one constructor a
    /// request-driven producer uses for a user, so no producer picks a kind freely. A delegated
    /// credential with no `via` is refused (`None`), as is an `amr` the schema does not list.
    pub fn from_credential(user: Uuid, amr: &str, via: Option<Uuid>) -> Option<Self> {
        let kind = ActorKind::of_amr(amr)?;
        match (kind, via) {
            (ActorKind::Delegated, Some(principal)) => Some(Self::user_via(user, principal)),
            (ActorKind::Delegated, None) => None,
            // A run a delegated request started keeps its install (spec p5/01 C21).
            (kind, Some(principal)) => Some(Self {
                kind,
                ..Self::user_via(user, principal)
            }),
            (kind, None) => Some(Self {
                kind,
                ..Self::user(user)
            }),
        }
    }

    /// This actor reading as an agent: a delegated actor whose install is an agent (R3).
    #[must_use]
    pub fn through(mut self, module: &str, kind: ViaKind) -> Self {
        if let Some(via) = &mut self.via {
            via.module = Some(module.to_owned());
            via.kind = Some(kind);
        }
        if kind == ViaKind::Agent && self.kind == ActorKind::Delegated {
            self.kind = ActorKind::Agent;
        }
        self
    }

    /// This actor with `kind`, for the producer that knows the credential's kind.
    #[must_use]
    pub fn with_kind(mut self, kind: ActorKind) -> Self {
        self.kind = kind;
        self
    }

    /// A platform admin on a tenant event: no ids (spec p1/06 C26). Add
    /// [`AuditEventBuilder::platform_actor`].
    pub fn platform_admin() -> Self {
        Self::of(ActorType::PlatformAdmin)
    }

    /// A platform admin on a platform event.
    pub fn platform_admin_of(home_tenant: Uuid, user: Uuid) -> Self {
        Self {
            user_id: Some(user),
            tenant_id: Some(home_tenant),
            ..Self::of(ActorType::PlatformAdmin)
        }
    }

    /// `kn bootstrap`.
    pub fn operator() -> Self {
        Self::of(ActorType::Operator)
    }

    /// The platform.
    pub fn system() -> Self {
        Self::of(ActorType::System)
    }

    /// Nobody signed in.
    pub fn anonymous() -> Self {
        Self::of(ActorType::Anonymous)
    }

    /// Nobody signed in, typing `login`: cut at 320 characters, control characters replaced by
    /// U+FFFD.
    pub fn anonymous_login(login: &str) -> Self {
        Self {
            login: Some(sanitize_login(login)),
            ..Self::of(ActorType::Anonymous)
        }
    }
}

fn sanitize_login(login: &str) -> String {
    login
        .chars()
        .take(MAX_LOGIN_CHARS)
        .map(|c| if c.is_control() { '\u{FFFD}' } else { c })
        .collect()
}

/// `target`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Target {
    /// `pat`, `claim-link`, `oauth-client`, `grant`, `route`, `tenant`, `user`, `credential` or
    /// `platform-credential`.
    #[serde(rename = "type")]
    pub target_type: String,
    /// The id.
    pub id: String,
    /// The display name.
    pub name: Option<String>,
}

impl Target {
    /// A target of `target_type`.
    pub fn new(target_type: &str, id: impl Into<String>, name: Option<String>) -> Self {
        Self {
            target_type: target_type.to_owned(),
            id: id.into(),
            name,
        }
    }

    /// A record target (spec p10/19 R10, R15): `name` is the collection, `id` the record.
    pub fn record(collection: &str, id: impl Into<String>) -> Self {
        Self::new("record", id, Some(collection.to_owned()))
    }

    /// A flow run target (spec p10/19 R10): `id` the run.
    pub fn flow_run(run: impl Into<String>) -> Self {
        Self::new("flow-run", run, None)
    }
}

/// `client`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Client {
    /// The signed client address.
    pub ip: Option<String>,
    /// The `User-Agent`, at most 512 bytes, cut at a character boundary.
    pub user_agent: Option<String>,
}

impl Client {
    /// A client from the request's values.
    pub fn new(ip: Option<std::net::IpAddr>, user_agent: Option<&str>) -> Self {
        Self {
            ip: ip.map(|address| address.to_string()),
            user_agent: user_agent.map(cut_user_agent),
        }
    }
}

fn cut_user_agent(agent: &str) -> String {
    let mut end = agent.len().min(MAX_USER_AGENT_BYTES);
    while !agent.is_char_boundary(end) {
        end -= 1;
    }
    agent[..end].to_owned()
}

/// `audit-event.v1`, keys in contract order. `details` keeps its typed bytes, so the digest does
/// not depend on a map's order.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditPayload {
    /// Who acted.
    pub actor: Actor,
    /// The account the event is about.
    pub user: Option<Uuid>,
    /// What it acted on.
    pub target: Option<Target>,
    /// The request's client.
    pub client: Option<Client>,
    /// Valid against the entry's `detailsSchema`.
    pub details: Box<RawValue>,
}

/// The envelope of an audit event: `PlatformEvent<AuditPayload>`, with the timestamp normalized
/// to six fractional digits.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditEnvelope {
    /// The id, also `Nats-Msg-Id`.
    pub event_id: Uuid,
    /// The catalog name.
    pub event_type: String,
    /// The tenant; `None` on a platform event.
    pub tenant_id: Option<Uuid>,
    /// The org node the event is about (kn-dev spec p9/06 R36): `None` exactly on a platform
    /// event; the tenant's root unless the producer names another. The relay's `X-Org-Node-Id`.
    #[serde(default)]
    pub org_node_id: Option<Uuid>,
    /// The request id.
    pub correlation_id: Option<String>,
    /// The actor's id when the actor is a user of the tenant.
    pub user_id: Option<Uuid>,
    /// When the action happened.
    pub timestamp: String,
    /// The payload.
    pub payload: AuditPayload,
}

/// `<homeTenantId>:<userId>` of a platform admin acting in a tenant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlatformActor {
    /// The admin's home tenant.
    pub home_tenant: Uuid,
    /// The admin.
    pub user: Uuid,
}

impl PlatformActor {
    /// The header value.
    pub fn header(&self) -> String {
        format!("{}:{}", self.home_tenant, self.user)
    }

    /// From a header value.
    pub fn parse(value: &str) -> Option<Self> {
        let (home, user) = value.split_once(':')?;
        Some(Self {
            home_tenant: Uuid::parse_str(home).ok()?,
            user: Uuid::parse_str(user).ok()?,
        })
    }
}

/// A validated audit event, not yet enqueued.
#[derive(Clone, Debug)]
pub struct AuditEvent {
    pub(crate) entry: &'static CatalogEntry,
    /// The event type: the entry's name, or a tenant-defined `custom.*` name.
    pub(crate) event_type: String,
    pub(crate) id: Uuid,
    pub(crate) correlation_id: Option<String>,
    pub(crate) occurred_at: Timestamp,
    pub(crate) payload: AuditPayload,
    pub(crate) platform_actor: Option<PlatformActor>,
    pub(crate) observations: u64,
}

/// A platform audit event: scope `platform`, so only [`crate::enqueue_platform`] takes it.
#[derive(Clone, Debug)]
pub struct PlatformAuditEvent(pub(crate) AuditEvent);

/// Builds an [`AuditEvent`].
#[derive(Debug)]
pub struct AuditEventBuilder {
    event_type: String,
    id: Option<Uuid>,
    correlation_id: Option<String>,
    occurred_at: Option<Timestamp>,
    actor: Actor,
    user: Option<Uuid>,
    target: Option<Target>,
    client: Option<Client>,
    details: Result<Box<RawValue>>,
    platform_actor: Option<PlatformActor>,
    observations: u64,
}

impl AuditEvent {
    /// A builder for the catalog entry `event_type`; `{}` details and a system actor until set.
    pub fn builder(event_type: &str) -> AuditEventBuilder {
        AuditEventBuilder {
            event_type: event_type.to_owned(),
            id: None,
            correlation_id: None,
            occurred_at: None,
            actor: Actor::system(),
            user: None,
            target: None,
            client: None,
            details: RawValue::from_string("{}".to_owned()).map_err(|_| AuditError::Invalid("details")),
            platform_actor: None,
            observations: 1,
        }
    }

    /// The id.
    pub fn id(&self) -> Uuid {
        self.id
    }

    /// The catalog entry (the [`catalog::CUSTOM`] template for a tenant-defined type).
    pub fn entry(&self) -> &'static CatalogEntry {
        self.entry
    }

    /// The event type: the entry's name, or the tenant-defined `custom.*` name.
    pub fn event_type(&self) -> &str {
        &self.event_type
    }

    /// The payload.
    pub fn payload(&self) -> &AuditPayload {
        &self.payload
    }

    /// The safe-ID `security` line of this event, to write after its transaction commits.
    pub fn security_line(&self) -> SecurityLine {
        SecurityLine {
            event: self.event_type.clone(),
            warning: self.entry.severity == crate::catalog::Severity::Warning,
            id: self.id,
            actor_type: self.payload.actor.actor_type,
            actor: self.payload.actor.user_id,
            user: self.payload.user,
            target_type: self.payload.target.as_ref().map(|t| t.target_type.clone()),
            target: self.payload.target.as_ref().map(|t| t.id.clone()),
        }
    }

    /// Whether this event counts against `audit.member.max-per-minute`: its actor is its own
    /// `user`, and it is neither sign-out nor intake.
    pub(crate) fn member(&self) -> Option<Uuid> {
        let actor = &self.payload.actor;
        if actor.actor_type != ActorType::User || actor.user_id.is_none() || actor.user_id != self.payload.user {
            return None;
        }
        if self.entry.name == "session.ended" || self.entry.lane == Some(catalog::Lane::Intake) {
            return None;
        }
        actor.user_id
    }

    /// The lane it draws on: a `containment` entry whose actor is its own `user` draws on
    /// `ordinary`.
    pub(crate) fn lane(&self) -> Option<catalog::Lane> {
        let actor = &self.payload.actor;
        match self.entry.lane {
            Some(catalog::Lane::Containment)
                if actor.actor_type == ActorType::User
                    && actor.user_id.is_some()
                    && actor.user_id == self.payload.user =>
            {
                Some(catalog::Lane::Ordinary)
            }
            lane => lane,
        }
    }

    /// The bytes and headers this event publishes.
    /// Places the actor of a tenant event (kn-dev spec p9/06 R56); see [`Actor::place`].
    pub(crate) fn placed(&self, tenant: Uuid, node: Uuid, assignment: Option<Uuid>) -> Self {
        let mut event = self.clone();
        event.payload.actor.place(tenant, node, assignment);
        event
    }

    pub(crate) fn render(&self, tenant: Option<Uuid>, producer: &str) -> Result<Rendered> {
        let actor = &self.payload.actor;
        let envelope = AuditEnvelope {
            event_id: self.id,
            event_type: self.event_type.clone(),
            tenant_id: tenant,
            // Kn-dev spec p9/06 R36: an audit event names its tenant's root here; the actor's
            // own node is the payload's (R56).
            org_node_id: tenant,
            correlation_id: self.correlation_id.clone(),
            user_id: (actor.actor_type == ActorType::User).then_some(actor.user_id).flatten(),
            timestamp: normalized(self.occurred_at),
            payload: self.payload.clone(),
        };
        let body = serde_json::to_vec(&envelope).map_err(|_| AuditError::Invalid("not serializable"))?;
        if body.len() > MAX_BODY_BYTES {
            return Err(AuditError::Invalid("event too large"));
        }
        let platform_actor = self.platform_actor.map(|actor| actor.header());
        let digest = digest(producer, SCHEMA_VERSION, platform_actor.as_deref(), &body);
        let subject = subject_of(tenant, &self.event_type)?;
        let mut headers = Headers::new();
        headers.insert(headers::PRODUCER, producer)?;
        headers.insert(headers::SCHEMA_VERSION, SCHEMA_VERSION)?;
        if let Some(actor) = &platform_actor {
            headers.insert(headers::PLATFORM_ACTOR, actor.clone())?;
        }
        Ok(Rendered {
            id: self.id,
            subject,
            headers,
            key: partition_key(tenant, self.payload.user),
            body: Bytes::from(body),
            org_node: envelope.org_node_id,
            digest,
            producer: producer.to_owned(),
            platform_actor,
        })
    }
}

/// What an event publishes, once.
#[derive(Debug)]
pub(crate) struct Rendered {
    pub(crate) id: Uuid,
    pub(crate) subject: Subject,
    pub(crate) headers: Headers,
    pub(crate) key: PartitionKey,
    pub(crate) body: Bytes,
    pub(crate) org_node: Option<Uuid>,
    pub(crate) digest: Digest,
    pub(crate) producer: String,
    pub(crate) platform_actor: Option<String>,
}

impl Rendered {
    pub(crate) fn message(&self) -> OutboxMessage {
        OutboxMessage::new(self.subject.clone(), self.body.clone(), self.key)
            .with_id(self.id)
            .with_headers(self.headers.clone())
            .with_org_node(self.org_node)
    }
}

/// `kn.audit.<tenantId>.<eventType>`, or `kn.audit.platform.<eventType>` for no tenant.
pub fn subject_of(tenant: Option<Uuid>, event_type: &str) -> Result<Subject> {
    let scope = tenant.map_or_else(|| "platform".to_owned(), |id| id.to_string());
    Subject::new(format!("kn.audit.{scope}.{event_type}")).map_err(AuditError::Outbox)
}

/// The partition key: the tenant or platform scope and the account, so one account's events stay
/// in order on the source's queue.
pub(crate) fn partition_key(tenant: Option<Uuid>, user: Option<Uuid>) -> PartitionKey {
    let scope = tenant.map_or_else(|| "platform".to_owned(), |id| id.to_string());
    let about = user.map(|id| id.to_string()).unwrap_or_default();
    PartitionKey::new([scope.as_str(), about.as_str()])
}

/// RFC 3339 UTC with six fractional digits and `Z`.
pub(crate) fn normalized(at: Timestamp) -> String {
    let at = at.round(jiff::Unit::Microsecond).unwrap_or(at);
    DateTimePrinter::new().precision(Some(6)).timestamp_to_string(&at)
}

impl AuditEventBuilder {
    /// Takes the event id; default a new UUIDv7. A window's stable event ids and `enqueue_intake`
    /// use it.
    #[must_use]
    pub fn id(mut self, id: Uuid) -> Self {
        self.id = Some(id);
        self
    }

    /// The request id.
    #[must_use]
    pub fn correlation(mut self, id: Option<String>) -> Self {
        self.correlation_id = id;
        self
    }

    /// When it happened; default now.
    #[must_use]
    pub fn at(mut self, at: Timestamp) -> Self {
        self.occurred_at = Some(at);
        self
    }

    /// Who acted.
    #[must_use]
    pub fn actor(mut self, actor: Actor) -> Self {
        self.actor = actor;
        self
    }

    /// The account the event is about.
    #[must_use]
    pub fn user(mut self, user: Option<Uuid>) -> Self {
        self.user = user;
        self
    }

    /// What it acted on.
    #[must_use]
    pub fn target(mut self, target: Option<Target>) -> Self {
        self.target = target;
        self
    }

    /// The request's client.
    #[must_use]
    pub fn client(mut self, client: Option<Client>) -> Self {
        self.client = client;
        self
    }

    /// The typed details.
    #[must_use]
    pub fn details<T: Serialize>(mut self, details: &T) -> Self {
        self.details = serde_json::value::to_raw_value(details).map_err(|_| AuditError::Invalid("details"));
        self
    }

    /// The platform admin behind a tenant event with actor `platform-admin`.
    #[must_use]
    pub fn platform_actor(mut self, actor: PlatformActor) -> Self {
        self.platform_actor = Some(actor);
        self
    }

    /// How many charges this event holds: 1, or a closed event's repeats and itself.
    #[must_use]
    pub fn observations(mut self, observations: u64) -> Self {
        self.observations = observations.max(1);
        self
    }

    fn check(self) -> Result<AuditEvent> {
        let entry = catalog::resolve(&self.event_type).ok_or(AuditError::Invalid("not an audit entry"))?;
        let payload = AuditPayload {
            actor: self.actor,
            user: self.user,
            target: self.target,
            client: self.client,
            details: self.details?,
        };
        check_payload(entry, &payload, self.platform_actor.is_some()).map_err(AuditError::Invalid)?;
        Ok(AuditEvent {
            entry,
            event_type: self.event_type,
            id: self.id.unwrap_or_else(Uuid::now_v7),
            correlation_id: self.correlation_id,
            occurred_at: self.occurred_at.unwrap_or_else(Timestamp::now),
            payload,
            platform_actor: self.platform_actor,
            observations: self.observations,
        })
    }

    /// A tenant event.
    pub fn build(self) -> Result<AuditEvent> {
        let event = self.check()?;
        match event.entry.scope {
            Scope::Tenant => Ok(event),
            Scope::Platform => Err(AuditError::Invalid("a platform entry needs build_platform")),
        }
    }

    /// A platform event.
    pub fn build_platform(self) -> Result<PlatformAuditEvent> {
        let event = self.check()?;
        match event.entry.scope {
            Scope::Platform => Ok(PlatformAuditEvent(event)),
            Scope::Tenant => Err(AuditError::Invalid("a tenant entry needs build")),
        }
    }
}

/// The actor, scope and size rules the schema cannot state.
fn check_payload(
    entry: &CatalogEntry,
    payload: &AuditPayload,
    has_platform_actor: bool,
) -> std::result::Result<(), &'static str> {
    let actor = &payload.actor;
    let platform_scope = entry.scope == Scope::Platform;
    // Kn-dev spec p10/19 R1: the kind fits the type, and a delegated or agent kind names its install.
    if !actor.kind.fits(actor.actor_type) {
        return Err("actor.kind does not fit actor.type");
    }
    if matches!(actor.kind, ActorKind::Delegated | ActorKind::Agent) && actor.via.is_none() {
        return Err("a delegated or agent actor names the install it acted through");
    }
    if actor.via.is_some() && actor.actor_type != ActorType::User {
        return Err("only a user acts through an install");
    }
    match actor.actor_type {
        ActorType::User => {
            if platform_scope || actor.user_id.is_none() || actor.tenant_id.is_some() {
                return Err("a user actor has a user id, no tenant id, and a tenant event");
            }
        }
        ActorType::PlatformAdmin => {
            let ids = actor.user_id.is_some() && actor.tenant_id.is_some();
            let none = actor.user_id.is_none() && actor.tenant_id.is_none();
            if (platform_scope && !ids) || (!platform_scope && !none) {
                return Err("a platform admin has ids on a platform event, none on a tenant event");
            }
            if !platform_scope && !has_platform_actor {
                return Err("a platform admin on a tenant event needs the platform actor header");
            }
        }
        _ => {
            if actor.user_id.is_some() || actor.tenant_id.is_some() {
                return Err("this actor type has no ids");
            }
        }
    }
    // Kn-dev spec p9/06 R56: a node only on a tenant event, an assignment only beside a user's node.
    if platform_scope && (actor.org_node.is_some() || actor.org_assignment.is_some()) {
        return Err("a platform event names no org node or assignment");
    }
    if actor.org_assignment.is_some() && (actor.actor_type != ActorType::User || actor.org_node.is_none()) {
        return Err("only a user actor at a node has an org assignment");
    }
    if has_platform_actor && (platform_scope || actor.actor_type != ActorType::PlatformAdmin) {
        return Err("only a tenant event with a platform-admin actor has the platform actor header");
    }
    // kn-dev spec p5/03, p5/11: a forgot-password or signup refusal names the typed address, as a
    // failed sign-in does.
    if actor.login.is_some()
        && !matches!(
            entry.name,
            "sign-in.failed" | "password-reset.refused" | "portal-signup.refused"
        )
    {
        return Err("actor.login is only on sign-in.failed, password-reset.refused and portal-signup.refused");
    }
    if actor
        .login
        .as_deref()
        .is_some_and(|l| l.chars().count() > MAX_LOGIN_CHARS)
    {
        return Err("actor.login is too long");
    }
    if let Some(target) = &payload.target
        && (target.id.is_empty()
            || target.id.chars().count() > MAX_TARGET_ID_CHARS
            || target
                .name
                .as_deref()
                .is_some_and(|n| n.chars().count() > MAX_TARGET_NAME_CHARS))
    {
        return Err("target is out of bounds");
    }
    if let Some(client) = &payload.client
        && (client.ip.as_deref().is_some_and(|ip| ip.len() > MAX_IP_CHARS)
            || client
                .user_agent
                .as_deref()
                .is_some_and(|ua| ua.len() > MAX_USER_AGENT_BYTES))
    {
        return Err("client is out of bounds");
    }
    Ok(())
}

/// The writer's check of a received event, beyond the schemas: the envelope against its subject,
/// headers and catalog entry. An `Err` is a permanent failure, the dead letter's reason. It reads
/// no history: a user need not still exist.
pub fn check_received(
    envelope: &AuditEnvelope,
    subject: &str,
    tenant_header: Option<&str>,
    producer: Option<&str>,
    schema_version: Option<&str>,
    platform_actor: Option<&str>,
) -> std::result::Result<&'static CatalogEntry, &'static str> {
    let producer = producer.ok_or("missing producer header")?;
    if schema_version != Some(SCHEMA_VERSION) {
        return Err("missing or unsupported schema version");
    }
    let entry = catalog::resolve(&envelope.event_type).ok_or("not an audit entry")?;
    if !entry.produced_by(producer) {
        return Err("producer is not in the entry");
    }
    let rest = subject
        .strip_prefix("kn.audit.")
        .ok_or("subject is not an audit subject")?;
    let (scope, event_type) = rest.split_once('.').ok_or("subject has no event type")?;
    if event_type != envelope.event_type {
        return Err("subject and eventType differ");
    }
    match entry.scope {
        Scope::Platform => {
            if scope != "platform" || envelope.tenant_id.is_some() || tenant_header.is_some() {
                return Err("a platform entry is not on the platform subject");
            }
            if envelope.org_node_id.is_some() {
                return Err("a platform entry names no org node");
            }
        }
        Scope::Tenant => {
            let tenant = envelope.tenant_id.ok_or("a tenant entry has no tenant")?;
            let parsed = Uuid::parse_str(scope).map_err(|_| "subject tenant is not a UUID")?;
            let header = tenant_header
                .and_then(|h| Uuid::parse_str(h).ok())
                .ok_or("missing tenant header")?;
            if parsed != tenant || header != tenant {
                return Err("subject, header and envelope tenants differ");
            }
            // Kn-dev spec p9/06 R36: a tenant event names a node; the consumer compared it with
            // `X-Org-Node-Id` already.
            if envelope.org_node_id.is_none() {
                return Err("a tenant entry names no org node");
            }
        }
    }
    let actor = &envelope.payload.actor;
    let expected_user = (actor.actor_type == ActorType::User).then_some(actor.user_id).flatten();
    if envelope.user_id != expected_user {
        return Err("envelope userId is not the user actor");
    }
    let parsed_actor = match platform_actor {
        Some(value) => Some(PlatformActor::parse(value).ok_or("malformed platform actor header")?),
        None => None,
    };
    check_payload(entry, &envelope.payload, parsed_actor.is_some())?;
    Ok(entry)
}

/// The safe-ID `security` line of an event: ids and types only, never a token, password, hash or
/// link, and no login, address or user agent.
#[derive(Clone, Debug)]
pub struct SecurityLine {
    event: String,
    warning: bool,
    id: Uuid,
    actor_type: ActorType,
    actor: Option<Uuid>,
    user: Option<Uuid>,
    target_type: Option<String>,
    target: Option<String>,
}

impl SecurityLine {
    /// Writes the line. Call it after the transaction committed.
    pub fn write(&self) {
        let actor = self.actor.map(|id| id.to_string());
        let user = self.user.map(|id| id.to_string());
        macro_rules! line {
            ($level:ident) => {
                tracing::$level!(
                    target: "security",
                    event = self.event.as_str(),
                    event_id = %self.id,
                    actor_type = self.actor_type.as_str(),
                    actor = actor.as_deref(),
                    user = user.as_deref(),
                    target_type = self.target_type.as_deref(),
                    target_id = self.target.as_deref(),
                    "{}",
                    self.event
                )
            };
        }
        if self.warning {
            line!(warn);
        } else {
            line!(info);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::path::Path;

    use super::*;
    use crate::details::{PatRevoked, SignInSucceeded};

    #[test]
    fn envelopes_round_trip_the_protocol_goldens() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
        let mut checked = 0;
        for file in std::fs::read_dir(dir).unwrap() {
            let path = file.unwrap().path();
            if path.file_name().unwrap().to_str().unwrap().contains("golden") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let envelope: AuditEnvelope = serde_json::from_str(&text).unwrap();
            assert_eq!(serde_json::to_string(&envelope).unwrap(), text.trim_end(), "{path:?}");
            checked += 1;
        }
        assert!(checked >= 21);
    }

    /// Kn-dev spec p10/19 R1: the kind is required on the wire, derived from the credential, and
    /// checked against the type.
    #[test]
    fn kind_is_required_and_derived_from_the_assertion() {
        let user = Uuid::from_u128(7);
        let principal = Uuid::from_u128(8);
        for (amr, kind) in [
            ("oidc", ActorKind::Person),
            ("pat", ActorKind::Token),
            ("app", ActorKind::App),
            ("service", ActorKind::Service),
        ] {
            assert_eq!(Actor::from_credential(user, amr, None).unwrap().kind, kind, "{amr}");
        }
        let delegated = Actor::from_credential(user, "delegated", Some(principal)).unwrap();
        assert_eq!(delegated.kind, ActorKind::Delegated);
        assert_eq!(
            delegated.clone().through("kn-mcp", ViaKind::Agent).kind,
            ActorKind::Agent
        );
        assert_eq!(
            delegated.through("acme-sync", ViaKind::Integration).kind,
            ActorKind::Delegated
        );
        // A delegated credential with no install, and an amr the schema does not list, have no actor.
        assert!(Actor::from_credential(user, "delegated", None).is_none());
        assert!(Actor::from_credential(user, "basic", None).is_none());
        // A run a delegated request started keeps its install under the credential's own kind.
        let run = Actor::from_credential(user, "pat", Some(principal)).unwrap();
        assert_eq!((run.kind, run.via.is_some()), (ActorKind::Token, true));
        // Missing on the wire is refused; a kind that does not fit the type is refused at build.
        let mut wire = serde_json::to_value(Actor::system()).unwrap();
        wire.as_object_mut().unwrap().remove("kind");
        assert!(serde_json::from_value::<Actor>(wire).is_err());
        let result = AuditEvent::builder("pat.revoked")
            .actor(Actor::user(user).with_kind(ActorKind::System))
            .details(&PatRevoked { reason: "admin".into() })
            .build();
        assert!(matches!(result, Err(AuditError::Invalid(_))));
        let result = AuditEvent::builder("pat.revoked")
            .actor(Actor::user(user).with_kind(ActorKind::Agent))
            .details(&PatRevoked { reason: "admin".into() })
            .build();
        assert!(
            matches!(result, Err(AuditError::Invalid(_))),
            "an agent names its install"
        );
    }

    /// Kn-dev spec p10/19 R1: every `amr` of `kn-assertion.v1` has a kind, so a new method cannot
    /// reach a producer without one.
    #[test]
    fn every_amr_value_has_a_kind() {
        // Read in place through the crate's `catalog/` link, so the exported SDK finds it too.
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("catalog/kn-assertion.v1.schema.json");
        let schema: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let amrs = schema["properties"]["amr"]["enum"].as_array().unwrap();
        assert!(amrs.len() >= 5);
        for amr in amrs {
            let amr = amr.as_str().unwrap();
            assert!(ActorKind::of_amr(amr).is_some(), "amr {amr} has no actor kind");
        }
    }

    /// Kn-dev spec p10/19 R10, R15: the touch targets.
    #[test]
    fn a_custom_type_builds_with_its_own_name() {
        for good in ["custom.invoice-sent", "custom.a.b.c"] {
            assert!(catalog::is_custom_name(good), "{good}");
        }
        for bad in [
            "custom.",
            "custom",
            "custom.A",
            "custom.1a",
            "custom.a..b",
            "pat.created",
            "custom.a b",
        ] {
            assert!(!catalog::is_custom_name(bad), "{bad}");
        }
        let event = AuditEvent::builder("custom.invoice-sent")
            .actor(Actor::user(Uuid::from_u128(1)))
            .target(Some(Target::new("record", "r1", Some("invoices".into()))))
            .details(&serde_json::json!({"amount": 5}))
            .build()
            .unwrap();
        assert_eq!(event.event_type(), "custom.invoice-sent");
        assert_eq!(event.entry().category, "custom");
        assert!(AuditEvent::builder("custom.x y").build().is_err());
    }

    #[test]
    fn target_record_and_flow_run() {
        let target = Target::record("orders", "r1");
        assert_eq!(
            (target.target_type.as_str(), target.name.as_deref()),
            ("record", Some("orders"))
        );
        assert_eq!(Target::flow_run("run-1").target_type, "flow-run");
    }

    #[test]
    fn no_assertion_is_anonymous() {
        assert_eq!(Actor::anonymous().kind, ActorKind::Anonymous);
        assert_eq!(Actor::system().kind, ActorKind::System);
        assert_eq!(Actor::operator().kind, ActorKind::Operator);
        assert_eq!(Actor::platform_admin().kind, ActorKind::PlatformAdmin);
        for kind in ActorKind::ALL {
            assert_eq!(serde_json::to_value(kind).unwrap(), kind.as_str());
        }
    }

    #[test]
    fn login_is_cut_and_controls_replaced() {
        let actor = Actor::anonymous_login(&format!("a\nb{}", "x".repeat(400)));
        let login = actor.login.unwrap();
        assert!(login.starts_with("a\u{FFFD}b"));
        assert_eq!(login.chars().count(), 320);
    }

    #[test]
    fn user_agent_is_cut_at_a_character_boundary() {
        let agent = "é".repeat(300);
        let client = Client::new(None, Some(&agent));
        let cut = client.user_agent.unwrap();
        assert_eq!(cut.len(), 512);
        assert_eq!(
            Client::new(None, Some(&format!("a{agent}"))).user_agent.unwrap().len(),
            511
        );
    }

    #[test]
    fn timestamp_has_six_digits() {
        let at: Timestamp = "2026-11-02T12:00:01Z".parse().unwrap();
        assert_eq!(normalized(at), "2026-11-02T12:00:01.000000Z");
    }

    #[test]
    fn a_platform_admin_on_a_tenant_event_needs_the_header_and_has_no_ids() {
        let event = |actor| {
            AuditEvent::builder("pat.revoked")
                .actor(actor)
                .details(&PatRevoked { reason: "admin".into() })
        };
        assert!(event(Actor::platform_admin()).build().is_err());
        let header = PlatformActor {
            home_tenant: Uuid::now_v7(),
            user: Uuid::now_v7(),
        };
        let built = event(Actor::platform_admin()).platform_actor(header).build().unwrap();
        let rendered = built.render(Some(Uuid::now_v7()), "kn-core").unwrap();
        let body = String::from_utf8(rendered.body.to_vec()).unwrap();
        assert!(
            !body.contains(&header.user.to_string()),
            "the tenant row holds no foreign id"
        );
        assert!(
            event(Actor::user(Uuid::now_v7()))
                .platform_actor(header)
                .build()
                .is_err()
        );
    }

    #[test]
    fn a_service_api_token_is_no_login() {
        let details = SignInSucceeded {
            idp_acr_matched: None,
            method: "api-activity".into(),
            auth_method: None,
            provider: None,
            provisioned: None,
            purpose: None,
            client_id: None,
            headless: None,
            forced_change: false,
            second_factor: None,
            recovery_codes_left: None,
        };
        // The catalog's enum refuses this at the writer; the builder has no catalog schema.
        let event = AuditEvent::builder("sign-in.succeeded")
            .actor(Actor::user(Uuid::now_v7()))
            .details(&details)
            .build()
            .unwrap();
        assert_eq!(event.entry().name, "sign-in.succeeded");
    }

    #[test]
    fn received_events_are_checked_against_subject_header_and_producer() {
        let tenant = Uuid::now_v7();
        let user = Uuid::now_v7();
        let event = AuditEvent::builder("pat.revoked")
            .actor(Actor::user(user))
            .user(Some(user))
            .details(&PatRevoked { reason: "self".into() })
            .build()
            .unwrap();
        let rendered = event.render(Some(tenant), "kn-core").unwrap();
        let envelope: AuditEnvelope = serde_json::from_slice(&rendered.body).unwrap();
        let subject = rendered.subject.as_str().to_owned();
        let ok = |subject: &str, header: Option<String>, producer: Option<&str>, version: Option<&str>| {
            check_received(&envelope, subject, header.as_deref(), producer, version, None)
        };
        assert!(
            ok(
                &subject,
                Some(tenant.to_string()),
                Some("kn-core"),
                Some(SCHEMA_VERSION)
            )
            .is_ok()
        );
        assert!(
            ok(
                &subject,
                Some(tenant.to_string()),
                Some("kn-edge"),
                Some(SCHEMA_VERSION)
            )
            .is_err()
        );
        assert!(ok(&subject, Some(tenant.to_string()), None, Some(SCHEMA_VERSION)).is_err());
        assert!(ok(&subject, Some(tenant.to_string()), Some("kn-core"), None).is_err());
        assert!(
            ok(
                &subject,
                Some(Uuid::now_v7().to_string()),
                Some("kn-core"),
                Some(SCHEMA_VERSION)
            )
            .is_err()
        );
        let other = format!("kn.audit.{}.pat.revoked", Uuid::now_v7());
        assert!(ok(&other, Some(tenant.to_string()), Some("kn-core"), Some(SCHEMA_VERSION)).is_err());
        let other = format!("kn.audit.{tenant}.pat.created");
        assert!(ok(&other, Some(tenant.to_string()), Some("kn-core"), Some(SCHEMA_VERSION)).is_err());
    }
}
