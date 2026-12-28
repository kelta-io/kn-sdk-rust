//! Integration tests on a `sqlx::test` database with the outbox tables.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use futures::FutureExt as _;
use futures::future::BoxFuture;
use kn_db::{SchemaName, TenantScope, TenantTx};
use kn_outbox::testing::TestOutbox;
use kn_outbox::{AckFuture, OutgoingMessage, PublishAck, PublishFailure, Publisher, Relay, RelaySettings};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use uuid::Uuid;

use crate::details::{AccessDenied, Coalescing, PatRevoked, SessionEnded, TenantCreated, UserProfileChanged};
use crate::pending::{PassSource, PendingPass};
use crate::receipts::{Lookup, LookupItem, LookupRequest, ReceiptState};
use crate::testing::{PLATFORM_PENDING_SQL, pending_sql};
use crate::{
    Actor, AuditError, AuditEvent, AuditQueue, CapacitySettings, CapacityView, Client, Intake, Lane, Levels, Metrics,
    PendingStore, PlatformActor, Result, StorageState, Target, digest, enqueue, enqueue_decided, enqueue_for,
    enqueue_intake, enqueue_platform, subject_of,
};

struct Fixture {
    t: TestOutbox,
    queue: AuditQueue,
    scope: TenantScope,
}

async fn fixture(pool: PgPoolOptions, connect: PgConnectOptions, settings: CapacitySettings) -> Fixture {
    let t = TestOutbox::provision(pool, connect).await;
    t.tdb.run_as_platform(&pending_sql("")).await;
    t.tdb.run_as_platform(PLATFORM_PENDING_SQL).await;
    let schema = SchemaName::parse("audit_queue").unwrap();
    let outbox = t.module_outbox(&schema).await;
    let view = CapacityView::new(settings, Metrics::new(&opentelemetry::global::meter("test")));
    let queue = AuditQueue::new(outbox, PendingStore::core(), "kn-core", Arc::new(view));
    let scope = t.tenant("acme").await;
    Fixture { t, queue, scope }
}

fn pat_revoked(actor: Actor, user: Uuid) -> AuditEvent {
    AuditEvent::builder("pat.revoked")
        .actor(actor)
        .user(Some(user))
        .target(Some(Target::new("pat", Uuid::now_v7().to_string(), None)))
        .details(&PatRevoked { reason: "self".into() })
        .build()
        .unwrap()
}

fn profile(actor: Actor, user: Uuid) -> AuditEvent {
    AuditEvent::builder("user.profile-changed")
        .actor(actor)
        .user(Some(user))
        .details(&UserProfileChanged {
            from: None,
            to: Some("a".into()),
        })
        .build()
        .unwrap()
}

fn session_ended(user: Uuid) -> AuditEvent {
    AuditEvent::builder("session.ended")
        .actor(Actor::user(user))
        .user(Some(user))
        .details(&SessionEnded {
            sessions: 1,
            grants_revoked: 1,
        })
        .build()
        .unwrap()
}

fn denied(user: Uuid) -> AuditEvent {
    let window = Uuid::now_v7();
    AuditEvent::builder("access.denied")
        .actor(Actor::user(user))
        .user(Some(user))
        .target(Some(Target::new("route", "records.read", None)))
        .details(&AccessDenied {
            method: "GET".into(),
            permission: None,
            auth_method: "bearer".into(),
            coalescing: Coalescing::first(window, "2026-11-02T12:05:00.000000Z".into(), false),
            repeats: None,
        })
        .build()
        .unwrap()
}

async fn pending_count(f: &Fixture) -> i64 {
    let mut tx =
        f.t.db
            .begin_tenant(&f.scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_pending")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    count
}

async fn commit(f: &Fixture, tx: TenantTx<'_>, pending: Vec<kn_outbox::PendingReceipt>) {
    f.queue.outbox().commit(tx, pending).await.unwrap();
}

#[sqlx::test(migrations = false)]
async fn enqueue_writes_envelope_subject_and_key(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect, CapacitySettings::default()).await;
    let tenant = f.scope.id().as_uuid();
    let user = Uuid::now_v7();
    let event = pat_revoked(Actor::user(user), user);
    let id = event.id();
    let mut tx =
        f.t.db
            .begin_tenant(&f.scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let receipt = enqueue(&f.queue, &mut tx, event).await.unwrap();
    assert_eq!(receipt.id(), id);
    commit(&f, tx, vec![receipt]).await;

    let mut tx =
        f.t.db
            .begin_tenant(&f.scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let (lane, producer, version, stored, payload, charged): (String, String, String, Vec<u8>, Vec<u8>, i64) =
        sqlx::query_as(
            "SELECT lane, producer, schema_version, digest, payload, charged_bytes FROM audit_pending WHERE event_id = $1",
        )
        .bind(id)
        .fetch_one(tx.conn())
        .await
        .unwrap();
    let (subject, headers, queued): (String, serde_json::Value, Vec<u8>) =
        sqlx::query_as("SELECT kind, headers, payload FROM audit_queue.outbox WHERE id = $1")
            .bind(id)
            .fetch_one(tx.conn())
            .await
            .unwrap();
    tx.rollback().await.unwrap();

    assert_eq!(
        lane, "ordinary",
        "an event whose actor is its own user draws on ordinary"
    );
    assert_eq!(producer, "kn-core");
    assert_eq!(version, "audit-event.v1");
    assert_eq!(charged, 1024);
    assert_eq!(payload, queued, "the pending record holds the queue's bytes");
    assert_eq!(subject, format!("kn.audit.{tenant}.pat.revoked"));
    assert_eq!(headers["Kelta-Audit-Producer"], "kn-core");
    assert_eq!(headers["Kelta-Audit-Schema-Version"], "audit-event.v1");
    assert_eq!(stored, digest("kn-core", "audit-event.v1", None, &payload).as_bytes());
    let body: serde_json::Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(body["eventId"], id.to_string());
    assert_eq!(body["tenantId"], tenant.to_string());
    assert_eq!(body["userId"], user.to_string());
    assert_eq!(body["payload"]["details"]["reason"], "self");
    let at = body["timestamp"].as_str().unwrap();
    assert_eq!(at.len(), "2026-11-02T12:00:01.000000Z".len(), "{at}");
    let ordinary: i64 = {
        let mut tx = f.t.db.begin_platform("test").await.unwrap();
        let rows = sqlx::query_scalar("SELECT count(*) FROM public.outbox")
            .fetch_one(tx.conn())
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        rows
    };
    assert_eq!(ordinary, 0, "an audit row never reaches the ordinary outbox");
}

#[sqlx::test(migrations = false)]
async fn rollback_leaves_no_pending_record(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect, CapacitySettings::default()).await;
    let user = Uuid::now_v7();
    let mut tx =
        f.t.db
            .begin_tenant(&f.scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let _ = enqueue(&f.queue, &mut tx, pat_revoked(Actor::user(user), user))
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(pending_count(&f).await, 0);
}

#[sqlx::test(migrations = false)]
async fn containment_and_ordinary_split_on_the_actor(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect, CapacitySettings::default()).await;
    let tenant = f.scope.id().as_uuid();
    let (admin, member) = (Uuid::now_v7(), Uuid::now_v7());
    f.queue.capacity().record_levels(
        tenant,
        Levels {
            ordinary: u64::MAX,
            ..Levels::default()
        },
        CapacitySettings::default(),
    );
    let mut tx =
        f.t.db
            .begin_tenant(&f.scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let own = enqueue(&f.queue, &mut tx, pat_revoked(Actor::user(member), member)).await;
    assert!(matches!(own, Err(AuditError::LaneClosed(Lane::Ordinary))), "{own:?}");
    let receipt = enqueue(&f.queue, &mut tx, pat_revoked(Actor::user(admin), member))
        .await
        .unwrap();
    commit(&f, tx, vec![receipt]).await;
    assert_eq!(pending_count(&f).await, 1);

    f.queue.capacity().record_levels(
        tenant,
        Levels {
            containment: u64::MAX,
            ..Levels::default()
        },
        CapacitySettings::default(),
    );
    let mut tx =
        f.t.db
            .begin_tenant(&f.scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let closed = enqueue(&f.queue, &mut tx, pat_revoked(Actor::user(admin), member)).await;
    assert!(
        matches!(closed, Err(AuditError::LaneClosed(Lane::Containment))),
        "{closed:?}"
    );
    tx.rollback().await.unwrap();
}

#[sqlx::test(migrations = false)]
async fn self_acted_events_count_and_others_do_not(pool: PgPoolOptions, connect: PgConnectOptions) {
    let settings = CapacitySettings {
        member_per_minute: 2,
        ..CapacitySettings::default()
    };
    let f = fixture(pool, connect, settings).await;
    f.queue
        .capacity()
        .record_levels(f.scope.id().as_uuid(), Levels::default(), settings);
    let (admin, member) = (Uuid::now_v7(), Uuid::now_v7());
    let mut tx =
        f.t.db
            .begin_tenant(&f.scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    for _ in 0..2 {
        let _ = enqueue(&f.queue, &mut tx, profile(Actor::user(member), member))
            .await
            .unwrap();
    }
    let over = enqueue(&f.queue, &mut tx, profile(Actor::user(member), member)).await;
    assert!(matches!(over, Err(AuditError::MemberLimited { .. })), "{over:?}");
    for _ in 0..5 {
        let _ = enqueue(&f.queue, &mut tx, profile(Actor::user(admin), member))
            .await
            .unwrap();
        let _ = enqueue(&f.queue, &mut tx, profile(Actor::system(), member))
            .await
            .unwrap();
    }
    tx.rollback().await.unwrap();
}

#[sqlx::test(migrations = false)]
async fn session_ended_never_counts(pool: PgPoolOptions, connect: PgConnectOptions) {
    let settings = CapacitySettings {
        member_per_minute: 1,
        ..CapacitySettings::default()
    };
    let f = fixture(pool, connect, settings).await;
    f.queue
        .capacity()
        .record_levels(f.scope.id().as_uuid(), Levels::default(), settings);
    let member = Uuid::now_v7();
    let mut tx =
        f.t.db
            .begin_tenant(&f.scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    for _ in 0..4 {
        let _ = enqueue(&f.queue, &mut tx, session_ended(member)).await.unwrap();
    }
    tx.rollback().await.unwrap();
}

#[sqlx::test(migrations = false)]
async fn decided_enqueue_skips_a_closed_lane_and_the_member_count(pool: PgPoolOptions, connect: PgConnectOptions) {
    let settings = CapacitySettings {
        member_per_minute: 1,
        ..CapacitySettings::default()
    };
    let f = fixture(pool, connect, settings).await;
    let tenant = f.scope.id();
    let member = Uuid::now_v7();
    let decided = f.queue.decide_attempt(tenant).unwrap();
    f.queue.capacity().record_levels(
        tenant.as_uuid(),
        Levels {
            ordinary: u64::MAX,
            ..Levels::default()
        },
        settings,
    );
    assert!(f.queue.decide_attempt(tenant).is_err());
    let mut tx =
        f.t.db
            .begin_tenant(&f.scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let event = profile(Actor::user(member), member);
    let receipt = enqueue_decided(&f.queue, &mut tx, event, decided).await.unwrap();
    commit(&f, tx, vec![receipt]).await;
    assert_eq!(pending_count(&f).await, 1);
}

#[sqlx::test(migrations = false)]
async fn a_platform_transaction_writes_a_tenant_event(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect, CapacitySettings::default()).await;
    let user = Uuid::now_v7();
    let mut tx = f.t.db.begin_platform("test").await.unwrap();
    let receipt = enqueue_for(&f.queue, &mut tx, f.scope.id(), profile(Actor::system(), user))
        .await
        .unwrap();
    f.queue.outbox().commit_platform(tx, vec![receipt]).await.unwrap();
    assert_eq!(pending_count(&f).await, 1);
}

/// The payload's actor of the pending record `id`.
async fn pending_actor(f: &Fixture, id: Uuid) -> serde_json::Value {
    let mut tx =
        f.t.db
            .begin_tenant(&f.scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let payload: Vec<u8> = sqlx::query_scalar("SELECT payload FROM audit_pending WHERE event_id = $1")
        .bind(id)
        .fetch_one(tx.conn())
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    let body: serde_json::Value = serde_json::from_slice(&payload).unwrap();
    body["payload"]["actor"].clone()
}

/// Kn-dev spec p9/06 R56: a user actor names the transaction's node and assignment; every other
/// actor, and platform work for a tenant, names the root with no assignment; a producer's own
/// placement is kept. The writer's check refuses an assignment beside a non-user actor.
#[sqlx::test(migrations = false)]
async fn actor_carries_the_node(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect, CapacitySettings::default()).await;
    let tenant = f.scope.id().as_uuid();
    let (user, node, assignment, elsewhere) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());

    let by_user = pat_revoked(Actor::user(user), user);
    let by_system = profile(Actor::system(), user);
    let placed = pat_revoked(Actor::user(user).at(elsewhere, None), user);
    let ids = [by_user.id(), by_system.id(), placed.id()];
    let mut tx =
        f.t.db
            .begin_tenant(&f.scope, kn_db::NodeBinding::assigned(node, assignment))
            .await
            .unwrap();
    let mut pending = Vec::new();
    for event in [by_user, by_system, placed] {
        pending.push(enqueue(&f.queue, &mut tx, event).await.unwrap());
    }
    commit(&f, tx, pending).await;

    let actor = pending_actor(&f, ids[0]).await;
    assert_eq!(actor["orgNode"], node.to_string(), "a user acts at the binding's node");
    assert_eq!(
        actor["orgAssignment"],
        assignment.to_string(),
        "through the binding's assignment"
    );
    let actor = pending_actor(&f, ids[1]).await;
    assert_eq!(actor["orgNode"], tenant.to_string(), "system work acts at the root");
    assert!(actor.get("orgAssignment").is_none(), "{actor}");
    let actor = pending_actor(&f, ids[2]).await;
    assert_eq!(
        actor["orgNode"],
        elsewhere.to_string(),
        "a producer's own placement is kept"
    );
    assert!(actor.get("orgAssignment").is_none(), "{actor}");

    // Platform work for a tenant: the root, whoever the actor is.
    let event = profile(Actor::user(user), user);
    let id = event.id();
    let mut tx = f.t.db.begin_platform("test").await.unwrap();
    let receipt = enqueue_for(&f.queue, &mut tx, f.scope.id(), event).await.unwrap();
    f.queue.outbox().commit_platform(tx, vec![receipt]).await.unwrap();
    let actor = pending_actor(&f, id).await;
    assert_eq!(actor["orgNode"], tenant.to_string());
    assert!(actor.get("orgAssignment").is_none(), "{actor}");

    // A root binding without an assignment: the root and none.
    let event = pat_revoked(Actor::user(user), user);
    let id = event.id();
    let mut tx =
        f.t.db
            .begin_tenant(&f.scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let receipt = enqueue(&f.queue, &mut tx, event).await.unwrap();
    commit(&f, tx, vec![receipt]).await;
    let actor = pending_actor(&f, id).await;
    assert_eq!(actor["orgNode"], tenant.to_string());
    assert!(actor.get("orgAssignment").is_none(), "{actor}");

    // The writer's check: an assignment only beside a user at a node.
    let mut envelope: crate::AuditEnvelope = serde_json::from_value(serde_json::json!({
        "eventId": Uuid::now_v7(), "eventType": "user.profile-changed", "tenantId": tenant,
        "orgNodeId": tenant,
        "correlationId": null, "userId": null, "timestamp": "2026-12-13T12:00:00.000000Z",
        "payload": {"actor": {"type": "system", "kind": "system", "userId": null, "tenantId": null, "login": null,
            "orgNode": tenant, "orgAssignment": assignment},
            "user": user, "target": null, "client": null, "details": {"from": null, "to": "a"}}
    }))
    .unwrap();
    let subject = format!("kn.audit.{tenant}.user.profile-changed");
    let check = |envelope: &crate::AuditEnvelope| {
        crate::check_received(
            envelope,
            &subject,
            Some(&tenant.to_string()),
            Some("kn-core"),
            Some("audit-event.v1"),
            None,
        )
        .map(|_| ())
    };
    assert_eq!(
        check(&envelope),
        Err("only a user actor at a node has an org assignment")
    );
    envelope.payload.actor.org_assignment = None;
    assert_eq!(check(&envelope), Ok(()));
}

#[sqlx::test(migrations = false)]
async fn intake_takes_the_item_id_stamps_the_edge_and_drops_alone(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect, CapacitySettings::default()).await;
    let user = Uuid::now_v7();
    let id = Uuid::now_v7();
    let mut tx =
        f.t.db
            .begin_tenant(&f.scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let Intake::Accepted(receipt) = enqueue_intake(&f.queue, &mut tx, id, denied(user)).await.unwrap() else {
        panic!("dropped");
    };
    assert_eq!(receipt.id(), id);
    let producer: String = sqlx::query_scalar("SELECT producer FROM audit_pending WHERE event_id = $1")
        .bind(id)
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(producer, "kn-edge");
    commit(&f, tx, vec![receipt]).await;

    f.queue.capacity().record_storage(
        f.scope.id().as_uuid(),
        StorageState {
            intake_closed: true,
            ..StorageState::default()
        },
    );
    let mut tx =
        f.t.db
            .begin_tenant(&f.scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let dropped = enqueue_intake(&f.queue, &mut tx, Uuid::now_v7(), denied(user))
        .await
        .unwrap();
    assert!(matches!(dropped, Intake::Dropped));
    tx.rollback().await.unwrap();
    assert_eq!(pending_count(&f).await, 1);
}

#[sqlx::test(migrations = false)]
async fn a_closed_event_charges_its_repeats(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect, CapacitySettings::default()).await;
    let member = Uuid::now_v7();
    let event = AuditEvent::builder("user.profile-changed")
        .actor(Actor::user(member))
        .user(Some(member))
        .details(&UserProfileChanged { from: None, to: None })
        .observations(6)
        .build()
        .unwrap();
    let mut tx =
        f.t.db
            .begin_tenant(&f.scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let decided = f.queue.decide_window_close();
    let receipt = enqueue_decided(&f.queue, &mut tx, event, decided).await.unwrap();
    let charged: i64 = sqlx::query_scalar("SELECT charged_bytes FROM audit_pending")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(charged, 6 * 1024);
    commit(&f, tx, vec![receipt]).await;
}

#[sqlx::test(migrations = false)]
async fn a_platform_admin_keeps_the_header_and_its_digest(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect, CapacitySettings::default()).await;
    let actor = PlatformActor {
        home_tenant: Uuid::now_v7(),
        user: Uuid::now_v7(),
    };
    let event = AuditEvent::builder("pat.revoked")
        .actor(Actor::platform_admin())
        .platform_actor(actor)
        .user(Some(Uuid::now_v7()))
        .client(Some(Client::new(None, Some("agent"))))
        .details(&PatRevoked { reason: "admin".into() })
        .build()
        .unwrap();
    let mut tx =
        f.t.db
            .begin_tenant(&f.scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let receipt = enqueue(&f.queue, &mut tx, event).await.unwrap();
    let (lane, stored, payload, header): (String, Vec<u8>, Vec<u8>, String) =
        sqlx::query_as("SELECT lane, digest, payload, platform_actor FROM audit_pending")
            .fetch_one(tx.conn())
            .await
            .unwrap();
    assert_eq!(lane, "containment");
    assert_eq!(header, actor.header());
    assert_eq!(
        stored,
        digest("kn-core", "audit-event.v1", Some(&header), &payload).as_bytes()
    );
    commit(&f, tx, vec![receipt]).await;
}

#[sqlx::test(migrations = false)]
async fn platform_events_write_the_platform_tables(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect, CapacitySettings::default()).await;
    let event = AuditEvent::builder("tenant.created")
        .actor(Actor::operator())
        .target(Some(Target::new("tenant", Uuid::now_v7().to_string(), None)))
        .details(&TenantCreated { parent_tenant_id: None })
        .build_platform()
        .unwrap();
    let mut tx = f.t.db.begin_platform("test").await.unwrap();
    let receipt = enqueue_platform(&f.queue, &mut tx, event).await.unwrap();
    let subject: String = sqlx::query_scalar("SELECT kind FROM audit_queue.platform_outbox")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(subject, subject_of(None, "tenant.created").unwrap().as_str());
    let pending: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_audit_pending")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(pending, 1);
    f.queue.outbox().commit_platform(tx, vec![receipt]).await.unwrap();
}

/// A publisher that takes everything, or nothing.
#[derive(Default)]
struct Sink {
    sent: Mutex<Vec<OutgoingMessage>>,
}

impl Publisher for Sink {
    fn send(&self, msg: OutgoingMessage) -> BoxFuture<'_, std::result::Result<AckFuture, PublishFailure>> {
        self.sent.lock().unwrap().push(msg);
        let ack: AckFuture = futures::future::ready(Ok(PublishAck { duplicate: false })).boxed();
        futures::future::ready(Ok(ack)).boxed()
    }
}

/// A source with scripted answers.
struct Scripted {
    scope: TenantScope,
    settings: CapacitySettings,
    answer: Mutex<HashMap<Uuid, ReceiptState>>,
    storage: Mutex<StorageState>,
    fail: Mutex<bool>,
    asked: Mutex<Vec<LookupRequest>>,
    repeats: u64,
    platform: bool,
}

impl Scripted {
    fn new(scope: TenantScope, settings: CapacitySettings) -> Self {
        Self {
            scope,
            settings,
            answer: Mutex::default(),
            storage: Mutex::default(),
            fail: Mutex::new(false),
            asked: Mutex::default(),
            repeats: 0,
            platform: false,
        }
    }

    fn lookup_now(&self, ids: Vec<Uuid>) -> Result<Lookup> {
        if *self.fail.lock().unwrap() {
            return Err(AuditError::Source("test: no answer".into()));
        }
        let answer = self.answer.lock().unwrap();
        Ok(Lookup {
            states: ids
                .into_iter()
                .map(|id| (id, answer.get(&id).copied().unwrap_or(ReceiptState::Missing)))
                .collect(),
            storage: *self.storage.lock().unwrap(),
        })
    }
}

impl PassSource for Scripted {
    fn tenants(&self) -> BoxFuture<'_, Result<Vec<TenantScope>>> {
        let scope = self.scope.clone();
        async move { Ok(vec![scope]) }.boxed()
    }

    fn settings<'a>(&'a self, _tenant: &'a TenantScope) -> BoxFuture<'a, Result<CapacitySettings>> {
        let settings = self.settings;
        async move { Ok(settings) }.boxed()
    }

    fn lookup<'a>(&'a self, _tenant: &'a TenantScope, request: LookupRequest) -> BoxFuture<'a, Result<Lookup>> {
        async move {
            let ids = request.items.iter().map(|item| item.event_id).collect();
            self.asked.lock().unwrap().push(request);
            self.lookup_now(ids)
        }
        .boxed()
    }

    fn extra_ordinary<'a, 'tx>(
        &'a self,
        _tx: &'a mut TenantTx<'tx>,
        settings: CapacitySettings,
    ) -> BoxFuture<'a, Result<u64>>
    where
        'tx: 'a,
    {
        let repeats = self.repeats;
        async move { Ok(repeats * settings.charge_bytes) }.boxed()
    }

    fn has_platform_records(&self) -> bool {
        self.platform
    }

    fn platform_lookup(&self, items: Vec<LookupItem>) -> BoxFuture<'_, Result<Lookup>> {
        async move { self.lookup_now(items.iter().map(|item| item.event_id).collect()) }.boxed()
    }
}

struct Pass {
    pass: PendingPass<Scripted>,
    source: Arc<Scripted>,
    swept: Option<tokio::time::Instant>,
}

fn pass(f: &Fixture, settings: CapacitySettings, configure: impl FnOnce(&mut Scripted)) -> Pass {
    let mut source = Scripted::new(f.scope.clone(), settings);
    configure(&mut source);
    let source = Arc::new(source);
    let relay = Relay::new(
        &f.t.db,
        f.queue.outbox().clone(),
        Arc::new(Sink::default()),
        RelaySettings::default(),
    );
    Pass {
        pass: PendingPass::new(f.t.db.clone(), f.queue.clone(), relay, source.clone()),
        source,
        swept: None,
    }
}

impl Pass {
    async fn once(&mut self) {
        self.pass.once(&mut self.swept).await.unwrap();
    }
}

async fn enqueued(f: &Fixture) -> Uuid {
    let user = Uuid::now_v7();
    let event = pat_revoked(Actor::user(user), user);
    let id = event.id();
    let mut tx =
        f.t.db
            .begin_tenant(&f.scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let receipt = enqueue(&f.queue, &mut tx, event).await.unwrap();
    commit(f, tx, vec![receipt]).await;
    id
}

async fn queue_rows(f: &Fixture, id: Uuid) -> i64 {
    let mut tx =
        f.t.db
            .begin_tenant(&f.scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let rows = sqlx::query_scalar("SELECT count(*) FROM audit_queue.outbox WHERE id = $1")
        .bind(id)
        .fetch_one(tx.conn())
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    rows
}

async fn make_due(f: &Fixture) {
    let mut tx =
        f.t.db
            .begin_tenant(&f.scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    sqlx::query("UPDATE audit_pending SET next_attempt_at = now() - interval '1 second'")
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

#[sqlx::test(migrations = false)]
async fn only_a_stored_answer_deletes_a_record(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect, CapacitySettings::default()).await;
    let settings = CapacitySettings::default();
    let id = enqueued(&f).await;
    let mut p = pass(&f, settings, |_| {});
    p.once().await;
    assert_eq!(pending_count(&f).await, 1, "MISSING keeps the record");
    p.source.answer.lock().unwrap().insert(id, ReceiptState::Stored);
    f.queue.capacity().touch(f.scope.id().as_uuid());
    p.once().await;
    assert_eq!(pending_count(&f).await, 0);
}

#[sqlx::test(migrations = false)]
async fn a_failed_lookup_keeps_the_record(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect, CapacitySettings::default()).await;
    enqueued(&f).await;
    let mut p = pass(&f, CapacitySettings::default(), |_| {});
    *p.source.fail.lock().unwrap() = true;
    p.once().await;
    assert_eq!(pending_count(&f).await, 1);
}

#[sqlx::test(migrations = false)]
async fn a_due_record_republishes_once_with_the_same_id_and_bytes(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect, CapacitySettings::default()).await;
    let id = enqueued(&f).await;
    // The first attempt's row was relayed.
    let mut tx = f.t.db.begin_platform("test").await.unwrap();
    sqlx::query("DELETE FROM audit_queue.outbox")
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let mut p = pass(&f, CapacitySettings::default(), |_| {});
    p.once().await;
    assert_eq!(queue_rows(&f, id).await, 0, "not due yet");

    make_due(&f).await;
    f.queue.capacity().touch(f.scope.id().as_uuid());
    p.once().await;
    assert_eq!(queue_rows(&f, id).await, 1);
    f.queue.capacity().touch(f.scope.id().as_uuid());
    p.once().await;
    assert_eq!(
        queue_rows(&f, id).await,
        1,
        "the pass moved next_attempt_at in the same transaction"
    );

    let mut tx =
        f.t.db
            .begin_tenant(&f.scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let (queued, headers): (Vec<u8>, serde_json::Value) =
        sqlx::query_as("SELECT payload, headers FROM audit_queue.outbox WHERE id = $1")
            .bind(id)
            .fetch_one(tx.conn())
            .await
            .unwrap();
    let (payload, stored): (Vec<u8>, Vec<u8>) = sqlx::query_as("SELECT payload, digest FROM audit_pending")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(queued, payload);
    assert_eq!(headers["Kelta-Audit-Producer"], "kn-core");
    assert_eq!(stored, digest("kn-core", "audit-event.v1", None, &queued).as_bytes());
}

#[sqlx::test(migrations = false)]
async fn a_stalled_queue_head_stops_republication(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect, CapacitySettings::default()).await;
    let id = enqueued(&f).await;
    let mut tx = f.t.db.begin_platform("test").await.unwrap();
    sqlx::query("UPDATE audit_queue.outbox SET created_at = now() - interval '1 hour'")
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    make_due(&f).await;
    let mut p = pass(&f, CapacitySettings::default(), |_| {});
    p.once().await;
    assert_eq!(queue_rows(&f, id).await, 1, "the stalled head stays the only copy");
}

#[sqlx::test(migrations = false)]
async fn a_closed_lane_with_nothing_pending_still_asks_and_reopens(pool: PgPoolOptions, connect: PgConnectOptions) {
    let settings = CapacitySettings::default();
    let f = fixture(pool, connect, settings).await;
    let tenant = f.scope.id().as_uuid();
    f.queue.capacity().record_storage(
        tenant,
        StorageState {
            at_watermark: true,
            ..StorageState::default()
        },
    );
    assert!(!f.queue.capacity().is_open(tenant, Lane::Ordinary));
    let mut p = pass(&f, settings, |_| {});
    p.once().await;
    let asked = p.source.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 1);
    assert!(asked[0].items.is_empty(), "an empty lookup carries the storage states");
    assert!(f.queue.capacity().is_open(tenant, Lane::Ordinary));
}

#[sqlx::test(migrations = false)]
async fn lanes_sum_records_and_open_repeats(pool: PgPoolOptions, connect: PgConnectOptions) {
    let settings = CapacitySettings {
        ordinary_bytes: 1 << 20,
        ..CapacitySettings::default()
    };
    let f = fixture(pool, connect, settings).await;
    enqueued(&f).await;
    let tenant = f.scope.id().as_uuid();
    let mut p = pass(&f, settings, |source| source.repeats = 1 << 20);
    p.once().await;
    assert!(
        !f.queue.capacity().is_open(tenant, Lane::Ordinary),
        "open windows' repeats count"
    );
    assert!(f.queue.capacity().is_open(tenant, Lane::Containment));
}

#[sqlx::test(migrations = false)]
async fn platform_records_pass_under_the_labelled_transaction(pool: PgPoolOptions, connect: PgConnectOptions) {
    let settings = CapacitySettings::default();
    let f = fixture(pool, connect, settings).await;
    let event = AuditEvent::builder("tenant.created")
        .actor(Actor::operator())
        .details(&TenantCreated { parent_tenant_id: None })
        .id(Uuid::now_v7())
        .build_platform()
        .unwrap();
    let id = event.0.id();
    let mut tx = f.t.db.begin_platform("test").await.unwrap();
    let receipt = enqueue_platform(&f.queue, &mut tx, event).await.unwrap();
    f.queue.outbox().commit_platform(tx, vec![receipt]).await.unwrap();
    let mut p = pass(&f, settings, |source| source.platform = true);
    p.source.answer.lock().unwrap().insert(id, ReceiptState::Stored);
    p.once().await;
    let mut tx = f.t.db.begin_platform("test").await.unwrap();
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_audit_pending")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(rows, 0);
}

/// Rewrites the record `$1` as a version before `actor.kind` wrote it (seen on staging, 2026-12-18):
/// bytes this version does not read as an audit event.
const WITHOUT_ACTOR_KIND: &str = "UPDATE audit_pending SET payload = convert_to(\
    (convert_from(payload, 'UTF8')::jsonb #- '{payload,actor,kind}')::text, 'UTF8') WHERE event_id = $1";
/// [`WITHOUT_ACTOR_KIND`] on the platform table.
const PLATFORM_WITHOUT_ACTOR_KIND: &str = "UPDATE platform_audit_pending SET payload = convert_to(\
    (convert_from(payload, 'UTF8')::jsonb #- '{payload,actor,kind}')::text, 'UTF8') WHERE event_id = $1";

/// One malformed record is kept and moved on, alone: the pass still deletes what is STORED and
/// re-publishes the others.
#[sqlx::test(migrations = false)]
async fn a_malformed_record_blocks_no_other_record(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect, CapacitySettings::default()).await;
    // The malformed record is the oldest, so it leads every batch.
    let malformed = enqueued(&f).await;
    let stored = enqueued(&f).await;
    let missing = enqueued(&f).await;
    let mut tx = f.t.db.begin_platform("test").await.unwrap();
    sqlx::query("DELETE FROM audit_queue.outbox")
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut tx =
        f.t.db
            .begin_tenant(&f.scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let rewritten = sqlx::query(WITHOUT_ACTOR_KIND)
        .bind(malformed)
        .execute(tx.conn())
        .await
        .unwrap();
    assert_eq!(rewritten.rows_affected(), 1);
    tx.commit().await.unwrap();
    make_due(&f).await;

    let mut p = pass(&f, CapacitySettings::default(), |_| {});
    p.source.answer.lock().unwrap().insert(stored, ReceiptState::Stored);
    p.once().await;

    let mut tx =
        f.t.db
            .begin_tenant(&f.scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let kept: Vec<(Uuid, bool)> =
        sqlx::query_as("SELECT event_id, next_attempt_at > now() FROM audit_pending ORDER BY event_id")
            .fetch_all(tx.conn())
            .await
            .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(
        kept,
        [(malformed, true), (missing, true)],
        "STORED is deleted; the malformed record is kept and waits an interval"
    );
    assert_eq!(queue_rows(&f, missing).await, 1);
    assert_eq!(queue_rows(&f, malformed).await, 0);
}

#[sqlx::test(migrations = false)]
async fn a_malformed_platform_record_blocks_no_other_record(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect, CapacitySettings::default()).await;
    let mut ids = Vec::new();
    for _ in 0..3 {
        let event = AuditEvent::builder("tenant.created")
            .actor(Actor::operator())
            .details(&TenantCreated { parent_tenant_id: None })
            .id(Uuid::now_v7())
            .build_platform()
            .unwrap();
        ids.push(event.0.id());
        let mut tx = f.t.db.begin_platform("test").await.unwrap();
        let receipt = enqueue_platform(&f.queue, &mut tx, event).await.unwrap();
        f.queue.outbox().commit_platform(tx, vec![receipt]).await.unwrap();
    }
    let [malformed, stored, missing] = ids[..] else {
        panic!("three records")
    };
    let mut tx = f.t.db.begin_platform("test").await.unwrap();
    sqlx::query("DELETE FROM audit_queue.platform_outbox")
        .execute(tx.conn())
        .await
        .unwrap();
    let rewritten = sqlx::query(PLATFORM_WITHOUT_ACTOR_KIND)
        .bind(malformed)
        .execute(tx.conn())
        .await
        .unwrap();
    assert_eq!(rewritten.rows_affected(), 1);
    sqlx::query("UPDATE platform_audit_pending SET next_attempt_at = now() - interval '1 second'")
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let mut p = pass(&f, CapacitySettings::default(), |source| source.platform = true);
    p.source.answer.lock().unwrap().insert(stored, ReceiptState::Stored);
    p.once().await;

    let mut tx = f.t.db.begin_platform("test").await.unwrap();
    let kept: Vec<(Uuid, bool)> =
        sqlx::query_as("SELECT event_id, next_attempt_at > now() FROM platform_audit_pending ORDER BY event_id")
            .fetch_all(tx.conn())
            .await
            .unwrap();
    let queued: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM audit_queue.platform_outbox")
        .fetch_all(tx.conn())
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(kept, [(malformed, true), (missing, true)]);
    assert_eq!(queued, [missing]);
}

#[sqlx::test(migrations = false)]
async fn pending_rows_stay_in_their_tenant(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect, CapacitySettings::default()).await;
    enqueued(&f).await;
    let other = f.t.tenant("other").await;
    let mut tx =
        f.t.db
            .begin_tenant(&other, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_pending")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(rows, 0);
}

/// Kn-dev spec p9/03 R38: every `NodeBinding::root` label in kn-audit's non-test sources is
/// listed with its reason, none is stale, and no source binds a node. Test code's label is
/// `test`.
#[test]
fn root_bindings() {
    const ROOT_BINDINGS: &[(&str, &str)] = &[(
        "kn-audit:pending",
        "the pending pass: one supervised task per source, no verified caller; it sums, deletes and \
         re-publishes the tenant's audit lanes, which no reach narrows (R38)",
    )];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs")
                && !["tests.rs", "testing.rs"].iter().any(|n| path.ends_with(n))
            {
                let text = std::fs::read_to_string(&path).unwrap();
                let code = text.split("#[cfg(test)]").next().unwrap_or_default().to_owned();
                files.push((path.strip_prefix(&root).unwrap().display().to_string(), code));
            }
        }
    }
    assert!(files.len() > 5, "the scan found kn-audit's sources");
    let needle = ["NodeBinding::", "root(\""].concat();
    let mut found = std::collections::BTreeSet::new();
    for (_, code) in &files {
        for (at, _) in code.match_indices(needle.as_str()) {
            let rest = &code[at + needle.len()..];
            if let Some(end) = rest.find('"') {
                found.insert(rest[..end].to_owned());
            }
        }
    }
    found.remove("test");
    let listed: std::collections::BTreeMap<&str, &str> = ROOT_BINDINGS.iter().copied().collect();
    let unlisted: Vec<&String> = found.iter().filter(|l| !listed.contains_key(l.as_str())).collect();
    assert!(
        unlisted.is_empty(),
        "list these root bindings with a reason (kn-dev spec p9/03 R38): {unlisted:?}"
    );
    let stale: Vec<&&str> = listed.keys().filter(|l| !found.contains(**l)).collect();
    assert!(
        stale.is_empty(),
        "these listed root bindings no longer exist: {stale:?}"
    );
    // A root binding is only ever a literal label, so the scan sees every one.
    let opaque = ["NodeBinding::", "root("].concat();
    let unlabelled: Vec<&String> = files
        .iter()
        .filter(|(_, code)| code.matches(opaque.as_str()).count() != code.matches(needle.as_str()).count())
        .map(|(path, _)| path)
        .collect();
    assert!(
        unlabelled.is_empty(),
        "a root binding without a literal label: {unlabelled:?}"
    );
    let node = ["NodeBinding::", "node("].concat();
    let binding_nodes: Vec<&String> = files
        .iter()
        .filter(|(_, code)| code.contains(node.as_str()))
        .map(|(path, _)| path)
        .collect();
    assert!(
        binding_nodes.is_empty(),
        "kn-audit binds a node (R38 lists none): {binding_nodes:?}"
    );
}
