//! Integration tests (spec p1/05 §6): each runs on its own `sqlx::test` database with the outbox
//! tables (`kn_outbox::testing::TestOutbox`). The relay publishes to a test double, or to a real
//! NATS server in Docker (`kn_nats::testing::NatsServer`) where the stream's behavior is the
//! point: headers, de-duplication, the payload limit, KV and invalidation subjects, lag.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::FutureExt as _;
use futures::future::BoxFuture;
use kn_db::testing::check_catalog;
use kn_db::{SchemaName, TenantScope};
use kn_nats::config::{ConfigChange, ConfigChanged, ConfigDispatcher, ConfigRegistry, HandlerError};
use kn_nats::streams::{CORE_STREAMS, KN_CONFIG, StreamDecl};
use kn_nats::testing::NatsServer;
use kn_nats::{BroadcastSettings, CacheInvalidated, EventContext, Nats, NatsOptions, Owner, PlatformEvent, Verdict};
use kn_outbox::testing::{
    TestOutbox, catalog_exceptions, catalog_exceptions_in, check_queue_tables, check_queue_tables_in,
    describe_queue_tables,
};
use kn_outbox::{
    AckFuture, EventScope, Headers, OutboxError, OutboxMessage, OutboxReceipt, OutgoingMessage, PartitionKey,
    PublishAck, PublishFailure, Publisher, Queue, QueueSchema, Relay, RelaySettings, Subject, dead,
};
use sqlx::Connection as _;
use sqlx::postgres::{PgConnectOptions, PgConnection, PgPoolOptions};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

/// A publisher double: records every send, can fail chosen subjects, hang or slow acks.
#[derive(Default)]
struct Fake {
    state: Mutex<FakeState>,
}

#[derive(Default)]
struct FakeState {
    sent: Vec<(Instant, OutgoingMessage)>,
    failing: HashSet<String>,
    too_big: HashSet<String>,
    hang_acks: usize,
    slow_acks: Vec<Duration>,
}

impl Publisher for Fake {
    fn send(&self, msg: OutgoingMessage) -> BoxFuture<'_, Result<AckFuture, PublishFailure>> {
        let mut state = self.state.lock().unwrap();
        if state.failing.contains(&msg.subject) {
            return futures::future::ready(Err(PublishFailure::Transient("test: failing subject".into()))).boxed();
        }
        if state.too_big.contains(&msg.subject) {
            return futures::future::ready(Err(PublishFailure::MaxPayloadExceeded("test: too big".into()))).boxed();
        }
        state.sent.push((Instant::now(), msg));
        let ack: AckFuture = if state.hang_acks > 0 {
            state.hang_acks -= 1;
            futures::future::pending().boxed()
        } else if !state.slow_acks.is_empty() {
            let delay = state.slow_acks.remove(0);
            async move {
                tokio::time::sleep(delay).await;
                Ok(PublishAck { duplicate: false })
            }
            .boxed()
        } else {
            futures::future::ready(Ok(PublishAck { duplicate: false })).boxed()
        };
        futures::future::ready(Ok(ack)).boxed()
    }
}

impl Fake {
    fn sent(&self) -> Vec<OutgoingMessage> {
        self.state.lock().unwrap().sent.iter().map(|(_, m)| m.clone()).collect()
    }

    fn count(&self) -> usize {
        self.state.lock().unwrap().sent.len()
    }

    fn sent_ids(&self) -> Vec<Uuid> {
        self.sent().iter().map(|m| m.id).collect()
    }

    fn fail(&self, subject: &str, failing: bool) {
        let mut state = self.state.lock().unwrap();
        if failing {
            state.failing.insert(subject.to_owned());
        } else {
            state.failing.remove(subject);
        }
    }
}

fn fast() -> RelaySettings {
    RelaySettings {
        tasks: 2,
        poll: Duration::from_millis(20),
        ack_timeout: Duration::from_secs(2),
        stats_interval: Duration::from_secs(60),
        ..RelaySettings::default()
    }
}

struct Running {
    cancel: CancellationToken,
    handle: JoinHandle<kn_outbox::Result<()>>,
}

impl Running {
    async fn stop(self) {
        self.cancel.cancel();
        self.handle.await.unwrap().unwrap();
    }
}

fn run(relay: Relay) -> Running {
    let cancel = CancellationToken::new();
    let token = cancel.clone();
    let handle = tokio::spawn(async move { relay.run(token).await });
    Running { cancel, handle }
}

fn relay_with(t: &TestOutbox, publisher: Arc<dyn Publisher>, settings: RelaySettings) -> Relay {
    Relay::new(&t.db, t.outbox.clone(), publisher, settings)
}

async fn until(what: &str, timeout: Duration, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn until_async<F, Fut>(what: &str, timeout: Duration, mut done: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + timeout;
    while !done().await {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn message(subject: &str, key: &str, payload: impl Into<Bytes>) -> OutboxMessage {
    OutboxMessage::new(Subject::new(subject).unwrap(), payload, PartitionKey::new([key]))
}

/// A key whose partition (of 16) is `partition`, distinct per `salt`.
fn key_in(partition: i16, salt: &str) -> String {
    (0..)
        .map(|n| format!("{salt}-{n}"))
        .find(|k| PartitionKey::new([k.as_str()]).partition(16) == partition)
        .unwrap()
}

async fn write(t: &TestOutbox, scope: &TenantScope, msg: OutboxMessage) -> OutboxReceipt {
    let mut tx =
        t.db.begin_tenant(scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let pending = t.outbox.enqueue(&mut tx, msg).await.unwrap();
    t.outbox.commit(tx, vec![pending]).await.unwrap().remove(0)
}

async fn write_platform(t: &TestOutbox, scope: EventScope, msg: OutboxMessage) -> OutboxReceipt {
    let mut tx = t.db.begin_platform("test: platform enqueue").await.unwrap();
    let pending = t.outbox.enqueue_platform(&mut tx, scope, msg).await.unwrap();
    t.outbox.commit_platform(tx, vec![pending]).await.unwrap().remove(0)
}

fn record_subject(scope: &TenantScope, collection: &str) -> String {
    format!("kelta.record.changed.{}.{collection}", scope.id())
}

fn envelope(event_type: &str, tenant: Option<Uuid>, payload: serde_json::Value) -> PlatformEvent<serde_json::Value> {
    PlatformEvent::new(event_type, tenant, &EventContext::default(), payload)
}

/// An envelope message whose `Nats-Msg-Id` is its `eventId`.
fn event_message(subject: &str, key: &str, event: &PlatformEvent<serde_json::Value>) -> OutboxMessage {
    message(subject, key, event.to_bytes().unwrap()).with_id(event.event_id)
}

async fn nats(server: &NatsServer) -> Nats {
    let nats = Nats::connect(&server.config(), "kn-outbox-it", NatsOptions::default()).unwrap();
    nats.wait_connected(Duration::from_secs(10)).await.unwrap();
    kn_nats::streams::provision(&nats, &CORE_STREAMS, StreamDecl::defaults)
        .await
        .unwrap();
    nats
}

async fn stream_count(nats: &Nats, stream: &str) -> u64 {
    let mut stream = nats.jetstream().get_stream(stream).await.unwrap();
    stream.info().await.unwrap().state.messages
}

async fn last_message(nats: &Nats, stream: &str, subject: &str) -> async_nats::jetstream::message::StreamMessage {
    let stream = nats.jetstream().get_stream(stream).await.unwrap();
    stream.get_last_raw_message_by_subject(subject).await.unwrap()
}

fn header(msg: &async_nats::jetstream::message::StreamMessage, name: &str) -> Option<String> {
    msg.headers.get(name).map(|v| v.as_str().to_owned())
}

// ---------------------------------------------------------------------------------------------
// Writing (R2, C25, C26, C27)
// ---------------------------------------------------------------------------------------------

#[sqlx::test(migrations = false)]
async fn rollback_leaves_no_row(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let scope = t.tenant("acme").await;
    let fake = Arc::new(Fake::default());
    let relay = run(relay_with(&t, fake.clone(), fast()));

    let mut tx =
        t.db.begin_tenant(&scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let _pending = t.outbox.enqueue(&mut tx, message("kn.test.a", "k", "x")).await.unwrap();
    tx.rollback().await.unwrap();
    let mut tx = t.db.begin_platform("test: rolled back").await.unwrap();
    let _pending = t
        .outbox
        .enqueue_platform(&mut tx, EventScope::Platform, message("kn.test.b", "k", "y"))
        .await
        .unwrap();
    drop(tx); // dropped without commit: rolled back

    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(t.depth().await, (0, 0));
    assert_eq!(fake.count(), 0, "a rolled-back write is never published");
    relay.stop().await;
}

#[sqlx::test(migrations = false)]
async fn commit_refuses_foreign_pending(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let scope = t.tenant("acme").await;
    let mut first =
        t.db.begin_tenant(&scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let mut second =
        t.db.begin_tenant(&scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let foreign = t
        .outbox
        .enqueue(&mut first, message("kn.test.a", "k", "1"))
        .await
        .unwrap();
    let own = t
        .outbox
        .enqueue(&mut second, message("kn.test.b", "k", "2"))
        .await
        .unwrap();
    let (made_by, committing) = (foreign.tx(), own.tx());
    assert_ne!(made_by, committing);

    let refused = t.outbox.commit(second, vec![own, foreign]).await;
    match refused {
        Err(OutboxError::ForeignReceipt {
            made_by: m,
            committing: c,
        }) => assert_eq!((m, c), (made_by, committing)),
        other => panic!("expected ForeignReceipt, got {other:?}"),
    }
    first.rollback().await.unwrap();
    assert_eq!(
        t.depth().await,
        (0, 0),
        "the refusing commit rolled its transaction back"
    );
}

#[sqlx::test(migrations = false)]
async fn tenant_tx_cannot_enqueue_for_other_tenant(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let acme = t.tenant("acme").await;
    let globex = t.tenant("globex").await;

    // The API takes the tenant from the transaction only.
    let receipt = write(&t, &acme, message("kn.test.a", "k", "x")).await;
    assert_eq!(receipt.tenant(), Some(acme.id()));
    assert_eq!(receipt.queue(), Queue::Tenant);

    // And row-level security refuses a row for another tenant even through raw SQL.
    let mut tx =
        t.db.begin_tenant(&acme, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let refused = sqlx::query(
        "INSERT INTO outbox (partition, id, tenant_id, kind, headers, payload) \
         VALUES (0, $1, $2, 'kn.test.a', '{}'::jsonb, 'x')",
    )
    .bind(Uuid::now_v7())
    .bind(globex.id().as_uuid())
    .execute(tx.conn())
    .await;
    let error = refused.unwrap_err().to_string();
    assert!(error.contains("row-level security"), "{error}");
    tx.rollback().await.unwrap();

    // A tenant sees only its own rows.
    write(&t, &globex, message("kn.test.a", "k", "y")).await;
    let mut tx =
        t.db.begin_tenant(&acme, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM outbox")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(visible, 1);
}

#[sqlx::test(migrations = false)]
async fn platform_enqueue_takes_explicit_scope(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let acme = t.tenant("acme").await;

    let tenant_event = write_platform(&t, EventScope::Tenant(acme.id()), message("kn.test.a", "k", "1")).await;
    assert_eq!(tenant_event.tenant(), Some(acme.id()));
    assert_eq!(tenant_event.queue(), Queue::Tenant);
    let platform_event = write_platform(&t, EventScope::Platform, message("kn.test.b", "k", "2")).await;
    assert_eq!(platform_event.tenant(), None);
    assert_eq!(platform_event.queue(), Queue::Platform);
    assert_eq!(t.depth().await, (1, 1));

    let mut tx = t.db.begin_platform("test: read rows").await.unwrap();
    let tenant_of_row: Uuid = sqlx::query_scalar("SELECT tenant_id FROM outbox")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(tenant_of_row, acme.id().as_uuid());
}

#[sqlx::test(migrations = false)]
async fn tenant_tx_cannot_reach_platform_queue(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let acme = t.tenant("acme").await;
    write_platform(&t, EventScope::Platform, message("kn.test.b", "k", "2")).await;

    let mut tx =
        t.db.begin_tenant(&acme, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let seen: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_outbox")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(seen, 0, "platform rows are invisible to a tenant transaction");
    let refused = sqlx::query(
        "INSERT INTO platform_outbox (partition, id, kind, headers, payload) \
         VALUES (0, $1, 'kn.test.b', '{}'::jsonb, 'x')",
    )
    .bind(Uuid::now_v7())
    .execute(tx.conn())
    .await;
    assert!(refused.is_err(), "a tenant transaction cannot write the platform queue");
    tx.rollback().await.unwrap();
}

#[sqlx::test(migrations = false)]
async fn pinned_role_has_no_outbox_privilege(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let (role, password) = t.tdb.create_login_role("pinned").await;
    let database = t.tdb.database_as(&role, &password);
    let url = database.connect_url();
    let mut conn = PgConnection::connect(url.expose().as_str()).await.unwrap();
    for read in [
        "SELECT count(*) FROM outbox",
        "SELECT count(*) FROM outbox_dead",
        "SELECT count(*) FROM outbox_partition",
        "SELECT count(*) FROM platform_outbox",
        "SELECT count(*) FROM platform_outbox_dead",
    ] {
        let error = sqlx::query(read).execute(&mut conn).await.unwrap_err().to_string();
        assert!(error.contains("permission denied"), "{read}: {error}");
    }
    conn.close().await.unwrap();

    // The reviewed shape grants the queue tables to the app role only.
    let mut tx = t.db.begin_platform("test: shape").await.unwrap();
    let shape = describe_queue_tables(&mut tx).await;
    tx.rollback().await.unwrap();
    let grantees: HashSet<&str> = shape
        .lines()
        .filter_map(|l| l.trim().strip_prefix("grant "))
        .filter_map(|l| l.split(':').next())
        .collect();
    assert_eq!(grantees, HashSet::from(["app"]), "{shape}");
}

// ---------------------------------------------------------------------------------------------
// Schema (C14, C24, C27)
// ---------------------------------------------------------------------------------------------

#[sqlx::test(migrations = false)]
async fn schema_snapshot(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let mut tx = t.db.begin_platform("test: shape").await.unwrap();
    let shape = describe_queue_tables(&mut tx).await;
    insta::assert_snapshot!("queue_tables", shape);
    check_queue_tables(&mut tx).await.unwrap();
    tx.rollback().await.unwrap();
}

#[sqlx::test(migrations = false)]
async fn catalog_accepts_only_declared_queue_tables(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let mut tx = t.db.begin_platform("test: catalog").await.unwrap();
    check_catalog(&mut tx, &["public"], &catalog_exceptions())
        .await
        .unwrap();
    let without = check_catalog(&mut tx, &["public"], &[]).await.unwrap_err().to_string();
    for table in kn_outbox::testing::QUEUE_TABLES {
        assert!(without.contains(table), "{table} needs its exception: {without}");
    }
    tx.rollback().await.unwrap();

    // A queue-shaped table nobody declared is still a violation: the exceptions name tables.
    t.tdb
        .run_as_platform(
            "CREATE TABLE queue_entry (partition smallint NOT NULL, seq bigint NOT NULL, \
                created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (partition, seq)); \
             ALTER TABLE queue_entry ENABLE ROW LEVEL SECURITY; \
             ALTER TABLE ONLY queue_entry FORCE ROW LEVEL SECURITY;",
        )
        .await;
    let mut tx = t.db.begin_platform("test: catalog").await.unwrap();
    let error = check_catalog(&mut tx, &["public"], &catalog_exceptions())
        .await
        .unwrap_err()
        .to_string();
    tx.rollback().await.unwrap();
    assert!(error.contains("queue_entry"), "{error}");
}

// ---------------------------------------------------------------------------------------------
// A module's own outbox (spec p1/09b X3)
// ---------------------------------------------------------------------------------------------

#[sqlx::test(migrations = false)]
async fn queue_tables_in_another_schema(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let scope = t.tenant("acme").await;
    let schema = SchemaName::parse("mod_q").unwrap();
    let module = t.module_outbox(&schema).await;
    assert_eq!(module.schema(), QueueSchema::named(&schema));
    assert_eq!(module.schema().name(), "mod_q");
    assert_eq!(t.outbox.schema(), QueueSchema::core());
    assert_eq!(module.partitions(), Some(16));

    // The module's tables have the expected shape and pass the catalog with the same
    // exceptions, named by schema; kn-core's tables are untouched.
    let mut tx = t.db.begin_platform("test: module tables").await.unwrap();
    check_queue_tables_in(&mut tx, module.schema()).await.unwrap();
    check_queue_tables(&mut tx).await.unwrap();
    let mut exceptions = catalog_exceptions();
    exceptions.extend(catalog_exceptions_in(module.schema()));
    check_catalog(&mut tx, &["public", "mod_q"], &exceptions).await.unwrap();
    let without = check_catalog(&mut tx, &["public", "mod_q"], &catalog_exceptions())
        .await
        .unwrap_err()
        .to_string();
    assert!(without.contains("mod_q.outbox_partition"), "{without}");
    tx.rollback().await.unwrap();

    // Enqueue goes to the module's queues only, tenant and platform alike.
    let fake = Arc::new(Fake::default());
    fake.state.lock().unwrap().too_big.insert("kn.test.big".to_owned());
    let mut tx =
        t.db.begin_tenant(&scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let pending = vec![
        module.enqueue(&mut tx, message("kn.test.a", "k", "a")).await.unwrap(),
        module
            .enqueue(&mut tx, message("kn.test.big", "k", "big"))
            .await
            .unwrap(),
    ];
    let receipts = module.commit(tx, pending).await.unwrap();
    let big = receipts[1].id();
    let mut tx = t.db.begin_platform("test: platform enqueue").await.unwrap();
    let pending = module
        .enqueue_platform(&mut tx, EventScope::Platform, message("kn.test.p", "k", "p"))
        .await
        .unwrap();
    module.commit_platform(tx, vec![pending]).await.unwrap();
    assert_eq!(t.depth().await, (0, 0));
    assert_eq!(t.depth_in(module.schema()).await, (2, 1));

    // A relay over the module's outbox drains its queues; the oversized row dies in its own
    // dead table, which only the module's dead-letter calls see.
    let relay = run(Relay::new(&t.db, module.clone(), fake.clone(), fast()));
    until_async("the module queues drained", Duration::from_secs(5), || async {
        t.depth_in(module.schema()).await == (0, 0)
    })
    .await;
    relay.stop().await;
    let subjects: HashSet<String> = fake.sent().into_iter().map(|m| m.subject).collect();
    assert_eq!(
        subjects,
        HashSet::from(["kn.test.a".to_owned(), "kn.test.p".to_owned()])
    );

    let mut tx = t.db.begin_platform("test: dead rows").await.unwrap();
    assert!(dead::list(&mut tx, 10).await.unwrap().is_empty());
    let rows = dead::list_in(&mut tx, module.schema(), 10).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, big);
    assert_eq!(rows[0].tenant, Some(scope.id()));
    assert!(!dead::replay(&mut tx, big).await.unwrap(), "core has no such dead row");
    assert!(dead::replay_in(&mut tx, module.schema(), big).await.unwrap());
    tx.commit().await.unwrap();
    assert_eq!(t.depth_in(module.schema()).await, (1, 0));
    assert_eq!(t.depth().await, (0, 0));

    // The replayed row dies again (still too big); discard removes it from the module's table.
    let relay = run(Relay::new(&t.db, module.clone(), fake.clone(), fast()));
    until_async("dead again", Duration::from_secs(5), || async {
        t.depth_in(module.schema()).await == (0, 0)
    })
    .await;
    relay.stop().await;
    let mut tx = t.db.begin_platform("test: discard").await.unwrap();
    assert!(!dead::discard(&mut tx, big).await.unwrap(), "core has no such dead row");
    assert!(dead::discard_in(&mut tx, module.schema(), big).await.unwrap());
    assert!(dead::list_in(&mut tx, module.schema(), 10).await.unwrap().is_empty());
    tx.commit().await.unwrap();
}

// ---------------------------------------------------------------------------------------------
// Relay (C4, C11, C12, C13, C14, C27)
// ---------------------------------------------------------------------------------------------

#[sqlx::test(migrations = false)]
async fn commit_wakes_relay_in_process(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let scope = t.tenant("acme").await;
    let fake = Arc::new(Fake::default());
    // A poll far longer than the test: only the in-process wake-up can deliver in time.
    let settings = RelaySettings {
        poll: Duration::from_secs(60),
        ..fast()
    };
    let relay = run(relay_with(&t, fake.clone(), settings));
    tokio::time::sleep(Duration::from_millis(200)).await; // the tasks are idle and waiting
    let started = Instant::now();
    write(&t, &scope, message("kn.test.a", "k", "x")).await;
    until("the woken relay", Duration::from_secs(2), || fake.count() == 1).await;
    assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
    relay.stop().await;
}

#[sqlx::test(migrations = false)]
async fn poll_picks_up_rows_from_another_process(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let scope = t.tenant("acme").await;
    let fake = Arc::new(Fake::default());
    let relay = run(relay_with(
        &t,
        fake.clone(),
        RelaySettings {
            poll: Duration::from_millis(100),
            ..fast()
        },
    ));
    // Another process: its own outbox handle, whose commits never wake this relay.
    let other = kn_outbox::Outbox::connect(&t.db).await.unwrap();
    let mut tx =
        t.db.begin_tenant(&scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let pending = other.enqueue(&mut tx, message("kn.test.a", "k", "x")).await.unwrap();
    other.commit(tx, vec![pending]).await.unwrap();
    until("the polling relay", Duration::from_secs(2), || fake.count() == 1).await;
    relay.stop().await;
}

#[sqlx::test(migrations = false)]
async fn relay_drains_both_queues_per_partition(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let scope = t.tenant("acme").await;
    let key = key_in(5, "both");
    let mut ids = Vec::new();
    for i in 0..3 {
        ids.push(
            write(&t, &scope, message("kn.test.tenant", &key, format!("t{i}")))
                .await
                .id(),
        );
        ids.push(
            write_platform(
                &t,
                EventScope::Platform,
                message("kn.test.platform", &key, format!("p{i}")),
            )
            .await
            .id(),
        );
    }
    let fake = Arc::new(Fake::default());
    let relay = run(relay_with(
        &t,
        fake.clone(),
        RelaySettings {
            tasks: 1,
            batch_size: 4,
            ..fast()
        },
    ));
    // A batch's rows are deleted after its publishes, so wait for the delete too: a relay stopped
    // between the two leaves the rows for the next process to re-publish.
    until_async("both queues drained", Duration::from_secs(5), || async {
        fake.count() == 6 && t.depth().await == (0, 0)
    })
    .await;
    relay.stop().await;
    let subjects: Vec<String> = fake.sent().iter().map(|m| m.subject.clone()).collect();
    // One task, batches of 4: the tenant queue's three rows first, then the platform queue's
    // rows of the same partition, in seq order.
    assert_eq!(
        subjects,
        [
            "kn.test.tenant",
            "kn.test.tenant",
            "kn.test.tenant",
            "kn.test.platform",
            "kn.test.platform",
            "kn.test.platform"
        ]
    );
    let sent: HashSet<Uuid> = fake.sent_ids().into_iter().collect();
    assert_eq!(sent, ids.into_iter().collect());
}

#[sqlx::test(migrations = false)]
async fn one_drainer_per_partition(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let scope = t.tenant("acme").await;
    let (held, free) = (key_in(3, "held"), key_in(4, "free"));

    // Another drainer holds partition 3.
    let mut holder = t.db.begin_platform("test: hold partition").await.unwrap();
    sqlx::query("SELECT partition FROM outbox_partition WHERE partition = 3 FOR UPDATE")
        .execute(holder.conn())
        .await
        .unwrap();

    write(&t, &scope, message("kn.test.held", &held, "h")).await;
    write(&t, &scope, message("kn.test.free", &free, "f")).await;
    let fake = Arc::new(Fake::default());
    let relay = run(relay_with(&t, fake.clone(), fast()));
    until("the free partition", Duration::from_secs(2), || fake.count() == 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(fake.sent()[0].subject, "kn.test.free");
    assert_eq!(fake.count(), 1, "a held partition is skipped, never drained twice");

    holder.rollback().await.unwrap();
    until("the released partition", Duration::from_secs(2), || fake.count() == 2).await;
    relay.stop().await;
}

#[sqlx::test(migrations = false)]
async fn per_record_order_under_concurrent_writers(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let scope = t.tenant("acme").await;
    let fake = Arc::new(Fake::default());
    // Two processes, four drain tasks each.
    let first = run(relay_with(&t, fake.clone(), RelaySettings { tasks: 4, ..fast() }));
    let other = kn_outbox::Outbox::connect(&t.db).await.unwrap();
    let second = run(Relay::new(
        &t.db,
        other,
        fake.clone(),
        RelaySettings { tasks: 4, ..fast() },
    ));

    const RECORDS: usize = 12;
    const WRITERS: usize = 8;
    const PER_WRITER: usize = 40;
    // One lock per record stands for the record's row lock: writes to one record commit in
    // order, like updates of one row.
    let locks: Arc<Vec<tokio::sync::Mutex<usize>>> =
        Arc::new((0..RECORDS).map(|_| tokio::sync::Mutex::new(0)).collect());
    let mut writers = tokio::task::JoinSet::new();
    for w in 0..WRITERS {
        let (t, scope, locks) = (t.clone(), scope.clone(), locks.clone());
        writers.spawn(async move {
            for i in 0..PER_WRITER {
                let record = (w * 7 + i * 5) % RECORDS;
                let mut next = locks[record].lock().await;
                let key = format!("r{record}");
                let tenant = scope.id().to_string();
                let msg = OutboxMessage::new(
                    Subject::new(format!("kn.test.r{record}")).unwrap(),
                    format!("{record}:{}", *next),
                    PartitionKey::new([tenant.as_str(), "orders", key.as_str()]),
                );
                write(&t, &scope, msg).await;
                *next += 1;
            }
        });
    }
    while let Some(done) = writers.join_next().await {
        done.unwrap();
    }
    let total = WRITERS * PER_WRITER;
    until("every event", Duration::from_secs(20), || fake.count() == total).await;
    first.stop().await;
    second.stop().await;

    let mut last: HashMap<String, (i64, i64)> = HashMap::new();
    for msg in fake.sent() {
        let body = String::from_utf8(msg.payload.to_vec()).unwrap();
        let (record, n) = body.split_once(':').unwrap();
        let n: i64 = n.parse().unwrap();
        let seq: i64 = msg.header("Kelta-Outbox-Seq").unwrap().parse().unwrap();
        if let Some((prev_n, prev_seq)) = last.get(record) {
            assert_eq!(n, prev_n + 1, "record {record}: write {n} published after {prev_n}");
            assert!(seq > *prev_seq, "record {record}: seq {seq} after {prev_seq}");
        } else {
            assert_eq!(n, 0, "record {record} starts at its first write");
        }
        last.insert(record.to_owned(), (n, seq));
    }
}

#[sqlx::test(migrations = false)]
async fn transient_error_blocks_only_its_partition(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let scope = t.tenant("acme").await;
    let (bad, good) = (key_in(7, "bad"), key_in(8, "good"));
    let fake = Arc::new(Fake::default());
    fake.fail("kn.test.bad", true);
    let relay = run(relay_with(&t, fake.clone(), fast()));
    for i in 0..3 {
        write(&t, &scope, message("kn.test.bad", &bad, format!("b{i}"))).await;
        write(&t, &scope, message("kn.test.good", &good, format!("g{i}"))).await;
    }
    until("the healthy partition", Duration::from_secs(3), || fake.count() == 3).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(fake.sent().iter().all(|m| m.subject == "kn.test.good"));
    assert_eq!(t.depth().await, (3, 0), "the failing partition keeps its rows");

    fake.fail("kn.test.bad", false);
    until("the recovered partition", Duration::from_secs(5), || fake.count() == 6).await;
    // The relay deletes a batch after its acks: wait for the delete, not only the publish.
    until_async("the recovered rows deleted", Duration::from_secs(5), || async {
        t.depth().await == (0, 0)
    })
    .await;
    relay.stop().await;
    let bad_bodies: Vec<String> = fake
        .sent()
        .iter()
        .filter(|m| m.subject == "kn.test.bad")
        .map(|m| String::from_utf8(m.payload.to_vec()).unwrap())
        .collect();
    assert_eq!(bad_bodies, ["b0", "b1", "b2"], "retried in order");
    assert_eq!(t.depth().await, (0, 0));
}

#[sqlx::test(migrations = false)]
async fn ack_timeout_retries(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let scope = t.tenant("acme").await;
    let fake = Arc::new(Fake::default());
    fake.state.lock().unwrap().hang_acks = 1;
    let relay = run(relay_with(
        &t,
        fake.clone(),
        RelaySettings {
            ack_timeout: Duration::from_millis(200),
            ..fast()
        },
    ));
    let receipt = write(&t, &scope, message("kn.test.a", "k", "x")).await;
    until("the retried publish", Duration::from_secs(5), || fake.count() == 2).await;
    until_async("the row deleted", Duration::from_secs(5), || async {
        t.depth().await == (0, 0)
    })
    .await;
    relay.stop().await;
    assert_eq!(
        fake.sent_ids(),
        [receipt.id(), receipt.id()],
        "the same message id both times"
    );
}

#[sqlx::test(migrations = false)]
async fn relay_tx_sets_idle_timeout(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let scope = t.tenant("acme").await;
    let fake = Arc::new(Fake::default());
    // The first ack takes longer than the relay transaction may sit idle: the server ends that
    // transaction, nothing is deleted, and the next attempt publishes again.
    fake.state.lock().unwrap().slow_acks = vec![Duration::from_millis(1500)];
    let relay = run(relay_with(
        &t,
        fake.clone(),
        RelaySettings {
            idle_in_transaction_timeout: Duration::from_millis(300),
            ack_timeout: Duration::from_secs(5),
            ..fast()
        },
    ));
    let receipt = write(&t, &scope, message("kn.test.a", "k", "x")).await;
    until("the second attempt", Duration::from_secs(10), || fake.count() == 2).await;
    until_async("the row deleted", Duration::from_secs(5), || async {
        t.depth().await == (0, 0)
    })
    .await;
    relay.stop().await;
    assert_eq!(fake.sent_ids(), [receipt.id(), receipt.id()]);
}

#[sqlx::test(migrations = false)]
async fn relay_sets_headers(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let scope = t.tenant("acme").await;
    let server = NatsServer::start();
    let nats = nats(&server).await;
    let relay = run(relay_with(&t, Arc::new(nats.clone()), fast()));

    let subject = record_subject(&scope, "orders");
    let tenant = scope.id().as_uuid();
    let event = envelope(
        "record.created",
        Some(tenant),
        serde_json::json!({"collection": "orders"}),
    );
    let mut headers = Headers::new();
    headers
        .insert("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
        .unwrap();
    let receipt = write(&t, &scope, event_message(&subject, "r1", &event).with_headers(headers)).await;

    until_async("the stream message", Duration::from_secs(5), || async {
        stream_count(&nats, "KELTA_RECORDS").await == 1
    })
    .await;
    relay.stop().await;
    let msg = last_message(&nats, "KELTA_RECORDS", &subject).await;
    assert_eq!(header(&msg, "Nats-Msg-Id"), Some(event.event_id.to_string()));
    assert_eq!(header(&msg, "X-Tenant-Id"), Some(tenant.to_string()));
    assert_eq!(header(&msg, "Kelta-Outbox-Seq"), Some(receipt.seq().to_string()));
    assert_eq!(
        header(&msg, "traceparent").as_deref(),
        Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
    );
    assert_eq!(
        msg.payload,
        Bytes::from(event.to_bytes().unwrap()),
        "the body is unchanged"
    );
}

#[sqlx::test(migrations = false)]
async fn republish_inside_window_is_dropped(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let scope = t.tenant("acme").await;
    let server = NatsServer::start();
    let nats = nats(&server).await;
    let relay = run(relay_with(&t, Arc::new(nats.clone()), fast()));

    let subject = record_subject(&scope, "orders");
    let event = envelope("record.updated", Some(scope.id().as_uuid()), serde_json::json!({}));
    // The same row twice, as after a crash between the ack and the delete.
    write(&t, &scope, event_message(&subject, "r1", &event)).await;
    until_async("the first publish", Duration::from_secs(5), || async {
        t.depth().await == (0, 0)
    })
    .await;
    write(&t, &scope, event_message(&subject, "r1", &event)).await;
    until_async("the second publish", Duration::from_secs(5), || async {
        t.depth().await == (0, 0)
    })
    .await;
    relay.stop().await;
    assert_eq!(
        stream_count(&nats, "KELTA_RECORDS").await,
        1,
        "the stream kept one copy"
    );
}

#[sqlx::test(migrations = false)]
async fn platform_event_has_no_tenant(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let server = NatsServer::start();
    let nats = nats(&server).await;
    let relay = run(relay_with(&t, Arc::new(nats.clone()), fast()));

    let subject = kn_nats::config::subject("tiers", None);
    let changed = ConfigChanged {
        collection: "tiers".into(),
        record_id: Uuid::now_v7(),
        change: ConfigChange::Updated,
        version: None,
        changed_fields: vec!["name".into()],
        parents: BTreeMap::new(),
    };
    let event = PlatformEvent::new(
        kn_nats::event_types::CONFIG_CHANGED,
        None,
        &EventContext::default(),
        changed,
    );
    let msg = message(&subject, "tiers", event.to_bytes().unwrap()).with_id(event.event_id);
    write_platform(&t, EventScope::Platform, msg).await;
    until_async("the stream message", Duration::from_secs(5), || async {
        stream_count(&nats, "KN_CONFIG").await == 1
    })
    .await;
    relay.stop().await;
    let stored = last_message(&nats, "KN_CONFIG", &subject).await;
    assert_eq!(header(&stored, "X-Tenant-Id"), None);
    assert_eq!(header(&stored, "X-Org-Node-Id"), None);
    let body: serde_json::Value = serde_json::from_slice(&stored.payload).unwrap();
    assert_eq!(body["tenantId"], serde_json::Value::Null);
    assert_eq!(body["orgNodeId"], serde_json::Value::Null);
    assert_eq!(
        kn_nats::check_tenant(&KN_CONFIG, &subject, None, None, &stored.payload),
        Verdict::Accept(Owner::Platform)
    );
}

#[sqlx::test(migrations = false)]
async fn inval_and_kv_messages_relay(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let scope = t.tenant("acme").await;
    let server = NatsServer::start();
    let nats = nats(&server).await;
    let kv = nats
        .jetstream()
        .create_key_value(async_nats::jetstream::kv::Config {
            bucket: "kn_test".into(),
            history: 1,
            ..Default::default()
        })
        .await
        .unwrap();
    let relay = run(relay_with(&t, Arc::new(nats.clone()), fast()));

    let tenant = scope.id().as_uuid();
    let inval_subject = format!("kn.inval.forms.{tenant}");
    let inval = PlatformEvent::new(
        kn_nats::event_types::CACHE_INVALIDATED,
        Some(tenant),
        &EventContext::default(),
        CacheInvalidated {
            cache: "forms".into(),
            key: tenant.to_string(),
        },
    );
    write(
        &t,
        &scope,
        message(&inval_subject, "forms", inval.to_bytes().unwrap()).with_id(inval.event_id),
    )
    .await;
    // A KV write carries no envelope: the body is the value.
    write(&t, &scope, message("$KV.kn_test.k1", "kv", "value-1")).await;

    until_async("both relayed", Duration::from_secs(5), || async {
        t.depth().await == (0, 0)
    })
    .await;
    relay.stop().await;
    let stored = last_message(&nats, "KN_INVAL", &inval_subject).await;
    assert_eq!(stored.payload, Bytes::from(inval.to_bytes().unwrap()));
    assert_eq!(kv.get("k1").await.unwrap(), Some(Bytes::from("value-1")));
}

#[sqlx::test(migrations = false)]
async fn max_payload_exceeded_dead_letters(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let scope = t.tenant("acme").await;
    let server = NatsServer::start();
    let nats = nats(&server).await;
    let relay = run(relay_with(&t, Arc::new(nats.clone()), fast()));
    let subject = record_subject(&scope, "orders");

    // Before, the oversized one (2 MB > the server's 1 MB), and after, all in one partition.
    write(&t, &scope, message(&subject, "r1", "before")).await;
    let big = write(&t, &scope, message(&subject, "r1", vec![b'x'; 2 * 1024 * 1024])).await;
    write(&t, &scope, message(&subject, "r1", "after")).await;
    until_async("the partition drained", Duration::from_secs(5), || async {
        t.depth().await == (0, 0)
    })
    .await;
    assert_eq!(
        stream_count(&nats, "KELTA_RECORDS").await,
        2,
        "the rows around it were published"
    );

    let mut tx = t.db.begin_platform("test: dead rows").await.unwrap();
    let rows = dead::list(&mut tx, 10).await.unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, big.id());
    assert_eq!(rows[0].seq, big.seq());
    assert_eq!(rows[0].payload_bytes, 2 * 1024 * 1024);
    assert_eq!(rows[0].tenant, Some(scope.id()));
    assert!(rows[0].reason.to_lowercase().contains("payload"), "{}", rows[0].reason);

    // Replay puts it back with its seq; it is too big still, so it dies again.
    let mut tx = t.db.begin_platform("test: replay").await.unwrap();
    assert!(dead::replay(&mut tx, big.id()).await.unwrap());
    tx.commit().await.unwrap();
    until_async("dead again", Duration::from_secs(5), || async {
        let mut tx = t.db.begin_platform("test: dead rows").await.unwrap();
        let n = dead::list(&mut tx, 10).await.unwrap().len();
        tx.rollback().await.unwrap();
        n == 1 && t.depth().await == (0, 0)
    })
    .await;
    let mut tx = t.db.begin_platform("test: discard").await.unwrap();
    assert!(dead::discard(&mut tx, big.id()).await.unwrap());
    assert!(!dead::discard(&mut tx, big.id()).await.unwrap());
    assert!(dead::list(&mut tx, 10).await.unwrap().is_empty());
    tx.commit().await.unwrap();
    relay.stop().await;
}

#[sqlx::test(migrations = false)]
async fn ten_thousand_writes_no_drop(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let scope = t.tenant("acme").await;
    let server = NatsServer::start();
    let nats = nats(&server).await;
    let relay = run(relay_with(&t, Arc::new(nats.clone()), RelaySettings::default()));
    let subject = record_subject(&scope, "orders");

    // A burst far above today's in-flight cap: ten writers, 100 transactions of 10 rows each.
    let mut writers = tokio::task::JoinSet::new();
    for _ in 0..10 {
        let (t, scope, subject) = (t.clone(), scope.clone(), subject.clone());
        writers.spawn(async move {
            for _ in 0..100 {
                let mut tx =
                    t.db.begin_tenant(&scope, kn_db::NodeBinding::root("test"))
                        .await
                        .unwrap();
                let mut pending = Vec::new();
                for _ in 0..10 {
                    let record = Uuid::now_v7().to_string();
                    pending.push(
                        t.outbox
                            .enqueue(&mut tx, message(&subject, &record, "{}"))
                            .await
                            .unwrap(),
                    );
                }
                t.outbox.commit(tx, pending).await.unwrap();
            }
        });
    }
    while let Some(done) = writers.join_next().await {
        done.unwrap();
    }
    until_async("every message in the stream", Duration::from_secs(60), || async {
        stream_count(&nats, "KELTA_RECORDS").await == 10_000
    })
    .await;
    until_async("the outbox empty", Duration::from_secs(10), || async {
        t.depth().await == (0, 0)
    })
    .await;
    relay.stop().await;
    assert_eq!(stream_count(&nats, "KELTA_RECORDS").await, 10_000);
}

#[sqlx::test(migrations = false)]
async fn lag_p99_at_1k_per_second(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let scope = t.tenant("acme").await;
    let server = NatsServer::start();
    // `kn-core serve` runs on the multi-thread runtime; `sqlx::test` gives a current-thread one,
    // where ten writers, four drain tasks and the NATS client would share one thread. The
    // measurement runs on its own runtime with its own pool and connection.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let (tdb, config) = (t.tdb.clone(), server.config());
    let (p99, rate) = runtime
        .spawn(async move { measure_lag(tdb, scope, config).await })
        .await
        .unwrap();
    runtime.shutdown_background();
    eprintln!("lag p99 {p99:?} at {rate:.0} writes/s");
    assert!(rate > 800.0, "the writers reached only {rate:.0} writes/s");
    // At most half of the 1 s commit-to-handler budget (spec p1/05 Q26). Spike j measured
    // p99 under 5 ms; a shared CI runner has measured up to 200 ms. `.config/nextest.toml` runs
    // this test alone.
    assert!(p99 < Duration::from_millis(500), "lag p99 {p99:?}");
}

/// 1000 writes per second for 5 seconds; returns the p99 of commit to stream delivery and the
/// rate reached.
async fn measure_lag(
    tdb: kn_db::testing::TestDatabase,
    scope: TenantScope,
    config: kn_config::Nats,
) -> (Duration, f64) {
    let db = tdb.db();
    let outbox = kn_outbox::Outbox::connect(&db).await.unwrap();
    let t = TestOutbox { tdb, db, outbox };
    let nats = Nats::connect(&config, "kn-outbox-it", NatsOptions::default()).unwrap();
    nats.wait_connected(Duration::from_secs(10)).await.unwrap();
    kn_nats::streams::provision(&nats, &CORE_STREAMS, StreamDecl::defaults)
        .await
        .unwrap();
    let relay = run(relay_with(&t, Arc::new(nats.clone()), RelaySettings::default()));
    let subject = record_subject(&scope, "orders");

    // Read with a core subscription: a test reader only, never a product consumer.
    let mut sub = nats.client().subscribe(subject.clone()).await.unwrap();
    nats.client().flush().await.unwrap();
    let committed: Arc<Mutex<HashMap<Uuid, Instant>>> = Arc::default();
    let received: Arc<Mutex<HashMap<Uuid, Instant>>> = Arc::default();
    let reader = {
        let received = received.clone();
        tokio::spawn(async move {
            use futures::StreamExt as _;
            while let Some(msg) = sub.next().await {
                let id = msg
                    .headers
                    .as_ref()
                    .and_then(|h| h.get("Nats-Msg-Id"))
                    .and_then(|v| Uuid::parse_str(v.as_str()).ok());
                if let Some(id) = id {
                    // The live subscription can see a retried publish. Measure the first delivery
                    // of each committed message and still require all 5,000 distinct messages.
                    received.lock().unwrap().entry(id).or_insert_with(Instant::now);
                }
            }
        })
    };

    // Ten writers at 100 writes per second each.
    let mut writers = tokio::task::JoinSet::new();
    for _ in 0..10 {
        let (t, scope, subject, committed) = (t.clone(), scope.clone(), subject.clone(), committed.clone());
        writers.spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(10));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Burst);
            for _ in 0..500 {
                tick.tick().await;
                let record = Uuid::now_v7().to_string();
                let receipt = write(&t, &scope, message(&subject, &record, "{}")).await;
                committed.lock().unwrap().insert(receipt.id(), Instant::now());
            }
        });
    }
    let started = Instant::now();
    while let Some(done) = writers.join_next().await {
        done.unwrap();
    }
    let rate = 5000.0 / started.elapsed().as_secs_f64();
    until("every message read", Duration::from_secs(10), || {
        received.lock().unwrap().len() >= 5000
    })
    .await;
    reader.abort();
    relay.stop().await;

    let committed = committed.lock().unwrap();
    let mut lags: Vec<Duration> = received
        .lock()
        .unwrap()
        .iter()
        .filter_map(|(id, at)| committed.get(id).map(|c| at.saturating_duration_since(*c)))
        .collect();
    lags.sort();
    assert_eq!(lags.len(), 5000);
    (lags[lags.len() * 99 / 100], rate)
}

// ---------------------------------------------------------------------------------------------
// Config broadcast end to end (C26, R22)
// ---------------------------------------------------------------------------------------------

#[sqlx::test(migrations = false)]
async fn local_echo_then_broadcast_applies_once(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let scope = t.tenant("acme").await;
    let server = NatsServer::start();
    let nats = nats(&server).await;
    let cancel = CancellationToken::new();

    let registry = Arc::new(ConfigRegistry::new(0_u32));
    let deliveries = Arc::new(AtomicUsize::new(0));
    let dispatcher = {
        let (registry, deliveries) = (registry.clone(), deliveries.clone());
        ConfigDispatcher::new().on("fields", move |delivery| {
            let (registry, deliveries) = (registry.clone(), deliveries.clone());
            async move {
                registry
                    .apply(&delivery, |n, _| async move { Ok::<_, HandlerError>(*n + 1) })
                    .await?;
                deliveries.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        })
    };
    let subscription = dispatcher
        .clone()
        .subscribe(&nats, "kn-outbox-it-config", BroadcastSettings::default(), &cancel)
        .await
        .unwrap();
    let consumer = tokio::spawn(subscription.run(cancel.clone()));
    let relay = run(relay_with(&t, Arc::new(nats.clone()), fast()));

    let tenant = scope.id();
    let event = PlatformEvent::new(
        kn_nats::event_types::CONFIG_CHANGED,
        Some(tenant.as_uuid()),
        &EventContext::default(),
        ConfigChanged {
            collection: "fields".into(),
            record_id: Uuid::now_v7(),
            change: ConfigChange::Created,
            version: Some(1),
            changed_fields: vec![],
            parents: BTreeMap::new(),
        },
    );
    let subject = kn_nats::config::subject("fields", Some(tenant));
    let receipt = write(
        &t,
        &scope,
        message(&subject, "fields", event.to_bytes().unwrap()).with_id(event.event_id),
    )
    .await;
    let echo = kn_nats::config::local_echo(&receipt).unwrap();
    assert!(echo.is_local_echo());
    assert_eq!(echo.tenant(), Some(tenant));
    dispatcher.deliver(echo).await.unwrap();
    assert_eq!(*registry.get(), 1, "the writer sees its own write at once");

    until("the broadcast delivery", Duration::from_secs(10), || {
        deliveries.load(Ordering::SeqCst) == 2
    })
    .await;
    assert_eq!(
        *registry.get(),
        1,
        "the broadcast copy of the same event applies nothing"
    );
    cancel.cancel();
    consumer.await.unwrap();
    relay.stop().await;
}

#[sqlx::test(migrations = false)]
async fn startup_barrier_drains_both_captured_queues_without_extending_to_newer_rows(
    pool: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let t = TestOutbox::provision(pool, connect).await;
    let scope = t.tenant("acme").await;
    let key = key_in(3, "startup");
    let tenant = write(&t, &scope, message("kn.test.initial.tenant", &key, "t")).await;
    let platform = write_platform(&t, EventScope::Platform, message("kn.test.initial.platform", &key, "p")).await;
    let fake = Arc::new(Fake::default());
    let relay = relay_with(&t, fake.clone(), fast());
    let barrier = relay.capture_startup().await.unwrap();
    let later_tenant = write(&t, &scope, message("kn.test.later.tenant", &key, "t2")).await;
    let later_platform = write_platform(&t, EventScope::Platform, message("kn.test.later.platform", &key, "p2")).await;
    tokio::time::timeout(Duration::from_secs(2), relay.drain_startup(barrier))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        fake.sent_ids().into_iter().collect::<HashSet<_>>(),
        [tenant.id(), platform.id()].into()
    );
    assert_eq!(t.depth().await, (1, 1));
    let next = relay.capture_startup().await.unwrap();
    relay.drain_startup(next).await.unwrap();
    assert_eq!(
        fake.sent_ids().into_iter().collect::<HashSet<_>>(),
        [tenant.id(), platform.id(), later_tenant.id(), later_platform.id()].into()
    );
    assert_eq!(t.depth().await, (0, 0));
}

#[sqlx::test(migrations = false)]
async fn startup_barrier_does_not_mistake_allocated_sequences_for_commit_order(
    pool: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let t = TestOutbox::provision(pool, connect).await;
    let scope = t.tenant("acme").await;
    let mut low_tx =
        t.db.begin_tenant(&scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let low = t
        .outbox
        .enqueue(&mut low_tx, message("kn.test.low.uncommitted", "low", "l"))
        .await
        .unwrap();
    let high = write(&t, &scope, message("kn.test.high.committed", "high", "h")).await;
    let fake = Arc::new(Fake::default());
    let relay = relay_with(&t, fake.clone(), fast());
    let barrier = relay.capture_startup().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), relay.drain_startup(barrier))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fake.sent_ids(), [high.id()]);
    let low = t.outbox.commit(low_tx, vec![low]).await.unwrap().remove(0);
    assert!(
        low.seq() < high.seq(),
        "allocation order deliberately differs from commit order"
    );
    assert_eq!(t.depth().await, (1, 0));
    let next = relay.capture_startup().await.unwrap();
    relay.drain_startup(next).await.unwrap();
    assert_eq!(fake.sent_ids(), [high.id(), low.id()]);
}

#[sqlx::test(migrations = false)]
async fn startup_barrier_waits_for_locked_initial_rows_and_reuses_normal_publish_failure_rules(
    pool: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let t = TestOutbox::provision(pool, connect).await;
    let scope = t.tenant("acme").await;
    let held = write(
        &t,
        &scope,
        message("kn.test.startup.held", &key_in(3, "held-startup"), "h"),
    )
    .await;
    let free = write(
        &t,
        &scope,
        message("kn.test.startup.free", &key_in(4, "free-startup"), "f"),
    )
    .await;
    let fake = Arc::new(Fake::default());
    let relay = relay_with(&t, fake.clone(), fast());
    let barrier = relay.capture_startup().await.unwrap();
    let mut holder = t.db.begin_platform("test: startup partition holder").await.unwrap();
    sqlx::query("SELECT partition FROM outbox_partition WHERE partition = 3 FOR UPDATE")
        .execute(holder.conn())
        .await
        .unwrap();
    let draining = relay.clone();
    let mut task = tokio::spawn(async move { draining.drain_startup(barrier).await });
    until("unlocked startup partition", Duration::from_secs(2), || {
        fake.count() == 1
    })
    .await;
    assert_eq!(fake.sent_ids(), [free.id()]);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut task)
            .await
            .is_err(),
        "locked captured rows must keep startup closed"
    );
    fake.fail("kn.test.startup.held", true);
    holder.rollback().await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut task)
            .await
            .is_err(),
        "a transient failed publish is not a drained row"
    );
    assert_eq!(t.depth().await, (1, 0));
    fake.fail("kn.test.startup.held", false);
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        fake.sent_ids().into_iter().collect::<HashSet<_>>(),
        [held.id(), free.id()].into()
    );
    assert_eq!(t.depth().await, (0, 0));
    let foreign = relay.capture_startup().await.unwrap();
    let other = relay_with(&t, fake, fast());
    assert!(matches!(
        other.drain_startup(foreign).await,
        Err(OutboxError::ForeignStartupBarrier)
    ));
}

// ---------------------------------------------------------------------------------------------
// Two queues in one transaction, and the head's age (spec p2/11 → Durable transfer)
// ---------------------------------------------------------------------------------------------

#[sqlx::test(migrations = false)]
async fn commit_wakes_both_relays(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let schema = SchemaName::parse("audit_queue").unwrap();
    let audit = t.module_outbox(&schema).await;
    let scope = t.tenant("acme").await;

    // Polls far apart: only a wake delivers within the deadline below.
    let slow = RelaySettings {
        poll: Duration::from_secs(60),
        ..fast()
    };
    let (ordinary_sent, audit_sent) = (Arc::new(Fake::default()), Arc::new(Fake::default()));
    let ordinary_relay = run(Relay::new(&t.db, t.outbox.clone(), ordinary_sent.clone(), slow.clone()));
    let audit_relay = run(Relay::new(&t.db, audit.clone(), audit_sent.clone(), slow));
    tokio::time::sleep(Duration::from_millis(300)).await;

    let msg = |subject: &str| {
        OutboxMessage::new(
            Subject::new(subject).unwrap(),
            Bytes::from_static(b"{}"),
            PartitionKey::new(["a"]),
        )
    };
    let mut tx =
        t.db.begin_tenant(&scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let first = t.outbox.enqueue(&mut tx, msg("kn.record.created.a")).await.unwrap();
    let second = audit.enqueue(&mut tx, msg("kn.audit.a.b")).await.unwrap();
    let receipts = kn_outbox::Outbox::commit_all(tx, vec![(&t.outbox, vec![first]), (&audit, vec![second])])
        .await
        .unwrap();
    assert_eq!(receipts.len(), 2);

    until("both relays publish", Duration::from_secs(10), || {
        ordinary_sent.count() == 1 && audit_sent.count() == 1
    })
    .await;
    ordinary_relay.stop().await;
    audit_relay.stop().await;
}

#[sqlx::test(migrations = false)]
async fn a_plain_commit_wakes_the_relay_of_each_receipt(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let schema = SchemaName::parse("audit_queue").unwrap();
    let audit = t.module_outbox(&schema).await;
    let scope = t.tenant("acme").await;
    let slow = RelaySettings {
        poll: Duration::from_secs(60),
        ..fast()
    };
    let sent = Arc::new(Fake::default());
    let relay = run(Relay::new(&t.db, audit.clone(), sent.clone(), slow));
    tokio::time::sleep(Duration::from_millis(300)).await;

    let subject = Subject::new("kn.audit.a.b").unwrap();
    let msg = OutboxMessage::new(subject, Bytes::from_static(b"{}"), PartitionKey::new(["a"]));
    let mut tx =
        t.db.begin_tenant(&scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
    let pending = audit.enqueue(&mut tx, msg).await.unwrap();
    // A write pipeline commits through its own outbox, whatever its hooks enqueued.
    t.outbox.commit(tx, vec![pending]).await.unwrap();

    until("the audit relay publishes", Duration::from_secs(10), || {
        sent.count() == 1
    })
    .await;
    relay.stop().await;
}

#[sqlx::test(migrations = false)]
async fn oldest_age_reads_the_oldest_head_of_both_tables(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let scope = t.tenant("acme").await;
    let relay = relay_with(&t, Arc::new(Fake::default()), fast());
    assert_eq!(relay.oldest_age().await.unwrap(), None, "an empty queue has no age");

    let subject = Subject::new("kn.record.created.a").unwrap();
    let msg = OutboxMessage::new(subject, Bytes::from_static(b"{}"), PartitionKey::new(["a"]));
    write(&t, &scope, msg).await;
    assert!(relay.oldest_age().await.unwrap().unwrap() < Duration::from_secs(60));

    let mut tx = t.db.begin_platform("test: age the head").await.unwrap();
    sqlx::query("UPDATE outbox SET created_at = now() - interval '1 hour'")
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(relay.oldest_age().await.unwrap().unwrap() >= Duration::from_secs(3599));
}

// ---------------------------------------------------------------------------------------------
// Kn-dev spec p9/06 R5, R37: the row's org node
// ---------------------------------------------------------------------------------------------

/// R37: the relay sets `X-Org-Node-Id` from the row's node beside `X-Tenant-Id`; a message that
/// names none is the tenant's root, and a platform row has neither header.
#[sqlx::test(migrations = false)]
async fn relay_sets_org_node_header(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let scope = t.tenant("acme").await;
    let tenant = scope.id().as_uuid();
    let node = Uuid::now_v7();
    let fake = Arc::new(Fake::default());
    let relay = run(relay_with(&t, fake.clone(), fast()));
    write(&t, &scope, message("kn.test.node", "k", "a").with_org_node(Some(node))).await;
    write(&t, &scope, message("kn.test.root", "k", "b")).await;
    write_platform(
        &t,
        EventScope::Platform,
        message("kn.test.platform", "k", "c").with_org_node(Some(node)),
    )
    .await;
    until("three published", Duration::from_secs(5), || fake.count() == 3).await;
    relay.stop().await;
    let sent = fake.sent();
    let of = |subject: &str| sent.iter().find(|m| m.subject == subject).unwrap().clone();
    let at_node = of("kn.test.node");
    assert_eq!(at_node.header("X-Tenant-Id"), Some(tenant.to_string().as_str()));
    assert_eq!(at_node.header("X-Org-Node-Id"), Some(node.to_string().as_str()));
    assert_eq!(
        of("kn.test.root").header("X-Org-Node-Id"),
        Some(tenant.to_string().as_str())
    );
    let platform = of("kn.test.platform");
    assert_eq!(platform.header("X-Tenant-Id"), None);
    assert_eq!(platform.header("X-Org-Node-Id"), None);
}

/// R5, R37: a row moved to `outbox_dead` keeps its node, and a replay restores it, so the replayed
/// message names the same node and never falls back to the root.
#[sqlx::test(migrations = false)]
async fn dead_replay_keeps_the_node(pool: PgPoolOptions, connect: PgConnectOptions) {
    let t = TestOutbox::provision(pool, connect).await;
    let scope = t.tenant("acme").await;
    let node = Uuid::now_v7();
    let fake = Arc::new(Fake::default());
    fake.state.lock().unwrap().too_big.insert("kn.test.big".to_owned());
    let relay = run(relay_with(&t, fake.clone(), fast()));
    let big = write(&t, &scope, message("kn.test.big", "k", "big").with_org_node(Some(node))).await;
    until_async("dead", Duration::from_secs(5), || async {
        let mut tx = t.db.begin_platform("test: dead rows").await.unwrap();
        let n = dead::list(&mut tx, 10).await.unwrap().len();
        tx.rollback().await.unwrap();
        n == 1
    })
    .await;
    relay.stop().await;
    let mut tx = t.db.begin_platform("test: dead rows").await.unwrap();
    let rows = dead::list(&mut tx, 10).await.unwrap();
    assert_eq!(rows[0].id, big.id());
    assert_eq!(rows[0].org_node, Some(node));
    assert!(dead::replay(&mut tx, big.id()).await.unwrap());
    tx.commit().await.unwrap();

    fake.state.lock().unwrap().too_big.clear();
    let relay = run(relay_with(&t, fake.clone(), fast()));
    until("replayed", Duration::from_secs(5), || fake.count() == 1).await;
    relay.stop().await;
    let sent = fake.sent();
    assert_eq!(sent[0].id, big.id());
    assert_eq!(sent[0].header("X-Org-Node-Id"), Some(node.to_string().as_str()));
}
