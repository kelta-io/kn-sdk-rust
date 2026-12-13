//! The crash suite (spec p1/05 §6: C1, C2, C3): spike j's `run-suite.sh` scenarios. Relays and
//! writers run as child processes (this test binary started again with `KN_OUTBOX_CRASH_ROLE`)
//! and are killed with SIGKILL; NATS is killed in its container. Each scenario then checks the
//! stream against the committed writes: every committed write exactly once, none of a
//! rolled-back one, and per-record order.
//!
//! Slow and Docker-bound, so `#[ignore]`: `.github/workflows/nightly.yml` runs it with
//! `--run-ignored only`, each scenario alone (`.config/nextest.toml`). Locally:
//! `cargo nextest run -p kn-outbox --test crash --run-ignored only`.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::collections::{HashMap, HashSet};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures::FutureExt as _;
use futures::StreamExt as _;
use futures::future::BoxFuture;
use kn_db::{Db, DbOptions, SchemaName, TenantId, TenantScope};
use kn_nats::streams::{CORE_STREAMS, StreamDecl};
use kn_nats::testing::NatsServer;
use kn_nats::{Nats, NatsOptions};
use kn_outbox::testing::TestOutbox;
use kn_outbox::{
    AckFuture, Outbox, OutboxMessage, OutgoingMessage, PartitionKey, PublishFailure, Publisher, Relay, RelaySettings,
    Subject,
};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const ROLE: &str = "KN_OUTBOX_CRASH_ROLE";
const DB_URL: &str = "KN_OUTBOX_CRASH_DB";
const NATS_URL: &str = "KN_OUTBOX_CRASH_NATS";
const TENANT: &str = "KN_OUTBOX_CRASH_TENANT";
const EXIT_AFTER_ACKS: &str = "KN_OUTBOX_CRASH_EXIT_AFTER_ACKS";
const LEDGER_SQL: &str = include_str!("crash-ledger.sql");
const RECORDS: usize = 50;

// ---------------------------------------------------------------------------------------------
// Child processes
// ---------------------------------------------------------------------------------------------

/// The child side: does nothing unless started by a scenario.
#[test]
#[ignore = "the crash suite's child process; the scenarios start it"]
fn child_process() {
    let Ok(role) = std::env::var(ROLE) else {
        return;
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        match role.as_str() {
            "relay" => child_relay().await,
            "writer" => child_writer().await,
            other => panic!("unknown role {other}"),
        }
    });
}

fn child_db() -> Db {
    let url = std::env::var(DB_URL).unwrap();
    let bootstrap = kn_config::DatabaseBootstrap::from_vars([("DATABASE_URL", url)]).unwrap();
    Db::connect(&bootstrap.database, DbOptions::default()).unwrap()
}

fn child_tenant() -> TenantScope {
    let id = TenantId::parse(&std::env::var(TENANT).unwrap()).unwrap();
    TenantScope::new(id, schema_of(id))
}

fn schema_of(id: TenantId) -> SchemaName {
    SchemaName::parse(&format!("t_{}", id.as_uuid().simple())).unwrap()
}

/// A relay process until it is killed. With `KN_OUTBOX_CRASH_EXIT_AFTER_ACKS = n`, it exits
/// right after the n-th ack, before the relay deletes the row: the crash between ack and delete.
async fn child_relay() {
    let db = child_db();
    let outbox = Outbox::connect(&db).await.unwrap();
    let bootstrap = kn_config::NatsBootstrap::from_vars([("NATS_URL", std::env::var(NATS_URL).unwrap())]).unwrap();
    let nats = Nats::connect(&bootstrap.nats, "kn-outbox-crash-relay", NatsOptions::default()).unwrap();
    let publisher: Arc<dyn Publisher> = match std::env::var(EXIT_AFTER_ACKS) {
        Ok(n) => Arc::new(ExitAfterAcks {
            inner: nats,
            left: Arc::new(AtomicUsize::new(n.parse().unwrap())),
        }),
        Err(_) => Arc::new(nats),
    };
    let relay = Relay::new(&db, outbox, publisher, RelaySettings::default());
    relay.run(CancellationToken::new()).await.unwrap();
}

struct ExitAfterAcks {
    inner: Nats,
    left: Arc<AtomicUsize>,
}

impl Publisher for ExitAfterAcks {
    fn send(&self, msg: OutgoingMessage) -> BoxFuture<'_, Result<AckFuture, PublishFailure>> {
        let left = self.left.clone();
        async move {
            let ack = self.inner.send(msg).await?;
            let ack: AckFuture = async move {
                let result = ack.await;
                if result.is_ok() && left.fetch_sub(1, Ordering::SeqCst) == 1 {
                    std::process::exit(137);
                }
                result
            }
            .boxed();
            Ok(ack)
        }
        .boxed()
    }
}

/// A writer process until it is killed: one event and one ledger row per transaction.
async fn child_writer() {
    let db = child_db();
    let outbox = Outbox::connect(&db).await.unwrap();
    let scope = child_tenant();
    let mut writers = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let (db, outbox, scope) = (db.clone(), outbox.clone(), scope.clone());
        writers.spawn(async move {
            loop {
                let mut tx = db.begin_tenant(&scope, kn_db::NodeBinding::root("test")).await.unwrap();
                let msg = event(&scope, &Uuid::now_v7().to_string(), "w:0");
                sqlx::query("INSERT INTO crash_ledger (id, tenant_id) VALUES ($1, $2)")
                    .bind(msg.id)
                    .bind(scope.id().as_uuid())
                    .execute(tx.conn())
                    .await
                    .unwrap();
                let pending = outbox.enqueue(&mut tx, msg).await.unwrap();
                outbox.commit(tx, vec![pending]).await.unwrap();
            }
        });
    }
    writers.join_next().await;
}

/// A started child, killed when dropped.
struct ChildProcess(Child);

impl ChildProcess {
    fn start(role: &str, env: &[(&str, String)]) -> Self {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "child_process",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(ROLE, role);
        for (k, v) in env {
            command.env(k, v);
        }
        Self(command.spawn().unwrap())
    }

    /// SIGKILL, then reap.
    fn kill(mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }

    /// Whether it exited on its own.
    fn exited(&mut self) -> bool {
        matches!(self.0.try_wait(), Ok(Some(_)))
    }
}

impl Drop for ChildProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// ---------------------------------------------------------------------------------------------
// Parent helpers
// ---------------------------------------------------------------------------------------------

/// A pseudo-random value in `range` (no extra dependency: UUID v4 bits).
fn random(range: std::ops::Range<u64>) -> u64 {
    range.start + u64::try_from(Uuid::new_v4().as_u128() % u128::from(range.end - range.start)).unwrap()
}

fn event(scope: &TenantScope, record: &str, body: &str) -> OutboxMessage {
    let tenant = scope.id().to_string();
    OutboxMessage::new(
        Subject::new(format!("kelta.record.changed.{tenant}.orders")).unwrap(),
        body.to_owned(),
        PartitionKey::new([tenant.as_str(), "orders", record]),
    )
}

struct Setup {
    t: TestOutbox,
    scope: TenantScope,
    server: NatsServer,
    nats: Nats,
}

async fn setup(pool: PgPoolOptions, connect: PgConnectOptions) -> Setup {
    let t = TestOutbox::provision(pool, connect).await;
    t.tdb.run_as_platform(LEDGER_SQL).await;
    let scope = t.tenant("crash").await;
    let server = NatsServer::start();
    let nats = Nats::connect(&server.config(), "kn-outbox-crash", NatsOptions::default()).unwrap();
    nats.wait_connected(Duration::from_secs(10)).await.unwrap();
    kn_nats::streams::provision(&nats, &CORE_STREAMS, StreamDecl::defaults)
        .await
        .unwrap();
    Setup { t, scope, server, nats }
}

impl Setup {
    fn child_env(&self) -> Vec<(&'static str, String)> {
        let db = self.t.tdb.database();
        vec![
            (DB_URL, db.connect_url().expose().to_string()),
            (NATS_URL, self.server.url()),
            (TENANT, self.scope.id().to_string()),
        ]
    }

    fn relay(&self, extra: &[(&'static str, String)]) -> ChildProcess {
        let mut env = self.child_env();
        env.extend(extra.iter().cloned());
        ChildProcess::start("relay", &env)
    }

    /// Writes at about `per_second` for `duration` with per-record locks (like row locks), so
    /// each record's writes commit in order; a fraction `rollback` of transactions rolls back.
    /// Returns the committed and the rolled-back ids.
    async fn write_load(&self, per_second: u64, duration: Duration, rollback: f64) -> (HashSet<Uuid>, HashSet<Uuid>) {
        let committed: Arc<Mutex<HashSet<Uuid>>> = Arc::default();
        let rolled_back: Arc<Mutex<HashSet<Uuid>>> = Arc::default();
        let locks: Arc<Vec<tokio::sync::Mutex<usize>>> =
            Arc::new((0..RECORDS).map(|_| tokio::sync::Mutex::new(0)).collect());
        let writers = 10;
        let mut tasks = tokio::task::JoinSet::new();
        for w in 0..writers {
            let (t, scope) = (self.t.clone(), self.scope.clone());
            let (committed, rolled_back, locks) = (committed.clone(), rolled_back.clone(), locks.clone());
            tasks.spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_micros(1_000_000 * writers / per_second));
                let until = Instant::now() + duration;
                let mut i = 0_usize;
                while Instant::now() < until {
                    tick.tick().await;
                    i += 1;
                    let record = (usize::try_from(w).unwrap() * 13 + i * 7) % RECORDS;
                    let mut next = locks[record].lock().await;
                    let msg = event(&scope, &format!("r{record}"), &format!("{record}:{}", *next));
                    let id = msg.id;
                    let mut tx =
                        t.db.begin_tenant(&scope, kn_db::NodeBinding::root("test"))
                            .await
                            .unwrap();
                    let pending = t.outbox.enqueue(&mut tx, msg).await.unwrap();
                    if f64::from(u32::try_from(random(0..10_000)).unwrap()) < rollback * 10_000.0 {
                        drop(pending);
                        tx.rollback().await.unwrap();
                        rolled_back.lock().unwrap().insert(id);
                    } else {
                        t.outbox.commit(tx, vec![pending]).await.unwrap();
                        committed.lock().unwrap().insert(id);
                        *next += 1;
                    }
                }
            });
        }
        while let Some(done) = tasks.join_next().await {
            done.unwrap();
        }
        let committed = std::mem::take(&mut *committed.lock().unwrap());
        let rolled_back = std::mem::take(&mut *rolled_back.lock().unwrap());
        (committed, rolled_back)
    }

    async fn wait_drained(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while self.t.depth().await != (0, 0) {
            assert!(
                Instant::now() < deadline,
                "the outbox did not drain: {:?}",
                self.t.depth().await
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// Every message of `KELTA_RECORDS`: `(Nats-Msg-Id, body)`, in stream order.
    async fn stream_messages(&self) -> Vec<(Uuid, String)> {
        let js = self.nats.jetstream();
        let mut stream = js.get_stream("KELTA_RECORDS").await.unwrap();
        let total = stream.info().await.unwrap().state.messages;
        let consumer = stream
            .create_consumer(async_nats::jetstream::consumer::pull::Config {
                ack_policy: async_nats::jetstream::consumer::AckPolicy::None,
                ..Default::default()
            })
            .await
            .unwrap();
        let mut messages = consumer.messages().await.unwrap();
        let mut out = Vec::new();
        while out.len() < usize::try_from(total).unwrap() {
            let msg = tokio::time::timeout(Duration::from_secs(10), messages.next())
                .await
                .expect("the stream's messages in time")
                .unwrap()
                .unwrap();
            let id = msg
                .headers
                .as_ref()
                .and_then(|h| h.get("Nats-Msg-Id"))
                .map(|v| Uuid::parse_str(v.as_str()).unwrap())
                .unwrap();
            out.push((id, String::from_utf8(msg.payload.to_vec()).unwrap()));
        }
        out
    }

    /// The stream holds exactly `committed`, each once, none of `rolled_back`, and each
    /// record's writes in order (when `ordered`).
    async fn verify(&self, committed: &HashSet<Uuid>, rolled_back: &HashSet<Uuid>, ordered: bool) {
        let messages = self.stream_messages().await;
        let ids: Vec<Uuid> = messages.iter().map(|(id, _)| *id).collect();
        let unique: HashSet<Uuid> = ids.iter().copied().collect();
        assert_eq!(unique.len(), ids.len(), "a duplicate reached the stream");
        let lost: Vec<&Uuid> = committed.difference(&unique).collect();
        assert!(lost.is_empty(), "{} committed events lost", lost.len());
        let extra: Vec<&Uuid> = unique.difference(committed).collect();
        assert!(extra.is_empty(), "{} events nobody committed", extra.len());
        assert!(unique.is_disjoint(rolled_back), "a rolled-back write was published");
        if ordered {
            let mut last: HashMap<String, i64> = HashMap::new();
            for (_, body) in &messages {
                let (record, n) = body.split_once(':').unwrap();
                let n: i64 = n.parse().unwrap();
                let expected = last.get(record).map_or(0, |p| p + 1);
                assert_eq!(n, expected, "record {record}: write {n} where {expected} was next");
                last.insert(record.to_owned(), n);
            }
        }
        eprintln!("verified {} events", ids.len());
    }

    async fn ledger(&self) -> HashSet<Uuid> {
        let mut tx = self.t.db.begin_platform("test: crash ledger").await.unwrap();
        let ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM crash_ledger")
            .fetch_all(tx.conn())
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        ids.into_iter().collect()
    }
}

/// Runs an in-process relay until the returned token is cancelled.
fn in_process_relay(s: &Setup) -> (CancellationToken, tokio::task::JoinHandle<kn_outbox::Result<()>>) {
    let relay = Relay::new(
        &s.t.db,
        s.t.outbox.clone(),
        Arc::new(s.nats.clone()),
        RelaySettings::default(),
    );
    let cancel = CancellationToken::new();
    let token = cancel.clone();
    (cancel, tokio::spawn(async move { relay.run(token).await }))
}

// ---------------------------------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------------------------------

/// C1: two relay processes, each killed with SIGKILL every 1–3 s and restarted, under 1k
/// writes/s for 30 s.
#[sqlx::test(migrations = false)]
#[ignore = "crash suite: nightly"]
async fn crash_relay_kill9(pool: PgPoolOptions, connect: PgConnectOptions) {
    let s = setup(pool, connect).await;
    let stop = CancellationToken::new();
    let kills = Arc::new(AtomicUsize::new(0));
    let mut slots = Vec::new();
    for _ in 0..2 {
        let (env, stop, kills) = (s.child_env(), stop.clone(), kills.clone());
        slots.push(tokio::spawn(async move {
            while !stop.is_cancelled() {
                let child = ChildProcess::start("relay", &env);
                tokio::time::sleep(Duration::from_millis(random(1000..3000))).await;
                child.kill();
                kills.fetch_add(1, Ordering::SeqCst);
            }
        }));
    }
    let (committed, rolled_back) = s.write_load(1000, Duration::from_secs(30), 0.0).await;
    stop.cancel();
    for slot in slots {
        slot.await.unwrap();
    }
    let survivor = s.relay(&[]);
    s.wait_drained(Duration::from_secs(60)).await;
    survivor.kill();
    eprintln!("relay kills: {}", kills.load(Ordering::SeqCst));
    s.verify(&committed, &rolled_back, true).await;
}

/// C2: relays that exit right after an ack, before the delete, again and again; the stream's
/// duplicate window drops every re-publish.
#[sqlx::test(migrations = false)]
#[ignore = "crash suite: nightly"]
async fn crash_between_ack_and_delete(pool: PgPoolOptions, connect: PgConnectOptions) {
    let s = setup(pool, connect).await;
    let stop = CancellationToken::new();
    let exits = Arc::new(AtomicUsize::new(0));
    let slot = {
        let (env, stop, exits) = (s.child_env(), stop.clone(), exits.clone());
        tokio::spawn(async move {
            while !stop.is_cancelled() {
                let mut extra = env.clone();
                extra.push((EXIT_AFTER_ACKS, random(1..400).to_string()));
                let mut child = ChildProcess::start("relay", &extra);
                let started = Instant::now();
                while !child.exited() && started.elapsed() < Duration::from_secs(5) && !stop.is_cancelled() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                if child.exited() {
                    exits.fetch_add(1, Ordering::SeqCst);
                }
                child.kill();
            }
        })
    };
    let (committed, rolled_back) = s.write_load(1000, Duration::from_secs(20), 0.0).await;
    stop.cancel();
    slot.await.unwrap();
    let survivor = s.relay(&[]);
    s.wait_drained(Duration::from_secs(60)).await;
    survivor.kill();
    let exits = exits.load(Ordering::SeqCst);
    eprintln!("exits between ack and delete: {exits}");
    assert!(exits > 0, "no relay exited between an ack and its delete");
    s.verify(&committed, &rolled_back, true).await;
}

/// C1: the writer process killed with SIGKILL every 1–3 s and restarted, for 20 s; its open
/// transactions abort, so the ledger of committed writes is the truth.
#[sqlx::test(migrations = false)]
#[ignore = "crash suite: nightly"]
async fn crash_writer_kill(pool: PgPoolOptions, connect: PgConnectOptions) {
    let s = setup(pool, connect).await;
    let (cancel, relay) = in_process_relay(&s);
    let until = Instant::now() + Duration::from_secs(20);
    let mut kills = 0;
    while Instant::now() < until {
        let writer = ChildProcess::start("writer", &s.child_env());
        tokio::time::sleep(Duration::from_millis(random(1000..3000))).await;
        writer.kill();
        kills += 1;
    }
    s.wait_drained(Duration::from_secs(60)).await;
    cancel.cancel();
    relay.await.unwrap().unwrap();
    let committed = s.ledger().await;
    eprintln!("writer kills: {kills}, committed writes: {}", committed.len());
    assert!(!committed.is_empty());
    s.verify(&committed, &HashSet::new(), false).await;
}

/// C1: a write load where a fifth of the transactions roll back after enqueuing.
#[sqlx::test(migrations = false)]
#[ignore = "crash suite: nightly"]
async fn rollback_mix(pool: PgPoolOptions, connect: PgConnectOptions) {
    let s = setup(pool, connect).await;
    let (cancel, relay) = in_process_relay(&s);
    let (committed, rolled_back) = s.write_load(1000, Duration::from_secs(10), 0.2).await;
    s.wait_drained(Duration::from_secs(60)).await;
    cancel.cancel();
    relay.await.unwrap().unwrap();
    assert!(!rolled_back.is_empty());
    s.verify(&committed, &rolled_back, true).await;
}

/// C3: NATS killed with SIGKILL twice under load (down 8 s, then 3 s). Writes never stop;
/// their events wait in the outbox and arrive afterwards, in per-record order.
#[sqlx::test(migrations = false)]
#[ignore = "crash suite: nightly"]
async fn crash_nats_kill(pool: PgPoolOptions, connect: PgConnectOptions) {
    let s = setup(pool, connect).await;
    let relays = [s.relay(&[]), s.relay(&[])];
    let load = s.write_load(1000, Duration::from_secs(30), 0.0);
    let outages = async {
        for (at, down) in [(Duration::from_secs(5), 8), (Duration::from_secs(5), 3)] {
            tokio::time::sleep(at).await;
            s.server.kill();
            tokio::time::sleep(Duration::from_secs(down)).await;
            s.server.start_again();
        }
    };
    let ((committed, rolled_back), ()) = tokio::join!(load, outages);
    s.nats.wait_connected(Duration::from_secs(15)).await.unwrap();
    s.wait_drained(Duration::from_secs(120)).await;
    for relay in relays {
        relay.kill();
    }
    s.verify(&committed, &rolled_back, true).await;
}
