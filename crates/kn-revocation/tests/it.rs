//! The view against a real NATS server (Docker).
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use kn_db::{SchemaName, TenantScope};
use kn_nats::buckets::{self, CORE_BUCKETS, KN_REVOCATIONS};
use kn_nats::streams::Provisioned;
use kn_nats::testing::NatsServer;
use kn_nats::{Nats, NatsOptions};
use kn_outbox::testing::TestOutbox;
use kn_outbox::{Outbox, Relay, RelaySettings};
use kn_revocation::{Marker, RevocationView, enqueue_access_revoked, jwt_key, now_ms};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

async fn connect(server: &NatsServer) -> Nats {
    let options = NatsOptions {
        reconnect_delay: Duration::from_millis(200),
        ..NatsOptions::default()
    };
    let nats = Nats::connect(&server.config(), "kn-revocation-test", options).unwrap();
    nats.wait_connected(Duration::from_secs(10)).await.unwrap();
    nats
}

fn marker(ttl: Duration) -> Bytes {
    let now = now_ms();
    let body = Marker {
        revoked_at_ms: now,
        expires_at_ms: now + i64::try_from(ttl.as_millis()).unwrap(),
    };
    Bytes::from(serde_json::to_vec(&body).unwrap())
}

/// Writes a marker, retrying while the server is coming back.
async fn write(nats: &Nats, key: &str, ttl: Duration) {
    let mut last = String::new();
    for _ in 0..60 {
        match nats.jetstream().get_key_value(KN_REVOCATIONS.name).await {
            Ok(kv) => match kv.create_with_ttl(key, marker(ttl), ttl).await {
                Ok(_) => return,
                Err(e) => last = e.to_string(),
            },
            Err(e) => last = e.to_string(),
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("cannot write {key}: {last}");
}

async fn eventually(view: &RevocationView, key: &str) {
    for _ in 0..200 {
        if view.is_revoked(key, now_ms()) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{key} never reached the view");
}

#[tokio::test]
async fn provision_creates_the_bucket_once_and_check_passes() {
    let server = NatsServer::start();
    let nats = connect(&server).await;
    assert!(buckets::check(&nats, &CORE_BUCKETS, "kn migrate").await.is_err());
    let first = buckets::provision(&nats, &CORE_BUCKETS).await.unwrap();
    assert_eq!(first, [Provisioned::Created("KN_REVOCATIONS".into())]);
    let second = buckets::provision(&nats, &CORE_BUCKETS).await.unwrap();
    assert_eq!(second, [Provisioned::Unchanged("KN_REVOCATIONS".into())]);
    buckets::check(&nats, &CORE_BUCKETS, "kn migrate").await.unwrap();
    // Per-key TTL is allowed.
    write(&nats, "j.ttl", Duration::from_secs(60)).await;
}

#[tokio::test]
async fn replay_fails_without_the_bucket() {
    let server = NatsServer::start();
    let nats = connect(&server).await;
    let error = RevocationView::new().replay(&nats).await.unwrap_err();
    assert!(error.to_string().contains("kn migrate"), "{error}");
}

#[tokio::test]
async fn replays_then_follows_and_survives_a_server_restart() {
    let server = NatsServer::start();
    let nats = connect(&server).await;
    buckets::provision(&nats, &CORE_BUCKETS).await.unwrap();

    // An empty bucket replays at once.
    let empty = RevocationView::new();
    drop(empty.replay(&nats).await.unwrap());

    for i in 0..50 {
        write(&nats, &jwt_key(&format!("before-{i}")), Duration::from_secs(600)).await;
    }
    let view = RevocationView::new();
    let follower = view.replay(&nats).await.unwrap();
    assert_eq!(view.len(), 50);
    assert!(view.is_revoked("j.before-49", now_ms()));

    let cancel = CancellationToken::new();
    let task = tokio::spawn(follower.run(nats.clone(), cancel.clone()));
    write(&nats, "j.live", Duration::from_secs(600)).await;
    eventually(&view, "j.live").await;
    assert!(view.staleness() < Duration::from_secs(5));

    // The file store survives the restart; the follower recreates its watch on reconnect.
    server.restart();
    nats.wait_connected(Duration::from_secs(30)).await.unwrap();
    write(&nats, "j.after-restart", Duration::from_secs(600)).await;
    eventually(&view, "j.after-restart").await;
    assert!(view.is_revoked("j.before-0", now_ms()));

    cancel.cancel();
    task.await.unwrap();
}

// ---------------------------------------------------------------------------------------------
// The writer: outbox → relay → bucket → view (spec p1/09b C10, C18)
// ---------------------------------------------------------------------------------------------

/// A module's own outbox (as kn-identity's), its relay publishing to a real server, and a
/// following view.
struct Pipeline {
    t: TestOutbox,
    scope: TenantScope,
    outbox: Outbox,
    nats: Nats,
    view: RevocationView,
    cancel: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
    _server: NatsServer,
}

impl Pipeline {
    async fn start(pool: PgPoolOptions, connect_options: PgConnectOptions) -> Self {
        let t = TestOutbox::provision(pool, connect_options).await;
        let scope = t.tenant("acme").await;
        let outbox = t.module_outbox(&SchemaName::parse("mod_rev").unwrap()).await;
        let server = NatsServer::start();
        let nats = connect(&server).await;
        buckets::provision(&nats, &CORE_BUCKETS).await.unwrap();
        let view = RevocationView::new();
        let follower = view.replay(&nats).await.unwrap();
        let cancel = CancellationToken::new();
        let relay = Relay::new(
            &t.db,
            outbox.clone(),
            Arc::new(nats.clone()),
            RelaySettings {
                tasks: 1,
                poll: Duration::from_millis(50),
                ..RelaySettings::default()
            },
        );
        let token = cancel.clone();
        let relay_task = tokio::spawn(async move { relay.run(token).await.unwrap() });
        let follower_task = tokio::spawn(follower.run(nats.clone(), cancel.clone()));
        Self {
            t,
            scope,
            outbox,
            nats,
            view,
            cancel,
            tasks: vec![relay_task, follower_task],
            _server: server,
        }
    }

    /// Opens a tenant transaction and reads its `now()` in epoch milliseconds.
    async fn begin(&self) -> (kn_db::TenantTx<'_>, i64) {
        let mut tx = self
            .t
            .db
            .begin_tenant(&self.scope, kn_db::NodeBinding::root("test"))
            .await
            .unwrap();
        let now: i64 = sqlx::query_scalar("SELECT (extract(epoch FROM now()) * 1000)::bigint")
            .fetch_one(tx.conn())
            .await
            .unwrap();
        (tx, now)
    }

    async fn revoke(&self, jti: Uuid, expires_in_ms: i64) -> i64 {
        let (mut tx, now) = self.begin().await;
        let pending = enqueue_access_revoked(&self.outbox, &mut tx, jti, now + expires_in_ms, now)
            .await
            .unwrap();
        self.outbox.commit(tx, vec![pending]).await.unwrap();
        now
    }

    async fn drained(&self) {
        for _ in 0..200 {
            if self.t.depth_in(self.outbox.schema()).await == (0, 0) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("the module outbox never drained");
    }

    async fn stop(self) {
        self.cancel.cancel();
        for task in self.tasks {
            task.await.unwrap();
        }
    }
}

fn key_of(jti: Uuid) -> String {
    jwt_key(&jti.hyphenated().to_string())
}

#[sqlx::test(migrations = false)]
async fn marker_reaches_the_view_after_commit(pool: PgPoolOptions, connect_options: PgConnectOptions) {
    let p = Pipeline::start(pool, connect_options).await;
    let jti = Uuid::now_v7();
    let (mut tx, now) = p.begin().await;
    let pending = enqueue_access_revoked(&p.outbox, &mut tx, jti, now + 3_600_000, now)
        .await
        .unwrap();
    // Not before the commit: the relay sees only committed rows.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!p.view.is_revoked(&key_of(jti), now_ms()));
    let committed = std::time::Instant::now();
    p.outbox.commit(tx, vec![pending]).await.unwrap();
    eventually(&p.view, &key_of(jti)).await;
    assert!(
        committed.elapsed() < Duration::from_secs(1),
        "{:?}",
        committed.elapsed()
    );
    // Core's outbox is untouched: markers never queue behind core's events.
    assert_eq!(p.t.depth().await, (0, 0));
    p.stop().await;
}

#[sqlx::test(migrations = false)]
async fn rollback_publishes_nothing(pool: PgPoolOptions, connect_options: PgConnectOptions) {
    let p = Pipeline::start(pool, connect_options).await;
    let rolled_back = Uuid::now_v7();
    let (mut tx, now) = p.begin().await;
    let pending = enqueue_access_revoked(&p.outbox, &mut tx, rolled_back, now + 3_600_000, now)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    drop(pending); // its transaction rolled back: nothing to commit
    // A later marker in the same partition order is the barrier.
    let committed = Uuid::now_v7();
    p.revoke(committed, 3_600_000).await;
    eventually(&p.view, &key_of(committed)).await;
    p.drained().await;
    assert!(!p.view.is_revoked(&key_of(rolled_back), now_ms()));
    let kv = p.nats.jetstream().get_key_value(KN_REVOCATIONS.name).await.unwrap();
    assert!(kv.get(key_of(rolled_back)).await.unwrap().is_none());
    p.stop().await;
}

#[sqlx::test(migrations = false)]
async fn marker_ttl_is_exp_plus_margin(pool: PgPoolOptions, connect_options: PgConnectOptions) {
    let p = Pipeline::start(pool, connect_options).await;
    let jti = Uuid::now_v7();
    let now = p.revoke(jti, 60_000).await;
    eventually(&p.view, &key_of(jti)).await;
    let stream = p.nats.jetstream().get_stream("KV_KN_REVOCATIONS").await.unwrap();
    let subject = format!("$KV.KN_REVOCATIONS.{}", key_of(jti));
    let msg = stream.get_last_raw_message_by_subject(&subject).await.unwrap();
    assert_eq!(
        msg.headers.get("Nats-TTL").map(|v| v.as_str().to_owned()),
        Some("180s".to_owned())
    );
    let marker: Marker = serde_json::from_slice(&msg.payload).unwrap();
    assert_eq!(
        marker,
        Marker {
            revoked_at_ms: now,
            expires_at_ms: now + 60_000 + 120_000,
        }
    );

    // A token already past its expiry and the margin: TTL 1 s, which the server accepts, so
    // the relay does not stall on it.
    let past = Uuid::now_v7();
    p.revoke(past, -600_000).await;
    p.drained().await;
    let later = Uuid::now_v7();
    p.revoke(later, 3_600_000).await;
    eventually(&p.view, &key_of(later)).await;
    p.stop().await;
}
