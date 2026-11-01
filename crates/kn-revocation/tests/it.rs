//! The view against a real NATS server (Docker).
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::time::Duration;

use bytes::Bytes;
use kn_nats::buckets::{self, CORE_BUCKETS, KN_REVOCATIONS};
use kn_nats::streams::Provisioned;
use kn_nats::testing::NatsServer;
use kn_nats::{Nats, NatsOptions};
use kn_revocation::{Marker, RevocationView, jwt_key, now_ms};
use tokio_util::sync::CancellationToken;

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
