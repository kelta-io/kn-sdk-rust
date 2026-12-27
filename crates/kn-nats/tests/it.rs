//! Integration tests against a NATS server in Docker (spec p1/05 §6: R15, R18, R19, C15, C17).

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::collections::BTreeMap;
use std::time::Duration;

use kn_db::TenantId;
use kn_nats::config::{ConfigChange, ConfigChanged};
use kn_nats::streams::{CORE_STREAMS, KELTA_RECORDS, KN_CONFIG, KN_INVAL, Provisioned, StreamValues};
use kn_nats::testing::{NatsServer, SharedNats};
use kn_nats::{
    Broadcast, BroadcastSettings, Delivery, EventContext, Nats, NatsOptions, Owner, PlatformEvent, StreamDecl, Tenancy,
    event_types,
};
use kn_outbox::{OutgoingMessage, Publisher as _};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

fn quick() -> BroadcastSettings {
    BroadcastSettings {
        idle_heartbeat: Duration::from_secs(1),
        subscribe_retry: Duration::from_millis(100),
    }
}

async fn connect(server: &NatsServer, name: &str) -> Nats {
    let nats = Nats::connect(
        &server.config(),
        name,
        NatsOptions {
            reconnect_delay: Duration::from_millis(200),
            ..NatsOptions::default()
        },
    )
    .unwrap();
    nats.wait_connected(Duration::from_secs(10)).await.unwrap();
    nats
}

async fn provision(nats: &Nats) {
    kn_nats::streams::provision(nats, &CORE_STREAMS, StreamDecl::defaults)
        .await
        .unwrap();
}

/// Publishes a tenant config event the way the relay does: through the `Publisher` impl, with
/// the relay's headers.
async fn publish_config(nats: &Nats, tenant: TenantId, collection: &str) -> Uuid {
    let event = PlatformEvent::new(
        event_types::CONFIG_CHANGED,
        Some(tenant.as_uuid()),
        &EventContext::default(),
        ConfigChanged {
            collection: collection.into(),
            record_id: Uuid::now_v7(),
            change: ConfigChange::Updated,
            version: Some(3),
            changed_fields: vec!["label".into()],
            parents: BTreeMap::new(),
        },
    );
    let msg = OutgoingMessage {
        subject: kn_nats::config::subject(collection, Some(tenant)),
        headers: vec![
            ("Nats-Msg-Id".into(), event.event_id.to_string()),
            ("X-Tenant-Id".into(), tenant.to_string()),
            ("X-Org-Node-Id".into(), tenant.to_string()),
            ("Kelta-Outbox-Seq".into(), "1".into()),
        ],
        payload: event.to_bytes().unwrap().into(),
        id: event.event_id,
    };
    let ack = nats.send(msg).await.unwrap();
    ack.await.unwrap();
    event.event_id
}

async fn next(broadcast: &mut Broadcast, cancel: &CancellationToken) -> Delivery {
    tokio::time::timeout(Duration::from_secs(15), broadcast.next(cancel))
        .await
        .expect("a delivery in time")
        .expect("not cancelled")
}

fn message_id(delivery: &Delivery) -> Option<Uuid> {
    match delivery {
        Delivery::Message(received) => received.message_id,
        Delivery::Reloaded => None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn broadcast_reaches_every_process() {
    let server = NatsServer::start();
    let (a, b, writer) = (
        connect(&server, "process-a").await,
        connect(&server, "process-b").await,
        connect(&server, "writer").await,
    );
    provision(&writer).await;
    let cancel = CancellationToken::new();
    let filters = || vec!["kn.config.fields.>".to_owned()];
    let mut first = Broadcast::subscribe(&a, KN_CONFIG, filters(), "config", quick(), &cancel)
        .await
        .unwrap();
    let mut second = Broadcast::subscribe(&b, KN_CONFIG, filters(), "config", quick(), &cancel)
        .await
        .unwrap();

    let tenant = TenantId::generate();
    publish_config(&writer, tenant, "layouts").await; // not subscribed: filtered out
    let id = publish_config(&writer, tenant, "fields").await;
    for broadcast in [&mut first, &mut second] {
        let delivery = next(broadcast, &cancel).await;
        assert_eq!(message_id(&delivery), Some(id), "{delivery:?}");
        let Delivery::Message(received) = delivery else {
            unreachable!()
        };
        assert_eq!(received.owner, Owner::Tenant(tenant));
        assert_eq!(received.outbox_seq, Some(1));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn messages_already_held_are_stamped_when_the_first_is_taken() {
    // A handler that is slower than the burst still learns how early each message was here, so
    // a settings follower can skip the ones its next registry read already covers.
    let server = NatsServer::start();
    let (reader, writer) = (connect(&server, "reader").await, connect(&server, "writer").await);
    provision(&writer).await;
    let cancel = CancellationToken::new();
    let mut broadcast = Broadcast::subscribe(&reader, KN_CONFIG, vec!["kn.config.>".into()], "cfg", quick(), &cancel)
        .await
        .unwrap();
    let tenant = TenantId::generate();
    // The pull starts on the first poll: take one message so the consumer is running, as a
    // follower's is.
    let warm = publish_config(&writer, tenant, "fields").await;
    assert_eq!(message_id(&next(&mut broadcast, &cancel).await), Some(warm));
    let mut ids = Vec::new();
    for _ in 0..20 {
        ids.push(publish_config(&writer, tenant, "fields").await);
    }
    tokio::time::sleep(Duration::from_millis(500)).await; // the burst reaches the client

    let (first, _) = tokio::time::timeout(Duration::from_secs(15), broadcast.next_stamped(&cancel))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(message_id(&first), Some(ids[0]));
    let taken = std::time::Instant::now();
    tokio::time::sleep(Duration::from_millis(50)).await; // a slow handler
    for id in &ids[1..] {
        let (delivery, held) = tokio::time::timeout(Duration::from_secs(15), broadcast.next_stamped(&cancel))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(message_id(&delivery), Some(*id), "in order");
        assert!(
            held <= taken,
            "held since the first was taken, not since it is handed out"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn next_held_takes_only_what_is_here() {
    // Kn-dev spec p9/05 R19: realtime delivery batches the events queued behind the one it
    // handles. `next_held` hands them out in order and never waits for the server.
    let server = NatsServer::start();
    let (reader, writer) = (connect(&server, "reader").await, connect(&server, "writer").await);
    provision(&writer).await;
    let cancel = CancellationToken::new();
    let mut broadcast = Broadcast::subscribe(&reader, KN_CONFIG, vec!["kn.config.>".into()], "cfg", quick(), &cancel)
        .await
        .unwrap();
    let tenant = TenantId::generate();
    let warm = publish_config(&writer, tenant, "fields").await;
    assert_eq!(message_id(&next(&mut broadcast, &cancel).await), Some(warm));
    let quick_held = Duration::from_millis(100);
    let nothing = tokio::time::timeout(quick_held, broadcast.next_held(&cancel)).await;
    assert!(matches!(nothing, Ok(None)), "nothing held: None at once");

    let mut ids = Vec::new();
    for _ in 0..20 {
        ids.push(publish_config(&writer, tenant, "fields").await);
    }
    tokio::time::sleep(Duration::from_millis(500)).await; // the burst reaches the client
    assert_eq!(message_id(&next(&mut broadcast, &cancel).await), Some(ids[0]));
    for id in &ids[1..] {
        let delivery = tokio::time::timeout(quick_held, broadcast.next_held(&cancel))
            .await
            .unwrap()
            .expect("held");
        assert_eq!(message_id(&delivery), Some(*id), "in order");
    }
    let nothing = tokio::time::timeout(quick_held, broadcast.next_held(&cancel)).await;
    assert!(matches!(nothing, Ok(None)), "the burst is taken: None at once");
    let later = publish_config(&writer, tenant, "fields").await;
    assert_eq!(message_id(&next(&mut broadcast, &cancel).await), Some(later));
}

#[tokio::test(flavor = "multi_thread")]
async fn subscribe_retries_until_stream_exists() {
    let server = NatsServer::start();
    let nats = connect(&server, "late").await;
    let cancel = CancellationToken::new();
    let subscribing = {
        let (nats, cancel) = (nats.clone(), cancel.clone());
        tokio::spawn(async move {
            Broadcast::subscribe(&nats, KN_CONFIG, vec!["kn.config.>".into()], "late", quick(), &cancel).await
        })
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!subscribing.is_finished(), "no stream yet: it keeps retrying");
    provision(&nats).await;
    let mut broadcast = tokio::time::timeout(Duration::from_secs(5), subscribing)
        .await
        .expect("subscribed once the stream exists")
        .unwrap()
        .unwrap();
    let id = publish_config(&nats, TenantId::generate(), "fields").await;
    assert_eq!(message_id(&next(&mut broadcast, &cancel).await), Some(id));

    // Cancelled before the stream exists: it gives up.
    let other = CancellationToken::new();
    other.cancel();
    let missing = StreamDecl {
        name: "KN_MISSING",
        subjects: &["kn.missing.>"],
        tenancy: &[("kn.missing.>", Tenancy::Platform)],
        max_age: Duration::from_secs(60),
        duplicate_window: Duration::from_secs(60),
    };
    assert!(
        Broadcast::subscribe(&nats, missing, vec!["kn.missing.>".into()], "gone", quick(), &other)
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn reconnects_after_server_restart() {
    let server = NatsServer::start();
    let nats = connect(&server, "survivor").await;
    provision(&nats).await;
    let server = tokio::task::spawn_blocking(move || {
        server.restart();
        server
    })
    .await
    .unwrap();
    nats.wait_connected(Duration::from_secs(15)).await.unwrap();
    // The stream survived (file storage) and the same client publishes again.
    publish_config(&nats, TenantId::generate(), "fields").await;
    drop(server);
}

#[tokio::test(flavor = "multi_thread")]
async fn broadcast_recreates_after_nats_restart_and_reloads() {
    let server = NatsServer::start();
    let (reader, writer) = (connect(&server, "reader").await, connect(&server, "writer").await);
    provision(&writer).await;
    let cancel = CancellationToken::new();
    let mut broadcast = Broadcast::subscribe(&reader, KN_CONFIG, vec!["kn.config.>".into()], "cfg", quick(), &cancel)
        .await
        .unwrap();
    let tenant = TenantId::generate();
    let first = publish_config(&writer, tenant, "fields").await;
    assert_eq!(message_id(&next(&mut broadcast, &cancel).await), Some(first));

    // The ephemeral consumer is in memory: a restart loses it.
    let server = tokio::task::spawn_blocking(move || {
        server.restart();
        server
    })
    .await
    .unwrap();
    writer.wait_connected(Duration::from_secs(15)).await.unwrap();
    let second = publish_config(&writer, tenant, "fields").await;

    let mut reloaded = 0;
    loop {
        match next(&mut broadcast, &cancel).await {
            Delivery::Reloaded => reloaded += 1,
            Delivery::Message(received) => {
                assert_eq!(
                    received.message_id,
                    Some(second),
                    "resumes after the last message it saw"
                );
                break;
            }
        }
    }
    assert!(reloaded >= 1, "the handler is told to rebuild before the next message");
    drop(server);
}

/// A failed handler is told to rebuild: after a handler error the next delivery is `reloaded`,
/// then the messages after the failed one (build 2026-11-01).
#[tokio::test(flavor = "multi_thread")]
async fn handler_error_delivers_reloaded_next() {
    let server = NatsServer::start();
    let (reader, writer) = (connect(&server, "reader").await, connect(&server, "writer").await);
    provision(&writer).await;
    let cancel = CancellationToken::new();
    let broadcast = Broadcast::subscribe(&reader, KN_CONFIG, vec!["kn.config.>".into()], "cfg", quick(), &cancel)
        .await
        .unwrap();
    let (seen, mut deliveries) = tokio::sync::mpsc::unbounded_channel();
    let running = tokio::spawn(broadcast.run(cancel.clone(), move |delivery: Delivery| {
        let failed = matches!(delivery, Delivery::Message(_));
        seen.send(message_id(&delivery)).unwrap();
        async move { if failed { Err("apply failed") } else { Ok(()) } }
    }));
    let tenant = TenantId::generate();
    let first = publish_config(&writer, tenant, "fields").await;
    let mut next_seen = async || {
        tokio::time::timeout(Duration::from_secs(15), deliveries.recv())
            .await
            .expect("a delivery")
            .expect("the handler runs")
    };
    assert_eq!(next_seen().await, Some(first));
    assert_eq!(next_seen().await, None, "a reloaded delivery follows the failure");
    let second = publish_config(&writer, tenant, "fields").await;
    assert_eq!(next_seen().await, Some(second));
    cancel.cancel();
    running.await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn provision_creates_updates_and_checks() {
    let server = NatsServer::start();
    let nats = connect(&server, "kn-core-migrate").await;
    let error = kn_nats::streams::check(&nats, &CORE_STREAMS, "kn migrate")
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("run `kn migrate`"), "{error}");

    let created = kn_nats::streams::provision(&nats, &CORE_STREAMS, StreamDecl::defaults)
        .await
        .unwrap();
    assert!(
        created.iter().all(|p| matches!(p, Provisioned::Created(_))),
        "{created:?}"
    );
    kn_nats::streams::check(&nats, &CORE_STREAMS, "kn-core migrate")
        .await
        .unwrap();
    let again = kn_nats::streams::provision(&nats, &CORE_STREAMS, StreamDecl::defaults)
        .await
        .unwrap();
    assert!(
        again.iter().all(|p| matches!(p, Provisioned::Unchanged(_))),
        "{again:?}"
    );

    // A changed setting updates the stream in place.
    let longer = |decl: &StreamDecl| {
        if decl.name == KN_INVAL.name {
            StreamValues {
                max_age: Duration::from_secs(600),
                duplicate_window: Duration::from_secs(120),
            }
        } else {
            decl.defaults()
        }
    };
    let updated = kn_nats::streams::provision(&nats, &CORE_STREAMS, longer).await.unwrap();
    assert!(
        updated.contains(&Provisioned::Updated("KN_INVAL".into())),
        "{updated:?}"
    );
    let mut stream = nats.jetstream().get_stream("KN_INVAL").await.unwrap();
    assert_eq!(stream.info().await.unwrap().config.max_age, Duration::from_secs(600));
}

/// kn-dev spec p9/12 R54: a deployment whose `KELTA_RECORDS` holds only the record changes
/// gains `kelta.record.purged.>` and `kelta.record.erased.>` on the next migrate, in place, its
/// messages kept; `serve`'s check refuses the old shape until then.
#[tokio::test(flavor = "multi_thread")]
async fn provision_adds_new_subjects_to_an_existing_stream() {
    let server = NatsServer::start();
    let nats = connect(&server, "kn-core-migrate").await;
    let mut old = KELTA_RECORDS.config(KELTA_RECORDS.defaults()).unwrap();
    old.subjects = vec!["kelta.record.changed.>".to_owned()];
    nats.jetstream().create_stream(old).await.unwrap();
    nats.jetstream()
        .publish("kelta.record.changed.t.cases", "x".into())
        .await
        .unwrap()
        .await
        .unwrap();
    let error = kn_nats::streams::check(&nats, &[KELTA_RECORDS], "kn migrate")
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("KELTA_RECORDS"), "{error}");

    let done = kn_nats::streams::provision(&nats, &[KELTA_RECORDS], StreamDecl::defaults)
        .await
        .unwrap();
    assert_eq!(done, [Provisioned::Updated("KELTA_RECORDS".into())]);
    kn_nats::streams::check(&nats, &[KELTA_RECORDS], "kn migrate")
        .await
        .unwrap();
    let mut stream = nats.jetstream().get_stream("KELTA_RECORDS").await.unwrap();
    let info = stream.info().await.unwrap();
    assert_eq!(info.config.subjects, KELTA_RECORDS.subjects);
    assert_eq!(info.state.messages, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn provision_fails_on_immutable_mismatch() {
    let server = NatsServer::start();
    let nats = connect(&server, "kn-core-migrate").await;
    const DECL: StreamDecl = StreamDecl {
        name: "KN_TEST",
        subjects: &["kn.test.>"],
        tenancy: &[("kn.test.>", Tenancy::Platform)],
        max_age: Duration::from_secs(3600),
        duplicate_window: Duration::from_secs(120),
    };
    nats.jetstream()
        .create_stream(async_nats::jetstream::stream::Config {
            name: "KN_TEST".into(),
            subjects: vec!["kn.test.>".into()],
            storage: async_nats::jetstream::stream::StorageType::Memory,
            ..Default::default()
        })
        .await
        .unwrap();
    let error = kn_nats::streams::provision(&nats, &[DECL, KN_CONFIG], StreamDecl::defaults)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("KN_TEST"), "{error}");
    assert!(
        error.contains("Memory") && error.contains("File"),
        "names both values: {error}"
    );
    // The other stream was still provisioned.
    kn_nats::streams::check(&nats, &[KN_CONFIG], "kn-core migrate")
        .await
        .unwrap();
}

/// P2/14: loss closes authorization at the observed disconnect transition, before a
/// consumer is polled again or can deliver its eventual reloaded notification.
#[tokio::test(flavor = "multi_thread")]
async fn follower_loss_invalidates_before_reconnect_or_reload_delivery() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let server = NatsServer::start();
    let reader = connect(&server, "authorization-follower").await;
    provision(&reader).await;
    let cancel = CancellationToken::new();
    let invalid = Arc::new(AtomicBool::new(false));
    let observed = Arc::new(tokio::sync::Notify::new());
    let (flag, signal) = (invalid.clone(), observed.clone());
    let mut broadcast = Broadcast::subscribe(
        &reader,
        KN_CONFIG,
        vec!["kn.config.>".into()],
        "authorization",
        quick(),
        &cancel,
    )
    .await
    .unwrap()
    .with_invalidation(Arc::new(move || {
        flag.store(true, Ordering::SeqCst);
        signal.notify_one();
    }));
    let server = tokio::task::spawn_blocking(move || {
        server.stop();
        server
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(10), observed.notified())
        .await
        .unwrap();
    assert!(
        invalid.load(Ordering::SeqCst),
        "loss hook runs without polling the consumer for Reloaded"
    );
    let server = tokio::task::spawn_blocking(move || {
        server.start_again();
        server
    })
    .await
    .unwrap();
    reader.wait_connected(Duration::from_secs(15)).await.unwrap();
    assert!(matches!(next(&mut broadcast, &cancel).await, Delivery::Reloaded));
    assert!(
        invalid.load(Ordering::SeqCst),
        "reconnect does not automatically restore admission"
    );
    drop(server);
}

#[tokio::test(flavor = "multi_thread")]
async fn explicit_initial_config_reload_retries_before_ready_callback_and_queued_rows() {
    use kn_nats::config::ConfigDispatcher;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let server = NatsServer::start();
    let nats = connect(&server, "initial-config-reload").await;
    provision(&nats).await;
    let cancel = CancellationToken::new();
    let (sent, mut received) = tokio::sync::mpsc::unbounded_channel();
    let attempts = Arc::new(AtomicUsize::new(0));
    let dispatcher = ConfigDispatcher::new().on("fields", {
        let sent = sent.clone();
        move |delivery| {
            let (sent, attempts) = (sent.clone(), attempts.clone());
            async move {
                if delivery.is_reloaded() {
                    sent.send("reload").unwrap();
                    if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                        return Err(std::io::Error::other("first initial load fails").into());
                    }
                } else {
                    sent.send("row").unwrap();
                }
                Ok(())
            }
        }
    });
    let subscription = dispatcher
        .subscribe(&nats, "initial-config", quick(), &cancel)
        .await
        .unwrap()
        .with_initial_reload()
        .with_resynchronized(Arc::new(move || sent.send("ready").unwrap()));
    publish_config(&nats, TenantId::generate(), "fields").await;
    let stop = cancel.clone();
    let runner = tokio::spawn(async move { subscription.run(stop).await });
    for expected in ["reload", "reload", "ready", "row"] {
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(10), received.recv())
                .await
                .unwrap(),
            Some(expected)
        );
    }
    cancel.cancel();
    runner.await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn shared_fixture_bridge_keeps_servers_storage_and_lifecycle_independent() {
    let (first, second) = std::thread::scope(|scope| {
        let first = scope.spawn(NatsServer::start);
        let second = scope.spawn(NatsServer::start);
        (first.join().unwrap(), second.join().unwrap())
    });
    // Host gateway is shared, but each ready endpoint has its own verified NATS identity.
    let host = |server: &NatsServer| server.url().rsplit_once(':').unwrap().0.to_owned();
    let id = |server: &NatsServer| {
        serde_json::from_str::<serde_json::Value>(&server.monitor_get("/varz").unwrap()).unwrap()["server_id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(host(&first), host(&second));
    assert_ne!(first.url(), second.url());
    assert_ne!(id(&first), id(&second));
    let second_id = id(&second);
    let a = connect(&first, "fixture-a").await;
    let b = connect(&second, "fixture-b").await;
    provision(&a).await;
    provision(&b).await;
    publish_config(&a, TenantId::generate(), "fields").await;
    let mut a_stream = a.jetstream().get_stream("KN_CONFIG").await.unwrap();
    let mut b_stream = b.jetstream().get_stream("KN_CONFIG").await.unwrap();
    assert_eq!(a_stream.info().await.unwrap().state.messages, 1);
    assert_eq!(b_stream.info().await.unwrap().state.messages, 0);
    first.restart();
    assert_eq!(id(&second), second_id);
    publish_config(&b, TenantId::generate(), "fields").await;
    assert_eq!(b_stream.info().await.unwrap().state.messages, 1);
    drop(a);
    drop(first);
    // Dropping one fixture cannot remove the bridge or disconnect its surviving sibling.
    publish_config(&b, TenantId::generate(), "fields").await;
    assert_eq!(b_stream.info().await.unwrap().state.messages, 2);
    let replacement = NatsServer::start();
    assert_eq!(host(&replacement), host(&second));
    let c = connect(&replacement, "fixture-c").await;
    assert!(c.jetstream().get_stream("KN_CONFIG").await.is_err());
    assert_eq!(b_stream.info().await.unwrap().state.messages, 2);
}

// Shared server: one account per test.

async fn connect_shared(shared: &SharedNats, name: &str) -> Nats {
    let nats = Nats::connect(&shared.config(), name, NatsOptions::default()).unwrap();
    nats.wait_connected(Duration::from_secs(10)).await.unwrap();
    nats
}

#[tokio::test]
async fn shared_accounts_isolate_streams_of_the_same_name() {
    let (a, b) = (SharedNats::acquire().await, SharedNats::acquire().await);
    assert_ne!(a.account(), b.account());
    let (nats_a, nats_b) = (
        connect_shared(&a, "shared-a").await,
        connect_shared(&b, "shared-b").await,
    );
    // Core's streams, under their real names, in both accounts at once.
    provision(&nats_a).await;
    provision(&nats_b).await;
    kn_nats::buckets::provision(&nats_a, &kn_nats::buckets::CORE_BUCKETS)
        .await
        .unwrap();
    kn_nats::streams::check(&nats_a, &CORE_STREAMS, "test").await.unwrap();

    // A message in one account does not reach the other's stream.
    let subject = format!("kn.test.{}", Uuid::now_v7());
    let stream = nats_a.jetstream().clone();
    let one = stream
        .create_stream(async_nats::jetstream::stream::Config {
            name: "ISOLATED".into(),
            subjects: vec![subject.clone()],
            ..Default::default()
        })
        .await
        .unwrap();
    let other = nats_b.jetstream().clone();
    // The same subject in the other account is free, and the stream starts empty.
    let mut two = other
        .create_stream(async_nats::jetstream::stream::Config {
            name: "ISOLATED".into(),
            subjects: vec![subject.clone()],
            ..Default::default()
        })
        .await
        .unwrap();
    stream.publish(subject, "one".into()).await.unwrap().await.unwrap();
    assert_eq!(two.info().await.unwrap().state.messages, 0);
    let mut one = one;
    assert_eq!(one.info().await.unwrap().state.messages, 1);
}

#[tokio::test]
async fn shared_leases_use_one_server() {
    let (a, b) = (SharedNats::acquire().await, SharedNats::acquire().await);
    let host = |s: &SharedNats| s.url().rsplit_once('@').unwrap().1.to_owned();
    assert_eq!(host(&a), host(&b));
    assert!(a.monitor_get("/healthz?js-enabled-only=true").is_ok());
}

/// Publishes `kn.config.reload` the way the relay does: the outbox message of
/// `reload_message`, with the relay's headers.
async fn publish_reload(nats: &Nats, collection: &str, tenant: Option<TenantId>) {
    let msg = kn_nats::config::reload_message(collection, tenant, &EventContext::default()).unwrap();
    let mut headers = vec![
        ("Nats-Msg-Id".to_owned(), msg.id.to_string()),
        ("Kelta-Outbox-Seq".to_owned(), "1".to_owned()),
    ];
    if let Some(tenant) = tenant {
        headers.push(("X-Tenant-Id".to_owned(), tenant.to_string()));
        headers.push(("X-Org-Node-Id".to_owned(), tenant.to_string()));
    }
    let out = OutgoingMessage {
        subject: msg.subject.as_str().to_owned(),
        headers,
        payload: msg.payload,
        id: msg.id,
    };
    nats.send(out).await.unwrap().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn reload_event_delivers_reloaded() {
    use kn_nats::config::ConfigDispatcher;

    let server = NatsServer::start();
    let nats = connect(&server, "config-reload").await;
    provision(&nats).await;
    let cancel = CancellationToken::new();
    let (sent, mut received) = tokio::sync::mpsc::unbounded_channel();
    let handler = |name: &'static str| {
        let sent = sent.clone();
        move |delivery: kn_nats::config::ConfigDelivery| {
            let sent = sent.clone();
            async move {
                let reload = delivery.requested_reload().map(|r| (r.collection.clone(), r.tenant()));
                sent.send((name, delivery.is_reloaded(), reload)).unwrap();
                Ok(())
            }
        }
    };
    let subscription = ConfigDispatcher::new()
        .on("fields", handler("fields"))
        .on("tiers", handler("tiers"))
        .subscribe(&nats, "config-reload", quick(), &cancel)
        .await
        .unwrap();
    let stop = cancel.clone();
    let runner = tokio::spawn(async move { subscription.run(stop).await });
    let tenant = TenantId::generate();
    publish_reload(&nats, "fields", Some(tenant)).await;
    publish_reload(&nats, "unknown", None).await;
    publish_reload(&nats, "tiers", None).await;
    publish_config(&nats, tenant, "fields").await;
    let mut next = async || {
        tokio::time::timeout(Duration::from_secs(10), received.recv())
            .await
            .unwrap()
            .unwrap()
    };
    assert_eq!(
        next().await,
        ("fields", true, Some(("fields".to_owned(), Some(tenant))))
    );
    assert_eq!(next().await, ("tiers", true, Some(("tiers".to_owned(), None))));
    assert_eq!(
        next().await,
        ("fields", false, None),
        "row events still flow beside reloads"
    );
    cancel.cancel();
    runner.await.unwrap();
    assert!(
        received.try_recv().is_err(),
        "a reload of an unfollowed collection reaches no handler"
    );
}
