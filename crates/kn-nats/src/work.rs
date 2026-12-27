//! The work consumer (spec p1/05 → Work consumer; spec p2/11 → Worker ownership): a durable pull
//! consumer with explicit ack, so each message goes to one process of its group.
//!
//! A new durable starts at "new", or at the first message on a WorkQueue stream, which refuses any
//! other start ([`Start`]); an existing one keeps its position across restarts and a config
//! change. The handler runs under the handler timeout, which must be below the ack wait. Success
//! acks; a [`WorkFailure::Transient`] failure or a timeout naks with the delay; the last allowed
//! delivery that fails, or any [`WorkFailure::Permanent`] failure, goes to
//! [`WorkHandler::dead_letter`] and then acks. A dead letter that cannot be written naks: nothing
//! is acked without its durable evidence. Handlers must be idempotent by `eventId`.
//!
//! A consumer group is either a `'static` [`WorkSubscription`] (core's own groups) or an
//! [`OwnedSubscription`] whose names are made at run time: one durable per module install (kn-dev
//! spec p4/05 C10), with its own filter, an in-flight cap ([`WorkSettings::max_ack_pending`]) and a
//! handler-chosen redelivery delay ([`WorkFailure::Retry`], [`Backoff`]). [`delete`] removes a
//! durable and [`durables`] lists a stream's durables by prefix.

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_nats::jetstream::consumer::{AckPolicy, DeliverPolicy, PullConsumer, pull};
use async_nats::jetstream::{self, AckKind};
use bytes::Bytes;
use futures::StreamExt as _;
use futures::future::{BoxFuture, join_all};
use kn_config::Live;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::connection::Nats;
use crate::error::{NatsError, Result};
use crate::headers::MSG_ID;
use crate::metrics::ConsumerMetrics;
use crate::streams::StreamDecl;

/// How long a pull waits for messages before it asks again.
const FETCH_EXPIRES: Duration = Duration::from_secs(5);
/// The longest wait after a failed fetch.
const MAX_BACKOFF: Duration = Duration::from_secs(5);

/// A consumer group's knobs. The defaults are the seeded values of the settings named on each
/// field (spec p1/05 → Settings).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkSettings {
    /// The broker's redelivery wait (`events.consumer.ack-wait-ms`, 30 s).
    pub ack_wait: Duration,
    /// The handler's limit (`events.consumer.handler-timeout-ms`, 25 s); below the ack wait.
    pub handler_timeout: Duration,
    /// Deliveries before the dead letter (`events.consumer.max-deliver`, 5).
    pub max_deliver: u32,
    /// The redelivery delay (`events.consumer.nak-delay-ms`, 2 s).
    pub nak_delay: Duration,
    /// Messages one process handles at once.
    pub concurrency: usize,
    /// The broker's cap on unacknowledged deliveries of the durable, shared by every process of
    /// the group; `None` keeps the server's default.
    pub max_ack_pending: Option<i64>,
}

impl Default for WorkSettings {
    fn default() -> Self {
        Self {
            ack_wait: Duration::from_secs(30),
            handler_timeout: Duration::from_secs(25),
            max_deliver: 5,
            nak_delay: Duration::from_secs(2),
            concurrency: 8,
            max_ack_pending: None,
        }
    }
}

/// A redelivery backoff list (kn-dev spec p4/05 C13): attempt `n` that fails is retried after the
/// list's `n`-th delay; the attempt after the last delay is the last one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Backoff(Vec<Duration>);

impl Backoff {
    /// The list; an empty one allows one attempt.
    pub fn new(delays: Vec<Duration>) -> Self {
        Self(delays)
    }

    /// The delay after failed attempt `deliveries` (from 1); `None` when it was the last.
    pub fn delay(&self, deliveries: u32) -> Option<Duration> {
        let index = usize::try_from(deliveries.checked_sub(1)?).ok()?;
        self.0.get(index).copied()
    }

    /// The attempts it allows: the list's length plus one, as [`WorkSettings::max_deliver`].
    pub fn max_deliver(&self) -> u32 {
        u32::try_from(self.0.len()).unwrap_or(u32::MAX - 1).saturating_add(1)
    }
}

/// Where a new durable starts. An existing durable keeps its position either way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    /// At messages published after it was created (spec p1/05 C18).
    New,
    /// At the first message: a WorkQueue stream requires it, and its stored messages are the work.
    First,
}

/// One consumer group of one stream.
#[derive(Clone, Copy, Debug)]
pub struct WorkSubscription {
    /// The stream.
    pub stream: &'static StreamDecl,
    /// The durable name: the consumer group.
    pub consumer: &'static str,
    /// The subjects it takes; empty for the whole stream.
    pub filter_subjects: &'static [&'static str],
    /// Where a new durable starts.
    pub start: Start,
}

/// A consumer group whose names are made at run time (kn-dev spec p4/05 C10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedSubscription {
    /// The stream.
    pub stream: &'static StreamDecl,
    /// The durable name: the consumer group.
    pub consumer: String,
    /// The subjects it takes; empty for the whole stream.
    pub filter_subjects: Vec<String>,
    /// Where a new durable starts.
    pub start: Start,
}

impl From<WorkSubscription> for OwnedSubscription {
    fn from(subscription: WorkSubscription) -> Self {
        Self {
            stream: subscription.stream,
            consumer: subscription.consumer.to_owned(),
            filter_subjects: subscription.filter_subjects.iter().map(|s| (*s).to_owned()).collect(),
            start: subscription.start,
        }
    }
}

/// One delivery, headers included, before any tenant check: the handler decides what a bad
/// message means, so a tenant mismatch can be evidence instead of a discard.
#[derive(Clone, Debug)]
pub struct WorkMessage {
    /// The subject.
    pub subject: String,
    /// Every header, by name.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub payload: Bytes,
    /// `Nats-Msg-Id`, when it is a UUID.
    pub message_id: Option<Uuid>,
    /// The stream sequence.
    pub stream_seq: u64,
    /// This delivery's number, from 1.
    pub deliveries: u32,
}

impl WorkMessage {
    /// The value of header `name`.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Why a handler did not finish a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkFailure {
    /// Storage or a dependency failed: retry with a nak, up to the last delivery.
    Transient(String),
    /// The message can never succeed: dead-letter it now.
    Permanent(String),
    /// Retry after `after` instead of the group's nak delay, up to the last delivery.
    Retry {
        /// Why it failed.
        error: String,
        /// The redelivery delay.
        after: Duration,
    },
}

/// A message that will not be retried: what the consumer's durable dead letter records.
#[derive(Clone, Debug)]
pub struct DeadLetter {
    /// The durable name.
    pub consumer: String,
    /// The stream.
    pub stream: &'static str,
    /// The message.
    pub message: WorkMessage,
    /// The failure.
    pub last_error: String,
}

/// A consumer group's work. Both methods must be idempotent: a lost ack redelivers.
pub trait WorkHandler: Send + Sync + 'static {
    /// Handles one message.
    fn handle<'a>(&'a self, message: &'a WorkMessage) -> BoxFuture<'a, std::result::Result<(), WorkFailure>>;

    /// Writes the durable dead letter. An error naks the message, so it comes back.
    fn dead_letter<'a>(&'a self, letter: &'a DeadLetter) -> BoxFuture<'a, std::result::Result<(), String>>;
}

/// What the runtime does with a finished delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Settle {
    Ack,
    Nak(Option<Duration>),
    DeadLetter(String),
}

/// The decision for a delivery that ended with `outcome` (`None`: the handler timed out).
fn settle(outcome: Option<std::result::Result<(), WorkFailure>>, deliveries: u32, max_deliver: u32) -> Settle {
    let (error, after) = match outcome {
        Some(Ok(())) => return Settle::Ack,
        Some(Err(WorkFailure::Permanent(error))) => return Settle::DeadLetter(error),
        Some(Err(WorkFailure::Transient(error))) => (error, None),
        Some(Err(WorkFailure::Retry { error, after })) => (error, Some(after)),
        None => ("handler timed out".to_owned(), None),
    };
    if deliveries >= max_deliver.max(1) {
        Settle::DeadLetter(error)
    } else {
        Settle::Nak(after)
    }
}

/// The running side of one [`WorkSubscription`]. Run [`Work::run`] as a critical background task.
pub struct Work {
    nats: Nats,
    subscription: OwnedSubscription,
    handler: Arc<dyn WorkHandler>,
    settings: Live<WorkSettings>,
    metrics: ConsumerMetrics,
}

impl Work {
    /// A consumer of `subscription` that hands messages to `handler`.
    pub fn new(
        nats: &Nats,
        subscription: WorkSubscription,
        handler: Arc<dyn WorkHandler>,
        settings: impl Into<Live<WorkSettings>>,
    ) -> Self {
        Self::owned(nats, subscription.into(), handler, settings)
    }

    /// A consumer of a group whose names were made at run time.
    pub fn owned(
        nats: &Nats,
        subscription: OwnedSubscription,
        handler: Arc<dyn WorkHandler>,
        settings: impl Into<Live<WorkSettings>>,
    ) -> Self {
        Self {
            nats: nats.clone(),
            subscription,
            handler,
            settings: settings.into(),
            metrics: ConsumerMetrics::global(),
        }
    }

    /// Creates the durable, or updates it in place, keeping its position. The stream must exist:
    /// `migrate` provisions it.
    pub async fn durable(&self) -> Result<PullConsumer> {
        let OwnedSubscription {
            stream,
            consumer,
            filter_subjects,
            start,
        } = &self.subscription;
        let settings = self.settings.get();
        if settings.handler_timeout >= settings.ack_wait {
            return Err(NatsError::Stream(format!(
                "consumer {consumer}: handler timeout {:?} must be below the ack wait {:?}",
                settings.handler_timeout, settings.ack_wait
            )));
        }
        let found = self
            .nats
            .jetstream()
            .get_stream(stream.name)
            .await
            .map_err(|e| NatsError::Stream(format!("stream {}: {e}", stream.name)))?;
        found
            .create_consumer(pull::Config {
                durable_name: Some(consumer.clone()),
                ack_policy: AckPolicy::Explicit,
                ack_wait: settings.ack_wait,
                deliver_policy: match start {
                    Start::New => DeliverPolicy::New,
                    Start::First => DeliverPolicy::All,
                },
                filter_subjects: filter_subjects.clone(),
                max_ack_pending: settings.max_ack_pending.unwrap_or_default(),
                // The runtime counts deliveries itself: a broker limit would drop the last one
                // before its dead letter was written.
                max_deliver: -1,
                ..Default::default()
            })
            .await
            .map_err(|e| NatsError::Stream(format!("consumer {consumer}: {e}")))
    }

    /// Pulls until `cancel` fires. Broker failures back off and retry; only `cancel` ends it.
    pub async fn run(&self, cancel: CancellationToken) -> Result<()> {
        let mut backoff = Duration::from_millis(100);
        let mut consumer = None;
        while !cancel.is_cancelled() {
            if consumer.is_none() {
                match self.durable().await {
                    Ok(found) => consumer = Some(found),
                    Err(error) => {
                        tracing::warn!(consumer = %self.subscription.consumer, %error, "work consumer unavailable");
                        backoff = self.wait(&cancel, backoff).await;
                        continue;
                    }
                }
            }
            let Some(pull) = consumer.as_ref() else { continue };
            match self.pull_once(pull, &cancel).await {
                Ok(()) => backoff = Duration::from_millis(100),
                Err(error) => {
                    tracing::warn!(consumer = %self.subscription.consumer, %error, "work fetch failed");
                    consumer = None;
                    backoff = self.wait(&cancel, backoff).await;
                }
            }
        }
        Ok(())
    }

    async fn wait(&self, cancel: &CancellationToken, backoff: Duration) -> Duration {
        tokio::select! {
            () = cancel.cancelled() => {}
            () = tokio::time::sleep(backoff) => {}
        }
        (backoff * 2).min(MAX_BACKOFF)
    }

    async fn pull_once(&self, consumer: &PullConsumer, cancel: &CancellationToken) -> Result<()> {
        let concurrency = self.settings.get().concurrency.max(1);
        let fetch = consumer
            .fetch()
            .max_messages(concurrency)
            .expires(FETCH_EXPIRES)
            .messages();
        let mut batch = fetch.await.map_err(|e| NatsError::Stream(format!("fetch: {e}")))?;
        let mut messages = Vec::with_capacity(concurrency);
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                next = batch.next() => match next {
                    Some(Ok(message)) => messages.push(message),
                    Some(Err(error)) => return Err(NatsError::Stream(format!("fetch: {error}"))),
                    None => break,
                },
            }
        }
        join_all(messages.into_iter().map(|message| self.deliver(message))).await;
        Ok(())
    }

    async fn deliver(&self, message: jetstream::Message) {
        let Ok(info) = message.info().map(|i| (i.stream_sequence, i.delivered)) else {
            // Not a JetStream delivery: nothing can be settled.
            return;
        };
        let (stream_seq, delivered) = info;
        let work = WorkMessage {
            subject: message.subject.to_string(),
            headers: message
                .headers
                .iter()
                .flat_map(|headers| headers.iter())
                .flat_map(|(name, values)| values.iter().map(move |v| (name.to_string(), v.as_str().to_owned())))
                .collect(),
            payload: message.payload.clone(),
            message_id: None,
            stream_seq,
            deliveries: u32::try_from(delivered).unwrap_or(u32::MAX),
        };
        let work = WorkMessage {
            message_id: work.header(MSG_ID).and_then(|v| Uuid::parse_str(v).ok()),
            ..work
        };
        let settings = self.settings.get();
        let consumer = self.subscription.consumer.as_str();
        let started = Instant::now();
        let outcome = tokio::time::timeout(settings.handler_timeout, self.handler.handle(&work))
            .await
            .ok();
        let ok = matches!(outcome, Some(Ok(())));
        self.metrics.handled(consumer, ok, started.elapsed().as_secs_f64());
        let acked = match settle(outcome, work.deliveries, settings.max_deliver) {
            Settle::Ack => message.double_ack().await,
            Settle::Nak(after) => {
                message
                    .ack_with(AckKind::Nak(Some(after.unwrap_or(settings.nak_delay))))
                    .await
            }
            Settle::DeadLetter(last_error) => {
                let letter = DeadLetter {
                    consumer: consumer.to_owned(),
                    stream: self.subscription.stream.name,
                    message: work,
                    last_error,
                };
                match self.handler.dead_letter(&letter).await {
                    Ok(()) => {
                        self.metrics.dead_lettered(consumer);
                        message.double_ack().await
                    }
                    Err(error) => {
                        tracing::error!(consumer, %error, stream_seq, "dead letter not written; nak");
                        message.ack_with(AckKind::Nak(Some(settings.nak_delay))).await
                    }
                }
            }
        };
        if let Err(error) = acked {
            // The broker redelivers after the ack wait; handlers are idempotent.
            tracing::warn!(consumer, %error, stream_seq, "work message not settled");
        }
    }
}

/// Deletes the durable `consumer` of `stream`; `false` when there was none (or no stream).
pub async fn delete(nats: &Nats, stream: &str, consumer: &str) -> Result<bool> {
    let found = match nats.jetstream().get_stream(stream).await {
        Ok(found) => found,
        Err(e) if is_stream_missing(&e) => return Ok(false),
        Err(e) => return Err(NatsError::Stream(format!("stream {stream}: {e}"))),
    };
    match found.delete_consumer(consumer).await {
        Ok(_) => Ok(true),
        Err(e)
            if matches!(
                e.kind(),
                async_nats::jetstream::stream::ConsumerErrorKind::JetStream(ref j)
                    if j.error_code() == async_nats::jetstream::ErrorCode::CONSUMER_NOT_FOUND
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(NatsError::Stream(format!("delete consumer {consumer}: {e}"))),
    }
}

/// The names of `stream`'s durables that start with `prefix`, sorted.
pub async fn durables(nats: &Nats, stream: &str, prefix: &str) -> Result<Vec<String>> {
    let found = match nats.jetstream().get_stream(stream).await {
        Ok(found) => found,
        Err(e) if is_stream_missing(&e) => return Ok(Vec::new()),
        Err(e) => return Err(NatsError::Stream(format!("stream {stream}: {e}"))),
    };
    let mut names = found.consumer_names();
    let mut out = Vec::new();
    while let Some(name) = names.next().await {
        let name = name.map_err(|e| NatsError::Stream(format!("consumers of {stream}: {e}")))?;
        if name.starts_with(prefix) {
            out.push(name);
        }
    }
    out.sort();
    Ok(out)
}

fn is_stream_missing(error: &async_nats::jetstream::context::GetStreamError) -> bool {
    matches!(
        error.kind(),
        async_nats::jetstream::context::GetStreamErrorKind::JetStream(e)
            if e.error_code() == async_nats::jetstream::ErrorCode::STREAM_NOT_FOUND
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_transient_failure_naks_until_the_last_delivery() {
        let failed = || Some(Err(WorkFailure::Transient("x".into())));
        assert_eq!(settle(failed(), 1, 5), Settle::Nak(None));
        assert_eq!(settle(failed(), 4, 5), Settle::Nak(None));
        assert_eq!(settle(failed(), 5, 5), Settle::DeadLetter("x".into()));
        assert_eq!(settle(failed(), 6, 5), Settle::DeadLetter("x".into()));
    }

    #[test]
    fn a_timeout_counts_as_a_failure_and_a_permanent_one_goes_at_once() {
        assert_eq!(settle(None, 1, 5), Settle::Nak(None));
        assert_eq!(settle(None, 5, 5), Settle::DeadLetter("handler timed out".into()));
        assert_eq!(
            settle(Some(Err(WorkFailure::Permanent("poison".into()))), 1, 5),
            Settle::DeadLetter("poison".into())
        );
        assert_eq!(settle(Some(Ok(())), 5, 5), Settle::Ack);
    }

    #[test]
    fn a_retry_naks_with_its_own_delay_until_the_last_delivery() {
        let retry = || {
            Some(Err(WorkFailure::Retry {
                error: "busy".into(),
                after: Duration::from_secs(30),
            }))
        };
        assert_eq!(settle(retry(), 1, 3), Settle::Nak(Some(Duration::from_secs(30))));
        assert_eq!(settle(retry(), 3, 3), Settle::DeadLetter("busy".into()));
    }

    #[test]
    fn a_backoff_list_gives_each_attempt_its_delay_and_one_more_attempt() {
        let backoff = Backoff::new(vec![Duration::from_secs(5), Duration::from_secs(30)]);
        assert_eq!(backoff.delay(1), Some(Duration::from_secs(5)));
        assert_eq!(backoff.delay(2), Some(Duration::from_secs(30)));
        assert_eq!(backoff.delay(3), None);
        assert_eq!(backoff.delay(0), None);
        assert_eq!(backoff.max_deliver(), 3);
        assert_eq!(Backoff::new(Vec::new()).max_deliver(), 1);
    }
}

/// Spec p1/05 R16, R17, C18 on a real server.
#[cfg(test)]
mod it {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::collections::HashMap;
    use std::sync::Mutex;

    use async_nats::jetstream::stream;
    use futures::FutureExt as _;

    use super::*;
    use crate::NatsOptions;
    use crate::testing::NatsServer;

    const STREAM: StreamDecl = StreamDecl {
        name: "KN_WORK_TEST",
        subjects: &["kn.work.>"],
        tenancy: &[],
        max_age: Duration::ZERO,
        duplicate_window: Duration::from_secs(120),
    };

    #[derive(Default)]
    struct Recorder {
        seen: Mutex<HashMap<u64, Vec<u32>>>,
        dead: Mutex<Vec<DeadLetter>>,
        fail: Mutex<Option<WorkFailure>>,
        fail_times: Mutex<u32>,
        hang: Mutex<bool>,
        dead_letter_fails: Mutex<u32>,
    }

    impl WorkHandler for Recorder {
        fn handle<'a>(&'a self, message: &'a WorkMessage) -> BoxFuture<'a, std::result::Result<(), WorkFailure>> {
            async move {
                self.seen
                    .lock()
                    .unwrap()
                    .entry(message.stream_seq)
                    .or_default()
                    .push(message.deliveries);
                if *self.hang.lock().unwrap() {
                    futures::future::pending::<()>().await;
                }
                let mut times = self.fail_times.lock().unwrap();
                if *times > 0 {
                    *times -= 1;
                    if let Some(failure) = self.fail.lock().unwrap().clone() {
                        return Err(failure);
                    }
                }
                Ok(())
            }
            .boxed()
        }

        fn dead_letter<'a>(&'a self, letter: &'a DeadLetter) -> BoxFuture<'a, std::result::Result<(), String>> {
            async move {
                let mut fails = self.dead_letter_fails.lock().unwrap();
                if *fails > 0 {
                    *fails -= 1;
                    return Err("storage down".to_owned());
                }
                self.dead.lock().unwrap().push(letter.clone());
                Ok(())
            }
            .boxed()
        }
    }

    fn quick() -> WorkSettings {
        WorkSettings {
            ack_wait: Duration::from_secs(5),
            handler_timeout: Duration::from_millis(300),
            max_deliver: 3,
            nak_delay: Duration::from_millis(50),
            concurrency: 4,
            max_ack_pending: None,
        }
    }

    async fn nats(server: &NatsServer, retention: stream::RetentionPolicy) -> Nats {
        let nats = Nats::connect(&server.config(), "kn-work-test", NatsOptions::default()).unwrap();
        nats.wait_connected(Duration::from_secs(10)).await.unwrap();
        nats.jetstream()
            .create_stream(stream::Config {
                name: STREAM.name.to_owned(),
                subjects: vec!["kn.work.>".to_owned()],
                retention,
                ..Default::default()
            })
            .await
            .unwrap();
        nats
    }

    async fn publish(nats: &Nats, count: usize) {
        for i in 0..count {
            nats.jetstream()
                .publish("kn.work.job", format!("{i}").into())
                .await
                .unwrap()
                .await
                .unwrap();
        }
    }

    const GROUP: WorkSubscription = WorkSubscription {
        stream: &STREAM,
        consumer: "kn-work-group",
        filter_subjects: &[],
        start: Start::First,
    };

    fn run(work: Work) -> (CancellationToken, tokio::task::JoinHandle<()>) {
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        let task = tokio::spawn(async move {
            work.run(stop).await.unwrap();
        });
        (cancel, task)
    }

    async fn until(mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !done() {
            assert!(Instant::now() < deadline, "timed out");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn work_consumer_one_process_per_message() {
        let server = NatsServer::start();
        let nats = nats(&server, stream::RetentionPolicy::WorkQueue).await;
        publish(&nats, 40).await;
        let (a, b) = (Arc::new(Recorder::default()), Arc::new(Recorder::default()));
        let (stop_a, task_a) = run(Work::new(&nats, GROUP, a.clone(), quick()));
        let (stop_b, task_b) = run(Work::new(&nats, GROUP, b.clone(), quick()));
        until(|| a.seen.lock().unwrap().len() + b.seen.lock().unwrap().len() >= 40).await;
        stop_a.cancel();
        stop_b.cancel();
        task_a.await.unwrap();
        task_b.await.unwrap();
        let (a, b) = (a.seen.lock().unwrap(), b.seen.lock().unwrap());
        assert!(
            a.keys().all(|seq| !b.contains_key(seq)),
            "each message goes to one process"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn handler_error_naks_and_redelivers_after_the_delay() {
        let server = NatsServer::start();
        let nats = nats(&server, stream::RetentionPolicy::WorkQueue).await;
        publish(&nats, 1).await;
        let handler = Arc::new(Recorder::default());
        *handler.fail.lock().unwrap() = Some(WorkFailure::Transient("busy".into()));
        *handler.fail_times.lock().unwrap() = 1;
        let (stop, task) = run(Work::new(&nats, GROUP, handler.clone(), quick()));
        until(|| handler.seen.lock().unwrap().get(&1).is_some_and(|d| d.len() >= 2)).await;
        stop.cancel();
        task.await.unwrap();
        assert_eq!(handler.seen.lock().unwrap().get(&1).unwrap(), &vec![1, 2]);
        assert!(handler.dead.lock().unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn handler_timeout_naks_before_the_ack_wait() {
        let server = NatsServer::start();
        let nats = nats(&server, stream::RetentionPolicy::WorkQueue).await;
        publish(&nats, 1).await;
        let handler = Arc::new(Recorder::default());
        *handler.hang.lock().unwrap() = true;
        let started = Instant::now();
        let (stop, task) = run(Work::new(&nats, GROUP, handler.clone(), quick()));
        until(|| handler.seen.lock().unwrap().get(&1).is_some_and(|d| d.len() >= 2)).await;
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "redelivered by the nak, not the ack wait"
        );
        stop.cancel();
        task.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn last_failed_delivery_dead_letters_and_acks() {
        let server = NatsServer::start();
        let nats = nats(&server, stream::RetentionPolicy::WorkQueue).await;
        publish(&nats, 1).await;
        let handler = Arc::new(Recorder::default());
        *handler.fail.lock().unwrap() = Some(WorkFailure::Transient("always".into()));
        *handler.fail_times.lock().unwrap() = 99;
        let (stop, task) = run(Work::new(&nats, GROUP, handler.clone(), quick()));
        until(|| !handler.dead.lock().unwrap().is_empty()).await;
        stop.cancel();
        task.await.unwrap();
        let letter = handler.dead.lock().unwrap()[0].clone();
        assert_eq!(letter.message.deliveries, 3);
        assert_eq!(letter.last_error, "always");
        let mut stream = nats.jetstream().get_stream(STREAM.name).await.unwrap();
        assert_eq!(
            stream.info().await.unwrap().state.messages,
            0,
            "acked after the dead letter"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_dead_letter_that_fails_comes_back_and_nothing_is_acked_without_it() {
        let server = NatsServer::start();
        let nats = nats(&server, stream::RetentionPolicy::WorkQueue).await;
        publish(&nats, 1).await;
        let handler = Arc::new(Recorder::default());
        *handler.fail.lock().unwrap() = Some(WorkFailure::Permanent("poison".into()));
        *handler.fail_times.lock().unwrap() = 99;
        *handler.dead_letter_fails.lock().unwrap() = 1;
        let (stop, task) = run(Work::new(&nats, GROUP, handler.clone(), quick()));
        until(|| handler.dead.lock().unwrap().len() == 1).await;
        stop.cancel();
        task.await.unwrap();
        assert_eq!(handler.seen.lock().unwrap().get(&1).unwrap(), &vec![1, 2]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn durable_config_change_keeps_position() {
        let server = NatsServer::start();
        let nats = nats(&server, stream::RetentionPolicy::Limits).await;
        publish(&nats, 3).await;
        let first = Arc::new(Recorder::default());
        let (stop, task) = run(Work::new(&nats, GROUP, first.clone(), quick()));
        until(|| first.seen.lock().unwrap().len() == 3).await;
        stop.cancel();
        task.await.unwrap();
        publish(&nats, 2).await;
        let second = Arc::new(Recorder::default());
        let changed = WorkSettings {
            ack_wait: Duration::from_secs(9),
            ..quick()
        };
        let (stop, task) = run(Work::new(&nats, GROUP, second.clone(), changed));
        until(|| second.seen.lock().unwrap().len() == 2).await;
        stop.cancel();
        task.await.unwrap();
        let seen = second.seen.lock().unwrap();
        assert!(seen.keys().all(|seq| *seq > 3), "{:?}", seen.keys());
    }

    /// A durable whose filter subjects grow (kn-dev spec p9/12 R47: kn-files' consumer gains
    /// `kelta.record.erased.>`) is updated in place by the next `durable()`: same name, the new
    /// filters, its position kept.
    #[tokio::test(flavor = "multi_thread")]
    async fn durable_filter_change_updates_in_place() {
        let server = NatsServer::start();
        let nats = nats(&server, stream::RetentionPolicy::Limits).await;
        let narrow = WorkSubscription {
            filter_subjects: &["kn.work.job"],
            ..GROUP
        };
        publish(&nats, 2).await;
        let first = Arc::new(Recorder::default());
        let (stop, task) = run(Work::new(&nats, narrow, first.clone(), quick()));
        until(|| first.seen.lock().unwrap().len() == 2).await;
        stop.cancel();
        task.await.unwrap();
        nats.jetstream()
            .publish("kn.work.other", "x".into())
            .await
            .unwrap()
            .await
            .unwrap();
        let wide = WorkSubscription {
            filter_subjects: &["kn.work.job", "kn.work.other"],
            ..GROUP
        };
        let second = Arc::new(Recorder::default());
        let work = Work::new(&nats, wide, second.clone(), quick());
        let mut consumer = work.durable().await.unwrap();
        let info = consumer.info().await.unwrap();
        assert_eq!(info.config.filter_subjects, ["kn.work.job", "kn.work.other"]);
        let (stop, task) = run(work);
        until(|| !second.seen.lock().unwrap().is_empty()).await;
        stop.cancel();
        task.await.unwrap();
        assert_eq!(second.seen.lock().unwrap().keys().copied().collect::<Vec<_>>(), [3]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn new_durable_starts_at_new() {
        let server = NatsServer::start();
        let nats = nats(&server, stream::RetentionPolicy::Limits).await;
        publish(&nats, 2).await;
        let group = WorkSubscription {
            start: Start::New,
            ..GROUP
        };
        let handler = Arc::new(Recorder::default());
        let work = Work::new(&nats, group, handler.clone(), quick());
        work.durable().await.unwrap();
        let (stop, task) = run(work);
        publish(&nats, 1).await;
        until(|| !handler.seen.lock().unwrap().is_empty()).await;
        stop.cancel();
        task.await.unwrap();
        assert_eq!(handler.seen.lock().unwrap().keys().copied().collect::<Vec<_>>(), [3]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_handler_timeout_at_or_above_the_ack_wait_is_refused() {
        let server = NatsServer::start();
        let nats = nats(&server, stream::RetentionPolicy::Limits).await;
        let settings = WorkSettings {
            handler_timeout: Duration::from_secs(5),
            ..quick()
        };
        let work = Work::new(&nats, GROUP, Arc::new(Recorder::default()), settings);
        assert!(work.durable().await.is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn owned_names_and_backoff_list() {
        let server = NatsServer::start();
        let nats = nats(&server, stream::RetentionPolicy::WorkQueue).await;
        for subject in ["kn.work.a.one", "kn.work.b.one"] {
            nats.jetstream()
                .publish(subject, "x".into())
                .await
                .unwrap()
                .await
                .unwrap();
        }
        let handler = Arc::new(Recorder::default());
        *handler.fail.lock().unwrap() = Some(WorkFailure::Retry {
            error: "later".into(),
            after: Duration::from_millis(400),
        });
        *handler.fail_times.lock().unwrap() = 1;
        let group = OwnedSubscription {
            stream: &STREAM,
            consumer: format!("kn-work-{}", "a"),
            filter_subjects: vec!["kn.work.a.>".to_owned()],
            start: Start::First,
        };
        let work = Work::owned(&nats, group, handler.clone(), quick());
        let started = Instant::now();
        let (stop, task) = run(work);
        until(|| handler.seen.lock().unwrap().get(&1).is_some_and(|d| d.len() >= 2)).await;
        let waited = started.elapsed();
        stop.cancel();
        task.await.unwrap();
        assert!(
            waited >= Duration::from_millis(400),
            "the handler's delay, not the group's: {waited:?}"
        );
        let seen: Vec<u64> = handler.seen.lock().unwrap().keys().copied().collect();
        assert_eq!(seen, [1], "only its own filter");
        let names = durables(&nats, STREAM.name, "kn-work-").await.unwrap();
        assert_eq!(names, ["kn-work-a"]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn max_ack_pending_bounds_in_flight() {
        let server = NatsServer::start();
        let nats = nats(&server, stream::RetentionPolicy::WorkQueue).await;
        publish(&nats, 6).await;
        let handler = Arc::new(Recorder::default());
        *handler.hang.lock().unwrap() = true;
        let settings = WorkSettings {
            handler_timeout: Duration::from_secs(2),
            ack_wait: Duration::from_secs(10),
            concurrency: 8,
            max_ack_pending: Some(2),
            ..quick()
        };
        let work = Work::new(&nats, GROUP, handler.clone(), settings.clone());
        let consumer = work.durable().await.unwrap();
        let (stop, task) = run(work);
        let other = Arc::new(Recorder::default());
        *other.hang.lock().unwrap() = true;
        let (stop_b, task_b) = run(Work::new(&nats, GROUP, other.clone(), settings));
        until(|| handler.seen.lock().unwrap().len() + other.seen.lock().unwrap().len() >= 2).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let in_flight = handler.seen.lock().unwrap().len() + other.seen.lock().unwrap().len();
        assert_eq!(in_flight, 2, "the broker's cap holds across both processes");
        let mut consumer = consumer;
        assert_eq!(consumer.info().await.unwrap().config.max_ack_pending, 2);
        stop.cancel();
        stop_b.cancel();
        *handler.hang.lock().unwrap() = false;
        *other.hang.lock().unwrap() = false;
        task.await.unwrap();
        task_b.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn delete_removes_the_durable() {
        let server = NatsServer::start();
        let nats = nats(&server, stream::RetentionPolicy::WorkQueue).await;
        let work = Work::new(&nats, GROUP, Arc::new(Recorder::default()), quick());
        work.durable().await.unwrap();
        assert_eq!(
            durables(&nats, STREAM.name, "kn-work-").await.unwrap(),
            ["kn-work-group"]
        );
        assert!(delete(&nats, STREAM.name, "kn-work-group").await.unwrap());
        assert!(
            !delete(&nats, STREAM.name, "kn-work-group").await.unwrap(),
            "already gone"
        );
        assert!(durables(&nats, STREAM.name, "kn-work-").await.unwrap().is_empty());
        assert!(!delete(&nats, "KN_NO_SUCH", "kn-work-group").await.unwrap());
    }
}
