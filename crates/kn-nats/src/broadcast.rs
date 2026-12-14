//! The broadcast consumer: every process of a service receives every message (spec p1/05 →
//! Consumer contract, R15, C17). Cache and registry refresh use it.
//!
//! It is an ephemeral pull consumer with no acks, filtered to the caller's subjects, starting
//! after the stream's last message at subscribe time. It never uses a core NATS subscription on
//! a stream subject (spike h: re-published duplicates reach core subscribers). It recreates
//! itself from the last delivered stream sequence + 1 when the client reconnects, when two idle
//! heartbeats are missed, or when the consumer sequence skips, and then hands the handler a
//! [`Delivery::Reloaded`] before the messages after the last one it saw.
//!
//! Each time it waits for a message it also takes every message the client already holds
//! ([`MAX_AHEAD`] at most), stamped with the instant it took them. A handler that rebuilds a
//! whole cache reads that stamp ([`Broadcast::next_stamped`]): a rebuild that started after a
//! message was held already reflects it, since a held message was published, so its write was
//! committed.

use std::collections::VecDeque;

use std::sync::Arc;

use std::future::Future;
use std::time::{Duration, Instant};

use async_nats::jetstream::consumer::{AckPolicy, DeliverPolicy, pull};
use futures::{FutureExt as _, StreamExt as _};
use kn_config::Live;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::connection::Nats;
use crate::consumer::{Received, Verdict, check_tenant, outbox_headers};
use crate::error::{NatsError, Result};
use crate::metrics::ConsumerMetrics;
use crate::streams::StreamDecl;

/// The broadcast consumer's tunables, read at each (re)subscribe and retry; the defaults are the
/// seeded values of the settings named on each field (spec p1/05 → Settings, spec p1/04).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BroadcastSettings {
    /// The idle heartbeat; two missed ones recreate the consumer
    /// (`events.broadcast.idle-heartbeat-ms`, 5 s).
    pub idle_heartbeat: Duration,
    /// Wait between attempts while the stream or the server is missing
    /// (`events.subscribe.retry-ms`, 5 s; R18).
    pub subscribe_retry: Duration,
}

impl Default for BroadcastSettings {
    fn default() -> Self {
        Self {
            idle_heartbeat: Duration::from_secs(5),
            subscribe_retry: Duration::from_secs(5),
        }
    }
}

/// What a broadcast handler receives.
#[derive(Clone, Debug)]
pub enum Delivery {
    /// A message that passed the tenant check.
    Message(Received),
    /// The consumer was recreated (or the handler failed): messages may have been missed, so
    /// rebuild from the database.
    Reloaded,
}

/// Whether a connect count of `now` after `seen` means the client reconnected since the consumer
/// was created. At a cold start the client's first `Connected` event can arrive after
/// [`Broadcast::create`] already made the consumer over that first connection (JetStream requests
/// wait for it), so the move from 0 to 1 is that first connect, already covered, and not a
/// reconnect; any later count is.
fn is_reconnect(seen: u64, now: u64) -> bool {
    now != seen && !(seen == 0 && now == 1)
}

/// Tracks the consumer sequence: a skip means a message was lost on the way.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Sequences {
    consumer: u64,
}

impl Sequences {
    /// `true` when `consumer_seq` follows the last one seen.
    fn in_order(&self, consumer_seq: u64) -> bool {
        consumer_seq == self.consumer + 1
    }
}

/// One item of the message stream: a message, its error, or `None` when the stream ended.
type StreamItem = Option<std::result::Result<Box<async_nats::jetstream::Message>, pull::MessagesError>>;

enum Next {
    Cancelled,
    Reconnected(bool),
    Item(StreamItem),
    /// [`Broadcast::next_held`]: nothing is held, and it never waits.
    NotHeld,
}

/// The most messages taken ahead of the handler: the client's own buffer bounds them anyway.
const MAX_AHEAD: usize = 512;

/// One broadcast subscription.
pub struct Broadcast {
    nats: Nats,
    decl: StreamDecl,
    filters: Vec<String>,
    name: String,
    settings: Live<BroadcastSettings>,
    metrics: ConsumerMetrics,
    messages: Option<pull::Stream>,
    /// Items taken from `messages` ahead of the handler, each with the instant it was taken.
    ahead: VecDeque<(Instant, StreamItem)>,
    consumer_name: Option<String>,
    next_stream_seq: u64,
    sequences: Sequences,
    connects: watch::Receiver<u64>,
    /// The connect count the current consumer was created under.
    seen_connects: u64,
    reload_pending: bool,
    invalidation: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl std::fmt::Debug for Broadcast {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Broadcast")
            .field("name", &self.name)
            .field("stream", &self.decl.name)
            .field("filters", &self.filters)
            .finish_non_exhaustive()
    }
}

impl Broadcast {
    /// The live `subscribe_retry` (`events.subscribe.retry-ms`): how long a failed delivery
    /// waits before its reload, which a failed config backstop waits too.
    pub(crate) fn retry(&self) -> Live<Duration> {
        self.settings.map(|settings| settings.subscribe_retry)
    }

    /// Subscribes to `filters` on `decl`'s stream, starting after its last message. Retries
    /// every `settings.subscribe_retry` until the stream exists (R18); returns an error only
    /// when `cancel` fires first. Subscribe before loading the state the handler updates:
    /// messages that arrive during the load wait on the consumer and come after it.
    pub async fn subscribe(
        nats: &Nats,
        decl: StreamDecl,
        filters: Vec<String>,
        name: impl Into<String>,
        settings: impl Into<Live<BroadcastSettings>>,
        cancel: &CancellationToken,
    ) -> Result<Self> {
        let connects = nats.connects();
        let mut broadcast = Self {
            nats: nats.clone(),
            decl,
            filters,
            name: name.into(),
            settings: settings.into(),
            metrics: ConsumerMetrics::global(),
            messages: None,
            ahead: VecDeque::new(),
            consumer_name: None,
            next_stream_seq: 0,
            sequences: Sequences::default(),
            connects,
            seen_connects: 0,
            reload_pending: false,
            invalidation: None,
        };
        broadcast.create_until_ok(cancel).await?;
        Ok(broadcast)
    }

    /// Invalidates authorization immediately on observed connection loss, sequence gap,
    /// stream failure or failed handler, before retry/reload. Keep the callback short and
    /// synchronous; authoritative reload in the ordinary handler alone may restore state.
    #[must_use]
    pub fn with_invalidation(mut self, callback: Arc<dyn Fn() + Send + Sync>) -> Self {
        self.nats.on_loss(&callback);
        self.invalidation = Some(callback);
        self
    }

    pub(crate) fn reload_before_next(&mut self) {
        self.reload_pending = true;
    }

    fn invalidate(&self) {
        if let Some(callback) = &self.invalidation {
            callback();
        }
    }

    /// The same subscription, recording into `metrics`.
    #[must_use]
    pub fn with_metrics(self, metrics: ConsumerMetrics) -> Self {
        Self { metrics, ..self }
    }

    /// The subscription's name, for logs and metrics.
    pub fn name(&self) -> &str {
        &self.name
    }

    async fn create_until_ok(&mut self, cancel: &CancellationToken) -> Result<()> {
        loop {
            match self.create().await {
                Ok(()) => return Ok(()),
                Err(error) => {
                    tracing::warn!(consumer = %self.name, stream = self.decl.name, %error, "broadcast subscribe failed; retrying");
                    tokio::select! {
                        () = tokio::time::sleep(self.settings.get().subscribe_retry) => {}
                        () = cancel.cancelled() => {
                            return Err(NatsError::Consumer(format!("{}: cancelled before subscribing", self.name)));
                        }
                    }
                }
            }
        }
    }

    async fn create(&mut self) -> Result<()> {
        // Connects before this point are already covered by the new consumer.
        self.seen_connects = *self.connects.borrow_and_update();
        let js = self.nats.jetstream();
        let stream_err = |e: &dyn std::fmt::Display| NatsError::Consumer(format!("stream {}: {e}", self.decl.name));
        let mut stream = js.get_stream(self.decl.name).await.map_err(|e| stream_err(&e))?;
        if let Some(old) = self.consumer_name.take() {
            // Best effort: an unused ephemeral consumer also goes away after its inactivity limit.
            let _ = stream.delete_consumer(&old).await;
        }
        if self.next_stream_seq == 0 {
            let info = stream.info().await.map_err(|e| stream_err(&e))?;
            self.next_stream_seq = info.state.last_sequence + 1;
        }
        let heartbeat = self.settings.get().idle_heartbeat;
        let config = pull::Config {
            deliver_policy: DeliverPolicy::ByStartSequence {
                start_sequence: self.next_stream_seq,
            },
            ack_policy: AckPolicy::None,
            filter_subjects: self.filters.clone(),
            memory_storage: true,
            num_replicas: 1,
            inactive_threshold: (heartbeat * 6).max(Duration::from_secs(30)),
            ..Default::default()
        };
        let consumer = stream.create_consumer(config).await.map_err(|e| stream_err(&e))?;
        self.consumer_name = consumer.cached_info().name.clone().into();
        let messages = consumer
            .stream()
            .heartbeat(heartbeat)
            .expires(heartbeat * 6)
            .messages()
            .await
            .map_err(|e| stream_err(&e))?;
        self.messages = Some(messages);
        self.ahead.clear();
        self.sequences = Sequences::default();
        Ok(())
    }

    fn recreate_later(&mut self, why: &str) {
        self.invalidate();
        tracing::warn!(consumer = %self.name, stream = self.decl.name, why, "broadcast consumer recreates itself");
        self.messages = None;
        // Taken from the old consumer: the new one starts at the first message not handed out.
        self.ahead.clear();
        self.reload_pending = true;
    }

    /// The next stream item: one taken ahead, else the next one to arrive, after which every
    /// item the client already holds is taken too. Each comes with the instant it was taken.
    /// With `held_only`, never waits: [`Next::NotHeld`] when the client holds nothing.
    async fn next_item(&mut self, cancel: &CancellationToken, held_only: bool) -> Option<(Instant, Next)> {
        if let Some((at, item)) = self.ahead.pop_front() {
            return Some((at, Next::Item(item)));
        }
        let messages = self.messages.as_mut()?;
        let next = if held_only {
            match messages.next().now_or_never() {
                Some(item) => Next::Item(item.map(|r| r.map(Box::new))),
                None => return Some((Instant::now(), Next::NotHeld)),
            }
        } else {
            tokio::select! {
                () = cancel.cancelled() => Next::Cancelled,
                changed = self.connects.changed() => Next::Reconnected(changed.is_ok()),
                item = messages.next() => Next::Item(item.map(|r| r.map(Box::new))),
            }
        };
        let at = Instant::now();
        if matches!(next, Next::Item(Some(_))) {
            while self.ahead.len() < MAX_AHEAD {
                let Some(item) = messages.next().now_or_never() else {
                    break;
                };
                let ended = item.is_none();
                self.ahead.push_back((Instant::now(), item.map(|r| r.map(Box::new))));
                if ended {
                    break;
                }
            }
        }
        Some((at, next))
    }

    /// The next delivery, or `None` once `cancel` fires.
    pub async fn next(&mut self, cancel: &CancellationToken) -> Option<Delivery> {
        self.next_stamped(cancel).await.map(|(delivery, _)| delivery)
    }

    /// [`Broadcast::next`] with the instant this process held the delivery's message (for a
    /// [`Delivery::Reloaded`], the instant it was handed out). The message was published by
    /// then, so a rebuild that starts later reads its write.
    pub async fn next_stamped(&mut self, cancel: &CancellationToken) -> Option<(Delivery, Instant)> {
        self.take(cancel, false).await
    }

    /// The next delivery only when it is already here: a message taken ahead or held by the
    /// client, or a pending [`Delivery::Reloaded`]. `None` when nothing is held: it never waits
    /// for the server, nor recreates a lost consumer (the next [`Broadcast::next`] does). A caller
    /// batches what queued up behind the delivery it is handling with it, in order.
    pub async fn next_held(&mut self, cancel: &CancellationToken) -> Option<Delivery> {
        self.take(cancel, true).await.map(|(delivery, _)| delivery)
    }

    async fn take(&mut self, cancel: &CancellationToken, held_only: bool) -> Option<(Delivery, Instant)> {
        loop {
            if self.messages.is_none() {
                if held_only {
                    return None;
                }
                self.create_until_ok(cancel).await.ok()?;
            }
            if std::mem::take(&mut self.reload_pending) {
                self.metrics.reloaded(&self.name);
                return Some((Delivery::Reloaded, Instant::now()));
            }
            let (held, next) = self.next_item(cancel, held_only).await?;
            let item = match next {
                Next::Cancelled | Next::NotHeld => return None,
                Next::Reconnected(true) => {
                    let now = *self.connects.borrow_and_update();
                    if is_reconnect(self.seen_connects, now) {
                        self.recreate_later("reconnected");
                    }
                    self.seen_connects = now;
                    continue;
                }
                Next::Reconnected(false) => return None,
                Next::Item(item) => item,
            };
            let msg = match item {
                None => {
                    self.recreate_later("message stream ended");
                    continue;
                }
                Some(Err(error)) => {
                    self.recreate_later(&error.to_string());
                    continue;
                }
                Some(Ok(msg)) => msg,
            };
            let (stream_seq, consumer_seq, pending) = match msg.info() {
                Ok(info) => (info.stream_sequence, info.consumer_sequence, info.pending),
                Err(error) => {
                    self.recreate_later(&format!("unreadable message info: {error}"));
                    continue;
                }
            };
            if !self.sequences.in_order(consumer_seq) {
                self.recreate_later("consumer sequence skipped");
                continue;
            }
            self.sequences.consumer = consumer_seq;
            self.next_stream_seq = stream_seq + 1;
            self.metrics.lag(&self.name, pending);
            let headers = outbox_headers(msg.headers.as_ref());
            let (message_id, outbox_seq) = (headers.message_id, headers.outbox_seq);
            let subject = msg.subject.to_string();
            match check_tenant(
                &self.decl,
                &subject,
                headers.tenant.as_deref(),
                headers.node.as_deref(),
                &msg.payload,
            ) {
                Verdict::Discard(reason) => {
                    tracing::warn!(consumer = %self.name, %subject, reason, "message discarded by the tenant check");
                    self.metrics.discarded(&self.name, reason);
                }
                Verdict::Accept(owner) => {
                    let received = Received {
                        subject,
                        payload: msg.payload.clone(),
                        owner,
                        message_id,
                        outbox_seq,
                        stream_seq,
                    };
                    return Some((Delivery::Message(received), held));
                }
            }
        }
    }

    /// Hands every delivery to `handler` until `cancel` fires. A handler error is logged and
    /// counted, and after `subscribe_retry` the handler gets a [`Delivery::Reloaded`], so a
    /// failed apply never leaves the state stale.
    pub async fn run<F, Fut, E>(self, cancel: CancellationToken, mut handler: F)
    where
        F: FnMut(Delivery) -> Fut,
        Fut: Future<Output = std::result::Result<(), E>>,
        E: std::fmt::Display,
    {
        self.run_stamped(cancel, move |delivery, _| handler(delivery)).await;
    }

    /// [`Broadcast::run`] handing the handler each delivery's [`Broadcast::next_stamped`]
    /// instant too.
    pub async fn run_stamped<F, Fut, E>(mut self, cancel: CancellationToken, mut handler: F)
    where
        F: FnMut(Delivery, Instant) -> Fut,
        Fut: Future<Output = std::result::Result<(), E>>,
        E: std::fmt::Display,
    {
        while let Some((delivery, held)) = self.next_stamped(&cancel).await {
            let started = Instant::now();
            let outcome = handler(delivery, held).await;
            self.metrics
                .handled(&self.name, outcome.is_ok(), started.elapsed().as_secs_f64());
            if let Err(error) = outcome {
                self.invalidate();
                tracing::error!(consumer = %self.name, %error, "broadcast handler failed; it reloads next");
                tokio::select! {
                    () = tokio::time::sleep(self.settings.get().subscribe_retry) => {}
                    () = cancel.cancelled() => return,
                }
                self.reload_pending = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consumer_sequence_skip_delivers_reloaded() {
        // The recreate decision: a consumer sequence that does not follow the last one.
        let mut seqs = Sequences::default();
        assert!(seqs.in_order(1));
        seqs.consumer = 1;
        assert!(seqs.in_order(2));
        assert!(!seqs.in_order(4), "a skipped message");
        assert!(!seqs.in_order(1), "a repeated one");
    }

    /// The cold-start race: the first connect counted after the consumer exists is not a
    /// reconnect; a second connect is, and so is a jump past the first.
    #[test]
    fn first_connect_is_not_a_reconnect() {
        assert!(!is_reconnect(0, 1), "the first connect, delivered late");
        assert!(is_reconnect(0, 2), "the first connect and a reconnect, both late");
        assert!(is_reconnect(1, 2), "a reconnect");
        assert!(!is_reconnect(2, 2), "nothing new");
    }

    #[test]
    fn default_settings_are_the_seeded_values() {
        let s = BroadcastSettings::default();
        assert_eq!(s.idle_heartbeat, Duration::from_secs(5));
        assert_eq!(s.subscribe_retry, Duration::from_secs(5));
    }
}
