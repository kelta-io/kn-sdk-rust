use std::fmt;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use async_nats::jetstream::{self, context::PublishErrorKind};
use async_nats::{Client, ConnectOptions, Event, HeaderMap, ServerAddr};
use futures::FutureExt as _;
use futures::future::BoxFuture;
use kn_outbox::{AckFuture, OutgoingMessage, PublishAck, PublishFailure, Publisher};
use tokio::sync::watch;

use crate::error::{NatsError, Result};

/// Connection timings (spec p1/05 R19). Code values until slice p1/04 serves them, like
/// `kn_service::timings`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NatsOptions {
    /// Wait between reconnect attempts; the client reconnects forever (R19: 2 s).
    pub reconnect_delay: Duration,
    /// Limit on one connect attempt.
    pub connection_timeout: Duration,
    /// Limit on a JetStream API request (stream and consumer management, publish).
    pub request_timeout: Duration,
}

impl Default for NatsOptions {
    fn default() -> Self {
        Self {
            reconnect_delay: Duration::from_secs(2),
            connection_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
        }
    }
}

/// The NATS connection of one process, named after its binary (C23). Cloning is cheap; every
/// clone shares the connection.
///
/// [`Nats::connect`] returns at once and the client keeps connecting in the background, so a
/// NATS outage never stops a process from starting (spec p1/01 C10): readiness waits on the
/// startup tasks that need NATS (the stream check), and `/actuator/health` reports the outage.
#[derive(Clone)]
pub struct Nats {
    client: Client,
    jetstream: jetstream::Context,
    name: Arc<str>,
    connects: watch::Receiver<u64>,
    losses: Arc<LossHandlers>,
}

// Callbacks are weakly held; the owning follower controls their lifetime. Notifications
// run outside the registry lock and must perform only short, synchronous fail-closed work.
type LossCallback = dyn Fn() + Send + Sync;

#[derive(Default)]
struct LossHandlers(Mutex<Vec<Weak<LossCallback>>>);

impl LossHandlers {
    fn notify(&self) {
        let callbacks = {
            let mut handlers = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            let callbacks: Vec<_> = handlers.iter().filter_map(Weak::upgrade).collect();
            handlers.retain(|handler| handler.strong_count() > 0);
            callbacks
        };
        for callback in callbacks {
            callback();
        }
    }
}

impl fmt::Debug for Nats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Nats")
            .field("name", &self.name)
            .field("connected", &self.is_connected())
            .finish_non_exhaustive()
    }
}

impl Nats {
    /// Connects to `config`'s servers as `name` (the binary's name), with the credentials file
    /// when one is set. The file is read here, once.
    ///
    /// It returns at once: the client connects, and reconnects, in tasks of the current tokio
    /// runtime, so a NATS outage never delays the process (spec p1/01 C10) and a service can be
    /// built without awaiting anything. Call it inside a tokio runtime. Errors are only a bad
    /// URL or an unreadable credentials file.
    pub fn connect(config: &kn_config::Nats, name: &str, options: NatsOptions) -> Result<Self> {
        let servers = config
            .servers
            .iter()
            .map(|url| {
                url.expose()
                    .as_str()
                    .parse::<ServerAddr>()
                    .map_err(|e| NatsError::Config(format!("NATS_URL: {e}")))
            })
            .collect::<Result<Vec<_>>>()?;
        let (connected, connects) = watch::channel(0_u64);
        let connected = Arc::new(connected);
        let losses = Arc::new(LossHandlers::default());
        let event_losses = losses.clone();
        let delay = options.reconnect_delay;
        let mut connect = match &config.credentials_file {
            Some(path) => std::fs::read_to_string(path)
                .and_then(|creds| ConnectOptions::with_credentials(&creds))
                .map_err(|e| NatsError::Config(format!("NATS_CREDS_FILE {}: {e}", path.display())))?,
            // A `nats://user:password@host` URL authenticates as that user (the test server's
            // accounts, `testing::SharedNats`). The creds file wins; the userinfo is used as is.
            None => match servers
                .first()
                .and_then(|server| server.username().zip(server.password()))
            {
                Some((user, password)) => ConnectOptions::with_user_and_password(user.to_owned(), password.to_owned()),
                None => ConnectOptions::new(),
            },
        };
        connect = connect
            .name(name)
            .retry_on_initial_connect()
            .max_reconnects(None)
            .reconnect_delay_callback(move |attempts| attempt_delay(attempts, delay))
            .connection_timeout(options.connection_timeout)
            .request_timeout(Some(options.request_timeout))
            .event_callback(move |event| {
                let connected = connected.clone();
                let losses = event_losses.clone();
                async move {
                    match event {
                        Event::Connected => {
                            connected.send_modify(|n| *n = n.wrapping_add(1));
                            tracing::info!("NATS connected");
                        }
                        Event::Disconnected => {
                            losses.notify();
                            tracing::warn!("NATS disconnected; reconnecting");
                        }
                        Event::SlowConsumer(sid) => tracing::warn!(sid, "NATS slow consumer"),
                        other => tracing::info!(event = %other, "NATS event"),
                    }
                }
            });
        // With `retry_on_initial_connect` the client only spawns its connection task before it
        // returns, so the future is ready on its first poll; `connect_returns_at_once` pins it.
        let client = connect
            .connect(servers)
            .now_or_never()
            .ok_or_else(|| NatsError::Connect("the NATS client did not start at once".into()))?
            .map_err(|e| NatsError::Connect(e.to_string()))?;
        let jetstream = jetstream::ContextBuilder::new()
            .timeout(options.request_timeout)
            .backpressure_on_inflight(true)
            .build(client.clone());
        Ok(Self {
            client,
            jetstream,
            name: Arc::from(name),
            connects,
            losses,
        })
    }

    /// The connection name the server shows: the binary's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The core client, for tests and for core-NATS subjects outside streams.
    pub fn client(&self) -> &Client {
        &self.client
    }

    /// The JetStream context.
    pub fn jetstream(&self) -> &jetstream::Context {
        &self.jetstream
    }

    /// `true` while connected.
    pub fn is_connected(&self) -> bool {
        self.client.connection_state() == async_nats::connection::State::Connected
    }

    /// The server's `max_payload`, once it has sent its `INFO`.
    pub fn server_max_payload(&self) -> Option<usize> {
        self.client.try_server_info().map(|info| info.max_payload)
    }

    /// Changes each time the client (re)connects: a broadcast consumer recreates itself, the
    /// revocation view recreates its watch and the edge drops its caches (spec p1/10).
    pub fn connects(&self) -> watch::Receiver<u64> {
        self.connects.clone()
    }

    /// Registers a short synchronous loss callback. The caller must retain the Arc;
    /// dropping it unregisters the callback. Called at the observed Disconnected event,
    /// before waiting for reconnect or config replay. It does not restore admission.
    pub fn on_loss(&self, callback: &Arc<dyn Fn() + Send + Sync>) {
        self.losses
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Arc::downgrade(callback));
    }

    /// Waits until connected, up to `timeout`.
    pub async fn wait_connected(&self, timeout: Duration) -> Result<()> {
        wait_connected_state(|| self.is_connected(), self.connects.clone(), timeout).await
    }

    /// Flushes and closes the connection: the last shutdown step before the database closes
    /// (R20: subscriptions first, then the connection).
    pub async fn drain(&self, timeout: Duration) -> Result<()> {
        tokio::time::timeout(timeout, self.client.drain())
            .await
            .map_err(|_| NatsError::Connect(format!("drain took longer than {timeout:?}")))?
            .map_err(|e| NatsError::Connect(e.to_string()))
    }
}

/// The relay publishes through the JetStream context: `Nats-Msg-Id` and the other headers as
/// the relay set them, ack per message.
impl Publisher for Nats {
    fn send(&self, msg: OutgoingMessage) -> BoxFuture<'_, std::result::Result<AckFuture, PublishFailure>> {
        async move {
            let mut headers = HeaderMap::new();
            for (name, value) in &msg.headers {
                headers.insert(name.as_str(), value.as_str());
            }
            let publish = jetstream::message::PublishMessage::build()
                .payload(msg.payload)
                .headers(headers);
            let ack = self
                .jetstream
                .send_publish(msg.subject, publish)
                .await
                .map_err(classify)?;
            let ack: AckFuture = async move {
                ack.await
                    .map(|ack| PublishAck {
                        duplicate: ack.duplicate,
                    })
                    .map_err(classify)
            }
            .boxed();
            Ok(ack)
        }
        .boxed()
    }
}

// async-nats 0.51 sends Event::Connected before publishing State::Connected. The callback
// may wake this waiter while the state still reads Pending. No second event follows that
// state update, so a watch-only wait can time out on an already connected client. Recheck
// the authoritative state on a bounded timer as well as notifications; keep the deadline.
async fn wait_connected_state(
    is_connected: impl Fn() -> bool,
    mut connects: watch::Receiver<u64>,
    timeout: Duration,
) -> Result<()> {
    let wait = async {
        while !is_connected() {
            tokio::select! {
                changed = connects.changed() => {
                    if changed.is_err() { break; }
                }
                _ = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
        }
    };
    tokio::time::timeout(timeout, wait)
        .await
        .map_err(|_| NatsError::Connect(format!("not connected after {timeout:?}")))?;
    if is_connected() {
        Ok(())
    } else {
        Err(NatsError::Connect("connection closed".into()))
    }
}

/// The wait before connect attempt `attempts` (async-nats counts from 1, and from 1 again after
/// each loss): none before the first, so a process and a reconnect start at once, then `delay`
/// between attempts (R19). A constant callback would delay every first connect by `delay`.
fn attempt_delay(attempts: usize, delay: Duration) -> Duration {
    if attempts <= 1 { Duration::ZERO } else { delay }
}

/// Only `MaxPayloadExceeded` is permanent (spec p1/05 C12, Q6).
fn classify(error: jetstream::context::PublishError) -> PublishFailure {
    match error.kind() {
        PublishErrorKind::MaxPayloadExceeded => PublishFailure::MaxPayloadExceeded(error.to_string()),
        _ => PublishFailure::Transient(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// Reproduce the upstream ordering: notification is consumed while the state is still
    /// false, and the state becomes true without another notification. No real-time sleeps.
    #[tokio::test(start_paused = true)]
    async fn connected_event_before_state_does_not_lose_wakeup() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let connected = Arc::new(AtomicBool::new(false));
        let (sender, receiver) = watch::channel(0);
        let publication = sender.clone();
        let state = connected.clone();
        let task = tokio::spawn(async move {
            publication.send(1).unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
            state.store(true, Ordering::SeqCst);
        });
        let started = tokio::time::Instant::now();
        wait_connected_state(|| connected.load(Ordering::SeqCst), receiver, Duration::from_secs(1))
            .await
            .unwrap();
        task.await.unwrap();
        drop(sender);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn the_first_attempt_is_immediate_and_retries_wait() {
        let delay = Duration::from_secs(2);
        assert_eq!(attempt_delay(0, delay), Duration::ZERO);
        assert_eq!(attempt_delay(1, delay), Duration::ZERO);
        assert_eq!(attempt_delay(2, delay), delay);
        assert_eq!(attempt_delay(10, delay), delay);
    }

    #[tokio::test(start_paused = true)]
    async fn a_state_that_never_connects_keeps_the_deadline() {
        let (_sender, receiver) = watch::channel(0);
        let started = tokio::time::Instant::now();
        assert!(
            wait_connected_state(|| false, receiver, Duration::from_millis(100))
                .await
                .is_err()
        );
        assert_eq!(started.elapsed(), Duration::from_millis(100));
    }

    #[tokio::test]
    async fn a_closed_connection_is_refused() {
        let (sender, receiver) = watch::channel(0);
        drop(sender);
        assert!(
            wait_connected_state(|| false, receiver, Duration::from_secs(1))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn connect_returns_at_once() {
        // Nothing listens on the address: the client keeps trying in the background.
        let config = kn_config::NatsBootstrap::from_vars([("NATS_URL", "nats://127.0.0.1:9")])
            .unwrap()
            .nats;
        let nats = Nats::connect(&config, "kn-test", NatsOptions::default()).unwrap();
        assert!(!nats.is_connected());
        assert!(nats.wait_connected(Duration::from_millis(100)).await.is_err());
    }

    #[test]
    fn unreadable_credentials_file_is_a_config_error() {
        let config = kn_config::Nats {
            servers: Vec::new(),
            credentials_file: Some("/nonexistent/kn-test.creds".into()),
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let error = runtime.block_on(async { Nats::connect(&config, "kn-test", NatsOptions::default()) });
        assert!(matches!(error, Err(NatsError::Config(m)) if m.contains("NATS_CREDS_FILE")));
    }

    #[test]
    fn loss_handlers_run_synchronously_and_expire_with_their_owner() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let handlers = LossHandlers::default();
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let callback: Arc<LossCallback> = Arc::new(move || {
            observed.fetch_add(1, Ordering::SeqCst);
        });
        handlers.0.lock().unwrap().push(Arc::downgrade(&callback));
        handlers.notify();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        drop(callback);
        handlers.notify();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(handlers.0.lock().unwrap().is_empty());
    }
}
