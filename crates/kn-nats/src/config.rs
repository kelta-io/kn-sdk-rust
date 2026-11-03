//! Config broadcast (spec p1/05 → `ConfigChanged` transport contract; spec p1/03 →
//! `ConfigChanged` contract and registry rule).
//!
//! A [`ConfigRegistry`] holds one configuration cache. After construction its only mutator is
//! [`ConfigRegistry::apply`], which takes a [`ConfigDelivery`]. A delivery has no public
//! constructor: [`ConfigDispatcher`] makes one for each received `kn.config.*` message (and a
//! `reloaded` one after its consumer recreated itself), and [`local_echo`] makes one from an
//! [`OutboxReceipt`], which exists only after the enqueuing transaction committed. So a cache
//! that refreshes on one pod without the broadcast does not compile (kn-dev rule 3).

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use futures::FutureExt as _;
use futures::future::BoxFuture;
use kn_config::Live;
use kn_db::TenantId;
use kn_outbox::OutboxReceipt;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::broadcast::{Broadcast, BroadcastSettings, Delivery};
use crate::connection::Nats;
use crate::consumer::{Owner, Verdict, check_tenant};
use crate::envelope::{PlatformEvent, event_types};
use crate::error::Result;
use crate::streams::{KN_CONFIG, MIN_DUPLICATE_WINDOW};

/// What a config write did (`kn-protocol/schemas/events/config-changed.v1.schema.json`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfigChange {
    /// A row was created.
    Created,
    /// A row was updated.
    Updated,
    /// A row was deleted.
    Deleted,
    /// Never published: the change of a delivery that tells the handler to rebuild.
    Reloaded,
}

/// The payload of `kn.config.changed`: ids only, never record data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigChanged {
    /// The collection name, or the platform resource name on a platform event.
    pub collection: String,
    /// The changed row.
    pub record_id: Uuid,
    /// What happened.
    pub change: ConfigChange,
    /// The metadata version the write added; `None` when it added none.
    pub version: Option<i64>,
    /// The fields whose value changed; empty on create and delete.
    pub changed_fields: Vec<String>,
    /// Every `MASTER_DETAIL` field's value (before a delete), by field name; empty on a
    /// platform event.
    pub parents: BTreeMap<String, Uuid>,
}

/// The subject of a config event: `kn.config.<collection>.changed.<tenantId>` for a tenant
/// event, `kn.config.<resource>.changed` for a platform event.
pub fn subject(collection: &str, tenant: Option<TenantId>) -> String {
    match tenant {
        Some(tenant) => format!("kn.config.{collection}.changed.{tenant}"),
        None => format!("kn.config.{collection}.changed"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Broadcast,
    LocalEcho,
}

#[derive(Clone, Debug)]
enum Kind {
    Event {
        event: Box<PlatformEvent<ConfigChanged>>,
        owner: Owner,
        source: Source,
    },
    Reloaded,
}

/// Proof that a `ConfigChanged` event arrived from the broadcast or was committed on this
/// process, or a `reloaded` signal. Only this module makes one.
#[derive(Clone, Debug)]
pub struct ConfigDelivery {
    kind: Kind,
}

impl ConfigDelivery {
    fn event(event: PlatformEvent<ConfigChanged>, owner: Owner, source: Source) -> Self {
        Self {
            kind: Kind::Event {
                event: Box::new(event),
                owner,
                source,
            },
        }
    }

    pub(crate) fn reloaded() -> Self {
        Self { kind: Kind::Reloaded }
    }

    /// A broadcast delivery of `event` from `owner`, for tests (feature `testing`).
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn received(event: PlatformEvent<ConfigChanged>, owner: Owner) -> Self {
        Self::event(event, owner, Source::Broadcast)
    }

    /// What happened; [`ConfigChange::Reloaded`] means rebuild from the database.
    pub fn change(&self) -> ConfigChange {
        match &self.kind {
            Kind::Event { event, .. } => event.payload.change,
            Kind::Reloaded => ConfigChange::Reloaded,
        }
    }

    /// `true` for a `reloaded` delivery.
    pub fn is_reloaded(&self) -> bool {
        matches!(self.kind, Kind::Reloaded)
    }

    /// The whole event; `None` for `reloaded`.
    pub fn platform_event(&self) -> Option<&PlatformEvent<ConfigChanged>> {
        match &self.kind {
            Kind::Event { event, .. } => Some(event),
            Kind::Reloaded => None,
        }
    }

    /// The payload; `None` for `reloaded`.
    pub fn changed(&self) -> Option<&ConfigChanged> {
        self.platform_event().map(|e| &e.payload)
    }

    /// The collection or platform resource; `None` for `reloaded`.
    pub fn collection(&self) -> Option<&str> {
        self.changed().map(|c| c.collection.as_str())
    }

    /// The event id; `None` for `reloaded`.
    pub fn event_id(&self) -> Option<Uuid> {
        self.platform_event().map(|e| e.event_id)
    }

    /// The tenant of a tenant event; `None` for a platform event and for `reloaded`.
    pub fn tenant(&self) -> Option<TenantId> {
        match &self.kind {
            Kind::Event {
                owner: Owner::Tenant(t),
                ..
            } => Some(*t),
            _ => None,
        }
    }

    /// `true` for a platform event.
    pub fn is_platform(&self) -> bool {
        matches!(
            self.kind,
            Kind::Event {
                owner: Owner::Platform,
                ..
            }
        )
    }

    /// `true` when [`local_echo`] made it (this process's own committed write).
    pub fn is_local_echo(&self) -> bool {
        matches!(
            self.kind,
            Kind::Event {
                source: Source::LocalEcho,
                ..
            }
        )
    }
}

/// The delivery of a committed config event for the process that wrote it, so the writer sees
/// its own write at once (R22). `None` when the receipt is not a `kn.config.changed` event.
/// The NATS delivery of the same event carries the same `eventId`, so a registry applies it
/// once inside the duplicate window.
pub fn local_echo(receipt: &OutboxReceipt) -> Option<ConfigDelivery> {
    let event: PlatformEvent<ConfigChanged> = serde_json::from_slice(receipt.payload()).ok()?;
    if event.event_type != event_types::CONFIG_CHANGED || event.event_id != receipt.id() {
        return None;
    }
    let owner = match receipt.tenant() {
        Some(t) => Owner::Tenant(t),
        None => Owner::Platform,
    };
    if event.tenant_id != receipt.tenant().map(|t| t.as_uuid())
        || KN_CONFIG.tenancy_of(receipt.subject().as_str()).is_none()
    {
        return None;
    }
    Some(ConfigDelivery::event(event, owner, Source::LocalEcho))
}

/// The event ids a registry applied, kept for the duplicate window.
#[derive(Debug)]
struct Seen {
    window: Duration,
    at: HashMap<Uuid, Instant>,
    pending: std::collections::HashSet<Uuid>,
}

impl Seen {
    fn contains(&mut self, id: Uuid) -> bool {
        let window = self.window;
        self.at.retain(|_, at| at.elapsed() < window);
        self.at.contains_key(&id)
    }
}

/// One configuration cache. Readers take a snapshot with [`ConfigRegistry::get`]; the only
/// way to change it is [`ConfigRegistry::apply`] with a [`ConfigDelivery`].
#[derive(Debug)]
pub struct ConfigRegistry<T> {
    current: RwLock<Arc<T>>,
    seen: Mutex<Seen>,
    applying: tokio::sync::Mutex<()>,
}

impl<T: Send + Sync> ConfigRegistry<T> {
    /// A registry holding `initial` (the startup load, which is not a mutation). Applied event
    /// ids are remembered for the streams' duplicate window (2 minutes).
    pub fn new(initial: T) -> Self {
        Self::with_window(initial, MIN_DUPLICATE_WINDOW)
    }

    /// [`ConfigRegistry::new`] remembering event ids for `window`.
    pub fn with_window(initial: T, window: Duration) -> Self {
        Self {
            current: RwLock::new(Arc::new(initial)),
            seen: Mutex::new(Seen {
                window,
                at: HashMap::new(),
                pending: std::collections::HashSet::new(),
            }),
            applying: tokio::sync::Mutex::new(()),
        }
    }

    /// The current value.
    pub fn get(&self) -> Arc<T> {
        self.current.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Whether this exact event is already applied or currently applying. A pre-handler can
    /// avoid invalidating the same work again on local echo/NATS duplication. This does not
    /// authorize a value; reloads always return false, and failed/cancelled updates are retried.
    pub fn has_applied_or_pending(&self, delivery: &ConfigDelivery) -> bool {
        let Some(id) = delivery.event_id() else {
            return false;
        };
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        seen.contains(id) || seen.pending.contains(&id)
    }

    /// Applies `delivery`: `update` gets the current value and the delivery and returns the
    /// next value (re-read or upserted by id, so a second apply after the window is harmless).
    /// Applies run one at a time. An event already applied inside the window is skipped and
    /// returns `false`; a `reloaded` delivery always applies. When `update` fails, nothing
    /// changes and the event is not remembered.
    pub async fn apply<F, Fut, E>(&self, delivery: &ConfigDelivery, update: F) -> std::result::Result<bool, E>
    where
        F: FnOnce(Arc<T>, &ConfigDelivery) -> Fut,
        Fut: Future<Output = std::result::Result<T, E>>,
    {
        let _serial = self.applying.lock().await;
        let id = delivery.event_id();
        {
            let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(id) = id {
                if seen.contains(id) {
                    return Ok(false);
                }
                seen.pending.insert(id);
            }
        }
        let _pending = PendingEvent { seen: &self.seen, id };
        let next = update(self.get(), delivery).await?;
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(next);
        if let Some(id) = id {
            self.seen
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .at
                .insert(id, Instant::now());
        }
        Ok(true)
    }
}

struct PendingEvent<'a> {
    seen: &'a Mutex<Seen>,
    id: Option<Uuid>,
}

impl Drop for PendingEvent<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            self.seen
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pending
                .remove(&id);
        }
    }
}

/// Error type of config handlers.
pub type HandlerError = Box<dyn std::error::Error + Send + Sync + 'static>;

type Handler = Arc<dyn Fn(ConfigDelivery) -> BoxFuture<'static, std::result::Result<(), HandlerError>> + Send + Sync>;

/// Routes config deliveries to the handlers registered per collection or platform resource
/// name, explicitly in `main()`. A `reloaded` delivery goes to every handler.
#[derive(Clone, Default)]
pub struct ConfigDispatcher {
    handlers: BTreeMap<String, Vec<Handler>>,
}

impl std::fmt::Debug for ConfigDispatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigDispatcher")
            .field("collections", &self.handlers.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl ConfigDispatcher {
    /// No handlers.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `handler` for the deliveries of `collection` (a collection name or a platform
    /// resource name).
    #[must_use]
    pub fn on<F, Fut>(mut self, collection: &str, handler: F) -> Self
    where
        F: Fn(ConfigDelivery) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = std::result::Result<(), HandlerError>> + Send + 'static,
    {
        let handler: Handler = Arc::new(move |delivery| handler(delivery).boxed());
        self.handlers.entry(collection.to_owned()).or_default().push(handler);
        self
    }

    /// The names with a handler.
    pub fn collections(&self) -> impl Iterator<Item = &str> {
        self.handlers.keys().map(String::as_str)
    }

    /// Hands `delivery` to its handlers; the first error is returned after every handler ran.
    pub async fn deliver(&self, delivery: ConfigDelivery) -> std::result::Result<(), HandlerError> {
        let handlers: Vec<&Handler> = match delivery.collection() {
            Some(collection) => self.handlers.get(collection).into_iter().flatten().collect(),
            None => self.handlers.values().flatten().collect(),
        };
        let mut first_error = None;
        for handler in handlers {
            if let Err(e) = handler(delivery.clone()).await {
                first_error.get_or_insert(e);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// The writing process's own delivery: [`local_echo`] of `receipt`, handed to its handlers.
    /// A receipt that is not a config event is ignored.
    pub async fn echo(&self, receipt: &OutboxReceipt) -> std::result::Result<(), HandlerError> {
        match local_echo(receipt) {
            Some(delivery) => self.deliver(delivery).await,
            None => Ok(()),
        }
    }

    /// Subscribes to `kn.config.<name>.>` for every registered name, on `KN_CONFIG`. Call it
    /// before the registries' initial load, then [`ConfigSubscription::run`] after it.
    pub async fn subscribe(
        self,
        nats: &Nats,
        consumer: &str,
        settings: impl Into<Live<BroadcastSettings>>,
        cancel: &CancellationToken,
    ) -> Result<ConfigSubscription> {
        let filters = self.collections().map(|c| format!("kn.config.{c}.>")).collect();
        let broadcast = Broadcast::subscribe(nats, KN_CONFIG, filters, consumer, settings, cancel).await?;
        Ok(ConfigSubscription {
            broadcast,
            dispatcher: self,
            backstop: None,
            invalidation: None,
            resynchronized: None,
        })
    }

    /// Turns a broadcast delivery into config deliveries.
    fn received(delivery: Delivery) -> Option<ConfigDelivery> {
        let received = match delivery {
            Delivery::Reloaded => return Some(ConfigDelivery::reloaded()),
            Delivery::Message(received) => received,
        };
        let event: PlatformEvent<ConfigChanged> = match serde_json::from_slice(&received.payload) {
            Ok(event) => event,
            Err(error) => {
                tracing::warn!(subject = %received.subject, %error, "config event discarded: unreadable payload");
                return None;
            }
        };
        if event.event_type != event_types::CONFIG_CHANGED
            || received.subject.split('.').nth(2) != Some(event.payload.collection.as_str())
        {
            tracing::warn!(subject = %received.subject, "config event discarded: type or collection does not match its subject");
            return None;
        }
        Some(ConfigDelivery::event(event, received.owner, Source::Broadcast))
    }
}

/// A subscribed [`ConfigDispatcher`].
pub struct ConfigSubscription {
    broadcast: Broadcast,
    dispatcher: ConfigDispatcher,
    backstop: Option<Live<Duration>>,
    invalidation: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
    resynchronized: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
}

impl std::fmt::Debug for ConfigSubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigSubscription")
            .field("broadcast", &self.broadcast)
            .field("dispatcher", &self.dispatcher)
            .field("backstop", &self.backstop)
            .field("invalidation", &self.invalidation.is_some())
            .field("resynchronized", &self.resynchronized.is_some())
            .finish()
    }
}

impl ConfigSubscription {
    /// Delivers one full reload before queued row events when the supervised runner starts.
    /// An initial handler failure follows the ordinary broadcast retry/reload path. Use this
    /// with `with_resynchronized` when startup admission requires the first complete load.
    #[must_use]
    pub fn with_initial_reload(mut self) -> Self {
        self.broadcast.reload_before_next();
        self
    }

    /// Installs the follower's fail-closed invalidation hook. It runs at observed loss/gap
    /// detection, before retry or reloaded delivery, and never restores authorization.
    #[must_use]
    pub fn with_invalidation(self, callback: std::sync::Arc<dyn Fn() + Send + Sync>) -> Self {
        Self {
            broadcast: self.broadcast.with_invalidation(callback.clone()),
            invalidation: Some(callback),
            ..self
        }
    }

    /// Runs a short synchronous callback only after every handler of a `reloaded` delivery
    /// succeeds. A service can await this for its initial before-ready follower load. It does
    /// not reopen authorization, certify outbox catch-up or run for ordinary row changes.
    #[must_use]
    pub fn with_resynchronized(self, callback: std::sync::Arc<dyn Fn() + Send + Sync>) -> Self {
        Self {
            resynchronized: Some(callback),
            ..self
        }
    }

    /// Also hands every handler a `reloaded` delivery every `period` (the setting
    /// `cache.backstop-ttl-seconds`, spec p1/04 C11), so an event that was lost without a
    /// reconnect leaves a cache stale for at most that long. The period is read before each
    /// wait.
    #[must_use]
    pub fn with_backstop(self, period: impl Into<Live<Duration>>) -> Self {
        Self {
            backstop: Some(period.into()),
            ..self
        }
    }

    /// Delivers until `cancel` fires. Run it as a critical background task.
    pub async fn run(self, cancel: CancellationToken) {
        let Self {
            broadcast,
            dispatcher,
            backstop,
            invalidation,
            resynchronized,
        } = self;
        let dispatcher = &dispatcher;
        let resynchronized = resynchronized.as_ref();
        let deliveries = broadcast.run(cancel.clone(), |delivery| async move {
            match ConfigDispatcher::received(delivery) {
                Some(delivery) => dispatch_resynchronized(dispatcher, delivery, resynchronized).await,
                None => Ok(()),
            }
        });
        let backstop = async {
            let Some(period) = backstop else {
                return;
            };
            loop {
                tokio::select! {
                    () = tokio::time::sleep(period.get().max(MIN_BACKSTOP)) => {}
                    () = cancel.cancelled() => return,
                }
                if let Err(error) =
                    dispatch_resynchronized(dispatcher, ConfigDelivery::reloaded(), resynchronized).await
                {
                    if let Some(callback) = &invalidation {
                        callback();
                    }
                    tracing::warn!(%error, "config backstop reload failed; the next one retries");
                }
            }
        };
        tokio::join!(deliveries, backstop);
    }
}

async fn dispatch_resynchronized(
    dispatcher: &ConfigDispatcher,
    delivery: ConfigDelivery,
    resynchronized: Option<&std::sync::Arc<dyn Fn() + Send + Sync>>,
) -> std::result::Result<(), HandlerError> {
    let reloaded = delivery.is_reloaded();
    dispatcher.deliver(delivery).await?;
    if reloaded && let Some(callback) = resynchronized {
        callback();
    }
    Ok(())
}

/// The shortest backstop period, whatever the setting says.
const MIN_BACKSTOP: Duration = Duration::from_secs(1);

/// Checks a config message the same way the dispatcher does, for tests of emitters.
pub fn check_config_message(subject: &str, tenant_header: Option<&str>, payload: &[u8]) -> Verdict {
    check_tenant(&KN_CONFIG, subject, tenant_header, payload)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn changed(collection: &str) -> ConfigChanged {
        ConfigChanged {
            collection: collection.into(),
            record_id: Uuid::now_v7(),
            change: ConfigChange::Updated,
            version: Some(2),
            changed_fields: vec!["label".into()],
            parents: BTreeMap::new(),
        }
    }

    fn delivery(collection: &str) -> ConfigDelivery {
        let event = PlatformEvent::new(
            event_types::CONFIG_CHANGED,
            None,
            &crate::envelope::EventContext::default(),
            changed(collection),
        );
        ConfigDelivery::event(event, Owner::Platform, Source::Broadcast)
    }

    #[tokio::test]
    async fn registry_applies_an_event_once_and_reloaded_always() {
        let registry = ConfigRegistry::new(0_u32);
        let d = delivery("fields");
        let bump = |n: Arc<u32>, _: &ConfigDelivery| async move { Ok::<_, std::convert::Infallible>(*n + 1) };
        assert!(registry.apply(&d, bump).await.unwrap());
        assert!(
            !registry.apply(&d, bump).await.unwrap(),
            "same eventId inside the window"
        );
        assert_eq!(*registry.get(), 1);
        let reloaded = ConfigDelivery::reloaded();
        assert!(registry.apply(&reloaded, bump).await.unwrap());
        assert!(registry.apply(&reloaded, bump).await.unwrap());
        assert_eq!(*registry.get(), 3);
    }

    #[tokio::test]
    async fn failed_apply_changes_nothing_and_is_not_remembered() {
        let registry = ConfigRegistry::new(5_u32);
        let d = delivery("fields");
        let fail = |_: Arc<u32>, _: &ConfigDelivery| async { Err::<u32, _>("db down") };
        assert!(registry.apply(&d, fail).await.is_err());
        assert_eq!(*registry.get(), 5);
        let set = |_: Arc<u32>, _: &ConfigDelivery| async { Ok::<_, &str>(9) };
        assert!(
            registry.apply(&d, set).await.unwrap(),
            "a retry of the failed event applies"
        );
        assert_eq!(*registry.get(), 9);
    }

    #[tokio::test]
    async fn seen_ids_expire_after_the_window() {
        let registry = ConfigRegistry::with_window(0_u32, Duration::from_millis(20));
        let d = delivery("fields");
        let bump = |n: Arc<u32>, _: &ConfigDelivery| async move { Ok::<_, std::convert::Infallible>(*n + 1) };
        assert!(registry.apply(&d, bump).await.unwrap());
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            registry.apply(&d, bump).await.unwrap(),
            "after the window a second apply runs"
        );
    }

    #[tokio::test]
    async fn dispatcher_routes_by_collection_and_reloaded_to_all() {
        let fields = Arc::new(AtomicUsize::new(0));
        let tiers = Arc::new(AtomicUsize::new(0));
        let (f, t) = (fields.clone(), tiers.clone());
        let dispatcher = ConfigDispatcher::new()
            .on("fields", move |_| {
                let f = f.clone();
                async move {
                    f.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            })
            .on("tiers", move |_| {
                let t = t.clone();
                async move {
                    t.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            });
        dispatcher.deliver(delivery("fields")).await.unwrap();
        dispatcher.deliver(delivery("other")).await.unwrap();
        dispatcher.deliver(ConfigDelivery::reloaded()).await.unwrap();
        assert_eq!(fields.load(Ordering::SeqCst), 2);
        assert_eq!(tiers.load(Ordering::SeqCst), 1);
        assert_eq!(dispatcher.collections().collect::<Vec<_>>(), ["fields", "tiers"]);
    }

    #[test]
    fn received_message_must_match_its_subject() {
        let tenant = TenantId::generate();
        let event = PlatformEvent::new(
            event_types::CONFIG_CHANGED,
            Some(tenant.as_uuid()),
            &crate::envelope::EventContext::default(),
            changed("fields"),
        );
        let payload = bytes::Bytes::from(event.to_bytes().unwrap());
        let received = |subject: String| {
            Delivery::Message(crate::consumer::Received {
                subject,
                payload: payload.clone(),
                owner: Owner::Tenant(tenant),
                message_id: Some(event.event_id),
                outbox_seq: Some(1),
                stream_seq: 1,
            })
        };
        let ok = ConfigDispatcher::received(received(subject("fields", Some(tenant)))).unwrap();
        assert_eq!(ok.collection(), Some("fields"));
        assert_eq!(ok.tenant(), Some(tenant));
        assert!(!ok.is_local_echo());
        assert!(ConfigDispatcher::received(received(subject("layouts", Some(tenant)))).is_none());
        assert!(ConfigDispatcher::received(Delivery::Reloaded).unwrap().is_reloaded());
    }

    #[test]
    fn subjects_follow_the_contract() {
        let tenant = TenantId::generate();
        assert_eq!(
            subject("fields", Some(tenant)),
            format!("kn.config.fields.changed.{tenant}")
        );
        assert_eq!(subject("tiers", None), "kn.config.tiers.changed");
        assert_eq!(
            check_config_message("kn.config.tiers.changed", None, br#"{"tenantId":null}"#),
            Verdict::Accept(Owner::Platform)
        );
    }

    #[tokio::test]
    async fn resynchronized_callback_requires_every_reload_handler_to_succeed() {
        use std::sync::atomic::AtomicBool;
        let fail = Arc::new(AtomicBool::new(true));
        let trace = Arc::new(Mutex::new(Vec::new()));
        let first = trace.clone();
        let second = trace.clone();
        let failing = fail.clone();
        let dispatcher = ConfigDispatcher::new()
            .on("first", move |_| {
                first.lock().unwrap().push("first");
                async { Ok(()) }
            })
            .on("second", move |_| {
                second.lock().unwrap().push("second");
                let fail = failing.load(Ordering::SeqCst);
                async move {
                    if fail {
                        Err(HandlerError::from("failed reload"))
                    } else {
                        Ok(())
                    }
                }
            });
        let completed = trace.clone();
        let callback: Arc<dyn Fn() + Send + Sync> = Arc::new(move || completed.lock().unwrap().push("ready"));
        assert!(
            dispatch_resynchronized(&dispatcher, ConfigDelivery::reloaded(), Some(&callback))
                .await
                .is_err()
        );
        assert_eq!(*trace.lock().unwrap(), ["first", "second"]);
        fail.store(false, Ordering::SeqCst);
        dispatch_resynchronized(&dispatcher, ConfigDelivery::reloaded(), Some(&callback))
            .await
            .unwrap();
        assert_eq!(*trace.lock().unwrap(), ["first", "second", "first", "second", "ready"]);
        dispatch_resynchronized(&dispatcher, delivery("first"), Some(&callback))
            .await
            .unwrap();
        assert_eq!(
            *trace.lock().unwrap(),
            ["first", "second", "first", "second", "ready", "first"]
        );
    }

    #[tokio::test]
    async fn resynchronized_callback_waits_for_the_last_async_handler() {
        let observed = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let ready = tokio_util::sync::CancellationToken::new();
        let (entered, unblock) = (observed.clone(), release.clone());
        let dispatcher = ConfigDispatcher::new().on("last", move |_| {
            let (entered, unblock) = (entered.clone(), unblock.clone());
            async move {
                entered.notify_one();
                unblock.notified().await;
                Ok(())
            }
        });
        let completed = ready.clone();
        let callback: Arc<dyn Fn() + Send + Sync> = Arc::new(move || completed.cancel());
        let dispatch = tokio::spawn(async move {
            dispatch_resynchronized(&dispatcher, ConfigDelivery::reloaded(), Some(&callback)).await
        });
        observed.notified().await;
        assert!(!ready.is_cancelled());
        release.notify_one();
        dispatch.await.unwrap().unwrap();
        assert!(ready.is_cancelled());
    }

    #[tokio::test]
    async fn pending_event_observation_does_not_hide_failed_or_cancelled_retries() {
        for cancelled in [false, true] {
            let registry = Arc::new(ConfigRegistry::new(0));
            let event = delivery("fields");
            assert!(!registry.has_applied_or_pending(&event));
            let observed = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            let (applying, duplicate) = (registry.clone(), event.clone());
            let (entered, unblock) = (observed.clone(), release.clone());
            let task = tokio::spawn(async move {
                applying
                    .apply(&duplicate, move |_, _| async move {
                        entered.notify_one();
                        unblock.notified().await;
                        Err::<i32, _>("failed update")
                    })
                    .await
            });
            observed.notified().await;
            assert!(registry.has_applied_or_pending(&event));
            assert!(!registry.has_applied_or_pending(&ConfigDelivery::reloaded()));
            if cancelled {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            } else {
                release.notify_one();
                assert!(task.await.unwrap().is_err());
            }
            assert!(
                !registry.has_applied_or_pending(&event),
                "failed/cancelled event must not be remembered"
            );
            assert!(
                registry
                    .apply(&event, |_, _| async { Ok::<_, &'static str>(1) })
                    .await
                    .unwrap()
            );
            assert!(registry.has_applied_or_pending(&event));
            let duplicate_calls = std::sync::atomic::AtomicUsize::new(0);
            assert!(
                !registry
                    .apply(&event, |_, _| async {
                        duplicate_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        Ok::<_, &'static str>(2)
                    })
                    .await
                    .unwrap()
            );
            assert_eq!(duplicate_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
            assert_eq!(*registry.get(), 1);
        }
    }
}
