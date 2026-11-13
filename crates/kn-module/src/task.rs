//! `TaskHandle` (kn-dev spec p4/10 C12): an async action's task (spec p4/04 C10–C14).
//!
//! After the `202` the SDK runs the author's work on a `tokio` task with the handle. The call's
//! `task` gives only `{id, expiresAt}` and the token is opaque (M13), so the handle heartbeats
//! (`POST /api/module-task-heartbeats`) once right away to learn `accessTokenExpiresAt`, then
//! whenever the token has less than half its lifetime left, and never after `expiresAt`; each
//! answer replaces the token. A `409 MODULE_TASK_FINAL` cancels the work's token, and so does
//! `expiresAt`. The work is dropped at `expiresAt` plus [`DROP_GRACE`] if it has not finished.

use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use jiff::Timestamp;
use kn_config::Secret;
use serde::Serialize;
use serde_json::Value;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::client::{self, Api, ClientError, PlatformClient};

/// How long past `expiresAt` the work may run before it is dropped (C12).
pub const DROP_GRACE: Duration = Duration::from_secs(5);

/// The least time between two heartbeats, whatever the token's lifetime.
const MIN_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
/// The longest wait before a failed heartbeat is retried.
const MAX_HEARTBEAT_BACKOFF: Duration = Duration::from_secs(30);
/// The first wait before a transient outcome failure is retried.
const OUTCOME_BACKOFF: Duration = Duration::from_millis(250);
/// The longest wait between two outcome attempts.
const MAX_OUTCOME_BACKOFF: Duration = Duration::from_secs(5);

/// The call's `task` (spec p4/04 C10): its id and deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaskRef {
    /// The task id.
    pub id: Uuid,
    /// When the task expires.
    pub expires_at: Timestamp,
}

/// What the handle, its heartbeats and its work share.
struct Shared {
    api: Arc<Api>,
    tenant_slug: String,
    traceparent: Option<String>,
    task: TaskRef,
    /// `expiresAt` on the runtime's clock.
    expires: Instant,
    /// The current principal token: each heartbeat replaces it.
    token: Mutex<Secret<String>>,
    /// Cancelled on `409 MODULE_TASK_FINAL` and at `expiresAt`.
    cancel: CancellationToken,
    /// Cancelled once the work has an outcome, the handle is dropped or the work ends: stops the
    /// heartbeats.
    finished: CancellationToken,
}

impl Shared {
    fn new(
        api: Arc<Api>,
        tenant_slug: String,
        traceparent: Option<String>,
        task: TaskRef,
        token: Secret<String>,
    ) -> Arc<Self> {
        let left = signed_to_std(task.expires_at.duration_since(Timestamp::now()));
        Arc::new(Self {
            api,
            tenant_slug,
            traceparent,
            task,
            expires: Instant::now() + left,
            token: Mutex::new(token),
            cancel: CancellationToken::new(),
            finished: CancellationToken::new(),
        })
    }

    fn token(&self) -> Secret<String> {
        self.token.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn client(&self) -> PlatformClient<'_> {
        PlatformClient::for_task(
            &self.api,
            &self.tenant_slug,
            self.token(),
            self.expires,
            self.traceparent.as_deref(),
        )
    }

    /// Sends one outcome body, retried unchanged on a transient failure until `expiresAt` (spec
    /// p4/04 C12 answers `200` to a repeat).
    async fn outcome(&self, body: &Value) -> Result<(), ClientError> {
        let mut backoff = OUTCOME_BACKOFF;
        loop {
            match self.client().patch_task(self.task.id, body).await {
                Ok(()) => return Ok(()),
                Err(error) if error.is_task_final() => {
                    self.cancel.cancel();
                    return Err(error);
                }
                Err(error) if error.is_transient() && Instant::now() + backoff < self.expires => {
                    tracing::debug!(task = %self.task.id, %error, "the task's outcome is retried");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(MAX_OUTCOME_BACKOFF);
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// The heartbeats (C12): one at once, then at the token's half-life, never after
    /// `expiresAt`, where the work's token is cancelled.
    async fn keep(self: Arc<Self>) {
        let mut next = Instant::now();
        let mut backoff = MIN_HEARTBEAT_INTERVAL;
        loop {
            tokio::select! {
                biased;
                () = self.finished.cancelled() => return,
                () = self.cancel.cancelled() => return,
                () = tokio::time::sleep_until(next.min(self.expires)) => {}
            }
            if Instant::now() >= self.expires {
                self.cancel.cancel();
                return;
            }
            match self.client().heartbeat_task(self.task.id).await {
                Ok(heartbeat) => {
                    let lifetime = signed_to_std(heartbeat.access_token_expires_at.duration_since(Timestamp::now()));
                    *self.token.lock().unwrap_or_else(PoisonError::into_inner) = heartbeat.access_token;
                    next = Instant::now() + (lifetime / 2).max(MIN_HEARTBEAT_INTERVAL);
                    backoff = MIN_HEARTBEAT_INTERVAL;
                }
                Err(error) if error.is_task_final() => {
                    self.cancel.cancel();
                    return;
                }
                Err(error) => {
                    tracing::warn!(task = %self.task.id, %error, "a task heartbeat failed");
                    next = Instant::now() + backoff;
                    backoff = (backoff * 2).min(MAX_HEARTBEAT_BACKOFF);
                }
            }
        }
    }
}

/// A negative or out-of-range span is zero.
fn signed_to_std(span: jiff::SignedDuration) -> Duration {
    Duration::try_from(span).unwrap_or(Duration::ZERO)
}

/// An async action's task (C12): its id, `expiresAt`, the current principal token and the
/// work's cancellation token. Finish it with [`TaskHandle::complete`] or [`TaskHandle::fail`];
/// a handle dropped without an outcome logs a `warn`, and the task then expires on the platform.
pub struct TaskHandle {
    shared: Arc<Shared>,
    outcome: bool,
}

impl std::fmt::Debug for TaskHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaskHandle")
            .field("task", &self.shared.task)
            .finish_non_exhaustive()
    }
}

impl TaskHandle {
    fn new(shared: Arc<Shared>) -> Self {
        Self { shared, outcome: false }
    }

    /// The task id.
    pub fn id(&self) -> Uuid {
        self.shared.task.id
    }

    /// When the task expires.
    pub fn expires_at(&self) -> Timestamp {
        self.shared.task.expires_at
    }

    /// Cancelled when the task is final on the platform (the run was cancelled, or the task
    /// expired) and at `expiresAt`: the work should stop.
    pub fn cancellation(&self) -> CancellationToken {
        self.shared.cancel.clone()
    }

    /// Whether [`TaskHandle::cancellation`] is cancelled.
    pub fn is_cancelled(&self) -> bool {
        self.shared.cancel.is_cancelled()
    }

    /// A client with the current token (C24), whose deadline is the least of `api_timeout` and
    /// `expiresAt`. It borrows the handle: it lives no longer than the task.
    pub fn platform(&self) -> PlatformClient<'_> {
        self.shared.client()
    }

    /// `PATCH /api/module-tasks/{id}` with `{status: "SUCCEEDED", output}`, retried with the same
    /// body on a transient failure.
    ///
    /// # Errors
    /// [`ClientError`]; [`ClientError::is_task_final`] (the work's token is then cancelled).
    pub async fn complete<T: Serialize + ?Sized>(mut self, output: &T) -> Result<(), ClientError> {
        self.outcome = true;
        let body = client::succeeded(self.shared.task.id, client::object(output, "the output")?);
        self.shared.outcome(&body).await
    }

    /// `PATCH /api/module-tasks/{id}` with `{status: "FAILED", error: {name, cause?}}`, retried
    /// with the same body on a transient failure.
    ///
    /// # Errors
    /// As [`TaskHandle::complete`].
    pub async fn fail(mut self, name: &str, cause: Option<&str>) -> Result<(), ClientError> {
        self.outcome = true;
        let body = client::failed(self.shared.task.id, name, cause);
        self.shared.outcome(&body).await
    }
}

impl Drop for TaskHandle {
    fn drop(&mut self) {
        if !self.outcome {
            tracing::warn!(
                task = %self.shared.task.id,
                "a task handle was dropped without an outcome: the task expires on the platform"
            );
        }
        self.shared.finished.cancel();
    }
}

/// Runs an async action's work after the `202` (C12). Called by the action endpoint with the
/// call's API, tenant slug, `traceparent`, `task` and principal token, once it has answered
/// `202`: it spawns the heartbeats and the work, which gets the [`TaskHandle`]. The work is
/// dropped at `expiresAt` plus [`DROP_GRACE`] if it has not finished. Needs a `tokio` runtime.
pub(crate) fn start<F, Fut>(
    api: Arc<Api>,
    tenant_slug: String,
    traceparent: Option<String>,
    task: TaskRef,
    token: Secret<String>,
    work: F,
) where
    F: FnOnce(TaskHandle) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let shared = Shared::new(api, tenant_slug, traceparent, task, token);
    tokio::spawn(shared.clone().keep());
    tokio::spawn(async move {
        let deadline = shared.expires + DROP_GRACE;
        let work = work(TaskHandle::new(shared.clone()));
        tokio::select! {
            () = work => {}
            () = tokio::time::sleep_until(deadline) => {
                tracing::warn!(task = %shared.task.id, "the task's work outlived expiresAt and was dropped");
            }
        }
        shared.finished.cancel();
    });
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::atomic::{AtomicUsize, Ordering};

    use jiff::SignedDuration;
    use serde_json::json;
    use tokio::sync::oneshot;

    use super::*;
    use crate::client::MODULE_TASK_FINAL;
    use crate::client::fake::{Fake, Seen};

    const TOKEN_LIFETIME: i64 = 300;

    fn api(fake: Arc<Fake>) -> Arc<Api> {
        Arc::new(Api::with_transport(
            "https://kelta.example",
            Duration::from_secs(10),
            fake,
        ))
    }

    fn task_in(seconds: i64) -> TaskRef {
        TaskRef {
            id: Uuid::from_u128(1),
            expires_at: Timestamp::now()
                .checked_add(SignedDuration::from_secs(seconds))
                .unwrap(),
        }
    }

    fn heartbeat(n: usize) -> (u16, Value) {
        let expires = Timestamp::now()
            .checked_add(SignedDuration::from_secs(TOKEN_LIFETIME))
            .unwrap();
        (
            201,
            json!({"data": {"type": "module-task-heartbeats", "id": Uuid::now_v7().to_string(),
                "attributes": {"accessToken": format!("fresh-{n}"), "accessTokenExpiresAt": expires.to_string(),
                    "taskExpiresAt": expires.to_string()},
                "relationships": {"task": {"data": {"type": "module-tasks", "id": Uuid::from_u128(1).to_string()}}}}}),
        )
    }

    fn task_final() -> (u16, Value) {
        (
            409,
            json!({"errors": [{"status": "409", "code": MODULE_TASK_FINAL, "meta": {"status": "CANCELLED"}}]}),
        )
    }

    /// A fake whose heartbeats answer fresh tokens and whose other calls answer `ok`.
    fn platform(ok: impl Fn(&Seen) -> Result<(u16, Value), ClientError> + Send + Sync + 'static) -> Arc<Fake> {
        let beats = AtomicUsize::new(0);
        Fake::new(move |seen| {
            if seen.path.ends_with("/module-task-heartbeats") {
                Ok(heartbeat(beats.fetch_add(1, Ordering::SeqCst)))
            } else {
                ok(seen)
            }
        })
    }

    fn beats(fake: &Fake) -> Vec<Seen> {
        fake.seen()
            .into_iter()
            .filter(|seen| seen.path.ends_with("/module-task-heartbeats"))
            .collect()
    }

    /// C12: the first heartbeat goes right after the `202` with the call's token, and its token
    /// replaces it.
    #[tokio::test(start_paused = true)]
    async fn first_heartbeat_learns_the_token_expiry() {
        let fake = platform(|_| Ok((200, json!({"data": null}))));
        let (done, finished) = oneshot::channel();
        let started = Instant::now();
        start(
            api(fake.clone()),
            "acme".into(),
            None,
            task_in(3600),
            Secret::new("call-token".into()),
            |handle| async move {
                tokio::time::sleep(Duration::from_secs(1)).await;
                handle.platform().get("orders", "1").await.unwrap();
                handle.complete(&json!({"rows": 1})).await.unwrap();
                done.send(()).unwrap();
            },
        );
        finished.await.unwrap();
        let seen = fake.seen();
        assert_eq!(seen[0].path, "/acme/api/module-task-heartbeats");
        assert!(seen[0].at - started < Duration::from_millis(10));
        assert_eq!(seen[0].authorization.as_deref(), Some("Bearer call-token"));
        assert_eq!(
            seen[0].body,
            json!({"data": {"type": "module-task-heartbeats",
                "relationships": {"task": {"data": {"type": "module-tasks", "id": Uuid::from_u128(1).to_string()}}}}})
        );
        assert_eq!(seen[1].path, "/acme/api/orders/1");
        assert_eq!(seen[1].authorization.as_deref(), Some("Bearer fresh-0"));
        assert_eq!(seen[2].path, format!("/acme/api/module-tasks/{}", Uuid::from_u128(1)));
        assert_eq!(seen[2].authorization.as_deref(), Some("Bearer fresh-0"));
        assert_eq!(seen.len(), 3, "the next heartbeat waits for the half-life");
    }

    /// C12: heartbeats at the token's half-life, none at or past `expiresAt`, where the work's
    /// token is cancelled.
    #[tokio::test(start_paused = true)]
    async fn heartbeats_at_half_life_never_past_expiry() {
        let fake = platform(|_| Ok((200, Value::Null)));
        let (done, cancelled) = oneshot::channel();
        let started = Instant::now();
        start(
            api(fake.clone()),
            "acme".into(),
            None,
            task_in(1000),
            Secret::new("call-token".into()),
            |handle| async move {
                handle.cancellation().cancelled().await;
                done.send(Instant::now()).unwrap();
                handle.fail("Task.Expired", None).await.ok();
            },
        );
        let at = cancelled.await.unwrap();
        let cancelled_after = at - started;
        assert!(cancelled_after >= Duration::from_secs(999) && cancelled_after <= Duration::from_secs(1000));
        tokio::time::sleep(Duration::from_secs(600)).await;
        let times: Vec<u64> = beats(&fake).iter().map(|seen| (seen.at - started).as_secs()).collect();
        assert_eq!(times.len(), 7, "{times:?}");
        for (n, secs) in times.iter().enumerate() {
            let expected = 150 * n as u64;
            assert!(secs.abs_diff(expected) <= 1, "{times:?}");
            assert!(*secs < 1000);
        }
        let tokens: Vec<_> = beats(&fake)
            .iter()
            .map(|seen| seen.authorization.clone().unwrap())
            .collect();
        assert_eq!(tokens[0], "Bearer call-token");
        assert_eq!(tokens[1], "Bearer fresh-0");
        assert_eq!(tokens[6], "Bearer fresh-5");
    }

    /// C12: a task's client gives up at `expiresAt` when that is sooner than `api_timeout`.
    #[tokio::test(start_paused = true)]
    async fn task_client_deadline_is_the_task_expiry() {
        let fake = platform(|_| Ok((200, Value::Null)));
        let soon = TaskHandle::new(Shared::new(
            api(fake.clone()),
            "acme".into(),
            None,
            task_in(3),
            Secret::new("t".into()),
        ));
        let timeout = soon.platform().timeout();
        assert!(
            timeout <= Duration::from_secs(3) && timeout > Duration::from_secs(2),
            "{timeout:?}"
        );
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert!(matches!(
            soon.platform().get("orders", "1").await,
            Err(ClientError::Timeout)
        ));
        assert!(fake.seen().is_empty());
        let later = TaskHandle::new(Shared::new(
            api(fake),
            "acme".into(),
            None,
            task_in(60),
            Secret::new("t".into()),
        ));
        assert_eq!(later.platform().timeout(), Duration::from_secs(10));
    }

    /// C12: `409 MODULE_TASK_FINAL` on a heartbeat or an outcome cancels the work's token.
    #[tokio::test(start_paused = true)]
    async fn task_final_cancels_the_work() {
        let fake = Fake::new(|_| Ok(task_final()));
        let (done, cancelled) = oneshot::channel();
        let started = Instant::now();
        start(
            api(fake.clone()),
            "acme".into(),
            None,
            task_in(3600),
            Secret::new("t".into()),
            |handle| async move {
                handle.cancellation().cancelled().await;
                done.send(Instant::now()).unwrap();
                drop(handle);
            },
        );
        assert!(cancelled.await.unwrap() - started < Duration::from_secs(1));

        let fake = Fake::new(|seen| {
            if seen.path.ends_with("/module-task-heartbeats") {
                Ok(heartbeat(0))
            } else {
                Ok(task_final())
            }
        });
        let handle = TaskHandle::new(Shared::new(
            api(fake),
            "acme".into(),
            None,
            task_in(3600),
            Secret::new("t".into()),
        ));
        let cancel = handle.cancellation();
        let error = handle.complete(&json!({"rows": 1})).await.unwrap_err();
        assert!(error.is_task_final());
        assert!(cancel.is_cancelled());
    }

    /// C12: a lost or failed outcome is retried with the same body until it lands.
    #[tokio::test(start_paused = true)]
    async fn outcome_is_retried_with_the_same_body() {
        let attempts = AtomicUsize::new(0);
        let fake = platform(move |_| match attempts.fetch_add(1, Ordering::SeqCst) {
            0 => Ok((503, json!({"errors": [{"status": "503"}]}))),
            1 => Err(ClientError::Timeout),
            _ => Ok((200, json!({"data": null}))),
        });
        let (done, finished) = oneshot::channel();
        start(
            api(fake.clone()),
            "acme".into(),
            None,
            task_in(3600),
            Secret::new("t".into()),
            |handle| async move {
                done.send(handle.complete(&json!({"rows": 42})).await.is_ok()).unwrap();
            },
        );
        assert!(finished.await.unwrap());
        let patches: Vec<Seen> = fake
            .seen()
            .into_iter()
            .filter(|seen| seen.method == http::Method::PATCH)
            .collect();
        assert_eq!(patches.len(), 3);
        let expected = json!({"data": {"type": "module-tasks", "id": Uuid::from_u128(1).to_string(),
            "attributes": {"status": "SUCCEEDED", "output": {"rows": 42}}}});
        for patch in &patches {
            assert_eq!(patch.body, expected);
        }

        let fake = platform(|_| {
            Ok((
                422,
                json!({"errors": [{"status": "422", "code": "MODULE_TASK_OUTCOME_INVALID"}]}),
            ))
        });
        let handle = TaskHandle::new(Shared::new(
            api(fake.clone()),
            "acme".into(),
            None,
            task_in(3600),
            Secret::new("t".into()),
        ));
        let error = handle.fail("Orders.NotFound", Some("No order A-17")).await.unwrap_err();
        assert_eq!(error.code(), Some("MODULE_TASK_OUTCOME_INVALID"));
        let seen = fake.seen();
        assert_eq!(seen.len(), 1, "a permanent refusal is not retried");
        assert_eq!(
            seen[0].body.pointer("/data/attributes"),
            Some(&json!({"status": "FAILED", "error": {"name": "Orders.NotFound", "cause": "No order A-17"}}))
        );
    }

    /// C12: work still running at `expiresAt` plus 5 s is dropped.
    #[tokio::test(start_paused = true)]
    async fn work_is_dropped_after_expiry() {
        struct Guard(Option<oneshot::Sender<Instant>>);
        impl Drop for Guard {
            fn drop(&mut self) {
                if let Some(sender) = self.0.take() {
                    sender.send(Instant::now()).ok();
                }
            }
        }
        let fake = platform(|_| Ok((200, Value::Null)));
        let (sender, dropped) = oneshot::channel();
        let started = Instant::now();
        start(
            api(fake),
            "acme".into(),
            None,
            task_in(10),
            Secret::new("t".into()),
            |handle| async move {
                let _guard = Guard(Some(sender));
                let _handle = handle;
                std::future::pending::<()>().await;
            },
        );
        let after = dropped.await.unwrap() - started;
        assert!(
            after >= Duration::from_secs(14) && after <= Duration::from_secs(15),
            "{after:?}"
        );
    }

    /// C12: a handle dropped without an outcome logs a `warn`; one with an outcome does not.
    #[tokio::test]
    async fn dropped_handle_warns() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let _guard = tracing::subscriber::set_default(Capture(events.clone()));
        let fake = platform(|_| Ok((200, Value::Null)));
        let handle = TaskHandle::new(Shared::new(
            api(fake.clone()),
            "acme".into(),
            None,
            task_in(60),
            Secret::new("t".into()),
        ));
        drop(handle);
        let warned: Vec<(tracing::Level, String)> = events.lock().unwrap().clone();
        assert_eq!(warned.len(), 1, "{warned:?}");
        assert_eq!(warned[0].0, tracing::Level::WARN);
        assert!(warned[0].1.contains(&Uuid::from_u128(1).to_string()));
        assert!(warned[0].1.contains("without an outcome"));

        let handle = TaskHandle::new(Shared::new(
            api(fake),
            "acme".into(),
            None,
            task_in(60),
            Secret::new("t".into()),
        ));
        handle.complete(&json!({})).await.unwrap();
        assert_eq!(events.lock().unwrap().len(), 1);
    }

    /// Records every event's level and fields.
    struct Capture(Arc<Mutex<Vec<(tracing::Level, String)>>>);

    struct Fields(String);

    impl tracing::field::Visit for Fields {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.push_str(&format!("{}={value:?} ", field.name()));
        }
    }

    impl tracing::Subscriber for Capture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut fields = Fields(String::new());
            event.record(&mut fields);
            self.0.lock().unwrap().push((*event.metadata().level(), fields.0));
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }
}
