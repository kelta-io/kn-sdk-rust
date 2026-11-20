//! M13 through an install store (kn-dev spec p4/10 C21).
//!
//! An `http` module decides M13 with its [`InstallStore`]: the call's `(iss, sub)` names an install
//! it knows, not removed, of the call's `tenant_id`. The store is the module's own data; the SDK
//! only decides with it, and the lifecycle endpoint (C22) is the only writer.
//!
//! A native module has no install store: `sub` is its module id, the tenant claims are present
//! (except on a platform-scope credential test, spec p4/07 C15) and the tenant is `ACTIVE` by the
//! module's own [`TenantCheck`]. An installed native call (kn-dev spec p5/14 C3: `sub` an install
//! id, with its token) is admitted the same way, by the [`TenantCheck`] alone: core's route
//! admission (an `active` install of the tenant) is its install check, so no store copies core's
//! row ([`crate::verify`]).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use http::StatusCode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::call::CallContext;
use crate::endpoint::{BoxFuture, Target};
use crate::lifecycle::{LifecycleEvent, LifecycleNotice};
use crate::module::Module;

/// Who an install is to the module: the platform that installed it and its install id
/// (`(iss, sub)`, spec p4/02 M13; kn-dev spec p4/10 C21).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InstallKey {
    /// The issuer (`iss`).
    pub iss: String,
    /// The install id (`sub`).
    pub install_id: Uuid,
}

/// What the module knows of one install (kn-dev spec p4/10 C21).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallState {
    /// The install's tenant: every call for the install must carry it.
    pub tenant_id: Uuid,
    /// The version the last applied notice named.
    pub module_version: String,
    /// Whether the install is enabled as of the last applied notice.
    pub enabled: bool,
    /// `true` after `uninstalled`: every later call for the install is `401`.
    pub removed: bool,
    /// The `sequence` of the last applied notice (C22).
    pub last_sequence: i64,
}

impl InstallState {
    /// The state after `notice`, from `previous` (`None` for an install the store does not know),
    /// or `None` when the notice is not newer than `previous.last_sequence` (kn-dev spec p4/10
    /// C22). A store's [`InstallStore::apply`] calls it under its own lock, so a store written by
    /// two replicas never moves an install back.
    pub fn after(previous: Option<&Self>, notice: &LifecycleNotice) -> Option<Self> {
        if previous.is_some_and(|state| notice.sequence <= state.last_sequence) {
            return None;
        }
        let removed = previous.is_some_and(|state| state.removed) || notice.event == LifecycleEvent::Uninstalled;
        Some(Self {
            tenant_id: notice.tenant_id,
            module_version: notice.version.clone(),
            enabled: notice.enabled && !removed,
            removed,
            last_sequence: notice.sequence,
        })
    }
}

/// What [`InstallStore::apply`] did (kn-dev spec p4/10 C22).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Applied {
    /// The notice was newer: the install is now this.
    Applied(InstallState),
    /// The notice was at or below the install's `last_sequence`: nothing changed.
    Stale,
}

/// Why an install store could not answer: the call is answered `503` (kn-dev spec p4/10 C21).
#[derive(Debug, thiserror::Error)]
#[error("install store: {0}")]
pub struct InstallStoreError(pub String);

/// The installs a module knows, keyed by `(iss, install id)` (kn-dev spec p4/10 C21). Required for
/// an `http` module: there is no default, so a restart never silently forgets every install.
pub trait InstallStore: Send + Sync {
    /// The install `key`, if the store knows it.
    fn get<'a>(&'a self, key: &'a InstallKey) -> BoxFuture<'a, Result<Option<InstallState>, InstallStoreError>>;

    /// Applies `notice` to the install `key` when its `sequence` is newer
    /// ([`InstallState::after`]), atomically: the lifecycle endpoint calls it after the handler
    /// returned `Ok` (C22).
    fn apply<'a>(
        &'a self,
        key: &'a InstallKey,
        notice: &'a LifecycleNotice,
    ) -> BoxFuture<'a, Result<Applied, InstallStoreError>>;

    /// `true` for a store a restart empties: `build()` accepts it only with `allow_ephemeral()` or
    /// the `testing` feature.
    fn is_ephemeral(&self) -> bool {
        false
    }
}

/// An install store in memory (kn-dev spec p4/10 C21): a restart forgets every install, so every
/// later call is `401` until a reinstall. For tests and the `testing` feature, or with
/// `Builder::allow_ephemeral()`.
#[derive(Debug, Default)]
pub struct EphemeralInstallStore {
    installs: Mutex<HashMap<InstallKey, InstallState>>,
}

impl EphemeralInstallStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn locked(&self) -> std::sync::MutexGuard<'_, HashMap<InstallKey, InstallState>> {
        match self.installs.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

impl InstallStore for EphemeralInstallStore {
    fn get<'a>(&'a self, key: &'a InstallKey) -> BoxFuture<'a, Result<Option<InstallState>, InstallStoreError>> {
        let found = self.locked().get(key).cloned();
        Box::pin(std::future::ready(Ok(found)))
    }

    fn apply<'a>(
        &'a self,
        key: &'a InstallKey,
        notice: &'a LifecycleNotice,
    ) -> BoxFuture<'a, Result<Applied, InstallStoreError>> {
        let mut installs = self.locked();
        let applied = match InstallState::after(installs.get(key), notice) {
            Some(next) => {
                installs.insert(key.clone(), next.clone());
                Applied::Applied(next)
            }
            None => Applied::Stale,
        };
        Box::pin(std::future::ready(Ok(applied)))
    }

    fn is_ephemeral(&self) -> bool {
        true
    }
}

/// An install store on disk (kn-dev spec p4/10 C21): one JSON document per install under a
/// directory, for a single-replica module and the conformance stub. A file's name is the SHA-256
/// of the issuer and the install id, so no claim value reaches a path. A write goes to a temporary
/// file, is synced, then renamed over the old one, so a crash leaves the old document or the new.
#[derive(Debug)]
pub struct FileInstallStore {
    dir: PathBuf,
    /// Serializes read-compare-write in this process (the store is for one replica).
    write: tokio::sync::Mutex<()>,
}

/// One install's document on disk.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Document {
    iss: String,
    install_id: Uuid,
    #[serde(flatten)]
    state: InstallState,
}

impl FileInstallStore {
    /// A store under `dir`, created if missing.
    ///
    /// # Errors
    /// The directory cannot be created.
    pub fn new(dir: impl Into<PathBuf>) -> std::io::Result<Self> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)?;
        Ok(Self {
            dir,
            write: tokio::sync::Mutex::new(()),
        })
    }

    /// The directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path(&self, key: &InstallKey) -> PathBuf {
        let mut digest = Sha256::new();
        digest.update(key.iss.as_bytes());
        digest.update([0]);
        digest.update(key.install_id.as_bytes());
        let name: String = digest.finalize().iter().map(|byte| format!("{byte:02x}")).collect();
        self.dir.join(format!("{name}.json"))
    }

    async fn read(&self, key: &InstallKey) -> Result<Option<InstallState>, InstallStoreError> {
        let path = self.path(key);
        let key = key.clone();
        blocking(move || read_document(&path, &key)).await
    }
}

fn read_document(path: &Path, key: &InstallKey) -> Result<Option<InstallState>, InstallStoreError> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(InstallStoreError(format!("read: {error}"))),
    };
    let document: Document =
        serde_json::from_slice(&bytes).map_err(|error| InstallStoreError(format!("parse: {error}")))?;
    // A digest collision is not a practical concern, but a document is only ever its own key's.
    if document.iss != key.iss || document.install_id != key.install_id {
        return Err(InstallStoreError("a document names another install".to_owned()));
    }
    Ok(Some(document.state))
}

fn write_document(path: &Path, document: &Document) -> Result<(), InstallStoreError> {
    use std::io::Write;
    let io = |what: &str, error: std::io::Error| InstallStoreError(format!("{what}: {error}"));
    let bytes = serde_json::to_vec(document).map_err(|error| InstallStoreError(format!("encode: {error}")))?;
    let dir = path
        .parent()
        .ok_or_else(|| InstallStoreError("no directory".to_owned()))?;
    let temp = dir.join(format!(".{}.tmp", Uuid::new_v4()));
    let written = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(|error| io("create", error))?;
        file.write_all(&bytes).map_err(|error| io("write", error))?;
        file.sync_all().map_err(|error| io("sync", error))?;
        std::fs::rename(&temp, path).map_err(|error| io("rename", error))
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    written?;
    // The rename itself is durable once the directory is synced (where the platform allows it).
    if let Ok(handle) = std::fs::File::open(dir) {
        let _ = handle.sync_all();
    }
    Ok(())
}

/// Runs file work off the async workers when a runtime has a blocking pool.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, InstallStoreError> + Send + 'static,
) -> Result<T, InstallStoreError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| InstallStoreError(format!("file task: {error}")))?
}

impl InstallStore for FileInstallStore {
    fn get<'a>(&'a self, key: &'a InstallKey) -> BoxFuture<'a, Result<Option<InstallState>, InstallStoreError>> {
        Box::pin(self.read(key))
    }

    fn apply<'a>(
        &'a self,
        key: &'a InstallKey,
        notice: &'a LifecycleNotice,
    ) -> BoxFuture<'a, Result<Applied, InstallStoreError>> {
        Box::pin(async move {
            let _write = self.write.lock().await;
            let previous = self.read(key).await?;
            let Some(next) = InstallState::after(previous.as_ref(), notice) else {
                return Ok(Applied::Stale);
            };
            let path = self.path(key);
            let document = Document {
                iss: key.iss.clone(),
                install_id: key.install_id,
                state: next.clone(),
            };
            blocking(move || write_document(&path, &document)).await?;
            Ok(Applied::Applied(next))
        })
    }
}

/// Why a [`TenantCheck`] could not answer: the call is answered `503`.
pub type TenantCheckError = String;

/// A native module's read of its tenants (kn-dev spec p4/10 C21, spec p4/07 C18): `Ok(true)` when
/// `tenant_id` names an `ACTIVE` tenant. Required for a native audience.
pub trait TenantCheck: Send + Sync {
    /// Whether `tenant_id` is `ACTIVE`; an error is `503`.
    fn active(&self, tenant_id: Uuid) -> BoxFuture<'_, Result<bool, TenantCheckError>>;
}

/// The sending half of a native module's key refresh (kn-dev spec p4/10 C21): the module's own
/// `ConfigChanged` handler for `module-signing-keys` calls [`KeyRefreshSender::refresh`] (rule 3;
/// `kn-module` links no NATS).
#[derive(Clone, Debug)]
pub struct KeyRefreshSender {
    signal: tokio::sync::mpsc::Sender<()>,
}

impl KeyRefreshSender {
    /// Asks for one refetch of the platform's keys. Signals that arrive while one is pending
    /// coalesce into it; a signal after the module is gone does nothing.
    pub fn refresh(&self) {
        // A full channel already holds a pending refresh; a closed one has no module.
        let _ = self.signal.try_send(());
    }
}

/// The receiving half of a native module's key refresh, handed to `Builder::key_refresh` (kn-dev
/// spec p4/10 C21): each signal runs `Module::refresh_keys()`, which drops a `kid` the platform no
/// longer lists.
#[derive(Debug)]
pub struct KeyRefresh {
    signal: tokio::sync::mpsc::Receiver<()>,
}

impl KeyRefresh {
    /// A connected sender and receiver.
    pub fn channel() -> (KeyRefreshSender, Self) {
        let (signal, receiver) = tokio::sync::mpsc::channel(1);
        (KeyRefreshSender { signal }, Self { signal: receiver })
    }

    /// Spawns the task that refreshes `module`'s keys on each signal, until every sender is
    /// dropped. Without a runtime it logs a `warn` and does nothing.
    pub(crate) fn drive(self, module: Module) {
        self.drive_with(move || {
            let module = module.clone();
            async move {
                if let Err(error) = module.refresh_keys().await {
                    tracing::warn!(%error, "module key refresh failed; the current keys are kept");
                }
            }
        });
    }

    /// [`KeyRefresh::drive`] over any refresh: the mechanism, apart from the module.
    pub(crate) fn drive_with<F, Fut>(mut self, refresh: F)
    where
        F: Fn() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            tracing::warn!("no tokio runtime at build: the key refresh is not driven");
            return;
        };
        runtime.spawn(async move {
            while self.signal.recv().await.is_some() {
                refresh().await;
            }
        });
    }
}

/// How M13 is decided for a built module (kn-dev spec p4/10 C21).
pub(crate) enum Trust {
    /// An `http` module: its install store.
    Installs(Arc<dyn InstallStore>),
    /// A native module: its id and its tenant check.
    Native {
        /// The module id `sub` must equal.
        module_id: String,
        /// The tenant check.
        tenants: Arc<dyn TenantCheck>,
    },
}

/// The key of a call's install: `None` when the call has no UUID `sub` or no `iss`.
pub(crate) fn install_key(ctx: &CallContext) -> Option<InstallKey> {
    let iss = ctx.verified.claims.get("iss").and_then(serde_json::Value::as_str)?;
    Some(InstallKey {
        iss: iss.to_owned(),
        install_id: ctx.install_id?,
    })
}

/// M13 for a call other than a lifecycle notice (kn-dev spec p4/10 C21): `401` for an unknown,
/// removed or other-tenant install, a native call for another module or without its tenant, or a
/// tenant that is not `ACTIVE`; `503` when the store or the tenant check cannot answer.
pub(crate) async fn admit(trust: &Trust, ctx: &CallContext, target: &Target) -> Result<(), StatusCode> {
    match trust {
        Trust::Installs(store) => {
            if ctx.verified.is_platform_scope() {
                return Err(StatusCode::UNAUTHORIZED);
            }
            let (Some(key), Some(tenant_id)) = (install_key(ctx), ctx.tenant_id) else {
                return Err(StatusCode::UNAUTHORIZED);
            };
            match store.get(&key).await {
                Ok(Some(state)) if !state.removed && state.tenant_id == tenant_id => Ok(()),
                Ok(_) => Err(StatusCode::UNAUTHORIZED),
                Err(error) => {
                    tracing::warn!(%error, "install store unavailable");
                    Err(StatusCode::SERVICE_UNAVAILABLE)
                }
            }
        }
        Trust::Native { module_id, tenants } => {
            let Some(kind) = crate::verify::native_kind(ctx, module_id) else {
                return Err(StatusCode::UNAUTHORIZED);
            };
            if kind == crate::verify::NativeCall::Platform {
                // Spec p4/07 C15: only a credential test, and with no tenant claims.
                let credential_test = matches!(target, Target::CredentialTest(_));
                let no_tenant = ctx.verified.tenant_id().is_none() && ctx.verified.tenant_slug().is_none();
                return if credential_test && no_tenant {
                    Ok(())
                } else {
                    Err(StatusCode::UNAUTHORIZED)
                };
            }
            let (Some(tenant_id), Some(_)) = (ctx.tenant_id, ctx.tenant_slug.as_deref()) else {
                return Err(StatusCode::UNAUTHORIZED);
            };
            match tenants.active(tenant_id).await {
                Ok(true) => Ok(()),
                Ok(false) => Err(StatusCode::UNAUTHORIZED),
                Err(error) => {
                    tracing::warn!(%error, "tenant check unavailable");
                    Err(StatusCode::SERVICE_UNAVAILABLE)
                }
            }
        }
    }
}

/// What `build()` does with an ephemeral install store (kn-dev spec p4/10 C21).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EphemeralVerdict {
    /// A durable store: nothing to say.
    Durable,
    /// Accepted, with a `warn` that a restart forgets every install.
    Warn,
    /// Refused: neither `allow_ephemeral()` nor the `testing` feature.
    Refuse,
}

/// The verdict on a store that `is_ephemeral`, `allowed` by `allow_ephemeral()`, in a `testing`
/// build.
pub(crate) fn ephemeral_verdict(is_ephemeral: bool, allowed: bool, testing: bool) -> EphemeralVerdict {
    match (is_ephemeral, allowed || testing) {
        (false, _) => EphemeralVerdict::Durable,
        (true, true) => EphemeralVerdict::Warn,
        (true, false) => EphemeralVerdict::Refuse,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use kn_jose::jws::SigningKey;
    use serde_json::json;

    use super::*;
    use crate::config::{Audience, Jwks, ModuleConfig};
    use crate::lifecycle::tests::{ISS, ctx_with, install_ctx};
    use crate::module::BuildError;
    use crate::pack::VersionFiles;

    fn notice(event: &str, sequence: i64, install: Uuid, tenant: Uuid) -> LifecycleNotice {
        serde_json::from_value(json!({
            "event": event, "noticeId": Uuid::new_v4(), "sequence": sequence, "installId": install,
            "tenantId": tenant, "moduleId": "acc-example", "version": "1.0.0", "fromVersion": null,
            "enabled": true, "removeData": null
        }))
        .unwrap()
    }

    fn key(install: Uuid) -> InstallKey {
        InstallKey {
            iss: ISS.into(),
            install_id: install,
        }
    }

    /// The version the build tests pack. Replace with a real version once the packer lands
    /// (it is a unit stub today).
    fn version() -> VersionFiles {
        crate::router::tests::version(json!({}), None)
    }

    fn base() -> String {
        kn_jose::call::normalize_base_url("https://module.test").unwrap()
    }

    fn problems(built: Result<Module, BuildError>) -> Vec<String> {
        match built {
            Ok(_) => Vec::new(),
            Err(BuildError::Mismatch(problems)) => problems,
            Err(other) => vec![other.to_string()],
        }
    }

    struct Tenants(bool);
    impl TenantCheck for Tenants {
        fn active(&self, _tenant_id: Uuid) -> BoxFuture<'_, Result<bool, TenantCheckError>> {
            Box::pin(std::future::ready(Ok(self.0)))
        }
    }

    struct Unavailable;
    impl TenantCheck for Unavailable {
        fn active(&self, _tenant_id: Uuid) -> BoxFuture<'_, Result<bool, TenantCheckError>> {
            Box::pin(std::future::ready(Err("down".to_owned())))
        }
    }

    /// C21: an unknown install, a removed one and another tenant's call are `401`.
    #[tokio::test]
    async fn unknown_removed_and_other_tenant_are_401() {
        let store = Arc::new(EphemeralInstallStore::new());
        let trust = Trust::Installs(store.clone());
        let action = Target::Action("echo".into());
        let (install, tenant) = (Uuid::new_v4(), Uuid::new_v4());
        let ctx = install_ctx(install, tenant, true);
        assert_eq!(admit(&trust, &ctx, &action).await, Err(StatusCode::UNAUTHORIZED));
        store
            .apply(&key(install), &notice("installed", 1, install, tenant))
            .await
            .unwrap();
        assert_eq!(admit(&trust, &ctx, &action).await, Ok(()));
        let other_tenant = install_ctx(install, Uuid::new_v4(), true);
        assert_eq!(
            admit(&trust, &other_tenant, &action).await,
            Err(StatusCode::UNAUTHORIZED)
        );
        let other_issuer = ctx_with(
            json!({"iss": "https://other.test/api/modules", "sub": install.to_string(),
                   "tenant_id": tenant.to_string(), "tenant_slug": "acme"}),
            true,
        );
        assert_eq!(
            admit(&trust, &other_issuer, &action).await,
            Err(StatusCode::UNAUTHORIZED)
        );
        store
            .apply(&key(install), &notice("uninstalled", 2, install, tenant))
            .await
            .unwrap();
        assert_eq!(admit(&trust, &ctx, &action).await, Err(StatusCode::UNAUTHORIZED));
        // A removed install stays removed, whatever comes after.
        let stale = store
            .apply(&key(install), &notice("installed", 2, install, tenant))
            .await
            .unwrap();
        assert_eq!(stale, Applied::Stale);
        store
            .apply(&key(install), &notice("enabled", 3, install, tenant))
            .await
            .unwrap();
        assert_eq!(admit(&trust, &ctx, &action).await, Err(StatusCode::UNAUTHORIZED));
    }

    /// C21: a native call's `sub` is the module id, its tenant is present and `ACTIVE`; only a
    /// credential test may have platform scope and no tenant.
    #[tokio::test]
    async fn native_checks_sub_and_scope() {
        let native = |active| Trust::Native {
            module_id: "kn-notify".into(),
            tenants: Arc::new(Tenants(active)),
        };
        let tenant = Uuid::new_v4().to_string();
        let tenant_call = ctx_with(
            json!({"iss": ISS, "sub": "kn-notify", "tenant_id": tenant, "tenant_slug": "acme"}),
            false,
        );
        let port = Target::Port("kn-notify.send".into(), "send".into());
        let test = Target::CredentialTest("smtp-login".into());
        assert_eq!(admit(&native(true), &tenant_call, &port).await, Ok(()));
        assert_eq!(admit(&native(true), &tenant_call, &test).await, Ok(()));
        assert_eq!(
            admit(&native(false), &tenant_call, &port).await,
            Err(StatusCode::UNAUTHORIZED)
        );
        let unavailable = Trust::Native {
            module_id: "kn-notify".into(),
            tenants: Arc::new(Unavailable),
        };
        assert_eq!(
            admit(&unavailable, &tenant_call, &port).await,
            Err(StatusCode::SERVICE_UNAVAILABLE)
        );
        let other_module = ctx_with(
            json!({"iss": ISS, "sub": "kn-other", "tenant_id": tenant, "tenant_slug": "acme"}),
            false,
        );
        assert_eq!(
            admit(&native(true), &other_module, &port).await,
            Err(StatusCode::UNAUTHORIZED)
        );
        let no_tenant = ctx_with(json!({"iss": ISS, "sub": "kn-notify"}), false);
        assert_eq!(
            admit(&native(true), &no_tenant, &port).await,
            Err(StatusCode::UNAUTHORIZED)
        );
        let platform = ctx_with(json!({"iss": ISS, "sub": "kn-notify", "scope": "platform"}), false);
        assert_eq!(admit(&native(false), &platform, &test).await, Ok(()));
        assert_eq!(
            admit(&native(true), &platform, &port).await,
            Err(StatusCode::UNAUTHORIZED)
        );
        let platform_with_tenant = ctx_with(
            json!({"iss": ISS, "sub": "kn-notify", "scope": "platform", "tenant_id": tenant, "tenant_slug": "acme"}),
            false,
        );
        assert_eq!(
            admit(&native(true), &platform_with_tenant, &test).await,
            Err(StatusCode::UNAUTHORIZED)
        );
        // An `http` module never takes platform scope.
        let installs = Trust::Installs(Arc::new(EphemeralInstallStore::new()));
        assert_eq!(admit(&installs, &platform, &test).await, Err(StatusCode::UNAUTHORIZED));
    }

    /// C21: there is no default store for an `http` module.
    #[tokio::test]
    async fn build_requires_an_install_store() {
        let config = ModuleConfig::new(ISS, Audience::Base(base()));
        let refused = problems(Module::builder(config.clone(), version()).build());
        assert!(
            refused.iter().any(|problem| problem.contains("install store")),
            "{refused:?}"
        );
        let dir = std::env::temp_dir().join(format!("kn-module-installs-{}", Uuid::new_v4()));
        let store = FileInstallStore::new(&dir).unwrap();
        let built = Module::builder(config, version()).install_store(store).build();
        assert_eq!(problems(built), Vec::<String>::new());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// C21: an ephemeral store is refused unless allowed (or a `testing` build), and accepted
    /// with a `warn`.
    #[tokio::test]
    async fn ephemeral_store_only_when_allowed_and_warns() {
        assert!(EphemeralInstallStore::new().is_ephemeral());
        assert!(!FileInstallStore::new(std::env::temp_dir()).unwrap().is_ephemeral());
        assert_eq!(ephemeral_verdict(true, false, false), EphemeralVerdict::Refuse);
        assert_eq!(ephemeral_verdict(true, true, false), EphemeralVerdict::Warn);
        assert_eq!(ephemeral_verdict(true, false, true), EphemeralVerdict::Warn);
        assert_eq!(ephemeral_verdict(false, false, false), EphemeralVerdict::Durable);
        let config = ModuleConfig::new(ISS, Audience::Base(base()));
        let built = Module::builder(config, version())
            .install_store(EphemeralInstallStore::new())
            .allow_ephemeral()
            .build();
        assert_eq!(problems(built), Vec::<String>::new());
    }

    /// C21: installs outlive the store: a new store over the same directory knows them; a file
    /// name never carries a claim value.
    #[tokio::test]
    async fn file_store_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("kn-module-installs-{}", Uuid::new_v4()));
        let (install, tenant) = (Uuid::new_v4(), Uuid::new_v4());
        let traversal = InstallKey {
            iss: "../../etc/passwd".into(),
            install_id: install,
        };
        {
            let store = FileInstallStore::new(&dir).unwrap();
            let applied = store
                .apply(&key(install), &notice("installed", 1, install, tenant))
                .await
                .unwrap();
            assert!(matches!(applied, Applied::Applied(ref state) if state.last_sequence == 1));
            store
                .apply(&key(install), &notice("disabled", 2, install, tenant))
                .await
                .unwrap();
            store
                .apply(&traversal, &notice("installed", 1, install, tenant))
                .await
                .unwrap();
        }
        let store = FileInstallStore::new(&dir).unwrap();
        let state = store.get(&key(install)).await.unwrap().unwrap();
        assert_eq!(state.tenant_id, tenant);
        assert_eq!(state.last_sequence, 2);
        assert!(!state.removed);
        assert_eq!(
            store
                .apply(&key(install), &notice("enabled", 2, install, tenant))
                .await
                .unwrap(),
            Applied::Stale
        );
        assert_eq!(store.get(&key(Uuid::new_v4())).await.unwrap(), None);
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names.len(), 2, "{names:?}");
        assert!(names.iter().all(|name| name.len() == 64 + 5 && name.ends_with(".json")));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// C21: a native module needs a tenant check and a key refresh receiver.
    #[tokio::test]
    async fn native_requires_a_tenant_check() {
        let config = ModuleConfig::new(ISS, Audience::Native("kn-notify".into()));
        let refused = problems(Module::builder(config.clone(), version()).build());
        assert!(
            refused.iter().any(|problem| problem.contains("tenant check")),
            "{refused:?}"
        );
        assert!(
            refused.iter().any(|problem| problem.contains("key refresh")),
            "{refused:?}"
        );
        let (_sender, refresh) = KeyRefresh::channel();
        let built = Module::builder(config, version())
            .tenant_check(Tenants(true))
            .key_refresh(refresh)
            .build();
        assert_eq!(problems(built), Vec::<String>::new());
    }

    /// C21: a signal refetches the platform's keys, and a `kid` the set no longer lists is gone.
    #[tokio::test]
    async fn native_refresh_drops_a_discarded_kid() {
        let (old, _) = SigningKey::generate().unwrap();
        let (new, _) = SigningKey::generate().unwrap();
        let set = |keys: &[&SigningKey]| {
            json!({ "keys": keys.iter().map(|key| key.public_key().jwk()).collect::<Vec<_>>() }).to_string()
        };
        let served = Arc::new(Mutex::new(set(&[&old, &new])));
        let app = axum::Router::new().route(
            "/jwks",
            axum::routing::get({
                let served = served.clone();
                move || async move { served.lock().unwrap().clone() }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut config = ModuleConfig::new(
            format!("http://{address}/api/modules"),
            Audience::Native("kn-notify".into()),
        );
        config.jwks = Jwks::Url(format!("http://{address}/jwks"));
        let (sender, refresh) = KeyRefresh::channel();
        let module = Module::builder(config, version())
            .tenant_check(Tenants(true))
            .key_refresh(refresh)
            .build()
            .unwrap();
        module.refresh_keys().await.unwrap();
        let kids = |module: &Module| -> Vec<String> {
            let set = module.state.keys.set().unwrap();
            set.keys().iter().map(|key| key.kid().to_owned()).collect()
        };
        assert!(kids(&module).contains(&old.kid().to_owned()));
        *served.lock().unwrap() = set(&[&new]);
        sender.refresh();
        for _ in 0..250 {
            if !kids(&module).contains(&old.kid().to_owned()) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(kids(&module), vec![new.kid().to_owned()]);
    }
}
