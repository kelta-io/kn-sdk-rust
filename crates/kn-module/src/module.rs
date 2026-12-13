//! The service (C5): handler registrations checked against the version's declarations, then one
//! router.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::Router;
use kn_jose::JwksCache;
use kn_jose::verify::{CallVerifier, MemoryReplayGuard, ReplayGuard};
use serde_json::Value;

use crate::client::Api;
use crate::config::{Audience, ModuleConfig};
use crate::endpoint::Endpoint;
use crate::idempotency::{AnswerCache, MemoryAnswerCache};
use crate::installs::{InstallStore, KeyRefresh, TenantCheck, Trust};
use crate::jwks::Source;
use crate::pack::{PackError, Packed, VersionFiles};
use crate::routes::RouteKind;

/// What a version declares that needs a handler (C5).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Declared {
    /// Action keys, each `true` when the action is `async`.
    pub actions: BTreeMap<String, bool>,
    /// Job keys.
    pub jobs: BTreeSet<String>,
    /// `http` subscription keys.
    pub subscriptions: BTreeSet<String>,
    /// Provided ports: port → (version, operations).
    pub ports: BTreeMap<String, (i64, BTreeSet<String>)>,
    /// `module-routes.json`'s routes: key → kind.
    pub routes: BTreeMap<String, RouteKind>,
}

impl Declared {
    /// The declarations of `manifest` (an `http` capability: a `native` one is not called over
    /// HTTP) and `routes` (the package's `module-routes.json`, when it has one).
    pub(crate) fn of(manifest: &Value, routes: Option<&kn_routes::module::ModuleRoutesFile>, native: bool) -> Self {
        // An `http` module is called for its `http` capabilities; a native module, for its
        // `native` ones (kn-dev spec p4/07 C15).
        let runtime = if native { "native" } else { "http" };
        let http = |entry: &Value| entry.get("runtime").and_then(Value::as_str).unwrap_or("http") == runtime;
        let list = |name: &str| {
            manifest
                .get(name)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
        };
        let key = |entry: &Value| entry.get("key").and_then(Value::as_str).map(str::to_owned);
        let mut declared = Self::default();
        for action in list("actions").iter().filter(|a| http(a)) {
            if let Some(key) = key(action) {
                declared.actions.insert(key, action.get("async").is_some());
            }
        }
        for job in list("jobs").iter().filter(|j| http(j)) {
            declared.jobs.extend(key(job));
        }
        // A native subscription is never delivered over HTTP: its module reads the streams itself
        // (kn-dev spec p4/05 C5).
        let delivered =
            |entry: &Value| !native && entry.get("runtime").and_then(Value::as_str).unwrap_or("http") == "http";
        for subscription in list("subscriptions").iter().filter(|s| delivered(s)) {
            declared.subscriptions.extend(key(subscription));
        }
        for provided in list("provides") {
            let Some(port) = provided.get("port").and_then(Value::as_str) else {
                continue;
            };
            let version = provided.get("version").and_then(Value::as_i64).unwrap_or(1);
            let ops = provided
                .get("operations")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter(|op| http(op))
                .filter_map(|op| op.get("op").and_then(Value::as_str).map(str::to_owned))
                .collect();
            declared.ports.insert(port.to_owned(), (version, ops));
        }
        if let Some(file) = routes {
            for route in &file.routes {
                declared.routes.insert(route.key.clone(), RouteKind::of(route));
            }
        }
        declared
    }
}

/// Why [`Builder::build`] refused (C5): every problem, listed.
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    /// The version files do not pack (C6).
    #[error(transparent)]
    Pack(#[from] PackError),
    /// Registrations and declarations disagree, or a required store is missing.
    #[error("the module's handlers do not match its version: {}", .0.join("; "))]
    Mismatch(Vec<String>),
}

/// The registrations of one kind.
#[derive(Default)]
pub(crate) struct Registry {
    pub lifecycle: Option<Endpoint>,
    pub health: Option<Endpoint>,
    pub actions: BTreeMap<String, (bool, Endpoint)>,
    pub jobs: BTreeMap<String, Endpoint>,
    pub subscriptions: BTreeMap<String, Endpoint>,
    pub ports: BTreeMap<(String, String), Endpoint>,
    pub routes: BTreeMap<String, (RouteKind, Endpoint)>,
    pub credential_tests: BTreeMap<String, Endpoint>,
}

/// A module under construction: its configuration, version files and handlers.
pub struct Builder {
    pub(crate) config: ModuleConfig,
    pub(crate) version: VersionFiles,
    pub(crate) registry: Registry,
    pub(crate) problems: Vec<String>,
    install_store: Option<Arc<dyn InstallStore>>,
    allow_ephemeral: bool,
    tenant_check: Option<Arc<dyn TenantCheck>>,
    key_refresh: Option<KeyRefresh>,
    answer_cache: Option<Arc<dyn AnswerCache>>,
    replay_guard: Option<Arc<dyn ReplayGuard>>,
    in_flight: Option<crate::router::InFlight>,
}

/// The shared state of a built module.
pub(crate) struct State {
    pub config: ModuleConfig,
    pub packed: Packed,
    pub registry: Registry,
    pub declared: Declared,
    pub verifier: CallVerifier,
    pub keys: JwksCache<Source>,
    pub replay: Arc<dyn ReplayGuard>,
    pub answers: Arc<dyn AnswerCache>,
    pub trust: Trust,
    pub api: Arc<Api>,
    pub ready: AtomicBool,
    pub route_caps: Option<kn_routes::module::ModuleRoutesFile>,
    /// The route calls' in-flight limiter (kn-dev spec p8/21 R11), when the module set one.
    pub in_flight: Option<crate::router::InFlight>,
}

/// A built module: its router, its probe router (C8) and, for a native module, its key refresh.
#[derive(Clone)]
pub struct Module {
    pub(crate) state: Arc<State>,
}

impl Module {
    /// A module built from `config`, its `version` files and the handlers registered next.
    pub fn builder(config: ModuleConfig, version: VersionFiles) -> Builder {
        Builder {
            config,
            version,
            registry: Registry::default(),
            problems: Vec::new(),
            install_store: None,
            allow_ephemeral: false,
            tenant_check: None,
            key_refresh: None,
            answer_cache: None,
            replay_guard: None,
            in_flight: None,
        }
    }

    /// The module router: the version files unauthenticated (C7), every other path verified (C9).
    pub fn router(&self) -> Router {
        crate::router::router(self.state.clone())
    }

    /// The probe listener's router (C8): `GET /livez` and `GET /readyz`, nothing else.
    pub fn probe_router(&self) -> Router {
        crate::router::probe_router(self.state.clone())
    }

    /// The packed version this module serves.
    pub fn packed(&self) -> &Packed {
        &self.state.packed
    }

    /// Refetches the platform's keys, dropping a `kid` no longer listed (C21: a native module's
    /// `ConfigChanged` handler for `module-signing-keys` drives it through its [`KeyRefresh`]).
    ///
    /// # Errors
    /// The fetch failed; the old set is kept.
    pub async fn refresh_keys(&self) -> Result<(), kn_jose::cache::RefreshError> {
        let outcome = self.state.keys.refresh().await;
        if outcome.is_ok() {
            self.state.ready.store(true, Ordering::Release);
        }
        outcome
    }

    /// Binds `config.listen` and `config.probe_listen` and serves both until `shutdown` ends.
    ///
    /// # Errors
    /// A listener does not bind, or serving fails.
    pub async fn serve(&self, shutdown: impl std::future::Future<Output = ()> + Send + 'static) -> std::io::Result<()> {
        let listen = tokio::net::TcpListener::bind(self.state.config.listen).await?;
        let probe = tokio::net::TcpListener::bind(self.state.config.probe_listen).await?;
        let token = tokio_util::sync::CancellationToken::new();
        let stop = token.clone();
        tokio::spawn(async move {
            shutdown.await;
            stop.cancel();
        });
        let probes = {
            let token = token.clone();
            axum::serve(probe, self.probe_router()).with_graceful_shutdown(async move { token.cancelled().await })
        };
        let main = {
            let token = token.clone();
            axum::serve(listen, self.router()).with_graceful_shutdown(async move { token.cancelled().await })
        };
        let (main, probes) = tokio::join!(main, probes);
        main.and(probes)
    }
}

impl Builder {
    /// The store M13 decides with (C21): required for an `http` module.
    pub fn install_store(mut self, store: impl InstallStore + 'static) -> Self {
        self.install_store = Some(Arc::new(store));
        self
    }

    /// Accepts an [`EphemeralInstallStore`](crate::installs::EphemeralInstallStore) outside tests: a restart forgets every install, and
    /// every later call is `401` until a reinstall. Logs a `warn` at build.
    pub fn allow_ephemeral(mut self) -> Self {
        self.allow_ephemeral = true;
        self
    }

    /// A native module's tenant check (C21): required for a native audience.
    pub fn tenant_check(mut self, check: impl TenantCheck + 'static) -> Self {
        self.tenant_check = Some(Arc::new(check));
        self
    }

    /// A native module's key refresh receiver (C21): required for a native audience.
    pub fn key_refresh(mut self, refresh: KeyRefresh) -> Self {
        self.key_refresh = Some(refresh);
        self
    }

    /// The answer cache (C23); default [`MemoryAnswerCache`] bounded by `answer_cache_bytes`.
    pub fn answer_cache(mut self, cache: impl AnswerCache + 'static) -> Self {
        self.answer_cache = Some(Arc::new(cache));
        self
    }

    /// The replay guard (C10); default a [`MemoryReplayGuard`] of `max_replay_entries`.
    pub fn replay_guard(mut self, guard: impl ReplayGuard + 'static) -> Self {
        self.replay_guard = Some(Arc::new(guard));
        self
    }

    /// The route calls' in-flight limiter (kn-dev spec p8/21 R11): a route handler takes a slot
    /// with [`crate::routes::RouteCall::admit`]. Without one, `admit` always grants an unbounded
    /// slot and the module behaves as before.
    pub fn in_flight(mut self, limiter: crate::router::InFlight) -> Self {
        self.in_flight = Some(limiter);
        self
    }

    /// Checks every registration against the version's declarations and returns the module.
    ///
    /// # Errors
    /// The version does not pack, or [`BuildError::Mismatch`] with every problem.
    pub fn build(self) -> Result<Module, BuildError> {
        let Self {
            config,
            version,
            registry,
            mut problems,
            install_store,
            allow_ephemeral,
            tenant_check,
            key_refresh,
            answer_cache,
            replay_guard,
            in_flight,
        } = self;
        let base = match &config.audience {
            Audience::Base(base) => Some(base.as_str()),
            Audience::Native(_) => None,
        };
        let packed = crate::pack::pack(&version, base)?;
        let route_caps = packed.module_routes()?;
        let declared = Declared::of(
            packed.manifest(),
            route_caps.as_ref(),
            matches!(config.audience, Audience::Native(_)),
        );
        problems.extend(mismatches(&declared, &registry));
        let trust = match &config.audience {
            Audience::Base(_) => match install_store {
                Some(store) => {
                    match crate::installs::ephemeral_verdict(
                        store.is_ephemeral(),
                        allow_ephemeral,
                        cfg!(any(test, feature = "testing")),
                    ) {
                        crate::installs::EphemeralVerdict::Refuse => problems.push(
                            "an ephemeral install store needs allow_ephemeral() (a restart forgets every install)"
                                .to_owned(),
                        ),
                        crate::installs::EphemeralVerdict::Warn => {
                            tracing::warn!("installs are kept in memory: a restart forgets every install");
                        }
                        crate::installs::EphemeralVerdict::Durable => {}
                    }
                    Some(Trust::Installs(store))
                }
                None => {
                    problems.push("an http module needs an install store (C21)".to_owned());
                    None
                }
            },
            Audience::Native(module_id) => {
                if tenant_check.is_none() {
                    problems.push("a native module needs a tenant check (C21)".to_owned());
                }
                if key_refresh.is_none() {
                    problems.push("a native module needs a key refresh receiver (C21)".to_owned());
                }
                tenant_check.map(|tenants| Trust::Native {
                    module_id: module_id.clone(),
                    tenants,
                })
            }
        };
        if !problems.is_empty() {
            return Err(BuildError::Mismatch(problems));
        }
        let Some(trust) = trust else {
            return Err(BuildError::Mismatch(vec!["no trust".to_owned()]));
        };
        let verifier = CallVerifier::new(config.issuer.clone(), config.audience.base(), config.skew_seconds)
            .map_err(|error| BuildError::Mismatch(vec![format!("the verifier: {error}")]))?;
        let keys = JwksCache::new(Source::new(&config).map_err(|error| BuildError::Mismatch(vec![error.to_string()]))?);
        let replay = replay_guard.unwrap_or_else(|| Arc::new(MemoryReplayGuard::new(config.max_replay_entries)));
        let answers = answer_cache
            .unwrap_or_else(|| Arc::new(MemoryAnswerCache::new(config.answer_cache_bytes, config.answer_ttl)));
        let api = Arc::new(Api::new(&config).map_err(|error| BuildError::Mismatch(vec![error.to_string()]))?);
        let module = Module {
            state: Arc::new(State {
                config,
                packed,
                registry,
                declared,
                verifier,
                keys,
                replay,
                answers,
                trust,
                api,
                ready: AtomicBool::new(false),
                route_caps,
                in_flight,
            }),
        };
        if let Some(refresh) = key_refresh {
            refresh.drive(module.clone());
        }
        Ok(module)
    }
}

/// C5: a declaration with no handler, a handler nothing declares, a sync handler for an `async`
/// action or the reverse, a route handler of another kind.
pub(crate) fn mismatches(declared: &Declared, registry: &Registry) -> Vec<String> {
    let mut problems = Vec::new();
    for (key, is_async) in &declared.actions {
        match registry.actions.get(key) {
            None => problems.push(format!("action `{key}` has no handler")),
            Some((registered_async, _)) if registered_async != is_async => problems.push(if *is_async {
                format!("action `{key}` is async: register it with async_action")
            } else {
                format!("action `{key}` is not async: register it with action")
            }),
            Some(_) => {}
        }
    }
    for key in registry
        .actions
        .keys()
        .filter(|key| !declared.actions.contains_key(*key))
    {
        problems.push(format!("action `{key}` is not declared"));
    }
    let pair = |kind: &str,
                declared: &BTreeSet<String>,
                registered: &mut dyn Iterator<Item = &String>,
                problems: &mut Vec<String>| {
        let registered: BTreeSet<&String> = registered.collect();
        for key in declared.iter().filter(|key| !registered.contains(key)) {
            problems.push(format!("{kind} `{key}` has no handler"));
        }
        for key in registered.iter().filter(|key| !declared.contains(**key)) {
            problems.push(format!("{kind} `{key}` is not declared"));
        }
    };
    pair("job", &declared.jobs, &mut registry.jobs.keys(), &mut problems);
    pair(
        "subscription",
        &declared.subscriptions,
        &mut registry.subscriptions.keys(),
        &mut problems,
    );
    let declared_ops: BTreeSet<String> = declared
        .ports
        .iter()
        .flat_map(|(port, (_, ops))| ops.iter().map(move |op| format!("{port}/{op}")))
        .collect();
    let registered_ops: Vec<String> = registry.ports.keys().map(|(port, op)| format!("{port}/{op}")).collect();
    pair(
        "port operation",
        &declared_ops,
        &mut registered_ops.iter(),
        &mut problems,
    );
    for (key, kind) in &declared.routes {
        match registry.routes.get(key) {
            None => problems.push(format!("route `{key}` has no handler")),
            Some((registered, _)) if registered != kind => {
                problems.push(format!("route `{key}` is a {kind} route, registered as {registered}"));
            }
            Some(_) => {}
        }
    }
    for key in registry.routes.keys().filter(|key| !declared.routes.contains_key(*key)) {
        problems.push(format!("route `{key}` is not declared"));
    }
    problems
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::json;

    use super::*;
    use crate::Call;
    use crate::actions::{ActionError, AsyncAnswer};
    use crate::installs::EphemeralInstallStore;
    use crate::routes::{RouteAnswer, RouteCall};

    /// Declares the sync action `a`, the async action `b`, the job `j`, the subscription `s`,
    /// the port operation `acme-example.lookup/find`, the `http` route `r` and the `sse` route
    /// `e`.
    fn declaring_everything() -> VersionFiles {
        crate::router::tests::version(
            json!({
                "actions": [{"key": "a"}, {"key": "b", "async": {"maxDurationSeconds": 60}}],
                "jobs": [{"key": "j"}],
                "subscriptions": [{"key": "s", "eventTypes": ["acme-example.done"]}],
                "provides": [{"port": "acme-example.lookup", "version": 1, "operations": [{"op": "find"}]}]
            }),
            Some(json!({"formatVersion": 1, "routes": [
                {"key": "r", "path": "/r", "methods": ["GET"], "auth": "required", "permission": "API_ACCESS"},
                {"key": "e", "path": "/e", "methods": ["GET"], "auth": "required", "permission": "API_ACCESS", "kind": "sse"}
            ]})),
        )
    }

    fn builder() -> Builder {
        let config = ModuleConfig::new(
            "https://platform.test/api/modules",
            Audience::Base("https://module.test".into()),
        );
        Module::builder(config, declaring_everything()).install_store(EphemeralInstallStore::new())
    }

    fn problems(builder: Builder) -> Vec<String> {
        match builder.build() {
            Ok(_) => Vec::new(),
            Err(BuildError::Mismatch(problems)) => problems,
            Err(other) => panic!("{other}"),
        }
    }

    async fn sync(_: Call<Value>) -> Result<Value, ActionError> {
        Ok(json!({}))
    }

    async fn deferred(_: Call<Value>) -> Result<AsyncAnswer<Value>, ActionError> {
        Ok(AsyncAnswer::Done(json!({})))
    }

    async fn page(_: RouteCall) -> RouteAnswer {
        RouteAnswer::empty(http::StatusCode::NO_CONTENT)
    }

    /// C5: every declaration without a handler and every handler without a declaration, listed.
    #[test]
    fn missing_and_undeclared_handlers_are_listed() {
        let listed = problems(
            builder()
                .action("a", sync)
                .action("zz", sync)
                .job("other", |_: Call<Value>| async {
                    Ok::<_, crate::jobs::JobError>(json!({}))
                })
                .subscription("elsewhere", |_| async { Ok(()) })
                .route("unknown", page),
        );
        for expected in [
            "action `b` has no handler",
            "action `zz` is not declared",
            "job `j` has no handler",
            "job `other` is not declared",
            "subscription `s` has no handler",
            "subscription `elsewhere` is not declared",
            "port operation `acme-example.lookup/find` has no handler",
            "route `r` has no handler",
            "route `e` has no handler",
            "route `unknown` is not declared",
        ] {
            assert!(
                listed.iter().any(|problem| problem == expected),
                "{expected}: {listed:?}"
            );
        }
        assert_eq!(listed.len(), 10, "{listed:?}");
    }

    /// C5: a sync handler for an `async` action, and the reverse, are refused.
    #[test]
    fn sync_for_async_is_refused() {
        let listed = problems(builder().async_action("a", deferred).action("b", sync));
        assert!(
            listed.contains(&"action `a` is not async: register it with action".to_owned()),
            "{listed:?}"
        );
        assert!(
            listed.contains(&"action `b` is async: register it with async_action".to_owned()),
            "{listed:?}"
        );
    }

    /// C5: a route handler of another kind than its route is refused.
    #[test]
    fn route_kind_must_match() {
        let listed = problems(
            builder()
                .action("a", sync)
                .async_action("b", deferred)
                .job("j", |_: Call<Value>| async {
                    Ok::<_, crate::jobs::JobError>(json!({}))
                })
                .subscription("s", |_| async { Ok(()) })
                .port_op(
                    "acme-example.lookup",
                    "find",
                    |_: Call<crate::ports::PortCall<Value>>| async { Ok::<_, crate::ports::PortError>(json!({})) },
                )
                .route("r", page)
                .route("e", page),
        );
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert!(listed[0].starts_with("route `e` is a sse route"), "{listed:?}");
        // Each kind matching, the module builds.
        assert!(
            builder()
                .action("a", sync)
                .async_action("b", deferred)
                .job("j", |_: Call<Value>| async {
                    Ok::<_, crate::jobs::JobError>(json!({}))
                })
                .subscription("s", |_| async { Ok(()) })
                .port_op(
                    "acme-example.lookup",
                    "find",
                    |_: Call<crate::ports::PortCall<Value>>| async { Ok::<_, crate::ports::PortError>(json!({})) }
                )
                .route("r", page)
                .sse("e", |_| async { Ok::<_, Box<RouteAnswer>>(futures::stream::empty()) })
                .build()
                .is_ok()
        );
    }
}
