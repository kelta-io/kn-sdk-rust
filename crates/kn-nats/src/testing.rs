//! A NATS server with JetStream in Docker, for integration tests (feature `testing`).
//!
//! CI has no NATS service: like the test databases (spec p1/01), the server runs on the node's
//! Docker daemon in a shared fixture-only bridge and publishes on that bridge's gateway address, which the
//! runner pod reaches. A daemon that cannot bind the gateway on its host (Docker Desktop, whose
//! bridge lives in a VM) publishes on 127.0.0.1 instead ([`publish_host`]). Host ports are chosen here, not by Docker, so a
//! [`NatsServer::restart`] keeps the address clients reconnect to. The container ends itself
//! after 2 hours if a test process dies before dropping the handle.

use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpStream;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use futures::TryStreamExt as _;
use kn_config::{Nats as NatsConfig, NatsBootstrap};
use kn_db::TenantId;
use uuid::Uuid;

use crate::config::{ConfigChange, ConfigChanged, ConfigDelivery};
use crate::consumer::Owner;
use crate::envelope::{EventContext, PlatformEvent, event_types};

/// A config delivery as the broadcast hands it to a handler: a tenant event when `tenant` is
/// set, else a platform event. For tests of config handlers.
pub fn config_delivery(
    collection: &str,
    tenant: Option<TenantId>,
    record_id: Uuid,
    change: ConfigChange,
) -> ConfigDelivery {
    let (event, owner) = config_event(collection, tenant, record_id, change);
    ConfigDelivery::received(event, owner)
}

/// [`config_delivery`] that this process held at `held` ([`ConfigDelivery::received_at`]).
pub fn config_delivery_held_at(
    collection: &str,
    tenant: Option<TenantId>,
    record_id: Uuid,
    change: ConfigChange,
    held: Instant,
) -> ConfigDelivery {
    let (event, owner) = config_event(collection, tenant, record_id, change);
    ConfigDelivery::received_held(event, owner, held)
}

fn config_event(
    collection: &str,
    tenant: Option<TenantId>,
    record_id: Uuid,
    change: ConfigChange,
) -> (PlatformEvent<ConfigChanged>, Owner) {
    let payload = ConfigChanged {
        collection: collection.to_owned(),
        record_id,
        change,
        version: None,
        changed_fields: Vec::new(),
        parents: Default::default(),
    };
    let event = PlatformEvent::new(
        event_types::CONFIG_CHANGED,
        tenant.map(|t| t.as_uuid()),
        &EventContext::default(),
        payload,
    );
    let owner = match tenant {
        Some(t) => Owner::Tenant(t),
        None => Owner::Platform,
    };
    (event, owner)
}

/// The `reloaded` delivery a reconnect or the backstop produces.
pub fn reloaded_delivery() -> ConfigDelivery {
    ConfigDelivery::reloaded()
}

/// A `kn.config.reload` delivery of `collection` for `tenant` (`None`: every tenant).
pub fn requested_reload_delivery(collection: &str, tenant: Option<TenantId>) -> ConfigDelivery {
    ConfigDelivery::requested(crate::config::ConfigReload {
        collection: collection.to_owned(),
        tenant_id: tenant.map(|t| t.as_uuid()),
    })
}

/// The image the tests run; the same one `kn-dev/compose.yaml` runs.
pub const NATS_IMAGE: &str =
    "nats:2.11.9-alpine@sha256:777787bbb4c7c4083ec2213b0b8b14151617610a3e0d85776bd995cd46599c73";

const READY_TIMEOUT: Duration = Duration::from_secs(30);
const FIXTURE_NETWORK: &str = "kn-nats-test-shared-v1";
const NETWORK_LABEL: &str = "io.kelta.testing.nats-network";

// One bridge per daemon avoids consuming Docker's entire default subnet pool when many
// test processes run concurrently or a killed process cannot remove its private network.
// Servers still have separate containers, JetStream storage, ports and verified server IDs.
fn fixture_network() -> Result<String, String> {
    if let Ok(info) = docker(&["network", "inspect", FIXTURE_NETWORK]) {
        return fixture_gateway(&info);
    }
    let creation = docker(&[
        "network",
        "create",
        "--driver",
        "bridge",
        "--label",
        "io.kelta.testing.nats-network=v1",
        FIXTURE_NETWORK,
    ]);
    // Concurrent first users may race to create the bridge. Inspect and verify the winner;
    // never remove/reconfigure an existing network or accept a foreign same-name bridge.
    let info = docker(&["network", "inspect", FIXTURE_NETWORK]).map_err(|inspection| {
        format!(
            "fixture bridge unavailable: {}; {inspection}",
            creation.err().unwrap_or_default()
        )
    })?;
    fixture_gateway(&info)
}

fn fixture_gateway(info: &str) -> Result<String, String> {
    let value: serde_json::Value = serde_json::from_str(info).map_err(|_| "invalid fixture bridge inspection")?;
    let networks = value
        .as_array()
        .filter(|items| items.len() == 1)
        .ok_or("fixture bridge inspection must identify exactly one network")?;
    let network = &networks[0];
    if network["Name"].as_str() != Some(FIXTURE_NETWORK)
        || network["Driver"].as_str() != Some("bridge")
        || network["Scope"].as_str() != Some("local")
        || network["Internal"].as_bool() != Some(false)
        || network["Labels"][NETWORK_LABEL].as_str() != Some("v1")
    {
        return Err("same-name network is not the owned NATS fixture bridge".to_owned());
    }
    let config = network["IPAM"]["Config"]
        .as_array()
        .filter(|items| items.len() == 1)
        .ok_or("fixture bridge must have one IPv4 gateway")?;
    let address = config[0]["Gateway"]
        .as_str()
        .ok_or("fixture bridge has no gateway")?
        .parse::<std::net::Ipv4Addr>()
        .map_err(|_| "fixture bridge has an invalid IPv4 gateway".to_owned())?;
    if address.is_unspecified() || address.is_multicast() || address.is_broadcast() {
        return Err("fixture bridge gateway must be a unicast address".to_owned());
    }
    Ok(address.to_string())
}

/// Set once a daemon refused to publish on the gateway: later starts of this process go straight
/// to loopback.
static PUBLISH_ON_LOOPBACK: AtomicBool = AtomicBool::new(false);
const LOOPBACK: &str = "127.0.0.1";

/// The address servers publish on: the fixture bridge's gateway (CI's runner pods reach the
/// node's daemon there), or 127.0.0.1 once the daemon could not bind the gateway. Creates the
/// bridge either way, since the containers join it.
fn publish_host() -> Result<String, String> {
    let gateway = fixture_network()?;
    Ok(if PUBLISH_ON_LOOPBACK.load(Ordering::Relaxed) {
        LOOPBACK.to_owned()
    } else {
        gateway
    })
}

/// A publish the daemon cannot bind because the address is not one of its host's: Docker
/// Desktop answers "ports are not available: … listen tcp4 <gateway>:<port>: bind: can't
/// assign requested address" (Linux says "cannot assign"). Then 127.0.0.1 is where the host
/// reaches the container, and later starts of this process publish there.
fn falls_back_to_loopback(host: &str, error: &str) -> bool {
    let unbindable = gateway_unbindable(host, error);
    if unbindable {
        PUBLISH_ON_LOOPBACK.store(true, Ordering::Relaxed);
    }
    unbindable
}

fn gateway_unbindable(host: &str, error: &str) -> bool {
    host != LOOPBACK && error.contains("assign requested address")
}

/// One isolated NATS server; dropping it removes only its container.
/// The fixture-only bridge is shared and bounded to one network per Docker daemon.
#[derive(Debug)]
pub struct NatsServer {
    id: String,
    host: String,
    port: u16,
    monitor_port: u16,
}

fn docker(args: &[&str]) -> Result<String, String> {
    let out = Command::new("docker")
        .args(args)
        .output()
        .map_err(|e| format!("docker {}: {e}", args.first().unwrap_or(&"")))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        Err(format!(
            "docker {}: {}",
            args.first().unwrap_or(&""),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

fn random_port() -> u16 {
    // IANA's dynamic/private range avoids registered services and Kubernetes' default
    // NodePort range (30000..=32767), which can intercept node gateway traffic in CI.
    let bits = Uuid::new_v4().as_u128();
    49_152 + u16::try_from(bits % 16_384).unwrap_or(0)
}

/// Probe the actual client endpoint, not just the separately published monitor port.
fn client_server_id(address: &str) -> Result<String, String> {
    let stream = TcpStream::connect_timeout(
        &address.parse().map_err(|e| format!("client endpoint: {e}"))?,
        Duration::from_secs(1),
    )
    .map_err(|e| format!("client endpoint: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .map_err(|e| e.to_string())?;
    let mut line = String::new();
    BufReader::new(stream)
        .take(4096)
        .read_line(&mut line)
        .map_err(|e| format!("client greeting: {e}"))?;
    let info = line
        .strip_prefix("INFO ")
        .ok_or_else(|| "client endpoint did not send NATS INFO".to_owned())?;
    let info: serde_json::Value = serde_json::from_str(info).map_err(|e| format!("client INFO: {e}"))?;
    info.get("server_id")
        .and_then(serde_json::Value::as_str)
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| "client INFO has no server id".to_owned())
}

fn same_server(client_id: &str, monitor: &str) -> Result<(), String> {
    let monitor: serde_json::Value = serde_json::from_str(monitor).map_err(|e| e.to_string())?;
    if monitor.get("server_id").and_then(serde_json::Value::as_str) == Some(client_id) {
        Ok(())
    } else {
        Err("client and monitor endpoints do not identify the same NATS server".to_owned())
    }
}

/// JetStream is healthy on the monitor port and the client port is the same server.
fn endpoint_ready(host: &str, port: u16, monitor_port: u16) -> Result<(), String> {
    let health: serde_json::Value =
        serde_json::from_str(&monitor_get_at(host, monitor_port, "/healthz?js-enabled-only=true")?)
            .map_err(|e| e.to_string())?;
    if health.get("status").and_then(serde_json::Value::as_str) != Some("ok") {
        return Err("JetStream is not healthy".to_owned());
    }
    let client_id = client_server_id(&format!("{host}:{port}"))?;
    same_server(&client_id, &monitor_get_at(host, monitor_port, "/varz")?)
}

fn monitor_get_at(host: &str, monitor_port: u16, path: &str) -> Result<String, String> {
    let addr = format!("{host}:{monitor_port}");
    let mut stream = TcpStream::connect_timeout(
        &addr.parse().map_err(|e| format!("{addr}: {e}"))?,
        Duration::from_secs(2),
    )
    .map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    write!(stream, "GET {path} HTTP/1.0\r\nHost: {addr}\r\n\r\n").map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    let mut status = String::new();
    reader.read_line(&mut status).map_err(|e| e.to_string())?;
    if !status.contains(" 200 ") {
        return Err(format!("{path}: {}", status.trim()));
    }
    let mut response = String::new();
    reader.read_to_string(&mut response).map_err(|e| e.to_string())?;
    Ok(response
        .split_once("\r\n\r\n")
        .map_or(response.clone(), |(_, body)| body.to_owned()))
}

impl NatsServer {
    /// Starts a server (`nats-server -js -m 8222`) and waits until it accepts clients.
    ///
    /// # Panics
    ///
    /// When Docker is missing or the server does not start: a test cannot run without it.
    pub fn start() -> Self {
        match Self::try_start() {
            Ok(server) => server,
            Err(e) => panic!("NATS test server: {e}"),
        }
    }

    fn try_start() -> Result<Self, String> {
        let id = format!("kn-nats-test-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let mut host = publish_host()?;
        let mut last_error = String::new();
        let mut attempts = 0;
        while attempts < 10 {
            attempts += 1;
            let (port, monitor_port) = (random_port(), random_port());
            if port == monitor_port {
                continue;
            }
            let client = format!("{host}:{port}:4222");
            let monitor = format!("{host}:{monitor_port}:8222");
            let created = docker(&[
                "run",
                "-d",
                "--name",
                &id,
                "--network",
                FIXTURE_NETWORK,
                "-p",
                &client,
                "-p",
                &monitor,
                "--entrypoint",
                "timeout",
                NATS_IMAGE,
                "-s",
                "INT",
                "7200",
                "nats-server",
                "-js",
                "-m",
                "8222",
            ]);
            match created {
                Ok(_) => {
                    let server = Self {
                        id,
                        host,
                        port,
                        monitor_port,
                    };
                    server.wait_ready()?;
                    return Ok(server);
                }
                Err(e) => {
                    // A port taken by something else: remove the half-made container, try others.
                    let _ = docker(&["rm", "-f", &id]);
                    if falls_back_to_loopback(&host, &e) {
                        host = LOOPBACK.to_owned();
                        attempts -= 1;
                    }
                    last_error = e;
                }
            }
        }
        Err(last_error)
    }

    fn ready(&self) -> Result<(), String> {
        endpoint_ready(&self.host, self.port, self.monitor_port)
    }

    fn wait_ready(&self) -> Result<(), String> {
        let deadline = Instant::now() + READY_TIMEOUT;
        let mut last_error = String::new();
        while Instant::now() < deadline {
            match self.ready() {
                Ok(()) => return Ok(()),
                Err(error) => last_error = error,
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let logs = docker(&["logs", &self.id]).unwrap_or_default();
        Err(format!("{} did not become ready: {last_error}; {logs}", self.id))
    }

    /// `nats://<gateway>:<port>`.
    pub fn url(&self) -> String {
        format!("nats://{}:{}", self.host, self.port)
    }

    /// The bootstrap config pointing at this server, without credentials.
    pub fn config(&self) -> NatsConfig {
        match NatsBootstrap::from_vars([("NATS_URL", self.url())]) {
            Ok(bootstrap) => bootstrap.nats,
            Err(e) => panic!("{e}"),
        }
    }

    /// The HTTP monitoring endpoint, e.g. `http://<gateway>:<port>`.
    pub fn monitor_url(&self) -> String {
        format!("http://{}:{}", self.host, self.monitor_port)
    }

    /// The body of a monitoring endpoint (`/connz`, `/jsz`, `/healthz`).
    pub fn monitor_get(&self, path: &str) -> Result<String, String> {
        monitor_get_at(&self.host, self.monitor_port, path)
    }

    /// Stops the server (SIGTERM, then SIGKILL after 2 seconds); its JetStream data stays.
    pub fn stop(&self) {
        if let Err(e) = docker(&["stop", "-t", "2", &self.id]) {
            panic!("{e}");
        }
    }

    /// Kills the server (SIGKILL, like `kill -9`); its JetStream data stays.
    pub fn kill(&self) {
        if let Err(e) = docker(&["kill", "-s", "KILL", &self.id]) {
            panic!("{e}");
        }
    }

    /// Starts a stopped or killed server again on the same address and waits until it is ready.
    pub fn start_again(&self) {
        if let Err(e) = docker(&["start", &self.id]).and_then(|_| self.wait_ready()) {
            panic!("{e}");
        }
    }

    /// [`NatsServer::stop`], then [`NatsServer::start_again`].
    pub fn restart(&self) {
        self.stop();
        self.start_again();
    }
}

/// Accounts the shared server defines (`s0` … `s127`): the most tests that can hold one at once.
const SHARED_ACCOUNTS: usize = 128;
const SHARED_PASSWORD: &str = "kn-nats-shared-test";
const SHARED_LABEL: &str = "io.kelta.testing.nats-shared";
const SHARED_LEASE_TIMEOUT: Duration = Duration::from_secs(120);
/// How long a caller waits for the shared server, from its first look. Longer than
/// [`READY_TIMEOUT`]: this window also covers `network inspect`, `create` and `start`, and on a
/// CI node whose Docker daemon serves every job's containers each of those can take seconds.
/// A 30 s window ended with the container still being created ("last state: absent").
const SHARED_READY_TIMEOUT: Duration = Duration::from_secs(120);
/// Each JetStream request of an account's emptying. The client's default (10 s) ended a delete on
/// a loaded CI node ("delete stream KV_KN_REVOCATIONS: … timed out").
const SHARED_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Passes of an account's emptying before the lease fails.
const SHARED_EMPTY_ATTEMPTS: u32 = 3;
/// The shared server's `max_file_store`. Unset, NATS takes three quarters of the free disk, so
/// the limit followed the node the job ran on. Each stream with `max_bytes` reserves that much of
/// it, and an account keeps its streams until the next lease empties it: with `KN_AUDIT` at its
/// seeded 256 MiB (`audit.queue.max-bytes`), every account can reserve 32 GiB together. Twice that
/// leaves room for another bounded stream. A reservation is bookkeeping: tests write very little.
const SHARED_MAX_FILE_STORE: u64 = 64 << 30;

/// One pass of [`SharedNats::empty`]: list the account's streams, delete each.
async fn empty_pass(jetstream: &async_nats::jetstream::Context) -> Result<(), String> {
    let names: Vec<String> = jetstream
        .stream_names()
        .try_collect()
        .await
        .map_err(|e| format!("list the account's streams: {e}"))?;
    for name in names {
        jetstream
            .delete_stream(&name)
            .await
            .map_err(|e| format!("delete stream {name}: {e}"))?;
    }
    Ok(())
}

/// The server config: the store limit, and one JetStream account per slot, each with the user of
/// the same name.
fn shared_config() -> String {
    let mut config = format!("jetstream {{ max_file_store: {SHARED_MAX_FILE_STORE} }}\naccounts {{\n");
    for slot in 0..SHARED_ACCOUNTS {
        config.push_str(&format!(
            "  s{slot} {{ jetstream: enabled, users: [{{user: s{slot}, password: \"{SHARED_PASSWORD}\"}}] }}\n"
        ));
    }
    config.push_str("}\n");
    config
}

/// The shared container's name: one per host and image, so test processes of one machine (or
/// runner pod) share a server and the leases below, which are files of that machine's temp
/// directory, cover every user of it.
fn shared_name() -> String {
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .or_else(|| command_output("hostname"))
        .unwrap_or_default();
    // `DefaultHasher::new()` has fixed keys: every process of one build computes the same name.
    let mut hasher = DefaultHasher::new();
    (host.trim(), NATS_IMAGE).hash(&mut hasher);
    let hex = format!("{:016x}", hasher.finish());
    format!("kn-nats-shared-{hex}")
}

fn command_output(program: &str) -> Option<String> {
    let out = Command::new(program).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// `host:port` of a published container port.
fn published(name: &str, container_port: u16) -> Result<(String, u16), String> {
    let line = docker(&["port", name, &format!("{container_port}/tcp")])?;
    let first = line.lines().next().unwrap_or_default();
    let (host, port) = first
        .rsplit_once(':')
        .ok_or_else(|| format!("docker port {name}: {line}"))?;
    let port = port.parse::<u16>().map_err(|e| format!("docker port {name}: {e}"))?;
    Ok((host.to_owned(), port))
}

/// How long the shared container may stay in one state other than `running` before a caller
/// removes it: a creator that died between `docker create` and `docker start`, or an exited
/// container Docker's `--rm` did not take away. Docker moves a healthy one on well within it,
/// even when a busy daemon takes seconds per `docker start`: a shorter limit removed instances
/// their creator was still starting.
const SHARED_STUCK_AFTER: Duration = Duration::from_secs(30);

/// One instance of the shared container, as `docker inspect` describes it. The id tells two
/// instances of the same name apart: a caller removes only the instance it looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SharedInstance {
    id: String,
    status: String,
}

/// What `docker inspect` says about the shared container: `None` when there is none.
fn shared_state(name: &str) -> Result<Option<SharedInstance>, String> {
    let format = format!(
        "{{{{index .Config.Labels \"{SHARED_LABEL}\"}}}} {{{{.Config.Image}}}} {{{{.Id}}}} {{{{.State.Status}}}}"
    );
    match docker(&["inspect", "--type", "container", "-f", &format, name]) {
        Ok(out) => {
            let mut parts = out.split_whitespace();
            match (parts.next(), parts.next(), parts.next(), parts.next()) {
                (Some("v1"), Some(image), Some(id), Some(status)) if image == NATS_IMAGE => Ok(Some(SharedInstance {
                    id: id.to_owned(),
                    status: status.to_owned(),
                })),
                _ => Err(format!("{name} exists but is not the owned shared NATS fixture")),
            }
        }
        Err(e) if e.contains("No such") => Ok(None),
        Err(e) => Err(e),
    }
}

/// Starts the shared server if no one has, and returns its host, client port and monitor port
/// once it is ready.
fn shared_endpoint() -> Result<(String, u16, u16), String> {
    shared_endpoint_named(&shared_name())
}

fn shared_dir(name: &str) -> Result<std::path::PathBuf, String> {
    let dir = std::env::temp_dir().join(name);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(dir)
}

fn running_endpoint(name: &str) -> Result<(String, u16, u16), String> {
    let (host, port) = published(name, 4222)?;
    let (_, monitor_port) = published(name, 8222)?;
    endpoint_ready(&host, port, monitor_port)?;
    Ok((host, port, monitor_port))
}

/// A running fixture serves callers directly. When a fixture needs to start, one process on
/// the runner creates or recovers it while the others wait on the same lock as its creator.
fn shared_endpoint_named(name: &str) -> Result<(String, u16, u16), String> {
    if shared_state(name)?.is_some_and(|instance| instance.status == "running")
        && let Ok(endpoint) = running_endpoint(name)
    {
        return Ok(endpoint);
    }
    let path = shared_dir(name)?.join("startup");
    let bootstrap = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    bootstrap.lock().map_err(|e| format!("{}: {e}", path.display()))?;
    wait_for_shared(name)
}

/// Only the bootstrap lock's holder starts a fixture or replaces a stuck instance. The wait
/// rechecks Docker after taking the lock because its previous holder may have started the server.
fn wait_for_shared(name: &str) -> Result<(String, u16, u16), String> {
    let started = Instant::now();
    let deadline = started + SHARED_READY_TIMEOUT;
    let mut readiness_deadline = None;
    let mut last_error = String::from("none");
    let mut last_state = String::from("not looked at");
    let mut looks = 0_u32;
    // The instance in a non-running state and since when it has been in it.
    let mut waiting: Option<(SharedInstance, Instant)> = None;
    while Instant::now() < readiness_deadline.map_or(deadline, |ready| deadline.max(ready)) {
        looks += 1;
        match shared_state(name)? {
            Some(instance) if instance.status == "running" => {
                last_state = format!("running ({})", short_id(&instance.id));
                waiting = None;
                match running_endpoint(name) {
                    Ok(endpoint) => return Ok(endpoint),
                    Err(e) => last_error = e,
                }
            }
            // Created a moment ago and being started by another caller, restarting, being
            // removed by Docker (`--rm`), or exited and about to be: wait for it to move on.
            Some(instance) => {
                last_state = format!("{} ({})", instance.status, short_id(&instance.id));
                let since = match &waiting {
                    Some((seen, since)) if *seen == instance => *since,
                    _ => {
                        let now = Instant::now();
                        waiting = Some((instance.clone(), now));
                        now
                    }
                };
                if since.elapsed() >= SHARED_STUCK_AFTER && instance.status != "removing" {
                    // Stuck: its creator died, or `--rm` did not take it. The id, not the name,
                    // so a newer instance someone else just created survives.
                    if let Err(e) = docker(&["rm", "-f", &instance.id]) {
                        last_error = e;
                    }
                    waiting = None;
                }
            }
            None => {
                last_state = String::from("absent");
                waiting = None;
                match start_shared(name) {
                    Ok(()) => {
                        // A loaded Docker daemon can return from start after the setup deadline.
                        // Give the new server its normal readiness window once, after that start.
                        readiness_deadline.get_or_insert_with(|| Instant::now() + READY_TIMEOUT);
                    }
                    // Another caller won the name (`Conflict … already in use`): wait for it.
                    Err(e) => last_error = e,
                }
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let logs = docker(&["logs", name]).unwrap_or_default();
    Err(format!(
        "{name} did not become ready within {SHARED_READY_TIMEOUT:?} ({looks} looks in {:?}); last state: {last_state}; last error: {last_error}; logs: {logs}",
        started.elapsed()
    ))
}

fn short_id(id: &str) -> &str {
    id.get(..12).unwrap_or(id)
}

/// Creates and starts the shared container. Create and start are two steps so a failed start
/// (a port taken by something else) removes this caller's own instance by id, never one another
/// caller made under the same name.
fn start_shared(name: &str) -> Result<(), String> {
    let host = publish_host()?;
    match create_shared(name, &host) {
        Err(e) if falls_back_to_loopback(&host, &e) => create_shared(name, LOOPBACK),
        other => other,
    }
}

fn create_shared(name: &str, host: &str) -> Result<(), String> {
    let (port, monitor_port) = (random_port(), random_port());
    if port == monitor_port {
        return Err(format!("{name}: picked the same port twice, {port}"));
    }
    let client = format!("{host}:{port}:4222");
    let monitor = format!("{host}:{monitor_port}:8222");
    let label = format!("{SHARED_LABEL}=v1");
    let config = format!("KN_NATS_CONFIG={}", shared_config());
    // `--rm`: the container goes away when its 2 hours end, and the next caller starts a new one.
    let id = docker(&[
        "create",
        "--rm",
        "--name",
        name,
        "--label",
        &label,
        "--network",
        FIXTURE_NETWORK,
        "-p",
        &client,
        "-p",
        &monitor,
        "-e",
        &config,
        "--entrypoint",
        "sh",
        NATS_IMAGE,
        "-c",
        "printf '%s' \"$KN_NATS_CONFIG\" > /tmp/kn-nats.conf && exec timeout -s INT 7200 nats-server -js -m 8222 -c /tmp/kn-nats.conf",
    ])?;
    if let Err(e) = docker(&["start", &id]) {
        let _ = docker(&["rm", "-f", &id]);
        return Err(e);
    }
    Ok(())
}

/// One test's own JetStream account on the host's shared NATS server (feature `testing`).
///
/// [`NatsServer::start`] gives a test a container of its own, about three seconds each. Many
/// tests share one instead: the first caller on a host starts a server with
/// 128 accounts, and [`SharedNats::acquire`] leases one account to the test (a file lock in the
/// temp directory, released when the handle drops or the process dies). An account has its own
/// streams, key-value buckets, consumers and subjects, so a test provisions the core streams
/// under their real names and sees nothing of any other test. The account is emptied when
/// leased, so a test never meets the previous holder's streams.
///
/// There is no `stop`, `kill` or `restart`: a server other tests use must stay up. A test of
/// reconnects or an outage keeps [`NatsServer::start`]. `monitor_get` answers for the whole
/// server (`/connz` lists every test's connections); the container ends after 2 hours.
///
/// ```ignore
/// let nats = SharedNats::acquire().await;
/// let client = Nats::connect(&nats.config(), "kn-core", NatsOptions::default())?;
/// kn_nats::streams::provision(&client, &CORE_STREAMS, StreamDecl::defaults).await?;
/// ```
#[derive(Debug)]
pub struct SharedNats {
    account: String,
    host: String,
    port: u16,
    monitor_port: u16,
    // Held for the lease: the lock ends with the file.
    _lease: std::fs::File,
}

impl SharedNats {
    /// Leases a free account, starting the shared server first when none runs, and empties it.
    ///
    /// # Panics
    ///
    /// When Docker is missing, the server does not start or every account is leased for two
    /// minutes: a test cannot run without it.
    pub async fn acquire() -> Self {
        match Self::try_acquire().await {
            Ok(shared) => shared,
            Err(e) => panic!("shared NATS test server: {e}"),
        }
    }

    async fn try_acquire() -> Result<Self, String> {
        let (host, port, monitor_port) = tokio::task::spawn_blocking(shared_endpoint)
            .await
            .map_err(|e| e.to_string())??;
        let dir = shared_dir(&shared_name())?;
        let deadline = Instant::now() + SHARED_LEASE_TIMEOUT;
        let (slot, lease) = loop {
            let start = usize::try_from(Uuid::new_v4().as_u128() % SHARED_ACCOUNTS as u128).unwrap_or(0);
            let mut taken = None;
            for offset in 0..SHARED_ACCOUNTS {
                let slot = (start + offset) % SHARED_ACCOUNTS;
                let path = dir.join(format!("slot-{slot}"));
                let file = std::fs::OpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .write(true)
                    .open(&path)
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                match file.try_lock() {
                    Ok(()) => {
                        taken = Some((slot, file));
                        break;
                    }
                    Err(std::fs::TryLockError::WouldBlock) => {}
                    Err(std::fs::TryLockError::Error(e)) => return Err(format!("{}: {e}", path.display())),
                }
            }
            if let Some(found) = taken {
                break found;
            }
            if Instant::now() >= deadline {
                return Err(format!("all {SHARED_ACCOUNTS} accounts are leased"));
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        let shared = Self {
            account: format!("s{slot}"),
            host,
            port,
            monitor_port,
            _lease: lease,
        };
        shared.empty().await?;
        Ok(shared)
    }

    /// Deletes every stream of the account (key-value buckets are streams), and with them their
    /// consumers.
    ///
    /// The server is shared by every test of the host, so on a loaded runner a JetStream request
    /// can outlast the client's default timeout. Each request gets [`SHARED_REQUEST_TIMEOUT`],
    /// and a pass that fails is retried [`SHARED_EMPTY_ATTEMPTS`] times in all: a delete that
    /// timed out may have happened, so each pass lists the streams again.
    async fn empty(&self) -> Result<(), String> {
        let options =
            async_nats::ConnectOptions::with_user_and_password(self.account.clone(), SHARED_PASSWORD.to_owned())
                .request_timeout(Some(SHARED_REQUEST_TIMEOUT));
        let url = format!("nats://{}:{}", self.host, self.port);
        let client = tokio::time::timeout(READY_TIMEOUT, options.connect(url))
            .await
            .map_err(|_| "connect to the shared server timed out".to_owned())?
            .map_err(|e| format!("connect to the shared server: {e}"))?;
        let jetstream = async_nats::jetstream::new(client);
        let mut attempt = 1;
        loop {
            match empty_pass(&jetstream).await {
                Ok(()) => return Ok(()),
                Err(e) if attempt >= SHARED_EMPTY_ATTEMPTS => return Err(e),
                Err(_) => {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        }
    }

    /// The account's name (`s0` … `s127`), which is also its user.
    pub fn account(&self) -> &str {
        &self.account
    }

    /// `nats://<account>:<password>@<gateway>:<port>`: the account's credentials are in the URL.
    pub fn url(&self) -> String {
        format!(
            "nats://{0}:{SHARED_PASSWORD}@{1}:{2}",
            self.account, self.host, self.port
        )
    }

    /// The bootstrap config pointing at this account.
    pub fn config(&self) -> NatsConfig {
        match NatsBootstrap::from_vars([("NATS_URL", self.url())]) {
            Ok(bootstrap) => bootstrap.nats,
            Err(e) => panic!("{e}"),
        }
    }

    /// The body of a monitoring endpoint of the whole server (`/jsz`, `/healthz`).
    pub fn monitor_get(&self, path: &str) -> Result<String, String> {
        monitor_get_at(&self.host, self.monitor_port, path)
    }
}

impl Drop for NatsServer {
    fn drop(&mut self) {
        let _ = docker(&["rm", "-f", &self.id]);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn greeting(reply: &'static str) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(reply.as_bytes()).unwrap();
        });
        (address, handle)
    }

    fn owned_bridge() -> serde_json::Value {
        serde_json::json!([{
            "Name": FIXTURE_NETWORK, "Driver": "bridge", "Scope": "local", "Internal": false,
            "Labels": {NETWORK_LABEL: "v1"}, "IPAM": {"Config": [{"Gateway": "172.30.0.1"}]}
        }])
    }

    #[test]
    fn an_unbindable_gateway_falls_back_to_loopback() {
        let desktop = "docker run: docker: Error response from daemon: ports are not available: exposing port TCP 172.20.0.1:50123 -> 127.0.0.1:0: listen tcp4 172.20.0.1:50123: bind: can't assign requested address";
        assert!(gateway_unbindable("172.20.0.1", desktop));
        assert!(gateway_unbindable(
            "172.20.0.1",
            "bind: cannot assign requested address"
        ));
        // A port someone else holds is retried on another port, not on loopback.
        assert!(!gateway_unbindable("172.20.0.1", "bind: address already in use"));
        // Loopback is the last resort.
        assert!(!gateway_unbindable(LOOPBACK, desktop));
    }

    #[test]
    fn fixture_gateway_requires_the_owned_local_bridge() {
        let valid = owned_bridge();
        assert_eq!(fixture_gateway(&valid.to_string()).unwrap(), "172.30.0.1");
        for (field, value) in [
            ("Name", serde_json::json!("foreign")),
            ("Driver", serde_json::json!("overlay")),
            ("Scope", serde_json::json!("swarm")),
            ("Internal", serde_json::json!(true)),
            ("Labels", serde_json::json!({})),
        ] {
            let mut wrong = valid.clone();
            wrong[0][field] = value;
            assert!(fixture_gateway(&wrong.to_string()).is_err(), "{field}");
        }
        assert!(fixture_gateway("[]").is_err());
        assert!(fixture_gateway("not JSON").is_err());
    }

    #[test]
    fn fixture_gateway_rejects_ambiguous_or_non_address_endpoints() {
        for config in [
            serde_json::json!([]),
            serde_json::json!([{"Gateway": "172.30.0.1"}, {"Gateway": "172.31.0.1"}]),
            serde_json::json!([{}]),
            serde_json::json!([{"Gateway": "127.0.0.1:4222"}]),
            serde_json::json!([{"Gateway": "not-an-address"}]),
            serde_json::json!([{"Gateway": "0.0.0.0"}]),
            serde_json::json!([{"Gateway": "224.0.0.1"}]),
            serde_json::json!([{"Gateway": "255.255.255.255"}]),
        ] {
            let mut wrong = owned_bridge();
            wrong[0]["IPAM"]["Config"] = config;
            assert!(fixture_gateway(&wrong.to_string()).is_err());
        }
    }

    #[test]
    fn fixture_ports_are_dynamic_private_not_node_ports() {
        for _ in 0..1024 {
            assert!((49_152..=65_535).contains(&random_port()));
        }
    }

    #[test]
    fn client_endpoint_requires_a_real_nats_greeting() {
        let (address, server) = greeting("INFO {\"server_id\":\"test-server\"}\r\n");
        assert_eq!(client_server_id(&address).unwrap(), "test-server");
        server.join().unwrap();
        let (address, server) = greeting("HTTP/1.1 200 OK\r\n");
        assert!(client_server_id(&address).is_err());
        server.join().unwrap();
        let (address, server) = greeting("INFO {}\r\n");
        assert!(client_server_id(&address).is_err());
        server.join().unwrap();
    }

    #[test]
    fn shared_config_defines_every_account_once() {
        let config = shared_config();
        for slot in 0..SHARED_ACCOUNTS {
            assert_eq!(config.matches(&format!("  s{slot} {{")).count(), 1, "s{slot}");
            assert!(config.contains(&format!("user: s{slot},")));
        }
        assert_eq!(config.matches("jetstream: enabled").count(), SHARED_ACCOUNTS);
        // An explicit store limit that holds every account's seeded KN_AUDIT reservation.
        assert!(config.starts_with(&format!("jetstream {{ max_file_store: {SHARED_MAX_FILE_STORE} }}\n")));
        const { assert!(SHARED_MAX_FILE_STORE >= SHARED_ACCOUNTS as u64 * (256 << 20)) };
        assert!(shared_name().starts_with("kn-nats-shared-"));
        assert_eq!(shared_name(), shared_name());
    }

    #[tokio::test]
    async fn a_leased_account_is_empty() {
        let shared = SharedNats::acquire().await;
        let client =
            async_nats::ConnectOptions::with_user_and_password(shared.account().to_owned(), SHARED_PASSWORD.to_owned())
                .connect(shared.url().rsplit_once('@').unwrap().1.to_owned())
                .await
                .unwrap();
        let client = client;
        let jetstream = async_nats::jetstream::new(client);
        for name in ["LEFTOVER_ONE", "LEFTOVER_TWO"] {
            jetstream
                .create_stream(async_nats::jetstream::stream::Config {
                    name: name.to_owned(),
                    subjects: vec![format!("{}.>", name.to_lowercase())],
                    ..Default::default()
                })
                .await
                .unwrap();
        }
        // What the next holder of this account goes through when it leases it.
        shared.empty().await.unwrap();
        let names: Vec<String> = jetstream.stream_names().try_collect().await.unwrap();
        assert!(names.is_empty(), "{names:?}");
    }

    /// Removes a test's own shared container, by name, when the test ends.
    struct RemoveOnDrop(String);

    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            let _ = docker(&["rm", "-f", &self.0]);
        }
    }

    fn fresh_shared_name() -> RemoveOnDrop {
        RemoveOnDrop(format!("kn-nats-shared-test-{}", Uuid::new_v4().simple()))
    }

    /// The start of a CI run: many processes ask for a server no one has started yet. Every
    /// caller gets the one server, none gives up after a few "already in use" answers.
    #[test]
    fn concurrent_callers_on_a_fresh_name_share_one_server() {
        let name = fresh_shared_name();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(16));
        let callers: Vec<_> = (0..16)
            .map(|_| {
                let (name, barrier) = (name.0.clone(), barrier.clone());
                thread::spawn(move || {
                    barrier.wait();
                    shared_endpoint_named(&name)
                })
            })
            .collect();
        let endpoints: Vec<_> = callers.into_iter().map(|c| c.join().unwrap()).collect();
        let first = endpoints[0].as_ref().unwrap();
        for endpoint in &endpoints {
            assert_eq!(endpoint.as_ref().unwrap(), first);
        }
        assert_eq!(shared_state(&name.0).unwrap().unwrap().status, "running");
    }

    /// A creator that died between `docker create` and `docker start` leaves a `created`
    /// container: the next caller removes that instance and starts its own.
    #[test]
    fn a_container_stuck_in_created_is_replaced() {
        let name = fresh_shared_name();
        let label = format!("{SHARED_LABEL}=v1");
        let stuck = docker(&["create", "--rm", "--name", &name.0, "--label", &label, NATS_IMAGE]).unwrap();
        shared_endpoint_named(&name.0).unwrap();
        let running = shared_state(&name.0).unwrap().unwrap();
        assert_eq!(running.status, "running");
        assert_ne!(running.id, stuck);
    }

    #[test]
    fn healthy_monitor_cannot_mask_a_different_client_server() {
        assert!(same_server("one", r#"{"server_id":"one"}"#).is_ok());
        assert!(same_server("one", r#"{"server_id":"two"}"#).is_err());
        assert!(same_server("one", r#"{"status":"ok"}"#).is_err());
    }
}
