//! A NATS server with JetStream in Docker, for integration tests (feature `testing`).
//!
//! CI has no NATS service: like the test databases (spec p1/01), the server runs on the node's
//! Docker daemon in a shared fixture-only bridge and publishes on that bridge's gateway address, which the
//! runner pod and a local machine both reach. Host ports are chosen here, not by Docker, so a
//! [`NatsServer::restart`] keeps the address clients reconnect to. The container ends itself
//! after 2 hours if a test process dies before dropping the handle.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpStream;
use std::process::Command;
use std::time::{Duration, Instant};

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
    ConfigDelivery::received(event, owner)
}

/// The `reloaded` delivery a reconnect or the backstop produces.
pub fn reloaded_delivery() -> ConfigDelivery {
    ConfigDelivery::reloaded()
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
        let host = fixture_network()?;
        let mut last_error = String::new();
        for _ in 0..10 {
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
                    last_error = e;
                }
            }
        }
        Err(last_error)
    }

    fn ready(&self) -> Result<(), String> {
        let health: serde_json::Value =
            serde_json::from_str(&self.monitor_get("/healthz?js-enabled-only=true")?).map_err(|e| e.to_string())?;
        if health.get("status").and_then(serde_json::Value::as_str) != Some("ok") {
            return Err("JetStream is not healthy".to_owned());
        }
        let client_id = client_server_id(&format!("{}:{}", self.host, self.port))?;
        same_server(&client_id, &self.monitor_get("/varz")?)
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
        let addr = format!("{}:{}", self.host, self.monitor_port);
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
    fn healthy_monitor_cannot_mask_a_different_client_server() {
        assert!(same_server("one", r#"{"server_id":"one"}"#).is_ok());
        assert!(same_server("one", r#"{"server_id":"two"}"#).is_err());
        assert!(same_server("one", r#"{"status":"ok"}"#).is_err());
    }
}
