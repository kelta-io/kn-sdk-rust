//! Test helpers: a process on a loopback port, driven by a signal channel.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::{BuildInfo, Exit, Process, Readiness, Routes, Service, SignalSender, Signals, Timings};

/// `/api/test` answers at once, `/slow` after 500 ms, `/hang` never.
pub(crate) fn routes() -> Routes {
    Routes::new()
        .get("/api/test", || async { "test" })
        .get("/slow", || async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            "slow"
        })
        .get("/hang", || async {
            std::future::pending::<()>().await;
            "never"
        })
}

/// Short timings so a test's shutdown takes milliseconds.
pub(crate) fn timings() -> Timings {
    Timings {
        drain_delay: Duration::from_millis(20),
        shutdown_deadline: Duration::from_secs(5),
        backoff_initial: Duration::from_millis(10),
        backoff_max: Duration::from_millis(20),
        ..Timings::default()
    }
}

pub(crate) struct TestProcess {
    address: SocketAddr,
    signals: SignalSender,
    readiness: Readiness,
    exit: Mutex<Option<JoinHandle<Exit>>>,
    client: reqwest::Client,
}

impl TestProcess {
    pub(crate) async fn start(service: Service, timings: Timings) -> Self {
        Self::start_with(service, timings, |p| p).await
    }

    pub(crate) async fn start_with(service: Service, timings: Timings, extra: impl FnOnce(Process) -> Process) -> Self {
        Self::launch(extra(
            Process::new(BuildInfo {
                name: "test",
                version: "0.0.0",
            })
            .timings(timings)
            .service(service),
        ))
        .await
    }

    /// Runs `process` as it is: its timings come from its services.
    pub(crate) async fn launch(process: Process) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let readiness = process.readiness();
        let (signals, rx) = Signals::channel();
        let exit = tokio::spawn(process.run(vec![listener], rx));
        Self {
            address,
            signals,
            readiness,
            exit: Mutex::new(Some(exit)),
            // A new connection per request: a test sees what a fresh probe sees.
            client: reqwest::Client::builder().pool_max_idle_per_host(0).build().unwrap(),
        }
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }

    pub(crate) async fn get(&self, path: &str) -> (u16, String) {
        request(&self.client, self.address, path).await
    }

    pub(crate) fn get_in_background(&self, path: &'static str) -> JoinHandle<(u16, String)> {
        let client = self.client.clone();
        let address = self.address;
        tokio::spawn(async move { request(&client, address, path).await })
    }

    pub(crate) async fn wait_ready(&self) {
        for _ in 0..1_000 {
            if self.readiness.is_ready() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("process never became ready");
    }

    pub(crate) fn signal(&self) {
        self.signals.send();
    }

    pub(crate) async fn wait_exit(&self) -> Exit {
        let handle = self.exit.lock().unwrap().take().expect("already awaited");
        handle.await.unwrap()
    }

    pub(crate) async fn stop(&self) -> Exit {
        self.signal();
        self.wait_exit().await
    }
}

async fn request(client: &reqwest::Client, address: SocketAddr, path: &str) -> (u16, String) {
    let response = client.get(format!("http://{address}{path}")).send().await.unwrap();
    let status = response.status().as_u16();
    (status, response.text().await.unwrap())
}
