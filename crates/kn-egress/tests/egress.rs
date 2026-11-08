//! The guard against a local TLS server (kn-dev spec p3/05 C18 test map). The server's
//! certificate is for `localhost` and `stand-in.test`, signed by a test-only CA.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use futures::future::BoxFuture;
use kn_egress::{Blocked, Egress, EgressError, Limits, Lookup, Policy, Request, Roots};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

const CA: &[u8] = include_bytes!("fixtures/ca.test-only.pem");
const CERT: &[u8] = include_bytes!("fixtures/localhost.test-only.pem");
const KEY: &[u8] = include_bytes!("fixtures/localhost-key.test-only.pem");

const LIMITS: Limits = Limits {
    connect: Duration::from_secs(2),
    total: Duration::from_secs(5),
    max_body: 64 * 1024,
};

/// What the test server does with each connection.
#[derive(Clone, Copy)]
enum Behaviour {
    /// TLS, then this whole HTTP answer.
    Answer(&'static str),
    /// TLS, then a `200` with this many body bytes.
    Big(usize),
    /// Accepts TCP and never speaks.
    Silent,
    /// TLS, the head of a `200`, then nothing.
    Stall,
}

struct Server {
    port: u16,
    accepted: Arc<AtomicUsize>,
}

async fn server(behaviour: Behaviour) -> Server {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            CertificateDer::pem_slice_iter(CERT).collect::<Result<_, _>>().unwrap(),
            PrivateKeyDer::from_pem_slice(KEY).unwrap(),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { return };
            count.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Behaviour::Silent = behaviour {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    drop(tcp);
                    return;
                }
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut head = Vec::new();
                let mut buf = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                match behaviour {
                    Behaviour::Answer(text) => {
                        let _ = tls.write_all(text.as_bytes()).await;
                    }
                    Behaviour::Big(n) => {
                        let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n").await;
                        let _ = tls.write_all(&vec![b'x'; n]).await;
                    }
                    Behaviour::Stall => {
                        let _ = tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n").await;
                        let _ = tls.flush().await;
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                    Behaviour::Silent => {}
                }
                let _ = tls.shutdown().await;
            });
        }
    });
    Server { port, accepted }
}

const OK: &str = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok";

/// Answers from a list, one per call, counting the calls.
struct Answers {
    calls: Arc<AtomicUsize>,
    answers: Vec<Vec<IpAddr>>,
}

impl Lookup for Answers {
    fn lookup(&self, _host: String, _port: u16) -> BoxFuture<'static, std::io::Result<Vec<IpAddr>>> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        let answer = self.answers.get(n).or(self.answers.last()).cloned().unwrap_or_default();
        Box::pin(async move { Ok(answer) })
    }
}

fn lookup(answers: &[&[&str]]) -> (Answers, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let answers = answers
        .iter()
        .map(|a| a.iter().map(|ip| ip.parse().unwrap()).collect())
        .collect();
    (
        Answers {
            calls: Arc::clone(&calls),
            answers,
        },
        calls,
    )
}

fn egress() -> Egress {
    Egress::new(&Roots::with_extra_pem(CA).unwrap()).unwrap()
}

fn listed(port: u16) -> Policy {
    Policy::new(
        &[443],
        &[format!("stand-in.test:{port}")],
        &["127.0.0.0/8", "10.0.0.0/8"],
    )
    .unwrap()
}

fn open(port: u16) -> Policy {
    // No denied range and the server's port allowed: the address check passes on loopback.
    Policy::new(&[port], &[] as &[&str], &[] as &[&str]).unwrap()
}

fn url(text: &str) -> Url {
    Url::parse(text).unwrap()
}

#[tokio::test]
async fn refuses_denied_cidrs_after_resolution() {
    let (answers, calls) = lookup(&[&["140.82.112.6", "10.0.0.7"]]);
    let egress = egress().with_lookup(answers);
    let policy = Policy::new(&[443], &[] as &[&str], &["10.0.0.0/8"]).unwrap();
    let error = egress
        .send(&policy, Request::get(url("https://api.example.test/")), LIMITS)
        .await
        .unwrap_err();
    assert_eq!(
        error,
        EgressError::Blocked(Blocked::Address),
        "every address must be allowed"
    );
    assert_eq!(error.code(), "DESTINATION_BLOCKED");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let literal = egress
        .send(&policy, Request::get(url("https://10.1.2.3/")), LIMITS)
        .await
        .unwrap_err();
    assert_eq!(
        literal,
        EgressError::Blocked(Blocked::Address),
        "an address literal is checked too"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1, "a literal is not looked up");
}

#[tokio::test]
async fn refuses_ipv4_embedded_in_ipv6() {
    let policy = Policy::new(&[443], &[] as &[&str], &["127.0.0.0/8", "169.254.0.0/16"]).unwrap();
    for embedded in [
        "::ffff:127.0.0.1",
        "::127.0.0.1",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b:1::7f00:1",
        "2002:7f00:1::",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",
    ] {
        let (answers, _) = lookup(&[&[embedded]]);
        let error = egress()
            .with_lookup(answers)
            .send(&policy, Request::get(url("https://x.example.test/")), LIMITS)
            .await;
        assert_eq!(error.unwrap_err(), EgressError::Blocked(Blocked::Address), "{embedded}");
    }
    let literal = egress()
        .send(&policy, Request::get(url("https://[::ffff:127.0.0.1]/")), LIMITS)
        .await;
    assert_eq!(literal.unwrap_err(), EgressError::Blocked(Blocked::Address));
}

#[tokio::test]
async fn connects_to_the_checked_address_only() {
    let server = server(Behaviour::Answer(OK)).await;
    // The lookup answers the checked loopback address once, then one where nothing listens: a
    // client that looked the host up again (DNS rebinding) would not reach the server.
    let (answers, calls) = lookup(&[&["127.0.0.1"], &["127.0.0.2"]]);
    let egress = egress().with_lookup(answers);
    let target = url(&format!("https://localhost:{}/", server.port));
    let answer = egress
        .send(&open(server.port), Request::get(target.clone()), LIMITS)
        .await
        .unwrap();
    assert_eq!(answer.body.as_ref(), b"ok");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "one lookup, none by the HTTP client");
    assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
    let again = egress.send(&open(server.port), Request::get(target), LIMITS).await;
    assert_eq!(
        again.unwrap_err(),
        EgressError::Unreachable,
        "the next call uses its own lookup"
    );
    assert_eq!(
        server.accepted.load(Ordering::SeqCst),
        1,
        "no pooled connection outlives its call"
    );
}

#[tokio::test]
async fn verifies_tls_with_extra_ca_only() {
    let server = server(Behaviour::Answer(OK)).await;
    let target = url(&format!("https://stand-in.test:{}/", server.port));
    let (answers, _) = lookup(&[&["127.0.0.1"]]);
    let trusted = egress().with_lookup(answers);
    assert!(
        trusted
            .send(&listed(server.port), Request::get(target.clone()), LIMITS)
            .await
            .is_ok()
    );

    let (answers, _) = lookup(&[&["127.0.0.1"]]);
    let webpki = Egress::new(&Roots::webpki()).unwrap().with_lookup(answers);
    let error = webpki
        .send(&listed(server.port), Request::get(target), LIMITS)
        .await
        .unwrap_err();
    assert_eq!(error, EgressError::Tls);
    assert_eq!(error.code(), "TLS_FAILED");

    // The certificate is for its names only.
    let (answers, _) = lookup(&[&["127.0.0.1"]]);
    let policy = Policy::new(&[443], &[format!("other.test:{}", server.port)], &[] as &[&str]).unwrap();
    let wrong = egress()
        .with_lookup(answers)
        .send(
            &policy,
            Request::get(url(&format!("https://other.test:{}/", server.port))),
            LIMITS,
        )
        .await;
    assert_eq!(wrong.unwrap_err(), EgressError::Tls);
    assert!(Roots::with_extra_pem(b"not a certificate").is_err());
}

#[tokio::test]
async fn refuses_userinfo_and_other_ports() {
    let server = server(Behaviour::Answer(OK)).await;
    let (answers, calls) = lookup(&[&["127.0.0.1"]]);
    let egress = egress().with_lookup(answers);
    let policy = Policy::new(&[443], &[] as &[&str], &[] as &[&str]).unwrap();
    let other_port = egress
        .send(
            &policy,
            Request::get(url(&format!("https://localhost:{}/", server.port))),
            LIMITS,
        )
        .await;
    assert_eq!(other_port.unwrap_err(), EgressError::Blocked(Blocked::Port));
    let userinfo = egress
        .send(
            &open(server.port),
            Request::get(url(&format!("https://u:p@localhost:{}/", server.port))),
            LIMITS,
        )
        .await;
    assert_eq!(userinfo.unwrap_err(), EgressError::Blocked(Blocked::Userinfo));
    assert_eq!(calls.load(Ordering::SeqCst), 0, "refused before any lookup");
    assert_eq!(server.accepted.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn http_is_refused() {
    let (answers, calls) = lookup(&[&["140.82.112.6"]]);
    let error = egress()
        .with_lookup(answers)
        .send(&open(80), Request::get(url("http://api.example.test/")), LIMITS)
        .await;
    assert_eq!(error.unwrap_err(), EgressError::Blocked(Blocked::Scheme));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn follows_no_redirect() {
    let elsewhere = server(Behaviour::Answer(OK)).await;
    let location: &'static str = Box::leak(
        format!(
            "HTTP/1.1 302 Found\r\nlocation: https://localhost:{}/\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            elsewhere.port
        )
        .into_boxed_str(),
    );
    let redirecting = server(Behaviour::Answer(location)).await;
    let (answers, _) = lookup(&[&["127.0.0.1"]]);
    let policy = Policy::new(&[redirecting.port, elsewhere.port], &[] as &[&str], &[] as &[&str]).unwrap();
    let answer = egress()
        .with_lookup(answers)
        .send(
            &policy,
            Request::get(url(&format!("https://localhost:{}/", redirecting.port))),
            LIMITS,
        )
        .await
        .unwrap();
    assert_eq!(answer.status, 302, "a 3xx is the answer");
    assert_eq!(elsewhere.accepted.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn caps_the_response() {
    let streamed = server(Behaviour::Big(256 * 1024)).await;
    let (answers, _) = lookup(&[&["127.0.0.1"]]);
    let error = egress()
        .with_lookup(answers)
        .send(
            &open(streamed.port),
            Request::get(url(&format!("https://localhost:{}/", streamed.port))),
            LIMITS,
        )
        .await
        .unwrap_err();
    assert_eq!(error, EgressError::TooLarge);
    assert_eq!(error.code(), "UNEXPECTED_ANSWER");
    let declared: &'static str = "HTTP/1.1 200 OK\r\ncontent-length: 1000000\r\n\r\n";
    let big = server(Behaviour::Answer(declared)).await;
    let (answers, _) = lookup(&[&["127.0.0.1"]]);
    let error = egress()
        .with_lookup(answers)
        .send(
            &open(big.port),
            Request::get(url(&format!("https://localhost:{}/", big.port))),
            LIMITS,
        )
        .await;
    assert_eq!(
        error.unwrap_err(),
        EgressError::TooLarge,
        "a declared length over the cap is refused unread"
    );
}

#[tokio::test]
async fn times_out_connect_and_total() {
    let limits = Limits {
        connect: Duration::from_millis(300),
        total: Duration::from_millis(900),
        max_body: 1024,
    };
    let silent = server(Behaviour::Silent).await;
    let (answers, _) = lookup(&[&["127.0.0.1"]]);
    let started = Instant::now();
    let error = egress()
        .with_lookup(answers)
        .send(
            &open(silent.port),
            Request::get(url(&format!("https://localhost:{}/", silent.port))),
            limits,
        )
        .await
        .unwrap_err();
    assert_eq!(error, EgressError::Timeout);
    assert!(
        started.elapsed() < Duration::from_millis(850),
        "the connect limit, not the total: {:?}",
        started.elapsed()
    );

    let stall = server(Behaviour::Stall).await;
    let (answers, _) = lookup(&[&["127.0.0.1"]]);
    let started = Instant::now();
    let error = egress()
        .with_lookup(answers)
        .send(
            &open(stall.port),
            Request::get(url(&format!("https://localhost:{}/", stall.port))),
            limits,
        )
        .await
        .unwrap_err();
    assert_eq!(error, EgressError::Timeout);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the total limit holds: {:?}",
        started.elapsed()
    );

    /// A resolver that never answers.
    struct Never;
    impl Lookup for Never {
        fn lookup(&self, _host: String, _port: u16) -> BoxFuture<'static, std::io::Result<Vec<IpAddr>>> {
            Box::pin(futures::future::pending())
        }
    }
    let error = egress()
        .with_lookup(Never)
        .send(&open(443), Request::get(url("https://slow.example.test/")), limits)
        .await;
    assert_eq!(
        error.unwrap_err(),
        EgressError::Timeout,
        "the lookup is inside the total"
    );
}

#[tokio::test]
async fn allowed_hosts_bypass_only_the_listed_host_and_port() {
    let server = server(Behaviour::Answer(OK)).await;
    let (answers, _) = lookup(&[&["127.0.0.1"]]);
    let egress = egress().with_lookup(answers);
    let policy = listed(server.port);
    let target = format!("https://stand-in.test:{}/", server.port);
    assert!(
        egress.send(&policy, Request::get(url(&target)), LIMITS).await.is_ok(),
        "the listed host reaches loopback"
    );
    let other = egress
        .send(
            &policy,
            Request::get(url(&format!("https://localhost:{}/", server.port))),
            LIMITS,
        )
        .await;
    assert_eq!(
        other.unwrap_err(),
        EgressError::Blocked(Blocked::Port),
        "another host on the listed port"
    );
    let same_host = egress
        .send(&policy, Request::get(url("https://stand-in.test/")), LIMITS)
        .await;
    assert_eq!(
        same_host.unwrap_err(),
        EgressError::Blocked(Blocked::Address),
        "the listed host on another port"
    );
}

#[tokio::test]
async fn sends_the_bearer_and_nothing_ambient() {
    let request = Request::get(url("https://api.example.test/"))
        .bearer("token-value")
        .unwrap();
    assert!(
        !format!("{request:?}").contains("token-value"),
        "Debug shows header names only"
    );
    assert!(
        Request::get(url("https://api.example.test/"))
            .bearer("bad\ntoken")
            .is_err()
    );
}

/// Run in a child process by [`ignores_proxy_environment`], with the proxy variables set.
#[tokio::test]
#[ignore = "run by ignores_proxy_environment in a child process"]
async fn proxy_child() {
    if std::env::var_os("KN_EGRESS_PROXY_CHILD").is_none() {
        return;
    }
    let server = server(Behaviour::Answer(OK)).await;
    let (answers, _) = lookup(&[&["127.0.0.1"]]);
    let answer = egress()
        .with_lookup(answers)
        .send(
            &open(server.port),
            Request::get(url(&format!("https://localhost:{}/", server.port))),
            LIMITS,
        )
        .await
        .unwrap();
    assert_eq!(answer.body.as_ref(), b"ok");
    assert_eq!(
        server.accepted.load(Ordering::SeqCst),
        1,
        "the server, not the proxy, was reached"
    );
}

#[tokio::test]
async fn ignores_proxy_environment() {
    let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
    let reached = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&reached);
    tokio::spawn(async move {
        while proxy.accept().await.is_ok() {
            count.fetch_add(1, Ordering::SeqCst);
        }
    });
    let mut child = tokio::process::Command::new(std::env::current_exe().unwrap());
    child.args(["proxy_child", "--exact", "--ignored", "--nocapture"]);
    for name in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        child.env(name, &proxy_url);
    }
    child
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .env("KN_EGRESS_PROXY_CHILD", "1");
    let output = tokio::time::timeout(Duration::from_secs(60), child.output())
        .await
        .unwrap()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "the child ran the case"
    );
    assert_eq!(reached.load(Ordering::SeqCst), 0, "the proxy was never contacted");
}
