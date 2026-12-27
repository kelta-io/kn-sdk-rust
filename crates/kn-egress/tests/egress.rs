//! The guard against a local TLS server (kn-dev spec p3/05 C18 test map). The server's
//! certificate is for `localhost` and `stand-in.test`, signed by a test-only CA.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use futures::StreamExt;
use futures::future::BoxFuture;
use futures::stream::FusedStream as _;
use kn_egress::{
    Blocked, Egress, EgressError, Limits, Lookup, Policy, Request, Roots, StreamLimits, Streamed, Upgrade,
};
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
    /// TLS, the head of a chunked `200`, then these chunks, each after a pause of this many
    /// milliseconds, then the end.
    Chunks(&'static [&'static str], u64),
    /// TLS, the request's head sent back in a `101` (as `x-request-head`, hex) with this extra
    /// header block, then every byte echoed.
    Echo(&'static str),
    /// TLS, then a `200` whose body is the request's head as received.
    Head,
}

struct Server {
    port: u16,
    accepted: Arc<AtomicUsize>,
    /// The protocol each TLS handshake negotiated by ALPN, in order (`None`: none).
    negotiated: Arc<std::sync::Mutex<Vec<Option<Vec<u8>>>>>,
}

async fn server(behaviour: Behaviour) -> Server {
    server_offering(behaviour, &[]).await
}

/// [`server`] whose TLS offers `alpn` (the server's preference order).
async fn server_offering(behaviour: Behaviour, alpn: &[&[u8]]) -> Server {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let negotiated: Arc<std::sync::Mutex<Vec<Option<Vec<u8>>>>> = Arc::default();
    let mut config =
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                CertificateDer::pem_slice_iter(CERT).collect::<Result<_, _>>().unwrap(),
                PrivateKeyDer::from_pem_slice(KEY).unwrap(),
            )
            .unwrap();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let count = Arc::clone(&accepted);
    let protocols = Arc::clone(&negotiated);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { return };
            count.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let protocols = Arc::clone(&protocols);
            tokio::spawn(async move {
                if let Behaviour::Silent = behaviour {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    drop(tcp);
                    return;
                }
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                protocols
                    .lock()
                    .unwrap()
                    .push(tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec));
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
                    Behaviour::Chunks(chunks, pause) => {
                        let _ = tls
                            .write_all(b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n")
                            .await;
                        let _ = tls.flush().await;
                        for chunk in chunks {
                            tokio::time::sleep(Duration::from_millis(pause)).await;
                            let framed = format!("{:x}\r\n{chunk}\r\n", chunk.len());
                            if tls.write_all(framed.as_bytes()).await.is_err() || tls.flush().await.is_err() {
                                return;
                            }
                        }
                        let _ = tls.write_all(b"0\r\n\r\n").await;
                    }
                    Behaviour::Echo(extra) => {
                        let hex: String = head.iter().map(|b| format!("{b:02x}")).collect();
                        let answer = format!(
                            "HTTP/1.1 101 Switching Protocols\r\nconnection: Upgrade\r\nupgrade: websocket\r\nx-request-head: {hex}\r\n{extra}\r\n"
                        );
                        let _ = tls.write_all(answer.as_bytes()).await;
                        let _ = tls.flush().await;
                        loop {
                            match tls.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if tls.write_all(&buf[..n]).await.is_err() || tls.flush().await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    Behaviour::Head => {
                        let answer = format!(
                            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                            head.len()
                        );
                        let _ = tls.write_all(answer.as_bytes()).await;
                        let _ = tls.write_all(&head).await;
                    }
                    Behaviour::Silent => {}
                }
                let _ = tls.shutdown().await;
            });
        }
    });
    Server {
        port,
        accepted,
        negotiated,
    }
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
    // Linux may refuse an unused loopback address immediately; macOS may time out connecting.
    // Either is a connection failure, while lookup count and the fixture's accepted socket count
    // independently prove a fresh lookup and no pooled connection.
    assert!(matches!(
        again.unwrap_err(),
        EgressError::Unreachable | EgressError::Timeout
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 2, "the next call uses its own lookup");
    assert_eq!(
        server.accepted.load(Ordering::SeqCst),
        1,
        "no pooled connection outlives its call"
    );
}

#[tokio::test]
async fn preflight_does_not_connect_and_send_pins_a_fresh_guarded_lookup() {
    const REDIRECT: &str = "HTTP/1.1 307 Temporary Redirect\r\nlocation: https://evil.invalid/\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
    let server = server(Behaviour::Answer(REDIRECT)).await;
    // This test-only policy allows the ephemeral local TLS fixture port, with no host exemption.
    let policy = open(server.port);
    let target = url(&format!("https://localhost:{}/secret-endpoint", server.port));
    let (answers, calls) = lookup(&[&["127.0.0.2"], &["127.0.0.1"], &["127.0.0.2"]]);
    let egress = egress().with_lookup(answers);
    egress
        .validate_destination(&policy, &target, Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(server.accepted.load(Ordering::SeqCst), 0);
    let request = Request::get(target).private_path();
    assert!(!format!("{request:?}").contains("secret-endpoint"));
    let response = egress.send(&policy, request, LIMITS).await.unwrap();
    assert_eq!(response.status.as_u16(), 307, "redirect is an answer, never followed");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "each operation resolves once; the pinned TLS connection does not resolve again"
    );
    assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn headers_only_returns_status_and_retry_after_without_polling_oversize_body() {
    for response in [
        "HTTP/1.1 201 Created\r\ncontent-length: 99999999\r\nconnection: close\r\n\r\n",
        "HTTP/1.1 429 Too Many Requests\r\nretry-after: 120\r\ncontent-length: 99999999\r\nconnection: close\r\n\r\n",
    ] {
        let server = server(Behaviour::Answer(response)).await;
        let (answers, calls) = lookup(&[&["127.0.0.1"]]);
        let egress = egress().with_lookup(answers);
        let target = url(&format!("https://localhost:{}/", server.port));
        let answer = egress
            .send_head(&open(server.port), Request::get(target), LIMITS.connect, LIMITS.total)
            .await
            .unwrap();
        let expected = if response.contains("201") { 201 } else { 429 };
        assert_eq!(answer.status.as_u16(), expected);
        if expected == 429 {
            assert_eq!(answer.headers["retry-after"], "120");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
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

#[test]
fn debug_omits_the_query() {
    // Kn-dev spec p6/10 C18: an API key may travel in the query.
    let request = Request::get(url("https://api.example.test:8443/v1/items?api_key=key-in-the-url&x=1"));
    let shown = format!("{request:?}");
    assert!(!shown.contains("key-in-the-url"), "{shown}");
    assert!(!shown.contains("api_key"), "{shown}");
    assert!(
        shown.contains("api.example.test") && shown.contains("8443") && shown.contains("/v1/items"),
        "{shown}"
    );
}

#[tokio::test]
async fn secret_query_pairs_are_sent_and_never_shown() {
    let server = server(Behaviour::Head).await;
    let (lookup, _) = lookup(&[&["127.0.0.1"]]);
    let request = Request::get(url(&format!("https://stand-in.test:{}/echo?plain=1", server.port)))
        .query_pair_secret("api_key", kn_config::Secret::new("s3cret value/+".to_owned()));
    let shown = format!("{request:?}");
    assert!(!shown.contains("s3cret") && !shown.contains("api_key"), "{shown}");
    let answer = egress()
        .with_lookup(lookup)
        .send(&listed(server.port), request, LIMITS)
        .await
        .unwrap();
    let head = String::from_utf8(answer.body.to_vec()).unwrap();
    let line = head.lines().next().unwrap();
    assert_eq!(line, "GET /echo?plain=1&api_key=s3cret+value%2F%2B HTTP/1.1", "{head}");
    // An error holds no URL whatever happens: a blocked destination with a secret pair.
    let refused = egress()
        .send(
            &open(1),
            Request::get(url("https://stand-in.test:2/x"))
                .query_pair_secret("api_key", kn_config::Secret::new("s3cret".to_owned())),
            LIMITS,
        )
        .await
        .unwrap_err();
    assert!(!format!("{refused:?} {refused}").contains("s3cret"));
}

#[test]
fn secret_headers_are_sensitive() {
    let request = Request::get(url("https://api.example.test/"))
        .secret_header(
            http::HeaderName::from_static("x-api-key"),
            &kn_config::Secret::new("Token header-secret".to_owned()),
        )
        .unwrap();
    assert!(!format!("{request:?}").contains("header-secret"));
    assert!(request.headers().get("x-api-key").unwrap().is_sensitive());
    assert!(
        Request::get(url("https://api.example.test/"))
            .secret_header(
                http::HeaderName::from_static("x-api-key"),
                &kn_config::Secret::new("bad\nvalue".to_owned())
            )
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

const STREAM: StreamLimits = StreamLimits {
    connect: Duration::from_secs(2),
    head: Duration::from_secs(5),
    idle: Duration::from_secs(5),
    total: None,
    max_body: 64 * 1024,
};

/// Reads a streamed body to its end: the bytes passed on, and the error that ended it.
async fn drain(mut answer: Streamed) -> (Vec<u8>, Option<EgressError>) {
    let mut body = Vec::new();
    while let Some(chunk) = answer.body.next().await {
        match chunk {
            Ok(chunk) => body.extend_from_slice(&chunk),
            Err(error) => return (body, Some(error)),
        }
    }
    assert!(answer.body.next().await.is_none(), "an ended body stays ended");
    (body, None)
}

/// A WebSocket handshake request, as core writes one.
fn handshake(target: Url) -> Request {
    use http::HeaderValue;
    use http::header::{CONNECTION, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_PROTOCOL, SEC_WEBSOCKET_VERSION, UPGRADE};
    Request::get(target)
        .header(CONNECTION, HeaderValue::from_static("Upgrade"))
        .header(UPGRADE, HeaderValue::from_static("websocket"))
        .header(SEC_WEBSOCKET_VERSION, HeaderValue::from_static("13"))
        .header(SEC_WEBSOCKET_KEY, HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="))
        .header(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static("chat.v1"))
}

// kn-dev spec p4/06 C14: the streamed send runs the buffered send's guard on its one connection.
#[tokio::test]
async fn the_guard_holds_on_a_streamed_call() {
    // Every resolved address is checked, and an address literal too.
    let (answers, calls) = lookup(&[&["140.82.112.6", "10.0.0.7"]]);
    let egress = egress().with_lookup(answers);
    let policy = Policy::new(&[443], &[] as &[&str], &["10.0.0.0/8"]).unwrap();
    for target in ["https://api.example.test/", "https://10.1.2.3/"] {
        let error = egress
            .send_streaming(&policy, Request::get(url(target)), STREAM)
            .await
            .unwrap_err();
        assert_eq!(error, EgressError::Blocked(Blocked::Address), "{target}");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1, "a literal is not looked up");
    // The URL rules: https only, no userinfo, an allowed port.
    for (target, blocked) in [
        ("http://api.example.test/", Blocked::Scheme),
        ("https://user:pw@api.example.test/", Blocked::Userinfo),
        ("https://api.example.test:8443/", Blocked::Port),
    ] {
        let error = egress
            .send_streaming(&policy, Request::get(url(target)), STREAM)
            .await
            .unwrap_err();
        assert_eq!(error, EgressError::Blocked(blocked), "{target}");
    }

    // One lookup; the client connects to the checked address and never looks the host up again.
    let server = server(Behaviour::Chunks(&["data: a\n\n", "data: b\n\n"], 20)).await;
    let (answers, calls) = lookup(&[&["127.0.0.1"], &["127.0.0.2"]]);
    let egress = self::egress().with_lookup(answers);
    let target = url(&format!("https://localhost:{}/", server.port));
    let answer = egress
        .send_streaming(&open(server.port), Request::get(target.clone()), STREAM)
        .await
        .unwrap();
    assert_eq!(answer.status, 200);
    assert_eq!(answer.headers["content-type"], "text/event-stream");
    let (body, error) = drain(answer).await;
    assert_eq!((body.as_slice(), error), (&b"data: a\n\ndata: b\n\n"[..], None));
    assert_eq!(calls.load(Ordering::SeqCst), 1, "one lookup, none by the HTTP client");
    assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
    let again = egress
        .send_streaming(&open(server.port), Request::get(target), STREAM)
        .await;
    // Linux may refuse an unused loopback address immediately; macOS may time out connecting.
    // Either is a connection failure, while lookup count and the fixture's accepted socket count
    // independently prove a fresh lookup and no pooled connection.
    assert!(matches!(
        again.unwrap_err(),
        EgressError::Unreachable | EgressError::Timeout
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 2, "the next call uses its own lookup");
    assert_eq!(
        server.accepted.load(Ordering::SeqCst),
        1,
        "no pooled connection outlives its call"
    );

    // No redirect is followed: the 3xx is the answer.
    let elsewhere = self::server(Behaviour::Answer(OK)).await;
    let location: &'static str = Box::leak(
        format!(
            "HTTP/1.1 302 Found\r\nlocation: https://localhost:{}/\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            elsewhere.port
        )
        .into_boxed_str(),
    );
    let redirecting = self::server(Behaviour::Answer(location)).await;
    let (answers, _) = lookup(&[&["127.0.0.1"]]);
    let policy = Policy::new(&[redirecting.port, elsewhere.port], &[] as &[&str], &[] as &[&str]).unwrap();
    let answer = self::egress()
        .with_lookup(answers)
        .send_streaming(
            &policy,
            Request::get(url(&format!("https://localhost:{}/", redirecting.port))),
            STREAM,
        )
        .await
        .unwrap();
    assert_eq!(answer.status, 302);
    assert_eq!(elsewhere.accepted.load(Ordering::SeqCst), 0);

    // TLS is verified: without the test CA the handshake fails.
    let server = self::server(Behaviour::Answer(OK)).await;
    let (answers, _) = lookup(&[&["127.0.0.1"]]);
    let error = Egress::new(&Roots::webpki())
        .unwrap()
        .with_lookup(answers)
        .send_streaming(
            &open(server.port),
            Request::get(url(&format!("https://localhost:{}/", server.port))),
            STREAM,
        )
        .await
        .unwrap_err();
    assert_eq!(error, EgressError::Tls);
}

// kn-dev spec p4/06 C14, C19: the upgrade runs the same guard, pins the same address, and hands
// the 101's headers and the connection to the caller unchecked.
#[tokio::test]
async fn the_guard_holds_on_an_upgraded_call() {
    let (answers, calls) = lookup(&[&["140.82.112.6", "10.0.0.7"]]);
    let egress = egress().with_lookup(answers);
    let policy = Policy::new(&[443], &[] as &[&str], &["10.0.0.0/8"]).unwrap();
    for (target, blocked) in [
        ("https://api.example.test/live", Blocked::Address),
        ("https://10.1.2.3/live", Blocked::Address),
        ("http://api.example.test/live", Blocked::Scheme),
        ("wss://api.example.test/live", Blocked::Scheme),
        ("https://user:pw@api.example.test/live", Blocked::Userinfo),
        ("https://api.example.test:8443/live", Blocked::Port),
    ] {
        let error = egress
            .upgrade(&policy, handshake(url(target)), STREAM)
            .await
            .unwrap_err();
        assert_eq!(error, EgressError::Blocked(blocked), "{target}");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let server = server(Behaviour::Echo(
        "sec-websocket-protocol: other.v9\r\nsec-websocket-extensions: x\r\n",
    ))
    .await;
    let (answers, calls) = lookup(&[&["127.0.0.1"], &["127.0.0.2"]]);
    let egress = self::egress().with_lookup(answers);
    let target = url(&format!("https://localhost:{}/routes/live?x=1", server.port));
    let Upgrade::Switched(mut upgraded) = egress
        .upgrade(&open(server.port), handshake(target.clone()), STREAM)
        .await
        .unwrap()
    else {
        panic!("a 101 is a switched connection");
    };
    assert_eq!(calls.load(Ordering::SeqCst), 1, "one lookup, none by the HTTP client");
    assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
    // The raw 101 headers reach the caller, whatever they say: the caller checks them.
    assert_eq!(upgraded.headers["sec-websocket-protocol"], "other.v9");
    assert_eq!(upgraded.headers["sec-websocket-extensions"], "x");
    assert!(!upgraded.headers.contains_key("sec-websocket-accept"));
    // The handshake went out as HTTP/1.1 with the caller's headers and nothing ambient.
    let hex = upgraded.headers["x-request-head"].to_str().unwrap();
    let head: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
    assert!(head.starts_with("get /routes/live?x=1 http/1.1\r\n"), "{head}");
    for line in [
        "connection: upgrade\r\n",
        "upgrade: websocket\r\n",
        "sec-websocket-version: 13\r\n",
        "sec-websocket-key: dghlihnhbxbszsbub25jzq==\r\n",
        "sec-websocket-protocol: chat.v1\r\n",
    ] {
        assert!(head.contains(line), "{line:?} in {head}");
    }
    for ambient in [
        "cookie:",
        "authorization:",
        "user-agent:",
        "referer:",
        "sec-websocket-extensions:",
    ] {
        assert!(!head.contains(ambient), "{ambient} in {head}");
    }
    // The connection's bytes pass both ways.
    upgraded.io.write_all(b"ping").await.unwrap();
    upgraded.io.flush().await.unwrap();
    let mut echoed = [0u8; 4];
    upgraded.io.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"ping");
    drop(upgraded);

    // The next call looks up again, and the lookup now answers an address nothing listens on.
    let again = egress.upgrade(&open(server.port), handshake(target), STREAM).await;
    // Linux may refuse an unused loopback address immediately; macOS may time out connecting.
    // Either is a connection failure, while lookup count and the fixture's accepted socket count
    // independently prove a fresh lookup and no pooled connection.
    assert!(matches!(
        again.unwrap_err(),
        EgressError::Unreachable | EgressError::Timeout
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 2, "the next call uses its own lookup");
    assert_eq!(server.accepted.load(Ordering::SeqCst), 1);

    // Any other status is an ordinary answer, and a redirect is not followed.
    let elsewhere = self::server(Behaviour::Echo("")).await;
    let location: &'static str = Box::leak(
        format!(
            "HTTP/1.1 302 Found\r\nlocation: https://localhost:{}/\r\ncontent-length: 2\r\nconnection: close\r\n\r\nno",
            elsewhere.port
        )
        .into_boxed_str(),
    );
    let redirecting = self::server(Behaviour::Answer(location)).await;
    let (answers, _) = lookup(&[&["127.0.0.1"]]);
    let policy = Policy::new(&[redirecting.port, elsewhere.port], &[] as &[&str], &[] as &[&str]).unwrap();
    let Upgrade::Answered(answer) = self::egress()
        .with_lookup(answers)
        .upgrade(
            &policy,
            handshake(url(&format!("https://localhost:{}/", redirecting.port))),
            STREAM,
        )
        .await
        .unwrap()
    else {
        panic!("a 302 is an answer");
    };
    assert_eq!(answer.status, 302);
    assert_eq!(drain(answer).await, (b"no".to_vec(), None));
    assert_eq!(elsewhere.accepted.load(Ordering::SeqCst), 0);

    // A destination that never answers the handshake is a timeout at the head's deadline.
    let (answers, _) = lookup(&[&["127.0.0.1"]]);
    let quick = StreamLimits {
        head: Duration::from_millis(300),
        ..STREAM
    };
    let server = self::server(Behaviour::Silent).await;
    let started = Instant::now();
    let error = self::egress()
        .with_lookup(answers)
        .upgrade(
            &open(server.port),
            handshake(url(&format!("https://localhost:{}/", server.port))),
            quick,
        )
        .await
        .unwrap_err();
    assert_eq!(error, EgressError::Timeout);
    assert!(started.elapsed() < Duration::from_secs(3));
}

// kn-dev spec p4/06 C14, C19: a WebSocket needs HTTP/1.1 (RFC 6455; RFC 8441's HTTP/2 form is
// not spoken). Against a module whose TLS offers `h2` first, the upgrade offers only `http/1.1`,
// so the handshake negotiates it and the socket works; an ordinary send offers no protocol and
// stays on HTTP/1.1 too.
#[tokio::test]
async fn an_upgrade_negotiates_http1_with_a_server_offering_h2() {
    let server = server_offering(Behaviour::Echo(""), &[b"h2", b"http/1.1"]).await;
    let (answers, _) = lookup(&[&["127.0.0.1"]]);
    let target = url(&format!("https://localhost:{}/routes/live", server.port));
    let Upgrade::Switched(mut upgraded) = egress()
        .with_lookup(answers)
        .upgrade(&open(server.port), handshake(target), STREAM)
        .await
        .unwrap()
    else {
        panic!("a 101 is a switched connection");
    };
    assert_eq!(
        *server.negotiated.lock().unwrap(),
        [Some(b"http/1.1".to_vec())],
        "the upgrade's handshake negotiated http/1.1"
    );
    let hex = upgraded.headers["x-request-head"].to_str().unwrap();
    let head: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    assert!(
        head.starts_with(b"GET /routes/live HTTP/1.1\r\n"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    upgraded.io.write_all(b"ping").await.unwrap();
    upgraded.io.flush().await.unwrap();
    let mut echoed = [0u8; 4];
    upgraded.io.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"ping");
    drop(upgraded);

    let server = server_offering(Behaviour::Answer(OK), &[b"h2", b"http/1.1"]).await;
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
    assert_eq!(answer.status, 200);
    assert_eq!(
        *server.negotiated.lock().unwrap(),
        [None],
        "no protocol offered, none chosen"
    );
}

// kn-dev spec p4/06 C14: the head's deadline, the idle timeout between chunks, the whole-call
// deadline and the byte cap, counted while streaming.
#[tokio::test]
async fn a_streamed_call_counts_its_cap_and_idle_timeout() {
    let get = |port: u16| Request::get(url(&format!("https://localhost:{port}/")));
    let egress = || {
        let (answers, _) = lookup(&[&["127.0.0.1"]]);
        self::egress().with_lookup(answers)
    };

    // The cap is counted while streaming: bytes up to it pass, the chunk past it does not.
    let big = server(Behaviour::Big(256 * 1024)).await;
    let answer = egress()
        .send_streaming(&open(big.port), get(big.port), STREAM)
        .await
        .unwrap();
    assert_eq!(answer.status, 200, "the head arrives before the cap is passed");
    let (body, error) = drain(answer).await;
    assert_eq!(error, Some(EgressError::TooLarge));
    assert!(body.len() as u64 <= STREAM.max_body, "{} bytes passed on", body.len());
    assert!(body.iter().all(|b| *b == b'x'));

    // A body that ends exactly at the cap is whole.
    let exact = server(Behaviour::Big(4096)).await;
    let limits = StreamLimits {
        max_body: 4096,
        ..STREAM
    };
    let answer = egress()
        .send_streaming(&open(exact.port), get(exact.port), limits)
        .await
        .unwrap();
    let (body, error) = drain(answer).await;
    assert_eq!((body.len(), error), (4096, None));

    // A declared length over the cap is refused before anything is passed on.
    let declared = server(Behaviour::Answer("HTTP/1.1 200 OK\r\ncontent-length: 1000000\r\n\r\n")).await;
    let error = egress()
        .send_streaming(&open(declared.port), get(declared.port), STREAM)
        .await
        .unwrap_err();
    assert_eq!(error, EgressError::TooLarge);

    // The idle timeout runs between chunks: chunks that keep coming outlive it many times over.
    let steady = server(Behaviour::Chunks(&["a", "b", "c", "d", "e", "f"], 100)).await;
    let limits = StreamLimits {
        idle: Duration::from_millis(400),
        ..STREAM
    };
    let answer = egress()
        .send_streaming(&open(steady.port), get(steady.port), limits)
        .await
        .unwrap();
    assert_eq!(drain(answer).await, (b"abcdef".to_vec(), None));

    // A stream that stops sending ends at the idle timeout, with what arrived before it.
    let stalled = server(Behaviour::Chunks(&["first", "late"], 700)).await;
    let limits = StreamLimits {
        idle: Duration::from_millis(1000),
        ..STREAM
    };
    let mut answer = egress()
        .send_streaming(&open(stalled.port), get(stalled.port), limits)
        .await
        .unwrap();
    assert_eq!(answer.body.next().await.unwrap().unwrap().as_ref(), b"first");
    drop(answer);
    let limits = StreamLimits {
        idle: Duration::from_millis(200),
        ..STREAM
    };
    let answer = egress()
        .send_streaming(&open(stalled.port), get(stalled.port), limits)
        .await
        .unwrap();
    let started = Instant::now();
    let (body, error) = drain(answer).await;
    assert_eq!((body.as_slice(), error), (&b""[..], Some(EgressError::Timeout)));
    assert!(
        started.elapsed() < Duration::from_millis(650),
        "{:?}",
        started.elapsed()
    );

    // The whole-call deadline ends a body whose chunks never pause for the idle timeout.
    let slow = server(Behaviour::Chunks(&["a", "b", "c", "d", "e", "f", "g", "h"], 150)).await;
    let limits = StreamLimits {
        idle: Duration::from_secs(5),
        total: Some(Duration::from_millis(500)),
        ..STREAM
    };
    let started = Instant::now();
    let answer = egress()
        .send_streaming(&open(slow.port), get(slow.port), limits)
        .await
        .unwrap();
    let (body, error) = drain(answer).await;
    assert_eq!(error, Some(EgressError::Timeout));
    assert!(body.len() < 8 && started.elapsed() < Duration::from_millis(1100));

    // The head has its own deadline: a server that accepts and never answers.
    let silent = server(Behaviour::Silent).await;
    let limits = StreamLimits {
        head: Duration::from_millis(300),
        ..STREAM
    };
    let started = Instant::now();
    let error = egress()
        .send_streaming(&open(silent.port), get(silent.port), limits)
        .await
        .unwrap_err();
    assert_eq!(error, EgressError::Timeout);
    assert!(started.elapsed() < Duration::from_secs(3));

    // After its end, the body yields nothing more.
    let stalled = server(Behaviour::Stall).await;
    let limits = StreamLimits {
        idle: Duration::from_millis(100),
        ..STREAM
    };
    let mut answer = egress()
        .send_streaming(&open(stalled.port), get(stalled.port), limits)
        .await
        .unwrap();
    assert_eq!(answer.body.next().await, Some(Err(EgressError::Timeout)));
    assert_eq!(answer.body.next().await, None);
    // Fused: polled again after its end, it still yields `None` and never panics.
    assert!(answer.body.is_terminated());
    assert_eq!(answer.body.next().await, None);
}
