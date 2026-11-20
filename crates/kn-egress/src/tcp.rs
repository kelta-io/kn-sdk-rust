//! The TCP connector (kn-dev spec p5/12 C6): the guard of every tenant-chosen destination on a
//! raw stream, for a protocol the HTTP client does not speak (a tenant's SMTP relay).
//!
//! [`Egress::connect_tcp`] checks the port against the caller's own allowed ports (a relay's are
//! `notify.relay.allowed-ports`, not `net.egress.allowed-ports`), resolves the host once, checks
//! every address as [`Egress::send`] does (`net.egress.denied-cidrs`, the IPv4 an IPv6 address
//! embeds, Teredo), and connects only to a checked address. An exact `host:port` of
//! `net.egress.allowed-hosts` skips the port and address checks for that one destination. No proxy
//! variable is read: the stream is a plain `TcpStream` to the checked address. TLS stays the
//! caller's, so the connector holds no protocol.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::TcpStream;
use url::Host;

use crate::client::{Egress, EgressError};
use crate::policy::{Blocked, Policy};

impl Egress {
    /// A TCP stream to `host:port` if `policy` and `allowed_ports` allow it, the lookup and the
    /// connection within `deadline`. A refusal is [`EgressError::Blocked`] (`DESTINATION_BLOCKED`)
    /// before any connection; no address or no connection is [`EgressError::Unreachable`], past
    /// the deadline [`EgressError::Timeout`].
    pub async fn connect_tcp(
        &self,
        policy: &Policy,
        host: &str,
        port: u16,
        allowed_ports: &[u16],
        deadline: Duration,
    ) -> Result<TcpStream, EgressError> {
        tokio::time::timeout(deadline, self.connect_checked(policy, host, port, allowed_ports))
            .await
            .map_err(|_| EgressError::Timeout)?
    }

    async fn connect_checked(
        &self,
        policy: &Policy,
        host: &str,
        port: u16,
        allowed_ports: &[u16],
    ) -> Result<TcpStream, EgressError> {
        let target = policy
            .tcp_target(host, port, allowed_ports)
            .map_err(EgressError::Blocked)?;
        let addresses = match &target.host {
            Host::Ipv4(ip) => vec![IpAddr::V4(*ip)],
            Host::Ipv6(ip) => vec![IpAddr::V6(*ip)],
            Host::Domain(domain) => self
                .resolver()
                .lookup(domain.clone(), port)
                .await
                .map_err(|_| EgressError::Unreachable)?,
        };
        if addresses.is_empty() {
            return Err(EgressError::Unreachable);
        }
        if !target.listed && !addresses.iter().all(|ip| policy.address_allowed(*ip)) {
            return Err(EgressError::Blocked(Blocked::Address));
        }
        for ip in addresses {
            if let Ok(stream) = TcpStream::connect(SocketAddr::new(ip, port)).await {
                return Ok(stream);
            }
        }
        Err(EgressError::Unreachable)
    }
}

impl Policy {
    /// Checks a raw destination: a host name or an IP literal (an IPv6 one bare or in brackets),
    /// and a port in `allowed_ports` unless the exact `host:port` is listed.
    pub(crate) fn tcp_target(
        &self,
        host: &str,
        port: u16,
        allowed_ports: &[u16],
    ) -> Result<crate::policy::Target, Blocked> {
        if host.is_empty() || port == 0 {
            return Err(Blocked::Host);
        }
        let parsed = match host.parse::<Ipv6Addr>() {
            Ok(v6) => Host::Ipv6(v6),
            Err(_) => Host::parse(host).map_err(|_| Blocked::Host)?,
        };
        let listed = self.listed(&parsed, port);
        if !listed && !allowed_ports.contains(&port) {
            return Err(Blocked::Port);
        }
        Ok(crate::policy::Target {
            host: parsed,
            port,
            listed,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use futures::future::BoxFuture;

    use super::*;
    use crate::{Lookup, Roots};

    const DENIED: &[&str] = &["10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "::1/128"];
    const PORTS: &[u16] = &[465, 587, 2525];

    /// Answers fixed addresses and counts its lookups.
    #[derive(Clone)]
    struct Fixed(Vec<IpAddr>, Arc<AtomicUsize>);

    impl Lookup for Fixed {
        fn lookup(&self, _host: String, _port: u16) -> BoxFuture<'static, std::io::Result<Vec<IpAddr>>> {
            self.1.fetch_add(1, Ordering::SeqCst);
            let found = self.0.clone();
            Box::pin(async move { Ok(found) })
        }
    }

    fn egress(addresses: &[&str]) -> (Egress, Arc<AtomicUsize>) {
        let count = Arc::new(AtomicUsize::new(0));
        let fixed = Fixed(addresses.iter().map(|a| a.parse().unwrap()).collect(), count.clone());
        (Egress::new(&Roots::webpki()).unwrap().with_lookup(fixed), count)
    }

    fn policy(hosts: &[&str], denied: &[&str]) -> Policy {
        Policy::new(&[443], hosts, denied).unwrap()
    }

    async fn connect(egress: &Egress, policy: &Policy, host: &str, port: u16) -> Result<TcpStream, EgressError> {
        egress
            .connect_tcp(policy, host, port, PORTS, Duration::from_secs(5))
            .await
    }

    fn blocked(result: Result<TcpStream, EgressError>) -> Option<Blocked> {
        match result {
            Err(EgressError::Blocked(why)) => Some(why),
            _ => None,
        }
    }

    #[tokio::test]
    async fn refuses_a_denied_address() {
        let (egress, count) = egress(&["10.1.2.3"]);
        let p = policy(&[], DENIED);
        assert_eq!(
            blocked(connect(&egress, &p, "relay.example.com", 587).await),
            Some(Blocked::Address)
        );
        assert_eq!(count.load(Ordering::SeqCst), 1);
        assert_eq!(
            blocked(connect(&egress, &p, "127.0.0.1", 587).await),
            Some(Blocked::Address)
        );
        assert_eq!(
            blocked(connect(&egress, &p, "169.254.169.254", 587).await),
            Some(Blocked::Address)
        );
        // One denied address among allowed ones refuses the destination.
        let (mixed, _) = self::egress(&["8.8.8.8", "10.0.0.1"]);
        assert_eq!(
            blocked(connect(&mixed, &p, "relay.example.com", 587).await),
            Some(Blocked::Address)
        );
    }

    #[tokio::test]
    async fn refuses_an_embedded_ipv4() {
        let p = policy(&[], DENIED);
        for embedded in ["::ffff:127.0.0.1", "64:ff9b::a9fe:a9fe", "2002:a00:1::1", "2001::1"] {
            let (egress, _) = egress(&[embedded]);
            assert_eq!(
                blocked(connect(&egress, &p, "relay.example.com", 587).await),
                Some(Blocked::Address),
                "{embedded}"
            );
        }
        let (egress, _) = egress(&[]);
        assert_eq!(
            blocked(connect(&egress, &p, "::ffff:10.0.0.1", 587).await),
            Some(Blocked::Address)
        );
        assert_eq!(
            blocked(connect(&egress, &p, "[::1]", 587).await),
            Some(Blocked::Address)
        );
    }

    #[tokio::test]
    async fn refuses_a_port_outside_the_list() {
        let (egress, count) = egress(&["8.8.8.8"]);
        let p = policy(&[], DENIED);
        assert_eq!(
            blocked(connect(&egress, &p, "relay.example.com", 25).await),
            Some(Blocked::Port)
        );
        // `net.egress.allowed-ports` does not widen the caller's list.
        assert_eq!(
            blocked(connect(&egress, &p, "relay.example.com", 443).await),
            Some(Blocked::Port)
        );
        assert_eq!(
            count.load(Ordering::SeqCst),
            0,
            "a refused port is refused before any lookup"
        );
        for bad in ["", "relay@example.com", "relay.example.com/x", "a b"] {
            assert_eq!(
                blocked(connect(&egress, &p, bad, 587).await),
                Some(Blocked::Host),
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn allows_an_exact_host_port() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (egress, _) = egress(&["127.0.0.1"]);
        let p = policy(&[&format!("Mail-Relay.:{port}")], DENIED);
        let stream = connect_any(&egress, &p, "mail-relay", port).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), listener.local_addr().unwrap());
        // The same host on another port is checked like any host; another host is not listed.
        assert_eq!(
            blocked(connect(&egress, &p, "mail-relay", 587).await),
            Some(Blocked::Address)
        );
        assert_eq!(
            blocked(connect_any(&egress, &p, "other-relay", port).await),
            Some(Blocked::Address)
        );
    }

    /// A port outside [`PORTS`]: the listed host is what lets it through.
    async fn connect_any(egress: &Egress, policy: &Policy, host: &str, port: u16) -> Result<TcpStream, EgressError> {
        egress
            .connect_tcp(policy, host, port, &[port], Duration::from_secs(5))
            .await
    }

    #[tokio::test]
    async fn connects_only_to_the_checked_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (egress, count) = egress(&["127.0.0.1"]);
        let open = policy(&[], &[]);
        let stream = connect_any(&egress, &open, "relay.example.com", port).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), listener.local_addr().unwrap());
        assert_eq!(count.load(Ordering::SeqCst), 1, "the host is resolved once");
        // The checked addresses are the only ones tried: none listening is unreachable.
        drop(listener);
        assert!(matches!(
            connect_any(&egress, &open, "relay.example.com", port).await,
            Err(EgressError::Unreachable)
        ));
        let (silent, _) = self::egress(&[]);
        assert!(matches!(
            connect_any(&silent, &open, "relay.example.com", port).await,
            Err(EgressError::Unreachable)
        ));
    }

    /// The child half of [`ignores_proxy_variables`]: runs only with the proxy variables set.
    #[tokio::test]
    async fn connects_directly_with_proxy_variables_set() {
        let Ok(target) = std::env::var("KN_EGRESS_TCP_TARGET") else {
            return;
        };
        let target: SocketAddr = target.parse().unwrap();
        assert!(std::env::var("ALL_PROXY").is_ok());
        let (egress, _) = egress(&["127.0.0.1"]);
        let stream = connect_any(&egress, &policy(&[], &[]), "relay.example.com", target.port())
            .await
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), target);
    }

    #[tokio::test]
    async fn ignores_proxy_variables() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_url = format!("socks5://{}", proxy.local_addr().unwrap());
        let status = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tcp::tests::connects_directly_with_proxy_variables_set",
                "--nocapture",
            ])
            .env("KN_EGRESS_TCP_TARGET", listener.local_addr().unwrap().to_string())
            .env("ALL_PROXY", &proxy_url)
            .env("all_proxy", &proxy_url)
            .env("HTTPS_PROXY", &proxy_url)
            .env("HTTP_PROXY", &proxy_url)
            .status()
            .await
            .unwrap();
        assert!(status.success());
        let accepted = tokio::time::timeout(Duration::from_millis(200), proxy.accept()).await;
        assert!(accepted.is_err(), "nothing connected to the proxy");
    }
}
