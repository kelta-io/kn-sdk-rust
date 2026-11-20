//! What the guard allows: ports, exact hosts and denied address ranges (`net.egress.*`, spec p3/05
//! C22). Pure: no I/O.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use url::{Host, Url};

/// An address range, `a.b.c.d/n` or `x::/n`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// Whether `ip` is in the range. An IPv4 range never holds an IPv6 address, nor the reverse:
    /// embedded IPv4 is checked separately ([`Policy::address_allowed`]).
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = mask_u32(self.prefix);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = mask_u128(self.prefix);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

fn mask_u32(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

fn mask_u128(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix))
    }
}

impl FromStr for Cidr {
    type Err = PolicyError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let bad = || PolicyError::Cidr(text.to_owned());
        let (address, prefix) = text.split_once('/').ok_or_else(bad)?;
        let network: IpAddr = address.parse().map_err(|_| bad())?;
        if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        let prefix: u8 = prefix.parse().map_err(|_| bad())?;
        let max = if network.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(bad());
        }
        let cidr = Self { network, prefix };
        // The network address is the range's first address: `10.0.0.1/8` is a typo, not a range.
        let canonical = match network {
            IpAddr::V4(n) => IpAddr::V4(Ipv4Addr::from(u32::from(n) & mask_u32(prefix))),
            IpAddr::V6(n) => IpAddr::V6(Ipv6Addr::from(u128::from(n) & mask_u128(prefix))),
        };
        if canonical != network {
            return Err(bad());
        }
        Ok(cidr)
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

/// A refused setting value. Names the value: settings are not secret.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// Not `address/prefix` with the network address.
    #[error("not an address range: {0}")]
    Cidr(String),
    /// Not `host:port` (`[v6]:port` for an IPv6 literal).
    #[error("not host:port: {0}")]
    Host(String),
}

/// Why a destination was refused (`DESTINATION_BLOCKED`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blocked {
    /// Not `https`.
    Scheme,
    /// A user name or password in the URL.
    Userinfo,
    /// No host.
    Host,
    /// A port outside `net.egress.allowed-ports`.
    Port,
    /// An address in `net.egress.denied-cidrs`, as itself or as the IPv4 it embeds, or Teredo.
    Address,
}

impl fmt::Display for Blocked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Scheme => "the scheme is not https",
            Self::Userinfo => "the URL carries userinfo",
            Self::Host => "the URL has no host",
            Self::Port => "the port is not allowed",
            Self::Address => "an address is not allowed",
        })
    }
}

/// The guard's settings: `net.egress.allowed-ports`, `net.egress.allowed-hosts` and
/// `net.egress.denied-cidrs`. The caller reads them live and builds one per call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    allowed_ports: Vec<u16>,
    allowed_hosts: Vec<(String, u16)>,
    denied: Vec<Cidr>,
}

/// The URL's checked parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Target {
    pub(crate) host: Host<String>,
    pub(crate) port: u16,
    /// An exact entry of `net.egress.allowed-hosts`: no port or address check.
    pub(crate) listed: bool,
}

impl Policy {
    /// Parses the three settings. Hosts compare lower-cased without one trailing dot.
    pub fn new(
        allowed_ports: &[u16],
        allowed_hosts: &[impl AsRef<str>],
        denied_cidrs: &[impl AsRef<str>],
    ) -> Result<Self, PolicyError> {
        let allowed_hosts = allowed_hosts
            .iter()
            .map(|entry| parse_host_port(entry.as_ref()))
            .collect::<Result<_, _>>()?;
        let denied = denied_cidrs
            .iter()
            .map(|c| c.as_ref().parse())
            .collect::<Result<_, _>>()?;
        Ok(Self {
            allowed_ports: allowed_ports.to_vec(),
            allowed_hosts,
            denied,
        })
    }

    /// Checks the URL's scheme, userinfo, host and port.
    pub(crate) fn target(&self, url: &Url) -> Result<Target, Blocked> {
        if url.scheme() != "https" {
            return Err(Blocked::Scheme);
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(Blocked::Userinfo);
        }
        let host = url.host().ok_or(Blocked::Host)?.to_owned();
        let port = url.port_or_known_default().ok_or(Blocked::Port)?;
        let listed = self.listed(&host, port);
        if !listed && !self.allowed_ports.contains(&port) {
            return Err(Blocked::Port);
        }
        Ok(Target { host, port, listed })
    }

    /// Whether `host:port` is an exact entry of `net.egress.allowed-hosts`.
    pub(crate) fn listed(&self, host: &Host<String>, port: u16) -> bool {
        let key = host_key(host);
        self.allowed_hosts.iter().any(|(h, p)| *h == key && *p == port)
    }

    /// Whether one resolved address may be reached: not in a denied range, nor (IPv6) the IPv4 it
    /// embeds; Teredo `2001::/32` never.
    pub fn address_allowed(&self, ip: IpAddr) -> bool {
        let denied = |ip: IpAddr| self.denied.iter().any(|c| c.contains(ip));
        match ip {
            IpAddr::V4(_) => !denied(ip),
            IpAddr::V6(v6) => {
                if is_teredo(v6) || denied(ip) {
                    return false;
                }
                embedded_ipv4(v6).into_iter().all(|v4| !denied(IpAddr::V4(v4)))
            }
        }
    }
}

fn host_key(host: &Host<String>) -> String {
    match host {
        Host::Domain(d) => d.strip_suffix('.').unwrap_or(d).to_ascii_lowercase(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    }
}

fn parse_host_port(entry: &str) -> Result<(String, u16), PolicyError> {
    let bad = || PolicyError::Host(entry.to_owned());
    let (host, port) = entry.rsplit_once(':').ok_or_else(bad)?;
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let port: u16 = port.parse().map_err(|_| bad())?;
    let host = if let Some(v6) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Host::Ipv6(v6.parse().map_err(|_| bad())?)
    } else {
        if host.is_empty() || host.contains([':', '/', '@', '[', ']']) {
            return Err(bad());
        }
        Host::parse(host).map_err(|_| bad())?
    };
    Ok((host_key(&host), port))
}

fn is_teredo(ip: Ipv6Addr) -> bool {
    ip.segments()[..2] == [0x2001, 0]
}

/// Every IPv4 address the IPv6 address may embed: IPv4-mapped `::ffff:0:0/96`, IPv4-compatible
/// `::/96`, NAT64 `64:ff9b::/96`, local-use NAT64 `64:ff9b:1::/48` (each RFC 6052 position a
/// prefix of /48 to /96 can use, since the prefix length is not known here) and 6to4 `2002::/16`.
fn embedded_ipv4(ip: Ipv6Addr) -> Vec<Ipv4Addr> {
    let bits = u128::from(ip);
    let o = ip.octets();
    let low32 = Ipv4Addr::from((bits & 0xffff_ffff) as u32);
    let s = ip.segments();
    let mut out = Vec::new();
    if bits >> 32 == 0xffff || bits >> 32 == 0 {
        out.push(low32);
    }
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        out.push(low32);
    }
    if s[..3] == [0x64, 0xff9b, 1] {
        // RFC 6052 §2.2: octet 8 (bits 64-71) is the reserved u octet, never part of the address.
        out.push(Ipv4Addr::new(o[6], o[7], o[9], o[10])); // /48
        out.push(Ipv4Addr::new(o[7], o[9], o[10], o[11])); // /56
        out.push(Ipv4Addr::new(o[9], o[10], o[11], o[12])); // /64
        out.push(low32); // /96
    }
    if s[0] == 0x2002 {
        out.push(Ipv4Addr::new(o[2], o[3], o[4], o[5]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULT_DENIED: &[&str] = &[
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "100::/64",
        "2001:db8::/32",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ];

    fn policy(hosts: &[&str]) -> Policy {
        Policy::new(&[443], hosts, DEFAULT_DENIED).unwrap_or_else(|e| panic!("{e}"))
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap_or_else(|e| panic!("{text}: {e}"))
    }

    fn url(text: &str) -> Url {
        Url::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"))
    }

    #[test]
    fn refuses_denied_cidrs() {
        let p = policy(&[]);
        for denied in [
            "0.1.2.3",
            "10.1.2.3",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.8",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.7",
            "203.0.113.7",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "100::1",
            "2001:db8::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!p.address_allowed(ip(denied)), "{denied} is denied");
        }
        for allowed in [
            "140.82.112.6",
            "8.8.8.8",
            "100.128.0.1",
            "172.32.0.1",
            "198.20.0.1",
            "2606:4700::1111",
        ] {
            assert!(p.address_allowed(ip(allowed)), "{allowed} is allowed");
        }
    }

    #[test]
    fn refuses_ipv4_embedded_in_ipv6() {
        let p = policy(&[]);
        for embedded in [
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::127.0.0.1",
            "::169.254.169.254",
            "64:ff9b::7f00:1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::7f00:1",
            "64:ff9b:1:7f00:1::",
            "64:ff9b:1:a00:1::",
            "2002:7f00:1::1",
            "2002:a9fe:a9fe::",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "2001::1",
        ] {
            assert!(!p.address_allowed(ip(embedded)), "{embedded} is refused");
        }
        for allowed in ["::ffff:140.82.112.6", "64:ff9b::8c52:7006", "2002:8c52:7006::1"] {
            assert!(p.address_allowed(ip(allowed)), "{allowed} is allowed");
        }
    }

    #[test]
    fn refuses_userinfo_and_other_ports() {
        let p = policy(&[]);
        assert_eq!(p.target(&url("https://user@api.github.com/")), Err(Blocked::Userinfo));
        assert_eq!(
            p.target(&url("https://user:pw@api.github.com/")),
            Err(Blocked::Userinfo)
        );
        assert_eq!(p.target(&url("https://:pw@api.github.com/")), Err(Blocked::Userinfo));
        assert_eq!(p.target(&url("https://api.github.com:8443/")), Err(Blocked::Port));
        assert_eq!(p.target(&url("https://api.github.com:22/")), Err(Blocked::Port));
        let ok = p
            .target(&url("https://API.GitHub.com/repos"))
            .unwrap_or_else(|b| panic!("{b}"));
        assert_eq!((ok.port, ok.listed), (443, false));
    }

    #[test]
    fn http_is_refused() {
        let p = policy(&[]);
        for other in [
            "http://api.github.com/",
            "ftp://api.github.com/",
            "file:///etc/passwd",
            "data:text/plain,x",
        ] {
            assert_eq!(p.target(&url(other)), Err(Blocked::Scheme), "{other}");
        }
    }

    #[test]
    fn allowed_hosts_bypass_only_the_listed_host_and_port() {
        let p = policy(&["github-stand-in:8443", "[::1]:9443"]);
        let listed = p
            .target(&url("https://GitHub-Stand-In.:8443/x"))
            .unwrap_or_else(|b| panic!("{b}"));
        assert!(listed.listed);
        assert!(p.target(&url("https://[::1]:9443/")).is_ok_and(|t| t.listed));
        assert_eq!(p.target(&url("https://github-stand-in:8444/")), Err(Blocked::Port));
        let other_port = p
            .target(&url("https://github-stand-in/"))
            .unwrap_or_else(|b| panic!("{b}"));
        assert!(!other_port.listed, "the same host on 443 is checked like any host");
        assert!(p.target(&url("https://other-stand-in:8443/")).is_err());
        assert_eq!(p.target(&url("http://github-stand-in:8443/")), Err(Blocked::Scheme));
    }

    #[test]
    fn settings_values_are_strict() {
        for bad in [
            "10.0.0.1/8",
            "10.0.0.0",
            "10.0.0.0/33",
            "::/129",
            "10.0.0.0/+8",
            "x/8",
            "10.0.0.0/ 8",
        ] {
            assert!(Policy::new(&[443], &[] as &[&str], &[bad]).is_err(), "{bad}");
        }
        for bad in [
            "host",
            "host:",
            "host:x",
            "host:70000",
            ":443",
            "a/b:443",
            "[::1:443",
            "u@h:443",
        ] {
            assert!(Policy::new(&[443], &[bad], &[] as &[&str]).is_err(), "{bad}");
        }
        assert!(Policy::new(&[443], &["h.example:443"], DEFAULT_DENIED).is_ok());
    }
}
