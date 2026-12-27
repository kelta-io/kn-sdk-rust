//! Which keys a bundle holds. A key is typed, and its identity is a hash of canonical parts, so a
//! ledger row never holds a raw path, address or query.

use std::net::{IpAddr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::gcra::Rate;
use crate::policy::{GuestPolicy, IpPolicy, PathRule, Share, Surface, TenantPolicy};

/// A ledger key's kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyKind {
    /// A rule of `edge.rate-limit.ip-path-budgets`.
    GenericIp,
    /// `identity.rate-limit.login-page-per-minute`.
    LoginIp,
    /// `edge.rate-limit.pat-lookup-per-minute`.
    PatIp,
    /// The tenant's rate.
    Tenant,
    /// One member's share.
    User,
    /// One org node's share of its tenant (kn-dev spec p9/11 R21): the share node's subtree.
    Node,
    /// One connected app's per-minute budget in its tenant (kn-dev spec p10/15 R17).
    App,
    /// `quota.guest-api-calls-per-day`.
    GuestCalls,
    /// `quota.guest-records-per-day`.
    GuestRecords,
}

impl KeyKind {
    /// The kind as the wire and the ledger write it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GenericIp => "generic-ip",
            Self::LoginIp => "login-ip",
            Self::PatIp => "pat-ip",
            Self::Tenant => "tenant",
            Self::User => "user",
            Self::Node => "node",
            Self::App => "app",
            Self::GuestCalls => "guest-calls",
            Self::GuestRecords => "guest-records",
        }
    }

    /// A guest key: its debt never holds members' paths closed in recovery.
    pub fn is_guest(self) -> bool {
        matches!(self, Self::GuestCalls | Self::GuestRecords)
    }
}

/// One ledger key of a bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key {
    /// Its kind.
    pub kind: KeyKind,
    /// The hash of its canonical identity: the ledger's key and the sort order of locks.
    pub hash: String,
    /// Its budget.
    pub rate: Rate,
}

fn hash(parts: &[&str]) -> String {
    let mut digest = Sha256::new();
    for part in parts {
        digest.update(part.len().to_be_bytes());
        digest.update(part.as_bytes());
    }
    digest.finalize().iter().map(|byte| format!("{byte:02x}")).collect()
}

/// An IPv4 or IPv6 network; mapped IPv4 reads as IPv4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

fn canonical(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    }
}

fn bits(address: IpAddr) -> (u128, u8) {
    match address {
        IpAddr::V4(v4) => (u128::from(u32::from(v4)), 32),
        IpAddr::V6(v6) => (u128::from(v6), 128),
    }
}

impl Cidr {
    /// A literal network or host; never DNS. An IPv4-mapped network reads as its IPv4 network.
    pub fn parse(text: &str) -> Option<Self> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let written: IpAddr = address.parse().ok()?;
        let network = canonical(written);
        let width = bits(network).1;
        let drop = bits(written).1 - width;
        let prefix = match prefix {
            Some(prefix) => prefix.parse::<u8>().ok()?.checked_sub(drop).filter(|p| *p <= width)?,
            None => width,
        };
        Some(Self { network, prefix })
    }

    /// Whether `address` is in this network.
    pub fn contains(&self, address: IpAddr) -> bool {
        let (network, width) = bits(self.network);
        let (candidate, other) = bits(canonical(address));
        if width != other {
            return false;
        }
        let shift = u32::from(width - self.prefix);
        shift >= 128 || (network >> shift) == (candidate >> shift)
    }
}

/// A trusted client address as a key: IPv6 by its /64 (spec p2/11), mapped IPv4 as IPv4.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientKey(String);

impl ClientKey {
    /// The key of `address`.
    pub fn of(address: IpAddr) -> Self {
        Self(match canonical(address) {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => {
                let network = u128::from(v6) & !((1_u128 << 64) - 1);
                format!("{}/64", Ipv6Addr::from(network))
            }
        })
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

/// What a request looks like before authentication.
#[derive(Clone, Copy, Debug)]
pub struct PreauthFacts<'a> {
    /// The method.
    pub method: &'a str,
    /// `app` or `issuer`: the request's own scope.
    pub surface: Surface,
    /// The path relative to `surface` (after the base and a tenant slug).
    pub path: &'a str,
    /// The path from the origin.
    pub origin_path: &'a str,
    /// The trusted address.
    pub client: IpAddr,
    /// `GET` or `HEAD` of the canonical sign-in page.
    pub login_get: bool,
    /// The request would reach a real PAT lookup.
    pub pat_lookup: bool,
    /// An authorization request of a URL client ([`url_client_request`]).
    pub url_client: bool,
}

/// Whether a request is a URL client's authorization request (kn-dev spec p8/07 C17): every `POST`
/// (the edge never reads a body), or a `GET` or `HEAD` whose `client_id` query value, decoded, is an
/// `https` URL. `query` is the raw query, without the `?`.
pub fn url_client_request(method: &str, query: Option<&[u8]>) -> bool {
    match method {
        "POST" => true,
        "GET" | "HEAD" => query.is_some_and(|query| {
            form_urlencoded::parse(query).any(|(name, value)| name == "client_id" && value.starts_with("https://"))
        }),
        _ => false,
    }
}

/// The longest prefix among the rules of the request's surface and `global`; at equal length the
/// request's own surface wins.
fn select<'a>(rules: &'a [PathRule], facts: &PreauthFacts<'_>) -> Option<&'a PathRule> {
    rules
        .iter()
        .filter(|rule| match rule.surface {
            Surface::Global => rule.matches(facts.method, facts.origin_path),
            surface => surface == facts.surface && rule.matches(facts.method, facts.path),
        })
        .filter(|rule| !rule.url_client || facts.url_client)
        .max_by_key(|rule| {
            (
                rule.path_prefix.trim_end_matches('/').len(),
                rule.surface != Surface::Global,
                rule.url_client,
            )
        })
}

fn surface_name(surface: Surface) -> &'static str {
    match surface {
        Surface::App => "app",
        Surface::Issuer => "issuer",
        Surface::Global => "global",
    }
}

/// The preauth bundle. A rule is exempt by address unless it is on the issuer surface; the login
/// and PAT keys never are (spec p2/18, D3). The key is shared across tenant slugs.
pub fn preauth_keys(policy: &IpPolicy, facts: &PreauthFacts<'_>) -> Vec<Key> {
    let exempt = policy.cidrs.iter().any(|cidr| cidr.contains(facts.client));
    let client = ClientKey::of(facts.client);
    let mut keys = Vec::new();
    if let Some(rule) = select(&policy.rules, facts)
        && (!exempt || rule.surface == Surface::Issuer)
    {
        let methods = rule.methods.as_ref().map(|list| list.join(",")).unwrap_or_default();
        keys.push(Key {
            kind: KeyKind::GenericIp,
            hash: hash(&[
                "generic-ip",
                surface_name(rule.surface),
                rule.path_prefix.trim_end_matches('/'),
                &methods,
                client.as_str(),
            ]),
            rate: Rate::per_minute(rule.requests_per_minute, rule.burst),
        });
    }
    if facts.login_get
        && let Some(limit) = policy.login_per_minute
    {
        keys.push(Key {
            kind: KeyKind::LoginIp,
            hash: hash(&["login-ip", client.as_str()]),
            rate: Rate::per_minute_seconds(limit, policy.burst_seconds),
        });
    }
    if facts.pat_lookup
        && let Some(limit) = policy.pat_per_minute
    {
        keys.push(Key {
            kind: KeyKind::PatIp,
            hash: hash(&["pat-ip", client.as_str()]),
            rate: Rate::per_minute_seconds(limit, policy.burst_seconds),
        });
    }
    keys
}

/// The postauth bundle of one verified user: empty on an unlimited tenant.
pub fn tenant_keys(policy: &TenantPolicy, user: Uuid) -> Vec<Key> {
    let Some(per_day) = policy.per_day else {
        return Vec::new();
    };
    let mut keys = vec![Key {
        kind: KeyKind::Tenant,
        hash: hash(&["tenant"]),
        rate: Rate::per_day(per_day, policy.burst_seconds),
    }];
    if let Some(share) = policy.share {
        keys.push(Key {
            kind: KeyKind::User,
            hash: hash(&["user", &user.to_string()]),
            rate: Rate::shared(per_day, policy.burst_seconds, share.numerator, share.denominator),
        });
    }
    keys
}

/// The node key of a postauth bundle (kn-dev spec p9/11 R21): `node:<share node>`, at the tenant's
/// rate times `share` and its burst times `share` rounded half up, at least 1, at most the whole,
/// as the member key ([`Rate::shared`]). `None` on an unlimited tenant: a share is inert without a
/// daily budget (R19).
pub fn node_key(policy: &TenantPolicy, node: Uuid, share: Share) -> Option<Key> {
    let per_day = policy.per_day?;
    Some(Key {
        kind: KeyKind::Node,
        hash: hash(&["node", &node.to_string()]),
        rate: Rate::shared(per_day, policy.burst_seconds, share.numerator, share.denominator),
    })
}

/// The app key of a postauth bundle (kn-dev spec p10/15 R17): `app:<client id>`, `per_minute` a
/// minute with `burst_seconds` of the rate at once. It sits beside the tenant and member keys and
/// never replaces them (R18). The client id is hashed, so no key carries it.
pub fn app_key(client_id: &str, per_minute: u64, burst_seconds: u64) -> Key {
    Key {
        kind: KeyKind::App,
        hash: hash(&["app", client_id]),
        rate: Rate::per_minute_seconds(per_minute, burst_seconds),
    }
}

/// The guest bundle: `guest-calls`, plus `guest-records` on a `POST`. Empty unless both budgets are
/// finite.
pub fn guest_keys(policy: &GuestPolicy, method: &str) -> Vec<Key> {
    let (Some(calls), Some(records)) = (policy.calls_per_day, policy.records_per_day) else {
        return Vec::new();
    };
    let mut keys = vec![Key {
        kind: KeyKind::GuestCalls,
        hash: hash(&["guest-calls"]),
        rate: Rate::per_day(calls, policy.burst_seconds),
    }];
    if method == "POST" {
        keys.push(Key {
            kind: KeyKind::GuestRecords,
            hash: hash(&["guest-records"]),
            rate: Rate::per_day(records, policy.burst_seconds),
        });
    }
    keys
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::policy::rule_problems;

    fn policy(rules: Value, exempt: Value, login: Value, pat: Value) -> IpPolicy {
        IpPolicy::read(&rules, &exempt, &login, &pat, &json!(10)).unwrap_or_else(|error| panic!("{error}"))
    }

    fn facts<'a>(method: &'a str, surface: Surface, path: &'a str, client: &str) -> PreauthFacts<'a> {
        PreauthFacts {
            method,
            surface,
            path,
            origin_path: path,
            client: client.parse().unwrap_or_else(|_| panic!("address")),
            login_get: false,
            pat_lookup: false,
            url_client: false,
        }
    }

    fn rule(surface: &str, prefix: &str, rate: u64) -> Value {
        json!({"surface": surface, "pathPrefix": prefix, "requestsPerMinute": rate, "burst": rate})
    }

    #[test]
    fn the_longest_prefix_wins_and_a_method_miss_falls_through() {
        let list = json!([
            rule("app", "/a", 10),
            {"surface": "app", "pathPrefix": "/a/b", "methods": ["POST"], "requestsPerMinute": 3, "burst": 3},
        ]);
        let policy = policy(list, json!([]), Value::Null, Value::Null);
        let post = preauth_keys(&policy, &facts("POST", Surface::App, "/a/b/c", "192.0.2.1"));
        assert_eq!(post[0].rate.burst, 3);
        let get = preauth_keys(&policy, &facts("GET", Surface::App, "/a/b/c", "192.0.2.1"));
        assert_eq!(get[0].rate.burst, 10);
    }

    #[test]
    fn ipv6_counts_by_its_64_and_mapped_ipv4_by_itself() {
        let policy = policy(json!([rule("app", "/a", 10)]), json!([]), Value::Null, Value::Null);
        let key = |client| {
            preauth_keys(&policy, &facts("GET", Surface::App, "/a", client))[0]
                .hash
                .clone()
        };
        assert_eq!(key("2001:db8:0:1::1"), key("2001:db8:0:1:ffff::2"));
        assert_ne!(key("2001:db8:0:1::1"), key("2001:db8:0:2::1"));
        assert_eq!(key("::ffff:192.0.2.1"), key("192.0.2.1"));
    }

    #[test]
    fn exemption_is_per_key_and_never_reaches_issuer_login_or_pat() {
        let list = json!([rule("app", "/a", 10), rule("issuer", "/login", 10)]);
        let policy = policy(list, json!(["192.0.2.0/24"]), json!(5), json!(5));
        let mut app = facts("GET", Surface::App, "/a", "192.0.2.1");
        app.pat_lookup = true;
        let kinds: Vec<KeyKind> = preauth_keys(&policy, &app).iter().map(|key| key.kind).collect();
        assert_eq!(kinds, [KeyKind::PatIp]);
        let mut login = facts("GET", Surface::Issuer, "/login", "192.0.2.1");
        login.login_get = true;
        let kinds: Vec<KeyKind> = preauth_keys(&policy, &login).iter().map(|key| key.kind).collect();
        assert_eq!(kinds, [KeyKind::GenericIp, KeyKind::LoginIp]);
    }

    #[test]
    fn a_mapped_cidr_exempts_ipv4() {
        let policy = policy(
            json!([rule("app", "/a", 10)]),
            json!(["::ffff:192.0.2.0/120"]),
            Value::Null,
            Value::Null,
        );
        assert!(preauth_keys(&policy, &facts("GET", Surface::App, "/a", "192.0.2.9")).is_empty());
    }

    #[test]
    fn a_null_share_omits_the_user_key_and_a_null_day_omits_the_bundle() {
        let tenant = Uuid::nil();
        let one = TenantPolicy::read(tenant, &json!(100), &Value::Null, &json!(10)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(tenant_keys(&one, Uuid::nil()).len(), 1);
        let two = TenantPolicy::read(tenant, &json!(100), &json!(0.5), &json!(10)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(tenant_keys(&two, Uuid::nil()).len(), 2);
        let none = TenantPolicy::read(tenant, &Value::Null, &json!(0.5), &json!(10)).unwrap_or_else(|e| panic!("{e}"));
        assert!(tenant_keys(&none, Uuid::nil()).is_empty());
    }

    /// Kn-dev spec p9/11 R21: the node key is the member key's arithmetic over its own hash; an
    /// unlimited tenant forms none (R19).
    #[test]
    fn a_node_key_shares_the_tenant_rate() {
        let tenant = Uuid::nil();
        let node = Uuid::now_v7();
        let policy =
            TenantPolicy::read(tenant, &json!(86_400), &Value::Null, &json!(10)).unwrap_or_else(|e| panic!("{e}"));
        let share = Share::parse_of(crate::policy::NODE_SHARE, &json!(0.25)).unwrap_or_else(|e| panic!("{e}"));
        let key = node_key(&policy, node, share).unwrap_or_else(|| panic!("a key"));
        assert_eq!(key.kind, KeyKind::Node);
        assert_eq!(key.rate.burst, 3, "10 x 0.25 = 2.5, half up");
        assert_ne!(
            key.hash,
            node_key(&policy, Uuid::now_v7(), share)
                .unwrap_or_else(|| panic!("a key"))
                .hash
        );
        let unlimited =
            TenantPolicy::read(tenant, &Value::Null, &Value::Null, &json!(10)).unwrap_or_else(|e| panic!("{e}"));
        assert!(node_key(&unlimited, node, share).is_none());
    }

    /// Kn-dev spec p10/15 R17: the app key is per minute, one hash per client id, and is not the
    /// tenant's.
    #[test]
    fn an_app_key_is_per_minute_and_per_client() {
        let key = app_key("kca_a", 60, 10);
        assert_eq!(key.kind, KeyKind::App);
        assert_eq!(key.rate.period_ns, 1_000_000_000, "60 a minute is one a second");
        assert_eq!(key.rate.burst, 10);
        assert_ne!(key.hash, app_key("kca_b", 60, 10).hash);
        assert_eq!(
            key.hash,
            app_key("kca_a", 5, 1).hash,
            "the key is the client, not the rate"
        );
    }

    #[test]
    fn create_debits_both_guest_keys_and_read_debits_calls_only() {
        let tenant = Uuid::nil();
        let open = GuestPolicy::read(tenant, &json!(1000), &json!(0), &json!(3600)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(guest_keys(&open, "GET").len(), 1);
        let keys = guest_keys(&open, "POST");
        assert_eq!(keys[0].rate.burst, 42);
        assert!(keys[1].rate.is_zero());
    }

    /// kn-dev spec p8/07 C17: a URL-client budget (an operator's rule, never seeded) matches only a URL client's
    /// authorization request; a registered client's authorize stays unlimited.
    #[test]
    fn a_url_client_rule_matches_only_url_client_requests() {
        let list = json!([{"surface": "issuer", "pathPrefix": "/oauth2/authorize", "urlClient": true,
            "requestsPerMinute": 30, "burst": 30}]);
        let policy = policy(list, json!([]), Value::Null, Value::Null);
        let mut request = facts("GET", Surface::Issuer, "/oauth2/authorize", "192.0.2.1");
        assert!(preauth_keys(&policy, &request).is_empty());
        request.url_client = true;
        assert_eq!(preauth_keys(&policy, &request)[0].rate.burst, 30);
        assert!(rule_problems(&policy.rules).is_empty());
    }

    #[test]
    fn url_client_request_reads_the_decoded_client_id() {
        let encoded = b"response_type=code&client_id=https%3A%2F%2Fapp.example.test%2Fclient.json";
        assert!(url_client_request("GET", Some(encoded)));
        assert!(url_client_request(
            "HEAD",
            Some(b"client_id=https://app.example.test/c")
        ));
        assert!(url_client_request("POST", None));
        assert!(!url_client_request(
            "GET",
            Some(b"client_id=kca_0123456789ABCDEFGHJKMNPQRS")
        ));
        assert!(!url_client_request(
            "GET",
            Some(b"client_id=http%3A%2F%2Fapp.example.test%2F")
        ));
        assert!(!url_client_request("GET", None));
        assert!(!url_client_request(
            "PUT",
            Some(b"client_id=https://app.example.test/c")
        ));
    }
}
