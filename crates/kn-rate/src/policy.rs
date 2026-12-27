//! The strict policy values (spec p2/18 → Unknown is not unlimited). Every reader takes raw JSON
//! and answers a value or [`PolicyError`]; nothing falls back to a compiled default. `kn-settings`
//! resolves the precedence chain before these run.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::keys::Cidr;

/// `quota.api-calls-per-day`.
pub const API_CALLS_PER_DAY: &str = "quota.api-calls-per-day";
/// `quota.guest-api-calls-per-day`.
pub const GUEST_CALLS_PER_DAY: &str = "quota.guest-api-calls-per-day";
/// `quota.guest-records-per-day`.
pub const GUEST_RECORDS_PER_DAY: &str = "quota.guest-records-per-day";
/// `edge.rate-limit.user-share`.
pub const USER_SHARE: &str = "edge.rate-limit.user-share";
/// `rate.node-share` (kn-dev spec p9/11 R17): an org node's share, read by core in the
/// admission transaction at the request's node, never in the edge's policy revision (R21).
pub const NODE_SHARE: &str = "rate.node-share";
/// `edge.rate-limit.app-per-minute` (kn-dev spec p10/15 R16): the default per-minute budget of
/// every connected app that sets none. `null` is no per-app budget at all: the edge makes no app
/// admission call (R17), so an app's own `rateLimitPerMinute` is inert until this is a number.
pub const APP_PER_MINUTE: &str = "edge.rate-limit.app-per-minute";
/// `edge.rate-limit.burst-seconds`.
pub const BURST_SECONDS: &str = "edge.rate-limit.burst-seconds";
/// `edge.rate-limit.guest-burst-seconds`.
pub const GUEST_BURST_SECONDS: &str = "edge.rate-limit.guest-burst-seconds";
/// `edge.rate-limit.exempt-cidrs`.
pub const EXEMPT_CIDRS: &str = "edge.rate-limit.exempt-cidrs";
/// `edge.rate-limit.ip-path-budgets`.
pub const IP_PATH_BUDGETS: &str = "edge.rate-limit.ip-path-budgets";
/// `edge.rate-limit.pat-lookup-per-minute`.
pub const PAT_LOOKUP_PER_MINUTE: &str = "edge.rate-limit.pat-lookup-per-minute";
/// `identity.rate-limit.login-page-per-minute`.
pub const LOGIN_PAGE_PER_MINUTE: &str = "identity.rate-limit.login-page-per-minute";
/// `edge.rate-limit.authority-installed`.
pub const AUTHORITY_INSTALLED: &str = "edge.rate-limit.authority-installed";

/// The keys a tenant's budget reads.
pub const TENANT_KEYS: [&str; 3] = [API_CALLS_PER_DAY, USER_SHARE, BURST_SECONDS];
/// The keys a guest budget reads.
pub const GUEST_KEYS: [&str; 3] = [GUEST_CALLS_PER_DAY, GUEST_RECORDS_PER_DAY, GUEST_BURST_SECONDS];
/// The platform keys of the preauth bundle.
pub const IP_KEYS: [&str; 5] = [
    IP_PATH_BUDGETS,
    EXEMPT_CIDRS,
    LOGIN_PAGE_PER_MINUTE,
    PAT_LOOKUP_PER_MINUTE,
    BURST_SECONDS,
];

const METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// A limit whose value is not known: a key missing, or a value outside its schema.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[error("{key} is not a known limit: {reason}")]
pub struct PolicyError {
    /// The setting.
    pub key: &'static str,
    /// Why, never the value.
    pub reason: &'static str,
}

fn unknown(key: &'static str, reason: &'static str) -> PolicyError {
    PolicyError { key, reason }
}

/// An integer with `null` as the unlimited value.
fn optional_u64(key: &'static str, value: &Value, min: u64, max: u64) -> Result<Option<u64>, PolicyError> {
    if value.is_null() {
        return Ok(None);
    }
    bounded(key, value, min, max).map(Some)
}

fn bounded(key: &'static str, value: &Value, min: u64, max: u64) -> Result<u64, PolicyError> {
    let number = value.as_u64().ok_or_else(|| unknown(key, "not an integer"))?;
    if number < min || number > max {
        return Err(unknown(key, "out of bounds"));
    }
    Ok(number)
}

/// A per-minute app budget, 1 to 1,000,000, or `None` for no cap (kn-dev spec p10/15 R16). `key` is
/// the setting the value came from, for the error.
pub fn app_per_minute(key: &'static str, value: &Value) -> Result<Option<u64>, PolicyError> {
    optional_u64(key, value, 1, 1_000_000)
}

/// A member's share as an exact fraction of a power of ten.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Share {
    /// The numerator.
    pub numerator: u64,
    /// The denominator, a power of ten.
    pub denominator: u64,
}

impl Share {
    /// `0.001 <= share < 1` as a decimal literal. The value's text is parsed, never an `f64`
    /// product, so `0.9` is exactly nine tenths.
    pub fn parse(value: &Value) -> Result<Self, PolicyError> {
        Self::parse_of(USER_SHARE, value)
    }

    /// [`Share::parse`] of the setting `key` (its errors name it).
    pub fn parse_of(key: &'static str, value: &Value) -> Result<Self, PolicyError> {
        let bad = || unknown(key, "not a share");
        let text = value.as_number().ok_or_else(bad)?.to_string();
        let digits = text.strip_prefix("0.").ok_or_else(bad)?;
        if digits.is_empty() || digits.len() > 18 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(bad());
        }
        let numerator: u64 = digits.parse().map_err(|_| bad())?;
        let exponent = u32::try_from(digits.len()).map_err(|_| bad())?;
        let denominator = 10_u64.checked_pow(exponent).ok_or_else(bad)?;
        if numerator == 0 || u128::from(numerator) * 1000 < u128::from(denominator) {
            return Err(unknown(key, "below the minimum"));
        }
        Ok(Self { numerator, denominator })
    }
}

/// `sha256` of `value`'s canonical bytes as lowercase hex.
fn revision<T: Serialize>(value: &T) -> String {
    // A struct serializes its fields in declaration order, so these bytes are canonical.
    let bytes = serde_json::to_vec(value).unwrap_or_default();
    Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// What limits one tenant's members.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantPolicy {
    /// The tenant.
    pub tenant: Uuid,
    /// `quota.api-calls-per-day`; `None` is unlimited.
    pub per_day: Option<u64>,
    /// `edge.rate-limit.user-share`; `None` is no member cap.
    pub share: Option<Share>,
    /// `edge.rate-limit.burst-seconds`.
    pub burst_seconds: u64,
}

impl TenantPolicy {
    /// Reads the effective values, or the first that is unknown.
    pub fn read(tenant: Uuid, per_day: &Value, share: &Value, burst_seconds: &Value) -> Result<Self, PolicyError> {
        Ok(Self {
            tenant,
            per_day: optional_u64(API_CALLS_PER_DAY, per_day, 0, u64::MAX)?,
            share: if share.is_null() {
                None
            } else {
                Some(Share::parse(share)?)
            },
            burst_seconds: bounded(BURST_SECONDS, burst_seconds, 1, 300)?,
        })
    }

    /// Whether a postauth bundle exists: with `D = null` it does not, whatever the share says.
    pub fn is_finite(&self) -> bool {
        self.per_day.is_some()
    }

    /// The expected revision.
    pub fn revision(&self) -> String {
        revision(&("tenant-v1", self))
    }
}

/// What limits one tenant's guests. A budget of `None` closes guests; it is never unlimited.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GuestPolicy {
    /// The tenant.
    pub tenant: Uuid,
    /// `quota.guest-api-calls-per-day`.
    pub calls_per_day: Option<u64>,
    /// `quota.guest-records-per-day`.
    pub records_per_day: Option<u64>,
    /// `edge.rate-limit.guest-burst-seconds`.
    pub burst_seconds: u64,
}

impl GuestPolicy {
    /// Reads the effective values, or the first that is unknown.
    pub fn read(tenant: Uuid, calls: &Value, records: &Value, burst_seconds: &Value) -> Result<Self, PolicyError> {
        Ok(Self {
            tenant,
            calls_per_day: optional_u64(GUEST_CALLS_PER_DAY, calls, 0, u64::MAX)?,
            records_per_day: optional_u64(GUEST_RECORDS_PER_DAY, records, 0, u64::MAX)?,
            burst_seconds: bounded(GUEST_BURST_SECONDS, burst_seconds, 1, 86_400)?,
        })
    }

    /// Both budgets: guests are open only with both.
    pub fn is_open(&self) -> bool {
        self.calls_per_day.is_some() && self.records_per_day.is_some()
    }

    /// The expected revision.
    pub fn revision(&self) -> String {
        revision(&("guest-v1", self))
    }
}

/// Which request scope a rule's prefix is relative to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Surface {
    /// App paths, after a tenant slug.
    App,
    /// Issuer paths, after the issuer base and a tenant slug.
    Issuer,
    /// Origin-relative paths.
    Global,
}

/// One member of `edge.rate-limit.ip-path-budgets`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PathRule {
    /// The surface.
    pub surface: Surface,
    /// An absolute, normalized prefix.
    pub path_prefix: String,
    /// The methods; absent is all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<String>>,
    /// The sustained rate.
    pub requests_per_minute: u64,
    /// The burst.
    pub burst: u64,
    /// Only a URL client's authorization request matches (kn-dev spec p8/07 C17,
    /// `keys::url_client_request`). Absent is every request.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub url_client: bool,
}

impl PathRule {
    /// Whether `method` and `path` match: a segment boundary, never a sibling prefix.
    pub fn matches(&self, method: &str, path: &str) -> bool {
        if self
            .methods
            .as_ref()
            .is_some_and(|methods| !methods.iter().any(|m| m == method))
        {
            return false;
        }
        let prefix = self.path_prefix.trim_end_matches('/');
        if prefix.is_empty() {
            return true;
        }
        path.strip_prefix(prefix)
            .is_some_and(|tail| tail.is_empty() || tail.starts_with('/'))
    }
}

/// What a rule list breaks, for the setting's check: a code and a member index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleProblem {
    /// `burst` above `requestsPerMinute`.
    BurstAboveRate(usize),
    /// A prefix with an encoded, dot or empty segment.
    Prefix(usize),
    /// A method in two rules of one surface and prefix.
    DuplicateMethod(usize),
}

fn clean_prefix(prefix: &str) -> bool {
    prefix.starts_with('/')
        && prefix.len() <= 1024
        && !prefix.contains(['%', '?', '#', '\\'])
        && prefix
            .trim_start_matches('/')
            .trim_end_matches('/')
            .split('/')
            .enumerate()
            .all(|(index, segment)| (index == 0 && prefix.len() == 1) || !matches!(segment, "" | "." | ".."))
}

/// The relational rules of `rate-limit-rules`, which JSON Schema cannot say.
pub fn rule_problems(rules: &[PathRule]) -> Vec<RuleProblem> {
    let mut problems = Vec::new();
    let mut seen = BTreeSet::new();
    for (index, rule) in rules.iter().enumerate() {
        if rule.burst > rule.requests_per_minute {
            problems.push(RuleProblem::BurstAboveRate(index));
        }
        if !clean_prefix(&rule.path_prefix) {
            problems.push(RuleProblem::Prefix(index));
        }
        let all: Vec<String> = METHODS.iter().map(|&method| method.to_owned()).collect();
        for method in rule.methods.as_ref().unwrap_or(&all) {
            let prefix = rule.path_prefix.trim_end_matches('/').to_owned();
            if !seen.insert((rule.surface, prefix, method.clone(), rule.url_client)) {
                problems.push(RuleProblem::DuplicateMethod(index));
                break;
            }
        }
    }
    problems
}

/// What limits addresses, the same for every tenant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IpPolicy {
    /// `edge.rate-limit.ip-path-budgets`.
    pub rules: Vec<PathRule>,
    /// `edge.rate-limit.exempt-cidrs`, as written.
    pub exempt: Vec<String>,
    /// `identity.rate-limit.login-page-per-minute`.
    pub login_per_minute: Option<u64>,
    /// `edge.rate-limit.pat-lookup-per-minute`.
    pub pat_per_minute: Option<u64>,
    /// The platform value of `edge.rate-limit.burst-seconds`.
    pub burst_seconds: u64,
    #[serde(skip)]
    pub(crate) cidrs: Vec<Cidr>,
}

impl IpPolicy {
    /// Reads the platform's effective values, or the first that is unknown.
    pub fn read(
        rules: &Value,
        exempt: &Value,
        login: &Value,
        pat: &Value,
        burst_seconds: &Value,
    ) -> Result<Self, PolicyError> {
        let parsed: Vec<PathRule> =
            serde_json::from_value(rules.clone()).map_err(|_| unknown(IP_PATH_BUDGETS, "not a rule list"))?;
        if parsed.len() > 256 || !rule_problems(&parsed).is_empty() {
            return Err(unknown(IP_PATH_BUDGETS, "breaks its check"));
        }
        for rule in &parsed {
            if !(1..=1_000_000).contains(&rule.requests_per_minute) || rule.burst == 0 {
                return Err(unknown(IP_PATH_BUDGETS, "out of bounds"));
            }
        }
        let written: Vec<String> =
            serde_json::from_value(exempt.clone()).map_err(|_| unknown(EXEMPT_CIDRS, "not a list"))?;
        let cidrs = written
            .iter()
            .map(|text| Cidr::parse(text).ok_or_else(|| unknown(EXEMPT_CIDRS, "not a CIDR")))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            rules: parsed,
            exempt: written,
            login_per_minute: optional_u64(LOGIN_PAGE_PER_MINUTE, login, 1, 1_000_000)?,
            pat_per_minute: optional_u64(PAT_LOOKUP_PER_MINUTE, pat, 1, 1_000_000)?,
            burst_seconds: bounded(BURST_SECONDS, burst_seconds, 1, 300)?,
            cidrs,
        })
    }

    /// The expected revision; it covers the exemption list, so core recomputes from what the edge
    /// used.
    pub fn revision(&self) -> String {
        revision(&("ip-v1", self))
    }

    /// Whether no address budget is finite.
    pub fn is_unlimited(&self) -> bool {
        self.rules.is_empty() && self.login_per_minute.is_none() && self.pat_per_minute.is_none()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn rule(prefix: &str, methods: Option<&[&str]>, rate: u64, burst: u64) -> PathRule {
        PathRule {
            surface: Surface::App,
            path_prefix: prefix.to_owned(),
            methods: methods.map(|list| list.iter().map(|&m| m.to_owned()).collect()),
            requests_per_minute: rate,
            burst,
            url_client: false,
        }
    }

    /// Kn-dev spec p8/07 amendment 2026-12-02 (spec p2/18: no budget is finite on a fresh
    /// install): the package seeds no path rule, so a stack without a rate admission authority
    /// never answers `503` to a URL client's authorize request. Read from kn-protocol in place.
    #[test]
    fn ip_path_budgets_default_is_empty() {
        let definitions: Value = serde_json::from_str(include_str!(
            "../../kn-module/protocol/modules/kn-edge/package/platform/setting-definitions.json"
        ))
        .expect("the edge's setting definitions");
        let records = definitions["records"].as_array().expect("records");
        let record = records
            .iter()
            .find(|record| record["key"] == IP_PATH_BUDGETS)
            .expect("the ip-path-budgets definition");
        assert_eq!(record["default"], json!([]));
        let policy = IpPolicy::read(&record["default"], &json!([]), &Value::Null, &Value::Null, &json!(10))
            .expect("the default reads");
        assert!(policy.is_unlimited());
    }

    #[test]
    fn a_prefix_needs_a_segment_boundary() {
        let rule = rule("/a", None, 1, 1);
        assert!(rule.matches("GET", "/a"));
        assert!(rule.matches("GET", "/a/b"));
        assert!(!rule.matches("GET", "/ab"));
    }

    #[test]
    fn methods_are_literal() {
        let rule = rule("/a", Some(&["GET"]), 1, 1);
        assert!(!rule.matches("HEAD", "/a"));
    }

    #[test]
    fn rule_methods_overlap_is_refused() {
        let rules = [
            rule("/a", Some(&["GET"]), 5, 5),
            rule("/a/", Some(&["GET", "POST"]), 5, 5),
        ];
        assert_eq!(rule_problems(&rules), [RuleProblem::DuplicateMethod(1)]);
        let apart = [rule("/a", Some(&["GET"]), 5, 5), rule("/a", Some(&["POST"]), 5, 5)];
        assert!(rule_problems(&apart).is_empty());
    }

    #[test]
    fn burst_and_prefix_are_checked() {
        assert_eq!(
            rule_problems(&[rule("/a", None, 1, 2)]),
            [RuleProblem::BurstAboveRate(0)]
        );
        for bad in ["/a/../b", "/a/%2e", "/a//b", "/./a"] {
            assert_eq!(
                rule_problems(&[rule(bad, None, 1, 1)]),
                [RuleProblem::Prefix(0)],
                "{bad}"
            );
        }
        assert!(rule_problems(&[rule("/", None, 1, 1)]).is_empty());
    }

    #[test]
    fn the_share_is_exact_and_off_numbers_are_refused() {
        assert_eq!(
            Share::parse(&json!(0.9)),
            Ok(Share {
                numerator: 9,
                denominator: 10
            })
        );
        for bad in [json!(1), json!(1.0), json!(0.0005), json!(0), json!("0.5")] {
            assert!(Share::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_damaged_value_is_unknown_and_null_is_a_value() {
        let tenant = Uuid::nil();
        assert!(TenantPolicy::read(tenant, &json!("x"), &Value::Null, &json!(10)).is_err());
        assert!(TenantPolicy::read(tenant, &json!(-1), &Value::Null, &json!(10)).is_err());
        let unlimited = TenantPolicy::read(tenant, &Value::Null, &Value::Null, &json!(10));
        assert!(!unlimited.is_ok_and(|policy| policy.is_finite()));
        assert!(IpPolicy::read(&json!({"a": 1}), &json!([]), &Value::Null, &Value::Null, &json!(10)).is_err());
    }

    #[test]
    fn a_revision_changes_with_any_value() {
        let tenant = Uuid::nil();
        let read = |d: Value| TenantPolicy::read(tenant, &d, &Value::Null, &json!(10)).map(|p| p.revision());
        assert_eq!(read(json!(5)), read(json!(5)));
        assert_ne!(read(json!(5)), read(json!(6)));
        assert_ne!(read(json!(5)), read(Value::Null));
    }

    #[test]
    fn guests_close_on_either_null() {
        let tenant = Uuid::nil();
        let open = GuestPolicy::read(tenant, &json!(1), &json!(0), &json!(3600));
        assert!(open.is_ok_and(|policy| policy.is_open()));
        let closed = GuestPolicy::read(tenant, &json!(1), &Value::Null, &json!(3600));
        assert!(!closed.is_ok_and(|policy| policy.is_open()));
    }
}
