//! `ModuleConfig` (kn-dev spec p4/10 C4): the module's configuration, validated once in `main()`
//! (rule 6). [`ModuleConfig::from_env`] reads the `KN_MODULE_*` variables; any other
//! `KN_MODULE_*` name, or a bad value, is a [`ConfigError`] naming the variable, never its value.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use kn_config::Secret;

/// `KN_MODULE_ISSUER`: the platform's module issuer (required).
pub const ISSUER_VAR: &str = "KN_MODULE_ISSUER";
/// `KN_MODULE_BASE_URL`: an `http` module's base URL.
pub const BASE_URL_VAR: &str = "KN_MODULE_BASE_URL";
/// `KN_MODULE_NATIVE_ID`: a native module's id.
pub const NATIVE_ID_VAR: &str = "KN_MODULE_NATIVE_ID";
/// `KN_MODULE_JWKS_URL`: another URL for the issuer's key set (R2).
pub const JWKS_URL_VAR: &str = "KN_MODULE_JWKS_URL";
/// `KN_MODULE_JWKS_TOKEN_FILE`: a native module's internal token file (spec p4/07 C18).
pub const JWKS_TOKEN_FILE_VAR: &str = "KN_MODULE_JWKS_TOKEN_FILE";
/// `KN_MODULE_API_BASE`: the platform's public base for API calls.
pub const API_BASE_VAR: &str = "KN_MODULE_API_BASE";
/// `KN_MODULE_SKEW_SECONDS`: the clock skew allowed on `iat` and `exp`.
pub const SKEW_SECONDS_VAR: &str = "KN_MODULE_SKEW_SECONDS";
/// `KN_MODULE_API_TIMEOUT_MS`: the platform client's deadline.
pub const API_TIMEOUT_MS_VAR: &str = "KN_MODULE_API_TIMEOUT_MS";
/// `KN_MODULE_MAX_REPLAY_ENTRIES`: the replay guard's size (C10).
pub const MAX_REPLAY_ENTRIES_VAR: &str = "KN_MODULE_MAX_REPLAY_ENTRIES";
/// `KN_MODULE_ANSWER_TTL_SECONDS`: how long a kept answer lives (C23).
pub const ANSWER_TTL_SECONDS_VAR: &str = "KN_MODULE_ANSWER_TTL_SECONDS";
/// `KN_MODULE_ANSWER_CACHE_BYTES`: the kept answers' total size (C23).
pub const ANSWER_CACHE_BYTES_VAR: &str = "KN_MODULE_ANSWER_CACHE_BYTES";
/// `KN_MODULE_MAX_NOTICE_BYTES`: a lifecycle notice's or a health call's body cap (C20).
pub const MAX_NOTICE_BYTES_VAR: &str = "KN_MODULE_MAX_NOTICE_BYTES";
/// `KN_MODULE_MAX_CALL_BYTES`: an action's, a job's or a credential test's body cap (C20).
pub const MAX_CALL_BYTES_VAR: &str = "KN_MODULE_MAX_CALL_BYTES";
/// `KN_MODULE_MAX_PORT_BYTES`: a port call's body cap (C20).
pub const MAX_PORT_BYTES_VAR: &str = "KN_MODULE_MAX_PORT_BYTES";
/// `KN_MODULE_MAX_DELIVERY_BYTES`: an event delivery's body cap (C20).
pub const MAX_DELIVERY_BYTES_VAR: &str = "KN_MODULE_MAX_DELIVERY_BYTES";
/// `KN_MODULE_SSE_KEEPALIVE_MS`: a `sse` route's keepalive interval (C18).
pub const SSE_KEEPALIVE_MS_VAR: &str = "KN_MODULE_SSE_KEEPALIVE_MS";
/// `KN_MODULE_LISTEN`: the module listener's address.
pub const LISTEN_VAR: &str = "KN_MODULE_LISTEN";
/// `KN_MODULE_PROBE_LISTEN`: the probe listener's address (C8).
pub const PROBE_LISTEN_VAR: &str = "KN_MODULE_PROBE_LISTEN";

/// Every variable [`ModuleConfig::from_env`] reads. Any other `KN_MODULE_*` name is refused.
pub const VARS: &[&str] = &[
    ISSUER_VAR,
    BASE_URL_VAR,
    NATIVE_ID_VAR,
    JWKS_URL_VAR,
    JWKS_TOKEN_FILE_VAR,
    API_BASE_VAR,
    SKEW_SECONDS_VAR,
    API_TIMEOUT_MS_VAR,
    MAX_REPLAY_ENTRIES_VAR,
    ANSWER_TTL_SECONDS_VAR,
    ANSWER_CACHE_BYTES_VAR,
    MAX_NOTICE_BYTES_VAR,
    MAX_CALL_BYTES_VAR,
    MAX_PORT_BYTES_VAR,
    MAX_DELIVERY_BYTES_VAR,
    SSE_KEEPALIVE_MS_VAR,
    LISTEN_VAR,
    PROBE_LISTEN_VAR,
];

const PREFIX: &str = "KN_MODULE_";
/// The issuer's last two segments: `api_base` is the issuer without them.
const ISSUER_SUFFIX: &str = "/api/modules";

/// Who the module is to the platform (C4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Audience {
    /// The module's normalized `https` base URL.
    Base(String),
    /// A native module's id: the audience is `kn-native://<id>` (spec p4/07 C15).
    Native(String),
}

impl Audience {
    /// The audience string: the base URL, or `kn-native://<id>`.
    pub fn base(&self) -> String {
        match self {
            Self::Base(base) => base.clone(),
            Self::Native(id) => format!("{}{id}", kn_jose::call::NATIVE_SCHEME),
        }
    }
}

/// Where the platform's keys come from (C4, C9).
#[derive(Clone, Debug)]
pub enum Jwks {
    /// `{issuer}/.well-known/jwks.json`.
    Public,
    /// Another URL for the same issuer's set (R2).
    Url(String),
    /// A native module's internal route, with the internal token (spec p4/07 C18).
    Internal {
        /// The URL.
        url: String,
        /// The internal token, sent only to `url`.
        token: Secret<String>,
    },
}

/// The module's configuration, validated once (C4).
#[derive(Clone, Debug)]
pub struct ModuleConfig {
    /// `KN_MODULE_ISSUER` (required): the platform's module issuer,
    /// `{platform.public-base-url}/api/modules`, `http` or `https`, no query or fragment.
    pub issuer: String,
    /// `KN_MODULE_BASE_URL` ([`Audience::Base`], normalized by
    /// [`kn_jose::call::normalize_base_url`]: `https` only) or `KN_MODULE_NATIVE_ID`
    /// ([`Audience::Native`]): exactly one.
    pub audience: Audience,
    /// `KN_MODULE_JWKS_URL` ([`Jwks::Url`]; with `KN_MODULE_JWKS_TOKEN_FILE` on a native module,
    /// [`Jwks::Internal`]). Default [`Jwks::Public`].
    pub jwks: Jwks,
    /// `KN_MODULE_API_BASE`: where the platform client sends the token, as
    /// `{api_base}/{tenant_slug}/api/…` (C24). Default: `issuer` without `/api/modules`. `https`
    /// unless the issuer is `http`; a native module's may also be `http` on `localhost` or a
    /// loopback or private IP literal (kn-dev spec p5/14 C3).
    pub api_base: String,
    /// `KN_MODULE_SKEW_SECONDS`: 0–30, default 30.
    pub skew_seconds: i64,
    /// `KN_MODULE_API_TIMEOUT_MS`: 100–60000, default 10000.
    pub api_timeout: Duration,
    /// `KN_MODULE_MAX_REPLAY_ENTRIES` (C10): default 100000.
    pub max_replay_entries: usize,
    /// `KN_MODULE_ANSWER_TTL_SECONDS` (C23): default 86400.
    pub answer_ttl: Duration,
    /// `KN_MODULE_ANSWER_CACHE_BYTES` (C23): default 64 MiB.
    pub answer_cache_bytes: usize,
    /// `KN_MODULE_MAX_NOTICE_BYTES` (C20): default 16 KiB.
    pub max_notice_bytes: usize,
    /// `KN_MODULE_MAX_CALL_BYTES` (C20): default 5 MiB.
    pub max_call_bytes: usize,
    /// `KN_MODULE_MAX_PORT_BYTES` (C20): default 5 MiB.
    pub max_port_bytes: usize,
    /// `KN_MODULE_MAX_DELIVERY_BYTES` (C20): default 2 MiB.
    pub max_delivery_bytes: usize,
    /// `KN_MODULE_SSE_KEEPALIVE_MS` (C18): 1000–60000, default 30000.
    pub sse_keepalive: Duration,
    /// `KN_MODULE_LISTEN`: default `0.0.0.0:8080`.
    pub listen: SocketAddr,
    /// `KN_MODULE_PROBE_LISTEN` (C8): default `0.0.0.0:8081`.
    pub probe_listen: SocketAddr,
}

/// A bad configuration value (C4): names the variable, never its value.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{variable}: {reason}")]
pub struct ConfigError {
    /// The variable.
    pub variable: String,
    /// What is wrong with it, without its value.
    pub reason: String,
}

impl ConfigError {
    fn new(variable: &str, reason: impl Into<String>) -> Self {
        Self {
            variable: variable.to_owned(),
            reason: reason.into(),
        }
    }
}

const DEFAULT_SKEW_SECONDS: i64 = 30;
const DEFAULT_API_TIMEOUT: Duration = Duration::from_millis(10_000);
const DEFAULT_MAX_REPLAY_ENTRIES: usize = 100_000;
const DEFAULT_ANSWER_TTL: Duration = Duration::from_secs(86_400);
const DEFAULT_ANSWER_CACHE_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_MAX_NOTICE_BYTES: usize = 16 * 1024;
const DEFAULT_MAX_CALL_BYTES: usize = 5 * 1024 * 1024;
const DEFAULT_MAX_PORT_BYTES: usize = 5 * 1024 * 1024;
const DEFAULT_MAX_DELIVERY_BYTES: usize = 2 * 1024 * 1024;
const DEFAULT_SSE_KEEPALIVE: Duration = Duration::from_millis(30_000);
const DEFAULT_LISTEN: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 8080);
const DEFAULT_PROBE_LISTEN: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 8081);

impl ModuleConfig {
    /// A configuration with every default, for programmatic use (tests, the conformance kit).
    /// `api_base` is `issuer` without `/api/modules` (the issuer itself when it has no such
    /// suffix). Nothing is validated: [`ModuleConfig::from_env`] is the checked path.
    pub fn new(issuer: impl Into<String>, audience: Audience) -> Self {
        let issuer = issuer.into();
        let api_base = derive_api_base(&issuer).unwrap_or_else(|| issuer.clone());
        Self {
            issuer,
            audience,
            jwks: Jwks::Public,
            api_base,
            skew_seconds: DEFAULT_SKEW_SECONDS,
            api_timeout: DEFAULT_API_TIMEOUT,
            max_replay_entries: DEFAULT_MAX_REPLAY_ENTRIES,
            answer_ttl: DEFAULT_ANSWER_TTL,
            answer_cache_bytes: DEFAULT_ANSWER_CACHE_BYTES,
            max_notice_bytes: DEFAULT_MAX_NOTICE_BYTES,
            max_call_bytes: DEFAULT_MAX_CALL_BYTES,
            max_port_bytes: DEFAULT_MAX_PORT_BYTES,
            max_delivery_bytes: DEFAULT_MAX_DELIVERY_BYTES,
            sse_keepalive: DEFAULT_SSE_KEEPALIVE,
            listen: DEFAULT_LISTEN,
            probe_listen: DEFAULT_PROBE_LISTEN,
        }
    }

    /// Reads the process environment (C4).
    ///
    /// # Errors
    /// A missing required variable, a bad value, or an unknown `KN_MODULE_*` name.
    pub fn from_env() -> Result<Self, ConfigError> {
        let mut vars = Vec::new();
        for (name, value) in std::env::vars_os() {
            let Some(name) = name.to_str() else { continue };
            if !name.starts_with(PREFIX) {
                continue;
            }
            let Some(value) = value.to_str() else {
                return Err(ConfigError::new(name, "is not valid UTF-8"));
            };
            vars.push((name.to_owned(), value.to_owned()));
        }
        Self::from_vars(vars)
    }

    /// Reads the given variables as [`ModuleConfig::from_env`] reads the environment. Names
    /// without the `KN_MODULE_` prefix are ignored.
    ///
    /// # Errors
    /// As [`ModuleConfig::from_env`].
    pub fn from_vars(vars: impl IntoIterator<Item = (String, String)>) -> Result<Self, ConfigError> {
        let vars: BTreeMap<String, String> = vars.into_iter().filter(|(name, _)| name.starts_with(PREFIX)).collect();
        if let Some(unknown) = vars.keys().find(|name| !VARS.contains(&name.as_str())) {
            return Err(ConfigError::new(unknown, "is not a module variable"));
        }
        let get = |name: &str| vars.get(name).map(String::as_str);

        let issuer = get(ISSUER_VAR).ok_or_else(|| ConfigError::new(ISSUER_VAR, "is required"))?;
        let issuer_url = parse_url(ISSUER_VAR, issuer)?;
        let issuer_https = issuer_url.scheme() == "https";

        let audience = match (get(BASE_URL_VAR), get(NATIVE_ID_VAR)) {
            (Some(base), None) => Audience::Base(
                kn_jose::call::normalize_base_url(base)
                    .ok_or_else(|| ConfigError::new(BASE_URL_VAR, "is not an https base URL"))?,
            ),
            (None, Some(id)) => {
                if !module_id(id) {
                    return Err(ConfigError::new(NATIVE_ID_VAR, "is not a module id"));
                }
                Audience::Native(id.to_owned())
            }
            (Some(_), Some(_)) => {
                return Err(ConfigError::new(
                    BASE_URL_VAR,
                    format!("and {NATIVE_ID_VAR} are both set: set one"),
                ));
            }
            (None, None) => {
                return Err(ConfigError::new(
                    BASE_URL_VAR,
                    format!("or {NATIVE_ID_VAR} is required"),
                ));
            }
        };

        let jwks_url = get(JWKS_URL_VAR)
            .map(|url| override_url(JWKS_URL_VAR, url, issuer_https))
            .transpose()?;
        let jwks = match (get(JWKS_TOKEN_FILE_VAR), jwks_url, &audience) {
            (None, None, _) => Jwks::Public,
            (None, Some(url), _) => Jwks::Url(url),
            (Some(path), Some(url), Audience::Native(_)) => Jwks::Internal {
                url,
                token: read_token(path)?,
            },
            (Some(_), None, Audience::Native(_)) => {
                return Err(ConfigError::new(JWKS_TOKEN_FILE_VAR, format!("needs {JWKS_URL_VAR}")));
            }
            (Some(_), _, Audience::Base(_)) => {
                return Err(ConfigError::new(JWKS_TOKEN_FILE_VAR, "is only for a native module"));
            }
        };

        let api_base = match get(API_BASE_VAR) {
            // Kn-dev spec p5/14 C3: a native module's platform calls cross the operator's own
            // network, so its API base may be `http` on a loopback or private address.
            Some(base) if matches!(audience, Audience::Native(_)) && private_http(base) => {
                base.trim_end_matches('/').to_owned()
            }
            Some(base) => override_url(API_BASE_VAR, base, issuer_https)?,
            None => derive_api_base(issuer).ok_or_else(|| {
                ConfigError::new(
                    ISSUER_VAR,
                    format!("does not end in {ISSUER_SUFFIX}: set {API_BASE_VAR}"),
                )
            })?,
        };

        let number = |name: &str, min: u64, max: u64, default: u64| -> Result<u64, ConfigError> {
            match get(name) {
                None => Ok(default),
                Some(text) => match text.trim().parse::<u64>() {
                    Ok(value) if (min..=max).contains(&value) => Ok(value),
                    _ => Err(ConfigError::new(
                        name,
                        format!("is not a whole number from {min} to {max}"),
                    )),
                },
            }
        };
        let size = |name: &str, default: usize| -> Result<usize, ConfigError> {
            let value = number(name, 1, u64::MAX, default as u64)?;
            usize::try_from(value).map_err(|_| ConfigError::new(name, "is too large"))
        };
        let address = |name: &str, default: SocketAddr| -> Result<SocketAddr, ConfigError> {
            get(name).map_or(Ok(default), |text| {
                text.trim()
                    .parse()
                    .map_err(|_| ConfigError::new(name, "is not a socket address"))
            })
        };

        Ok(Self {
            issuer: issuer.to_owned(),
            audience,
            jwks,
            api_base,
            skew_seconds: i64::try_from(number(SKEW_SECONDS_VAR, 0, 30, DEFAULT_SKEW_SECONDS as u64)?)
                .map_err(|_| ConfigError::new(SKEW_SECONDS_VAR, "is too large"))?,
            api_timeout: Duration::from_millis(number(API_TIMEOUT_MS_VAR, 100, 60_000, 10_000)?),
            max_replay_entries: size(MAX_REPLAY_ENTRIES_VAR, DEFAULT_MAX_REPLAY_ENTRIES)?,
            answer_ttl: Duration::from_secs(number(ANSWER_TTL_SECONDS_VAR, 1, u64::MAX, 86_400)?),
            answer_cache_bytes: size(ANSWER_CACHE_BYTES_VAR, DEFAULT_ANSWER_CACHE_BYTES)?,
            max_notice_bytes: size(MAX_NOTICE_BYTES_VAR, DEFAULT_MAX_NOTICE_BYTES)?,
            max_call_bytes: size(MAX_CALL_BYTES_VAR, DEFAULT_MAX_CALL_BYTES)?,
            max_port_bytes: size(MAX_PORT_BYTES_VAR, DEFAULT_MAX_PORT_BYTES)?,
            max_delivery_bytes: size(MAX_DELIVERY_BYTES_VAR, DEFAULT_MAX_DELIVERY_BYTES)?,
            sse_keepalive: Duration::from_millis(number(SSE_KEEPALIVE_MS_VAR, 1000, 60_000, 30_000)?),
            listen: address(LISTEN_VAR, DEFAULT_LISTEN)?,
            probe_listen: address(PROBE_LISTEN_VAR, DEFAULT_PROBE_LISTEN)?,
        })
    }
}

/// `issuer` without its last two segments `/api/modules`.
fn derive_api_base(issuer: &str) -> Option<String> {
    let base = issuer.strip_suffix(ISSUER_SUFFIX)?;
    (!base.is_empty() && !base.ends_with('/')).then(|| base.to_owned())
}

/// An `http` or `https` URL with a host, no userinfo, query or fragment.
fn parse_url(name: &str, text: &str) -> Result<url::Url, ConfigError> {
    let bad = || ConfigError::new(name, "is not an http or https URL without a query or fragment");
    if text.contains('?') || text.contains('#') {
        return Err(bad());
    }
    let url = url::Url::parse(text).map_err(|_| bad())?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(bad());
    }
    Ok(url)
}

/// The scheme rule (C4): an override is `https` unless the issuer is `http`.
fn override_url(name: &str, text: &str, issuer_https: bool) -> Result<String, ConfigError> {
    let url = parse_url(name, text)?;
    if issuer_https && url.scheme() != "https" {
        return Err(ConfigError::new(name, "must be https: the issuer is https"));
    }
    let text = text.trim_end_matches('/');
    Ok(text.to_owned())
}

/// `true` for an `http` URL (no userinfo, query or fragment) whose host is `localhost`, a
/// single-label name (a compose or cluster service name such as `kn-edge`, which public DNS never
/// answers), or a loopback or private IP literal: `127.0.0.0/8`, RFC 1918, `::1` or RFC 4193
/// `fc00::/7` (kn-dev spec p5/14 C3). A dotted name is not: its address is not known here.
fn private_http(text: &str) -> bool {
    let Ok(url) = parse_url(API_BASE_VAR, text) else {
        return false;
    };
    if url.scheme() != "http" {
        return false;
    }
    match url.host() {
        Some(url::Host::Domain(name)) => !name.is_empty() && !name.contains('.'),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback() || ip.is_private(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00,
        None => false,
    }
}

/// A module id (kn-protocol `manifest.v2` `$defs/moduleId`): `^[a-z][a-z0-9-]{1,62}$`.
fn module_id(id: &str) -> bool {
    let mut chars = id.chars();
    chars.next().is_some_and(|first| first.is_ascii_lowercase())
        && (2..=63).contains(&id.len())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// The internal token file: its contents without the trailing newline, never empty.
fn read_token(path: &str) -> Result<Secret<String>, ConfigError> {
    let text = std::fs::read_to_string(path).map_err(|_| ConfigError::new(JWKS_TOKEN_FILE_VAR, "cannot be read"))?;
    let token = text.trim_end_matches(['\r', '\n']);
    if token.is_empty() {
        return Err(ConfigError::new(JWKS_TOKEN_FILE_VAR, "is empty"));
    }
    Ok(Secret::new(token.to_owned()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const ISSUER: &str = "https://kelta.example/api/modules";
    const BASE: &str = "https://module.example/acc";

    fn vars(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn minimal(extra: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut all = vars(&[(ISSUER_VAR, ISSUER), (BASE_URL_VAR, BASE)]);
        all.extend(vars(extra));
        all
    }

    /// C4: a bad value names the variable and never repeats the value.
    #[test]
    fn from_env_names_the_bad_variable_never_its_value() {
        for (name, value) in [
            (SKEW_SECONDS_VAR, "31-secret-ish"),
            (API_TIMEOUT_MS_VAR, "99"),
            (MAX_CALL_BYTES_VAR, "lots-of-bytes"),
            (LISTEN_VAR, "not-an-address-zz"),
            (SSE_KEEPALIVE_MS_VAR, "60001"),
            (API_BASE_VAR, "ftp://weird.example/zz"),
            (JWKS_URL_VAR, "http://plain.example/zz"),
        ] {
            let error = ModuleConfig::from_vars(minimal(&[(name, value)])).unwrap_err();
            assert_eq!(error.variable, name);
            let shown = error.to_string();
            assert!(shown.starts_with(name), "{shown}");
            assert!(!shown.contains(value), "{shown} repeats the value");
        }
        let error =
            ModuleConfig::from_vars(vars(&[(ISSUER_VAR, "https://x.example/api/modules?q=secret")])).unwrap_err();
        assert_eq!(error.variable, ISSUER_VAR);
        assert!(!error.to_string().contains("secret"));
        let error = ModuleConfig::from_vars(vars(&[(BASE_URL_VAR, BASE)])).unwrap_err();
        assert_eq!(error.variable, ISSUER_VAR);
        let error = ModuleConfig::from_vars(minimal(&[(JWKS_TOKEN_FILE_VAR, "/nonexistent/secret-path")])).unwrap_err();
        assert_eq!(error.variable, JWKS_TOKEN_FILE_VAR);
        assert!(!error.to_string().contains("secret-path"));
    }

    /// C4: any other `KN_MODULE_*` name is refused; other names are ignored.
    #[test]
    fn unknown_kn_module_variable_is_refused() {
        let error = ModuleConfig::from_vars(minimal(&[("KN_MODULE_TYPO", "1")])).unwrap_err();
        assert_eq!(error.variable, "KN_MODULE_TYPO");
        assert!(ModuleConfig::from_vars(minimal(&[("KN_OTHER", "1"), ("PATH", "/bin")])).is_ok());
    }

    /// C4: every variable sets its field; the defaults hold without them.
    #[test]
    fn every_field_round_trips_through_from_env() {
        let defaults = ModuleConfig::from_vars(minimal(&[])).unwrap();
        assert_eq!(defaults.issuer, ISSUER);
        assert_eq!(defaults.audience, Audience::Base(BASE.to_owned()));
        assert!(matches!(defaults.jwks, Jwks::Public));
        assert_eq!(defaults.api_base, "https://kelta.example");
        assert_eq!(defaults.skew_seconds, 30);
        assert_eq!(defaults.api_timeout, Duration::from_secs(10));
        assert_eq!(defaults.max_replay_entries, 100_000);
        assert_eq!(defaults.answer_ttl, Duration::from_secs(86_400));
        assert_eq!(defaults.answer_cache_bytes, 64 * 1024 * 1024);
        assert_eq!(defaults.max_notice_bytes, 16 * 1024);
        assert_eq!(defaults.max_call_bytes, 5 * 1024 * 1024);
        assert_eq!(defaults.max_port_bytes, 5 * 1024 * 1024);
        assert_eq!(defaults.max_delivery_bytes, 2 * 1024 * 1024);
        assert_eq!(defaults.sse_keepalive, Duration::from_secs(30));
        assert_eq!(defaults.listen, "0.0.0.0:8080".parse().unwrap());
        assert_eq!(defaults.probe_listen, "0.0.0.0:8081".parse().unwrap());
        let new = ModuleConfig::new(ISSUER, Audience::Base(BASE.to_owned()));
        assert_eq!(format!("{new:?}"), format!("{defaults:?}"));

        let config = ModuleConfig::from_vars(minimal(&[
            (JWKS_URL_VAR, "https://internal.example/jwks"),
            (API_BASE_VAR, "https://internal.example/"),
            (SKEW_SECONDS_VAR, "5"),
            (API_TIMEOUT_MS_VAR, "250"),
            (MAX_REPLAY_ENTRIES_VAR, "7"),
            (ANSWER_TTL_SECONDS_VAR, "60"),
            (ANSWER_CACHE_BYTES_VAR, "1024"),
            (MAX_NOTICE_BYTES_VAR, "11"),
            (MAX_CALL_BYTES_VAR, "12"),
            (MAX_PORT_BYTES_VAR, "13"),
            (MAX_DELIVERY_BYTES_VAR, "14"),
            (SSE_KEEPALIVE_MS_VAR, "1500"),
            (LISTEN_VAR, "127.0.0.1:9000"),
            (PROBE_LISTEN_VAR, "127.0.0.1:9001"),
        ]))
        .unwrap();
        assert!(matches!(&config.jwks, Jwks::Url(url) if url == "https://internal.example/jwks"));
        assert_eq!(config.api_base, "https://internal.example");
        assert_eq!(config.skew_seconds, 5);
        assert_eq!(config.api_timeout, Duration::from_millis(250));
        assert_eq!(config.max_replay_entries, 7);
        assert_eq!(config.answer_ttl, Duration::from_secs(60));
        assert_eq!(config.answer_cache_bytes, 1024);
        assert_eq!(config.max_notice_bytes, 11);
        assert_eq!(config.max_call_bytes, 12);
        assert_eq!(config.max_port_bytes, 13);
        assert_eq!(config.max_delivery_bytes, 14);
        assert_eq!(config.sse_keepalive, Duration::from_millis(1500));
        assert_eq!(config.listen, "127.0.0.1:9000".parse().unwrap());
        assert_eq!(config.probe_listen, "127.0.0.1:9001".parse().unwrap());

        let dir = std::env::temp_dir().join(format!("kn-module-config-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("token");
        std::fs::write(&file, "internal-token\n").unwrap();
        let native = ModuleConfig::from_vars(vars(&[
            (ISSUER_VAR, ISSUER),
            (NATIVE_ID_VAR, "kn-notify"),
            (JWKS_URL_VAR, "https://core.internal/internal/jwks"),
            (JWKS_TOKEN_FILE_VAR, file.to_str().unwrap()),
        ]))
        .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(native.audience, Audience::Native("kn-notify".to_owned()));
        assert_eq!(native.audience.base(), "kn-native://kn-notify");
        let Jwks::Internal { url, token } = &native.jwks else {
            panic!("not internal")
        };
        assert_eq!(url, "https://core.internal/internal/jwks");
        assert_eq!(token.expose(), "internal-token");
        assert!(!format!("{native:?}").contains("internal-token"));

        let both = ModuleConfig::from_vars(minimal(&[(NATIVE_ID_VAR, "kn-notify")])).unwrap_err();
        assert_eq!(both.variable, BASE_URL_VAR);
    }

    /// C4: `api_base` is the issuer without `/api/modules`; an issuer without them needs the
    /// override.
    #[test]
    fn api_base_derives_from_the_issuer() {
        let config = ModuleConfig::from_vars(vars(&[
            (ISSUER_VAR, "https://kelta.example/prefix/api/modules"),
            (BASE_URL_VAR, BASE),
        ]))
        .unwrap();
        assert_eq!(config.api_base, "https://kelta.example/prefix");
        let error = ModuleConfig::from_vars(vars(&[
            (ISSUER_VAR, "https://kelta.example/issuer"),
            (BASE_URL_VAR, BASE),
        ]))
        .unwrap_err();
        assert_eq!(error.variable, ISSUER_VAR);
        let config = ModuleConfig::from_vars(vars(&[
            (ISSUER_VAR, "https://kelta.example/issuer"),
            (BASE_URL_VAR, BASE),
            (API_BASE_VAR, "https://kelta.example"),
        ]))
        .unwrap();
        assert_eq!(config.api_base, "https://kelta.example");
    }

    /// C4: a base URL that does not normalize, or is not `https`, refuses to start.
    #[test]
    fn a_base_that_does_not_normalize_refuses() {
        for base in [
            "http://module.example",
            "https://module.example/?q=1",
            "https://user@module.example",
            "https://module.example/#f",
            "module.example",
        ] {
            let error = ModuleConfig::from_vars(vars(&[(ISSUER_VAR, ISSUER), (BASE_URL_VAR, base)])).unwrap_err();
            assert_eq!(error.variable, BASE_URL_VAR, "{base}");
        }
        let config = ModuleConfig::from_vars(vars(&[
            (ISSUER_VAR, ISSUER),
            (BASE_URL_VAR, "HTTPS://Module.Example:443/"),
        ]))
        .unwrap();
        assert_eq!(config.audience, Audience::Base("https://module.example".to_owned()));
        let error = ModuleConfig::from_vars(vars(&[(ISSUER_VAR, ISSUER), (NATIVE_ID_VAR, "Not An Id")])).unwrap_err();
        assert_eq!(error.variable, NATIVE_ID_VAR);
    }

    /// Kn-dev spec p5/14 C3: a native module's `KN_MODULE_API_BASE` may be `http` on a loopback or
    /// private address; any other `http` value, and an `http` module's, still refuses to start.
    #[test]
    fn native_api_base_may_be_http_on_a_private_address() {
        let native = |base: &str| {
            ModuleConfig::from_vars(vars(&[
                (ISSUER_VAR, ISSUER),
                (NATIVE_ID_VAR, "kn-mcp"),
                (API_BASE_VAR, base),
            ]))
        };
        for (base, stored) in [
            ("http://127.0.0.1:8080", "http://127.0.0.1:8080"),
            ("http://127.9.9.9/", "http://127.9.9.9"),
            ("http://10.1.2.3:8080/", "http://10.1.2.3:8080"),
            ("http://172.16.0.5", "http://172.16.0.5"),
            ("http://172.31.255.1", "http://172.31.255.1"),
            ("http://192.168.0.29:8080", "http://192.168.0.29:8080"),
            ("http://[::1]:8080", "http://[::1]:8080"),
            ("http://[fd12:3456::1]:8080", "http://[fd12:3456::1]:8080"),
            ("http://[fc00::1]", "http://[fc00::1]"),
            ("http://localhost:8080", "http://localhost:8080"),
            ("http://kn-edge:8080", "http://kn-edge:8080"),
            ("https://kelta.internal", "https://kelta.internal"),
        ] {
            assert_eq!(native(base).unwrap().api_base, stored, "{base}");
        }
        for base in [
            "http://kelta.internal:8080",
            "http://kn-edge.kelta.svc",
            "http://kn-edge.",
            "http://172.32.0.1",
            "http://8.8.8.8",
            "http://169.254.169.254",
            "http://[fe80::1]",
            "http://[2001:db8::1]",
            "http://user@127.0.0.1",
            "http://127.0.0.1/?q=1",
        ] {
            assert_eq!(native(base).unwrap_err().variable, API_BASE_VAR, "{base}");
        }
        // An `http` module's API base is never `http` under an `https` issuer.
        let error = ModuleConfig::from_vars(minimal(&[(API_BASE_VAR, "http://127.0.0.1:8080")])).unwrap_err();
        assert_eq!(error.variable, API_BASE_VAR);
    }

    /// C4: an override never lowers the transport the issuer has.
    #[test]
    fn overrides_must_be_https_unless_the_issuer_is_http() {
        for name in [JWKS_URL_VAR, API_BASE_VAR] {
            let error = ModuleConfig::from_vars(minimal(&[(name, "http://internal.example")])).unwrap_err();
            assert_eq!(error.variable, name);
            let http_issuer = vars(&[
                (ISSUER_VAR, "http://localhost:8080/api/modules"),
                (BASE_URL_VAR, BASE),
                (name, "http://internal.example"),
            ]);
            assert!(ModuleConfig::from_vars(http_issuer).is_ok(), "{name}");
        }
        let config = ModuleConfig::from_vars(vars(&[
            (ISSUER_VAR, "http://localhost:8080/api/modules"),
            (BASE_URL_VAR, BASE),
        ]))
        .unwrap();
        assert_eq!(config.api_base, "http://localhost:8080");
        let error = ModuleConfig::from_vars(vars(&[
            (ISSUER_VAR, "ftp://kelta.example/api/modules"),
            (BASE_URL_VAR, BASE),
        ]))
        .unwrap_err();
        assert_eq!(error.variable, ISSUER_VAR);
    }
}
