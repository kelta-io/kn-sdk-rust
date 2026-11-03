//! The bootstrap config: the values a kn binary needs before the settings service is reachable.
//!
//! `main()` calls [`Bootstrap::from_env`] once, before anything else starts. Every value is
//! checked up front and every problem is reported together, one line per variable, never with
//! the value itself. Everything that is not in [`SCHEMA`] is a runtime setting, not an
//! environment variable. Contract: `kn-dev/specs/p1/01-workspace-skeleton.md` → Bootstrap
//! config contract.
//!
//! A service with bootstrap variables of its own (kn-identity's issuer and keys) declares them
//! as [`ServiceVars`] and passes them to the reader (`from_env_with`, `from_vars_with`): kn-config
//! keeps no list of other services' variables, accepts the declared ones and still refuses
//! every other unknown `KN_*` variable. A binary passes the declarations of the services it
//! runs, so the all-in-one binary accepts their union and a split binary its own.

mod live;
mod secret;

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use p256::pkcs8::{DecodePrivateKey as _, DecodePublicKey as _};
use url::Url;

pub use live::Live;
pub use secret::Secret;

/// Exit code for a bad bootstrap config (`EX_CONFIG` from `sysexits.h`).
pub const EXIT_CONFIG: u8 = 78;

/// One environment variable the bootstrap config reads.
#[derive(Debug, Clone, Copy)]
pub struct VarSpec {
    /// Variable name.
    pub name: &'static str,
    /// The process refuses to start without it.
    pub required: bool,
    /// Value used when the variable is unset or blank.
    pub default: Option<&'static str>,
    /// Printed as `<redacted>` by `Debug` and `Display`.
    pub secret: bool,
    /// Accepted format, as shown to operators.
    pub format: &'static str,
}

/// Every variable any kn service reads at startup. One env file serves the split and all-in-one
/// topologies. A `KN_*` variable that is not listed here is an error.
pub const SCHEMA: &[VarSpec] = &[
    VarSpec {
        name: "DATABASE_URL",
        required: true,
        default: None,
        secret: false,
        format: "libpq URI, postgres:// or postgresql://, with host and database (password redacted)",
    },
    VarSpec {
        name: "DATABASE_PASSWORD",
        required: false,
        default: None,
        secret: true,
        format: "text; replaces the password in DATABASE_URL",
    },
    VarSpec {
        name: "DATABASE_POOL_MAX",
        required: false,
        default: Some("10"),
        secret: false,
        format: "integer 1-200",
    },
    VarSpec {
        name: "NATS_URL",
        required: true,
        default: None,
        secret: false,
        format: "one or more nats:// or tls:// URLs, comma-separated (passwords redacted)",
    },
    VarSpec {
        name: "NATS_CREDS_FILE",
        required: false,
        default: None,
        secret: false,
        format: "path to a readable NATS credentials file (user JWT and NKey seed); unset = no NATS authentication",
    },
    VarSpec {
        name: "KELTA_ENCRYPTION_KEY",
        required: true,
        default: None,
        secret: true,
        format: "Base64 of exactly 32 bytes",
    },
    VarSpec {
        name: "KELTA_MODULE_SIGNING_KEY",
        required: false,
        default: None,
        secret: true,
        format: "blank, or one or more PKCS#8 PEM P-256 private keys; blank = external modules cannot be installed",
    },
    VarSpec {
        name: "KN_INTERNAL_TOKEN",
        required: true,
        default: None,
        secret: true,
        format: "32-512 characters without whitespace, the same in every process of one deployment",
    },
    VarSpec {
        name: "KN_ASSERTION_PUBLIC_KEYS",
        required: true,
        default: None,
        secret: false,
        format: "one or more PEM P-256 public keys (SPKI PUBLIC KEY blocks), the keys kn-edge signs Kn-Assertion with; list a new key here before the edge signs with it",
    },
    VarSpec {
        name: "SERVER_PORT",
        required: false,
        default: Some("8080"),
        secret: false,
        format: "integer 1-65535",
    },
    VarSpec {
        name: "OTEL_EXPORTER_OTLP_ENDPOINT",
        required: false,
        default: None,
        secret: false,
        format: "http:// or https:// URL; unset = no export",
    },
    VarSpec {
        name: "OTEL_SERVICE_NAME",
        required: false,
        default: None,
        secret: false,
        format: "text; unset = the binary name",
    },
    VarSpec {
        name: "KN_LOG",
        required: false,
        default: Some("info"),
        secret: false,
        format: "tracing EnvFilter directives",
    },
];

/// The bootstrap variables one service reads besides [`SCHEMA`] (spec p1/09a §9 item 1). The
/// service parses them itself; the readers of this crate only accept their names, so a `KN_*`
/// variable a service declares is not reported as unknown. Each service crate exports its
/// declaration as data and `main()` passes the declarations of the services it runs.
/// [`check_declared`] belongs in each declaring crate's tests.
#[derive(Debug, Clone, Copy)]
pub struct ServiceVars {
    /// The service that reads the variables, as its binary is named.
    pub service: &'static str,
    /// The variables. `required` and `default` describe the service's own parsing.
    pub vars: &'static [VarSpec],
}

impl ServiceVars {
    fn declares(&self, name: &str) -> bool {
        self.vars.iter().any(|v| v.name == name)
    }
}

/// The problems of `declared`, one line each: a name that is not upper-case `A-Z`, `0-9` and
/// `_` starting with a letter, a name [`SCHEMA`] already holds, or a name one service lists
/// twice. Two services may declare the same name: the all-in-one binary reads it once.
pub fn check_declared(declared: &[ServiceVars]) -> Vec<String> {
    let mut problems = Vec::new();
    for service in declared {
        for (i, var) in service.vars.iter().enumerate() {
            let name = var.name;
            let well_formed = name.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                && name
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
            if !well_formed {
                problems.push(format!(
                    "{}: {name} is not an environment variable name (A-Z, 0-9 and _, starting with a letter)",
                    service.service
                ));
            }
            if SCHEMA.iter().any(|s| s.name == name) {
                problems.push(format!(
                    "{}: {name} is a kn-config variable; read it from the bootstrap config instead",
                    service.service
                ));
            }
            if service.vars[..i].iter().any(|v| v.name == name) {
                problems.push(format!("{}: {name} is declared twice", service.service));
            }
        }
    }
    problems
}

/// The validated bootstrap config.
#[derive(Debug, Clone)]
pub struct Bootstrap {
    /// Postgres connection values (read by `kn-db`).
    pub database: Database,
    /// NATS servers (read by `kn-nats`).
    pub nats: Nats,
    /// The AES-256 master key (`KELTA_ENCRYPTION_KEY`).
    pub encryption_key: Secret<[u8; 32]>,
    /// PKCS#8 PEM P-256 keys that sign external-module assertions; the first one signs.
    pub module_signing_keys: Vec<Secret<String>>,
    /// The shared secret of internal calls between kn processes (`KN_INTERNAL_TOKEN`, spec
    /// p1/04 Q6): sent and checked as `Authorization: Bearer` on `/internal/**`.
    pub internal_token: Secret<String>,
    /// SPKI PEM P-256 public keys that verify `Kn-Assertion` (`KN_ASSERTION_PUBLIC_KEYS`, spec
    /// p1/06 C22), one block per entry; `kn_service::assertion::AssertionKeys::from_pems` reads
    /// them. Public, not secret.
    pub assertion_public_keys: Vec<String>,
    /// Port of the public listener.
    pub server_port: u16,
    /// Logging and OTLP export.
    pub telemetry: Telemetry,
}

/// The part of the bootstrap config a one-shot database job reads (`kn-core migrate`, spec p1/02
/// C15): the `DATABASE_*` values and telemetry. `NATS_URL` and the keys are neither needed nor
/// checked, so the job runs with the database secret alone.
#[derive(Debug, Clone)]
pub struct DatabaseBootstrap {
    /// Postgres connection values.
    pub database: Database,
    /// Logging and OTLP export.
    pub telemetry: Telemetry,
}

/// Postgres connection values.
#[derive(Debug, Clone)]
pub struct Database {
    url: RedactedUrl,
    password: Option<Secret<String>>,
    /// Upper bound of the connection pool.
    pub pool_max: u32,
}

/// NATS connection values.
#[derive(Debug, Clone)]
pub struct Nats {
    /// Server URLs, in the order given.
    pub servers: Vec<RedactedUrl>,
    /// `NATS_CREDS_FILE`: the credentials file the client authenticates with (spec p1/05 Q12).
    /// Checked readable at startup; the client reads it once, when the process connects, so a
    /// rotated file takes effect on the next restart. `None` = no NATS authentication.
    pub credentials_file: Option<PathBuf>,
}

/// The NATS part of the bootstrap config, for a one-shot job that talks to NATS besides the
/// database (`kn-core migrate` provisions the streams, spec p1/05 C15). Read it next to
/// [`DatabaseBootstrap`], which reports unknown `KN_*` variables; this one does not repeat
/// that check.
#[derive(Debug, Clone)]
pub struct NatsBootstrap {
    /// NATS connection values.
    pub nats: Nats,
}

/// Logging and OTLP export values.
#[derive(Debug, Clone)]
pub struct Telemetry {
    /// OTLP/HTTP endpoint; `None` = no export.
    pub otlp_endpoint: Option<Url>,
    /// `service.name` resource attribute; `None` = the binary name.
    pub service_name: Option<String>,
    /// `tracing` EnvFilter directives, already checked.
    pub log_filter: String,
    /// `true` when `KN_LOG` was set: the startup filter then wins over the runtime setting
    /// `service.log-filter` (spec p1/04 seeded definitions), for debugging one process.
    pub log_filter_override: bool,
}

/// A URL whose `Debug` and `Display` hide the password.
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedUrl(Url);

impl RedactedUrl {
    /// The URL with its password. Pass it to a client; never log it.
    pub fn expose(&self) -> &Url {
        &self.0
    }
}

impl fmt::Display for RedactedUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.password().is_none() {
            return self.0.fmt(f);
        }
        let mut shown = self.0.clone();
        // A URL with a password has a host, so setting a password cannot fail.
        let _ = shown.set_password(Some("<redacted>"));
        shown.fmt(f)
    }
}

impl fmt::Debug for RedactedUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "\"{self}\"")
    }
}

impl Database {
    /// The configured URL, password hidden when printed.
    pub fn url(&self) -> &RedactedUrl {
        &self.url
    }

    /// The URL to connect with: `DATABASE_URL` with its password replaced by
    /// `DATABASE_PASSWORD` when that is set.
    pub fn connect_url(&self) -> Secret<Url> {
        let mut url = self.url.0.clone();
        if let Some(password) = &self.password {
            // DATABASE_URL was checked to have a host, so setting a password cannot fail.
            let _ = url.set_password(Some(password.expose()));
        }
        Secret::new(url)
    }
}

impl Bootstrap {
    /// Reads and checks the process environment.
    pub fn from_env() -> Result<Self, ConfigErrors> {
        Self::from_env_with(&[])
    }

    /// Reads and checks the process environment, accepting the `KN_*` variables `declared` lists.
    pub fn from_env_with(declared: &[ServiceVars]) -> Result<Self, ConfigErrors> {
        let (vars, errors) = read_env(declared);
        Self::parse(&vars, errors, declared)
    }

    /// Reads and checks the given variables instead of the process environment.
    pub fn from_vars<I, K, V>(vars: I) -> Result<Self, ConfigErrors>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        Self::from_vars_with(vars, &[])
    }

    /// Reads and checks the given variables, accepting the `KN_*` variables `declared` lists.
    pub fn from_vars_with<I, K, V>(vars: I, declared: &[ServiceVars]) -> Result<Self, ConfigErrors>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        Self::parse(&collect_vars(vars), Vec::new(), declared)
    }

    /// `false` when `KELTA_MODULE_SIGNING_KEY` is blank: external modules cannot be installed.
    pub fn can_install_external_modules(&self) -> bool {
        !self.module_signing_keys.is_empty()
    }

    fn parse(
        vars: &BTreeMap<String, String>,
        mut errors: Vec<ConfigError>,
        declared: &[ServiceVars],
    ) -> Result<Self, ConfigErrors> {
        let mut r = Reader {
            vars,
            errors: &mut errors,
        };

        let database = r.database();
        let nats = r.nats();
        let encryption_key = r.required("KELTA_ENCRYPTION_KEY", parse_encryption_key);
        let module_signing_keys = r.optional("KELTA_MODULE_SIGNING_KEY", parse_module_signing_keys);
        let internal_token = r.required("KN_INTERNAL_TOKEN", parse_internal_token);
        let assertion_public_keys = r.required("KN_ASSERTION_PUBLIC_KEYS", parse_assertion_public_keys);
        let server_port = r.with_default("SERVER_PORT", |v| parse_int::<u16>(v, 1, u16::MAX));
        let telemetry = r.telemetry();
        r.unknown_kn_variables(declared);

        match (
            database,
            nats,
            encryption_key,
            internal_token,
            assertion_public_keys,
            server_port,
            telemetry,
        ) {
            (
                Some(database),
                Some(nats),
                Some(encryption_key),
                Some(internal_token),
                Some(assertion_public_keys),
                Some(port),
                Some(telemetry),
            ) if errors.is_empty() => Ok(Self {
                database,
                nats,
                encryption_key: Secret::new(encryption_key),
                module_signing_keys: module_signing_keys.flatten().unwrap_or_default(),
                internal_token: Secret::new(internal_token),
                assertion_public_keys,
                server_port: port,
                telemetry,
            }),
            _ => Err(ConfigErrors(errors)),
        }
    }
}

impl DatabaseBootstrap {
    /// Reads and checks the `DATABASE_*`, `OTEL_*` and `KN_*` variables of the process
    /// environment.
    pub fn from_env() -> Result<Self, ConfigErrors> {
        Self::from_env_with(&[])
    }

    /// Like [`DatabaseBootstrap::from_env`], accepting the `KN_*` variables `declared` lists: a
    /// one-shot job in a container that also holds a service's own variables (the all-in-one
    /// `kn migrate` next to kn-identity's) starts.
    pub fn from_env_with(declared: &[ServiceVars]) -> Result<Self, ConfigErrors> {
        let (vars, errors) = read_env(declared);
        Self::parse(&vars, errors, declared)
    }

    /// Reads and checks the given variables instead of the process environment.
    pub fn from_vars<I, K, V>(vars: I) -> Result<Self, ConfigErrors>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        Self::from_vars_with(vars, &[])
    }

    /// Reads and checks the given variables, accepting the `KN_*` variables `declared` lists.
    pub fn from_vars_with<I, K, V>(vars: I, declared: &[ServiceVars]) -> Result<Self, ConfigErrors>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        Self::parse(&collect_vars(vars), Vec::new(), declared)
    }

    fn parse(
        vars: &BTreeMap<String, String>,
        mut errors: Vec<ConfigError>,
        declared: &[ServiceVars],
    ) -> Result<Self, ConfigErrors> {
        let mut r = Reader {
            vars,
            errors: &mut errors,
        };
        let database = r.database();
        let telemetry = r.telemetry();
        r.unknown_kn_variables(declared);
        match (database, telemetry) {
            (Some(database), Some(telemetry)) if errors.is_empty() => Ok(Self { database, telemetry }),
            _ => Err(ConfigErrors(errors)),
        }
    }
}

impl NatsBootstrap {
    /// Reads and checks `NATS_URL` and `NATS_CREDS_FILE` of the process environment.
    pub fn from_env() -> Result<Self, ConfigErrors> {
        let (vars, errors) = read_env(&[]);
        Self::parse(&vars, errors)
    }

    /// Reads and checks the given variables instead of the process environment.
    pub fn from_vars<I, K, V>(vars: I) -> Result<Self, ConfigErrors>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        Self::parse(&collect_vars(vars), Vec::new())
    }

    /// NATS-only bootstrap for a database-free service, accepting its declared variables and
    /// rejecting every unknown KN_* name with the same rules as the full bootstrap.
    pub fn from_env_with(declared: &[ServiceVars]) -> Result<Self, ConfigErrors> {
        let (vars, mut errors) = read_env(declared);
        Reader {
            vars: &vars,
            errors: &mut errors,
        }
        .unknown_kn_variables(declared);
        Self::parse(&vars, errors)
    }

    /// NATS-only bootstrap over supplied variables, with declared-name validation.
    pub fn from_vars_with<I, K, V>(vars: I, declared: &[ServiceVars]) -> Result<Self, ConfigErrors>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let vars = collect_vars(vars);
        let mut errors = Vec::new();
        Reader {
            vars: &vars,
            errors: &mut errors,
        }
        .unknown_kn_variables(declared);
        Self::parse(&vars, errors)
    }

    fn parse(vars: &BTreeMap<String, String>, mut errors: Vec<ConfigError>) -> Result<Self, ConfigErrors> {
        let mut r = Reader {
            vars,
            errors: &mut errors,
        };
        let nats = r.nats();
        match nats {
            Some(nats) if errors.is_empty() => Ok(Self { nats }),
            _ => Err(ConfigErrors(errors)),
        }
    }
}

/// The variables of the process environment this crate reads, and the ones that are not UTF-8.
/// A declared variable is the service's to read: its value is left out and its encoding not
/// judged here.
fn read_env(declared: &[ServiceVars]) -> (BTreeMap<String, String>, Vec<ConfigError>) {
    let mut vars = BTreeMap::new();
    let mut errors = Vec::new();
    for (name, value) in std::env::vars_os() {
        let Some(name) = name.to_str().map(str::to_owned) else {
            continue;
        };
        if !is_ours(&name) {
            continue;
        }
        if declared.iter().any(|s| s.declares(&name)) {
            continue;
        }
        match value.into_string() {
            Ok(value) => {
                vars.insert(name, value);
            }
            Err(_) => errors.push(ConfigError::new(name, "is not valid UTF-8")),
        }
    }
    (vars, errors)
}

fn collect_vars<I, K, V>(vars: I) -> BTreeMap<String, String>
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<String>,
    V: Into<String>,
{
    vars.into_iter()
        .map(|(k, v)| (k.into(), v.into()))
        .filter(|(k, _)| is_ours(k))
        .collect()
}

impl fmt::Display for Bootstrap {
    /// One `NAME=value` line per variable, secrets as `<redacted>`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_or_unset = |set: bool| if set { "<redacted>" } else { "(unset)" };
        writeln!(f, "DATABASE_URL={}", self.database.url)?;
        writeln!(
            f,
            "DATABASE_PASSWORD={}",
            redacted_or_unset(self.database.password.is_some())
        )?;
        writeln!(f, "DATABASE_POOL_MAX={}", self.database.pool_max)?;
        let nats: Vec<String> = self.nats.servers.iter().map(ToString::to_string).collect();
        writeln!(f, "NATS_URL={}", nats.join(","))?;
        match &self.nats.credentials_file {
            Some(path) => writeln!(f, "NATS_CREDS_FILE={}", path.display())?,
            None => writeln!(f, "NATS_CREDS_FILE=(unset)")?,
        }
        writeln!(f, "KELTA_ENCRYPTION_KEY=<redacted>")?;
        writeln!(
            f,
            "KELTA_MODULE_SIGNING_KEY={}",
            redacted_or_unset(!self.module_signing_keys.is_empty())
        )?;
        writeln!(f, "KN_INTERNAL_TOKEN=<redacted>")?;
        writeln!(
            f,
            "KN_ASSERTION_PUBLIC_KEYS={} key(s)",
            self.assertion_public_keys.len()
        )?;
        writeln!(f, "SERVER_PORT={}", self.server_port)?;
        match &self.telemetry.otlp_endpoint {
            Some(url) => writeln!(f, "OTEL_EXPORTER_OTLP_ENDPOINT={url}")?,
            None => writeln!(f, "OTEL_EXPORTER_OTLP_ENDPOINT=(unset)")?,
        }
        match &self.telemetry.service_name {
            Some(name) => writeln!(f, "OTEL_SERVICE_NAME={name}")?,
            None => writeln!(f, "OTEL_SERVICE_NAME=(unset)")?,
        }
        write!(f, "KN_LOG={}", self.telemetry.log_filter)
    }
}

/// One problem with one variable. Never carries the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    /// Variable name.
    pub variable: String,
    /// What is wrong, without the value.
    pub problem: String,
}

impl ConfigError {
    fn new(variable: impl Into<String>, problem: impl Into<String>) -> Self {
        Self {
            variable: variable.into(),
            problem: problem.into(),
        }
    }
}

/// Every problem found in one read of the environment.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub struct ConfigErrors(pub Vec<ConfigError>);

impl fmt::Display for ConfigErrors {
    /// One line per problem: `NAME: problem`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, e) in self.0.iter().enumerate() {
            if i > 0 {
                writeln!(f)?;
            }
            write!(f, "{}: {}", e.variable, e.problem)?;
        }
        Ok(())
    }
}

fn is_ours(name: &str) -> bool {
    name.starts_with("KN_") || SCHEMA.iter().any(|s| s.name == name)
}

struct Reader<'a> {
    vars: &'a BTreeMap<String, String>,
    errors: &'a mut Vec<ConfigError>,
}

impl<'a> Reader<'a> {
    /// `DATABASE_URL`, `DATABASE_PASSWORD` and `DATABASE_POOL_MAX`.
    fn database(&mut self) -> Option<Database> {
        let url = self.required("DATABASE_URL", parse_database_url);
        let password = self.optional("DATABASE_PASSWORD", |v| Ok(Secret::new(v.to_owned())));
        let pool_max = self.with_default("DATABASE_POOL_MAX", |v| parse_int::<u32>(v, 1, 200));
        Some(Database {
            url: RedactedUrl(url?),
            password: password?,
            pool_max: pool_max?,
        })
    }

    /// `NATS_URL` and `NATS_CREDS_FILE`.
    fn nats(&mut self) -> Option<Nats> {
        let servers = self.required("NATS_URL", parse_nats_urls);
        let credentials_file = self.optional("NATS_CREDS_FILE", parse_credentials_file);
        Some(Nats {
            servers: servers?.into_iter().map(RedactedUrl).collect(),
            credentials_file: credentials_file?,
        })
    }

    /// `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_SERVICE_NAME` and `KN_LOG`.
    fn telemetry(&mut self) -> Option<Telemetry> {
        let otlp_endpoint = self.optional("OTEL_EXPORTER_OTLP_ENDPOINT", parse_otlp_endpoint);
        let service_name = self.optional("OTEL_SERVICE_NAME", |v| Ok(v.to_owned()));
        let log_filter_override = self.raw("KN_LOG").is_some();
        let log_filter = self.with_default("KN_LOG", parse_log_filter);
        Some(Telemetry {
            otlp_endpoint: otlp_endpoint?,
            service_name: service_name?,
            log_filter: log_filter?,
            log_filter_override,
        })
    }

    /// One error per `KN_*` variable that is neither in [`SCHEMA`] nor in `declared`, in name
    /// order.
    fn unknown_kn_variables(&mut self, declared: &[ServiceVars]) {
        let vars: &'a BTreeMap<String, String> = self.vars;
        for name in vars.keys() {
            if name.starts_with("KN_")
                && !SCHEMA.iter().any(|s| s.name == name.as_str())
                && !declared.iter().any(|s| s.declares(name))
            {
                self.errors.push(ConfigError::new(
                    name.clone(),
                    "is not a known KN_ variable (check the spelling)",
                ));
            }
        }
    }

    /// The trimmed value, or `None` when unset or blank.
    fn raw(&self, name: &str) -> Option<&'a str> {
        let vars: &'a BTreeMap<String, String> = self.vars;
        vars.get(name).map(|v| v.trim()).filter(|v| !v.is_empty())
    }

    fn check<T>(
        &mut self,
        name: &'static str,
        value: &str,
        parse: impl FnOnce(&str) -> Result<T, String>,
    ) -> Option<T> {
        match parse(value) {
            Ok(v) => Some(v),
            Err(problem) => {
                self.errors.push(ConfigError::new(name, problem));
                None
            }
        }
    }

    fn required<T>(&mut self, name: &'static str, parse: impl FnOnce(&str) -> Result<T, String>) -> Option<T> {
        match self.raw(name) {
            Some(v) => self.check(name, v, parse),
            None => {
                self.errors.push(ConfigError::new(name, "is required"));
                None
            }
        }
    }

    /// `Some(None)` when unset; `None` when set and invalid.
    fn optional<T>(&mut self, name: &'static str, parse: impl FnOnce(&str) -> Result<T, String>) -> Option<Option<T>> {
        match self.raw(name) {
            Some(v) => self.check(name, v, parse).map(Some),
            None => Some(None),
        }
    }

    fn with_default<T>(&mut self, name: &'static str, parse: impl FnOnce(&str) -> Result<T, String>) -> Option<T> {
        let default = SCHEMA.iter().find(|s| s.name == name).and_then(|s| s.default);
        match self.raw(name).or(default) {
            Some(v) => self.check(name, v, parse),
            None => {
                self.errors.push(ConfigError::new(name, "is required"));
                None
            }
        }
    }
}

fn parse_int<T>(value: &str, min: T, max: T) -> Result<T, String>
where
    T: std::str::FromStr + PartialOrd + fmt::Display,
{
    match value.parse::<T>() {
        Ok(n) if n >= min && n <= max => Ok(n),
        _ => Err(format!("must be an integer from {min} to {max}")),
    }
}

fn parse_database_url(value: &str) -> Result<Url, String> {
    if value.to_ascii_lowercase().starts_with("jdbc:") {
        return Err("must be a libpq URI (postgres://user@host:port/database); JDBC URLs are not accepted".into());
    }
    let url = Url::parse(value).map_err(|_| "must be a libpq URI (postgres://user@host:port/database)".to_owned())?;
    if !matches!(url.scheme(), "postgres" | "postgresql") {
        return Err("scheme must be postgres or postgresql".into());
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err("must name a host".into());
    }
    if url.path().trim_start_matches('/').is_empty() {
        return Err("must name a database".into());
    }
    Ok(url)
}

fn parse_nats_urls(value: &str) -> Result<Vec<Url>, String> {
    let mut urls = Vec::new();
    for part in value.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let url = Url::parse(part).map_err(|_| "must be nats:// or tls:// URLs, comma-separated".to_owned())?;
        if !matches!(url.scheme(), "nats" | "tls") {
            return Err("every URL must use nats:// or tls://".into());
        }
        if url.host_str().is_none_or(str::is_empty) {
            return Err("every URL must name a host".into());
        }
        urls.push(url);
    }
    if urls.is_empty() {
        return Err("is required".into());
    }
    Ok(urls)
}

/// A file the process can open for reading. Only the path is kept; the contents (a user JWT and
/// an NKey seed) are read by the NATS client at connect and never printed.
fn parse_credentials_file(value: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(value);
    match std::fs::File::open(&path).and_then(|f| f.metadata()) {
        Ok(meta) if meta.is_file() => Ok(path),
        Ok(_) => Err("must name a file, not a directory".into()),
        Err(_) => Err("must name a readable file".into()),
    }
}

fn parse_encryption_key(value: &str) -> Result<[u8; 32], String> {
    let problem = || "must be Base64 that decodes to exactly 32 bytes".to_owned();
    let bytes = BASE64.decode(value).map_err(|_| problem())?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| problem())
}

fn parse_internal_token(value: &str) -> Result<String, String> {
    let length = value.chars().count();
    if !(32..=512).contains(&length) || value.chars().any(char::is_whitespace) {
        return Err("must be 32-512 characters without whitespace".into());
    }
    Ok(value.to_owned())
}

fn parse_module_signing_keys(value: &str) -> Result<Vec<Secret<String>>, String> {
    const BEGIN: &str = "-----BEGIN ";
    const END: &str = "-----END PRIVATE KEY-----";
    // Today's deployments pass the PEM on one line with literal `\n` separators.
    let text = value.replace("\\n", "\n");
    let mut rest = text.trim();
    let mut keys = Vec::new();
    while !rest.is_empty() {
        let Some(label) = rest
            .strip_prefix(BEGIN)
            .and_then(|r| r.split_once("-----"))
            .map(|(l, _)| l)
        else {
            return Err("must be one or more PKCS#8 PEM blocks".into());
        };
        if label == "EC PRIVATE KEY" {
            return Err("SEC1 keys are refused; convert to PKCS#8 (openssl pkcs8 -topk8 -nocrypt)".into());
        }
        if label != "PRIVATE KEY" {
            return Err("every block must be a PKCS#8 PRIVATE KEY".into());
        }
        let Some(end) = rest.find(END) else {
            return Err("a PEM block has no END line".into());
        };
        let block = &rest[..end + END.len()];
        if p256::SecretKey::from_pkcs8_pem(block).is_err() {
            return Err(format!("key {} is not a P-256 PKCS#8 private key", keys.len() + 1));
        }
        keys.push(Secret::new(format!("{block}\n")));
        rest = rest[end + END.len()..].trim_start();
    }
    Ok(keys)
}

/// Every block must be an SPKI `PUBLIC KEY` of P-256. A problem names the block by number, never
/// its text: a private key pasted here by mistake must not reach the log.
fn parse_assertion_public_keys(value: &str) -> Result<Vec<String>, String> {
    const BEGIN: &str = "-----BEGIN ";
    const END: &str = "-----END PUBLIC KEY-----";
    // Like KELTA_MODULE_SIGNING_KEY, the PEM may come on one line with literal `\n` separators.
    let text = value.replace("\\n", "\n");
    let mut rest = text.trim();
    let mut keys = Vec::new();
    while !rest.is_empty() {
        let number = keys.len() + 1;
        let Some(label) = rest
            .strip_prefix(BEGIN)
            .and_then(|r| r.split_once("-----"))
            .map(|(l, _)| l)
        else {
            return Err(format!("block {number} is not a PEM block"));
        };
        if label.contains("PRIVATE KEY") {
            return Err(format!(
                "block {number} is a private key; list only the public key (openssl pkey -pubout)"
            ));
        }
        if label != "PUBLIC KEY" {
            return Err(format!("block {number} must be an SPKI PUBLIC KEY"));
        }
        let Some(end) = rest.find(END) else {
            return Err(format!("block {number} has no END line"));
        };
        let block = &rest[..end + END.len()];
        if p256::PublicKey::from_public_key_pem(block).is_err() {
            return Err(format!("block {number} is not a P-256 public key"));
        }
        keys.push(format!("{block}\n"));
        rest = rest[end + END.len()..].trim_start();
    }
    Ok(keys)
}

fn parse_otlp_endpoint(value: &str) -> Result<Url, String> {
    let url = Url::parse(value).map_err(|_| "must be an http:// or https:// URL".to_owned())?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("must be an http:// or https:// URL".into());
    }
    Ok(url)
}

fn parse_log_filter(value: &str) -> Result<String, String> {
    tracing_subscriber::EnvFilter::builder()
        .parse(value)
        .map(|_| value.to_owned())
        .map_err(|e| format!("is not a valid filter: {e}"))
}

#[cfg(test)]
mod tests;
