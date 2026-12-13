//! The report (kn-dev spec p4/10 C31): kn-protocol's `conformance-report.v1`, and the one terminal
//! line per check.
//!
//! `detail` is the kit's own text. Every detail the kit writes names statuses, counts, check ids,
//! capability keys and fixed phrases: never a request or answer body, a header value, a token, a
//! key or a fixture secret, so the report is safe to keep as evidence (the secret scan of spec
//! p3/16 C2 finds nothing to drop).

use std::io::Write;
use std::path::Path;

use serde::Serialize;

/// The schema's caps on a check (C31).
const MAX_DETAIL_CHARS: usize = 2000;
const MAX_CALLS: usize = 200;
const MAX_PATH_CHARS: usize = 2048;

/// A check's outcome (C31).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    /// The module did what the rule says.
    Passed,
    /// It did not.
    Failed,
    /// The version does not need the check (C30: never `passed`).
    Skipped,
    /// The kit could not run the check (a call got no answer, a fixture is missing).
    Error,
}

impl Outcome {
    /// The terminal line's word.
    pub fn word(self) -> &'static str {
        match self {
            Self::Passed => "PASS",
            Self::Failed => "FAIL",
            Self::Skipped => "SKIP",
            Self::Error => "ERROR",
        }
    }
}

/// One call a check made (C31): the path below the module's base, without the query; `status` `0`
/// when no answer came.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CallRecord {
    /// The method.
    pub method: String,
    /// The path below the module's base, without the query.
    pub path: String,
    /// The answer's status, `0` when none came.
    pub status: u16,
    /// How long the call took.
    pub ms: u64,
}

impl CallRecord {
    /// A record of `method path`, its query dropped and its length capped.
    pub fn new(method: &str, path: &str, status: u16, ms: u64) -> Self {
        let path = path.split_once('?').map_or(path, |(path, _)| path);
        Self {
            method: method.to_owned(),
            path: path.chars().take(MAX_PATH_CHARS).collect(),
            status,
            ms,
        }
    }
}

/// One check's entry (C31).
#[derive(Clone, Debug, Serialize)]
pub struct CheckResult {
    /// The check's id (C30).
    pub id: String,
    /// Its outcome.
    pub outcome: Outcome,
    /// The kit's own text.
    pub detail: String,
    /// The calls it made.
    pub calls: Vec<CallRecord>,
}

impl CheckResult {
    /// An entry, its detail and call list capped as the schema says.
    pub fn new(id: &str, outcome: Outcome, detail: impl Into<String>, mut calls: Vec<CallRecord>) -> Self {
        let detail: String = detail.into();
        calls.truncate(MAX_CALLS);
        Self {
            id: id.to_owned(),
            outcome,
            detail: detail.chars().take(MAX_DETAIL_CHARS).collect(),
            calls,
        }
    }

    /// The terminal line: the outcome's word, the id and the detail.
    pub fn line(&self) -> String {
        if self.detail.is_empty() {
            format!("{:<5} {}", self.outcome.word(), self.id)
        } else {
            format!("{:<5} {}  {}", self.outcome.word(), self.id, self.detail)
        }
    }
}

/// `kit` (C31).
#[derive(Clone, Debug, Serialize)]
pub struct Kit {
    /// kn-sdk-rust's workspace version.
    pub version: String,
    /// The kn-protocol ref the contracts were read from (`kn-protocol@sdk-rust/v<version>`).
    pub protocol: String,
}

impl Kit {
    /// This build's kit.
    pub fn this() -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol: format!("kn-protocol@{}", kn_module::protocol::source()),
        }
    }
}

/// `module` (C31).
#[derive(Clone, Debug, Serialize)]
pub struct ModuleInfo {
    /// The manifest's `id`.
    pub id: String,
    /// The manifest's `version`.
    pub version: String,
    /// SHA-256 (hex) of the manifest bytes read.
    #[serde(rename = "manifestSha256")]
    pub manifest_sha256: String,
    /// `--native`.
    pub native: bool,
}

/// The report (C31).
#[derive(Clone, Debug, Serialize)]
pub struct Report {
    /// The kit.
    pub kit: Kit,
    /// The module under test.
    pub module: ModuleInfo,
    /// When the run started (RFC 3339).
    #[serde(rename = "startedAt")]
    pub started_at: String,
    /// One entry per check, in running order.
    pub checks: Vec<CheckResult>,
    /// `true` when no check is `failed` or `error`.
    pub passed: bool,
}

impl Report {
    /// A report of `checks`; `passed` is computed.
    pub fn new(module: ModuleInfo, started_at: jiff::Timestamp, checks: Vec<CheckResult>) -> Self {
        let passed = checks
            .iter()
            .all(|check| matches!(check.outcome, Outcome::Passed | Outcome::Skipped));
        Self {
            kit: Kit::this(),
            module,
            started_at: started_at.to_string(),
            checks,
            passed,
        }
    }

    /// The check `id`'s entry.
    pub fn check(&self, id: &str) -> Option<&CheckResult> {
        self.checks.iter().find(|check| check.id == id)
    }

    /// The report as JSON bytes, ending with a newline.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = serde_json::to_vec_pretty(self).unwrap_or_default();
        bytes.push(b'\n');
        bytes
    }

    /// Writes the report to `path`, replacing a file there.
    ///
    /// # Errors
    /// The file cannot be written.
    pub fn write(&self, path: &Path) -> std::io::Result<()> {
        let mut file = std::fs::File::create(path)?;
        file.write_all(&self.to_bytes())?;
        file.sync_all()
    }
}

/// The vendored `conformance-report.v1` schema.
pub const SCHEMA: &str = include_str!("../../kn-module/protocol/schemas/modules/conformance-report.v1.schema.json");

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use serde_json::Value;

    use super::*;

    /// Every problem `report` has against the vendored schema, and whether the generated type
    /// reads it.
    pub(crate) fn schema_problems(report: &Report) -> Vec<String> {
        let schema: Value = serde_json::from_str(SCHEMA).unwrap();
        let validator = jsonschema::validator_for(&schema).unwrap();
        let instance: Value = serde_json::from_slice(&report.to_bytes()).unwrap();
        let mut problems: Vec<String> = validator.iter_errors(&instance).map(|e| e.to_string()).collect();
        if let Err(error) =
            serde_json::from_value::<kn_module::protocol::generated::conformance_report::ConformanceReport>(instance)
        {
            problems.push(error.to_string());
        }
        problems
    }

    /// C31: a report of every outcome, long details and many calls, is valid against the
    /// schema and read by the generated type. A full run's report is checked too, in
    /// `crate::tests::stub_passes_every_check`.
    #[test]
    fn matches_the_schema() {
        let calls: Vec<CallRecord> = (0..300)
            .map(|i| CallRecord::new("POST", &format!("/actions/echo?x={i}"), 200, i))
            .collect();
        let checks = vec![
            CheckResult::new("version.manifest-schema", Outcome::Passed, "", vec![]),
            CheckResult::new("auth.valid", Outcome::Failed, "x".repeat(5000), calls),
            CheckResult::new(
                "version.wasm-components",
                Outcome::Skipped,
                "the version has no wasm component",
                vec![],
            ),
            CheckResult::new(
                "health.ok",
                Outcome::Error,
                "no answer",
                vec![CallRecord::new("GET", "/health", 0, 30000)],
            ),
        ];
        let module = ModuleInfo {
            id: "conformance-stub".to_owned(),
            version: "1.0.0".to_owned(),
            manifest_sha256: "0".repeat(64),
            native: false,
        };
        let report = Report::new(module, jiff::Timestamp::now(), checks);
        assert!(!report.passed);
        assert_eq!(schema_problems(&report), Vec::<String>::new());
        assert_eq!(report.checks[1].calls.len(), 200);
        assert_eq!(report.checks[1].calls[0].path, "/actions/echo");
        assert_eq!(report.checks[1].detail.chars().count(), 2000);
        assert_eq!(report.checks[0].line(), "PASS  version.manifest-schema");
    }

    /// C31: a full run's report holds no token the kit issued, no fixture secret and no key:
    /// only the kit's own text, statuses and paths.
    #[tokio::test]
    async fn no_secret_in_a_report() {
        let (report, platform, out) = crate::tests::full_stub_run().await;
        let text = String::from_utf8(report.to_bytes()).unwrap();
        let fixtures = crate::fixtures::Fixtures::parse(
            &std::fs::read(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../kn-module-stub/kn-conformance.json"
            ))
            .unwrap(),
        )
        .unwrap();
        let mut secrets: Vec<String> = platform.issued_tokens().into_iter().map(|t| t.token).collect();
        assert!(!secrets.is_empty(), "the run issued tokens");
        secrets.extend(fixtures.secrets());
        secrets.push(platform.internal_token().expose().clone());
        for secret in &secrets {
            assert!(!text.contains(secret.as_str()), "the report holds a secret");
            assert!(!out.contains(secret.as_str()), "the terminal output holds a secret");
        }
        for word in ["Bearer", "eyJ", "BEGIN", "\"d\":"] {
            assert!(!text.contains(word), "the report holds {word}");
        }
    }
}
