#![allow(clippy::unwrap_used, clippy::expect_used)]

use p256::pkcs8::EncodePrivateKey as _;
use p256::pkcs8::EncodePublicKey as _;
use p256::pkcs8::LineEnding;

use super::*;

const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const TOKEN: &str = "internal-token-0123456789abcdefghij";

fn minimal() -> Vec<(&'static str, String)> {
    vec![
        ("DATABASE_URL", "postgres://kelta@db.internal:5432/kelta".into()),
        ("NATS_URL", "nats://nats.internal:4222".into()),
        ("KELTA_ENCRYPTION_KEY", KEY.into()),
        ("KN_INTERNAL_TOKEN", TOKEN.into()),
        ("KN_ASSERTION_PUBLIC_KEYS", public_key(9)),
    ]
}

fn with(extra: &[(&'static str, &str)]) -> Vec<(&'static str, String)> {
    let mut vars = minimal();
    for (k, v) in extra {
        vars.retain(|(name, _)| name != k);
        vars.push((k, (*v).to_owned()));
    }
    vars
}

fn errors(vars: Vec<(&'static str, String)>) -> Vec<ConfigError> {
    Bootstrap::from_vars(vars).expect_err("config should be refused").0
}

fn problem_for(vars: Vec<(&'static str, String)>, name: &str) -> String {
    errors(vars)
        .into_iter()
        .find(|e| e.variable == name)
        .map(|e| e.problem)
        .unwrap_or_else(|| panic!("no error for {name}"))
}

/// A deterministic test-only P-256 key (scalar 1…1), as PKCS#8 PEM.
fn pkcs8_key(byte: u8) -> String {
    let key = p256::SecretKey::from_slice(&[byte; 32]).unwrap();
    key.to_pkcs8_pem(LineEnding::LF).unwrap().to_string()
}

/// The public half of [`pkcs8_key`]'s key, as SPKI PEM.
fn public_key(byte: u8) -> String {
    let key = p256::SecretKey::from_slice(&[byte; 32]).unwrap();
    key.public_key().to_public_key_pem(LineEnding::LF).unwrap()
}

/// A P-384 public key (generated once with `openssl ecparam -name secp384r1`).
const P384_PUBLIC_KEY: &str = "-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAElFzlWA2tqP+WACvWXVp7kf0sg5VhG4OP
ZYUhcZF73KNDNcCW6Bumu/l1uXeFlAAjetv9mom8+JSmXh3cEYQ6nCZQEVFtwkTl
/zlJY+dWFBTU+gJczLSLO/WSY0iJqAo9
-----END PUBLIC KEY-----
";

fn sec1_key() -> String {
    let key = p256::SecretKey::from_slice(&[7; 32]).unwrap();
    key.to_sec1_pem(LineEnding::LF).unwrap().to_string()
}

#[test]
fn minimal_config_takes_the_defaults() {
    let b = Bootstrap::from_vars(minimal()).unwrap();
    assert_eq!(b.database.pool_max, 10);
    assert_eq!(b.server_port, 8080);
    assert_eq!(b.telemetry.log_filter, "info");
    assert!(!b.telemetry.log_filter_override);
    assert_eq!(b.internal_token.expose(), TOKEN);
    assert_eq!(b.telemetry.otlp_endpoint, None);
    assert_eq!(b.telemetry.service_name, None);
    assert_eq!(b.encryption_key.expose()[31], 31);
    assert_eq!(b.nats.servers.len(), 1);
    assert_eq!(b.assertion_public_keys, [public_key(9)]);
}

#[test]
fn bootstrap_schema() {
    let table: Vec<String> = SCHEMA
        .iter()
        .map(|s| {
            format!(
                "{:<28} {:<8} default={:<6} secret={:<5} {}",
                s.name,
                if s.required { "required" } else { "optional" },
                s.default.unwrap_or("-"),
                s.secret,
                s.format
            )
        })
        .collect();
    insta::assert_snapshot!(table.join("\n"));
}

#[test]
fn required_values_have_no_default() {
    for spec in SCHEMA.iter().filter(|s| s.required) {
        assert_eq!(spec.default, None, "{} is required and must have no default", spec.name);
    }
    let found = errors(vec![]);
    let names: Vec<&str> = found.iter().map(|e| e.variable.as_str()).collect();
    assert_eq!(
        names,
        [
            "DATABASE_URL",
            "NATS_URL",
            "KELTA_ENCRYPTION_KEY",
            "KN_INTERNAL_TOKEN",
            "KN_ASSERTION_PUBLIC_KEYS"
        ]
    );
    assert!(found.iter().all(|e| e.problem == "is required"));
}

#[test]
fn no_secret_has_a_default() {
    for spec in SCHEMA.iter().filter(|s| s.secret) {
        assert_eq!(spec.default, None, "{} is a secret and must have no default", spec.name);
    }
}

#[test]
fn encryption_key_must_be_32_bytes_base64() {
    assert_eq!(
        problem_for(with(&[("KELTA_ENCRYPTION_KEY", "")]), "KELTA_ENCRYPTION_KEY"),
        "is required"
    );
    assert_eq!(
        problem_for(with(&[("KELTA_ENCRYPTION_KEY", "   ")]), "KELTA_ENCRYPTION_KEY"),
        "is required"
    );
    let wrong_length = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHg=="; // 31 bytes
    let not_base64 = "this is not base64 at all!!";
    for value in [wrong_length, not_base64] {
        assert_eq!(
            problem_for(with(&[("KELTA_ENCRYPTION_KEY", value)]), "KELTA_ENCRYPTION_KEY"),
            "must be Base64 that decodes to exactly 32 bytes"
        );
    }
    assert!(Bootstrap::from_vars(minimal()).is_ok());
}

#[test]
fn blank_module_signing_key_disables_install() {
    let b = Bootstrap::from_vars(with(&[("KELTA_MODULE_SIGNING_KEY", "")])).unwrap();
    assert!(b.module_signing_keys.is_empty());
    assert!(!b.can_install_external_modules());
}

#[test]
fn module_signing_keys_accept_pkcs8_p256_blocks() {
    let two = format!("{}{}", pkcs8_key(1), pkcs8_key(2));
    let b = Bootstrap::from_vars(with(&[("KELTA_MODULE_SIGNING_KEY", &two)])).unwrap();
    assert_eq!(b.module_signing_keys.len(), 2);
    assert!(b.can_install_external_modules());

    // Today's manifests pass the PEM on one line with literal `\n`.
    let one_line = pkcs8_key(3).replace('\n', "\\n");
    let b = Bootstrap::from_vars(with(&[("KELTA_MODULE_SIGNING_KEY", &one_line)])).unwrap();
    assert_eq!(b.module_signing_keys.len(), 1);
    assert_eq!(b.module_signing_keys[0].expose(), &pkcs8_key(3));
}

#[test]
fn module_signing_keys_refuse_sec1_and_garbage() {
    let problem = problem_for(
        with(&[("KELTA_MODULE_SIGNING_KEY", &sec1_key())]),
        "KELTA_MODULE_SIGNING_KEY",
    );
    assert!(problem.starts_with("SEC1 keys are refused"), "{problem}");
    let problem = problem_for(
        with(&[("KELTA_MODULE_SIGNING_KEY", "not a key")]),
        "KELTA_MODULE_SIGNING_KEY",
    );
    assert_eq!(problem, "must be one or more PKCS#8 PEM blocks");
}

#[test]
fn assertion_public_keys_accept_p256_spki_blocks() {
    let two = format!("{}{}", public_key(1), public_key(2));
    let b = Bootstrap::from_vars(with(&[("KN_ASSERTION_PUBLIC_KEYS", &two)])).unwrap();
    assert_eq!(b.assertion_public_keys, [public_key(1), public_key(2)]);
    assert!(b.to_string().contains("KN_ASSERTION_PUBLIC_KEYS=2 key(s)\n"));

    // One line with literal `\n`, as an env var in a manifest.
    let one_line = public_key(3).replace('\n', "\\n");
    let b = Bootstrap::from_vars(with(&[("KN_ASSERTION_PUBLIC_KEYS", &one_line)])).unwrap();
    assert_eq!(b.assertion_public_keys, [public_key(3)]);
}

#[test]
fn assertion_public_keys_refuse_anything_but_p256_public_keys() {
    let refused = |value: &str| problem_for(with(&[("KN_ASSERTION_PUBLIC_KEYS", value)]), "KN_ASSERTION_PUBLIC_KEYS");
    let good = public_key(1);
    let private = pkcs8_key(5);
    let cases = [
        (
            format!("{good}{private}"),
            "block 2 is a private key; list only the public key (openssl pkey -pubout)",
        ),
        (
            sec1_key(),
            "block 1 is a private key; list only the public key (openssl pkey -pubout)",
        ),
        (format!("{good}{P384_PUBLIC_KEY}"), "block 2 is not a P-256 public key"),
        ("not a key".to_owned(), "block 1 is not a PEM block"),
        (
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_owned(),
            "block 1 must be an SPKI PUBLIC KEY",
        ),
        (good.replace("-----END PUBLIC KEY-----", ""), "block 1 has no END line"),
    ];
    for (value, expected) in cases {
        let problem = refused(&value);
        assert_eq!(problem, expected);
    }
    // The problem names the block, never its text.
    let private_body = private.lines().nth(1).unwrap();
    assert!(!refused(&private).contains(private_body));
}

#[test]
fn all_errors_reported_together() {
    let found = errors(vec![
        ("DATABASE_URL", "jdbc:postgresql://db/kelta".into()),
        ("DATABASE_POOL_MAX", "0".into()),
        ("SERVER_PORT", "70000".into()),
        ("KELTA_ENCRYPTION_KEY", "short".into()),
        ("KN_INTERNAL_TOKEN", TOKEN.into()),
        ("KN_ASSERTION_PUBLIC_KEYS", public_key(9)),
        ("KN_LOOG", "debug".into()),
    ]);
    let names: Vec<&str> = found.iter().map(|e| e.variable.as_str()).collect();
    assert_eq!(
        names,
        [
            "DATABASE_URL",
            "DATABASE_POOL_MAX",
            "NATS_URL",
            "KELTA_ENCRYPTION_KEY",
            "SERVER_PORT",
            "KN_LOOG"
        ]
    );
    let shown = ConfigErrors(found).to_string();
    assert_eq!(shown.lines().count(), 6);
    assert!(shown.lines().all(|l| l.contains(": ")));
}

#[test]
fn secrets_redacted_in_debug_and_display() {
    let signing = pkcs8_key(4);
    let b = Bootstrap::from_vars(with(&[
        ("DATABASE_URL", "postgres://kelta:url-pass-123@db/kelta"),
        ("DATABASE_PASSWORD", "env-pass-456"),
        ("NATS_URL", "nats://user:nats-pass-789@nats:4222"),
        ("KELTA_MODULE_SIGNING_KEY", &signing),
    ]))
    .unwrap();
    let signing_body = signing.lines().nth(1).unwrap();
    for shown in [format!("{b:?}"), b.to_string()] {
        for secret in [
            "url-pass-123",
            "env-pass-456",
            "nats-pass-789",
            KEY,
            TOKEN,
            signing_body,
        ] {
            assert!(!shown.contains(secret), "printed a secret: {shown}");
        }
        assert!(shown.contains("<redacted>"));
    }
    assert!(format!("{:?}", b.encryption_key).contains("<redacted>"));
}

#[test]
fn errors_never_print_the_value() {
    let values = [
        ("DATABASE_URL", "jdbc:postgresql://db/sekrit-db"),
        ("NATS_URL", "http://sekrit-nats"),
        ("KELTA_ENCRYPTION_KEY", "sekrit-key"),
        ("KELTA_MODULE_SIGNING_KEY", "sekrit-pem"),
        ("KN_INTERNAL_TOKEN", "sekrit-token"),
        ("KN_ASSERTION_PUBLIC_KEYS", "sekrit-keys"),
        ("SERVER_PORT", "sekrit-port"),
        ("DATABASE_POOL_MAX", "sekrit-pool"),
        ("OTEL_EXPORTER_OTLP_ENDPOINT", "sekrit-endpoint"),
    ];
    let shown = ConfigErrors(errors(values.iter().map(|(k, v)| (*k, (*v).to_owned())).collect())).to_string();
    assert_eq!(shown.lines().count(), values.len());
    assert!(!shown.contains("sekrit"), "printed a value: {shown}");
}

#[test]
fn unknown_kn_variable_is_an_error() {
    assert_eq!(
        problem_for(with(&[("KN_LGO", "debug")]), "KN_LGO"),
        "is not a known KN_ variable (check the spelling)"
    );
    // Variables outside the KN_ prefix that are not in the schema are not ours to judge.
    assert!(Bootstrap::from_vars(with(&[("PATH", "/usr/bin"), ("RUST_LOG", "debug")])).is_ok());
}

/// A service's own variables (spec p1/09a §9 item 1): `KN_SVC_KEY` as kn-identity's
/// `KN_IDENTITY_HASH_KEY` is.
const SVC_VARS: &[VarSpec] = &[
    VarSpec {
        name: "KN_SVC_KEY",
        required: true,
        default: None,
        secret: true,
        format: "test",
    },
    VarSpec {
        name: "SVC_ISSUER",
        required: true,
        default: None,
        secret: false,
        format: "test",
    },
];
const SVC: ServiceVars = ServiceVars {
    service: "kn-svc",
    vars: SVC_VARS,
};
const OTHER: ServiceVars = ServiceVars {
    service: "kn-other",
    vars: &[VarSpec {
        name: "KN_OTHER_PORT",
        required: false,
        default: None,
        secret: false,
        format: "test",
    }],
};

/// A declared `KN_*` variable is accepted; an undeclared one is still a typo; a service's
/// declaration does not cover another service's variables.
#[test]
fn declared_service_variables_are_accepted_and_typos_still_refused() {
    let vars = with(&[("KN_SVC_KEY", "secret-value"), ("SVC_ISSUER", "https://a.test")]);
    assert!(
        Bootstrap::from_vars(vars.clone()).is_err(),
        "undeclared without the declaration"
    );
    assert!(Bootstrap::from_vars_with(vars.clone(), &[SVC]).is_ok());
    assert!(
        Bootstrap::from_vars_with(vars.clone(), &[OTHER, SVC]).is_ok(),
        "the union"
    );

    let typo = with(&[("KN_SVC_KYE", "secret-value")]);
    let refused = Bootstrap::from_vars_with(typo, &[SVC]).unwrap_err().0;
    assert_eq!(
        refused,
        [ConfigError::new(
            "KN_SVC_KYE",
            "is not a known KN_ variable (check the spelling)"
        )]
    );
    let other = with(&[("KN_OTHER_PORT", "9000")]);
    assert!(
        Bootstrap::from_vars_with(other.clone(), &[SVC]).is_err(),
        "only what is declared"
    );
    assert!(Bootstrap::from_vars_with(other, &[SVC, OTHER]).is_ok());
}

/// The one-shot jobs (`migrate`, `outbox dead`, `streams sync`) start in a container that also
/// holds a service's variables when the binary passes that service's declaration.
#[test]
fn database_bootstrap_accepts_declared_variables() {
    let vars = [
        ("DATABASE_URL", "postgres://kn_app@db.internal:5432/kn"),
        ("KN_SVC_KEY", "secret-value"),
    ];
    let refused = DatabaseBootstrap::from_vars(vars).unwrap_err().0;
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].variable, "KN_SVC_KEY");
    assert!(DatabaseBootstrap::from_vars_with(vars, &[SVC]).is_ok());
    let typo = DatabaseBootstrap::from_vars_with([("DATABASE_URL", vars[0].1), ("KN_SVC_KYE", "x")], &[SVC])
        .unwrap_err()
        .0;
    assert_eq!(typo[0].variable, "KN_SVC_KYE");
}

/// A declared value never appears in an error, even next to a refused typo.
#[test]
fn declared_values_are_never_printed() {
    let vars = with(&[("KN_SVC_KEY", "do-not-print-me"), ("KN_SVC_KYE", "nor-me")]);
    let text = Bootstrap::from_vars_with(vars, &[SVC]).unwrap_err().to_string();
    assert!(!text.contains("do-not-print-me") && !text.contains("nor-me"), "{text}");
}

#[test]
fn check_declared_names_every_problem() {
    assert_eq!(check_declared(&[SVC, OTHER]), Vec::<String>::new());
    const BAD: ServiceVars = ServiceVars {
        service: "kn-bad",
        vars: &[
            VarSpec {
                name: "KN_INTERNAL_TOKEN",
                required: true,
                default: None,
                secret: true,
                format: "test",
            },
            VarSpec {
                name: "kn_lower",
                required: false,
                default: None,
                secret: false,
                format: "test",
            },
            VarSpec {
                name: "KN_TWICE",
                required: false,
                default: None,
                secret: false,
                format: "test",
            },
            VarSpec {
                name: "KN_TWICE",
                required: false,
                default: None,
                secret: false,
                format: "test",
            },
        ],
    };
    let problems = check_declared(&[BAD]);
    assert_eq!(problems.len(), 3, "{problems:?}");
    assert!(
        problems[0].contains("KN_INTERNAL_TOKEN is a kn-config variable"),
        "{problems:?}"
    );
    assert!(
        problems[1].contains("kn_lower is not an environment variable name"),
        "{problems:?}"
    );
    assert!(problems[2].contains("KN_TWICE is declared twice"), "{problems:?}");
    // Two services may share a name.
    assert_eq!(check_declared(&[OTHER, OTHER]), Vec::<String>::new());
}

#[test]
fn database_password_overrides_url_password() {
    let b = Bootstrap::from_vars(with(&[
        ("DATABASE_URL", "postgres://kelta:old@db:5432/kelta?sslmode=require"),
        ("DATABASE_PASSWORD", "n3w/p@ss"),
    ]))
    .unwrap();
    let url = b.database.connect_url();
    assert_eq!(url.expose().username(), "kelta");
    assert_eq!(url.expose().password(), Some("n3w%2Fp%40ss"));
    assert_eq!(url.expose().query(), Some("sslmode=require"));

    let b = Bootstrap::from_vars(with(&[("DATABASE_URL", "postgres://kelta:kept@db/kelta")])).unwrap();
    assert_eq!(b.database.connect_url().expose().password(), Some("kept"));
}

#[test]
fn rejects_jdbc_urls() {
    let problem = problem_for(
        with(&[("DATABASE_URL", "jdbc:postgresql://db:5432/kelta")]),
        "DATABASE_URL",
    );
    assert!(problem.contains("JDBC URLs are not accepted"), "{problem}");
    for (value, expected) in [
        ("mysql://db/kelta", "scheme must be postgres or postgresql"),
        ("postgres://db", "must name a database"),
        ("postgres:///kelta", "must name a host"),
    ] {
        assert_eq!(
            problem_for(with(&[("DATABASE_URL", value)]), "DATABASE_URL"),
            expected,
            "{value}"
        );
    }
    assert!(Bootstrap::from_vars(with(&[("DATABASE_URL", "postgresql://db/kelta")])).is_ok());
}

#[test]
fn nats_urls_are_comma_separated_nats_or_tls() {
    let b = Bootstrap::from_vars(with(&[("NATS_URL", "nats://a:4222, tls://b:4222")])).unwrap();
    assert_eq!(b.nats.servers.len(), 2);
    assert_eq!(
        problem_for(with(&[("NATS_URL", "nats://a:4222,http://b")]), "NATS_URL"),
        "every URL must use nats:// or tls://"
    );
}

#[test]
fn log_filter_and_otlp_endpoint_are_checked() {
    let problem = problem_for(with(&[("KN_LOG", "info,kn_core=loud")]), "KN_LOG");
    assert!(problem.starts_with("is not a valid filter"), "{problem}");
    assert_eq!(
        problem_for(
            with(&[("OTEL_EXPORTER_OTLP_ENDPOINT", "grpc://collector:4317")]),
            "OTEL_EXPORTER_OTLP_ENDPOINT"
        ),
        "must be an http:// or https:// URL"
    );
    let b = Bootstrap::from_vars(with(&[
        ("KN_LOG", "info,kn_core=debug"),
        ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://alloy:4318"),
        ("OTEL_SERVICE_NAME", "kn-core-staging"),
    ]))
    .unwrap();
    assert_eq!(b.telemetry.log_filter, "info,kn_core=debug");
    assert_eq!(b.telemetry.service_name.as_deref(), Some("kn-core-staging"));
}

#[test]
fn database_bootstrap_needs_only_the_database_values() {
    let b = DatabaseBootstrap::from_vars([
        ("DATABASE_URL", "postgres://kn_app@db.internal:5432/kn"),
        ("DATABASE_PASSWORD", "url-secret"),
    ])
    .unwrap();
    assert_eq!(b.database.pool_max, 10);
    assert_eq!(b.database.connect_url().expose().password(), Some("url-secret"));
    assert_eq!(b.telemetry.log_filter, "info");
    let missing = DatabaseBootstrap::from_vars([("NATS_URL", "nats://a:4222")])
        .unwrap_err()
        .0;
    assert_eq!(missing, [ConfigError::new("DATABASE_URL", "is required")]);
}

#[test]
fn database_bootstrap_checks_what_it_reads_and_ignores_the_rest() {
    let errors = DatabaseBootstrap::from_vars([
        ("DATABASE_URL", "jdbc:postgresql://db/kn"),
        ("DATABASE_POOL_MAX", "0"),
        ("KN_LOOG", "debug"),
        ("NATS_URL", "not a url"),
        ("KELTA_ENCRYPTION_KEY", "short"),
    ])
    .unwrap_err()
    .0;
    let variables: Vec<&str> = errors.iter().map(|e| e.variable.as_str()).collect();
    assert_eq!(variables, ["DATABASE_URL", "DATABASE_POOL_MAX", "KN_LOOG"]);
}

/// Spec p1/05 Q12: `NATS_CREDS_FILE` is optional, must name a readable file, and its path (never
/// its contents) is all the config keeps.
#[test]
fn nats_credentials_file_is_optional_and_checked() {
    let b = Bootstrap::from_vars(minimal()).unwrap();
    assert_eq!(b.nats.credentials_file, None);
    assert!(b.to_string().contains("NATS_CREDS_FILE=(unset)"));

    let dir = std::env::temp_dir().join(format!("kn-config-creds-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("kn-core.creds");
    std::fs::write(&file, "-----BEGIN NATS USER JWT-----\nsecret-jwt\n").unwrap();
    let path = file.to_str().unwrap();
    let b = Bootstrap::from_vars(with(&[("NATS_CREDS_FILE", path)])).unwrap();
    assert_eq!(b.nats.credentials_file.as_deref(), Some(file.as_path()));
    let shown = format!("{b} {b:?}");
    assert!(!shown.contains("secret-jwt"), "{shown}");

    assert_eq!(
        problem_for(with(&[("NATS_CREDS_FILE", "/nonexistent/kn.creds")]), "NATS_CREDS_FILE"),
        "must name a readable file"
    );
    assert_eq!(
        problem_for(with(&[("NATS_CREDS_FILE", dir.to_str().unwrap())]), "NATS_CREDS_FILE"),
        "must name a file, not a directory"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn nats_bootstrap_reads_only_the_nats_values() {
    let b = NatsBootstrap::from_vars([("NATS_URL", "nats://a:4222,nats://b:4222")]).unwrap();
    assert_eq!(b.nats.servers.len(), 2);
    assert_eq!(b.nats.credentials_file, None);
    let errors = NatsBootstrap::from_vars([
        ("DATABASE_URL", "jdbc:postgresql://db/kn"),
        ("NATS_CREDS_FILE", "/nonexistent/kn.creds"),
    ])
    .unwrap_err()
    .0;
    let variables: Vec<&str> = errors.iter().map(|e| e.variable.as_str()).collect();
    assert_eq!(variables, ["NATS_URL", "NATS_CREDS_FILE"]);
}

#[test]
fn internal_token_is_long_and_has_no_whitespace() {
    for value in [
        "too-short",
        &"x".repeat(513),
        "an internal token with spaces in it, long enough",
    ] {
        assert_eq!(
            problem_for(with(&[("KN_INTERNAL_TOKEN", value)]), "KN_INTERNAL_TOKEN"),
            "must be 32-512 characters without whitespace"
        );
    }
    let b = Bootstrap::from_vars(with(&[("KN_INTERNAL_TOKEN", &"t".repeat(32))])).unwrap();
    assert_eq!(b.internal_token.expose().len(), 32);
    assert!(format!("{:?}", b.internal_token).contains("<redacted>"));
}

#[test]
fn kn_log_set_is_an_override() {
    let b = Bootstrap::from_vars(with(&[("KN_LOG", "debug")])).unwrap();
    assert_eq!(b.telemetry.log_filter, "debug");
    assert!(b.telemetry.log_filter_override);
}

#[test]
fn nats_only_service_accepts_declared_names_without_database_secrets() {
    let declared = ServiceVars {
        service: "edge-test",
        vars: &[VarSpec {
            name: "KN_TEST_ENDPOINT",
            required: true,
            default: None,
            secret: false,
            format: "URL",
        }],
    };
    let vars = [
        ("NATS_URL", "nats://127.0.0.1:4222"),
        ("KN_TEST_ENDPOINT", "http://127.0.0.1"),
    ];
    assert!(NatsBootstrap::from_vars_with(vars, &[declared]).is_ok());
    let mut bad = vars.to_vec();
    bad.push(("KN_TYPO", "do-not-echo-value"));
    let error = NatsBootstrap::from_vars_with(bad, &[declared]).unwrap_err().to_string();
    assert!(error.contains("KN_TYPO"));
    assert!(!error.contains("do-not-echo-value"));
}
