//! The fixtures (kn-dev spec p4/10 C29): `kn-conformance.json`, kn-protocol
//! `schemas/modules/conformance-fixtures.v1.schema.json`, kept in the module's repository.
//!
//! The file is checked against the vendored schema, then read with the generated type. A
//! capability with no fixture is called with `{}` and passes with any valid answer shape. A
//! fixture for a key the version does not declare is a usage error ([`Fixtures::check_declared`]).

use std::collections::HashMap;
use std::sync::LazyLock;

use base64::Engine as _;
use bytes::Bytes;
use kn_module::protocol::generated::conformance_fixtures as wire;
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::version::Declared;

/// The vendored `conformance-fixtures.v1` schema.
pub const SCHEMA: &str = include_str!("../../kn-module/protocol/schemas/modules/conformance-fixtures.v1.schema.json");
/// The vendored `event-delivery.v1` schema, which the fixtures schema refers to.
const EVENT_DELIVERY: &str = include_str!("../../kn-module/protocol/schemas/modules/event-delivery.v1.schema.json");
const EVENT_DELIVERY_ID: &str = "https://schemas.kelta.io/kn-protocol/schemas/modules/event-delivery.v1.schema.json";
/// `event-delivery.v1`'s one `$ref` out of its file.
const MANIFEST: &str = include_str!("../../kn-module/protocol/schemas/module/manifest.v2.schema.json");
const MANIFEST_ID: &str = "https://schemas.kelta.io/kn-protocol/schemas/module/manifest.v2.schema.json";

/// The tenant slug of the kit's install when the fixtures name none (C29).
pub const DEFAULT_TENANT_SLUG: &str = "conformance";

static VALIDATOR: LazyLock<Result<jsonschema::Validator, String>> = LazyLock::new(|| {
    let schema: Value = serde_json::from_str(SCHEMA).map_err(|e| e.to_string())?;
    let delivery: Value = serde_json::from_str(EVENT_DELIVERY).map_err(|e| e.to_string())?;
    let manifest: Value = serde_json::from_str(MANIFEST).map_err(|e| e.to_string())?;
    jsonschema::options()
        .with_retriever(Vendored { delivery, manifest })
        .build(&schema)
        .map_err(|e| e.to_string())
});

/// Resolves the fixtures schema's `$ref`s out of the file: the vendored `event-delivery.v1` and
/// the `manifest.v2` it refers to.
struct Vendored {
    delivery: Value,
    manifest: Value,
}

impl jsonschema::Retrieve for Vendored {
    fn retrieve(&self, uri: &jsonschema::Uri<String>) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        match uri.as_str().trim_end_matches('#') {
            EVENT_DELIVERY_ID => Ok(self.delivery.clone()),
            MANIFEST_ID => Ok(self.manifest.clone()),
            _ => Err("the kit resolves no other schema".into()),
        }
    }
}

/// A route's fixture request, defaults filled in (C29).
#[derive(Clone, Debug, Default)]
pub struct RouteRequest {
    /// The method; `None`: the route's first.
    pub method: Option<String>,
    /// The raw path below the route's path.
    pub rest: String,
    /// The raw query, without `?`.
    pub query: Option<String>,
    /// The headers, as given (sent unsigned; `Content-Type` is the body's).
    pub headers: Vec<(String, String)>,
    /// The body bytes, when given.
    pub body: Option<Bytes>,
}

/// How the kit signs a `public` route's request (C29).
#[derive(Clone)]
pub struct Sign {
    /// The header that carries the signature.
    pub header: String,
    /// `true`: hex; `false`: base64.
    pub hex: bool,
    /// The fixture's test secret.
    pub secret: kn_config::Secret<String>,
    /// `true`: the HMAC of `<t>.<body>`, sent as `t=<t>,sha256=<signature>`.
    pub timestamp: bool,
    /// `true`: the scheme `stripe-v1` (kn-dev spec p4/12 C26), as Stripe signs a webhook: the
    /// lower-case hex HMAC of `<t>.<body>`, sent as `t=<t>,v1=<signature>`. `hex` and `timestamp`
    /// are then not read.
    pub stripe_v1: bool,
}

impl std::fmt::Debug for Sign {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sign")
            .field("header", &self.header)
            .field("hex", &self.hex)
            .field("timestamp", &self.timestamp)
            .field("stripe_v1", &self.stripe_v1)
            .finish_non_exhaustive()
    }
}

impl Sign {
    /// The header's value for `body` at Unix time `t`.
    pub fn value(&self, body: &[u8], t: i64) -> String {
        use aws_lc_rs::hmac;
        let key = hmac::Key::new(hmac::HMAC_SHA256, self.secret.expose().as_bytes());
        let mut context = hmac::Context::with_key(&key);
        if self.timestamp || self.stripe_v1 {
            context.update(format!("{t}.").as_bytes());
        }
        context.update(body);
        let tag = context.sign();
        let signature = if self.hex || self.stripe_v1 {
            tag.as_ref().iter().map(|b| format!("{b:02x}")).collect()
        } else {
            base64::engine::general_purpose::STANDARD.encode(tag.as_ref())
        };
        if self.stripe_v1 {
            format!("t={t},v1={signature}")
        } else if self.timestamp {
            format!("t={t},sha256={signature}")
        } else {
            format!("sha256={signature}")
        }
    }
}

/// The connector kit's inputs (kn-dev spec p10/16 R37), from the fixtures' `connector` member. An
/// empty input is one the fixtures do not give.
#[derive(Clone, Debug, Default)]
pub struct ConnectorFixture {
    /// The operation of a valid call.
    pub operation: String,
    /// A valid input of `operation`.
    pub input: Map<String, Value>,
    /// Another valid input, sent under a key already used.
    pub conflict_input: Map<String, Value>,
    /// An input whose vendor answers later than any `timeoutMs`.
    pub slow_input: Map<String, Value>,
    /// An input that makes the module answer an error.
    pub fail_input: Map<String, Value>,
    /// An input that makes the module report an inbound event.
    pub callback_input: Map<String, Value>,
    /// The port operation that counts effects per key.
    pub effects_operation: Option<String>,
}

/// The fixtures, read (C29). [`Fixtures::default`] is the run without `--fixtures`.
#[derive(Clone, Debug, Default)]
pub struct Fixtures {
    parsed: Option<wire::ConformanceFixtures>,
    /// The subscriptions' events as written (the typed form would rewrite them).
    events: HashMap<String, Value>,
}

impl Fixtures {
    /// Reads `bytes`: JSON, valid against the vendored schema, read by the generated type.
    ///
    /// # Errors
    /// What is wrong, without a value from the file.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let value: Value = serde_json::from_slice(bytes).map_err(|_| "the fixtures are not JSON".to_owned())?;
        let validator = VALIDATOR.as_ref().map_err(Clone::clone)?;
        let problems: Vec<String> = validator
            .iter_errors(&value)
            .take(5)
            .map(|error| format!("at '{}': {}", error.instance_path(), keyword(&error)))
            .collect();
        if !problems.is_empty() {
            return Err(format!(
                "the fixtures do not match their schema: {}",
                problems.join("; ")
            ));
        }
        let events = value
            .get("subscriptions")
            .and_then(Value::as_object)
            .map(|subscriptions| {
                subscriptions
                    .iter()
                    .filter_map(|(key, entry)| Some((key.clone(), entry.get("event")?.clone())))
                    .collect()
            })
            .unwrap_or_default();
        let parsed = serde_json::from_value(value).map_err(|_| "the fixtures do not match their schema".to_owned())?;
        Ok(Self {
            parsed: Some(parsed),
            events,
        })
    }

    /// Every fixture names a capability `declared` declares.
    ///
    /// # Errors
    /// The first fixture for an undeclared key.
    pub fn check_declared(&self, declared: &Declared) -> Result<(), String> {
        let Some(parsed) = &self.parsed else {
            return Ok(());
        };
        let unknown = |kind: &str, key: &str| {
            Err(format!(
                "the fixtures name the {kind} '{key}', which the version does not declare"
            ))
        };
        for key in parsed.actions.keys() {
            if !declared.actions.iter().any(|action| &action.key == key) {
                return unknown("action", key);
            }
        }
        for key in parsed.jobs.keys() {
            if !declared.jobs.contains(key) {
                return unknown("job", key);
            }
        }
        for key in parsed.subscriptions.keys() {
            if !declared.subscriptions.iter().any(|s| &s.key == key) {
                return unknown("subscription", key);
            }
        }
        for (port, ops) in &parsed.ports {
            let Some(provided) = declared.ports.iter().find(|p| p.port == **port) else {
                return unknown("port", port);
            };
            for op in ops.keys() {
                if !provided.ops.contains(op) {
                    return unknown("port operation", &format!("{}/{op}", **port));
                }
            }
        }
        for key in parsed.routes.keys() {
            if !declared.routes.iter().any(|route| &route.key == key) {
                return unknown("route", key);
            }
        }
        for key in parsed.credentials.keys() {
            if !declared.credentials.iter().any(|(credential, _)| credential == key) {
                return unknown("credential", key);
            }
        }
        Ok(())
    }

    /// The `settings` sent on every call; `{}` by default.
    pub fn settings(&self) -> Map<String, Value> {
        self.parsed.as_ref().map(|p| p.settings.clone()).unwrap_or_default()
    }

    /// The tenant the calls name: the fixture's, else a fresh id slugged [`DEFAULT_TENANT_SLUG`].
    pub fn tenant(&self) -> (Uuid, String) {
        match self.parsed.as_ref().and_then(|p| p.tenant.as_ref()) {
            Some(tenant) => (tenant.id, tenant.slug.to_string()),
            None => (Uuid::new_v4(), DEFAULT_TENANT_SLUG.to_owned()),
        }
    }

    /// An action's `parameters`, `{}` by default, and its `expect` (`Some(true)`: `output`).
    pub fn action(&self, key: &str) -> (Value, Option<bool>) {
        match self.parsed.as_ref().and_then(|p| p.actions.get(key)) {
            Some(fixture) => (
                Value::Object(fixture.parameters.clone()),
                fixture
                    .expect
                    .map(|expect| expect == wire::ConformanceFixturesActionsValueExpect::Output),
            ),
            None => (Value::Object(Map::new()), None),
        }
    }

    /// A job's `parameters`, `{}` by default.
    pub fn job(&self, key: &str) -> Value {
        Value::Object(
            self.parsed
                .as_ref()
                .and_then(|p| p.jobs.get(key))
                .map(|fixture| fixture.parameters.clone())
                .unwrap_or_default(),
        )
    }

    /// A subscription's fixture event, as written.
    pub fn event(&self, key: &str) -> Option<Value> {
        self.events.get(key).cloned()
    }

    /// The connector kit's inputs, when the fixtures have them.
    pub fn connector(&self) -> Option<ConnectorFixture> {
        let connector = self.parsed.as_ref()?.connector.as_ref()?;
        Some(ConnectorFixture {
            operation: connector.operation.to_string(),
            input: connector.input.clone(),
            conflict_input: connector.conflict_input.clone(),
            slow_input: connector.slow_input.clone(),
            fail_input: connector.fail_input.clone(),
            callback_input: connector.callback_input.clone(),
            effects_operation: connector.effects_operation.as_ref().map(|op| (**op).clone()),
        })
    }

    /// A port operation's `input`, `{}` by default.
    pub fn port_input(&self, port: &str, op: &str) -> Value {
        let found = self.parsed.as_ref().and_then(|p| {
            p.ports
                .iter()
                .find(|(key, _)| ***key == *port)
                .and_then(|(_, ops)| ops.get(op))
        });
        Value::Object(found.map(|fixture| fixture.input.clone()).unwrap_or_default())
    }

    /// A route's request, defaults filled in, and how to sign it.
    ///
    /// # Errors
    /// A `base64` body that does not decode.
    pub fn route(&self, key: &str) -> Result<(RouteRequest, Option<Sign>), String> {
        let Some(fixture) = self.parsed.as_ref().and_then(|p| p.routes.get(key)) else {
            return Ok((RouteRequest::default(), None));
        };
        let mut request = RouteRequest::default();
        if let Some(given) = &fixture.request {
            request.method = given.method.as_ref().map(|m| m.to_string());
            request.rest = given.rest.as_ref().map(|r| r.to_string()).unwrap_or_default();
            request.query = given.query.as_ref().map(|q| q.to_string());
            let mut headers: Vec<(String, String)> = given
                .headers
                .iter()
                .map(|(name, value)| (name.clone(), value.to_string()))
                .collect();
            headers.sort();
            request.headers = headers;
            request.body = match &given.body {
                None => None,
                Some(wire::ConformanceFixturesRoutesValueRequestBody::Text(text)) => {
                    Some(Bytes::from(text.clone().into_bytes()))
                }
                Some(wire::ConformanceFixturesRoutesValueRequestBody::Base64(text)) => Some(Bytes::from(
                    base64::engine::general_purpose::STANDARD
                        .decode(text)
                        .map_err(|_| format!("the route '{key}' fixture's base64 body does not decode"))?,
                )),
            };
        }
        let sign = fixture.sign.as_ref().map(|sign| Sign {
            header: sign.header.to_string(),
            hex: sign.scheme == wire::ConformanceFixturesRoutesValueSignScheme::HmacSha256Hex,
            secret: kn_config::Secret::new(sign.secret.to_string()),
            timestamp: sign.payload == wire::ConformanceFixturesRoutesValueSignPayload::TimestampBody,
            stripe_v1: sign.scheme == wire::ConformanceFixturesRoutesValueSignScheme::StripeV1,
        });
        Ok((request, sign))
    }

    /// The credentials the recording API serves: key and secret object.
    pub fn credentials(&self) -> Vec<(String, Value)> {
        let mut out: Vec<(String, Value)> = self
            .parsed
            .as_ref()
            .map(|p| {
                p.credentials
                    .iter()
                    .map(|(key, value)| (key.clone(), Value::Object(value.secret.clone())))
                    .collect()
            })
            .unwrap_or_default();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Every secret the fixtures hold (route signing secrets, credential secrets' string values):
    /// what a report must never contain.
    pub fn secrets(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(parsed) = &self.parsed {
            for route in parsed.routes.values() {
                if let Some(sign) = &route.sign {
                    out.push(sign.secret.to_string());
                }
            }
            for credential in parsed.credentials.values() {
                collect_strings(&Value::Object(credential.secret.clone()), &mut out);
            }
        }
        out
    }
}

fn collect_strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(text) => out.push(text.clone()),
        Value::Array(items) => items.iter().for_each(|item| collect_strings(item, out)),
        Value::Object(members) => members.values().for_each(|item| collect_strings(item, out)),
        _ => {}
    }
}

/// A schema error's keyword, never the instance's value.
fn keyword(error: &jsonschema::ValidationError<'_>) -> String {
    use jsonschema::error::ValidationErrorKind as Kind;
    match error.kind() {
        Kind::AdditionalProperties { unexpected } => format!("members not allowed: {}", unexpected.join(", ")),
        Kind::Required { .. } => "a required member is missing".to_owned(),
        other => format!("fails '{}'", other.keyword()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use serde_json::json;

    use super::*;
    use crate::version::{Action, Port, Route, Subscription};

    fn declared() -> Declared {
        Declared {
            actions: vec![Action {
                key: "echo".to_owned(),
                is_async: false,
            }],
            jobs: vec!["tick".to_owned()],
            subscriptions: vec![Subscription {
                key: "pings".to_owned(),
                event_types: vec!["acme.pinged".to_owned()],
                collections: vec![],
            }],
            ports: vec![Port {
                port: "acme.echo".to_owned(),
                version: 1,
                ops: vec!["echo".to_owned()],
            }],
            routes: vec![Route {
                key: "hook".to_owned(),
                path: "/hook".to_owned(),
                methods: vec!["POST".to_owned()],
                public: true,
                kind: kn_routes::Kind::Http,
                acts_for: false,
                principal: false,
            }],
            credentials: vec![("hook-secret".to_owned(), "acme-hmac".to_owned())],
            requires: Vec::new(),
        }
    }

    /// C29: the schema is enforced, a fixture for an undeclared key is refused, and every
    /// capability without a fixture gets `{}`.
    #[test]
    fn schema_and_defaults() {
        // No file: the defaults.
        let none = Fixtures::default();
        assert_eq!(none.settings(), Map::new());
        assert_eq!(none.tenant().1, DEFAULT_TENANT_SLUG);
        assert_eq!(none.action("echo"), (json!({}), None));
        assert_eq!(none.job("tick"), json!({}));
        assert_eq!(none.port_input("acme.echo", "echo"), json!({}));
        assert!(none.event("pings").is_none());
        assert!(none.route("hook").unwrap().1.is_none());
        assert!(none.check_declared(&declared()).is_ok());

        // The stub's file and the schema's example are valid.
        let stub = include_bytes!("../../kn-module-stub/kn-conformance.json");
        let read = Fixtures::parse(stub).unwrap();
        assert_eq!(read.settings()["greeting"], "hello");
        let (request, sign) = read.route("hook").unwrap();
        assert_eq!(request.method.as_deref(), Some("POST"));
        assert_eq!(request.body.as_deref().map(<[u8]>::len), Some(12));
        let sign = sign.unwrap();
        assert!(sign.hex && !sign.timestamp);
        assert!(format!("{sign:?}").find("conformance-test-secret").is_none());
        assert!(read.secrets().contains(&"conformance-test-secret".to_owned()));
        let schema: Value = serde_json::from_str(SCHEMA).unwrap();
        for example in schema["examples"].as_array().unwrap() {
            Fixtures::parse(&serde_json::to_vec(example).unwrap()).unwrap();
        }

        // A file a schema rule refuses.
        for bad in [
            json!({}),
            json!({"version": 2}),
            json!({"version": 1, "bogus": true}),
            json!({"version": 1, "actions": {"echo": {"expect": "maybe"}}}),
            json!({"version": 1, "subscriptions": {"pings": {"event": {"id": "x"}}}}),
            json!({"version": 1, "routes": {"hook": {"sign": {"header": "X", "scheme": "md5", "secret": "s", "payload": "body"}}}}),
        ] {
            assert!(Fixtures::parse(&serde_json::to_vec(&bad).unwrap()).is_err(), "{bad}");
        }
        assert!(Fixtures::parse(b"not json").is_err());

        // A fixture for a key the version does not declare.
        for (kind, file) in [
            ("action", json!({"version": 1, "actions": {"other": {}}})),
            ("job", json!({"version": 1, "jobs": {"other": {}}})),
            (
                "port",
                json!({"version": 1, "ports": {"acme.other": {"echo": {"input": {}}}}}),
            ),
            (
                "port operation",
                json!({"version": 1, "ports": {"acme.echo": {"other": {"input": {}}}}}),
            ),
            ("route", json!({"version": 1, "routes": {"other": {}}})),
            (
                "credential",
                json!({"version": 1, "credentials": {"other": {"secret": {}}}}),
            ),
        ] {
            let fixtures = Fixtures::parse(&serde_json::to_vec(&file).unwrap()).unwrap();
            let error = fixtures.check_declared(&declared()).unwrap_err();
            assert!(error.contains(&format!("the {kind} '")), "{error}");
        }

        // Signatures, both schemes and payloads.
        let sign = |hex, timestamp| Sign {
            header: "X-Sig".to_owned(),
            hex,
            secret: kn_config::Secret::new("key".to_owned()),
            timestamp,
            stripe_v1: false,
        };
        assert_eq!(
            sign(true, false).value(b"The quick brown fox jumps over the lazy dog", 0),
            "sha256=f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );
        assert!(sign(false, true).value(b"x", 7).starts_with("t=7,sha256="));
    }

    /// kn-dev spec p4/12 C26: `stripe-v1` is Stripe's own webhook signature, `t=<t>,v1=<hex
    /// HMAC-SHA256 of "<t>.<body>">`, whatever the fixture's other members say.
    #[test]
    fn stripe_v1_signs_as_stripe() {
        let file = json!({"version": 1, "routes": {"hook": {
            "request": {"method": "POST", "body": {"text": "{\"id\":\"evt_1\"}"}},
            "sign": {"header": "Stripe-Signature", "scheme": "stripe-v1",
                "secret": "whsec_conformancetestsecret", "payload": "timestamp.body"}
        }}});
        let fixtures = Fixtures::parse(&serde_json::to_vec(&file).unwrap()).unwrap();
        let (request, sign) = fixtures.route("hook").unwrap();
        let sign = sign.unwrap();
        assert!(sign.stripe_v1);
        assert_eq!(sign.header, "Stripe-Signature");
        let body = request.body.unwrap();
        let value = sign.value(&body, 1_700_000_000);

        // The header as a Stripe verifier reads it: one `t`, one `v1` of 64 lower-case hex digits.
        let parts: Vec<(&str, &str)> = value.split(',').map(|part| part.split_once('=').unwrap()).collect();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0], ("t", "1700000000"));
        assert_eq!(parts[1].0, "v1");
        assert_eq!(parts[1].1.len(), 64);
        assert!(
            parts[1]
                .1
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );

        // And the signature is the HMAC-SHA256 of `<t>.<body>` with the secret, computed apart.
        use aws_lc_rs::hmac;
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"whsec_conformancetestsecret");
        let mut signed = b"1700000000.".to_vec();
        signed.extend_from_slice(&body);
        let expected: String = hmac::sign(&key, &signed)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(parts[1].1, expected);
        // RFC 4231 test case 2's key and data, as `t.body`: a fixed vector.
        let fixed = Sign {
            header: "Stripe-Signature".to_owned(),
            hex: false,
            secret: kn_config::Secret::new("Jefe".to_owned()),
            timestamp: false,
            stripe_v1: true,
        };
        let mut data = b"7.".to_vec();
        data.extend_from_slice(b"what do ya want for nothing?");
        let tag: String = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, b"Jefe"), &data)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(fixed.value(b"what do ya want for nothing?", 7), format!("t=7,v1={tag}"));

        // The scheme needs the `timestamp.body` payload, and the secret is never printed.
        let mut wrong = file.clone();
        wrong["routes"]["hook"]["sign"]["payload"] = json!("body");
        assert!(Fixtures::parse(&serde_json::to_vec(&wrong).unwrap()).is_err());
        assert!(!format!("{sign:?}").contains("whsec_"));
    }
}
