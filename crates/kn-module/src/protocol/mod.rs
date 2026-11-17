//! The module protocol's wire types (kn-dev spec p4/10 C3), generated from kn-protocol's schemas.
//!
//! `crates/kn-module/protocol/` reads kn-protocol's module contracts in place: `module/`,
//! `modules/` and `schemas/` are links to kn-protocol's (kn-dev spec ops/monorepo D6), and the SDK
//! mirror export dereferences them. [`generated`] is typify's
//! output for the schemas a module reads or writes, checked in; the test
//! `protocol::tests::generated_is_fresh` regenerates it in memory and fails on any difference.
//! Hand-written code adds names, never a wire member. `protocol/modules/kn-notify/` and
//! `kn-shell/` are two of the distribution's modules, the packer's byte-for-byte vectors (C6).
//!
//! Generated, one module of [`generated`] each: the manifest v2, `module-routes.json`, the package
//! document, the five inbound call bodies (lifecycle notice, action call, job call, event delivery,
//! port call) with their answers, health, the platform API bodies a module sends (`module-tasks`,
//! `module-task-heartbeats`, `module-credential-reads`, `module-events`, `port-calls`),
//! `module-settings.json` and the conformance kit's report and fixtures. The other vendored files
//! (the platform's own resources, the signing vectors) are vendored for tests and the kit, not
//! generated: several reference schemas outside the vendored set (`schemas/vault/`,
//! `schemas/config/`, `schemas/notify/`), and no module reads them.
//!
//! typify 0.8 reads neither a `$ref` to another file nor `if`/`then`/`else`: the generator first
//! makes each schema self-contained and drops the conditionals, which only narrow a value the
//! types already hold (`protocol/generate.rs`).
//!
//! **Lenient for what a module reads, strict for what it sends.** kn-protocol's schemas say
//! `additionalProperties: false`, since they bind the platform's output. A module ignores members
//! it does not know (`module/openapi.yaml`), so every type that an inbound call body (lifecycle
//! notice, action, job, delivery, port call) or a platform API resource the module reads in an
//! answer document (`module-tasks`, `module-task-heartbeats`, `module-credential-reads`,
//! `module-events`, `port-calls`) reaches is generated without `deny_unknown_fields`: a platform
//! release that adds a member never breaks a deployed module. What the module sends keeps
//! `deny_unknown_fields`: the manifest, its answers to calls and its request documents
//! (`$defs/create`, `$defs/update`). A type both reach is lenient; the attribute only acts when
//! deserializing, and the module serializes what it sends.

#[rustfmt::skip]
#[allow(missing_docs, unreachable_pub, clippy::all, clippy::unwrap_used, clippy::expect_used)]
pub mod generated;

#[cfg(test)]
mod generate;

/// The manifest, `kn-module.json` (`schemas/module/manifest.v2.schema.json`). Strict.
pub use generated::manifest::Manifest;
/// A package's `module-routes.json` (`schemas/module/module-routes.v1.schema.json`). Strict.
pub use generated::module_routes::ModuleRoutes;
/// `kn-package.json` (`schemas/module/package-document.v1.schema.json`). Strict.
pub use generated::package_document::PackageDocument;

/// `POST {baseUrl}/lifecycle` (`schemas/modules/lifecycle-notice.v1.schema.json`). Lenient.
pub use generated::lifecycle_notice::LifecycleNotice;

/// `POST {baseUrl}/actions/{key}` (`schemas/modules/action-call.v1.schema.json`). Lenient.
pub use generated::action_call::ActionCall;
/// An action's `200` answer (`action-call.v1` `$defs/answer`). Strict.
pub use generated::action_call::Answer as ActionAnswer;

/// A job's `200` answer (`job-call.v1` `$defs/answer`). Strict.
pub use generated::job_call::Answer as JobAnswer;
/// `POST {baseUrl}/jobs/{key}` (`schemas/modules/job-call.v1.schema.json`). Lenient.
pub use generated::job_call::JobCall;

/// `POST {baseUrl}/events/{key}` (`schemas/modules/event-delivery.v1.schema.json`). Lenient.
pub use generated::event_delivery::EventDelivery;

/// A port operation's `200` answer (`port-call.v1` `$defs/answer`). Strict.
pub use generated::port_call::Answer as PortAnswer;
/// `POST {base}/ports/{port}/{op}` (`schemas/modules/port-call.v1.schema.json`). Lenient.
pub use generated::port_call::PortCall;

/// `GET {baseUrl}/health`'s answer (`schemas/modules/health.v1.schema.json`). Strict.
pub use generated::health::Health;

/// `POST /api/module-credential-reads` (`schemas/modules/module-credential-read.v1.schema.json`) Strict.
pub use generated::module_credential_read::Create as ModuleCredentialReadCreate;
/// The `module-credential-reads` resource. Lenient.
pub use generated::module_credential_read::ModuleCredentialRead;
/// `POST /api/module-events` (`schemas/modules/module-event.v1.schema.json`) Strict.
pub use generated::module_event::Create as ModuleEventCreate;
/// The `module-events` resource. Lenient.
pub use generated::module_event::ModuleEvent;
/// The `module-tasks` resource (`schemas/modules/module-task.v1.schema.json`). Lenient.
pub use generated::module_task::ModuleTask;
/// `PATCH /api/module-tasks/{id}`'s document (`module-task.v1` `$defs/update`). Strict.
pub use generated::module_task::Update as ModuleTaskUpdate;
/// `POST /api/module-task-heartbeats` (`schemas/modules/module-task-heartbeat.v1.schema.json`) Strict.
pub use generated::module_task_heartbeat::Create as ModuleTaskHeartbeatCreate;
/// The `module-task-heartbeats` resource. Lenient.
pub use generated::module_task_heartbeat::ModuleTaskHeartbeat;
/// `POST /api/port-calls` (`schemas/modules/port-calls.v1.schema.json` `$defs/create`) Strict.
pub use generated::port_calls::Create as PortCallsCreate;
/// The `port-calls` resource. Lenient.
pub use generated::port_calls::PortCalls;

/// A package's `module-settings.json` (`schemas/modules/module-settings.v1.schema.json`).
pub use generated::module_settings::ModuleSettings;

/// The conformance kit's fixtures, `kn-conformance.json`
/// (`schemas/modules/conformance-fixtures.v1.schema.json`).
pub use generated::conformance_fixtures::ConformanceFixtures;
/// The conformance kit's report (`schemas/modules/conformance-report.v1.schema.json`).
pub use generated::conformance_report::ConformanceReport;

/// The kn-protocol ref the contracts come from: kn-protocol is read in place in kn-dev, so it is the
/// SDK release tag of this crate's version, `sdk-rust/v<version>` (kn-dev spec ops/monorepo D9).
pub fn source() -> &'static str {
    concat!("sdk-rust/v", env!("CARGO_PKG_VERSION"))
}

/// Vendored schemas the SDK checks documents against at run time (C6), byte for byte.
pub mod schemas {
    /// `schemas/module/manifest.v2.schema.json`.
    pub const MANIFEST_V2: &str = include_str!("../../protocol/schemas/module/manifest.v2.schema.json");
    /// `schemas/modules/module-settings.v1.schema.json`.
    pub const MODULE_SETTINGS_V1: &str = include_str!("../../protocol/schemas/modules/module-settings.v1.schema.json");
    /// `schemas/module/package-document.v1.schema.json`.
    pub const PACKAGE_DOCUMENT_V1: &str = include_str!("../../protocol/schemas/module/package-document.v1.schema.json");
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use serde::Serialize;
    use serde::de::DeserializeOwned;
    use serde_json::{Value, json};

    use super::generate;
    use super::generated as g;

    fn read(path: &str) -> Value {
        let text = std::fs::read_to_string(generate::protocol_dir().join(path)).unwrap();
        serde_json::from_str(&text).unwrap()
    }

    /// The `examples` of a schema, or of one of its `$defs`.
    fn examples(schema: &str, def: Option<&str>) -> Vec<Value> {
        let doc = read(schema);
        let at = match def {
            Some(def) => &doc["$defs"][def],
            None => &doc,
        };
        at["examples"].as_array().cloned().unwrap_or_default()
    }

    /// Every `.json` file of a directory below `protocol/`, but `expectations.json`.
    fn example_files(dir: &str) -> Vec<(String, Value)> {
        let mut out: Vec<(String, Value)> = std::fs::read_dir(generate::protocol_dir().join(dir))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.ends_with(".json") && name != "expectations.json")
            .map(|name| {
                let value = read(&format!("{dir}/{name}"));
                (name, value)
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    #[test]
    fn generated_is_fresh() {
        let text = generate::generate(&generate::protocol_dir()).unwrap();
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/protocol/generated.rs");
        if std::env::var_os("KN_UPDATE_PROTOCOL").is_some() {
            std::fs::write(&path, &text).unwrap();
        }
        let current = std::fs::read_to_string(&path).unwrap();
        assert!(
            current == text,
            "src/protocol/generated.rs is stale: run KN_UPDATE_PROTOCOL=1 cargo test -p kn-module --lib \
             protocol::tests::generated_is_fresh"
        );
    }

    /// `value` with a member no schema defines added to the top-level object.
    fn with_unknown(value: &Value) -> Value {
        let mut value = value.clone();
        value
            .as_object_mut()
            .unwrap()
            .insert("zzLaterMember".to_owned(), json!({"added": true}));
        value
    }

    /// `value` with a `null` member added to every object below the top too (a map whose values
    /// are optional takes it as data, a closed object must ignore it).
    fn with_unknown_everywhere(value: &Value) -> Value {
        fn go(value: &mut Value) {
            match value {
                Value::Object(object) => {
                    for member in object.values_mut() {
                        go(member);
                    }
                    object.insert("zzLaterMember".to_owned(), Value::Null);
                }
                Value::Array(items) => items.iter_mut().for_each(go),
                _ => {}
            }
        }
        let mut value = value.clone();
        go(&mut value);
        value
    }

    fn lenient<T: DeserializeOwned>(schema: &str) {
        let all = examples(schema, None);
        assert!(!all.is_empty(), "{schema} has examples");
        for example in all {
            serde_json::from_value::<T>(with_unknown(&example))
                .unwrap_or_else(|e| panic!("{schema}: a top-level unknown member is refused: {e}"));
            serde_json::from_value::<T>(with_unknown_everywhere(&example))
                .unwrap_or_else(|e| panic!("{schema}: a nested unknown member is refused: {e}"));
        }
    }

    #[test]
    fn inbound_bodies_ignore_unknown_members() {
        lenient::<g::lifecycle_notice::LifecycleNotice>("schemas/modules/lifecycle-notice.v1.schema.json");
        lenient::<g::action_call::ActionCall>("schemas/modules/action-call.v1.schema.json");
        lenient::<g::job_call::JobCall>("schemas/modules/job-call.v1.schema.json");
        lenient::<g::event_delivery::EventDelivery>("schemas/modules/event-delivery.v1.schema.json");
        lenient::<g::port_call::PortCall>("schemas/modules/port-call.v1.schema.json");
        // The platform API resources a module reads in an answer document.
        lenient::<super::ModuleTask>("schemas/modules/module-task.v1.schema.json");
        lenient::<super::ModuleTaskHeartbeat>("schemas/modules/module-task-heartbeat.v1.schema.json");
        lenient::<super::ModuleCredentialRead>("schemas/modules/module-credential-read.v1.schema.json");
        lenient::<super::ModuleEvent>("schemas/modules/module-event.v1.schema.json");
        lenient::<super::PortCalls>("schemas/modules/port-calls.v1.schema.json");
    }

    fn strict<T: DeserializeOwned>(what: &str, valid: &Value, unknown: &Value) {
        serde_json::from_value::<T>(valid.clone())
            .unwrap_or_else(|e| panic!("{what}: the valid answer is refused: {e}"));
        assert!(
            serde_json::from_value::<T>(unknown.clone()).is_err(),
            "{what}: an unknown member is accepted"
        );
    }

    #[test]
    fn answers_refuse_unknown_members() {
        for (what, base) in [("action", "output"), ("job", "output"), ("port", "output")] {
            let valid = json!({base: {"n": 1}});
            let extra = json!({base: {"n": 1}, "zzLaterMember": 1});
            match what {
                "action" => strict::<super::ActionAnswer>(what, &valid, &extra),
                "job" => strict::<super::JobAnswer>(what, &valid, &extra),
                _ => strict::<super::PortAnswer>(what, &valid, &extra),
            }
        }
        let error = json!({"error": {"name": "Shop.OutOfStock"}});
        let error_extra = json!({"error": {"name": "Shop.OutOfStock", "zzLaterMember": 1}});
        strict::<super::ActionAnswer>("action error", &error, &error_extra);
        strict::<super::PortAnswer>("port error", &error, &error_extra);
        for example in examples("schemas/modules/port-call.v1.schema.json", Some("answer")) {
            strict::<super::PortAnswer>("port answer example", &example, &with_unknown(&example));
        }
        for (name, manifest) in example_files("schemas/module/examples/valid") {
            strict::<super::Manifest>(&name, &manifest, &with_unknown(&manifest));
            let mut nested = manifest.clone();
            nested["package"]["zzLaterMember"] = json!(1);
            assert!(
                serde_json::from_value::<super::Manifest>(nested).is_err(),
                "{name}: a nested unknown member"
            );
        }
        // Health is the one answer whose schema allows other members ("decide nothing").
        serde_json::from_value::<super::Health>(json!({"status": "ok", "uptime": 3})).unwrap();
        // The request documents a module sends.
        let m = "schemas/modules";
        for example in examples(&format!("{m}/module-task.v1.schema.json"), Some("update")) {
            strict::<super::ModuleTaskUpdate>("module-task update", &example, &with_unknown(&example));
        }
        for example in examples(&format!("{m}/module-task-heartbeat.v1.schema.json"), Some("create")) {
            strict::<super::ModuleTaskHeartbeatCreate>("heartbeat create", &example, &with_unknown(&example));
        }
        for example in examples(&format!("{m}/module-credential-read.v1.schema.json"), Some("create")) {
            strict::<super::ModuleCredentialReadCreate>("credential read create", &example, &with_unknown(&example));
        }
        for example in examples(&format!("{m}/module-event.v1.schema.json"), Some("create")) {
            strict::<super::ModuleEventCreate>("module event create", &example, &with_unknown(&example));
        }
        for example in examples(&format!("{m}/port-calls.v1.schema.json"), Some("create")) {
            strict::<super::PortCallsCreate>("port-calls create", &example, &with_unknown(&example));
        }
        for (name, routes) in example_files("schemas/module/examples/module-routes/valid") {
            strict::<super::ModuleRoutes>(&name, &routes, &with_unknown(&routes));
        }
    }

    /// `original` is a part of `copy`: every member it has is in `copy` with an equal value (a
    /// `null` member may be left out); `copy` may add the schema's defaults.
    fn within(original: &Value, copy: &Value, at: &str) -> Result<(), String> {
        match (original, copy) {
            (Value::Object(a), Value::Object(b)) => {
                for (key, value) in a {
                    match b.get(key) {
                        Some(other) => within(value, other, &format!("{at}/{key}"))?,
                        None if value.is_null() => {}
                        None => return Err(format!("{at}/{key} is lost")),
                    }
                }
                Ok(())
            }
            (Value::Array(a), Value::Array(b)) if a.len() == b.len() => a
                .iter()
                .zip(b)
                .enumerate()
                .try_for_each(|(i, (x, y))| within(x, y, &format!("{at}/{i}"))),
            (Value::Number(a), Value::Number(b)) if a.as_f64() == b.as_f64() => Ok(()),
            (a, b) if a == b => Ok(()),
            (a, b) => Err(format!("{at}: {a} became {b}")),
        }
    }

    fn round_trip<T: DeserializeOwned + Serialize>(what: &str, examples: Vec<Value>) -> usize {
        for example in &examples {
            let typed: T = serde_json::from_value(example.clone()).unwrap_or_else(|e| panic!("{what}: {e}: {example}"));
            let copy = serde_json::to_value(&typed).unwrap();
            within(example, &copy, "").unwrap_or_else(|e| panic!("{what}: {e}"));
            let again: T = serde_json::from_value(copy.clone()).unwrap();
            assert_eq!(
                serde_json::to_value(&again).unwrap(),
                copy,
                "{what}: a second round trip is stable"
            );
        }
        examples.len()
    }

    fn schema<T: DeserializeOwned + Serialize>(path: &str) -> usize {
        round_trip::<T>(path, examples(path, None))
    }

    fn def<T: DeserializeOwned + Serialize>(path: &str, def: &str) -> usize {
        round_trip::<T>(&format!("{path}#/$defs/{def}"), examples(path, Some(def)))
    }

    /// The examples of every schema `module/openapi.yaml` names a body with (the file itself
    /// carries none), the schemas' own `examples` and kn-protocol's valid manifests and route files.
    #[test]
    fn every_openapi_example_round_trips() {
        let m = "schemas/modules";
        let mut n = 0;
        n += schema::<super::Manifest>("schemas/module/manifest.v2.schema.json");
        n += round_trip::<super::Manifest>(
            "examples/valid",
            example_files("schemas/module/examples/valid")
                .into_iter()
                .map(|(_, v)| v)
                .collect(),
        );
        n += schema::<super::ModuleRoutes>("schemas/module/module-routes.v1.schema.json");
        n += round_trip::<super::ModuleRoutes>(
            "module-routes/valid",
            example_files("schemas/module/examples/module-routes/valid")
                .into_iter()
                .map(|(_, v)| v)
                .collect(),
        );
        n += schema::<super::PackageDocument>("schemas/module/package-document.v1.schema.json");
        n += schema::<super::LifecycleNotice>(&format!("{m}/lifecycle-notice.v1.schema.json"));
        n += schema::<super::ActionCall>(&format!("{m}/action-call.v1.schema.json"));
        n += def::<super::ActionAnswer>(&format!("{m}/action-call.v1.schema.json"), "answer");
        n += schema::<super::JobCall>(&format!("{m}/job-call.v1.schema.json"));
        n += def::<super::JobAnswer>(&format!("{m}/job-call.v1.schema.json"), "answer");
        n += schema::<super::EventDelivery>(&format!("{m}/event-delivery.v1.schema.json"));
        n += schema::<super::PortCall>(&format!("{m}/port-call.v1.schema.json"));
        n += def::<super::PortAnswer>(&format!("{m}/port-call.v1.schema.json"), "answer");
        n += schema::<super::Health>(&format!("{m}/health.v1.schema.json"));
        n += schema::<super::ModuleTask>(&format!("{m}/module-task.v1.schema.json"));
        n += def::<super::ModuleTaskUpdate>(&format!("{m}/module-task.v1.schema.json"), "update");
        n += schema::<super::ModuleTaskHeartbeat>(&format!("{m}/module-task-heartbeat.v1.schema.json"));
        n += def::<super::ModuleTaskHeartbeatCreate>(&format!("{m}/module-task-heartbeat.v1.schema.json"), "create");
        n += schema::<super::ModuleCredentialRead>(&format!("{m}/module-credential-read.v1.schema.json"));
        n += def::<super::ModuleCredentialReadCreate>(&format!("{m}/module-credential-read.v1.schema.json"), "create");
        n += schema::<super::ModuleEvent>(&format!("{m}/module-event.v1.schema.json"));
        n += def::<super::ModuleEventCreate>(&format!("{m}/module-event.v1.schema.json"), "create");
        n += schema::<super::PortCalls>(&format!("{m}/port-calls.v1.schema.json"));
        n += def::<super::PortCallsCreate>(&format!("{m}/port-calls.v1.schema.json"), "create");
        n += schema::<super::ModuleSettings>(&format!("{m}/module-settings.v1.schema.json"));
        n += schema::<super::ConformanceReport>(&format!("{m}/conformance-report.v1.schema.json"));
        n += schema::<super::ConformanceFixtures>(&format!("{m}/conformance-fixtures.v1.schema.json"));
        assert!(n >= 30, "only {n} examples round-tripped");
    }
}
