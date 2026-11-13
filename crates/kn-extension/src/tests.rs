use serde_json::json;

use crate::bindings::exports::kn::extension::hooks::Guest as Hooks;
use crate::bindings::exports::kn::extension::validators::Guest as Validators;
use crate::bindings::kn::extension::types as wit;
use crate::{DeleteVerdict, Exported, Extension, Operation, Problem, ReadError, SaveVerdict, Write};

fn write(operation: Operation, record: &str) -> wit::Write {
    let record = Some(record.to_owned());
    wit::Write {
        capability: "check".to_owned(),
        tenant_id: "0198a1b2-0000-7000-8000-000000000001".to_owned(),
        collection: "orders".to_owned(),
        operation,
        record_id: (operation != Operation::Create).then(|| "0198a1b2-0000-7000-8000-000000000002".to_owned()),
        before: if operation == Operation::Create {
            None
        } else {
            record.clone()
        },
        after: if operation == Operation::Delete { None } else { record },
        changed: vec!["name".to_owned()],
        caller: wit::Caller {
            kind: wit::CallerKind::User,
            user_id: Some("0198a1b2-0000-7000-8000-000000000003".to_owned()),
        },
        change_source: "API".to_owned(),
        locale: "en".to_owned(),
        now: "2026-11-12T09:30:00.123456Z".to_owned(),
        settings: r#"{"limit":3}"#.to_owned(),
    }
}

struct Nothing;

impl Extension for Nothing {}

/// An extension that writes no method exports the whole world: `allow`, and no problems.
#[test]
fn defaults_allow() {
    let record = r#"{"id":"r1","name":"reject"}"#;
    assert!(matches!(
        <Exported<Nothing> as Hooks>::before_save(write(Operation::Create, record)),
        wit::SaveVerdict::Allow
    ));
    assert!(matches!(
        <Exported<Nothing> as Hooks>::before_save(write(Operation::Update, record)),
        wit::SaveVerdict::Allow
    ));
    assert!(matches!(
        <Exported<Nothing> as Hooks>::before_delete(write(Operation::Delete, record)),
        wit::DeleteVerdict::Allow
    ));
    assert!(<Exported<Nothing> as Validators>::validate(write(Operation::Create, record)).is_empty());
}

struct Every;

impl Extension for Every {
    fn before_save(write: &Write) -> SaveVerdict {
        match write.after_field("name").and_then(|name| name.as_str()) {
            Some("change") => SaveVerdict::set("note", write.settings["limit"].clone()),
            Some("reject") => SaveVerdict::reject(Problem::new("no").at("name").code("NO")),
            Some("conflict") => SaveVerdict::Conflict(Problem::new("taken")),
            _ => SaveVerdict::Allow,
        }
    }

    fn before_delete(write: &Write) -> DeleteVerdict {
        if write.record().and_then(|record| record["name"].as_str()) == Some("keep") {
            DeleteVerdict::reject(Problem::new("kept"))
        } else {
            DeleteVerdict::Conflict(Problem::new("busy"))
        }
    }

    fn validate(write: &Write) -> Vec<Problem> {
        if write.changes("name") && !write.changes("code") {
            vec![Problem::new("bad").at("code")]
        } else {
            Vec::new()
        }
    }
}

#[test]
fn the_typed_api_maps_to_the_world() {
    let save = |name: &str| {
        <Exported<Every> as Hooks>::before_save(write(
            Operation::Update,
            &json!({"id": "r1", "name": name}).to_string(),
        ))
    };
    assert!(matches!(save("allow"), wit::SaveVerdict::Allow));
    match save("change") {
        wit::SaveVerdict::Change(fields) => assert_eq!(fields, r#"{"note":3}"#),
        other => panic!("{other:?}"),
    }
    match save("reject") {
        wit::SaveVerdict::Reject(problems) => {
            assert_eq!(problems.len(), 1);
            assert_eq!(problems[0].field.as_deref(), Some("name"));
            assert_eq!(problems[0].code.as_deref(), Some("NO"));
            assert_eq!(problems[0].message, "no");
        }
        other => panic!("{other:?}"),
    }
    match save("conflict") {
        wit::SaveVerdict::Conflict(problem) => {
            assert_eq!(
                (problem.field, problem.code, problem.message.as_str()),
                (None, None, "taken")
            );
        }
        other => panic!("{other:?}"),
    }
    // On delete the record is `before`.
    match <Exported<Every> as Hooks>::before_delete(write(Operation::Delete, r#"{"id":"r1","name":"keep"}"#)) {
        wit::DeleteVerdict::Reject(problems) => assert_eq!(problems[0].message, "kept"),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        <Exported<Every> as Hooks>::before_delete(write(Operation::Delete, r#"{"id":"r1","name":"x"}"#)),
        wit::DeleteVerdict::Conflict(_)
    ));
    let problems = <Exported<Every> as Validators>::validate(write(Operation::Create, r#"{"id":"r1"}"#));
    assert_eq!(problems[0].field.as_deref(), Some("code"));
}

#[test]
fn a_write_parses_its_json() {
    let write = Write::from(write(Operation::Update, r#"{"id":"r1","total":12.5}"#));
    assert_eq!(write.after_field("total"), Some(&json!(12.5)));
    assert_eq!(write.before_field("id"), Some(&json!("r1")));
    assert_eq!(write.settings, json!({"limit": 3}));
    assert!(write.changes("name"));
    assert!(!write.changes("total"));
    // Text that is no JSON reads as null and never traps the guest.
    let mut raw = self::write(Operation::Create, "{");
    raw.settings = "nope".to_owned();
    let write = Write::from(raw);
    assert_eq!(write.after, Some(serde_json::Value::Null));
    assert_eq!(write.settings, serde_json::Value::Null);
}

#[test]
fn read_errors_keep_their_wit_names() {
    let names: Vec<&str> = [
        ReadError::NotDeclared,
        ReadError::Forbidden,
        ReadError::LimitExceeded,
        ReadError::InvalidFilter("no field 'x'".to_owned()),
        ReadError::Unavailable,
    ]
    .iter()
    .map(ReadError::name)
    .collect();
    assert_eq!(
        names,
        [
            "not-declared",
            "forbidden",
            "limit-exceeded",
            "invalid-filter",
            "unavailable"
        ]
    );
    assert_eq!(
        ReadError::InvalidFilter("no field 'x'".to_owned()).to_string(),
        "invalid-filter: no field 'x'"
    );
}
