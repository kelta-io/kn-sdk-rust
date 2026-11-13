//! The built stubs (`kn-extension-stub.wasm`, `kn-extension-net.wasm`) in a sandbox: kn-dev spec
//! p4/11 → The conformance stub. Build the guests first (`scripts/build-wasm-guests.sh`).

#![allow(clippy::unwrap_used, clippy::panic, reason = "a test fails by panicking")]

use std::sync::LazyLock;

use kn_js_engine_host::sandbox::{
    self, DeleteVerdict, Host, Level, Operation, Options, Problem, ReadError, Sandbox, SaveVerdict, write_of,
};
use wasmtime::Trap;

static STUB: LazyLock<(Vec<u8>, Sandbox)> = LazyLock::new(|| {
    let wasm = sandbox::artifact("kn-extension-stub.wasm").unwrap();
    let sandbox = Sandbox::new(&wasm).unwrap();
    (wasm, sandbox)
});

fn save_with(name: &str, options: Options) -> (Result<SaveVerdict, wasmtime::Error>, Host) {
    let mut store = STUB.1.store(options).unwrap();
    let stub = STUB.1.write(&mut store).unwrap();
    let write = write_of(
        Operation::Update,
        &format!(r#"{{"id":"r1","name":"{name}","code":"things"}}"#),
    );
    let verdict = stub.kn_extension_hooks().call_before_save(&mut store, &write);
    (verdict, store.into_data())
}

fn save(name: &str) -> SaveVerdict {
    save_with(name, Options::default()).0.unwrap()
}

fn trap(name: &str) -> (Trap, Host) {
    let (verdict, host) = save_with(name, Options::default());
    (*verdict.unwrap_err().downcast_ref::<Trap>().unwrap(), host)
}

fn delete(name: &str) -> DeleteVerdict {
    let mut store = STUB.1.store(Options::default()).unwrap();
    let stub = STUB.1.write(&mut store).unwrap();
    let write = write_of(Operation::Delete, &format!(r#"{{"id":"r1","name":"{name}"}}"#));
    stub.kn_extension_hooks()
        .call_before_delete(&mut store, &write)
        .unwrap()
}

fn validate(code: &str) -> Vec<Problem> {
    let mut store = STUB.1.store(Options::default()).unwrap();
    let stub = STUB.1.write(&mut store).unwrap();
    let write = write_of(Operation::Create, &format!(r#"{{"name":"allow","code":"{code}"}}"#));
    stub.kn_extension_validators()
        .call_validate(&mut store, &write)
        .unwrap()
}

fn is(found: &Problem, field: Option<&str>, code: Option<&str>, message: &str) -> bool {
    found.field.as_deref() == field && found.code.as_deref() == code && found.message == message
}

#[test]
fn the_stub_gives_every_verdict() {
    assert!(matches!(save("allow"), SaveVerdict::Allow));
    assert!(matches!(save("anything else"), SaveVerdict::Allow));
    assert!(matches!(save("keep"), SaveVerdict::Allow));
    match save("change") {
        SaveVerdict::Change(fields) => assert_eq!(fields, r#"{"note":"set by the stub"}"#),
        other => panic!("{other:?}"),
    }
    match save("reject") {
        SaveVerdict::Reject(found) => {
            assert_eq!(found.len(), 1);
            assert!(is(
                &found[0],
                Some("name"),
                Some("STUB_REJECTED"),
                "The stub rejects this record"
            ));
        }
        other => panic!("{other:?}"),
    }
    match save("conflict") {
        SaveVerdict::Conflict(found) => assert!(is(&found, None, Some("STUB_CONFLICT"), "The stub has a conflict")),
        other => panic!("{other:?}"),
    }
    match save("bad-verdict") {
        SaveVerdict::Reject(found) => assert_eq!(found[0].field.as_deref(), Some("no_such_field")),
        other => panic!("{other:?}"),
    }

    match delete("keep") {
        DeleteVerdict::Reject(found) => assert!(is(&found[0], None, Some("STUB_KEPT"), "The stub keeps this record")),
        other => panic!("{other:?}"),
    }
    assert!(matches!(delete("conflict"), DeleteVerdict::Conflict(_)));
    assert!(matches!(delete("allow"), DeleteVerdict::Allow));
    assert!(matches!(delete("reject"), DeleteVerdict::Allow));

    let problems = validate("bad");
    assert_eq!(problems.len(), 1);
    assert!(is(&problems[0], Some("code"), Some("STUB_BAD_CODE"), "The code is bad"));
    assert!(validate("good").is_empty());
}

#[test]
fn the_stub_uses_every_host_function() {
    // `read`: a `find` on the collection the record's `code` names.
    let said = |verdict: SaveVerdict| match verdict {
        SaveVerdict::Reject(mut found) => found.remove(0).message,
        other => panic!("{other:?}"),
    };
    let (verdict, host) = save_with("read", Options::default());
    assert_eq!(host.reads, ["find things  10"]);
    assert_eq!(said(verdict.unwrap()), "not-declared");
    for (answer, message) in [
        (Ok(vec![r#"{"id":"r1"}"#.to_owned(); 3]), "found 3"),
        (Err(ReadError::Forbidden), "forbidden"),
        (Err(ReadError::LimitExceeded), "limit-exceeded"),
        (Err(ReadError::Unavailable), "unavailable"),
    ] {
        let mut options = Options::default();
        options.collections.insert("things".to_owned(), answer);
        assert_eq!(said(save_with("read", options).0.unwrap()), message);
    }

    // `clock`: the wall clock, in the form of `write.now`.
    match save("clock") {
        SaveVerdict::Change(fields) => assert_eq!(fields, r#"{"note":"2026-11-12T09:30:00.123456Z"}"#),
        other => panic!("{other:?}"),
    }
    let leap = Options {
        // 2028-02-29T23:59:59.000001Z
        now: std::time::Duration::new(1_835_481_599, 1_000),
        ..Options::default()
    };
    match save_with("clock", leap).0.unwrap() {
        SaveVerdict::Change(fields) => assert_eq!(fields, r#"{"note":"2028-02-29T23:59:59.000001Z"}"#),
        other => panic!("{other:?}"),
    }

    // `log`: one line at each level.
    let (verdict, host) = save_with("log", Options::default());
    assert!(matches!(verdict.unwrap(), SaveVerdict::Allow));
    let lines: Vec<(Level, &str)> = host.logs.iter().map(|(level, line)| (*level, line.as_str())).collect();
    assert_eq!(
        lines,
        [
            (Level::Debug, "stub debug"),
            (Level::Info, "stub info"),
            (Level::Warn, "stub warn"),
            (Level::Error, "stub error"),
        ]
    );
}

#[test]
fn the_stub_fails_every_way() {
    assert_eq!(trap("loop").0, Trap::OutOfFuel);
    assert_eq!(trap("deep").0, Trap::StackOverflow);
    // A panic aborts: an `unreachable` trap.
    assert_eq!(trap("trap").0, Trap::UnreachableCodeReached);
    assert_eq!(
        *delete_trap("trap").downcast_ref::<Trap>().unwrap(),
        Trap::UnreachableCodeReached
    );
    // `bomb`: the cap refuses a growth, the allocation fails and the guest aborts.
    let (kind, host) = trap("bomb");
    assert_eq!(kind, Trap::UnreachableCodeReached);
    assert!(host.memory_denied);
}

fn delete_trap(name: &str) -> wasmtime::Error {
    let mut store = STUB.1.store(Options::default()).unwrap();
    let stub = STUB.1.write(&mut store).unwrap();
    let write = write_of(Operation::Delete, &format!(r#"{{"id":"r1","name":"{name}"}}"#));
    stub.kn_extension_hooks()
        .call_before_delete(&mut store, &write)
        .unwrap_err()
}

#[test]
fn the_stub_passes_the_platforms_check() {
    let imports = sandbox::imports(&STUB.0).unwrap();
    for import in &imports {
        assert!(sandbox::allowed(import), "{import} is not allowed");
    }
    assert!(imports.contains(&"kn:extension/log@1.0.0".to_owned()));
    assert!(imports.contains(&"kn:extension/records@1.0.0".to_owned()));
    let shape = sandbox::shape(&STUB.0).unwrap();
    assert_eq!(shape.memories, 1);
    assert!(shape.tables <= 8 && shape.core_instances <= 32, "{shape:?}");
    assert!(STUB.0.len() < 1 << 20, "the stub is well under 1 MB");
}

/// `kn-extension-net.wasm` is the stub the platform refuses: its `wasi:sockets` imports are its
/// only fault.
#[test]
fn the_net_stub_imports_sockets_and_nothing_else_unallowed() {
    let wasm = sandbox::artifact("kn-extension-net.wasm").unwrap();
    let imports = sandbox::imports(&wasm).unwrap();
    let refused: Vec<&String> = imports.iter().filter(|import| !sandbox::allowed(import)).collect();
    assert!(!refused.is_empty());
    assert!(
        refused.iter().all(|import| import.starts_with("wasi:sockets/")),
        "{refused:?}"
    );
    assert!(refused.iter().any(|import| import.starts_with("wasi:sockets/tcp@")));
    // It is a whole component of the world: it instantiates and answers where sockets exist.
    let sandbox = Sandbox::new(&wasm).unwrap();
    let mut store = sandbox.store(Options::default()).unwrap();
    let net = sandbox.write(&mut store).unwrap();
    let write = write_of(Operation::Create, r#"{"name":"x"}"#);
    assert!(
        net.kn_extension_validators()
            .call_validate(&mut store, &write)
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        net.kn_extension_hooks().call_before_delete(&mut store, &write).unwrap(),
        DeleteVerdict::Allow
    ));
}
