//! The built engine (`kn-js-engine.wasm`) in a sandbox: kn-dev spec p4/11 → JavaScript, and the
//! binding of kn-protocol `wit/README.md`. Build the guests first
//! (`scripts/build-wasm-guests.sh`).

#![allow(clippy::unwrap_used, clippy::panic, reason = "a test fails by panicking")]

use std::sync::LazyLock;

use kn_js_engine_host::sandbox::engine::exports::kn::extension::javascript::{Compiled, JsError};
use kn_js_engine_host::sandbox::{
    self, DeleteVerdict, Host, Level, Operation, Options, Problem, ReadError, Sandbox, SaveVerdict, Write, write_of,
};
use wasmtime::Trap;

static ENGINE: LazyLock<(Vec<u8>, Sandbox)> = LazyLock::new(|| {
    let wasm = sandbox::artifact("kn-js-engine.wasm").unwrap();
    let sandbox = Sandbox::new(&wasm).unwrap();
    (wasm, sandbox)
});

const STUB: &str = include_str!("fixtures/stub.js");

/// What one call gave: the engine's answer, or the trap that ended it, and the host's state.
struct Outcome<T> {
    answer: Result<Result<T, JsError>, wasmtime::Error>,
    host: Host,
}

impl<T: std::fmt::Debug> Outcome<T> {
    fn ok(self) -> T {
        self.answer.unwrap().unwrap()
    }

    fn error(self) -> JsError {
        self.answer.unwrap().unwrap_err()
    }

    fn trap(self) -> Trap {
        *self.answer.unwrap_err().downcast_ref::<Trap>().unwrap()
    }
}

fn compile_with(source: &str, options: Options) -> Outcome<Compiled> {
    let mut store = ENGINE.1.store(options).unwrap();
    let engine = ENGINE.1.engine(&mut store).unwrap();
    let answer = engine.kn_extension_javascript().call_compile(&mut store, source);
    Outcome {
        answer,
        host: store.into_data(),
    }
}

fn compile(source: &str) -> Compiled {
    compile_with(source, Options::default()).ok()
}

fn syntax(source: &str) -> String {
    match compile_with(source, Options::default()).error() {
        JsError::Syntax(text) => text,
        other => panic!("{other:?}"),
    }
}

fn save_with(source: &str, write: &Write, options: Options) -> Outcome<SaveVerdict> {
    let code = compile(source).bytecode;
    let mut store = ENGINE.1.store(options).unwrap();
    let engine = ENGINE.1.engine(&mut store).unwrap();
    let answer = engine
        .kn_extension_javascript()
        .call_before_save(&mut store, &code, write);
    Outcome {
        answer,
        host: store.into_data(),
    }
}

fn save(source: &str, write: &Write) -> Outcome<SaveVerdict> {
    save_with(source, write, Options::default())
}

fn delete(source: &str, write: &Write) -> Outcome<DeleteVerdict> {
    let code = compile(source).bytecode;
    let mut store = ENGINE.1.store(Options::default()).unwrap();
    let engine = ENGINE.1.engine(&mut store).unwrap();
    let answer = engine
        .kn_extension_javascript()
        .call_before_delete(&mut store, &code, write);
    Outcome {
        answer,
        host: store.into_data(),
    }
}

fn validate(source: &str, write: &Write) -> Outcome<Vec<Problem>> {
    let code = compile(source).bytecode;
    let mut store = ENGINE.1.store(Options::default()).unwrap();
    let engine = ENGINE.1.engine(&mut store).unwrap();
    let answer = engine.kn_extension_javascript().call_validate(&mut store, &code, write);
    Outcome {
        answer,
        host: store.into_data(),
    }
}

fn named(name: &str) -> Write {
    write_of(
        Operation::Update,
        &format!(r#"{{"id":"r1","name":"{name}","code":"things"}}"#),
    )
}

/// The message of a verdict that rejects with one problem: how a test bundle reports a value.
fn said(outcome: Outcome<SaveVerdict>) -> String {
    match outcome.ok() {
        SaveVerdict::Reject(mut problems) if problems.len() == 1 => problems.remove(0).message,
        other => panic!("{other:?}"),
    }
}

/// A bundle whose `beforeSave` reports `expression` as a rejection's message.
fn says(expression: &str) -> String {
    format!("export function beforeSave(write) {{ return {{ reject: [{{ message: String({expression}) }}] }}; }}")
}

fn problem(field: Option<&str>, code: Option<&str>, message: &str) -> Problem {
    Problem {
        field: field.map(str::to_owned),
        code: code.map(str::to_owned),
        message: message.to_owned(),
    }
}

fn same(left: &[Problem], right: &[Problem]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .all(|(l, r)| l.field == r.field && l.code == r.code && l.message == r.message)
}

#[test]
fn compile_refuses_an_import() {
    for source in [
        "import { helper } from \"./helper.js\";\nexport function beforeSave() {}",
        "import \"side-effect\";\nexport function validate() { return []; }",
        "import * as all from \"kn:bundle\";\nexport function beforeSave() {}",
        "export * from \"other\";",
        "export { beforeSave } from \"kn:empty\";",
    ] {
        let text = syntax(source);
        assert!(
            text.starts_with("TypeError: a bundle is one module and cannot import '"),
            "{text}"
        );
    }
    // kn-protocol's check vector.
    let text =
        syntax("import { helper } from \"./helper.js\";\n\nexport function beforeSave() {\n  return helper();\n}\n");
    assert_eq!(
        text,
        "TypeError: a bundle is one module and cannot import './helper.js'"
    );
}

#[test]
fn compile_refuses_what_is_no_module() {
    // A syntax error says where.
    let text = syntax("export function beforeSave() {\n  return {;\n}\n");
    assert!(text.starts_with("SyntaxError: "), "{text}");
    assert_eq!(text, "SyntaxError: invalid property name (at bundle.js:2:11)");
    // Script-only syntax: a module is strict code.
    assert!(syntax("with (Math) { var x = PI; }").starts_with("SyntaxError: "));
    assert!(syntax("return 1;").starts_with("SyntaxError: "));
    assert!(syntax("export function beforeSave() {} export function beforeSave() {}").starts_with("SyntaxError: "));
}

#[test]
fn compile_lists_the_exports_and_runs_nothing() {
    assert_eq!(compile(STUB).exports, ["beforeSave", "beforeDelete", "validate"]);
    assert_eq!(compile("export const validate = () => [];").exports, ["validate"]);
    assert_eq!(
        compile("function d() {}\nexport { d as beforeDelete };\nexport default 1;\nexport const other = 2;").exports,
        ["beforeDelete"]
    );
    // No export: the platform refuses it (`WASM_WORLD_MISMATCH`), not the engine.
    assert!(compile("module.exports = { beforeSave() {} };").exports.is_empty());
    assert!(compile("").exports.is_empty());
    // Compiling runs none of the bundle: no log line, no read, no throw.
    let outcome = compile_with(
        "kn.log('error', 'ran'); console.log('ran'); kn.records.get('things', 'r1');\n\
         export function beforeSave() {}\nthrow new Error('ran');",
        Options::default(),
    );
    assert!(outcome.host.logs.is_empty());
    assert!(outcome.host.reads.is_empty());
    assert_eq!(outcome.ok().exports, ["beforeSave"]);
    // The probe's own module names are no way in for a bundle.
    assert!(syntax("import { missing } from \"kn:empty\";").contains("cannot import 'kn:empty'"));
}

#[test]
fn compile_is_deterministic() {
    let first = compile(STUB);
    let second = compile(STUB);
    assert_eq!(first.bytecode, second.bytecode);
    assert!(!first.bytecode.is_empty());
}

#[test]
fn the_binding_maps_every_verdict() {
    let bundle = r#"
        const problem = { field: "name", code: "NO", message: "no" };
        const verdicts = {
            "nothing": undefined,
            "allow": { allow: true },
            "change": { change: { note: "n", total: 1.5, tags: ["a"], gone: null } },
            "reject": { reject: [problem, { message: "second" }] },
            "reject-none": { reject: [] },
            "conflict": { conflict: { message: "taken", field: null, code: undefined } },
            "null": null,
            "number": 1,
            "string": "allow",
            "array": [problem],
            "empty": {},
            "allow-false": { allow: false },
            "two": { allow: true, reject: [problem] },
            "change-array": { change: [1] },
            "change-string": { change: "note" },
            "reject-one": { reject: problem },
            "no-message": { reject: [{ field: "name" }] },
            "message-number": { reject: [{ message: 1 }] },
            "field-number": { conflict: { field: 1, message: "m" } },
            "problem-string": { reject: ["no"] },
            "many": { reject: new Array(101).fill(problem) },
            "hundred": { reject: new Array(100).fill(problem) },
        };
        const pick = (write) => verdicts[(write.after ?? write.before).name];
        export function beforeSave(write) {
            if (write.after.name === "throw") throw new RangeError("out of range");
            if (write.after.name === "throw-string") throw "plain";
            if (write.after.name === "throw-object") throw { code: 1 };
            if (write.after.name === "getter") return { get reject() { throw new TypeError("from a getter"); } };
            return pick(write);
        }
        export const beforeDelete = (write) => pick(write);
        export function validate(write) {
            const name = write.after.name;
            if (name === "problems") return [problem, { message: "second" }];
            if (name === "none") return [];
            if (name === "throw") throw new Error("no validation");
            return pick(write);
        }
    "#;
    let problems = [problem(Some("name"), Some("NO"), "no"), problem(None, None, "second")];
    let invalid = |outcome: JsError, why: &str| match outcome {
        JsError::InvalidResult(text) => assert_eq!(text, why),
        other => panic!("{other:?}"),
    };

    // beforeSave.
    assert!(matches!(save(bundle, &named("nothing")).ok(), SaveVerdict::Allow));
    assert!(matches!(save(bundle, &named("allow")).ok(), SaveVerdict::Allow));
    match save(bundle, &named("change")).ok() {
        SaveVerdict::Change(fields) => assert_eq!(fields, r#"{"note":"n","total":1.5,"tags":["a"],"gone":null}"#),
        other => panic!("{other:?}"),
    }
    match save(bundle, &named("reject")).ok() {
        SaveVerdict::Reject(found) => assert!(same(&found, &problems), "{found:?}"),
        other => panic!("{other:?}"),
    }
    match save(bundle, &named("reject-none")).ok() {
        SaveVerdict::Reject(found) => assert!(found.is_empty()),
        other => panic!("{other:?}"),
    }
    match save(bundle, &named("conflict")).ok() {
        SaveVerdict::Conflict(found) => assert!(same(&[found], &[problem(None, None, "taken")])),
        other => panic!("{other:?}"),
    }
    match save(bundle, &named("hundred")).ok() {
        SaveVerdict::Reject(found) => assert_eq!(found.len(), 100),
        other => panic!("{other:?}"),
    }
    for (name, why) in [
        ("null", "'beforeSave': returned null, not a verdict"),
        ("number", "'beforeSave': returned a number, not a verdict"),
        ("string", "'beforeSave': returned a string, not a verdict"),
        ("array", "'beforeSave': returned an array, not a verdict"),
        (
            "empty",
            "'beforeSave': returned an object with none of 'allow', 'change', 'reject' and 'conflict'",
        ),
        ("allow-false", "'beforeSave': 'allow' is true"),
        (
            "two",
            "'beforeSave': a verdict is one of 'allow', 'change', 'reject' and 'conflict'",
        ),
        (
            "change-array",
            "'beforeSave': 'change' is an array, not an object of field to value",
        ),
        (
            "change-string",
            "'beforeSave': 'change' is a string, not an object of field to value",
        ),
        (
            "reject-one",
            "'beforeSave': an object where an array of problems belongs",
        ),
        ("no-message", "'beforeSave': a problem has a 'message'"),
        ("message-number", "'beforeSave': a problem's 'message' is a string"),
        ("field-number", "'beforeSave': a problem's 'field' is a string"),
        ("problem-string", "'beforeSave': a string where a problem belongs"),
        ("many", "'beforeSave': more than 100 problems"),
    ] {
        invalid(save(bundle, &named(name)).error(), why);
    }
    // A thrown value is an exception: an error's name and message, any other value as a string.
    for (name, text) in [
        ("throw", "RangeError: out of range"),
        ("throw-string", "plain"),
        ("throw-object", "[object Object]"),
        ("getter", "TypeError: from a getter"),
    ] {
        match save(bundle, &named(name)).error() {
            JsError::Exception(found) => assert_eq!(found, text),
            other => panic!("{other:?}"),
        }
    }

    // beforeDelete: the same, without `change`.
    let deleted = |name: &str| write_of(Operation::Delete, &format!(r#"{{"id":"r1","name":"{name}"}}"#));
    assert!(matches!(delete(bundle, &deleted("nothing")).ok(), DeleteVerdict::Allow));
    assert!(matches!(delete(bundle, &deleted("allow")).ok(), DeleteVerdict::Allow));
    match delete(bundle, &deleted("reject")).ok() {
        DeleteVerdict::Reject(found) => assert!(same(&found, &problems)),
        other => panic!("{other:?}"),
    }
    match delete(bundle, &deleted("conflict")).ok() {
        DeleteVerdict::Conflict(found) => assert_eq!(found.message, "taken"),
        other => panic!("{other:?}"),
    }
    invalid(
        delete(bundle, &deleted("change")).error(),
        "'beforeDelete': a delete has nothing to change",
    );
    invalid(
        delete(bundle, &deleted("number")).error(),
        "'beforeDelete': returned a number, not a verdict",
    );

    // validate: an array of problems, and nothing else.
    assert!(same(&validate(bundle, &named("problems")).ok(), &problems));
    assert!(validate(bundle, &named("none")).ok().is_empty());
    invalid(
        validate(bundle, &named("nothing")).error(),
        "'validate': undefined where an array of problems belongs",
    );
    invalid(
        validate(bundle, &named("allow")).error(),
        "'validate': an object where an array of problems belongs",
    );
    invalid(
        validate(bundle, &named("problem-string")).error(),
        "'validate': an object where an array of problems belongs",
    );
    match validate(bundle, &named("throw")).error() {
        JsError::Exception(found) => assert_eq!(found, "Error: no validation"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn missing_exports_allow() {
    let nothing = "export const unrelated = 1;";
    assert!(matches!(save(nothing, &named("reject")).ok(), SaveVerdict::Allow));
    assert!(matches!(delete(nothing, &named("keep")).ok(), DeleteVerdict::Allow));
    assert!(validate(nothing, &named("x")).ok().is_empty());
    // An export declared and left undefined is missing too; any other value is no function.
    assert!(matches!(
        save("export let beforeSave;", &named("x")).ok(),
        SaveVerdict::Allow
    ));
    match save("export const beforeSave = 1;", &named("x")).error() {
        JsError::InvalidResult(text) => assert_eq!(text, "the export 'beforeSave' is not a function"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_argument_is_the_write_in_camel_case() {
    let echo = "export function beforeSave(write) { return { reject: [{ message: JSON.stringify(write) }] }; }";
    let mut write = write_of(Operation::Update, r#"{"id":"r1","name":"n","total":12.5}"#);
    write.before = Some(r#"{"id":"r1","name":"old"}"#.to_owned());
    let seen: serde_json::Value = serde_json::from_str(&said(save(echo, &write))).unwrap();
    assert_eq!(
        seen,
        serde_json::json!({
            "capability": "check",
            "tenantId": "0198a1b2-0000-7000-8000-000000000001",
            "collection": "orders",
            "dryRun": false,
            "operation": "update",
            "recordId": "0198a1b2-0000-7000-8000-000000000002",
            "before": {"id": "r1", "name": "old"},
            "after": {"id": "r1", "name": "n", "total": 12.5},
            "changed": ["name"],
            "caller": {"kind": "platform-admin", "userId": "0198a1b2-0000-7000-8000-000000000003"},
            "changeSource": "API",
            "locale": "en",
            "now": "2026-11-12T09:30:00.123456Z",
            "settings": {"limit": 3},
        })
    );
    // An absent option is `undefined`: the key is not there.
    let mut create = write_of(Operation::Create, r#"{"name":"n"}"#);
    create.caller.user_id = None;
    let keys = "export function beforeSave(write) { return { reject: [{ message: \
                [Object.keys(write).join(), Object.keys(write.caller).join(), typeof write.before, typeof write.recordId].join(' ') }] }; }";
    assert_eq!(
        said(save(keys, &create)),
        "capability,tenantId,collection,dryRun,operation,after,changed,caller,changeSource,locale,now,settings kind undefined undefined"
    );
}

#[test]
fn a_function_may_be_async() {
    let bundle = r#"
        export async function beforeSave(write) {
            const name = await Promise.resolve(write.after.name);
            if (name === "throw") throw new Error("later");
            if (name === "never") await new Promise(() => {});
            return { reject: [{ message: `async ${name}` }] };
        }
        export const validate = async () => [{ message: "async problem" }];
    "#;
    assert_eq!(said(save(bundle, &named("x"))), "async x");
    match save(bundle, &named("throw")).error() {
        JsError::Exception(text) => assert_eq!(text, "Error: later"),
        other => panic!("{other:?}"),
    }
    match save(bundle, &named("never")).error() {
        JsError::InvalidResult(text) => assert_eq!(text, "'beforeSave' returned a promise that never settles"),
        other => panic!("{other:?}"),
    }
    assert_eq!(validate(bundle, &named("x")).ok()[0].message, "async problem");
    // A module may await at its top level; one that never settles does not load.
    assert_eq!(
        said(save(
            &format!("const v = await Promise.resolve(7);\n{}", says("v")),
            &named("x")
        )),
        "7"
    );
    match save(
        "await new Promise(() => {});\nexport function beforeSave() {}",
        &named("x"),
    )
    .error()
    {
        JsError::Exception(text) => assert!(text.contains("never settles"), "{text}"),
        other => panic!("{other:?}"),
    }
    // A throw while the module loads is an exception of every call.
    match save(
        "throw new Error('at load');\nexport function beforeSave() {}",
        &named("x"),
    )
    .error()
    {
        JsError::Exception(text) => assert_eq!(text, "Error: at load"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn globals_are_absent() {
    let absent = [
        "fetch",
        "XMLHttpRequest",
        "WebSocket",
        "require",
        "process",
        "Javy",
        "WebAssembly",
        "setTimeout",
        "setInterval",
        "performance",
        "Intl",
        "module",
        "std",
        "os",
    ];
    let list = absent.map(|name| format!("typeof {name}")).join(", ");
    assert_eq!(
        said(save(&says(&format!("[{list}].join()")), &named("x"))),
        ["undefined"; 14].join(",")
    );
    // What a bundle does find, beyond ECMAScript's own globals.
    let found = said(save(
        &says(
            "[typeof kn.log, typeof kn.records.get, typeof kn.records.find, typeof console.log, typeof console.info, typeof console.debug, typeof console.warn, typeof console.error, typeof Date.now, typeof JSON.parse, typeof Promise, typeof Map, typeof Proxy, typeof RegExp, typeof eval].join()",
        ),
        &named("x"),
    ));
    assert_eq!(found, ["function"; 15].join(","));
    // The whole list, so a new global is a seen change.
    let globals = said(save(
        &says("Object.getOwnPropertyNames(globalThis).sort().join(' ')"),
        &named("x"),
    ));
    assert_eq!(
        globals,
        "AggregateError Array ArrayBuffer AsyncDisposableStack BigInt BigInt64Array BigUint64Array Boolean \
         DataView Date DisposableStack Error EvalError Float16Array Float32Array Float64Array Function Infinity Int16Array \
         Int32Array Int8Array InternalError Iterator JSON Map Math NaN Number Object Promise Proxy RangeError ReferenceError Reflect \
         RegExp Set SharedArrayBuffer String SuppressedError Symbol SyntaxError TypeError URIError Uint16Array Uint32Array \
         Uint8Array Uint8ClampedArray WeakMap WeakSet console decodeURI decodeURIComponent encodeURI encodeURIComponent \
         escape eval globalThis isFinite isNaN kn parseFloat parseInt queueMicrotask undefined unescape"
    );
}

#[test]
fn dynamic_import_rejects() {
    let bundle = r#"
        export async function beforeSave(write) {
            try {
                await import(write.after.code);
                return { allow: true };
            } catch (error) {
                return { reject: [{ message: `${error.name}: ${error.message}` }] };
            }
        }
    "#;
    for specifier in ["things", "kn:bundle", "kn:empty", "bundle.js", "./x.js"] {
        let write = write_of(Operation::Create, &format!(r#"{{"name":"x","code":"{specifier}"}}"#));
        assert_eq!(
            said(save(bundle, &write)),
            format!("TypeError: a bundle is one module and cannot import '{specifier}'")
        );
    }
}

#[test]
fn the_clock_is_the_hosts_wall_clock() {
    let bundle = says(
        "[Date.now(), new Date().toISOString(), new Date().getTimezoneOffset(), new Date(0).toString()].join(' ')",
    );
    assert_eq!(
        said(save(&bundle, &named("x"))),
        "1794475800123 2026-11-12T09:30:00.123Z 0 Thu Jan 01 1970 00:00:00 GMT+0000"
    );
    let later = Options {
        now: std::time::Duration::from_millis(1_800_000_000_000),
        ..Options::default()
    };
    assert_eq!(
        said(save_with(&says("Date.now()"), &named("x"), later)),
        "1800000000000"
    );
}

#[test]
fn math_random_differs_per_call() {
    let bundle = says("[Math.random(), Math.random(), Math.random()].join()");
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..8 {
        let numbers = said(save(&bundle, &named("x")));
        for number in numbers.split(',') {
            let number: f64 = number.parse().unwrap();
            assert!((0.0..1.0).contains(&number));
        }
        seen.insert(numbers);
    }
    assert_eq!(seen.len(), 8, "every call has its own sequence");
}

#[test]
fn logs_are_log_lines() {
    let bundle = r#"
        export function beforeSave() {
            kn.log("debug", "d");
            kn.log("info", "i");
            kn.log("warn", "w");
            kn.log("error", "e");
            kn.log("info", { a: 1 });
            console.log("to", "log", 1, true, null, undefined);
            console.info({ a: [1, "b"] });
            console.debug("fine");
            console.warn(new RangeError("bad range"));
            console.error("failed:", [1, 2]);
            try { kn.log("fatal", "x"); } catch (error) { console.log(error.name, error.message); }
        }
    "#;
    let outcome = save(bundle, &named("x"));
    let lines: Vec<(Level, &str)> = outcome
        .host
        .logs
        .iter()
        .map(|(level, line)| (*level, line.as_str()))
        .collect();
    assert_eq!(
        lines,
        [
            (Level::Debug, "d"),
            (Level::Info, "i"),
            (Level::Warn, "w"),
            (Level::Error, "e"),
            (Level::Info, r#"{"a":1}"#),
            (Level::Info, "to log 1 true null undefined"),
            (Level::Info, r#"{"a":[1,"b"]}"#),
            (Level::Debug, "fine"),
            (Level::Warn, "RangeError: bad range"),
            (Level::Error, "failed: [1,2]"),
            (
                Level::Info,
                "TypeError kn.log: the level is 'debug', 'info', 'warn' or 'error'"
            ),
        ]
    );
}

#[test]
fn records_read_and_throw_read_errors() {
    let bundle = r#"
        const attempt = (read) => {
            try { return JSON.stringify(read()) ?? "undefined"; }
            catch (error) { return `${error instanceof Error} ${error.name}: ${error.message}`; }
        };
        export function beforeSave(write) {
            return { reject: [
                () => kn.records.get("things", "r2"),
                () => kn.records.get("things", "r9"),
                () => kn.records.find("things", "", 1),
                () => kn.records.find("things"),
                () => kn.records.find("things", "bad", 5),
                () => kn.records.get("nothing", "r1"),
                () => kn.records.find("secret", "", 5),
                () => kn.records.find("spent", "", 5),
                () => kn.records.get("down", "r1"),
                () => kn.records.get(1, "r1"),
                () => kn.records.find("things", "", -1),
                () => kn.records.find("things", "", 1.5),
            ].map((read) => ({ message: attempt(read) })) };
        }
    "#;
    let mut options = Options::default();
    let things = vec![r#"{"id":"r1","n":1}"#.to_owned(), r#"{"id":"r2","n":2}"#.to_owned()];
    options.collections.insert("things".to_owned(), Ok(things));
    options
        .collections
        .insert("secret".to_owned(), Err(ReadError::Forbidden));
    options
        .collections
        .insert("spent".to_owned(), Err(ReadError::LimitExceeded));
    options
        .collections
        .insert("down".to_owned(), Err(ReadError::Unavailable));
    let outcome = save_with(bundle, &named("x"), options);
    assert_eq!(
        outcome.host.reads,
        [
            "get things r2",
            "get things r9",
            "find things  1",
            "find things  4294967295",
            "find things bad 5",
            "get nothing r1",
            "find secret  5",
            "find spent  5",
            "get down r1",
        ]
    );
    let SaveVerdict::Reject(problems) = outcome.ok() else {
        panic!()
    };
    let messages: Vec<&str> = problems.iter().map(|problem| problem.message.as_str()).collect();
    assert_eq!(
        messages,
        [
            r#"{"id":"r2","n":2}"#,
            "undefined",
            r#"[{"id":"r1","n":1}]"#,
            r#"[{"id":"r1","n":1},{"id":"r2","n":2}]"#,
            "true invalidFilter: no field 'bad'",
            "true notDeclared: the capability's reads do not name this collection",
            "true forbidden: the module may not read this collection",
            "true limitExceeded: the call's read limits are spent",
            "true unavailable: the read could not run now",
            "true TypeError: kn.records.get: the collection is a string",
            "true TypeError: kn.records.find: the limit is a whole number from 0",
            "true TypeError: kn.records.find: the limit is a whole number from 0",
        ]
    );
}

#[test]
fn the_stub_bundle_behaves_like_the_stub() {
    assert!(matches!(save(STUB, &named("allow")).ok(), SaveVerdict::Allow));
    assert!(matches!(save(STUB, &named("anything else")).ok(), SaveVerdict::Allow));
    assert!(matches!(save(STUB, &named("keep")).ok(), SaveVerdict::Allow));
    match save(STUB, &named("change")).ok() {
        SaveVerdict::Change(fields) => assert_eq!(fields, r#"{"note":"set by the stub"}"#),
        other => panic!("{other:?}"),
    }
    match save(STUB, &named("reject")).ok() {
        SaveVerdict::Reject(found) => assert!(same(
            &found,
            &[problem(
                Some("name"),
                Some("STUB_REJECTED"),
                "The stub rejects this record"
            )]
        )),
        other => panic!("{other:?}"),
    }
    match save(STUB, &named("conflict")).ok() {
        SaveVerdict::Conflict(found) => {
            assert!(same(
                &[found],
                &[problem(None, Some("STUB_CONFLICT"), "The stub has a conflict")]
            ));
        }
        other => panic!("{other:?}"),
    }
    match save(STUB, &named("bad-verdict")).ok() {
        SaveVerdict::Reject(found) => assert_eq!(found[0].field.as_deref(), Some("no_such_field")),
        other => panic!("{other:?}"),
    }
    match save(STUB, &named("trap")).error() {
        JsError::Exception(text) => assert_eq!(text, "Error: stub panic"),
        other => panic!("{other:?}"),
    }
    // `read`: the collection is the record's `code`.
    assert_eq!(said(save(STUB, &named("read"))), "not-declared");
    let mut options = Options::default();
    options
        .collections
        .insert("things".to_owned(), Ok(vec![r#"{"id":"r1"}"#.to_owned(); 3]));
    let outcome = save_with(STUB, &named("read"), options);
    assert_eq!(outcome.host.reads, ["find things  10"]);
    assert_eq!(said(outcome), "found 3");
    match save(STUB, &named("clock")).ok() {
        SaveVerdict::Change(fields) => assert_eq!(fields, r#"{"note":"2026-11-12T09:30:00.123Z"}"#),
        other => panic!("{other:?}"),
    }
    let outcome = save(STUB, &named("log"));
    assert_eq!(outcome.host.logs.len(), 4);
    assert!(matches!(outcome.ok(), SaveVerdict::Allow));
    // There is no `fetch`.
    assert_eq!(said(save(STUB, &named("net"))), "ReferenceError");

    let deleted = |name: &str| write_of(Operation::Delete, &format!(r#"{{"id":"r1","name":"{name}"}}"#));
    match delete(STUB, &deleted("keep")).ok() {
        DeleteVerdict::Reject(found) => {
            assert!(same(
                &found,
                &[problem(None, Some("STUB_KEPT"), "The stub keeps this record")]
            ));
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        delete(STUB, &deleted("conflict")).ok(),
        DeleteVerdict::Conflict(_)
    ));
    assert!(matches!(delete(STUB, &deleted("allow")).ok(), DeleteVerdict::Allow));

    let coded = |code: &str| write_of(Operation::Create, &format!(r#"{{"name":"x","code":"{code}"}}"#));
    assert!(same(
        &validate(STUB, &coded("bad")).ok(),
        &[problem(Some("code"), Some("STUB_BAD_CODE"), "The code is bad")]
    ));
    assert!(validate(STUB, &coded("good")).ok().is_empty());
}

/// What the platform sees when a bundle has no end: the three cases of the engine outcomes
/// table that the engine cannot answer itself (BUILD.md → Limits).
#[test]
fn a_runaway_bundle_ends_as_the_sandbox_ends_it() {
    // A loop ends on fuel.
    assert_eq!(save(STUB, &named("loop")).trap(), Trap::OutOfFuel);

    // Recursion without end overflows the wasm stack: QuickJS has no stack check on WASI, so
    // there is no `InternalError: stack overflow` to catch, and the call traps.
    assert_eq!(save(STUB, &named("deep")).trap(), Trap::StackOverflow);
    let caught = "const deep = (n) => deep(n + 1) + 1;\n\
                  export function beforeSave() { try { deep(0); } catch { return { allow: true }; } }";
    assert_eq!(save(caught, &named("x")).trap(), Trap::StackOverflow);
    // So do the engine's own recursions: the parser at compile, and JSON.
    let nested = format!("export const v = {}1{};", "[".repeat(20_000), "]".repeat(20_000));
    assert_eq!(compile_with(&nested, Options::default()).trap(), Trap::StackOverflow);
    let json = "export function beforeSave() { JSON.parse('['.repeat(100000) + ']'.repeat(100000)); }";
    assert_eq!(save(json, &named("x")).trap(), Trap::StackOverflow);

    // Memory without end: the cap refuses a growth, QuickJS throws its out-of-memory error and
    // the bundle does not catch it. The host knows by its own limiter, whatever comes back.
    let fuel = Options {
        fuel: 10_000_000_000,
        ..Options::default()
    };
    let outcome = save_with(STUB, &named("bomb"), fuel.clone());
    assert!(outcome.host.memory_denied);
    match outcome.error() {
        JsError::Exception(text) => assert_eq!(text, "InternalError: out of memory"),
        other => panic!("{other:?}"),
    }
    // A bundle can catch that error. The memory may still be too full to answer, so the call ends
    // in either; the limiter's refusal says what happened.
    let survives = "export function beforeSave() {\n\
                    try { const held = []; for (;;) held.push(new Array(65536).fill(1)); } catch {}\n\
                    return { allow: true };\n}";
    let outcome = save_with(survives, &named("x"), fuel);
    assert!(outcome.host.memory_denied);
    match outcome.answer.unwrap() {
        Ok(verdict) => assert!(matches!(verdict, SaveVerdict::Allow)),
        Err(JsError::Exception(text)) => assert_eq!(text, "InternalError: out of memory"),
        Err(other) => panic!("{other:?}"),
    }
}

#[test]
fn a_call_fits_the_platforms_defaults() {
    // A small call's cost, so a change of it is seen: fuel is deterministic.
    let mut store = ENGINE.1.store(Options::default()).unwrap();
    let engine = ENGINE.1.engine(&mut store).unwrap();
    let code = compile(STUB).bytecode;
    engine
        .kn_extension_javascript()
        .call_before_save(&mut store, &code, &named("change"))
        .unwrap()
        .unwrap();
    let used = Options::default().fuel - store.get_fuel().unwrap();
    assert!(used < 2_000_000, "a small call used {used} fuel");

    // The stub's largest input the platform's default allows: a 256 KiB record, within the
    // default fuel and memory (`Options::default`).
    let big = format!(
        r#"{{"id":"r1","name":"allow","text":"{}"}}"#,
        "x".repeat(256 * 1024 - 64)
    );
    let outcome = save(STUB, &write_of(Operation::Update, &big));
    assert!(!outcome.host.memory_denied);
    assert!(matches!(outcome.ok(), SaveVerdict::Allow));
}

/// kn-core refuses a component past its per-component maxima (`core_wasm::caps`) or the default
/// static caps (`wasm.compile.*`): the engine fits both.
#[test]
fn the_engine_fits_the_platforms_maxima() {
    let shape = sandbox::shape(&ENGINE.0).unwrap();
    assert_eq!(shape.memories, 1);
    assert!(shape.initial_memory_pages * 65_536 <= 64 << 20, "{shape:?}");
    assert!(shape.tables <= 8, "{shape:?}");
    assert!(shape.largest_table <= 100_000, "{shape:?}");
    assert!(shape.core_instances <= 32, "{shape:?}");
    assert!(shape.code_bytes <= 4_194_304, "{shape:?}");
    assert!(shape.functions <= 20_000, "{shape:?}");
    assert!(shape.largest_function_bytes <= 524_288, "{shape:?}");
    assert!(shape.most_locals <= 10_000, "{shape:?}");
    assert!(
        ENGINE.0.len() <= 4 << 20,
        "the engine is over the default modules.wasm.max-component-bytes"
    );
}

#[test]
fn the_engine_imports_only_what_the_platform_allows() {
    let imports = sandbox::imports(&ENGINE.0).unwrap();
    for import in &imports {
        assert!(sandbox::allowed(import), "{import} is not allowed");
    }
    assert!(imports.contains(&"kn:extension/log@1.0.0".to_owned()));
    assert!(imports.contains(&"kn:extension/records@1.0.0".to_owned()));
    assert!(imports.contains(&"wasi:clocks/wall-clock@0.2.12".to_owned()));
    assert!(imports.contains(&"wasi:random/random@0.2.12".to_owned()));
    assert!(
        !imports
            .iter()
            .any(|import| import.starts_with("wasi:sockets") || import.starts_with("wasi:http"))
    );
}
