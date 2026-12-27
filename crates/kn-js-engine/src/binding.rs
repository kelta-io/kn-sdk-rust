//! The JavaScript binding of the world (kn-protocol `wit/README.md` → JavaScript): the `write`
//! record as a plain object, a returned value as a verdict, a thrown value as text.
//!
//! - The argument has camelCase keys. `before`, `after` and `settings` are parsed; an absent
//!   option is `undefined`; enum values are their WIT names.
//! - `beforeSave` returns `undefined`, `{allow: true}`, `{change: {...}}`,
//!   `{reject: [problem, …]}` or `{conflict: problem}`; `beforeDelete` the same without
//!   `change`; `validate` an array of problems. A problem is `{field?, code?, message}`.
//! - A function may be `async`, or return a promise: the engine runs the job queue and takes
//!   what the promise settles to. Nothing else can wake a bundle (no timers, no I/O), so a
//!   promise still pending when the queue is empty never settles: an invalid result.
//! - A missing export answers `allow`, or no problems. Any other value is an invalid result,
//!   and a thrown value an exception.

use rquickjs::convert::Coerced;
use rquickjs::{Context, Ctx, Module, Object, Promise, Value};

use crate::bindings::exports::kn::extension::javascript::JsError;
use crate::bindings::kn::extension::types::{CallerKind, DeleteVerdict, Operation, Problem, SaveVerdict, Write};
use crate::{BUNDLE, compile};

/// A protocol constant: the problems of one verdict.
const PROBLEMS: usize = 100;
/// The characters of an error's text the engine returns.
const TEXT_CHARS: usize = 1000;

/// Why a returned value gives no verdict.
pub(crate) enum Refused {
    /// The value is no verdict; the text says why.
    Invalid(String),
    /// Reading the value threw (a getter, a proxy).
    Thrown(rquickjs::Error),
}

impl From<rquickjs::Error> for Refused {
    fn from(error: rquickjs::Error) -> Self {
        Self::Thrown(error)
    }
}

fn invalid<T>(why: impl Into<String>) -> Result<T, Refused> {
    Err(Refused::Invalid(why.into()))
}

/// Runs the bundle's `export` for one write: loads the bytecode, evaluates the module, calls
/// the function and converts what it returns.
pub(crate) fn call<T>(
    context: &Context,
    code: Vec<u8>,
    write: Write,
    export: &str,
    missing: T,
    convert: impl for<'js> FnOnce(&Ctx<'js>, Value<'js>) -> Result<T, Refused>,
) -> Result<T, JsError> {
    // QuickJS reads the bytecode in place, and the context is never freed: neither is the code.
    let code: &'static [u8] = Box::leak(code.into_boxed_slice());
    context.with(|ctx| {
        let exception = |error| JsError::Exception(thrown_text(&ctx, error));
        let (module, loaded) = compile::load(&ctx, code).and_then(Module::eval).map_err(exception)?;
        match loaded.finish::<Value<'_>>() {
            Ok(_) => {}
            Err(rquickjs::Error::WouldBlock) => {
                return Err(JsError::Exception(format!(
                    "Error: {BUNDLE} does not finish loading: its top-level await never settles"
                )));
            }
            Err(error) => return Err(exception(error)),
        }
        let function: Value<'_> = module
            .namespace()
            .and_then(|exports| exports.get(export))
            .map_err(exception)?;
        if function.is_undefined() {
            return Ok(missing);
        }
        let Some(function) = function.as_function() else {
            return Err(JsError::InvalidResult(format!(
                "the export '{export}' is not a function"
            )));
        };
        let argument = argument(&ctx, write).map_err(exception)?;
        let returned: Value<'_> = function.call((argument,)).map_err(exception)?;
        let returned = match settled(returned) {
            Ok(returned) => returned,
            Err(rquickjs::Error::WouldBlock) => {
                return Err(JsError::InvalidResult(format!(
                    "'{export}' returned a promise that never settles"
                )));
            }
            Err(error) => return Err(exception(error)),
        };
        convert(&ctx, returned).map_err(|refused| match refused {
            Refused::Invalid(why) => JsError::InvalidResult(format!("'{export}': {why}")),
            Refused::Thrown(error) => exception(error),
        })
    })
}

/// A returned promise's settled value; any other value as it is.
fn settled(value: Value<'_>) -> rquickjs::Result<Value<'_>> {
    match value.as_promise() {
        Some(promise) => Promise::finish(promise),
        None => Ok(value),
    }
}

/// The `write` record as a plain object.
fn argument<'js>(ctx: &Ctx<'js>, write: Write) -> rquickjs::Result<Object<'js>> {
    let object = Object::new(ctx.clone())?;
    object.set("capability", write.capability)?;
    object.set("tenantId", write.tenant_id)?;
    object.set("collection", write.collection)?;
    object.set("dryRun", crate::bindings::kn::extension::write_context::dry_run())?;
    object.set(
        "operation",
        match write.operation {
            Operation::Create => "create",
            Operation::Update => "update",
            Operation::Delete => "delete",
        },
    )?;
    if let Some(id) = write.record_id {
        object.set("recordId", id)?;
    }
    if let Some(before) = write.before {
        object.set("before", ctx.json_parse(before)?)?;
    }
    if let Some(after) = write.after {
        object.set("after", ctx.json_parse(after)?)?;
    }
    object.set("changed", write.changed)?;
    let caller = Object::new(ctx.clone())?;
    caller.set(
        "kind",
        match write.caller.kind {
            CallerKind::User => "user",
            CallerKind::Service => "service",
            CallerKind::PlatformAdmin => "platform-admin",
            CallerKind::Guest => "guest",
        },
    )?;
    if let Some(id) = write.caller.user_id {
        caller.set("userId", id)?;
    }
    object.set("caller", caller)?;
    object.set("changeSource", write.change_source)?;
    object.set("locale", write.locale)?;
    object.set("now", write.now)?;
    object.set("settings", ctx.json_parse(write.settings)?)?;
    Ok(object)
}

/// What a hook returned, read once: at most one of the four keys.
enum Returned<'js> {
    Allow,
    Change(Value<'js>),
    Reject(Value<'js>),
    Conflict(Value<'js>),
}

fn returned<'js>(value: Value<'js>) -> Result<Returned<'js>, Refused> {
    if value.is_undefined() {
        return Ok(Returned::Allow);
    }
    let Some(object) = plain(&value) else {
        return invalid(format!("returned {}, not a verdict", kind(&value)));
    };
    let mut found = None;
    for key in ["allow", "change", "reject", "conflict"] {
        let at: Value<'js> = object.get(key)?;
        if at.is_undefined() {
            continue;
        }
        if found.is_some() {
            return invalid("a verdict is one of 'allow', 'change', 'reject' and 'conflict'");
        }
        found = Some(match key {
            "allow" if at.as_bool() == Some(true) => Returned::Allow,
            "allow" => return invalid("'allow' is true"),
            "change" => Returned::Change(at),
            "reject" => Returned::Reject(at),
            _ => Returned::Conflict(at),
        });
    }
    match found {
        Some(found) => Ok(found),
        None => invalid("returned an object with none of 'allow', 'change', 'reject' and 'conflict'"),
    }
}

/// `beforeSave`'s value as a verdict.
pub(crate) fn save_verdict<'js>(ctx: &Ctx<'js>, value: Value<'js>) -> Result<SaveVerdict, Refused> {
    Ok(match returned(value)? {
        Returned::Allow => SaveVerdict::Allow,
        Returned::Change(fields) => {
            if plain(&fields).is_none() {
                return invalid(format!(
                    "'change' is {}, not an object of field to value",
                    kind(&fields)
                ));
            }
            match ctx.json_stringify(fields)? {
                Some(json) => SaveVerdict::Change(json.to_string()?),
                None => return invalid("'change' has no JSON form"),
            }
        }
        Returned::Reject(list) => SaveVerdict::Reject(problems(ctx, list)?),
        Returned::Conflict(one) => SaveVerdict::Conflict(problem(&one)?),
    })
}

/// `beforeDelete`'s value as a verdict.
pub(crate) fn delete_verdict<'js>(ctx: &Ctx<'js>, value: Value<'js>) -> Result<DeleteVerdict, Refused> {
    Ok(match returned(value)? {
        Returned::Allow => DeleteVerdict::Allow,
        Returned::Change(_) => return invalid("a delete has nothing to change"),
        Returned::Reject(list) => DeleteVerdict::Reject(problems(ctx, list)?),
        Returned::Conflict(one) => DeleteVerdict::Conflict(problem(&one)?),
    })
}

/// An array of problems: `validate`'s value, and a `reject`'s.
pub(crate) fn problems<'js>(_: &Ctx<'js>, value: Value<'js>) -> Result<Vec<Problem>, Refused> {
    let Some(array) = value.as_array() else {
        return invalid(format!("{} where an array of problems belongs", kind(&value)));
    };
    if array.len() > PROBLEMS {
        return invalid(format!("more than {PROBLEMS} problems"));
    }
    array.iter::<Value<'js>>().map(|one| problem(&one?)).collect()
}

fn problem(value: &Value<'_>) -> Result<Problem, Refused> {
    let Some(object) = plain(value) else {
        return invalid(format!("{} where a problem belongs", kind(value)));
    };
    let optional = |key: &str| -> Result<Option<String>, Refused> {
        let at: Value<'_> = object.get(key)?;
        if at.is_undefined() || at.is_null() {
            return Ok(None);
        }
        match at.as_string() {
            Some(text) => Ok(Some(text.to_string()?)),
            None => invalid(format!("a problem's '{key}' is a string")),
        }
    };
    let Some(message) = optional("message")? else {
        return invalid("a problem has a 'message'");
    };
    Ok(Problem {
        field: optional("field")?,
        code: optional("code")?,
        message,
    })
}

/// An object that is no array and no function.
fn plain<'js, 'a>(value: &'a Value<'js>) -> Option<&'a Object<'js>> {
    if value.is_array() || value.is_function() {
        return None;
    }
    value.as_object()
}

/// What a value is, for a refusal's text. Never the value itself.
fn kind(value: &Value<'_>) -> &'static str {
    if value.is_null() {
        "null"
    } else if value.is_array() {
        "an array"
    } else if value.is_function() {
        "a function"
    } else if value.is_object() {
        "an object"
    } else if value.is_undefined() {
        "undefined"
    } else if value.as_string().is_some() {
        "a string"
    } else if value.as_bool().is_some() {
        "a boolean"
    } else if value.as_number().is_some() {
        "a number"
    } else {
        "a value"
    }
}

/// The text of a failure: for a thrown error its name and message (a syntax error with where),
/// for any other thrown value `String(value)`.
pub(crate) fn thrown_text(ctx: &Ctx<'_>, error: rquickjs::Error) -> String {
    let text = if error.is_exception() {
        let thrown = ctx.catch();
        described(&thrown).unwrap_or_else(|| {
            // Describing it threw too (a getter, a proxy, no memory left).
            drop(ctx.catch());
            "an uncaught value".to_owned()
        })
    } else {
        error.to_string()
    };
    if text.chars().count() > TEXT_CHARS {
        text.chars().take(TEXT_CHARS).collect()
    } else {
        text
    }
}

fn described(thrown: &Value<'_>) -> Option<String> {
    let coerced = |value: &Value<'_>| value.get::<Coerced<String>>().ok().map(|text| text.0);
    let Some(error) = thrown.as_object().filter(|_| thrown.is_error()) else {
        return coerced(thrown);
    };
    let name = coerced(&error.get::<_, Value<'_>>("name").ok()?)?;
    let message = coerced(&error.get::<_, Value<'_>>("message").ok()?)?;
    let mut text = if message.is_empty() {
        name.clone()
    } else {
        format!("{name}: {message}")
    };
    if name == "SyntaxError" {
        // QuickJS puts a syntax error's place in its stack: "    at bundle.js:3:14".
        let stack = error
            .get::<_, Value<'_>>("stack")
            .ok()
            .and_then(|stack| coerced(&stack));
        let place = stack.as_deref().and_then(|stack| stack.lines().next()).map(str::trim);
        if let Some(place) = place.filter(|place| place.starts_with("at ")) {
            text = format!("{text} ({place})");
        }
    }
    Some(text)
}
