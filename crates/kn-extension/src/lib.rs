//! The Rust guest SDK of `kn:extension/write@1.0.0`: the code a module runs inside a record write
//! (kn-dev spec p4/11; the contract is kn-protocol's `wit/kn-extension/`, read in place through the link `wit/`).
//!
//! A module's `runtime: wasm` capability is a WebAssembly component of the world `write`. It
//! exports before-save hooks, before-delete hooks and validators, and may import `log` and
//! `records`. Implement [`Extension`] and export it:
//!
//! ```
//! use kn_extension::{Extension, Problem, SaveVerdict, Write};
//!
//! struct Orders;
//!
//! impl Extension for Orders {
//!     fn before_save(write: &Write) -> SaveVerdict {
//!         match write.after_field("total").and_then(|total| total.as_f64()) {
//!             Some(total) if total < 0.0 => {
//!                 SaveVerdict::reject(Problem::new("The total cannot be negative").at("total"))
//!             }
//!             _ => SaveVerdict::Allow,
//!         }
//!     }
//! }
//!
//! kn_extension::export!(Orders);
//! ```
//!
//! A method the author does not write answers `allow`, or no problems, so one component always
//! exports the whole world. Build with `cargo build --release --target wasm32-wasip2`; the README
//! shows the reproducible build and how to print the `sha256` a manifest pins.
//!
//! On any other target the crate compiles so that an extension's own logic can be unit-tested,
//! but the host functions ([`records`], [`log`]) panic: there is no host.

use std::marker::PhantomData;

use serde_json::{Map, Value};

/// wit-bindgen's output for the world `write`. Authors use the typed API of the crate root; this
/// module is public only because [`export!`] names it.
#[doc(hidden)]
#[allow(unsafe_code, missing_docs, unreachable_pub, clippy::all)]
pub mod bindings {
    wit_bindgen::generate!({
        world: "write",
        path: "wit/kn-extension",
        pub_export_macro: true,
        export_macro_name: "__export_world_write",
        default_bindings_module: "kn_extension::bindings",
    });
}

pub mod calculator;
pub mod log;
pub mod records;

pub use bindings::kn::extension::types::{CallerKind, Operation};
pub use records::ReadError;

/// Who makes the write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    /// What kind of caller. An approval's outcome carries the acting user.
    pub kind: CallerKind,
    /// The user id (a UUID); none for a guest.
    pub user_id: Option<String>,
}

/// One record write, as one capability sees it.
///
/// A record ([`Write::before`], [`Write::after`]) is the JSON:API `attributes` object the API
/// would answer, plus `id`, in wire form. It holds only the fields the install's service principal
/// may read, and never a protected field.
#[derive(Clone, Debug, PartialEq)]
pub struct Write {
    /// The capability's `key` in the manifest: one component may serve several.
    pub capability: String,
    /// The tenant's id.
    pub tenant_id: String,
    /// The collection's name.
    pub collection: String,
    /// Create, update or delete.
    pub operation: Operation,
    /// The record's id; none on create.
    pub record_id: Option<String>,
    /// The stored record (update, delete); none on create.
    pub before: Option<Value>,
    /// The record as it will be stored (create, update); none on delete.
    pub after: Option<Value>,
    /// The fields this write sets or changes, sorted. Empty on delete.
    pub changed: Vec<String>,
    /// Who makes the write.
    pub caller: Caller,
    /// `API`, `WORKFLOW` or `APPROVAL`.
    pub change_source: String,
    /// The caller's locale (BCP 47), for messages.
    pub locale: String,
    /// The write's instant, RFC 3339 UTC with microseconds. The wall clock reads the same.
    pub now: String,
    /// The install's resolved module settings, a JSON object.
    pub settings: Value,
}

impl Write {
    /// Whether this write belongs to an atomic preview. The platform still evaluates
    /// the hook or validator and rolls back the request even when it succeeds.
    #[must_use]
    pub fn is_dry_run(&self) -> bool {
        #[cfg(target_arch = "wasm32")]
        {
            bindings::kn::extension::write_context::dry_run()
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            false
        }
    }

    /// The record this write is about: [`Write::after`] on create and update, [`Write::before`]
    /// on delete.
    #[must_use]
    pub fn record(&self) -> Option<&Value> {
        self.after.as_ref().or(self.before.as_ref())
    }

    /// One field of the record as it will be stored.
    #[must_use]
    pub fn after_field(&self, field: &str) -> Option<&Value> {
        self.after.as_ref()?.get(field)
    }

    /// One field of the stored record.
    #[must_use]
    pub fn before_field(&self, field: &str) -> Option<&Value> {
        self.before.as_ref()?.get(field)
    }

    /// Whether this write sets or changes `field`.
    #[must_use]
    pub fn changes(&self, field: &str) -> bool {
        self.changed.iter().any(|changed| changed == field)
    }
}

/// The platform sends valid JSON. Text that does not parse reads as `null`, so a guest never traps
/// on its input.
fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

impl From<bindings::kn::extension::types::Write> for Write {
    fn from(write: bindings::kn::extension::types::Write) -> Self {
        Self {
            capability: write.capability,
            tenant_id: write.tenant_id,
            collection: write.collection,
            operation: write.operation,
            record_id: write.record_id,
            before: write.before.as_deref().map(json),
            after: write.after.as_deref().map(json),
            changed: write.changed,
            caller: Caller {
                kind: write.caller.kind,
                user_id: write.caller.user_id,
            },
            change_source: write.change_source,
            locale: write.locale,
            now: write.now,
            settings: json(&write.settings),
        }
    }
}

/// One reason a capability refuses a write.
///
/// The platform refuses a verdict whose problem breaks the protocol constants: a message of 1 to
/// 1000 characters, a code matching `^[A-Z][A-Z0-9_]{0,62}$`, a field of the collection, at most
/// 100 problems.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    /// A field of the collection; none for the record as a whole.
    pub field: Option<String>,
    /// The module's own code.
    pub code: Option<String>,
    /// Shown to the user.
    pub message: String,
}

impl Problem {
    /// A problem with the record as a whole.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            field: None,
            code: None,
            message: message.into(),
        }
    }

    /// The same problem, at one field.
    #[must_use]
    pub fn at(mut self, field: impl Into<String>) -> Self {
        self.field = Some(field.into());
        self
    }

    /// The same problem, with the module's code.
    #[must_use]
    pub fn code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
        self
    }
}

impl From<Problem> for bindings::kn::extension::types::Problem {
    fn from(problem: Problem) -> Self {
        Self {
            field: problem.field,
            code: problem.code,
            message: problem.message,
        }
    }
}

/// A before-save hook's answer.
#[derive(Clone, Debug, PartialEq)]
pub enum SaveVerdict {
    /// The write continues.
    Allow,
    /// The write continues with these fields set: field name to value, in wire form. Only fields
    /// the hook's `writes` names may be set.
    Change(Map<String, Value>),
    /// The write is refused (`422`).
    Reject(Vec<Problem>),
    /// The write is refused as a conflict (`409`).
    Conflict(Problem),
}

impl SaveVerdict {
    /// Refuses the write for one reason.
    #[must_use]
    pub fn reject(problem: Problem) -> Self {
        Self::Reject(vec![problem])
    }

    /// Allows the write and sets one field.
    #[must_use]
    pub fn set(field: impl Into<String>, value: impl Into<Value>) -> Self {
        let mut fields = Map::new();
        fields.insert(field.into(), value.into());
        Self::Change(fields)
    }
}

impl From<SaveVerdict> for bindings::kn::extension::types::SaveVerdict {
    fn from(verdict: SaveVerdict) -> Self {
        match verdict {
            SaveVerdict::Allow => Self::Allow,
            SaveVerdict::Change(fields) => Self::Change(Value::Object(fields).to_string()),
            SaveVerdict::Reject(problems) => Self::Reject(problems.into_iter().map(Into::into).collect()),
            SaveVerdict::Conflict(problem) => Self::Conflict(problem.into()),
        }
    }
}

/// A before-delete hook's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeleteVerdict {
    /// The delete continues.
    Allow,
    /// The delete is refused (`422`).
    Reject(Vec<Problem>),
    /// The delete is refused as a conflict (`409`).
    Conflict(Problem),
}

impl DeleteVerdict {
    /// Refuses the delete for one reason.
    #[must_use]
    pub fn reject(problem: Problem) -> Self {
        Self::Reject(vec![problem])
    }
}

impl From<DeleteVerdict> for bindings::kn::extension::types::DeleteVerdict {
    fn from(verdict: DeleteVerdict) -> Self {
        match verdict {
            DeleteVerdict::Allow => Self::Allow,
            DeleteVerdict::Reject(problems) => Self::Reject(problems.into_iter().map(Into::into).collect()),
            DeleteVerdict::Conflict(problem) => Self::Conflict(problem.into()),
        }
    }
}

/// A module's write-path code. Every method has a default, so an extension writes only the
/// functions its capabilities use.
///
/// [`Write::capability`] says which capability of the manifest the call is for.
pub trait Extension {
    /// A before-save hook: runs on create and update, before the record is validated and stored.
    /// The default allows the write.
    fn before_save(write: &Write) -> SaveVerdict {
        let _ = write;
        SaveVerdict::Allow
    }

    /// A before-delete hook. The default allows the delete.
    fn before_delete(write: &Write) -> DeleteVerdict {
        let _ = write;
        DeleteVerdict::Allow
    }

    /// A validator: the problems with the record to be stored. The default finds none.
    fn validate(write: &Write) -> Vec<Problem> {
        let _ = write;
        Vec::new()
    }
}

/// Carries an [`Extension`] to the generated exports. [`export!`] names it; authors do not.
#[doc(hidden)]
pub struct Exported<E>(PhantomData<E>);

impl<E: Extension> bindings::exports::kn::extension::hooks::Guest for Exported<E> {
    fn before_save(write: bindings::kn::extension::types::Write) -> bindings::kn::extension::types::SaveVerdict {
        E::before_save(&write.into()).into()
    }

    fn before_delete(write: bindings::kn::extension::types::Write) -> bindings::kn::extension::types::DeleteVerdict {
        E::before_delete(&write.into()).into()
    }
}

impl<E: Extension> bindings::exports::kn::extension::validators::Guest for Exported<E> {
    fn validate(write: bindings::kn::extension::types::Write) -> Vec<bindings::kn::extension::types::Problem> {
        E::validate(&write.into()).into_iter().map(Into::into).collect()
    }
}

/// Exports an [`Extension`] as the world `kn:extension/write@1.0.0`. Call it once, in the crate
/// that builds the component (`crate-type = ["cdylib"]`).
///
/// The expansion defines the component's exported functions, which are `unsafe extern "C"`: a
/// crate that sets `unsafe_code = "forbid"` must lower it to `deny` and allow it on this call.
///
/// On a target that is not WebAssembly it exports nothing and only checks the type, so the
/// crate still builds and tests on the build machine (the world's export names are no symbols
/// a native linker takes).
#[macro_export]
macro_rules! export {
    ($extension:ty) => {
        #[cfg(target_arch = "wasm32")]
        const _: () = {
            type Exported = $crate::Exported<$extension>;
    $crate::bindings::__export_world_write!(Exported with_types_in $crate::bindings);
        };
        #[cfg(not(target_arch = "wasm32"))]
        const _: fn() = || {
            fn exported<E: $crate::Extension>() {}
            exported::<$extension>();
        };
    };
}

#[cfg(test)]
mod tests;
