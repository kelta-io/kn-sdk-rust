//! The Rust guest SDK of `kn:extension/calculation@1.0.0`: a module's calculator, the pure
//! function a calculation run applies to one subject (kn-dev spec p10/06 R3).
//!
//! Implement [`Calculator`] and export it with [`export_calculator!`]. The world imports `log`
//! and nothing else of the platform: no records, no clock, no network. A calculator reads its
//! [`Input`] and answers [`Verdict::Ok`] with its [`Output`] or [`Verdict::Refused`] with a
//! stable code, so one subject's refusal never fails the run.
//!
//! ```
//! use kn_extension::calculator::{Calculator, Input, Output, Verdict};
//! use serde_json::json;
//!
//! struct Statement;
//!
//! impl Calculator for Statement {
//!     fn calculate(input: &Input) -> Verdict {
//!         let lines = input.inputs["lines"].as_array().map_or(0, Vec::len);
//!         Verdict::ok(Output::new().rows("statement", vec![json!({"count": lines})]))
//!     }
//! }
//! ```
//!
//! A result holds no float: write a decimal as a string (R32). [`hash::of`] is the canonical
//! hash of a document, the SHA-256 of its RFC 8785 form, as the platform computes it.

use serde_json::{Map, Value};

/// wit-bindgen's output for the world `calculation`. Authors use the typed API of this module;
/// it is public only because [`export_calculator!`] names it.
#[doc(hidden)]
#[allow(unsafe_code, missing_docs, unreachable_pub, clippy::all)]
pub mod bindings {
    wit_bindgen::generate!({
        world: "calculation",
        path: "wit/kn-extension",
        pub_export_macro: true,
        export_macro_name: "__export_world_calculation",
        default_bindings_module: "kn_extension::calculator::bindings",
    });
}

pub mod hash;

/// One subject's input document, as the platform builds it.
#[derive(Clone, Debug, PartialEq)]
pub struct Input {
    /// The run: its `key` and `version`.
    pub run: Value,
    /// The subject: its `id` and its stored fields.
    pub subject: Value,
    /// The subject's inputs, by the kind's input keys.
    pub inputs: Value,
    /// The values the run pinned (rates, calendars), by name.
    pub pinned: Value,
    /// The run's parameters.
    pub params: Value,
}

impl Input {
    /// The input document in `text`. Text that does not parse reads as an empty document, so a
    /// guest never traps on its input.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        let document: Value = serde_json::from_str(text).unwrap_or(Value::Null);
        let member = |name: &str| document.get(name).cloned().unwrap_or(Value::Null);
        Self {
            run: member("run"),
            subject: member("subject"),
            inputs: member("inputs"),
            pinned: member("pinned"),
            params: member("params"),
        }
    }
}

/// A calculator's result: rows by output key, and an optional trace.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Output {
    outputs: Map<String, Value>,
    trace: Option<Value>,
}

impl Output {
    /// An empty result.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The rows of output `key`.
    #[must_use]
    pub fn rows(mut self, key: &str, rows: Vec<Value>) -> Self {
        self.outputs.insert(key.to_owned(), Value::Array(rows));
        self
    }

    /// A trace the run keeps beside the result.
    #[must_use]
    pub fn trace(mut self, trace: Value) -> Self {
        self.trace = Some(trace);
        self
    }

    /// The result document the platform reads.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut document = Map::new();
        document.insert("outputs".to_owned(), Value::Object(self.outputs.clone()));
        if let Some(trace) = &self.trace {
            document.insert("trace".to_owned(), trace.clone());
        }
        Value::Object(document).to_string()
    }
}

/// What a calculator answers for one subject.
#[derive(Clone, Debug, PartialEq)]
pub enum Verdict {
    /// The subject's result.
    Ok(Output),
    /// The subject cannot be calculated: a stable upper-case code and a cause that is shown.
    Refused {
        /// `[A-Z][A-Z0-9_]*`.
        code: String,
        /// Why, in words an operator reads.
        cause: String,
    },
}

impl Verdict {
    /// A result.
    #[must_use]
    pub fn ok(output: Output) -> Self {
        Self::Ok(output)
    }

    /// A refusal.
    #[must_use]
    pub fn refused(code: &str, cause: &str) -> Self {
        Self::Refused {
            code: code.to_owned(),
            cause: cause.to_owned(),
        }
    }
}

/// A calculator: a pure function of its input.
pub trait Calculator {
    /// Calculates one subject.
    fn calculate(input: &Input) -> Verdict;
}

impl From<Verdict> for bindings::exports::kn::extension::calculator::CalculationVerdict {
    fn from(verdict: Verdict) -> Self {
        use bindings::exports::kn::extension::calculator::{CalculationVerdict, Refusal};
        match verdict {
            Verdict::Ok(output) => CalculationVerdict::Ok(output.to_json()),
            Verdict::Refused { code, cause } => CalculationVerdict::Refused(Refusal { code, cause }),
        }
    }
}

/// Runs `C` on the platform's input text. [`export_calculator!`] calls it.
#[doc(hidden)]
#[must_use]
pub fn run<C: Calculator>(input: &str) -> bindings::exports::kn::extension::calculator::CalculationVerdict {
    C::calculate(&Input::parse(input)).into()
}

/// Exports a [`Calculator`] as the component's `calculator`.
#[macro_export]
macro_rules! export_calculator {
    ($calculator:ty) => {
        struct __KnCalculatorExport;

        impl $crate::calculator::bindings::exports::kn::extension::calculator::Guest for __KnCalculatorExport {
            fn calculate(
                input: ::std::string::String,
            ) -> $crate::calculator::bindings::exports::kn::extension::calculator::CalculationVerdict {
                $crate::calculator::run::<$calculator>(&input)
            }
        }

        $crate::calculator::bindings::__export_world_calculation!(__KnCalculatorExport with_types_in $crate::calculator::bindings);
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct Sum;

    impl Calculator for Sum {
        fn calculate(input: &Input) -> Verdict {
            match input.subject["mode"].as_str() {
                Some("refuse") => Verdict::refused("NOT_ELIGIBLE", "no"),
                _ => Verdict::ok(
                    Output::new()
                        .rows("statement", vec![json!({"n": 1})])
                        .trace(json!({"t": 1})),
                ),
            }
        }
    }

    #[test]
    fn a_result_and_a_refusal() {
        let ok = Sum::calculate(&Input::parse(r#"{"subject":{"id":"s"}}"#));
        let Verdict::Ok(output) = ok else { panic!("{ok:?}") };
        assert_eq!(
            output.to_json(),
            r#"{"outputs":{"statement":[{"n":1}]},"trace":{"t":1}}"#
        );
        assert_eq!(
            Sum::calculate(&Input::parse(r#"{"subject":{"mode":"refuse"}}"#)),
            Verdict::refused("NOT_ELIGIBLE", "no")
        );
    }

    #[test]
    fn unparsable_input_reads_as_empty() {
        assert_eq!(Input::parse("not json").subject, Value::Null);
    }

    /// The shared vectors of kn-protocol: the platform and the SDK hash a document alike (R32).
    #[test]
    fn hash_vectors() {
        let file: Value = serde_json::from_str(include_str!("../hash-vectors.json")).unwrap_or(Value::Null);
        let vectors = file["vectors"].as_array().cloned().unwrap_or_default();
        assert!(vectors.len() >= 6);
        for vector in &vectors {
            assert_eq!(
                hash::of(&vector["document"]),
                vector["hash"].as_str().unwrap_or_default(),
                "{}",
                vector["name"]
            );
        }
    }
}
