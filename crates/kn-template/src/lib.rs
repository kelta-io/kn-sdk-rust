//! Standalone email templates with a shared parser and explicit per-render limits.
//!
//! No loader is installed. Errors retain a category and line, never the source or context.

use std::{
    collections::BTreeSet,
    io::{self, Write},
};

use kn_config::Secret;
use minijinja::{AutoEscape, Environment, UndefinedBehavior};

/// The email part determines escaping and header validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// A single header value; line breaks are forbidden after rendering.
    Subject,
    /// HTML with automatic escaping of interpolated values.
    Html,
    /// Plain text without HTML escaping.
    Text,
}

/// Resource limits supplied by the caller's current settings snapshot.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// VM instructions available to this render.
    pub fuel: u64,
    /// Maximum UTF-8 output bytes, checked while rendering.
    pub max_bytes: usize,
}

/// Safe error categories: no template source or variable values are retained.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The template cannot be compiled.
    #[error("invalid template syntax at line {line}: {message}")]
    Syntax {
        /// One-based source line.
        line: usize,
        /// Parser diagnostic; compilation does not receive render context.
        message: String,
    },
    /// Rendering referenced an undefined value or failed an operation.
    #[error("template rendering failed")]
    Render,
    /// The engine exhausted its instruction allowance.
    #[error("template execution limit exceeded")]
    Fuel,
    /// Writing the next output chunk would exceed the byte allowance.
    #[error("template output limit exceeded")]
    Output,
    /// A subject must fit in one header line.
    #[error("template subject contains a line break")]
    SubjectLineBreak,
    /// The source or serialized context exceeds the protocol input bounds.
    #[error("template input limit exceeded")]
    Input,
    /// Zero limits cannot be used to disable protection.
    #[error("template limits must be positive")]
    InvalidLimits,
}

fn environment(part: Part, fuel: u64) -> Environment<'static> {
    let mut env = Environment::empty();
    // Allow only filters whose work/output is bounded by their already bounded input.
    env.add_filter("default", minijinja::filters::default);
    env.add_filter("length", minijinja::filters::length);
    env.add_filter("upper", minijinja::filters::upper);
    env.add_filter("lower", minijinja::filters::lower);
    env.add_filter("trim", minijinja::filters::trim);
    env.add_test("defined", minijinja::tests::is_defined);
    env.add_test("undefined", minijinja::tests::is_undefined);
    env.add_test("none", minijinja::tests::is_none);
    env.set_undefined_behavior(UndefinedBehavior::Strict);
    // debug() exposes the complete render context, bypassing subject secret-name checks.
    env.remove_global("debug");
    env.set_fuel(Some(fuel));
    env.set_recursion_limit(64);
    env.set_keep_trailing_newline(true);
    env.set_auto_escape_callback(move |_| match part {
        Part::Html => AutoEscape::Html,
        Part::Subject | Part::Text => AutoEscape::None,
    });
    env
}

const MAX_SOURCE_BYTES: usize = 524_288;
// variables.max-bytes maximum plus reserved tenant/recipient context.
const MAX_CONTEXT_BYTES: usize = 262_144 + 2_048;
const FILTERS: &[&str] = &["default", "length", "upper", "lower", "trim"];

// Use MiniJinja's own lexer (pinned because its machinery API is unstable), so quoted text,
// comments and raw blocks cannot be confused with executable template operations.
fn check_subset(source: &str) -> Result<(), Error> {
    use minijinja::machinery::{Token, tokenize};
    if source.len() > MAX_SOURCE_BYTES {
        return Err(Error::Input);
    }
    let mut block_name = false;
    let mut filter_name = false;
    for token in tokenize(source, false, Default::default(), Default::default()) {
        let (token, span) = token.map_err(syntax)?;
        let unsupported = if block_name {
            block_name = false;
            !matches!(token, Token::Ident("if" | "elif" | "else" | "endif" | "for" | "endfor"))
        } else if filter_name {
            filter_name = false;
            !matches!(&token, Token::Ident(name) if FILTERS.contains(name))
        } else {
            matches!(
                token,
                Token::Plus
                    | Token::Minus
                    | Token::Mul
                    | Token::Div
                    | Token::FloorDiv
                    | Token::Pow
                    | Token::Mod
                    | Token::Tilde
                    | Token::Ident("recursive")
            )
        };
        if unsupported {
            return Err(Error::Syntax {
                line: usize::from(span.start_line),
                message: "operation is outside the bounded email template subset".into(),
            });
        }
        match token {
            Token::BlockStart => block_name = true,
            Token::Pipe => filter_name = true,
            _ => {}
        }
    }
    Ok(())
}

fn syntax(error: minijinja::Error) -> Error {
    Error::Syntax {
        line: error.line().unwrap_or(1),
        message: error.detail().unwrap_or("invalid syntax").to_owned(),
    }
}

/// Parses without rendering and returns undeclared top-level context names.
///
/// Dotted lookups return their root; local loop/set bindings are excluded. Core uses this
/// exact parser when saving a template. Includes/imports/inheritance are unsupported.
pub fn undeclared_variables(source: &str) -> Result<BTreeSet<String>, Error> {
    check_subset(source)?;
    let env = environment(Part::Text, 1);
    let template = env.template_from_str(source).map_err(syntax)?;
    Ok(template
        .undeclared_variables(false)
        .into_iter()
        .filter(|name| !env.globals().any(|(global, _)| global == name))
        .collect())
}

// Canonical decimal coefficient/exponent, used only to check representability in
// the template engine's native numeric domain. No floating-point comparisons.
fn decimal_key(value: &str) -> Option<(bool, String, i64)> {
    let negative = value.starts_with('-');
    let value = value.strip_prefix('-').unwrap_or(value);
    let (mantissa, exponent) = value.split_once(['e', 'E']).unwrap_or((value, "0"));
    let exponent = exponent.parse::<i64>().ok()?;
    let fractional = mantissa.split_once('.').map_or(0, |(_, value)| value.len());
    let mut digits: String = mantissa.chars().filter(|character| *character != '.').collect();
    let mut exponent = exponent.checked_sub(i64::try_from(fractional).ok()?)?;
    let trimmed = digits.trim_start_matches('0');
    if trimmed.is_empty() {
        return Some((false, "0".into(), 0));
    }
    digits = trimmed.to_owned();
    while digits.ends_with('0') {
        digits.pop();
        exponent = exponent.checked_add(1)?;
    }
    Some((negative, digits, exponent))
}

// Match JSON values directly: serde_json's arbitrary_precision serialization uses a
// private Number struct which generic Serialize consumers interpret as a map. Keep
// MiniJinja's native numeric domain (i64/u64/f64), including integer precision,
// without changing the exact decimal representation used elsewhere in the service.
// The serialized input bound is checked before this conversion allocates copies.
fn template_context(input: &serde_json::Value) -> Result<minijinja::Value, Error> {
    use minijinja::Value;
    Ok(match input {
        serde_json::Value::Null => Value::from(()),
        serde_json::Value::Bool(value) => Value::from(*value),
        serde_json::Value::String(value) => Value::from(value.clone()),
        serde_json::Value::Number(value) => {
            if let Some(value) = value.as_i64() {
                Value::from(value)
            } else if let Some(value) = value.as_u64() {
                Value::from(value)
            } else {
                let float = value.as_f64().filter(|value| value.is_finite()).ok_or(Error::Input)?;
                // Match decimal values, not spelling (1.250 and 125e-2 are equal).
                // Do not silently round a newly supported arbitrary-precision input.
                if decimal_key(&value.to_string()) != decimal_key(&float.to_string()) {
                    return Err(Error::Input);
                }
                Value::from(float)
            }
        }
        serde_json::Value::Array(values) => values.iter().map(template_context).collect::<Result<Value, _>>()?,
        serde_json::Value::Object(values) => values
            .iter()
            .map(|(key, value)| Ok((key.clone(), template_context(value)?)))
            .collect::<Result<Value, Error>>()?,
    })
}

/// Renders one part without exposing source or context in an error or `Debug` output.
///
/// Callers must bound source and context sizes before invoking this function. The output
/// remains a [`Secret`] until the SMTP adapter explicitly reads it.
///
/// JSON numbers retain native signed/unsigned 64-bit integer semantics. Other
/// numbers must match the shortest-roundtrip decimal representation of a finite
/// native float; additional precision or range returns [`Error::Input`]. This
/// boundary does not alter arbitrary-precision values elsewhere in the service.
pub fn render(source: &str, part: Part, context: &serde_json::Value, limits: Limits) -> Result<Secret<String>, Error> {
    if limits.fuel == 0 || limits.max_bytes == 0 {
        return Err(Error::InvalidLimits);
    }
    let mut input = CountWriter {
        len: 0,
        max: MAX_CONTEXT_BYTES,
    };
    serde_json::to_writer(&mut input, context).map_err(|_| Error::Input)?;
    check_subset(source).map_err(|error| if error == Error::Input { error } else { Error::Render })?;
    let env = environment(part, limits.fuel);
    // Runtime errors must not return parser messages containing tenant template source.
    let template = env.template_from_str(source).map_err(|_| Error::Render)?;
    let mut writer = LimitedWriter {
        bytes: Vec::new(),
        max: limits.max_bytes,
        exceeded: false,
    };
    let context = template_context(context)?;
    if let Err(error) = template.render_captured_to(context, &mut writer) {
        return Err(if writer.exceeded {
            Error::Output
        } else if error.kind() == minijinja::ErrorKind::OutOfFuel {
            Error::Fuel
        } else {
            Error::Render
        });
    }
    let output = String::from_utf8(writer.bytes).map_err(|_| Error::Render)?;
    if part == Part::Subject && output.contains(['\r', '\n']) {
        return Err(Error::SubjectLineBreak);
    }
    Ok(Secret::new(output))
}

struct CountWriter {
    len: usize,
    max: usize,
}
impl Write for CountWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.max.saturating_sub(self.len) {
            return Err(io::Error::other("template input limit exceeded"));
        }
        self.len += bytes.len();
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct LimitedWriter {
    bytes: Vec<u8>,
    max: usize,
    exceeded: bool,
}

impl Write for LimitedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.max.saturating_sub(self.bytes.len()) {
            self.exceeded = true;
            return Err(io::Error::other("template output limit exceeded"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use serde_json::json;

    fn limits() -> Limits {
        Limits {
            fuel: 10_000,
            max_bytes: 1024,
        }
    }

    #[test]
    fn json_numbers_preserve_numeric_interpolation_with_arbitrary_precision() {
        let context = json!({"quantity":3,"large":9_007_199_254_740_993_i64,"price":1.25});
        assert!(context["large"].is_number());
        assert_eq!(
            render("{{ quantity }}|{{ large }}|{{ price }}", Part::Text, &context, limits())
                .unwrap()
                .expose(),
            "3|9007199254740993|1.25"
        );
    }

    #[test]
    fn json_numbers_keep_numeric_comparisons_with_arbitrary_precision() {
        assert_eq!(
            render(
                "{% if quantity > 2 %}greater{% else %}smaller{% endif %}|{% if price == 1.25 %}equal{% else %}different{% endif %}",
                Part::Text,
                &json!({"quantity":3,"price":1.25}),
                limits(),
            )
            .unwrap()
            .expose(),
            "greater|equal"
        );
    }

    #[test]
    fn json_conversion_preserves_nested_types_and_literal_private_keys() {
        let context = json!({"items": [{"n": 1.25}], "flag": true, "nothing": null,
            "literal": {"$serde_json::private::Number": "not a number"}});
        assert_eq!(
            render("{{ items[0].n }}|{{ flag }}|{% if nothing is none %}null{% endif %}|{{ literal['$serde_json::private::Number'] }}",
                Part::Text, &context, limits()).unwrap().expose(),
            "1.25|true|null|not a number"
        );
    }

    #[test]
    fn json_numeric_domain_preserves_u64_and_equivalent_decimal_spellings() {
        let context: serde_json::Value =
            serde_json::from_str(r#"{"n":18446744073709551615,"fraction":1.250,"exponent":125e-2}"#).unwrap();
        assert_eq!(
            render("{{ n }}|{{ fraction }}|{{ exponent }}", Part::Text, &context, limits())
                .unwrap()
                .expose(),
            "18446744073709551615|1.25|1.25"
        );
    }

    #[test]
    fn json_numbers_outside_native_precision_fail_without_exposing_values() {
        for number in ["1.0000000000000000001", "9007199254740993.25", "1e400"] {
            let context: serde_json::Value = serde_json::from_str(&format!(r#"{{"n":{number}}}"#)).unwrap();
            let error = render("{{ n }}", Part::Text, &context, limits()).unwrap_err();
            assert_eq!(error, Error::Input);
            assert!(!format!("{error:?}").contains(number));
        }
    }

    #[test]
    fn html_escapes_values_but_subject_and_text_do_not() {
        let context = json!({"name": "<Ada & Co>"});
        for part in [Part::Subject, Part::Text] {
            assert_eq!(
                render("{{ name }}", part, &context, limits()).unwrap().expose(),
                "<Ada & Co>"
            );
        }
        assert_eq!(
            render("<b>{{ name }}</b>", Part::Html, &context, limits())
                .unwrap()
                .expose(),
            "<b>&lt;Ada &amp; Co&gt;</b>"
        );
    }

    #[test]
    fn parser_excludes_locals_and_collects_dotted_roots() {
        assert_eq!(
            undeclared_variables(
                "{% for item in rows %}{{ item.name }}{{ tenant.name }}{% endfor %}{{ recipient.email }}"
            )
            .unwrap(),
            BTreeSet::from(["recipient".into(), "rows".into(), "tenant".into()])
        );
        assert!(matches!(
            undeclared_variables("ok\n{% if %}"),
            Err(Error::Syntax { line: 2, .. })
        ));
    }

    #[test]
    fn standalone_templates_cannot_load_other_sources() {
        for source in [
            "{% include 'x' %}",
            "{% extends 'x' %}",
            "{% import 'x' as x %}",
            "{% from 'x' import x %}",
        ] {
            assert!(undeclared_variables(source).is_err(), "{source}");
        }
    }

    #[test]
    fn strict_missing_values_and_safe_optional_defaults() {
        assert_eq!(
            render("{{ missing }}", Part::Text, &json!({}), limits()),
            Err(Error::Render)
        );
        assert_eq!(
            render("{{ firstName|default('there') }}", Part::Text, &json!({}), limits())
                .unwrap()
                .expose(),
            "there"
        );
        assert_eq!(
            render(
                "{% if firstName is defined %}{{ firstName }}{% else %}there{% endif %}",
                Part::Text,
                &json!({}),
                limits()
            )
            .unwrap()
            .expose(),
            "there"
        );
    }

    #[test]
    fn context_dumping_is_unavailable_and_filters_are_not_variables() {
        assert_eq!(
            render(
                "{{ debug() }}",
                Part::Subject,
                &json!({"actionUrl":"secret-link"}),
                limits()
            ),
            Err(Error::Render)
        );
        assert_eq!(
            undeclared_variables("{{ debug() }}").unwrap(),
            BTreeSet::from(["debug".into()])
        );
        assert_eq!(
            undeclared_variables("{{ value|upper }}").unwrap(),
            BTreeSet::from(["value".into()])
        );
    }

    #[test]
    fn subjects_refuse_literal_or_interpolated_line_breaks() {
        for source in ["Hello\rworld", "Hello\nworld", "{{ name }}"] {
            assert_eq!(
                render(source, Part::Subject, &json!({"name":"Ada\r\nBcc: secret"}), limits()),
                Err(Error::SubjectLineBreak)
            );
        }
    }

    #[test]
    fn output_limit_counts_utf8_bytes_and_stops_in_loop() {
        let bounded = Limits {
            max_bytes: 4,
            ..limits()
        };
        assert_eq!(render("éé", Part::Text, &json!({}), bounded).unwrap().expose(), "éé");
        assert_eq!(render("ééé", Part::Text, &json!({}), bounded), Err(Error::Output));
        assert_eq!(
            render(
                "{% for n in rows %}12345{% endfor %}",
                Part::Text,
                &json!({"rows":[1,2,3]}),
                bounded
            ),
            Err(Error::Output)
        );
    }

    #[test]
    fn native_filter_inputs_are_bounded_before_execution() {
        assert_eq!(
            render(
                "{{ value|upper }}",
                Part::Text,
                &json!({"value":"x".repeat(MAX_CONTEXT_BYTES)}),
                limits()
            ),
            Err(Error::Input)
        );
        assert_eq!(
            render(&"x".repeat(MAX_SOURCE_BYTES + 1), Part::Text, &json!({}), limits()),
            Err(Error::Input)
        );
        assert_eq!(
            render(
                "{{ value|trim|upper|lower|length }}",
                Part::Text,
                &json!({"value":" Ada "}),
                limits()
            )
            .unwrap()
            .expose(),
            "3"
        );
    }

    #[test]
    fn native_allocation_and_capture_operations_are_refused_before_evaluation() {
        for source in [
            "{{ range(1000000000)|list|length }}",
            "{{ 'x'|center(1000000000) }}",
            "{{ 'x' * 1000000000 }}",
            "{{ [1] * 1000000000 }}",
            "{% set x %}{% for n in rows %}huge{% endfor %}{% endset %}",
            "{% filter upper %}capture{% endfilter %}",
            "{% autoescape false %}{{ secret }}{% endautoescape %}",
        ] {
            assert!(undeclared_variables(source).is_err(), "{source}");
            assert!(render(source, Part::Text, &json!({}), limits()).is_err());
        }
        assert_eq!(
            render("{{ range(1000000000) }}", Part::Text, &json!({}), limits()),
            Err(Error::Render)
        );
        assert!(undeclared_variables("Literal * + ~ and {{ value }} {# {{ 'x' * 999999 }} #}").is_ok());
    }

    #[test]
    fn fuel_stops_non_output_work_and_errors_never_expose_context() {
        let bounded = Limits { fuel: 20, ..limits() };
        assert_eq!(
            render(
                "{% for n in rows %}{% if n == 0 %}{% endif %}{% endfor %}",
                Part::Text,
                &json!({"rows":vec![1; 1000]}),
                bounded
            ),
            Err(Error::Fuel)
        );
        let failure = render(
            "{{ secret.missing }}",
            Part::Text,
            &json!({"secret":"credential-value"}),
            limits(),
        )
        .unwrap_err();
        assert!(!format!("{failure:?} {failure}").contains("credential-value"));
        let output = render(
            "{{ secret }}",
            Part::Text,
            &json!({"secret":"credential-value"}),
            limits(),
        )
        .unwrap();
        assert_eq!(format!("{output:?}"), "<redacted>");
    }
}
