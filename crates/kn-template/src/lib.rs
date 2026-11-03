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
    /// Zero limits cannot be used to disable protection.
    #[error("template limits must be positive")]
    InvalidLimits,
}

fn environment(part: Part, fuel: u64) -> Environment<'static> {
    let mut env = Environment::new();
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
    let env = environment(Part::Text, 1);
    let template = env.template_from_str(source).map_err(syntax)?;
    Ok(template
        .undeclared_variables(false)
        .into_iter()
        .filter(|name| !env.globals().any(|(global, _)| global == name))
        .collect())
}

/// Renders one part without exposing source or context in an error or `Debug` output.
///
/// Callers must bound source and context sizes before invoking this function. The output
/// remains a [`Secret`] until the SMTP adapter explicitly reads it.
pub fn render(source: &str, part: Part, context: &serde_json::Value, limits: Limits) -> Result<Secret<String>, Error> {
    if limits.fuel == 0 || limits.max_bytes == 0 {
        return Err(Error::InvalidLimits);
    }
    let env = environment(part, limits.fuel);
    // Runtime errors must not return parser messages containing tenant template source.
    let template = env.template_from_str(source).map_err(|_| Error::Render)?;
    let mut writer = LimitedWriter {
        bytes: Vec::new(),
        max: limits.max_bytes,
        exceeded: false,
    };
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
    fn context_dumping_is_unavailable_and_builtin_functions_are_not_variables() {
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
        assert!(
            undeclared_variables("{% for n in range(3) %}{{ n }}{% endfor %}")
                .unwrap()
                .is_empty()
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
                "{% for n in range(1000) %}12345{% endfor %}",
                Part::Text,
                &json!({}),
                bounded
            ),
            Err(Error::Output)
        );
    }

    #[test]
    fn fuel_stops_non_output_work_and_errors_never_expose_context() {
        let bounded = Limits { fuel: 20, ..limits() };
        assert_eq!(
            render(
                "{% for n in range(10000) %}{% set x = n + 1 %}{% endfor %}",
                Part::Text,
                &json!({}),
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
