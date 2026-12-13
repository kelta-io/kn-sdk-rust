//! Operation plans (kn-dev spec p8/06 R9, R12): the request digest every party computes the same
//! way (core when a plan is drafted and when it is consumed, kn-identity and kn-notify before they
//! reserve one, kn-cli before it sends one), and the header that names a plan.
//!
//! The digest is the lower-case hex SHA-256 of the RFC 8785 (JCS) form of
//! `{tenantId, operation, method, pathTemplate, parameters, body}`:
//! - `tenantId` the URL's tenant id;
//! - `operation` the `operationId`;
//! - `method` and `pathTemplate` the operation's in kn-protocol `generated/agent-tools.json`;
//! - `parameters` every path and query parameter of the request by name, as strings, `slug` and
//!   `tenantSlug` left out (they are the URL's tenant);
//! - `body` the request document as parsed (`null` without one), with `/data/attributes/planDigest`
//!   removed for an operation whose plan has a basis or a digest of its own ([`DIGEST_MEMBER`]).

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// The request header that names the operation plan a request carries out.
pub const HEADER: &str = "kn-operation-plan";

/// The body member a plan-applying operation carries its plan's digest in, left out of the request
/// digest (R11): `/data/attributes/planDigest`.
pub const DIGEST_MEMBER: &str = "planDigest";

/// The path parameters that are the URL's tenant, never a plan parameter (R9).
pub const TENANT_PARAMETERS: [&str; 2] = ["slug", "tenantSlug"];

/// The request digest of one request (module docs).
pub fn request_digest(
    tenant_id: &str,
    operation: &str,
    method: &str,
    path_template: &str,
    parameters: &Map<String, Value>,
    body: &Value,
) -> String {
    let parameters: Map<String, Value> = parameters
        .iter()
        .filter(|(name, _)| !TENANT_PARAMETERS.contains(&name.as_str()))
        .map(|(name, value)| (name.clone(), Value::String(parameter_text(value))))
        .collect();
    let mut body = body.clone();
    if let Some(attributes) = body
        .get_mut("data")
        .and_then(|data| data.get_mut("attributes"))
        .and_then(Value::as_object_mut)
    {
        attributes.remove(DIGEST_MEMBER);
    }
    let subject = serde_json::json!({
        "tenantId": tenant_id,
        "operation": operation,
        "method": method.to_ascii_uppercase(),
        "pathTemplate": path_template,
        "parameters": parameters,
        "body": body,
    });
    let digest = Sha256::digest(jcs(&subject).as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// A parameter value as the string the request carries.
fn parameter_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => jcs(other),
    }
}

/// The RFC 8785 (JCS) form of `value`: members sorted by their UTF-16 code units, no whitespace,
/// strings escaped as ECMAScript's `JSON.stringify` does, numbers as ECMAScript prints them.
pub fn jcs(value: &Value) -> String {
    let mut out = String::new();
    write(&mut out, value);
    out
}

fn write(out: &mut String, value: &Value) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&number(n)),
        Value::String(s) => string(out, s),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(out, item);
            }
            out.push(']');
        }
        Value::Object(members) => {
            let mut keys: Vec<&String> = members.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                string(out, key);
                out.push(':');
                write(out, &members[key]);
            }
            out.push('}');
        }
    }
}

/// A number as ECMAScript's `Number.prototype.toString` prints it (RFC 8785 §3.2.2.3): integers
/// as integers, `-0` as `0`, other values in the shortest form that reads back, with `e+`/`e-`
/// exponents from 1e21 and below 1e-6.
fn number(n: &serde_json::Number) -> String {
    if let Some(i) = n.as_i64() {
        return i.to_string();
    }
    if let Some(u) = n.as_u64() {
        return u.to_string();
    }
    let f = n.as_f64().unwrap_or(0.0);
    if f == 0.0 {
        return "0".to_owned();
    }
    let abs = f.abs();
    if (1e-6..1e21).contains(&abs) {
        if f.fract() == 0.0 {
            return format!("{f:.0}");
        }
        return format!("{f}");
    }
    // Rust's `{:e}` is the shortest round-trip mantissa: `1e21`, `1.5e-7`.
    let text = format!("{f:e}");
    match text.split_once('e') {
        Some((mantissa, exponent)) if !exponent.starts_with('-') => format!("{mantissa}e+{exponent}"),
        _ => text,
    }
}

fn string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use serde_json::json;

    /// RFC 8785's member order and escapes.
    #[test]
    fn jcs_sorts_by_utf16_and_escapes() {
        let value = json!({"b": [1, true, null], "a": "x\n\"", "\u{20ac}": 1, "\u{1f600}": 2, "\r": 0});
        assert_eq!(
            jcs(&value),
            "{\"\\r\":0,\"a\":\"x\\n\\\"\",\"b\":[1,true,null],\"\u{20ac}\":1,\"\u{1f600}\":2}"
        );
    }

    #[test]
    fn jcs_numbers_print_as_ecmascript() {
        assert_eq!(jcs(&json!(1.5)), "1.5");
        assert_eq!(jcs(&json!(2.0)), "2");
        assert_eq!(jcs(&json!(1e21)), "1e+21");
        assert_eq!(jcs(&json!(1.5e-7)), "1.5e-7");
        assert_eq!(jcs(&json!(-0.0)), "0");
    }

    /// R9: the vector kn-cli's `approve.test.ts` and core's `plans_it::digest_is_canonical` also
    /// check; the slug and the digest member never count, a parameter counts as its text.
    #[test]
    fn digest_is_canonical() {
        let parameters = json!({"id": "0193", "slug": "acme", "page[size]": 5});
        let body = json!({"data": {"type": "x", "attributes": {"planDigest": "ab", "b": 1, "a": 2}}});
        let digest = request_digest(
            "t-1",
            "refreshSandbox",
            "post",
            "/api/admin/sandboxes/{id}/refreshes",
            parameters.as_object().unwrap(),
            &body,
        );
        let expected = "{\"body\":{\"data\":{\"attributes\":{\"a\":2,\"b\":1},\"type\":\"x\"}},\"method\":\"POST\",\"operation\":\"refreshSandbox\",\"parameters\":{\"id\":\"0193\",\"page[size]\":\"5\"},\"pathTemplate\":\"/api/admin/sandboxes/{id}/refreshes\",\"tenantId\":\"t-1\"}";
        let hex: String = Sha256::digest(expected.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(digest, hex);
        let other = request_digest(
            "t-1",
            "refreshSandbox",
            "POST",
            "/api/admin/sandboxes/{id}/refreshes",
            parameters.as_object().unwrap(),
            &json!({"data": {"type": "x", "attributes": {"b": 1, "a": 2}}}),
        );
        assert_eq!(digest, other, "the digest member never counts");
    }
}
