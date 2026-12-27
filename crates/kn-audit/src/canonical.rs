//! RFC 8785 (JCS) for the audit leaf (kn-dev spec p10/19 R22): members sorted by UTF-16 code
//! unit, no whitespace, strings escaped as ECMAScript's `JSON.stringify`, numbers as ECMAScript
//! prints them. The same function the leaf writer, the verifier and the offline tool share.

use serde_json::Value;

/// The RFC 8785 form of `value`.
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
    use serde_json::json;

    use super::jcs;

    #[test]
    fn sorts_by_utf16_and_escapes() {
        let value = json!({"b": [1, true, null], "a": "x\n\"", "\u{20ac}": 1, "\u{1f600}": 2, "\r": 0});
        assert_eq!(
            jcs(&value),
            "{\"\\r\":0,\"a\":\"x\\n\\\"\",\"b\":[1,true,null],\"\u{20ac}\":1,\"\u{1f600}\":2}"
        );
    }

    #[test]
    fn numbers_print_as_ecmascript() {
        assert_eq!(jcs(&json!(1.5)), "1.5");
        assert_eq!(jcs(&json!(2.0)), "2");
        assert_eq!(jcs(&json!(1e21)), "1e+21");
        assert_eq!(jcs(&json!(-0.0)), "0");
    }
}
