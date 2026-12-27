//! The canonical hash of a document (kn-dev spec p10/06 R32): the SHA-256 of its RFC 8785 form,
//! as lowercase hex. A decimal is a string in a document, so no float is ever printed.

use serde_json::Value;
use sha2::{Digest as _, Sha256};

/// The RFC 8785 form of `value`: members sorted by name, no space, integers as digits.
#[must_use]
pub fn canonical(value: &Value) -> String {
    match value {
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Object(members) => {
            let mut keys: Vec<&String> = members.keys().collect();
            // RFC 8785 sorts by UTF-16 code units.
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            let parts: Vec<String> = keys
                .into_iter()
                .map(|key| format!("{}:{}", Value::String(key.clone()), canonical(&members[key])))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        other => other.to_string(),
    }
}

/// The SHA-256 of the canonical form of `value`, 64 lowercase hex characters.
#[must_use]
pub fn of(value: &Value) -> String {
    Sha256::digest(canonical(value).as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
