//! Wire ids (kn-dev spec p10/09 R1-R6): `<prefix>_<body>`, a prefix of three lowercase letters and a
//! body of 22 base-62 characters (`0-9A-Za-z`, ASCII order) holding the UUID's 128 bits big-endian.
//!
//! Storage, tokens, assertions and the internal buses keep UUIDs. A UUID becomes a wire id where a
//! document, frame, message or file leaves a service for a tenant's client, and a wire id becomes a
//! UUID where one enters. Nothing else formats or parses a wire id.

use std::fmt;

use uuid::Uuid;

/// The base-62 alphabet, in ASCII order, so string order of equal-width bodies is numeric order.
const ALPHABET: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
/// Characters in a body: 62^21 < 2^128 < 62^22.
pub const BODY_LEN: usize = 22;
/// Characters in a whole wire id: prefix, `_`, body.
pub const WIRE_LEN: usize = 3 + 1 + BODY_LEN;

/// A validated prefix: exactly three characters of `a-z` (R1).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Prefix([u8; 3]);

impl Prefix {
    /// The prefix `text`, or `None` unless it is exactly three lowercase ASCII letters.
    pub fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        match bytes {
            [a, b, c] if bytes.iter().all(u8::is_ascii_lowercase) => Some(Self([*a, *b, *c])),
            _ => None,
        }
    }

    /// The prefix as text.
    pub fn as_str(&self) -> &str {
        // Three ASCII lowercase letters, checked at construction.
        std::str::from_utf8(&self.0).unwrap_or("")
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Prefix({})", self.as_str())
    }
}

/// Why a string is not the wire id a caller expected (R5, R29).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WireIdError {
    /// Not of the R1 form, or a body above 2^128 - 1 (R3).
    #[error("malformed wire id")]
    Malformed,
    /// Well formed, but of another prefix than the one expected.
    #[error("wire id has prefix {found}, expected {expected}")]
    WrongPrefix {
        /// The prefix the position names.
        expected: Prefix,
        /// The prefix the id carries.
        found: Prefix,
    },
    /// A bare UUID, which no input takes (R26).
    #[error("a bare uuid is not a wire id")]
    BareUuid,
}

impl WireIdError {
    /// The stable `meta.reason` (R21, R22, R29).
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::WrongPrefix { .. } => "wrongIdPrefix",
            Self::BareUuid => "bareUuid",
        }
    }
}

/// Writes `uuid` as a wire id of `prefix` (R2).
pub fn encode(prefix: Prefix, uuid: Uuid) -> String {
    let mut value = uuid.as_u128();
    let mut body = [b'0'; BODY_LEN];
    for slot in body.iter_mut().rev() {
        *slot = ALPHABET[(value % 62) as usize];
        value /= 62;
    }
    let mut out = String::with_capacity(WIRE_LEN);
    out.push_str(prefix.as_str());
    out.push('_');
    out.extend(body.iter().map(|b| *b as char));
    out
}

/// Whether `text` has the R1 shape (not that its body is below 2^128): the display-field lookup of
/// a record path skips such a segment (R25).
pub fn is_wire_shaped(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == WIRE_LEN
        && bytes[..3].iter().all(u8::is_ascii_lowercase)
        && bytes[3] == b'_'
        && bytes[4..].iter().all(u8::is_ascii_alphanumeric)
}

/// Reads a wire id into its prefix and UUID (R3: only the canonical spelling).
pub fn decode(text: &str) -> Result<(Prefix, Uuid), WireIdError> {
    if !is_wire_shaped(text) {
        return Err(if Uuid::try_parse(text).is_ok() {
            WireIdError::BareUuid
        } else {
            WireIdError::Malformed
        });
    }
    let bytes = text.as_bytes();
    let prefix = Prefix([bytes[0], bytes[1], bytes[2]]);
    let mut value: u128 = 0;
    for byte in &bytes[4..] {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'A'..=b'Z' => byte - b'A' + 10,
            _ => byte - b'a' + 36,
        };
        value = value
            .checked_mul(62)
            .and_then(|v| v.checked_add(u128::from(digit)))
            .ok_or(WireIdError::Malformed)?;
    }
    Ok((prefix, Uuid::from_u128(value)))
}

/// Reads a wire id that must carry `expected` (R21, R22, R23).
pub fn decode_as(expected: Prefix, text: &str) -> Result<Uuid, WireIdError> {
    let (found, uuid) = decode(text)?;
    if found == expected {
        Ok(uuid)
    } else {
        Err(WireIdError::WrongPrefix { expected, found })
    }
}

#[cfg(test)]
mod tests;
