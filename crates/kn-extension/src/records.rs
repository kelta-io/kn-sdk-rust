//! Record reads as the install's service principal, inside the write's transaction
//! (`kn:extension/records`). A capability reads only the collections its `reads` declares.
//!
//! A record is its JSON:API `attributes` object plus `id`, in wire form. A host function never
//! traps the guest: a read that cannot run answers a [`ReadError`], and the guest decides.

use std::fmt;

use serde_json::Value;

use crate::bindings::kn::extension::records as host;

/// Why a read did not run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// The calling capability's `reads` does not name this collection.
    NotDeclared,
    /// The install's principal may not read this collection.
    Forbidden,
    /// The call's read limits are spent.
    LimitExceeded,
    /// The filter does not parse; the text says why.
    InvalidFilter(String),
    /// The read could not run now.
    Unavailable,
}

impl ReadError {
    /// The case's WIT name: `not-declared`, `forbidden`, `limit-exceeded`, `invalid-filter` or
    /// `unavailable`.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::NotDeclared => "not-declared",
            Self::Forbidden => "forbidden",
            Self::LimitExceeded => "limit-exceeded",
            Self::InvalidFilter(_) => "invalid-filter",
            Self::Unavailable => "unavailable",
        }
    }
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFilter(why) => write!(f, "invalid-filter: {why}"),
            other => f.write_str(other.name()),
        }
    }
}

impl std::error::Error for ReadError {}

impl From<host::ReadError> for ReadError {
    fn from(error: host::ReadError) -> Self {
        match error {
            host::ReadError::NotDeclared => Self::NotDeclared,
            host::ReadError::Forbidden => Self::Forbidden,
            host::ReadError::LimitExceeded => Self::LimitExceeded,
            host::ReadError::InvalidFilter(why) => Self::InvalidFilter(why),
            host::ReadError::Unavailable => Self::Unavailable,
        }
    }
}

/// The platform sends valid JSON; text that does not parse reads as `null`.
fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

/// One record by id; none when it does not exist or the principal cannot see it.
///
/// # Errors
///
/// The [`ReadError`] the platform answers.
pub fn get(collection: &str, id: &str) -> Result<Option<Value>, ReadError> {
    match host::get(collection, id) {
        Ok(record) => Ok(record.as_deref().map(json)),
        Err(error) => Err(error.into()),
    }
}

/// Up to `limit` records matching `filter`, in id order. `filter` is the record list's
/// `filter[…]` query parameters, URL-encoded and joined with `&`
/// (`filter[status]=open&filter[total][gt]=10`); an empty filter matches every record. The
/// platform clamps `limit`.
///
/// # Errors
///
/// The [`ReadError`] the platform answers.
pub fn find(collection: &str, filter: &str, limit: u32) -> Result<Vec<Value>, ReadError> {
    match host::find(collection, filter, limit) {
        Ok(records) => Ok(records.iter().map(|record| json(record)).collect()),
        Err(error) => Err(error.into()),
    }
}
