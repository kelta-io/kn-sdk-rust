use std::fmt;

/// A server-only value: a key, a password, a credential.
///
/// `Secret` has no `Serialize`, `Display` or revealing `Debug` impl, so a secret cannot reach a
/// log line or a response body by accident (agent guide, rule 5). Read it with
/// [`Secret::expose`] at the one place that needs the value.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret<T>(T);

impl<T> Secret<T> {
    /// Wraps a value.
    pub fn new(value: T) -> Self {
        Self(value)
    }

    /// Reads the value. Call it where the value is used, never to log or return it.
    pub fn expose(&self) -> &T {
        &self.0
    }
}

impl<T> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}
