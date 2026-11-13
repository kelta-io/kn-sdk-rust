//! Log lines for the platform operator (`kn:extension/log`). The platform caps lines and bytes per
//! call and drops the rest. A line never reaches the caller of the write.

use crate::bindings::kn::extension::log as host;

pub use host::Level;

/// Writes one line at `level`.
pub fn write(level: Level, message: &str) {
    host::write(level, message);
}

/// Writes one line at `debug`.
pub fn debug(message: &str) {
    write(Level::Debug, message);
}

/// Writes one line at `info`.
pub fn info(message: &str) {
    write(Level::Info, message);
}

/// Writes one line at `warn`.
pub fn warn(message: &str) {
    write(Level::Warn, message);
}

/// Writes one line at `error`.
pub fn error(message: &str) {
    write(Level::Error, message);
}
