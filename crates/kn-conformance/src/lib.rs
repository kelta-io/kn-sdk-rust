//! The module conformance kit (kn-dev spec p4/10 C27–C31, D4, X2).
//!
//! `kn-conformance run` plays the platform against a module under test, in any language: it
//! serves the JWKS and a recording platform API, sends the calls core would send (built with
//! [`kn_module::testing::TestPlatform`], the signer the author's tests use), and checks each
//! answer against the module protocol (C30). `kn-conformance version` runs the static checks on a
//! version alone. Each check prints one terminal line; the JSON report is kn-protocol's
//! `conformance-report.v1` (C31). Keys are generated at start and never written.

pub mod checks;
pub mod cli;
pub mod fixtures;
pub mod kit;
pub mod report;
pub mod ui;
pub mod version;
pub mod wasm;

mod ws;

#[cfg(test)]
mod tests;
