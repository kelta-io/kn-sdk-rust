//! The module SDK (kn-dev spec p4/10): a module service on module protocol v2.
//!
//! A module's `main()` builds a [`ModuleConfig`] (C4), packs its version files ([`pack`], C6),
//! registers one handler per declared capability on [`Module::builder`] (C5, C11–C19) and serves
//! the [`axum::Router`] that [`Builder::build`] returns, with [`Module::probe_router`] on its own
//! listener (C8).
//!
//! Every request below the base path runs, in order (C9): the path is one the router serves, else
//! `404`; the body is read up to the endpoint's cap (C20), else `413`; M1–M12 and M14 through
//! [`kn_jose::verify::CallVerifier`]; M13 through the [`installs::InstallStore`] (C21), or on a
//! native module its tenant check, for its own calls and an installed version's (kn-dev spec p5/14
//! C3); the
//! endpoint's shape check; then the handler, once per `Idempotency-Key` (C23).
//!
//! The tenant, the install and the caller come only from the verified claims (R3). The principal
//! token reaches only [`client::PlatformClient`], which borrows the call, so the token is never kept
//! past it (M13, C24).

pub mod actions;
pub mod call;
pub mod client;
pub mod config;
pub mod events;
pub mod health;
pub mod idempotency;
pub mod installs;
pub mod jobs;
pub mod jwks;
pub mod lifecycle;
pub mod module;
pub mod pack;
pub mod ports;
pub mod protocol;
pub mod routes;
pub mod task;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

mod answer;
mod endpoint;
mod router;
mod verify;

pub use call::{Call, RecordRef, RunRef};
pub use client::{ClientError, CredentialRead, PlatformClient, QuotaRefusal, QuotaUsage, etag_of};
pub use config::{Audience, ConfigError, Jwks, ModuleConfig};
pub use module::{BuildError, Builder, Module};
pub use pack::{Packed, VersionFiles};
