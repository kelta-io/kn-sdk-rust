//! Rate admission's shared mechanism (kn-dev spec p2/18). kn-edge decides whether a request needs
//! admission and core decides it, from the same settings, so everything both must agree on lives
//! here: the strict policy values ([`policy`]), which rule and keys apply ([`keys`]), the revision
//! that proves they agree, the exact arithmetic ([`gcra`]) and the private wire types ([`wire`]).
//!
//! No floating point touches a rate: a period is a whole number of nanoseconds rounded up, so
//! rounding can only slow a budget, never mint capacity.

pub mod gcra;
pub mod keys;
pub mod policy;
pub mod wire;

pub use gcra::{Admit, Rate, admit};
pub use keys::{
    ClientKey, Key, KeyKind, PreauthFacts, app_key, guest_keys, node_key, preauth_keys, tenant_keys, url_client_request,
};
pub use policy::{GuestPolicy, IpPolicy, PathRule, PolicyError, Share, Surface, TenantPolicy};
