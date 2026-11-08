//! The outbound guard (kn-dev spec p3/05 C18): the one client for every call to a destination a
//! tenant chose (a credential test now; GitHub calls and callouts later).
//!
//! A call is refused unless its URL is `https` without userinfo, on an allowed port, and every
//! address its host resolves to is allowed: each address as itself and, for IPv6, as the IPv4 it
//! embeds, against the denied ranges. An exact `host:port` in the allowed hosts skips the port
//! and address checks for that one destination. The host is resolved once and the client connects
//! only to the checked addresses, so a second lookup (DNS rebinding) cannot reach a blocked one.
//! Proxy variables are ignored, no redirect is followed, TLS is verified against the hostname with
//! the webpki roots plus the optional extra CA file, and connect, total and size limits hold
//! (rule 8). Nothing ambient is sent: no cookies, no default headers.

mod client;
mod policy;
mod roots;

pub use client::{Egress, EgressError, Limits, Lookup, Request, Response, SystemLookup};
pub use policy::{Blocked, Cidr, Policy, PolicyError};
pub use roots::{EXTRA_CA_VAR, Roots, RootsError};
