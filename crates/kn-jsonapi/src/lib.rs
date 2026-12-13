//! JSON:API 1.1 for every kn service (spec p2/40, kn-dev `specs/p2/40-jsonapi-conformance.md`).
//!
//! One implementation of the rule "every API route follows JSON:API 1.1 exactly" (agent guide,
//! rule 2), with no I/O of its own:
//!
//! - [`negotiate`]: the checks every API request passes before authentication, routing to a
//!   handler, or reading its body (spec → The rule, as checks, 2): `Accept` (`406`),
//!   `Content-Type` (`415`) and query-parameter admission (`400`), per route [`Policy`]; and
//!   [`Negotiate`], the tower layer that runs them and hands the handler the parsed
//!   [`QueryParams`].
//! - [`document`]: resources, documents and error objects whose constructors keep the spec's
//!   member rules, and [`Rendered`], the one renderer of every answer (`Content-Type:
//!   application/vnd.api+json`, `jsonapi.version` `1.1`, `meta.requestId`).
//! - [`links`]: path-absolute links with the tenant slug, percent-encoded, and pagination
//!   links (spec D8, rule 10).
//! - [`check`]: a validator that lists every rule a document breaks; services use it in tests.

// An error object is the refusal path's value, built once per refused request; boxing it would
// only move the allocation.
#![allow(clippy::result_large_err)]

pub mod check;
pub mod document;
pub mod links;
pub mod negotiate;
mod query;

pub use document::{
    Document, DocumentError, ErrorMeta, ErrorObject, Identifier, Linkage, Relationship, Rendered, Resource, Source,
    errors, render, render_owned,
};
pub use links::{LinkBuilder, page_meta};
pub use negotiate::{Negotiate, Policy, check_accept, check_content_type};
pub use query::{INVALID_QUERY, QueryParams, admit};

/// The JSON:API media type.
pub const MEDIA_TYPE: &str = "application/vnd.api+json";

/// The version every document names in its `jsonapi` member.
pub const VERSION: &str = "1.1";
