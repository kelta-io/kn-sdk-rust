//! The checks' ids, in the order the kit runs them (kn-dev spec p4/10 C30).
//!
//! The order is the spec's list, with one exception it states itself:
//! `lifecycle.uninstalled-forgets` runs last, since it forgets the install. `auth.jwks-down-unknown-kid`
//! follows `auth.unknown-kid-refetches` (spec §9 row 7).

/// The static checks (C28): what `kn-conformance version` runs, and the first step of `run`.
pub const VERSION: [&str; 8] = [
    "version.manifest-schema",
    "version.digests",
    "version.package-document",
    "version.module-routes",
    "version.settings",
    "version.tool-rows",
    "version.no-ui",
    "version.wasm-components",
];

/// The checks that call a module (C30), in their running order.
pub const CALLS: &[&str] = &[
    "auth.valid",
    "auth.tampered-body",
    "auth.tampered-method",
    "auth.tampered-url",
    "auth.tampered-query",
    "auth.tampered-content-type",
    "auth.tampered-idempotency-key",
    "auth.tampered-access-token",
    "auth.expired",
    "auth.future-iat",
    "auth.long-lifetime",
    "auth.replayed-jti",
    "auth.alg-none",
    "auth.alg-hs256",
    "auth.typ",
    "auth.crit",
    "auth.no-kid",
    "auth.other-audience",
    "auth.other-issuer",
    "auth.kpv",
    "auth.unknown-kid-refetches",
    "auth.jwks-down-unknown-kid",
    "auth.route-claim-missing",
    "auth.route-claim-elsewhere",
    "auth.unknown-install",
    "lifecycle.installed",
    "lifecycle.repeat",
    "lifecycle.stale-sequence",
    "lifecycle.disabled-no-token",
    "action.answer-shape",
    "action.idempotent",
    "action.async-202-only-with-task",
    "action.async-completes",
    "job.answer-shape",
    "job.idempotent",
    "event.delivered",
    "event.idempotent",
    "event.unknown-subscription",
    "port.answer-shape",
    "port.idempotent",
    "connector.envelope-validated",
    "connector.idempotent-replay",
    "connector.key-conflict",
    "connector.error-names",
    "connector.timeout-inside",
    "connector.no-canary",
    "connector.inbound-fields",
    "health.ok",
    "route.raw-body",
    "route.ui-claim",
    "route.acts-for",
    "route.principal-token",
    "route.principal-token-binding",
    "route.principal-token-undeclared",
    "route.answer-media",
    "route.sse-stream",
    "route.ws-handshake",
    "token.only-to-the-api",
    "lifecycle.uninstalled-forgets",
];

/// Every check id, in running order: [`VERSION`], then [`CALLS`].
pub fn all() -> impl Iterator<Item = &'static str> {
    VERSION.iter().chain(CALLS.iter()).copied()
}

/// `true` when `id` is a check's id.
pub fn is_check(id: &str) -> bool {
    all().any(|known| known == id)
}

/// Which checks run: every one, or `--only`'s, less `--skip`'s (C27).
#[derive(Clone, Debug, Default)]
pub struct Selection {
    only: Vec<String>,
    skip: Vec<String>,
}

impl Selection {
    /// The selection of `--only` (empty: every check) and `--skip`.
    ///
    /// # Errors
    /// An id that is no check's, named in the message.
    pub fn new(only: Vec<String>, skip: Vec<String>) -> Result<Self, String> {
        for id in only.iter().chain(&skip) {
            if !is_check(id) {
                return Err(format!("no check is called '{id}'"));
            }
        }
        Ok(Self { only, skip })
    }

    /// `true` when the check `id` runs.
    pub fn runs(&self, id: &str) -> bool {
        (self.only.is_empty() || self.only.iter().any(|only| only == id)) && !self.skip.iter().any(|skip| skip == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_match_the_report_pattern() {
        let ids: Vec<&str> = all().collect();
        assert_eq!(ids.len(), 67);
        assert_eq!(CALLS.len(), 59);
        for (i, id) in ids.iter().enumerate() {
            assert!(!ids[..i].contains(id), "{id} repeats");
            let (group, rest) = id.split_once('.').unwrap_or_default();
            assert!(
                !group.is_empty() && group.bytes().all(|b| b.is_ascii_lowercase()),
                "{id}"
            );
            assert!(
                rest.split('-')
                    .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())),
                "{id}"
            );
        }
        assert_eq!(ids.last(), Some(&"lifecycle.uninstalled-forgets"));
    }
}
