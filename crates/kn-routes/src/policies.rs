//! The route policies (spec p1/10 → Route check): Cedar text, validated strictly against the
//! route-check schema before `kn migrate` stores it and again when the edge loads it.

use std::str::FromStr as _;
use std::sync::OnceLock;

use cedar_policy::{PolicySet, Schema, ValidationMode, Validator};

/// The route-check schema, a copy of `kn-protocol` `cedar/edge-route.cedarschema`. A change
/// there is copied here in the same release.
pub const SCHEMA_TEXT: &str = include_str!("edge-route.cedarschema");

/// The parsed route-check schema.
pub fn schema() -> &'static Schema {
    static SCHEMA: OnceLock<Schema> = OnceLock::new();
    SCHEMA.get_or_init(|| match Schema::from_cedarschema_str(SCHEMA_TEXT) {
        Ok((schema, _warnings)) => schema,
        // The text is a constant with a test; it cannot fail at run time.
        Err(e) => unreachable!("the route-check schema does not parse: {e}"),
    })
}

/// A refused policy set: every parse or validation diagnostic, one per line.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{}", .0.join("\n"))]
pub struct PolicyRefused(pub Vec<String>);

/// Parses `text` and validates it strictly against [`schema`]. An empty set is refused: Cedar
/// denies by default, so it would deny every authenticated request.
pub fn compile(text: &str) -> Result<PolicySet, PolicyRefused> {
    let set = PolicySet::from_str(text).map_err(|e| PolicyRefused(vec![format!("parse: {e}")]))?;
    if set.policies().next().is_none() {
        return Err(PolicyRefused(vec!["the policy set is empty".into()]));
    }
    let result = Validator::new(schema().clone()).validate(&set, ValidationMode::Strict);
    if result.validation_passed() {
        Ok(set)
    } else {
        Err(PolicyRefused(
            result
                .validation_errors()
                .map(|e| format!("{}: {e}", e.policy_id()))
                .collect(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_parses() {
        assert!(schema().principals().next().is_some());
    }

    #[test]
    fn strict_validation_refuses_unknown_attributes_and_types() {
        assert!(compile("permit (principal, action == Action::\"route\", resource);").is_ok());
        let unknown = "permit (principal, action == Action::\"route\", resource) when { principal.role == \"x\" };";
        assert!(compile(unknown).is_err());
        let wrong_type =
            "permit (principal, action == Action::\"route\", resource) when { principal.platformAdmin == \"yes\" };";
        assert!(compile(wrong_type).is_err());
        assert!(compile("permit (").is_err());
        assert!(compile("").is_err());
    }

    #[test]
    fn tenant_profile_policy_validates_strictly_and_requires_guarded_optional_bindings() {
        let policy = r#"permit(principal, action == Action::"route", resource) when {
            principal has tenant && principal has profile &&
            principal.tenant == Tenant::"tenant-a" &&
            principal.profile.tenant == principal.tenant &&
            principal.profile.permissions.contains("API_ACCESS") &&
            (if resource has permission then principal.profile.permissions.contains(resource.permission) else true)
        };"#;
        let compiled = compile(policy);
        assert!(compiled.is_ok(), "tenant policy validation: {compiled:?}");
        assert!(
            compile(
                r#"permit(principal, action == Action::"route", resource)
            when { principal.profile.permissions.contains("API_ACCESS") };"#
            )
            .is_err()
        );
        assert!(
            compile(
                r#"permit(principal, action == Action::"route", resource)
            when { principal has profile && principal.profile.tenant == "tenant-a" };"#
            )
            .is_err()
        );
    }
}
