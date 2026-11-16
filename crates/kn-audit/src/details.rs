//! The typed `details` of every audit entry. Each type derives its JSON Schema; [`problems_for`]
//! compares each with the catalog's `detailsSchema`, so a producer cannot drift from the catalog.

use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::Serialize;
use uuid::Uuid;

use crate::catalog::file_entries;

/// The phase of a coalesced event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    /// The window's first event.
    First,
    /// The window's closed event.
    Closed,
}

/// `details.coalescing` (spec p2/11 → Window shape).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Coalescing {
    /// The server's window id.
    pub window_id: Uuid,
    /// First or closed.
    pub phase: Phase,
    /// The deadline fixed when the window opened.
    pub window_ends_at: String,
    /// On a closed event: the window's first event.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_event_id: Option<Uuid>,
    /// An aggregate window: it holds no identity.
    #[serde(skip_serializing_if = "is_false")]
    pub aggregate: bool,
    /// The edge knows it lost repeats.
    #[serde(skip_serializing_if = "is_false")]
    pub lost_repeats: bool,
    /// The window has no accepted first phase.
    #[serde(skip_serializing_if = "is_false")]
    pub incomplete: bool,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's signature
fn is_false(value: &bool) -> bool {
    !*value
}

impl Coalescing {
    /// The first event of a window.
    pub fn first(window_id: Uuid, window_ends_at: String, aggregate: bool) -> Self {
        Self {
            window_id,
            phase: Phase::First,
            window_ends_at,
            first_event_id: None,
            aggregate,
            lost_repeats: false,
            incomplete: false,
        }
    }

    /// The closed event of a window.
    pub fn closed(window_id: Uuid, window_ends_at: String, first_event_id: Uuid, aggregate: bool) -> Self {
        Self {
            phase: Phase::Closed,
            first_event_id: Some(first_event_id),
            ..Self::first(window_id, window_ends_at, aggregate)
        }
    }
}

macro_rules! details {
    ($($(#[$doc:meta])* $event:literal => $name:ident { $($(#[$field_meta:meta])* $field:ident : $ty:ty),* $(,)? })*) => {
        $(
            $(#[$doc])*
            #[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
            #[serde(rename_all = "camelCase")]
            pub struct $name {
                $(#[allow(missing_docs)] $(#[$field_meta])* pub $field: $ty,)*
            }
        )*

        /// `(event type, the details type's property names)` of every entry.
        fn declared() -> Vec<(&'static str, BTreeSet<String>)> {
            vec![$(($event, property_names::<$name>()),)*]
        }
    };
}

details! {
    /// `sign-in.succeeded`.
    "sign-in.succeeded" => SignInSucceeded {
        method: String,
        /// The `auth-methods` row the sign-in used (kn-dev spec p5/02 C11); `None` from a producer
        /// older than that slice.
        #[serde(skip_serializing_if = "Option::is_none")] auth_method: Option<String>,
        forced_change: bool,
    }
    /// `sign-in.failed`; `coalescing` and `repeats` except on `wrong-password`.
    "sign-in.failed" => SignInFailed {
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")] coalescing: Option<Coalescing>,
        #[serde(skip_serializing_if = "Option::is_none")] repeats: Option<u64>,
    }
    /// `account.locked`.
    "account.locked" => AccountLocked { failed_attempts: u32, locked_until: String }
    /// `session.ended`.
    "session.ended" => SessionEnded { sessions: u32, grants_revoked: u32 }
    /// `token.reuse-detected`.
    "token.reuse-detected" => TokenReuseDetected { client_id: String, grants_revoked: u32 }
    /// `password.changed`.
    "password.changed" => PasswordChanged { forced: bool, initial: bool, sessions_ended: u32 }
    /// `password.change-failed`.
    "password.change-failed" => PasswordChangeFailed { reason: String }
    /// `claim-link.created`.
    "claim-link.created" => ClaimLinkCreated { expires_at: String }
    /// `claim-link.redeemed`.
    "claim-link.redeemed" => ClaimLinkRedeemed {}
    /// `claim-link.revoked`.
    "claim-link.revoked" => ClaimLinkRevoked { reason: String }
    /// `claim-link.redeem-failed`.
    "claim-link.redeem-failed" => ClaimLinkRedeemFailed {
        reason: String,
        coalescing: Coalescing,
        #[serde(skip_serializing_if = "Option::is_none")] repeats: Option<u64>,
    }
    /// `credential.reset`.
    "credential.reset" => CredentialReset {}
    /// `pat.created`.
    "pat.created" => PatCreated { expires_at: String }
    /// `pat.revoked`.
    "pat.revoked" => PatRevoked { reason: String }
    /// `user.profile-changed`.
    "user.profile-changed" => UserProfileChanged { from: Option<String>, to: Option<String> }
    /// `user.status-changed`.
    "user.status-changed" => UserStatusChanged { from: String, to: String }
    /// `access.denied`.
    "access.denied" => AccessDenied {
        method: String,
        permission: Option<String>,
        auth_method: String,
        coalescing: Coalescing,
        #[serde(skip_serializing_if = "Option::is_none")] repeats: Option<u64>,
    }
    /// `ui.safe-mode.entered` (kn-dev spec p2/41): the actor is the caller.
    "ui.safe-mode.entered" => UiSafeModeEntered {}
    /// `vault-credential.created` (kn-dev spec p3/05 C19): a tenant credential was created.
    "vault-credential.created" => VaultCredentialCreated { credential_type: String, secret_set: bool, properties: serde_json::Value }
    /// `vault-credential.updated`: the changed item attributes and the properties after the write.
    "vault-credential.updated" => VaultCredentialUpdated { changed: Vec<String>, properties: serde_json::Value }
    /// `vault-credential.secret-set`.
    "vault-credential.secret-set" => VaultCredentialSecretSet {}
    /// `vault-credential.secret-cleared`: `explicit`, `binding-changed` or `unopenable`.
    "vault-credential.secret-cleared" => VaultCredentialSecretCleared { reason: String }
    /// `vault-credential.deleted`.
    "vault-credential.deleted" => VaultCredentialDeleted { credential_type: String }
    /// `vault-credential.tested`.
    "vault-credential.tested" => VaultCredentialTested { status: String, code: String }
    /// `vault-credential.read`, coalesced per credential, capability and principal. A module's read
    /// (`modules.credential`, kn-dev spec p4/04 C24) has the install's service principal as the
    /// actor, `consumer` `module:<id>`, and the install, the module id and the module's `purpose`.
    "vault-credential.read" => VaultCredentialRead {
        capability: String,
        consumer: String,
        #[serde(skip_serializing_if = "Option::is_none")] tenant_module: Option<Uuid>,
        #[serde(skip_serializing_if = "Option::is_none")] module_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")] purpose: Option<String>,
        coalescing: Coalescing,
        #[serde(skip_serializing_if = "Option::is_none")] repeats: Option<u64>,
    }
    /// `config-git.push-requested` (kn-dev spec p3/15 C14): the target is the push; `via` is
    /// `session` or `pat`; the copied connection's credential name, repository and environment.
    "config-git.push-requested" => ConfigGitPushRequested { via: String, credential: String, repository: String, environment: String }
    /// `config-git.content-sent`: written before the first GitHub call that carries file content.
    "config-git.content-sent" => ConfigGitContentSent { repository: String, branch: String, written: u64, removed: u64 }
    /// `config-git.pushed`: a push committed on its save branch and kept or opened the pull request.
    "config-git.pushed" => ConfigGitPushed {
        repository: String,
        base_branch: String,
        branch: String,
        commit: String,
        pull_request_number: u64,
        written: u64,
        removed: u64,
    }
    /// `audit.retention-applied` (kn-dev spec p3/04 C10): an armed audit sweep's cutoff (RFC 3339)
    /// and the entries it deleted, at least one.
    "audit.retention-applied" => AuditRetentionApplied { cutoff: String, deleted: u64 }
    /// `tenant.created`.
    "tenant.created" => TenantCreated {}
    /// `tenant.status-changed`.
    "tenant.status-changed" => TenantStatusChanged { from: String, to: String }
    /// `platform-admin.granted`.
    "platform-admin.granted" => PlatformAdminGranted { grantee_tenant_id: Uuid }
    /// `platform-admin.revoked`.
    "platform-admin.revoked" => PlatformAdminRevoked { grantee_tenant_id: Uuid }
    /// `platform-credential.created` (kn-dev spec p3/05 C19): a platform credential was created.
    "platform-credential.created" => PlatformCredentialCreated { credential_type: String, secret_set: bool, properties: serde_json::Value }
    /// `platform-credential.updated`: the changed item attributes and the properties after the write.
    "platform-credential.updated" => PlatformCredentialUpdated { changed: Vec<String>, properties: serde_json::Value }
    /// `platform-credential.secret-set`.
    "platform-credential.secret-set" => PlatformCredentialSecretSet {}
    /// `platform-credential.secret-cleared`: `explicit`, `binding-changed` or `unopenable`.
    "platform-credential.secret-cleared" => PlatformCredentialSecretCleared { reason: String }
    /// `platform-credential.deleted`.
    "platform-credential.deleted" => PlatformCredentialDeleted { credential_type: String }
    /// `platform-credential.tested`.
    "platform-credential.tested" => PlatformCredentialTested { status: String, code: String }
    /// `platform-credential.read`, coalesced per credential, capability and principal.
    "platform-credential.read" => PlatformCredentialRead {
        capability: String,
        consumer: String,
        coalescing: Coalescing,
        #[serde(skip_serializing_if = "Option::is_none")] repeats: Option<u64>,
    }
    /// `module-version.fetched` (kn-dev spec p4/01 C20): a tenant admin fetched a version into the
    /// tenant's own store; the target is the version.
    "module-version.fetched" => ModuleVersionFetched { module_id: String, version: String, tier: String, url: String, manifest_sha256: String, bytes: u64 }
    /// `module-version.fetch-failed`: the error code, `MODULE_FETCH_FAILED`'s reason (else `null`)
    /// and the URL's host; no target.
    "module-version.fetch-failed" => ModuleVersionFetchFailed { code: String, reason: Option<String>, host: String }
    /// `module-version.deleted`.
    "module-version.deleted" => ModuleVersionDeleted { module_id: String, version: String }
    /// `platform-module-version.registered` (kn-dev spec p4/01 C20).
    "platform-module-version.registered" => PlatformModuleVersionRegistered { module_id: String, version: String, tier: String, url: String, manifest_sha256: String, bytes: u64 }
    /// `platform-module-version.updated`: withdrawn (`true`) or restored (`false`).
    "platform-module-version.updated" => PlatformModuleVersionUpdated { module_id: String, version: String, withdrawn: bool }
    /// `platform-module-version.deleted`.
    "platform-module-version.deleted" => PlatformModuleVersionDeleted { module_id: String, version: String }
    /// `module-principal.created` (kn-dev spec p4/02 C16): the install's service principal, its
    /// service profile and the consented grants.
    "module-principal.created" => ModulePrincipalCreated { install_id: Uuid, module_id: String, profile_id: Uuid, grants: Vec<String> }
    /// `module-principal.grants-changed`: the grants an upgrade added and removed.
    "module-principal.grants-changed" => ModulePrincipalGrantsChanged { install_id: Uuid, added: Vec<String>, removed: Vec<String> }
    /// `module-principal.suspended`.
    "module-principal.suspended" => ModulePrincipalSuspended { install_id: Uuid }
    /// `module-principal.resumed`.
    "module-principal.resumed" => ModulePrincipalResumed { install_id: Uuid }
    /// `module-principal.retired`.
    "module-principal.retired" => ModulePrincipalRetired { install_id: Uuid }
    /// `service-token.issued` (kn-dev spec p4/02 C25), coalesced per principal.
    "service-token.issued" => ServiceTokenIssued {
        jti: Uuid,
        expires_at: String,
        #[serde(skip_serializing_if = "Option::is_none")] coalescing: Option<Coalescing>,
        #[serde(skip_serializing_if = "Option::is_none")] repeats: Option<u64>,
    }
    /// `module-signing-key.rotated` (kn-dev spec p4/02 C3, C25): the ring's keys, never a private key.
    "module-signing-key.rotated" => ModuleSigningKeyRotated {
        purpose: String,
        emergency: bool,
        reason: Option<String>,
        trigger: String,
        activated_kid: String,
        retired_kid: Option<String>,
        discarded_kids: Vec<String>,
        next_kid: String,
    }
    /// `tenant-module.installed` (kn-dev spec p4/03 C14, C31): what the admin consented to; the
    /// target is the install.
    "tenant-module.installed" => TenantModuleInstalled {
        module_id: String,
        version: String,
        source: String,
        origin: String,
        apply_id: Uuid,
        grants: Vec<String>,
        egress: Vec<String>,
        credentials: Vec<String>,
    }
    /// `tenant-module.upgraded` (kn-dev spec p4/03 C24, C25): each widening as `<kind>:<pointer>`,
    /// and the grants the new version added and removed.
    "tenant-module.upgraded" => TenantModuleUpgraded {
        module_id: String,
        from_version: String,
        to_version: String,
        apply_id: Uuid,
        widened: Vec<String>,
        added: Vec<String>,
        removed: Vec<String>,
    }
    /// `tenant-module.enabled` (kn-dev spec p4/03 C23).
    "tenant-module.enabled" => TenantModuleEnabled { module_id: String, version: String }
    /// `tenant-module.disabled` (kn-dev spec p4/03 C23).
    "tenant-module.disabled" => TenantModuleDisabled { module_id: String, version: String }
    /// `tenant-module.degraded` (kn-dev spec p4/04 C31): the install's breaker opened; `code` is the
    /// last counted failure's.
    "tenant-module.degraded" => TenantModuleDegraded {
        module_id: String,
        version: String,
        code: String,
        consecutive_failures: u64,
    }
    /// `tenant-module.recovered` (kn-dev spec p4/04 C30, C31): a healthy probe closed the breaker.
    "tenant-module.recovered" => TenantModuleRecovered { module_id: String, version: String }
    /// `tenant-module.settings-changed` (kn-dev spec p4/04 C20): the changed keys, never a value.
    "tenant-module.settings-changed" => TenantModuleSettingsChanged {
        module_id: String,
        version: String,
        keys: Vec<String>,
    }
    /// `tenant-module.dead-letter-replayed` (kn-dev spec p4/05 C18): a dead letter of the install's
    /// event deliveries sent to it again.
    "tenant-module.dead-letter-replayed" => TenantModuleDeadLetterReplayed {
        module_id: String,
        version: String,
        subscription: String,
        event_type: String,
        event_id: Option<Uuid>,
    }
    /// `tenant-module.dead-letter-discarded` (kn-dev spec p4/05 C18): a dead letter deleted unsent.
    "tenant-module.dead-letter-discarded" => TenantModuleDeadLetterDiscarded {
        module_id: String,
        version: String,
        subscription: String,
        event_type: String,
        event_id: Option<Uuid>,
    }
    /// `tenant-module.uninstalled` (kn-dev spec p4/03 C27–C29): the package rows removed and kept.
    "tenant-module.uninstalled" => TenantModuleUninstalled {
        module_id: String,
        version: String,
        apply_id: Uuid,
        remove_data: bool,
        removed: u64,
        kept: u64,
    }
    /// `tenant-module.failed` (kn-dev spec p4/03 C21, C22): the `installed` or `upgraded` notice's
    /// code, `MODULE_NOTICE_REFUSED` or `MODULE_NOTICE_UNDELIVERED`.
    "tenant-module.failed" => TenantModuleFailed { module_id: String, version: String, code: String }
    /// `tenant-module.notice-failed` (kn-dev spec p4/03 C22): an `enabled`, `disabled` or
    /// `uninstalled` notice that was refused or not delivered.
    "tenant-module.notice-failed" => TenantModuleNoticeFailed { module_id: String, event: String, code: String }
    /// `tenant-module.apply-refused` (kn-dev spec p4/03 C3): `module_id` is `null` when the request
    /// named nothing the caller can see, `plan_digest` when it sent no well-formed digest.
    "tenant-module.apply-refused" => TenantModuleApplyRefused {
        operation: String,
        module_id: Option<String>,
        plan_digest: Option<String>,
        code: String,
    }
}

fn property_names<T: JsonSchema>() -> BTreeSet<String> {
    let schema = schemars::schema_for!(T);
    schema
        .as_object()
        .and_then(|object| object.get("properties"))
        .and_then(|properties| properties.as_object())
        .map(|properties| properties.keys().cloned().collect())
        .unwrap_or_default()
}

/// Every difference between the details types of `producer`'s entries and the catalog: each
/// repo's `details_schemas_match_catalog` test asserts this is empty.
pub fn problems_for(producer: &str) -> Vec<String> {
    let entries = match file_entries() {
        Ok(entries) => entries,
        Err(e) => return vec![e],
    };
    let declared = declared();
    let mut problems = Vec::new();
    for entry in entries
        .iter()
        .filter(|e| e.audit && e.producers.iter().any(|p| p == producer))
    {
        let name = entry.event_type.as_str();
        let Some((_, rust)) = declared.iter().find(|(event, _)| *event == name) else {
            problems.push(format!("{name}: no details type"));
            continue;
        };
        let catalog: BTreeSet<String> = entry
            .details_schema
            .as_ref()
            .and_then(|schema| schema.get("properties"))
            .and_then(|properties| properties.as_object())
            .map(|properties| properties.keys().cloned().collect())
            .unwrap_or_default();
        if *rust != catalog {
            problems.push(format!("{name}: details type has {rust:?}, the catalog {catalog:?}"));
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn every_producer_matches_the_catalog() {
        for producer in ["kn-core", "kn-identity", "kn-edge"] {
            assert_eq!(problems_for(producer), Vec::<String>::new());
        }
    }

    /// Kn-dev spec p5/02 C11: `authMethod` names the `auth-methods` row; absent when `None`.
    #[test]
    fn sign_in_succeeded_carries_the_auth_method() {
        let with = SignInSucceeded {
            method: "password".into(),
            auth_method: Some("password".into()),
            forced_change: false,
        };
        assert_eq!(
            serde_json::to_string(&with).unwrap(),
            r#"{"method":"password","authMethod":"password","forcedChange":false}"#
        );
        let without = SignInSucceeded {
            auth_method: None,
            ..with
        };
        assert_eq!(
            serde_json::to_string(&without).unwrap(),
            r#"{"method":"password","forcedChange":false}"#
        );
        let entry = file_entries()
            .unwrap()
            .into_iter()
            .find(|e| e.event_type == "sign-in.succeeded")
            .unwrap();
        let schema = entry.details_schema.unwrap();
        assert_eq!(schema["properties"]["authMethod"]["pattern"], "^[a-z][a-z0-9-]*$");
        assert!(!schema["required"].as_array().unwrap().iter().any(|r| r == "authMethod"));
    }

    /// Kn-dev spec p5/02 C12: a password attempt the tenant does not offer.
    #[test]
    fn sign_in_failed_knows_method_not_offered() {
        let entry = file_entries()
            .unwrap()
            .into_iter()
            .find(|e| e.event_type == "sign-in.failed")
            .unwrap();
        let reasons = &entry.details_schema.unwrap()["properties"]["reason"]["enum"];
        assert!(reasons.as_array().unwrap().iter().any(|r| r == "method-not-offered"));
    }

    #[test]
    fn first_and_closed_keep_their_members() {
        let id = Uuid::nil();
        let first = serde_json::to_string(&Coalescing::first(id, "t".into(), false)).unwrap();
        assert_eq!(
            first,
            r#"{"windowId":"00000000-0000-0000-0000-000000000000","phase":"first","windowEndsAt":"t"}"#
        );
        let closed = serde_json::to_value(Coalescing::closed(id, "t".into(), id, true)).unwrap();
        assert_eq!(closed["phase"], "closed");
        assert_eq!(closed["aggregate"], true);
        assert!(closed.get("lostRepeats").is_none());
    }
}
