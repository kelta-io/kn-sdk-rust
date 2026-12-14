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

/// `details.source` of `delegated-token.issued` (kn-dev spec p5/01 C18): the kind of the caller's
/// credential the token was minted from, never its `jti` or id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct DelegationSource {
    /// `access-token` or `pat`.
    #[serde(rename = "type")]
    pub source_type: String,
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
        /// On a federated sign-in (`method` `federation`): the `oidc-providers` row's name (kn-dev
        /// spec p5/06 C17).
        #[serde(skip_serializing_if = "Option::is_none")] provider: Option<String>,
        /// On a federated sign-in that provisioning wrote (kn-dev spec p5/07 C14): `created` or
        /// `updated`.
        #[serde(skip_serializing_if = "Option::is_none")] provisioned: Option<String>,
        /// On `method` `magic-link`: the redeemed sign-in link's purpose (kn-dev spec p5/10 C17).
        #[serde(skip_serializing_if = "Option::is_none")] purpose: Option<String>,
        /// The connected app of a headless request (kn-dev spec p5/11 C11).
        #[serde(skip_serializing_if = "Option::is_none")] client_id: Option<String>,
        /// `true` on a link-code redeemed at the token endpoint (kn-dev spec p5/11); absent otherwise.
        #[serde(skip_serializing_if = "Option::is_none")] headless: Option<bool>,
        forced_change: bool,
        /// The second factor of the sign-in (kn-dev spec p5/05 C15): `totp`, `recovery-code`,
        /// `enrolled` or `idp`; absent when the rule asked for none.
        #[serde(skip_serializing_if = "Option::is_none")] second_factor: Option<String>,
        /// With `second_factor` `recovery-code`: the user's unused codes left.
        #[serde(skip_serializing_if = "Option::is_none")] recovery_codes_left: Option<u32>,
    }
    /// `sign-in.failed`; `coalescing` and `repeats` except on `wrong-password`.
    "sign-in.failed" => SignInFailed {
        reason: String,
        /// A federated sign-in's `oidc-providers` row (kn-dev spec p5/06 C17).
        #[serde(skip_serializing_if = "Option::is_none")] provider: Option<String>,
        /// The `auth-methods` row, when known (kn-dev spec p5/06 C17).
        #[serde(skip_serializing_if = "Option::is_none")] auth_method: Option<String>,
        /// On `idp-error`: the provider's RFC 6749 §4.1.2.1 code, else `other`.
        #[serde(skip_serializing_if = "Option::is_none")] idp_error: Option<String>,
        /// On `id-token-invalid`: the first failed ID token check (kn-dev spec p5/06 C9).
        #[serde(skip_serializing_if = "Option::is_none")] check: Option<String>,
        /// On a provisioning refusal: core's error code (kn-dev spec p5/07 → Refusals).
        #[serde(skip_serializing_if = "Option::is_none")] code: Option<String>,
        /// On `PROVISIONING_CONDITION`: the failed condition's claim pointer, never its value.
        #[serde(skip_serializing_if = "Option::is_none")] claim: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")] coalescing: Option<Coalescing>,
        #[serde(skip_serializing_if = "Option::is_none")] repeats: Option<u64>,
    }
    /// `account.locked`.
    "account.locked" => AccountLocked { failed_attempts: u32, locked_until: String }
    /// `mfa.enrolled` (kn-dev spec p5/05 C15): the factor's kind, the recovery codes made, the
    /// `auth-methods` row whose rule asked for it.
    "mfa.enrolled" => MfaEnrolled { kind: String, recovery_codes: u32, auth_method: String }
    /// `mfa.locked` (kn-dev spec p5/05 C7, C15): the failures that locked it, the locks in a row,
    /// the end (RFC 3339), and whether the lock notice was staged.
    "mfa.locked" => MfaLocked { failed_attempts: u32, lock_count: u32, locked_until: String, notice_staged: bool }
    /// `mfa.reset` (kn-dev spec p5/05 C11, C15): the user's live sessions it ended.
    "mfa.reset" => MfaReset { sessions_ended: u32 }
    /// `account.unlocked` (kn-dev spec p5/04 C10, C14): whether the account was locked.
    "account.unlocked" => AccountUnlocked {
        was_locked: bool,
        /// `PASSWORD_RESET` when a self-service reset cleared the lock (kn-dev spec p5/03 C7).
        #[serde(skip_serializing_if = "Option::is_none")] via: Option<String>,
    }
    /// `password.expired` (kn-dev spec p5/04 C8, C14): when the expired password was set (RFC 3339).
    "password.expired" => PasswordExpired { password_set_at: String }
    /// `session.ended`.
    "session.ended" => SessionEnded { sessions: u32, grants_revoked: u32 }
    /// `token.reuse-detected`.
    "token.reuse-detected" => TokenReuseDetected { client_id: String, grants_revoked: u32 }
    /// `token.dpop-mismatch` (kn-dev spec p8/03 R8): a bound family's live token with another
    /// key's proof; its grant revoked.
    "token.dpop-mismatch" => TokenDpopMismatch { client_id: String, grants_revoked: u32 }
    /// `session.assignment-switched` (kn-dev spec p9/02 R22): the client, and the old and new
    /// assignment ids of the rebound grant.
    "session.assignment-switched" => SessionAssignmentSwitched {
        client_id: String,
        from_assignment: Uuid,
        to_assignment: Uuid,
    }
    /// `device-session.revoked` (kn-dev spec p8/03 R22): `reason` `user` or `admin`.
    "device-session.revoked" => DeviceSessionRevoked { client_id: String, reason: String }
    /// `user.signed-out-everywhere` (kn-dev spec p8/03 R23).
    "user.signed-out-everywhere" => UserSignedOutEverywhere { grants_revoked: u32, sessions_ended: u32, by_admin: bool }
    /// `device-authorization.approved` (kn-dev spec p8/03 R17).
    "device-authorization.approved" => DeviceAuthorizationApproved { client_id: String }
    /// `device-authorization.denied` (kn-dev spec p8/03 R17).
    "device-authorization.denied" => DeviceAuthorizationDenied { client_id: String }
    /// `password.changed`.
    "password.changed" => PasswordChanged {
        forced: bool,
        initial: bool,
        sessions_ended: u32,
        /// `PASSWORD_RESET` when a mailed reset link set it (kn-dev spec p5/03 C15).
        #[serde(skip_serializing_if = "Option::is_none")] via: Option<String>,
    }
    /// `password.change-failed`.
    "password.change-failed" => PasswordChangeFailed { reason: String }
    /// `claim-link.created`.
    "claim-link.created" => ClaimLinkCreated {
        expires_at: String,
        /// The sign-in link's purpose (kn-dev spec p5/10 C17).
        #[serde(skip_serializing_if = "Option::is_none")] purpose: Option<String>,
        /// The connected app of a headless request (kn-dev spec p5/11 C11).
        #[serde(skip_serializing_if = "Option::is_none")] client_id: Option<String>,
    }
    /// `claim-link.redeemed`.
    "claim-link.redeemed" => ClaimLinkRedeemed {
        /// The sign-in link's purpose (kn-dev spec p5/10 C17).
        #[serde(skip_serializing_if = "Option::is_none")] purpose: Option<String>,
        /// The connected app of a headless request (kn-dev spec p5/11 C11).
        #[serde(skip_serializing_if = "Option::is_none")] client_id: Option<String>,
    }
    /// `claim-link.revoked`.
    "claim-link.revoked" => ClaimLinkRevoked {
        reason: String,
        /// The sign-in link's purpose (kn-dev spec p5/10 C17).
        #[serde(skip_serializing_if = "Option::is_none")] purpose: Option<String>,
        /// The connected app of a headless request (kn-dev spec p5/11 C11).
        #[serde(skip_serializing_if = "Option::is_none")] client_id: Option<String>,
    }
    /// `claim-link.redeem-failed`.
    "claim-link.redeem-failed" => ClaimLinkRedeemFailed {
        reason: String,
        /// The link's purpose, when the link is known (kn-dev spec p5/10 C17).
        #[serde(skip_serializing_if = "Option::is_none")] purpose: Option<String>,
        /// The connected app of a headless request (kn-dev spec p5/11 C11).
        #[serde(skip_serializing_if = "Option::is_none")] client_id: Option<String>,
        coalescing: Coalescing,
        #[serde(skip_serializing_if = "Option::is_none")] repeats: Option<u64>,
    }
    /// `password-reset.refused` (kn-dev spec p5/03): a forgot-password request that sent nothing;
    /// coalesced like `sign-in.failed`.
    "password-reset.refused" => PasswordResetRefused {
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")] coalescing: Option<Coalescing>,
        #[serde(skip_serializing_if = "Option::is_none")] repeats: Option<u64>,
    }
    /// `portal-signup.refused` (kn-dev spec p5/11 C11): a signup request that sent nothing;
    /// coalesced like `sign-in.failed`.
    "portal-signup.refused" => PortalSignupRefused {
        reason: String,
        /// The connected app of a headless request (kn-dev spec p5/11 C11).
        #[serde(skip_serializing_if = "Option::is_none")] client_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")] coalescing: Option<Coalescing>,
        #[serde(skip_serializing_if = "Option::is_none")] repeats: Option<u64>,
    }
    /// `portal-signup.completed` (kn-dev spec p5/11 C11): the app the user signed up through.
    "portal-signup.completed" => PortalSignupCompleted { client_id: String }
    /// `bot-challenge.failed` (kn-dev spec p5/11 → Bot challenge): the reason and the headless
    /// route; coalesced like `sign-in.failed`. Never the solution.
    "bot-challenge.failed" => BotChallengeFailed {
        reason: String,
        route: String,
        /// The connected app of a headless request (kn-dev spec p5/11 C11).
        #[serde(skip_serializing_if = "Option::is_none")] client_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")] coalescing: Option<Coalescing>,
        #[serde(skip_serializing_if = "Option::is_none")] repeats: Option<u64>,
    }
    /// `email.verification-requested` (kn-dev spec p5/03 C11).
    "email.verification-requested" => EmailVerificationRequested {}
    /// `email.verified` (kn-dev spec p5/03 C9): the purpose of the redeemed mailed link.
    "email.verified" => EmailVerified { via: String }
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
    /// `tenant.created`; `parentTenantId` names a sandbox's parent (kn-dev spec p6/03 N4).
    "tenant.created" => TenantCreated {
        #[serde(skip_serializing_if = "Option::is_none")] parent_tenant_id: Option<Uuid>,
    }
    /// `sandbox.created` (kn-dev spec p6/03 → Events): the target is the sandbox tenant.
    "sandbox.created" => SandboxCreated { sandbox_id: Uuid }
    /// `sandbox.failed`: the row's failure code, never its detail.
    "sandbox.failed" => SandboxFailed { sandbox_id: Uuid, failure_code: String }
    /// `sandbox.refreshed`: the sandbox's `config-applies` id of the refresh.
    "sandbox.refreshed" => SandboxRefreshed { sandbox_id: Uuid, apply_id: Uuid }
    /// `sandbox.archived`.
    "sandbox.archived" => SandboxArchived { sandbox_id: Uuid }
    /// `egress-host.approved` (kn-dev spec p6/10 C17): the host and port now approved.
    "egress-host.approved" => EgressHostApproved { host: String, port: u16 }
    /// `egress-host.removed`: the host and port no longer approved.
    "egress-host.removed" => EgressHostRemoved { host: String, port: u16 }
    /// `org-node.created` (kn-dev spec p9/01 R22): the new node's parent (`None` for the root) and
    /// type. Never its name or `externalKey`.
    "org-node.created" => OrgNodeCreated { parent_id: Option<Uuid>, node_type: String }
    /// `org-node.moved`: the old and new parents, and the moved subtree's node count.
    "org-node.moved" => OrgNodeMoved { old_parent_id: Uuid, new_parent_id: Uuid, moved_nodes: i64 }
    /// `org-node.retyped`: the old and new type names.
    "org-node.retyped" => OrgNodeRetyped { old_type: String, new_type: String }
    /// `org-node.status-changed`: the old and new status.
    "org-node.status-changed" => OrgNodeStatusChanged { old_status: String, new_status: String }
    /// `org-node.updated`: which of `name`, `description` and `externalKey` changed, never a value.
    "org-node.updated" => OrgNodeUpdated { fields: Vec<String> }
    /// `org-node.deleted`: the deleted node's parent and type.
    "org-node.deleted" => OrgNodeDeleted { parent_id: Uuid, node_type: String }
    /// `org-assignment.created` (kn-dev spec p9/02 R9): the user, node and profile ids, never a
    /// name.
    "org-assignment.created" => OrgAssignmentCreated { user: Uuid, org_node: Uuid, profile: Uuid }
    /// `org-assignment.updated`: the ids (the new profile), which of `profile` and `status`
    /// changed, and the status after a status change.
    "org-assignment.updated" => OrgAssignmentUpdated {
        user: Uuid,
        org_node: Uuid,
        profile: Uuid,
        fields: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")] status: Option<String>,
    }
    /// `org-assignment.deleted`: the removed assignment's ids.
    "org-assignment.deleted" => OrgAssignmentDeleted { user: Uuid, org_node: Uuid, profile: Uuid }
    /// `org-node-domain.added` (kn-dev spec p9/10 R36): the host and its node.
    "org-node-domain.added" => OrgNodeDomainAdded { host: String, org_node: Uuid }
    /// `org-node-domain.verified`: the host and the holding's generation.
    "org-node-domain.verified" => OrgNodeDomainVerified { host: String, generation: i64 }
    /// `org-node-domain.lapsed`: the host and why (`proof-missing`, `taken-over`, `reserved`).
    "org-node-domain.lapsed" => OrgNodeDomainLapsed { host: String, reason: String }
    /// `org-node-domain.expired`: the host and its status when the job deleted it.
    "org-node-domain.expired" => OrgNodeDomainExpired { host: String, status: String }
    /// `org-node-domain.moved`: the host and the old and new nodes.
    "org-node-domain.moved" => OrgNodeDomainMoved { host: String, old_org_node: Uuid, new_org_node: Uuid }
    /// `org-node-domain.removed`: the host and its status when removed.
    "org-node-domain.removed" => OrgNodeDomainRemoved { host: String, status: String }
    /// `org-node-email-domain.added` (kn-dev spec p9/09 R32): the domain, the node and the method
    /// it names, if any.
    "org-node-email-domain.added" => OrgNodeEmailDomainAdded { domain: String, org_node: Uuid, sign_in_method: Option<String> }
    /// `org-node-email-domain.verified`: the domain.
    "org-node-email-domain.verified" => OrgNodeEmailDomainVerified { domain: String }
    /// `org-node-email-domain.lapsed`: the domain and why (`proof-missing`, `reserved`).
    "org-node-email-domain.lapsed" => OrgNodeEmailDomainLapsed { domain: String, reason: String }
    /// `org-node-email-domain.expired`: the domain and its status when the job deleted it.
    "org-node-email-domain.expired" => OrgNodeEmailDomainExpired { domain: String, status: String }
    /// `org-node-email-domain.moved`: the domain and the old and new nodes.
    "org-node-email-domain.moved" => OrgNodeEmailDomainMoved { domain: String, old_org_node: Uuid, new_org_node: Uuid }
    /// `org-node-email-domain.removed`: the domain and its status when removed.
    "org-node-email-domain.removed" => OrgNodeEmailDomainRemoved { domain: String, status: String }
    /// `domain-certificate.issued`: the host, the generation and `notAfter` (RFC 3339).
    "domain-certificate.issued" => DomainCertificateIssued { host: String, generation: i64, not_after: String }
    /// `domain-certificate.renewed`: as `issued`.
    "domain-certificate.renewed" => DomainCertificateRenewed { host: String, generation: i64, not_after: String }
    /// `domain-certificate.failed`: the ACME problem type, never a key or a nonce.
    "domain-certificate.failed" => DomainCertificateFailed { host: String, generation: i64, error_type: String }
    /// `domain-certificate.revocation-failed`: the attempts made.
    "domain-certificate.revocation-failed" => DomainCertificateRevocationFailed { host: String, generation: i64, attempts: i64 }
    /// `domain-certificate.key-read`: the edge call's `jti`, never the key.
    "domain-certificate.key-read" => DomainCertificateKeyRead { host: String, generation: i64, jti: String }
    /// `org-node-invitation.sent` (kn-dev spec p9/07 R36): the ids and whether the email had a
    /// user, never an email or a name.
    "org-node-invitation.sent" => OrgNodeInvitationSent {
        invitation: Uuid,
        binding_node: Uuid,
        org_node: Uuid,
        profile: Uuid,
        user: Uuid,
        existing_user: bool,
    }
    /// `bulk-job.created` (kn-dev spec p6/09 C16): never the file name, a cell or a match value.
    "bulk-job.created" => BulkJobCreated {
        collection: String,
        operation: String,
        format: String,
        rows_total: u64,
        file_bytes: u64,
        dry_run: bool,
    }
    /// `bulk-job.cancelled`: the rows processed before the cancel.
    "bulk-job.cancelled" => BulkJobCancelled { collection: String, operation: String, rows_processed: u64, dry_run: bool }
    /// `bulk-job.finished`: `COMPLETED` or `FAILED`; `errorCode` set with `FAILED` only.
    "bulk-job.finished" => BulkJobFinished {
        status: String,
        error_code: Option<String>,
        rows_succeeded: u64,
        rows_failed: u64,
        dry_run: bool,
    }
    /// `document.generated` (kn-dev spec p6/12 C36): ids and counts only, never a value or the
    /// document's name.
    "document.generated" => DocumentGenerated {
        template: String,
        template_version: u64,
        collection: String,
        record: Uuid,
        page_count: u64,
        byte_size: u64,
        via: String,
    }
    /// `document.downloaded`: the PDF was read.
    "document.downloaded" => DocumentDownloaded { template: String, collection: String, record: Uuid }
    /// `document.viewed`: the page images were read, once per reader and window (C27).
    "document.viewed" => DocumentViewed { template: String, collection: String, record: Uuid }
    /// `document.deleted`: `caller`, `record-deleted`, `collection-deleted` or `retention`.
    "document.deleted" => DocumentDeleted { template: String, collection: String, record: Uuid, reason: String }
    /// `operation-plan.created` (kn-dev spec p8/06 R14): never the body.
    "operation-plan.created" => OperationPlanCreated { plan_id: Uuid, operation: String, request_digest: String, basis_digest: Option<String> }
    /// `operation-plan.withdrawn`.
    "operation-plan.withdrawn" => OperationPlanWithdrawn { plan_id: Uuid, operation: String, request_digest: String, basis_digest: Option<String> }
    /// `operation-plan.expired`.
    "operation-plan.expired" => OperationPlanExpired { plan_id: Uuid, operation: String, request_digest: String, basis_digest: Option<String> }
    /// `operation-plan.reserved`.
    "operation-plan.reserved" => OperationPlanReserved { plan_id: Uuid, operation: String, request_digest: String, basis_digest: Option<String> }
    /// `operation-plan.applied`: the carrying request's status.
    "operation-plan.applied" => OperationPlanApplied {
        plan_id: Uuid,
        operation: String,
        request_digest: String,
        basis_digest: Option<String>,
        status: u16,
        error_codes: Vec<String>,
    }
    /// `operation-plan.failed`: the carrying request's status and at most 20 error codes.
    "operation-plan.failed" => OperationPlanFailed {
        plan_id: Uuid,
        operation: String,
        request_digest: String,
        basis_digest: Option<String>,
        status: u16,
        error_codes: Vec<String>,
    }
    /// `operation-plan.unknown`: a reservation with no outcome in time.
    "operation-plan.unknown" => OperationPlanUnknown { plan_id: Uuid, operation: String, request_digest: String, basis_digest: Option<String> }
    /// `records.ancestor-read` (kn-dev spec p9/06 R57): the collection, the distinct nodes strictly
    /// below the binding's node the answer reached (sorted, capped at
    /// `audit.ancestor-reads.max-nodes`), every such node's count and the rows below. No record
    /// id or value.
    "records.ancestor-read" => RecordsAncestorRead { collection: String, nodes: Vec<Uuid>, node_count: u64, row_count: u64 }
    /// `work.org-context-ended` (kn-dev spec p9/06 R4): `flow-run`, `job` or `bulk-job`, the work's
    /// id, its node and assignment, and R3's reason.
    "work.org-context-ended" => WorkOrgContextEnded { kind: String, id: Uuid, node: Uuid, assignment: Option<Uuid>, reason: String }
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
    /// `module-record.written` (kn-dev spec p5/13 C24): a native module's record write through
    /// core's internal module-record routes; `provenance` is `module:<id>`.
    "module-record.written" => ModuleRecordWritten { provenance: String, collection: String, record_id: Uuid, outcome: String }
    /// `service-token.issued` (kn-dev spec p4/02 C25), coalesced per principal.
    "service-token.issued" => ServiceTokenIssued {
        jti: Uuid,
        expires_at: String,
        #[serde(skip_serializing_if = "Option::is_none")] coalescing: Option<Coalescing>,
        #[serde(skip_serializing_if = "Option::is_none")] repeats: Option<u64>,
    }
    /// `delegated-token.issued` (kn-dev spec p5/01 C18), coalesced per caller, principal and
    /// source type: the install, the kind of source, the last token's `jti` and `exp`.
    "delegated-token.issued" => DelegatedTokenIssued {
        tenant_module: Uuid,
        source: DelegationSource,
        jti: Uuid,
        exp: String,
        #[serde(skip_serializing_if = "Option::is_none")] coalescing: Option<Coalescing>,
        #[serde(skip_serializing_if = "Option::is_none")] repeats: Option<u64>,
    }
    /// `acting-principal-token.issued` (kn-dev spec p5/01 C28), coalesced per caller, principal and
    /// route: the install, the route's key, the token's `jti` and `exp`; never a token.
    "acting-principal-token.issued" => ActingPrincipalTokenIssued {
        tenant_module: Uuid,
        route: String,
        jti: Uuid,
        exp: String,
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
    /// `module-action.called` (kn-dev spec p5/16 C5): a direct call that reached the module: the
    /// install, the outcome, the error's name and the call's duration; never the parameters, the
    /// output or a cause.
    "module-action.called" => ModuleActionCalled {
        tenant_module: Uuid,
        outcome: String,
        error_name: Option<String>,
        duration_ms: u64,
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
    /// `connected-app-principal.created` (kn-dev spec p5/08 C14): the app's service principal, its
    /// service profile and its grants (`permissions` plus `API_ACCESS`), named as
    /// `module-principal.created`'s.
    "connected-app-principal.created" => ConnectedAppPrincipalCreated { app_id: Uuid, name: String, profile_id: Uuid, grants: Vec<String> }
    /// `connected-app-principal.grants-changed`: the grants a `permissions` change added and removed.
    "connected-app-principal.grants-changed" => ConnectedAppPrincipalGrantsChanged { app_id: Uuid, added: Vec<String>, removed: Vec<String> }
    /// `connected-app-principal.suspended`.
    "connected-app-principal.suspended" => ConnectedAppPrincipalSuspended { app_id: Uuid }
    /// `connected-app-principal.resumed`.
    "connected-app-principal.resumed" => ConnectedAppPrincipalResumed { app_id: Uuid }
    /// `connected-app-principal.retired`.
    "connected-app-principal.retired" => ConnectedAppPrincipalRetired { app_id: Uuid }
    /// `connected-app.secret-created` (kn-dev spec p5/08 C22): the secret's id, last 4 characters
    /// and expiry, never the secret or its verifier.
    "connected-app.secret-created" => ConnectedAppSecretCreated { app_id: Uuid, client_id: String, secret_id: Uuid, hint: String, expires_at: String }
    /// `connected-app.secret-deleted`: the same members as `connected-app.secret-created`.
    "connected-app.secret-deleted" => ConnectedAppSecretDeleted { app_id: Uuid, client_id: String, secret_id: Uuid, hint: String, expires_at: String }
    /// `federated-identity.linked` (kn-dev spec p5/06 C17): the link, its provider and the proof.
    /// Never the subject.
    "federated-identity.linked" => FederatedIdentityLinked { federated_identity_id: Uuid, provider: String, via: String }
    /// `federated-identity.unlinked` (kn-dev spec p5/06 C14, C17): `reason` `self` or `admin`.
    "federated-identity.unlinked" => FederatedIdentityUnlinked { federated_identity_id: Uuid, provider: String, reason: String, sessions_ended: u32 }
    /// `federated-user.provisioned` (kn-dev spec p5/07 C14): the provider, the created user's
    /// status and profile name, the skipped attributes. Never a claim value, email or subject.
    /// Kn-dev spec p9/09 R16: a node-bound provider's create also names the email domain's node
    /// and the assignment created there (null without a mapped profile).
    "federated-user.provisioned" => FederatedUserProvisioned {
        provider: String,
        status: String,
        profile: Option<String>,
        skipped: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")] org_node: Option<Uuid>,
        #[serde(skip_serializing_if = "Option::is_none")] assignment: Option<Option<Uuid>>,
    }
    /// `federated-user.remapped` (kn-dev spec p5/07 C14): the changed fields, the profile names
    /// when the profile changed, the skipped attributes.
    "federated-user.remapped" => FederatedUserRemapped {
        provider: String,
        changed: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")] from_profile: Option<Option<String>>,
        #[serde(skip_serializing_if = "Option::is_none")] to_profile: Option<String>,
        skipped: Vec<String>,
        /// Kn-dev spec p9/09 R17: a node-bound provider's reapply, the email domain's node.
        #[serde(skip_serializing_if = "Option::is_none")] org_node: Option<Uuid>,
        /// Kn-dev spec p9/09 R17: the user's assignment at that node, null when none.
        #[serde(skip_serializing_if = "Option::is_none")] assignment: Option<Option<Uuid>>,
    }
    /// `connected-app.token-issued` (kn-dev spec p5/08 C22), coalesced per app and subject: the
    /// last issue's grant, `jti`, grant type, scope and `exp`. Never a token.
    "connected-app.token-issued" => ConnectedAppTokenIssued {
        app_id: Uuid,
        client_id: String,
        grant_id: Uuid,
        jti: Uuid,
        grant_type: String,
        scope: Vec<String>,
        exp: String,
        subject_id: Uuid,
        #[serde(skip_serializing_if = "Option::is_none")] coalescing: Option<Coalescing>,
        #[serde(skip_serializing_if = "Option::is_none")] repeats: Option<u64>,
    }
    /// `connected-app.token-refused` (kn-dev spec p5/08 C22), coalesced per app and reason: the
    /// OAuth error code and the reason.
    "connected-app.token-refused" => ConnectedAppTokenRefused {
        app_id: Uuid,
        client_id: String,
        error: String,
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")] coalescing: Option<Coalescing>,
        #[serde(skip_serializing_if = "Option::is_none")] repeats: Option<u64>,
    }
    /// `connected-app.grant-revoked` (kn-dev spec p5/08 C21): one grant, its user and the reason.
    "connected-app.grant-revoked" => ConnectedAppGrantRevoked { app_id: Uuid, grant_id: Uuid, user_id: Uuid, reason: String }
    /// `connected-app.grants-revoked` (kn-dev spec p5/08 C10, C12): one sweep's reason and count.
    "connected-app.grants-revoked" => ConnectedAppGrantsRevoked { app_id: Uuid, reason: String, count: u64 }
    /// `consent.granted` (kn-dev spec p5/09 C13): the stored scopes, the scopes this approval
    /// added and whether `prompt=consent` asked. An approval that adds nothing is coalesced per
    /// app and user, with `repeats`. A URL client's (kn-dev spec p8/07 C15) has `appId` null and
    /// its `clientName`, `clientHost` and `resource`.
    "consent.granted" => ConsentGranted {
        app_id: Option<Uuid>,
        client_id: String,
        scope: Vec<String>,
        added: Vec<String>,
        prompted: bool,
        #[serde(skip_serializing_if = "Option::is_none")] resource: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")] client_name: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")] client_host: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")] coalescing: Option<Coalescing>,
        #[serde(skip_serializing_if = "Option::is_none")] repeats: Option<u64>,
    }
    /// `consent.denied` (kn-dev spec p5/09 C13): the requested scopes; coalesced per app and user.
    "consent.denied" => ConsentDenied {
        app_id: Option<Uuid>,
        client_id: String,
        scope: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")] resource: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")] client_name: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")] client_host: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")] coalescing: Option<Coalescing>,
        #[serde(skip_serializing_if = "Option::is_none")] repeats: Option<u64>,
    }
    /// `consent.withdrawn` (kn-dev spec p5/09 C12, C13): the withdrawn scopes and the grants it
    /// revoked.
    "consent.withdrawn" => ConsentWithdrawn {
        app_id: Option<Uuid>,
        client_id: String,
        scope: Vec<String>,
        grants_revoked: u64,
        #[serde(skip_serializing_if = "Option::is_none")] resource: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")] client_name: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")] client_host: Option<String>,
    }
    /// `files.attachment.created` (kn-dev spec p6/04 → Events): the parent, the size and no type
    /// yet. No name, link, object key or digest.
    "files.attachment.created" => FilesAttachmentCreated {
        collection: String,
        record: String,
        size: u64,
        content_type: Option<String>,
    }
    /// `files.attachment.stored`: the sniffed type.
    "files.attachment.stored" => FilesAttachmentStored {
        collection: String,
        record: String,
        size: u64,
        content_type: Option<String>,
    }
    /// `files.attachment.deleted`: why (`caller`, `parent-deleted`, `parent-gone`, `expired`,
    /// `type-refused`, `mismatch`).
    "files.attachment.deleted" => FilesAttachmentDeleted {
        collection: String,
        record: String,
        size: u64,
        content_type: Option<String>,
        reason: String,
    }
    /// `files.attachment.download-link-issued`: one download link; never the link.
    "files.attachment.download-link-issued" => FilesAttachmentDownloadLinkIssued {
        collection: String,
        record: String,
        size: u64,
        content_type: Option<String>,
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
            provider: None,
            provisioned: None,
            purpose: None,
            client_id: None,
            headless: None,
            forced_change: false,
            second_factor: None,
            recovery_codes_left: None,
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

    /// Kn-dev spec p5/07 C14: the provisioning reasons and details, the `jit` link, and core's
    /// two entries; none names a claim value, an email or a subject.
    #[test]
    fn provisioning_entries_follow_the_catalog() {
        let entries = file_entries().unwrap();
        let schema = |name: &str| {
            entries
                .iter()
                .find(|e| e.event_type == name)
                .unwrap()
                .details_schema
                .clone()
                .unwrap()
        };
        let failed = schema("sign-in.failed");
        let reasons = failed["properties"]["reason"]["enum"].as_array().unwrap().clone();
        for reason in [
            "pending-activation",
            "provisioning-not-allowed",
            "provisioning-conflict",
            "profile-unmapped",
            "provisioning-refused",
        ] {
            assert!(reasons.iter().any(|r| r == reason), "{reason}");
        }
        let linked = schema("federated-identity.linked");
        assert!(
            linked["properties"]["via"]["enum"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "jit")
        );
        let remapped = FederatedUserRemapped {
            provider: "acme".into(),
            changed: vec!["profileId".into()],
            from_profile: Some(None),
            to_profile: Some("Standard User".into()),
            skipped: vec![],
            org_node: None,
            assignment: None,
        };
        assert_eq!(
            serde_json::to_string(&remapped).unwrap(),
            r#"{"provider":"acme","changed":["profileId"],"fromProfile":null,"toProfile":"Standard User","skipped":[]}"#
        );
        for name in ["federated-user.provisioned", "federated-user.remapped"] {
            let found = crate::catalog::entry(name).unwrap();
            assert_eq!(found.producers, ["kn-core"]);
            let text = schema(name).to_string();
            for word in ["email", "subject", "sub\"", "claimValue"] {
                assert!(!text.contains(word), "{name}: {word}");
            }
        }
    }

    /// Kn-dev spec p5/06 C17: the federation reasons and details, and the link events.
    #[test]
    fn federation_entries_follow_the_catalog() {
        let failed = SignInFailed {
            reason: "id-token-invalid".into(),
            provider: Some("acme".into()),
            auth_method: Some("acme-sso".into()),
            idp_error: None,
            check: Some("aud".into()),
            code: None,
            claim: None,
            coalescing: None,
            repeats: None,
        };
        assert_eq!(
            serde_json::to_string(&failed).unwrap(),
            r#"{"reason":"id-token-invalid","provider":"acme","authMethod":"acme-sso","check":"aud"}"#
        );
        let entries = file_entries().unwrap();
        let schema = |name: &str| {
            entries
                .iter()
                .find(|e| e.event_type == name)
                .unwrap()
                .details_schema
                .clone()
                .unwrap()
        };
        let failed = schema("sign-in.failed");
        for reason in [
            "federation-state-invalid",
            "idp-error",
            "id-token-invalid",
            "grant-holder",
            "link-confirm-failed",
        ] {
            assert!(
                failed["properties"]["reason"]["enum"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r == reason),
                "{reason}"
            );
        }
        for member in ["provider", "authMethod", "idpError", "check"] {
            assert!(failed["properties"].get(member).is_some(), "{member}");
        }
        let succeeded = schema("sign-in.succeeded");
        assert!(
            succeeded["properties"]["method"]["enum"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m == "federation")
        );
        let linked = FederatedIdentityLinked {
            federated_identity_id: Uuid::nil(),
            provider: "acme".into(),
            via: "verified-email".into(),
        };
        assert_eq!(
            serde_json::to_string(&linked).unwrap(),
            r#"{"federatedIdentityId":"00000000-0000-0000-0000-000000000000","provider":"acme","via":"verified-email"}"#
        );
        assert!(
            schema("federated-identity.unlinked")["required"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r == "sessionsEnded")
        );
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
