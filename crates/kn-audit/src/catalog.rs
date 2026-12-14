//! The audit entries of the `event-types` catalog, as this crate reads them: an event's scope,
//! lane and producers. `catalog/event-types.v1.yaml` is kn-protocol's list, read in place (a link); the test
//! below fails when the two differ, so the list stays data with one source.

use serde::Deserialize;

/// A share of pending-audit capacity (spec p2/11 → Audit capacity).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lane {
    /// Everything not below, and `containment` entries acted by their own `user`.
    Ordinary,
    /// Actions that end an attacker's access.
    Containment,
    /// Edge reports (core only).
    Intake,
}

impl Lane {
    /// The stored and catalog name.
    pub fn as_str(self) -> &'static str {
        match self {
            Lane::Ordinary => "ordinary",
            Lane::Containment => "containment",
            Lane::Intake => "intake",
        }
    }

    /// From the stored name.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "ordinary" => Some(Lane::Ordinary),
            "containment" => Some(Lane::Containment),
            "intake" => Some(Lane::Intake),
            _ => None,
        }
    }
}

/// Where an audit entry is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// `audit_event` of the tenant.
    Tenant,
    /// `platform_audit_event`.
    Platform,
}

/// An entry's severity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// INFO.
    Info,
    /// WARN.
    Warning,
}

impl Severity {
    /// The stored name.
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
        }
    }
}

/// One audit entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CatalogEntry {
    /// The event type.
    pub name: &'static str,
    /// The category.
    pub category: &'static str,
    /// The severity.
    pub severity: Severity,
    /// The scope.
    pub scope: Scope,
    /// The lane of a tenant entry.
    pub lane: Option<Lane>,
    /// The services that emit it.
    pub producers: &'static [&'static str],
}

impl CatalogEntry {
    /// Whether `producer` may emit it.
    pub fn produced_by(&self, producer: &str) -> bool {
        self.producers.contains(&producer)
    }
}

/// Every audit entry.
pub const ENTRIES: &[CatalogEntry] = &[
    CatalogEntry {
        name: "sign-in.succeeded",
        category: "sign-in",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "sign-in.failed",
        category: "sign-in",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "account.locked",
        category: "sign-in",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "mfa.enrolled",
        category: "sign-in",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "mfa.locked",
        category: "sign-in",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "mfa.reset",
        category: "user",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "account.unlocked",
        category: "sign-in",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "password.expired",
        category: "sign-in",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "session.ended",
        category: "session",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "token.reuse-detected",
        category: "session",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Containment),
        producers: &["kn-identity"],
    },
    // Kn-dev spec p9/02 R22: a context switch.
    CatalogEntry {
        name: "session.assignment-switched",
        category: "session",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "token.dpop-mismatch",
        category: "session",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Containment),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "device-session.revoked",
        category: "session",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "user.signed-out-everywhere",
        category: "session",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "device-authorization.approved",
        category: "session",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "device-authorization.denied",
        category: "session",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "password.changed",
        category: "credential",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Containment),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "password.change-failed",
        category: "credential",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "claim-link.created",
        category: "credential",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "claim-link.redeemed",
        category: "credential",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "claim-link.revoked",
        category: "credential",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Containment),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "claim-link.redeem-failed",
        category: "credential",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "password-reset.refused",
        category: "credential",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "email.verification-requested",
        category: "credential",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "email.verified",
        category: "credential",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "portal-signup.refused",
        category: "user",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "portal-signup.completed",
        category: "user",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "bot-challenge.failed",
        category: "access",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "credential.reset",
        category: "credential",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "pat.created",
        category: "api-token",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "pat.revoked",
        category: "api-token",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Containment),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "user.profile-changed",
        category: "user",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "user.status-changed",
        category: "user",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Containment),
        producers: &["kn-core", "kn-identity"],
    },
    CatalogEntry {
        name: "access.denied",
        category: "access",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Intake),
        producers: &["kn-edge"],
    },
    CatalogEntry {
        name: "ui.safe-mode.entered",
        category: "ui",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "vault-credential.created",
        category: "vault",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "vault-credential.updated",
        category: "vault",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "vault-credential.secret-set",
        category: "vault",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "vault-credential.secret-cleared",
        category: "vault",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "vault-credential.deleted",
        category: "vault",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "vault-credential.tested",
        category: "vault",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "vault-credential.read",
        category: "vault",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "config-git.push-requested",
        category: "config",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "config-git.content-sent",
        category: "config",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "config-git.pushed",
        category: "config",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "audit.retention-applied",
        category: "audit",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "tenant.created",
        category: "platform",
        severity: Severity::Info,
        scope: Scope::Platform,
        lane: None,
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "tenant.status-changed",
        category: "platform",
        severity: Severity::Warning,
        scope: Scope::Platform,
        lane: None,
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "platform-admin.granted",
        category: "platform",
        severity: Severity::Warning,
        scope: Scope::Platform,
        lane: None,
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "platform-admin.revoked",
        category: "platform",
        severity: Severity::Warning,
        scope: Scope::Platform,
        lane: None,
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "platform-credential.created",
        category: "vault",
        severity: Severity::Info,
        scope: Scope::Platform,
        lane: None,
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "platform-credential.updated",
        category: "vault",
        severity: Severity::Info,
        scope: Scope::Platform,
        lane: None,
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "platform-credential.secret-set",
        category: "vault",
        severity: Severity::Warning,
        scope: Scope::Platform,
        lane: None,
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "platform-credential.secret-cleared",
        category: "vault",
        severity: Severity::Warning,
        scope: Scope::Platform,
        lane: None,
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "platform-credential.deleted",
        category: "vault",
        severity: Severity::Warning,
        scope: Scope::Platform,
        lane: None,
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "platform-credential.tested",
        category: "vault",
        severity: Severity::Info,
        scope: Scope::Platform,
        lane: None,
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "platform-credential.read",
        category: "vault",
        severity: Severity::Info,
        scope: Scope::Platform,
        lane: None,
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "module-version.fetched",
        category: "module",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "module-version.fetch-failed",
        category: "module",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "module-version.deleted",
        category: "module",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "platform-module-version.registered",
        category: "module",
        severity: Severity::Info,
        scope: Scope::Platform,
        lane: None,
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "platform-module-version.updated",
        category: "module",
        severity: Severity::Info,
        scope: Scope::Platform,
        lane: None,
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "platform-module-version.deleted",
        category: "module",
        severity: Severity::Info,
        scope: Scope::Platform,
        lane: None,
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "module-principal.created",
        category: "module",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "module-principal.grants-changed",
        category: "module",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "module-principal.suspended",
        category: "module",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Containment),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "module-principal.resumed",
        category: "module",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "module-principal.retired",
        category: "module",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Containment),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "module-record.written",
        category: "module",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "service-token.issued",
        category: "module",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "delegated-token.issued",
        category: "module",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "acting-principal-token.issued",
        category: "module",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "module-signing-key.rotated",
        category: "module",
        severity: Severity::Warning,
        scope: Scope::Platform,
        lane: None,
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "module-action.called",
        category: "module",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "tenant-module.installed",
        category: "module",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "tenant-module.upgraded",
        category: "module",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "tenant-module.enabled",
        category: "module",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "tenant-module.disabled",
        category: "module",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Containment),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "tenant-module.degraded",
        category: "module",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "tenant-module.recovered",
        category: "module",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "tenant-module.settings-changed",
        category: "module",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "tenant-module.dead-letter-replayed",
        category: "module",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "tenant-module.dead-letter-discarded",
        category: "module",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "tenant-module.uninstalled",
        category: "module",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Containment),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "tenant-module.failed",
        category: "module",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Containment),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "tenant-module.notice-failed",
        category: "module",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "tenant-module.apply-refused",
        category: "module",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "connected-app-principal.created",
        category: "connected-app",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "connected-app-principal.grants-changed",
        category: "connected-app",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "connected-app-principal.suspended",
        category: "connected-app",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Containment),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "connected-app-principal.resumed",
        category: "connected-app",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "connected-app-principal.retired",
        category: "connected-app",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Containment),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "connected-app.secret-created",
        category: "connected-app",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "connected-app.secret-deleted",
        category: "connected-app",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Containment),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "connected-app.token-issued",
        category: "connected-app",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "connected-app.token-refused",
        category: "connected-app",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "connected-app.grant-revoked",
        category: "connected-app",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Containment),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "connected-app.grants-revoked",
        category: "connected-app",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Containment),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "consent.granted",
        category: "connected-app",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "consent.denied",
        category: "connected-app",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "consent.withdrawn",
        category: "connected-app",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Containment),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "federated-identity.linked",
        category: "sign-in",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "federated-identity.unlinked",
        category: "sign-in",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Containment),
        producers: &["kn-identity"],
    },
    CatalogEntry {
        name: "federated-user.provisioned",
        category: "sign-in",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "federated-user.remapped",
        category: "sign-in",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "sandbox.created",
        category: "config",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "sandbox.failed",
        category: "config",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "sandbox.refreshed",
        category: "config",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "sandbox.archived",
        category: "config",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    // Kn-dev spec p6/10 C17: a tenant's approved hosts.
    CatalogEntry {
        name: "egress-host.approved",
        category: "config",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "egress-host.removed",
        category: "config",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    // Kn-dev spec p9/01 R22: a tenant's org tree, one event per changed facet.
    CatalogEntry {
        name: "org-node.created",
        category: "config",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "org-node.moved",
        category: "config",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "org-node.retyped",
        category: "config",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "org-node.status-changed",
        category: "config",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "org-node.updated",
        category: "config",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "org-node.deleted",
        category: "config",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    // Kn-dev spec p9/02 R9: assignments.
    CatalogEntry {
        name: "org-assignment.created",
        category: "config",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "org-assignment.updated",
        category: "config",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "org-assignment.deleted",
        category: "config",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    // Kn-dev spec p9/10 R36: custom domains and their certificates.
    CatalogEntry {
        name: "org-node-domain.added",
        category: "config",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "org-node-domain.verified",
        category: "config",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "org-node-domain.lapsed",
        category: "config",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "org-node-domain.expired",
        category: "config",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "org-node-domain.moved",
        category: "config",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "org-node-domain.removed",
        category: "config",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    // Kn-dev spec p9/09 R32: email domains.
    CatalogEntry {
        name: "org-node-email-domain.added",
        category: "config",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "org-node-email-domain.verified",
        category: "config",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "org-node-email-domain.lapsed",
        category: "config",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "org-node-email-domain.expired",
        category: "config",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "org-node-email-domain.moved",
        category: "config",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "org-node-email-domain.removed",
        category: "config",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "domain-certificate.issued",
        category: "config",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "domain-certificate.renewed",
        category: "config",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "domain-certificate.failed",
        category: "config",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "domain-certificate.revocation-failed",
        category: "config",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "domain-certificate.key-read",
        category: "config",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    // Kn-dev spec p9/07 R36: an invitation to an org node.
    CatalogEntry {
        name: "org-node-invitation.sent",
        category: "config",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    // Kn-dev spec p6/09 C16: bulk record jobs.
    CatalogEntry {
        name: "bulk-job.created",
        category: "record",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "bulk-job.cancelled",
        category: "record",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "bulk-job.finished",
        category: "record",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    // Kn-dev spec p6/12 C36: generated documents.
    CatalogEntry {
        name: "document.generated",
        category: "record",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "document.downloaded",
        category: "record",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "document.viewed",
        category: "record",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "document.deleted",
        category: "record",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    // Kn-dev spec p8/06 R14: operation plans.
    CatalogEntry {
        name: "operation-plan.created",
        category: "config",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "operation-plan.withdrawn",
        category: "config",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "operation-plan.expired",
        category: "config",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "operation-plan.reserved",
        category: "config",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "operation-plan.applied",
        category: "config",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "operation-plan.failed",
        category: "config",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "operation-plan.unknown",
        category: "config",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    // Kn-dev spec p9/06 R57, R4: ancestor reads and work whose org context ended.
    CatalogEntry {
        name: "records.ancestor-read",
        category: "record",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    CatalogEntry {
        name: "work.org-context-ended",
        category: "access",
        severity: Severity::Warning,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-core"],
    },
    // Kn-dev spec p6/04 → Events: kn-files' attachments.
    CatalogEntry {
        name: "files.attachment.created",
        category: "files",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-files"],
    },
    CatalogEntry {
        name: "files.attachment.stored",
        category: "files",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-files"],
    },
    CatalogEntry {
        name: "files.attachment.deleted",
        category: "files",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-files"],
    },
    CatalogEntry {
        name: "files.attachment.download-link-issued",
        category: "files",
        severity: Severity::Info,
        scope: Scope::Tenant,
        lane: Some(Lane::Ordinary),
        producers: &["kn-files"],
    },
];

/// The audit entry `name`.
pub fn entry(name: &str) -> Option<&'static CatalogEntry> {
    ENTRIES.iter().find(|entry| entry.name == name)
}

/// kn-protocol's catalog, read in place.
pub const CATALOG_YAML: &str = include_str!("../catalog/event-types.v1.yaml");

/// One entry of the vendored catalog file, as far as this crate reads it.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileEntry {
    /// The event type.
    pub event_type: String,
    /// The category.
    pub category: String,
    /// The scope.
    pub scope: String,
    /// The services that emit it.
    pub producers: Vec<String>,
    /// Whether it is an audit entry.
    pub audit: bool,
    /// Its severity.
    pub severity: Option<Severity>,
    /// Its lane.
    pub lane: Option<Lane>,
    /// The JSON Schema of `details`, on an audit entry.
    pub details_schema: Option<serde_json::Value>,
    /// True: a flow may start on its events (kn-dev spec p3/09 C2).
    #[serde(default)]
    pub triggerable: bool,
    /// The system permission a flow's writer needs, on a triggerable entry.
    #[serde(default)]
    pub read_permission: Option<String>,
    /// The JSON Schema of the event runs' `$.input`, on a triggerable entry.
    #[serde(default)]
    pub input_schema: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct File {
    event_types: Vec<FileEntry>,
}

/// Every entry of the vendored catalog.
pub fn file_entries() -> Result<Vec<FileEntry>, String> {
    serde_saphyr::from_str::<File>(CATALOG_YAML)
        .map(|file| file.event_types)
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn entries_match_the_vendored_catalog() {
        let file: Vec<FileEntry> = file_entries().unwrap().into_iter().filter(|e| e.audit).collect();
        assert_eq!(file.len(), 158);
        assert_eq!(file.len(), ENTRIES.len());
        for found in file {
            let entry = entry(&found.event_type).unwrap();
            assert_eq!(entry.category, found.category, "{}", entry.name);
            assert_eq!(Some(entry.severity), found.severity, "{}", entry.name);
            assert_eq!(entry.lane, found.lane, "{}", entry.name);
            assert_eq!(
                entry.scope == Scope::Platform,
                found.scope == "platform",
                "{}",
                entry.name
            );
            assert_eq!(entry.producers, found.producers, "{}", entry.name);
        }
    }

    #[test]
    fn triggerable_entries_carry_their_permission_and_input() {
        let triggerable: Vec<FileEntry> = file_entries().unwrap().into_iter().filter(|e| e.triggerable).collect();
        assert_eq!(triggerable.len(), 19);
        for entry in triggerable {
            assert!(entry.audit && entry.scope == "tenant", "{}", entry.event_type);
            // Kn-dev spec p4/04 C31: a module's health entries are read with the installs' permission.
            let permission = if entry.event_type.starts_with("tenant-module.") {
                "VIEW_SETUP"
            } else {
                "MANAGE_USERS"
            };
            assert_eq!(
                entry.read_permission.as_deref(),
                Some(permission),
                "{}",
                entry.event_type
            );
            let input = entry.input_schema.unwrap();
            assert_eq!(
                Some(&input["properties"]["details"]),
                entry.details_schema.as_ref(),
                "{}",
                entry.event_type
            );
        }
    }

    #[test]
    fn only_reuse_is_anonymous_in_containment() {
        let containment: Vec<&str> = ENTRIES
            .iter()
            .filter(|e| e.lane == Some(Lane::Containment))
            .map(|e| e.name)
            .collect();
        assert_eq!(
            containment,
            [
                "token.reuse-detected",
                "token.dpop-mismatch",
                "password.changed",
                "claim-link.revoked",
                "pat.revoked",
                "user.status-changed",
                "module-principal.suspended",
                "module-principal.retired",
                "tenant-module.disabled",
                "tenant-module.uninstalled",
                "tenant-module.failed",
                "connected-app-principal.suspended",
                "connected-app-principal.retired",
                "connected-app.secret-deleted",
                "connected-app.grant-revoked",
                "connected-app.grants-revoked",
                "consent.withdrawn",
                "federated-identity.unlinked"
            ]
        );
    }

    #[test]
    fn module_dead_letter_entries() {
        for name in [
            "tenant-module.dead-letter-replayed",
            "tenant-module.dead-letter-discarded",
        ] {
            let found = entry(name).unwrap();
            assert_eq!(found.category, "module");
            assert_eq!(found.scope, Scope::Tenant);
            assert_eq!(found.lane, Some(Lane::Ordinary));
        }
    }
}
