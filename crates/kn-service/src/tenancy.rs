//! A tenant's lifecycle status and the one routable rule (spec p1/06 → Terms, Q9; kn-dev spec
//! p6/03 C5). Core, the edge and kn-identity all decide with [`routable`], so a tenant core
//! refuses is a tenant the edge and kn-identity refuse.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// The `status` of a tenant row (`tenant.status`, kn-protocol
/// `schemas/internal/tenancy-tenant.v1.schema.json`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TenantStatus {
    /// Being imported by the converter; set `ACTIVE` when the import ends (spec p1/06 C4).
    Provisioning,
    /// Serving requests.
    Active,
    /// Kept, not serving; a platform admin can reactivate it (spec p1/06 P1).
    Suspended,
    /// Terminal; its slug stays taken (R10).
    Decommissioned,
}

impl TenantStatus {
    /// Every status, in lifecycle order.
    pub const ALL: [TenantStatus; 4] = [
        TenantStatus::Provisioning,
        TenantStatus::Active,
        TenantStatus::Suspended,
        TenantStatus::Decommissioned,
    ];

    /// The stored and served form.
    pub fn as_str(self) -> &'static str {
        match self {
            TenantStatus::Provisioning => "PROVISIONING",
            TenantStatus::Active => "ACTIVE",
            TenantStatus::Suspended => "SUSPENDED",
            TenantStatus::Decommissioned => "DECOMMISSIONED",
        }
    }

    /// Whether a tenant with this status answers requests and lets its users sign in: only
    /// `ACTIVE` (spec p1/06 C3, C20). Every other status answers like an unknown slug.
    pub fn is_routable(self) -> bool {
        self == TenantStatus::Active
    }
}

/// A tenant's parent as a registry holds it (kn-dev spec p6/03 C5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Parent {
    /// No parent: the tenant is not a sandbox.
    None,
    /// A sandbox whose parent the registry holds, with the parent's status.
    Present(TenantStatus),
    /// A sandbox whose parent the registry does not hold.
    Missing,
}

/// Whether a tenant answers requests and lets its users sign in (spec p1/06 C3, C20; kn-dev spec
/// p6/03 C5): its own status is `ACTIVE` and, for a sandbox, its parent is present and `ACTIVE`.
/// A parent is never itself a sandbox (spec p6/03 R4), so one level decides.
pub fn routable(status: TenantStatus, parent: Parent) -> bool {
    status.is_routable()
        && match parent {
            Parent::None => true,
            Parent::Present(parent) => parent.is_routable(),
            Parent::Missing => false,
        }
}

impl fmt::Display for TenantStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A status text that names no [`TenantStatus`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is not a tenant status")]
pub struct UnknownTenantStatus(pub String);

impl FromStr for TenantStatus {
    type Err = UnknownTenantStatus;

    /// The exact stored form; any other spelling is refused, so one status has one text.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|status| status.as_str() == s)
            .ok_or_else(|| UnknownTenantStatus(s.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// Kn-dev spec p6/03 C5.
    #[test]
    fn routable_needs_the_parent() {
        for status in TenantStatus::ALL {
            assert_eq!(routable(status, Parent::None), status.is_routable());
            assert!(!routable(status, Parent::Missing));
            for parent in TenantStatus::ALL {
                assert_eq!(
                    routable(status, Parent::Present(parent)),
                    status.is_routable() && parent.is_routable(),
                    "{status} under {parent}"
                );
            }
        }
    }

    #[test]
    fn only_active_is_routable() {
        let routable: Vec<TenantStatus> = TenantStatus::ALL.into_iter().filter(|s| s.is_routable()).collect();
        assert_eq!(routable, [TenantStatus::Active]);
    }

    #[test]
    fn text_round_trips_and_nothing_else_parses() {
        for status in TenantStatus::ALL {
            assert_eq!(status.as_str().parse::<TenantStatus>().unwrap(), status);
            assert_eq!(serde_json::to_value(status).unwrap(), status.as_str());
            assert_eq!(
                serde_json::from_value::<TenantStatus>(serde_json::json!(status.as_str())).unwrap(),
                status
            );
        }
        for bad in ["active", " ACTIVE", "", "DELETED"] {
            assert!(bad.parse::<TenantStatus>().is_err(), "{bad:?}");
        }
    }
}
