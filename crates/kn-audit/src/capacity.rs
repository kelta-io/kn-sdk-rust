//! The in-memory capacity view of one source (spec p2/11 → Audit capacity): each tenant's lanes,
//! its storage states and the member limit. Enqueue reads memory only: no settings call and no
//! statement inside the caller's transaction. A tenant with no view yet is open.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;
use uuid::Uuid;

use crate::catalog::Lane;
use crate::error::{AuditError, Result};
use crate::metrics::Metrics;

const MEMBER_WINDOW: Duration = Duration::from_secs(60);

/// The settings the view and the pending pass run with, read per tenant by the pass. `Default` is
/// the seeded values, until the first pass reads them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapacitySettings {
    /// `audit.pending.max-bytes`.
    pub ordinary_bytes: u64,
    /// `audit.pending.containment-bytes`.
    pub containment_bytes: u64,
    /// `audit.intake.max-pending-bytes`.
    pub intake_bytes: u64,
    /// `audit.member.max-per-minute`.
    pub member_per_minute: u64,
    /// `audit.event.charge-bytes`.
    pub charge_bytes: u64,
    /// `audit.pending.republish-seconds`.
    pub republish: Duration,
    /// `audit.capacity.refresh-ms`.
    pub refresh: Duration,
}

impl Default for CapacitySettings {
    fn default() -> Self {
        Self {
            ordinary_bytes: 64 << 20,
            containment_bytes: 16 << 20,
            intake_bytes: 16 << 20,
            member_per_minute: 120,
            charge_bytes: 1024,
            republish: Duration::from_secs(600),
            refresh: Duration::from_secs(1),
        }
    }
}

/// A tenant's charged bytes per lane on this source.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Levels {
    /// `ordinary`.
    pub ordinary: u64,
    /// `containment`.
    pub containment: u64,
    /// `intake`.
    pub intake: u64,
}

/// A tenant's storage states, from the receipt lookup's answer or core's own usage row.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StorageState {
    /// At `audit.storage.max-bytes`: `ordinary` closes.
    pub at_watermark: bool,
    /// Past the watermark by `audit.pending.containment-bytes`: `containment` closes.
    pub past_margin: bool,
    /// At `audit.storage.intake-close-percent`: `intake` closes. Core only.
    pub intake_closed: bool,
}

/// Proof that an attempt's one lane decision was taken, or that a window's charge already was.
/// Only [`crate::AuditQueue`] mints one, and [`crate::enqueue_decided`] takes it.
#[derive(Debug)]
pub struct LaneDecided {
    _sealed: (),
}

impl LaneDecided {
    pub(crate) fn mint() -> Self {
        Self { _sealed: () }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct TenantView {
    levels: Levels,
    settings: Option<CapacitySettings>,
    storage: StorageState,
}

impl TenantView {
    fn open(&self, lane: Lane) -> bool {
        let Some(limits) = self.settings else {
            return !self.storage_closed(lane);
        };
        let level_open = match lane {
            Lane::Ordinary => self.levels.ordinary < limits.ordinary_bytes,
            Lane::Containment => self.levels.containment < limits.containment_bytes,
            Lane::Intake => self.levels.intake < limits.intake_bytes,
        };
        level_open && !self.storage_closed(lane)
    }

    fn storage_closed(&self, lane: Lane) -> bool {
        match lane {
            Lane::Ordinary => self.storage.at_watermark,
            Lane::Containment => self.storage.past_margin,
            Lane::Intake => self.storage.intake_closed || self.storage.at_watermark,
        }
    }
}

#[derive(Debug)]
struct MemberWindow {
    started: Instant,
    counts: HashMap<(Uuid, Uuid), Count>,
}

#[derive(Clone, Copy, Debug, Default)]
struct Count {
    events: u64,
    reported: bool,
}

#[derive(Debug)]
struct Inner {
    settings: CapacitySettings,
    tenants: HashMap<Uuid, TenantView>,
    touched: HashSet<Uuid>,
    window: MemberWindow,
}

/// One source's capacity view, shared by its enqueue paths and its pending pass.
#[derive(Debug)]
pub struct CapacityView {
    inner: Mutex<Inner>,
    metrics: Metrics,
}

impl CapacityView {
    /// A view with nothing known: every tenant is open.
    pub fn new(settings: CapacitySettings, metrics: Metrics) -> Self {
        Self {
            inner: Mutex::new(Inner {
                settings,
                tenants: HashMap::new(),
                touched: HashSet::new(),
                window: MemberWindow {
                    started: Instant::now(),
                    counts: HashMap::new(),
                },
            }),
            metrics,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether `tenant`'s `lane` is open.
    pub fn is_open(&self, tenant: Uuid, lane: Lane) -> bool {
        self.lock().tenants.get(&tenant).is_none_or(|view| view.open(lane))
    }

    /// `Ok` when `lane` is open.
    pub fn check(&self, tenant: Uuid, lane: Lane) -> Result<()> {
        if self.is_open(tenant, lane) {
            Ok(())
        } else {
            Err(AuditError::LaneClosed(lane))
        }
    }

    /// Counts a containment action a closed lane refused, with its ERROR `security` line. Safe ids
    /// only; this alerts.
    pub fn containment_refused(&self, tenant: Uuid, event_type: &str) {
        self.metrics.containment_refused();
        tracing::error!(target: "security", %tenant, event = event_type, "containment action refused: audit lane closed");
    }

    /// Counts a due pending record this version cannot re-publish.
    pub(crate) fn pending_malformed(&self) {
        self.metrics.pending_malformed();
    }

    /// Counts one event of `actor` against the member limit.
    pub fn count_member(&self, tenant: Uuid, actor: Uuid) -> Result<()> {
        self.count_member_at(tenant, actor, Instant::now())
    }

    fn count_member_at(&self, tenant: Uuid, actor: Uuid, now: Instant) -> Result<()> {
        let mut inner = self.lock();
        let inner = &mut *inner;
        let elapsed = now.saturating_duration_since(inner.window.started);
        if elapsed >= MEMBER_WINDOW {
            inner.window.started = now;
            inner.window.counts.clear();
        }
        let limit = inner
            .tenants
            .get(&tenant)
            .and_then(|view| view.settings)
            .map_or(inner.settings.member_per_minute, |limits| limits.member_per_minute);
        let count = inner.window.counts.entry((tenant, actor)).or_default();
        count.events += 1;
        if count.events <= limit {
            return Ok(());
        }
        let report = !count.reported;
        count.reported = true;
        let retry_after = MEMBER_WINDOW.saturating_sub(now.saturating_duration_since(inner.window.started));
        self.metrics.member_limited();
        if report {
            tracing::warn!(target: "security", %tenant, %actor, "member audit limit exceeded");
        }
        Err(AuditError::MemberLimited { retry_after })
    }

    /// Marks `tenant` as having audited work, for the next pass.
    pub(crate) fn touch(&self, tenant: Uuid) {
        self.lock().touched.insert(tenant);
    }

    /// The tenants the next pass must visit, emptying the touched set: those with audited work
    /// since the last pass, and those with a closed lane.
    pub(crate) fn due(&self) -> HashSet<Uuid> {
        let mut inner = self.lock();
        let mut due = std::mem::take(&mut inner.touched);
        for (tenant, view) in &inner.tenants {
            if [Lane::Ordinary, Lane::Containment, Lane::Intake]
                .iter()
                .any(|lane| !view.open(*lane))
            {
                due.insert(*tenant);
            }
        }
        due
    }

    pub(crate) fn any_closed(&self, tenant: Uuid) -> bool {
        [Lane::Ordinary, Lane::Containment, Lane::Intake]
            .iter()
            .any(|lane| !self.is_open(tenant, *lane))
    }

    /// The pass's sums for `tenant`.
    pub fn record_levels(&self, tenant: Uuid, levels: Levels, settings: CapacitySettings) {
        {
            let mut inner = self.lock();
            inner.settings.charge_bytes = settings.charge_bytes;
            inner.settings.republish = settings.republish;
            let view = inner.tenants.entry(tenant).or_default();
            view.levels = levels;
            view.settings = Some(settings);
        }
        self.metrics.pending(tenant, Lane::Ordinary, levels.ordinary);
        self.metrics.pending(tenant, Lane::Containment, levels.containment);
        self.metrics.pending(tenant, Lane::Intake, levels.intake);
    }

    /// The storage states of `tenant`.
    pub fn record_storage(&self, tenant: Uuid, storage: StorageState) {
        self.lock().tenants.entry(tenant).or_default().storage = storage;
    }

    pub(crate) fn charge(&self, observations: u64) -> u64 {
        self.lock().settings.charge_bytes.saturating_mul(observations)
    }

    pub(crate) fn republish(&self) -> Duration {
        self.lock().settings.republish
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn view() -> CapacityView {
        CapacityView::new(
            CapacitySettings::default(),
            Metrics::new(&opentelemetry::global::meter("test")),
        )
    }

    fn limited(limit: u64) -> CapacitySettings {
        CapacitySettings {
            member_per_minute: limit,
            ordinary_bytes: 100,
            containment_bytes: 50,
            intake_bytes: 10,
            ..CapacitySettings::default()
        }
    }

    #[test]
    fn a_tenant_with_no_view_is_open() {
        let view = view();
        let tenant = Uuid::now_v7();
        assert!(view.is_open(tenant, Lane::Ordinary));
        assert!(view.is_open(tenant, Lane::Containment));
        assert!(view.is_open(tenant, Lane::Intake));
    }

    #[test]
    fn each_lane_closes_on_its_own_level() {
        let view = view();
        let tenant = Uuid::now_v7();
        let levels = Levels {
            ordinary: 100,
            containment: 0,
            intake: 0,
        };
        view.record_levels(tenant, levels, limited(1));
        assert!(matches!(
            view.check(tenant, Lane::Ordinary),
            Err(AuditError::LaneClosed(Lane::Ordinary))
        ));
        assert!(view.check(tenant, Lane::Containment).is_ok());
        assert!(view.check(tenant, Lane::Intake).is_ok());
        assert!(
            view.check(Uuid::now_v7(), Lane::Ordinary).is_ok(),
            "a tenant's lane is its own"
        );
    }

    #[test]
    fn the_watermark_closes_ordinary_and_the_margin_containment() {
        let view = view();
        let tenant = Uuid::now_v7();
        view.record_storage(
            tenant,
            StorageState {
                at_watermark: true,
                ..StorageState::default()
            },
        );
        assert!(!view.is_open(tenant, Lane::Ordinary));
        assert!(!view.is_open(tenant, Lane::Intake));
        assert!(view.is_open(tenant, Lane::Containment));
        view.record_storage(
            tenant,
            StorageState {
                at_watermark: true,
                past_margin: true,
                intake_closed: true,
            },
        );
        assert!(!view.is_open(tenant, Lane::Containment));
    }

    #[test]
    fn intake_closes_before_the_watermark() {
        let view = view();
        let tenant = Uuid::now_v7();
        view.record_storage(
            tenant,
            StorageState {
                intake_closed: true,
                ..StorageState::default()
            },
        );
        assert!(!view.is_open(tenant, Lane::Intake));
        assert!(view.is_open(tenant, Lane::Ordinary));
    }

    #[test]
    fn a_closed_tenant_stays_due_and_a_raised_limit_reopens_it() {
        let view = view();
        let tenant = Uuid::now_v7();
        let full = Levels {
            ordinary: 100,
            ..Levels::default()
        };
        view.record_levels(tenant, full, limited(1));
        assert!(view.due().contains(&tenant));
        assert!(view.due().contains(&tenant));
        view.record_levels(
            tenant,
            full,
            CapacitySettings {
                ordinary_bytes: 200,
                ..limited(1)
            },
        );
        assert!(view.due().is_empty());
    }

    #[test]
    fn the_window_clears_whole() {
        let view = view();
        let (tenant, a, b) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        view.record_levels(tenant, Levels::default(), limited(1));
        let start = Instant::now();
        view.count_member_at(tenant, a, start).unwrap();
        view.count_member_at(tenant, b, start).unwrap();
        let refused = view.count_member_at(tenant, a, start + Duration::from_secs(20));
        let Err(AuditError::MemberLimited { retry_after }) = refused else {
            panic!("expected the limit, got {refused:?}");
        };
        assert!(retry_after <= Duration::from_secs(40) && retry_after > Duration::from_secs(30));
        let next = start + MEMBER_WINDOW + Duration::from_secs(1);
        view.count_member_at(tenant, a, next).unwrap();
        assert_eq!(
            view.lock().window.counts.len(),
            1,
            "the roll kept no other actor's entry"
        );
    }
}
