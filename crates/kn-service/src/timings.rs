//! Lifecycle timings.
//!
//! The defaults below are the seeded values from spec 01 (Q4). Slice 04 turns them into settings
//! with these defaults; until then they live here and nowhere else. A pod's
//! `terminationGracePeriodSeconds` must stay above [`SHUTDOWN_DEADLINE`] (40 s for 30 s).

use std::time::Duration;

/// After SIGTERM, listeners keep serving this long while readiness answers 503.
pub const DRAIN_DELAY: Duration = Duration::from_secs(5);
/// Total time from SIGTERM to exit, drain delay included.
pub const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(30);
/// Timeout of one health check; a check that takes longer reports DOWN.
pub const HEALTH_CHECK_TIMEOUT: Duration = Duration::from_secs(2);
/// First retry delay of a failed startup task or a restarted background task.
pub const BACKOFF_INITIAL: Duration = Duration::from_secs(1);
/// Largest retry delay; the delay doubles up to this.
pub const BACKOFF_MAX: Duration = Duration::from_secs(30);

/// The timings one process uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timings {
    /// See [`DRAIN_DELAY`].
    pub drain_delay: Duration,
    /// See [`SHUTDOWN_DEADLINE`].
    pub shutdown_deadline: Duration,
    /// See [`HEALTH_CHECK_TIMEOUT`].
    pub health_check_timeout: Duration,
    /// See [`BACKOFF_INITIAL`].
    pub backoff_initial: Duration,
    /// See [`BACKOFF_MAX`].
    pub backoff_max: Duration,
}

impl Default for Timings {
    fn default() -> Self {
        Self {
            drain_delay: DRAIN_DELAY,
            shutdown_deadline: SHUTDOWN_DEADLINE,
            health_check_timeout: HEALTH_CHECK_TIMEOUT,
            backoff_initial: BACKOFF_INITIAL,
            backoff_max: BACKOFF_MAX,
        }
    }
}

/// Exponential backoff: `initial`, doubling, capped at `max`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Backoff {
    next: Duration,
    initial: Duration,
    max: Duration,
}

impl Backoff {
    pub(crate) fn new(timings: &Timings) -> Self {
        Self {
            next: timings.backoff_initial,
            initial: timings.backoff_initial,
            max: timings.backoff_max,
        }
    }

    /// The delay to wait now; the following one doubles.
    pub(crate) fn next_delay(&mut self) -> Duration {
        let delay = self.next;
        self.next = (self.next * 2).min(self.max);
        delay
    }

    pub(crate) fn reset(&mut self) {
        self.next = self.initial;
    }

    pub(crate) fn max(&self) -> Duration {
        self.max
    }
}
