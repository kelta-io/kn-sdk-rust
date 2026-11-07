//! The generic cell rate algorithm in whole nanoseconds of one clock domain.
//!
//! For period `T`, burst `B`, stored theoretical arrival time `TAT` and now `t`: allow iff
//! `max(TAT, t) + T <= t + B * T`, and on allow store `max(TAT, t) + T`. A denial changes nothing,
//! so a rejected client cannot extend its own wait. GCRA is invariant under a common shift of
//! `TAT` and `t`, which is why a fixed-origin monotonic tick is enough.

const NANOS_PER_DAY: u128 = 86_400_000_000_000;
const NANOS_PER_MINUTE: u128 = 60_000_000_000;

/// A finite budget's shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rate {
    /// Nanoseconds between two admissions at the sustained rate; `0` is a budget of zero.
    pub period_ns: u64,
    /// How many may arrive at once; `0` is a budget of zero.
    pub burst: u64,
}

impl Rate {
    /// A budget that admits nothing.
    pub const ZERO: Self = Self { period_ns: 0, burst: 0 };

    /// `per_day` a day, with `burst_seconds` of the rate allowed at once. `0` is [`Rate::ZERO`].
    pub fn per_day(per_day: u64, burst_seconds: u64) -> Self {
        if per_day == 0 {
            return Self::ZERO;
        }
        Self {
            period_ns: period(NANOS_PER_DAY, u128::from(per_day)),
            burst: daily_burst(per_day, burst_seconds),
        }
    }

    /// `per_minute` a minute with an explicit burst.
    pub fn per_minute(per_minute: u64, burst: u64) -> Self {
        Self {
            period_ns: period(NANOS_PER_MINUTE, u128::from(per_minute)),
            burst: burst.max(1),
        }
    }

    /// `per_minute` a minute, with `burst_seconds` of the rate allowed at once.
    pub fn per_minute_seconds(per_minute: u64, burst_seconds: u64) -> Self {
        let burst = ceil_div(u128::from(per_minute) * u128::from(burst_seconds), 60);
        Self::per_minute(per_minute, u64::try_from(burst).unwrap_or(u64::MAX))
    }

    /// This daily rate's share `numerator / denominator` (spec p2/18 → budget semantics): rate
    /// times share, and the burst times share rounded half up, at least 1, at most the whole.
    pub fn shared(per_day: u64, burst_seconds: u64, numerator: u64, denominator: u64) -> Self {
        if per_day == 0 {
            return Self::ZERO;
        }
        let whole = daily_burst(per_day, burst_seconds);
        let scaled = u128::from(whole) * u128::from(numerator);
        let rounded = (2 * scaled + u128::from(denominator)) / (2 * u128::from(denominator));
        Self {
            period_ns: period(
                NANOS_PER_DAY * u128::from(denominator),
                u128::from(per_day) * u128::from(numerator),
            ),
            burst: u64::try_from(rounded).unwrap_or(u64::MAX).clamp(1, whole),
        }
    }

    /// Whether nothing can ever be admitted.
    pub fn is_zero(self) -> bool {
        self.burst == 0
    }
}

fn daily_burst(per_day: u64, burst_seconds: u64) -> u64 {
    let burst = ceil_div(u128::from(per_day) * u128::from(burst_seconds), 86_400);
    u64::try_from(burst).unwrap_or(u64::MAX).max(1)
}

fn ceil_div(numerator: u128, denominator: u128) -> u128 {
    numerator.div_ceil(denominator)
}

/// A period rounded up to a whole nanosecond, at least one, so a rate above one a nanosecond is
/// slowed to it rather than minted.
fn period(numerator: u128, denominator: u128) -> u64 {
    u64::try_from(ceil_div(numerator, denominator))
        .unwrap_or(u64::MAX)
        .max(1)
}

/// One decision of one key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    /// Admitted: store `tat`; `remaining` more could pass now.
    Allow {
        /// The new theoretical arrival time.
        tat: i64,
        /// How many more would pass at this instant.
        remaining: u64,
    },
    /// Refused until `retry_ns` from now.
    Deny {
        /// Nanoseconds until one more would pass.
        retry_ns: u64,
    },
    /// A budget of zero: no wait helps.
    Zero,
    /// Arithmetic left `i64`: unavailable, never saturated into capacity.
    Overflow,
}

/// The decision for one key: `tat` is the stored value (`None`: no debt), `now` the tick.
pub fn admit(tat: Option<i64>, now: i64, rate: Rate) -> Admit {
    if rate.is_zero() {
        return Admit::Zero;
    }
    let period = i128::from(rate.period_ns);
    let burst = i128::from(rate.burst);
    let now = i128::from(now);
    let base = tat.map_or(now, |tat| i128::from(tat).max(now));
    let next = base + period;
    let ceiling = now + burst * period;
    if next <= ceiling {
        let Ok(tat) = i64::try_from(next) else {
            return Admit::Overflow;
        };
        let remaining = (ceiling - next) / period;
        return Admit::Allow {
            tat,
            remaining: u64::try_from(remaining).unwrap_or(u64::MAX),
        };
    }
    match u64::try_from(next - ceiling) {
        Ok(retry_ns) => Admit::Deny { retry_ns },
        Err(_) => Admit::Overflow,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_daily_budget_is_d_over_86400_with_a_ten_second_burst() {
        let rate = Rate::per_day(100_000, 10);
        assert_eq!(rate.period_ns, 864_000_000);
        assert_eq!(rate.burst, 12);
    }

    #[test]
    fn rounding_only_slows() {
        let rate = Rate::per_day(7, 10);
        assert!(u128::from(rate.period_ns) * 7 >= NANOS_PER_DAY);
        assert_eq!(rate.burst, 1);
    }

    #[test]
    fn a_share_rounds_its_burst_half_up_and_stays_in_bounds() {
        assert_eq!(Rate::shared(100_000, 10, 5, 10).burst, 6);
        assert_eq!(Rate::shared(1000, 10, 1, 1000).burst, 1);
        assert_eq!(Rate::shared(100_000, 10, 5, 10).period_ns, 1_728_000_000);
    }

    #[test]
    fn a_login_budget_takes_its_burst_from_the_seconds() {
        assert_eq!(Rate::per_minute_seconds(60, 10).burst, 10);
        assert_eq!(Rate::per_minute_seconds(1, 10).burst, 1);
    }

    #[test]
    fn rejected_hammering_does_not_extend_the_wait() {
        let rate = Rate::per_minute(60, 1);
        let Admit::Allow { tat, .. } = admit(None, 0, rate) else {
            panic!("first call");
        };
        for now in [1, 500_000_000, 999_999_999] {
            assert_eq!(
                admit(Some(tat), now, rate),
                Admit::Deny {
                    retry_ns: u64::try_from(1_000_000_000 - now).unwrap_or(0),
                }
            );
        }
        assert!(matches!(admit(Some(tat), 1_000_000_000, rate), Admit::Allow { .. }));
    }

    #[test]
    fn a_shifted_origin_decides_alike() {
        let rate = Rate::per_minute(600, 3);
        for shift in [0_i64, 7, 1 << 40] {
            let mut tat = None;
            let mut allowed = 0;
            for step in 0..100 {
                if let Admit::Allow { tat: next, .. } = admit(tat, shift + step * 37_000_000, rate) {
                    tat = Some(next);
                    allowed += 1;
                }
            }
            assert_eq!(allowed, 39, "shift {shift}");
        }
    }

    #[test]
    fn zero_has_no_retry_and_no_first_call() {
        assert_eq!(admit(None, 5, Rate::per_day(0, 10)), Admit::Zero);
    }

    #[test]
    fn overflow_is_not_capacity() {
        let rate = Rate::per_minute(1, 2);
        assert_eq!(admit(Some(i64::MAX - 1), i64::MAX - 1, rate), Admit::Overflow);
    }
}
