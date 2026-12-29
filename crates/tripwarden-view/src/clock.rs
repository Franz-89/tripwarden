//! Waits measured on a clock that can be moved while they run.

use tripwarden_core::Timestamp;

/// A wait of some milliseconds.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Timer {
    since: Timestamp,
    wait: i64,
}

impl Timer {
    pub fn new(now: Timestamp, wait: i64) -> Self {
        Self { since: now, wait }
    }

    /// Whether the wait is over. After the clock goes back it starts again, so that it never
    /// lasts more than its length from then.
    pub fn is_over(&mut self, now: Timestamp) -> bool {
        self.since = self.since.min(now);
        self.left(now) == 0
    }

    /// Milliseconds left at `now`.
    pub fn left(&self, now: Timestamp) -> i64 {
        let passed = now.0.saturating_sub(self.since.0);
        self.wait.saturating_sub(passed.max(0)).max(0)
    }

    pub fn end(&self) -> Timestamp {
        Timestamp(self.since.0.saturating_add(self.wait))
    }
}

/// The waits before trying again, in milliseconds: the last one repeats.
const TRIES: [i64; 6] = [1_000, 2_000, 4_000, 8_000, 16_000, 30_000];

/// The wait before a try, after `failures` of them in a row.
pub(crate) fn wait_after(failures: usize) -> i64 {
    TRIES[failures.min(TRIES.len() - 1)]
}

/// Holds back something that did not work.
#[derive(Debug, Default)]
pub(crate) struct Pause {
    timer: Option<Timer>,
    failures: usize,
}

impl Pause {
    pub fn failed(&mut self, now: Timestamp) {
        self.timer = Some(Timer::new(now, wait_after(self.failures)));
        self.failures = self.failures.saturating_add(1);
    }

    /// The service had too much to do: that is not a failure.
    pub fn busy(&mut self, now: Timestamp) {
        self.timer = Some(Timer::new(now, TRIES[0]));
    }

    pub fn is_failing(&self) -> bool {
        self.failures > 0
    }

    /// Whether it may be tried now; otherwise `soonest` learns when.
    pub fn is_over(&mut self, now: Timestamp, soonest: &mut Soonest) -> bool {
        let Some(timer) = &mut self.timer else {
            return true;
        };
        let over = timer.is_over(now);
        if !over {
            soonest.add(timer.end());
        }
        over
    }
}

/// The first of the times at which there is something to do.
#[derive(Debug, Default)]
pub(crate) struct Soonest(pub Option<Timestamp>);

impl Soonest {
    pub fn add(&mut self, at: Timestamp) {
        self.0 = Some(self.0.map_or(at, |soonest| soonest.min(at)));
    }
}

const DAY: i64 = 86_400_000;

/// The day of the reader that `at` falls in.
pub(crate) fn day(at: Timestamp, utc_offset_minutes: i32) -> i64 {
    let offset = i64::from(utc_offset_minutes) * 60_000;
    at.0.saturating_add(offset).div_euclid(DAY)
}

/// When the day of the reader ends.
pub(crate) fn midnight(now: Timestamp, utc_offset_minutes: i32) -> Timestamp {
    let end = day(now, utc_offset_minutes)
        .saturating_add(1)
        .saturating_mul(DAY);
    Timestamp(end.saturating_sub(i64::from(utc_offset_minutes) * 60_000))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wait_survives_a_clock_that_jumps() {
        let mut timer = Timer::new(Timestamp(1_000), 60);
        assert!(!timer.is_over(Timestamp(1_059)));
        assert!(timer.is_over(Timestamp(1_060)));
        // Back by a lot: the wait starts again from there and lasts no longer than usual.
        assert!(!timer.is_over(Timestamp(10)));
        assert_eq!(timer.end(), Timestamp(70));
        assert!(!timer.is_over(Timestamp(69)));
        assert!(timer.is_over(Timestamp(70)));
        assert!(Timer::new(Timestamp(i64::MIN), 60).is_over(Timestamp(i64::MAX)));
    }

    #[test]
    fn the_day_ends_at_the_midnight_of_the_reader() {
        let hour = 3_600_000;
        for offset in [-720, 0, 60, 840] {
            let now = Timestamp(1_800_000_000_000);
            let end = midnight(now, offset);
            assert!(end > now && end.0 - now.0 <= 24 * hour);
            assert_eq!(day(end, offset), day(now, offset) + 1);
            assert_eq!(day(Timestamp(end.0 - 1), offset), day(now, offset));
        }
        for edge in [i64::MIN, i64::MAX] {
            midnight(Timestamp(edge), -1_440);
        }
    }
}
