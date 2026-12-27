//! Waits measured on a clock that can be moved while they run.

use tripwarden_core::Timestamp;

/// Since when something is being waited for.
#[derive(Debug, Default)]
pub(crate) struct Timer {
    since: Option<Timestamp>,
}

impl Timer {
    pub fn started(now: Timestamp) -> Self {
        Self { since: Some(now) }
    }

    /// Whether `wait` milliseconds have passed, or nothing was being waited for. After the clock
    /// goes back the wait starts again, so that it never lasts more than `wait` from then.
    pub fn passed(&mut self, now: Timestamp, wait: i64) -> bool {
        match self.since {
            Some(since) if now < since => {
                self.since = Some(now);
                false
            }
            Some(since) => now.0.saturating_sub(since.0) >= wait,
            None => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wait_survives_a_clock_that_jumps() {
        let mut timer = Timer::default();
        assert!(timer.passed(Timestamp(0), 60));
        timer = Timer::started(Timestamp(1_000));
        assert!(!timer.passed(Timestamp(1_059), 60));
        assert!(timer.passed(Timestamp(1_060), 60));
        // Back by a lot: the wait starts again from there and lasts no longer than usual.
        assert!(!timer.passed(Timestamp(10), 60));
        assert!(!timer.passed(Timestamp(69), 60));
        assert!(timer.passed(Timestamp(70), 60));
        timer = Timer::started(Timestamp(i64::MIN));
        assert!(timer.passed(Timestamp(i64::MAX), 60));
    }
}
