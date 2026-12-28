//! When the user is told about a finding: at most once a minute for each level.

use std::collections::BTreeSet;

use tripwarden_core::{Level, Timestamp};

use crate::clock::Timer;
use crate::core::Output;
use crate::flood::FLOOD;

/// The least time between two notifications of the same level.
const INTERVAL: i64 = 60_000;
/// Findings remembered while they wait; beyond them, one more would tell the user nothing.
const MAX_HELD: usize = 10_000;

#[derive(Default)]
struct Channel {
    last: Timer,
    /// Findings waiting to be told.
    held: BTreeSet<u64>,
}

impl Channel {
    /// Tells of `finding`, and of how many others were waiting, if enough time has passed. The
    /// one about a flood is named instead when it waits: it says why there are so many.
    fn release(&mut self, finding: u64, level: Level, now: Timestamp) -> Option<Output> {
        if !self.last.passed(now, INTERVAL) {
            return None;
        }
        self.last = Timer::started(now);
        let named = if self.held.contains(&FLOOD) {
            FLOOD
        } else {
            finding
        };
        self.held.insert(finding);
        self.held.remove(&named);
        let more = u32::try_from(self.held.len()).unwrap_or(u32::MAX);
        self.held.clear();
        Some(Output::Notify {
            finding: named,
            level,
            more,
        })
    }
}

/// One channel for each level, so that neither can hold back the other.
#[derive(Default)]
pub(crate) struct Notifier {
    review: Channel,
    high: Channel,
}

impl Notifier {
    /// A finding is new, or has risen to `level`.
    pub fn add(&mut self, finding: u64, level: Level, now: Timestamp) -> Option<Output> {
        let channel = match level {
            Level::Info => return None,
            Level::Review => &mut self.review,
            Level::High => {
                self.review.held.remove(&finding);
                &mut self.high
            }
        };
        let told = channel.release(finding, level, now);
        if told.is_none() {
            self.wait(finding, level);
        }
        told
    }

    /// The user is still to be told of a finding.
    pub fn wait(&mut self, finding: u64, level: Level) {
        let channel = match level {
            Level::Info => return,
            Level::Review => &mut self.review,
            Level::High => &mut self.high,
        };
        if channel.held.len() < MAX_HELD || finding == FLOOD {
            channel.held.insert(finding);
        }
    }

    /// Whether the user is still to be told of a finding.
    pub fn is_waiting(&self, finding: u64) -> bool {
        self.review.held.contains(&finding) || self.high.held.contains(&finding)
    }

    /// There is nothing left to say about a finding.
    pub fn forget(&mut self, finding: u64) {
        self.review.held.remove(&finding);
        self.high.held.remove(&finding);
    }

    /// Tells of what has waited long enough, the worst first.
    pub fn tick(&mut self, now: Timestamp) -> Vec<Output> {
        [
            (&mut self.high, Level::High),
            (&mut self.review, Level::Review),
        ]
        .into_iter()
        .filter_map(|(channel, level)| {
            let latest = *channel.held.last()?;
            channel.release(latest, level, now)
        })
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: i64) -> Timestamp {
        Timestamp(1_800_000_000_000 + seconds * 1_000)
    }

    fn told(finding: u64, level: Level, more: u32) -> Output {
        Output::Notify {
            finding,
            level,
            more,
        }
    }

    #[test]
    fn one_a_minute_for_each_level_and_the_next_sums_up_the_others() {
        let mut notifier = Notifier::default();
        let review = Level::Review;
        assert_eq!(notifier.add(1, Level::Info, at(0)), None);
        assert_eq!(notifier.add(2, review, at(0)), Some(told(2, review, 0)));
        assert_eq!(notifier.add(3, review, at(1)), None);
        assert_eq!(notifier.add(4, review, at(2)), None);
        // A review does not hold back a high one.
        assert_eq!(
            notifier.add(5, Level::High, at(3)),
            Some(told(5, Level::High, 0))
        );
        assert_eq!(notifier.tick(at(59)), []);
        assert_eq!(notifier.add(6, review, at(60)), Some(told(6, review, 2)));
        assert_eq!(notifier.tick(at(500)), []);
    }

    #[test]
    fn the_flood_is_named_also_when_no_more_findings_can_wait() {
        let mut notifier = Notifier::default();
        let high = Level::High;
        notifier.add(1, high, at(0));
        let waiting = u64::try_from(MAX_HELD).unwrap();
        for finding in 2..2 + waiting {
            notifier.wait(finding, high);
        }
        assert_eq!(notifier.add(FLOOD, high, at(1)), None);
        let more = u32::try_from(MAX_HELD).unwrap();
        assert_eq!(notifier.tick(at(60)), [told(FLOOD, high, more)]);
    }

    #[test]
    fn what_waited_is_told_by_the_tick_even_if_nothing_else_happens() {
        let mut notifier = Notifier::default();
        for finding in 1..=4 {
            notifier.add(finding, Level::Review, at(0));
            notifier.add(finding + 10, Level::High, at(0));
        }
        assert_eq!(
            notifier.tick(at(60)),
            [told(14, Level::High, 2), told(4, Level::Review, 2)]
        );
        assert_eq!(notifier.tick(at(200)), []);
    }

    #[test]
    fn a_finding_that_rises_or_closes_no_longer_waits_as_a_review() {
        let mut notifier = Notifier::default();
        for finding in 1..=3 {
            notifier.add(finding, Level::Review, at(0));
        }
        assert_eq!(
            notifier.add(2, Level::High, at(1)),
            Some(told(2, Level::High, 0))
        );
        notifier.forget(3);
        assert_eq!(notifier.tick(at(60)), []);
    }

    #[test]
    fn a_clock_moved_back_a_day_delays_a_notification_by_a_minute_at_most() {
        let mut notifier = Notifier::default();
        notifier.add(1, Level::High, at(0));
        let day = 86_400;
        assert_eq!(notifier.add(2, Level::High, at(-day)), None);
        assert_eq!(notifier.tick(at(59 - day)), []);
        assert_eq!(notifier.tick(at(60 - day)), [told(2, Level::High, 0)]);
        // A month ahead: one notification, not one for each minute gone by.
        notifier.add(3, Level::High, at(61 - day));
        assert_eq!(notifier.tick(at(30 * day)), [told(3, Level::High, 0)]);
        assert_eq!(notifier.tick(at(30 * day + 1)), []);
    }
}
