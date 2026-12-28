//! Whether so many findings are raised that some lose their place, as someone who wants to hide a
//! real threat would do on purpose. It is told as a finding of its own.

use std::cmp::Reverse;
use std::collections::VecDeque;

use tripwarden_core::{Clue, Finding, Level, Program, RuleId, Subject, Timestamp, Weight};
use tripwarden_store::RESERVED_FINDING;

use crate::clock::Timer;

/// The id of the finding, always the same one: it has a place that no other can take, and the
/// rules count theirs from 1.
pub(crate) const FLOOD: u64 = RESERVED_FINDING;

const DAY: i64 = 86_400_000;
/// To be set aside this soon after it changed, a finding must have seen every place taken by
/// others in the meantime: more than 200 a day, while a PC in ordinary use raises a few.
const SOON: i64 = 7 * DAY;
/// Findings set aside in one day that are too many also when they were old. At a slower pace
/// each one still stays open for two weeks.
const MANY: usize = 100;
/// The least time between two versions of the finding.
const PACE: i64 = 60_000;
/// Programs counted at a time. One that is in more than a finding in `COUNTED` is never missed.
const COUNTED: usize = 20;
/// Programs named by the finding.
const NAMED: usize = 10;

struct Counted {
    program: Program,
    findings: u64,
    /// The last finding it was in.
    last: u64,
}

#[derive(Default)]
pub(crate) struct Flood {
    /// When the last [`MANY`] findings were set aside, the latest at the end.
    set_aside: VecDeque<Timestamp>,
    /// The programs that come back most in the latest findings.
    programs: Vec<Counted>,
    counting: Timer,
    /// There is something that the finding does not say yet.
    due: bool,
    said: Timer,
}

impl Flood {
    /// Takes from an earlier run when findings were set aside, and what was said of it.
    pub fn load(&mut self, mut set_aside: Vec<Timestamp>, said: Option<&Finding>) {
        set_aside.sort_unstable();
        let latest = set_aside.len().saturating_sub(MANY);
        self.set_aside = set_aside.split_off(latest).into();
        let programs = said.into_iter().flat_map(|finding| &finding.programs);
        self.programs = programs
            .take(NAMED)
            .map(|program| Counted {
                program: program.clone(),
                // Those of the findings raised from now on must not push them out at once.
                findings: MANY as u64,
                last: FLOOD,
            })
            .collect();
    }

    /// Counts the programs of a finding just raised, with little memory: a new program takes the
    /// place of the one seen least, and its number.
    pub fn count(&mut self, finding: &Finding, now: Timestamp) {
        if self.counting.passed(now, DAY) {
            self.counting = Timer::started(now);
            // What was seen long ago counts less and less.
            self.programs.retain_mut(|counted| {
                counted.findings /= 2;
                counted.findings > 0
            });
        }
        for program in &finding.programs {
            if program.image.is_none() {
                continue;
            }
            let known = self
                .programs
                .iter_mut()
                .find(|counted| counted.program.image == program.image);
            if let Some(counted) = known {
                if counted.last != finding.id {
                    counted.last = finding.id;
                    counted.findings += 1;
                }
                counted.program.suspected &= program.suspected;
                continue;
            }
            let mut seen = 0;
            if self.programs.len() >= COUNTED {
                let all = 0..self.programs.len();
                let Some(least) = all.min_by_key(|&at| self.programs[at].findings) else {
                    continue;
                };
                seen = self.programs.swap_remove(least).findings;
            }
            self.programs.push(Counted {
                program: Program {
                    // It stands for every time the program was seen.
                    parent: None,
                    command_line: None,
                    ..program.clone()
                },
                findings: seen + 1,
                last: finding.id,
            });
        }
    }

    /// A finding that had changed last at `changed` was set aside. `closed` is when the user
    /// closed the finding about it, if it is closed: what came before is not news.
    pub fn set_aside(&mut self, changed: Timestamp, now: Timestamp, closed: Option<Timestamp>) {
        self.set_aside.push_back(now);
        if self.set_aside.len() > MANY {
            self.set_aside.pop_front();
        }
        // In both directions, because the clock may have been moved.
        let within = |at: Timestamp, time: i64| {
            closed.is_none_or(|closed| at > closed) && now.0.abs_diff(at.0) < time.unsigned_abs()
        };
        let many = self.set_aside.len() >= MANY;
        let first = self.set_aside.front();
        self.due |= within(changed, SOON) || (many && first.is_some_and(|&at| within(at, DAY)));
    }

    /// A finding found no place at all.
    pub fn no_room(&mut self) {
        self.due = true;
    }

    /// The user has closed the finding.
    pub fn closed(&mut self) {
        self.due = false;
    }

    /// The finding, when it has something new to say and enough time has passed.
    pub fn next(&mut self, now: Timestamp) -> Option<Finding> {
        if !self.due || !self.said.passed(now, PACE) {
            return None;
        }
        self.due = false;
        self.said = Timer::started(now);
        let mut most: Vec<&Counted> = self.programs.iter().collect();
        most.sort_by_key(|counted| (Reverse(counted.findings), counted.program.suspected));
        let most = most.into_iter().take(NAMED);
        Some(Finding {
            id: FLOOD,
            level: Level::High,
            clues: vec![Clue {
                rule: RuleId::FindingsFlood,
                weight: Weight::Strong,
                at: now,
                subject: Subject::Tripwarden,
                detail: None,
                change: None,
            }],
            programs: most.map(|counted| counted.program.clone()).collect(),
            files: Vec::new(),
            actions: Vec::new(),
            proxy_programs: Vec::new(),
            supersedes: Vec::new(),
        })
    }

    /// Whether a version said at `now` is about something else than the one said at `before`.
    pub fn is_another(before: Timestamp, now: Timestamp) -> bool {
        now.0.abs_diff(before.0) >= DAY.unsigned_abs()
    }
}
