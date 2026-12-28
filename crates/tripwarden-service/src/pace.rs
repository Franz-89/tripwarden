//! Versions of a finding that add only details, held back for a minute at most.
//!
//! A program that starts again and again changes its finding every time, and the whole of it is
//! written on the disk and told to who listens. Until a version is accepted everybody sees the
//! last one that was: the requests, the actions and the notifications agree with what is saved.

use std::collections::{BTreeMap, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;

use tripwarden_core::{Action, FileAnalysis, Finding, Level, RuleId, Subject, Timestamp};

use crate::clock::Timer;
use crate::core::{Core, Output};
use crate::facts;

/// The least time between two versions of a finding, when the second adds only details.
const PACE: i64 = 60_000;
/// Most that the versions held back take, as they would be written. Beyond it the one that has
/// waited longest is accepted.
const MAX_HELD: usize = 8 << 20;
/// Most that what the latest versions said takes, for all findings. One that has no room here
/// is never held back.
const MAX_SAID: usize = 2 << 20;

struct Held {
    finding: Finding,
    bytes: usize,
    /// When a version of this finding began to wait, counted from the first of all.
    order: u64,
}

/// A finding with a version accepted less than a minute ago.
struct Recent {
    accepted: Timer,
    /// What it has said since it changes often, sorted: see [`said`].
    said: Vec<u64>,
    held: Option<Held>,
}

#[derive(Default)]
pub(crate) struct Pace {
    recent: BTreeMap<u64, Recent>,
    /// What the versions held back take.
    held: usize,
    /// How many things are remembered as said.
    said: usize,
    orders: u64,
}

impl Pace {
    /// Whether a version of this finding was accepted less than a minute ago, and said all this.
    fn has_said(&mut self, id: u64, now: Timestamp, all: &[u64]) -> bool {
        self.recent.get_mut(&id).is_some_and(|recent| {
            !recent.accepted.passed(now, PACE)
                && all.iter().all(|one| recent.said.binary_search(one).is_ok())
        })
    }

    /// Holds back a version, in the place of the one of the same finding that waited.
    fn hold(&mut self, finding: Finding) {
        let Some(recent) = self.recent.get_mut(&finding.id) else {
            return;
        };
        let bytes = length(&finding);
        self.orders += 1;
        let mut order = self.orders;
        if let Some(before) = &recent.held {
            self.held -= before.bytes;
            order = before.order;
        }
        self.held += bytes;
        recent.held = Some(Held {
            finding,
            bytes,
            order,
        });
    }

    /// Takes the version that waits, if any.
    pub fn take(&mut self, id: u64) -> Option<Finding> {
        let held = self.recent.get_mut(&id)?.held.take()?;
        self.held -= held.bytes;
        Some(held.finding)
    }

    /// The version that has waited longest, while they take too much.
    fn beyond_limit(&mut self) -> Option<Finding> {
        if self.held <= MAX_HELD {
            return None;
        }
        let waiting = self.recent.iter();
        let waiting = waiting.filter_map(|(&id, recent)| Some((recent.held.as_ref()?.order, id)));
        let (_, id) = waiting.min()?;
        self.take(id)
    }

    /// The findings whose minute has passed, or all of them. Those with nothing that waits are
    /// forgotten.
    fn due(&mut self, now: Timestamp, all: bool) -> Vec<u64> {
        let mut due = Vec::new();
        let said = &mut self.said;
        self.recent.retain(|&id, recent| {
            // Asked for each one, also with `all`: a clock that went back is noticed here.
            if !recent.accepted.passed(now, PACE) && !all {
                return true;
            }
            if recent.held.is_none() {
                *said -= recent.said.len();
                return false;
            }
            due.push(id);
            true
        });
        due
    }

    /// Takes note of what an accepted version says. What earlier ones said stays while the
    /// finding goes on changing: a program that ends and starts again says nothing new.
    fn accepted(&mut self, id: u64, mut said: Vec<u64>, now: Timestamp) {
        if let Some(before) = self.recent.remove(&id) {
            self.said -= before.said.len();
            self.held -= before.held.map_or(0, |held| held.bytes);
            said.extend(before.said);
            said.sort_unstable();
            said.dedup();
        }
        if (self.said + said.len()) * size_of::<u64>() > MAX_SAID {
            return;
        }
        self.said += said.len();
        let recent = Recent {
            accepted: Timer::started(now),
            said,
            held: None,
        };
        self.recent.insert(id, recent);
    }
}

/// What a finding says that the user, or an analysis, must not wait a minute for, sorted: the
/// kinds of clue, the files with what is known of them, what is configured, the actions. One more
/// process of the same file is none of these, and neither is ending it.
fn said(finding: &Finding) -> Vec<u64> {
    let digest = |what: &dyn Fn(&mut DefaultHasher)| {
        let mut hasher = DefaultHasher::new();
        what(&mut hasher);
        hasher.finish()
    };
    let programs = finding.programs.iter();
    let images: HashMap<_, _> = programs
        .filter_map(|program| Some((program.process, program.image.as_ref()?)))
        .collect();
    let mut said = Vec::new();
    for clue in &finding.clues {
        said.push(digest(&|hasher| {
            (0, clue.rule, clue.weight, &clue.detail).hash(hasher);
            // Whether a proxy is on is told by the warnings of the finding.
            if clue.rule != RuleId::UnsignedProxy {
                clue.change.hash(hasher);
            }
            match &clue.subject {
                Subject::Process(key) => images.get(key).hash(hasher),
                subject => subject.hash(hasher),
            }
        }));
    }
    for program in &finding.programs {
        said.push(digest(&|hasher| {
            (1, &program.image, program.suspected).hash(hasher);
        }));
    }
    said.extend(
        finding
            .facts()
            .map(|facts| digest(&|hasher| (2, facts).hash(hasher))),
    );
    for action in &finding.actions {
        said.push(digest(&|hasher| match action {
            Action::TerminateProcess(key) => match images.get(key) {
                Some(image) => (3, image).hash(hasher),
                None => (4, key).hash(hasher),
            },
            action => (5, action).hash(hasher),
        }));
    }
    for id in &finding.supersedes {
        said.push(digest(&|hasher| (6, id).hash(hasher)));
    }
    said.sort_unstable();
    said.dedup();
    said
}

/// The bytes a finding takes when it is written, without writing it.
fn length(finding: &Finding) -> usize {
    struct Count(usize);
    impl io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    // It fails only where writing the finding would.
    let _ = serde_json::to_writer(&mut count, finding);
    count.0
}

impl Core {
    /// Takes a version of a finding returned by the rules, now or, when it adds only details to
    /// one of less than a minute ago, later. Returns the results of analyses already made for
    /// its files.
    pub(crate) fn accept(
        &mut self,
        finding: Finding,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Vec<FileAnalysis> {
        self.scans.note(&finding);
        if !self.adds_details(&finding, now) {
            return self.accept_now(finding, now, out);
        }
        self.findings.kept_warnings(&finding, now);
        self.pace.hold(finding);
        let mut results = Vec::new();
        while let Some(finding) = self.pace.beyond_limit() {
            results.extend(self.accept_now(finding, now, out));
        }
        results
    }

    /// Whether accepting this version now would change only what the last one says in detail.
    fn adds_details(&mut self, finding: &Finding, now: Timestamp) -> bool {
        let id = finding.id;
        // What is being done about a finding is compared with it as it is.
        let work = self.jobs.work.as_ref();
        if work.is_some_and(|work| self.findings.current(work.finding()) == id) {
            return false;
        }
        if !self.pace.has_said(id, now, &said(finding)) {
            return false;
        }
        let Some((state, level)) = self.findings.standing(id) else {
            return false;
        };
        let facts = facts::of(finding);
        let verdict = self.judge(finding, &facts, &finding.supersedes, now);
        finding.level == level
            && verdict.state == state
            && (finding.level == Level::Info || finding.level <= verdict.told)
            && self.findings.warns_of_all(finding)
            && !self.findings.replaces_more(id, facts)
    }

    /// Remembers what was just accepted, from which a minute begins.
    pub(crate) fn note_accepted(&mut self, finding: &Finding, now: Timestamp) {
        self.pace.accepted(finding.id, said(finding), now);
    }

    /// Accepts the version of this finding that waits, if any, before something is decided from
    /// the finding as it is.
    pub(crate) fn accept_held(&mut self, id: u64, now: Timestamp, out: &mut Vec<Output>) {
        if let Some(finding) = self.pace.take(id) {
            let results = self.accept_now(finding, now, out);
            self.give(results, now, now, out);
        }
    }

    /// Accepts the versions that have waited a minute, or `all` of them.
    pub(crate) fn accept_due(&mut self, all: bool, now: Timestamp, out: &mut Vec<Output>) {
        for id in self.pace.due(now, all) {
            self.accept_held(id, now, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_remembered_to_compare_versions_has_a_limit() {
        let now = Timestamp(1_800_000_000_000);
        let later = Timestamp(now.0 + PACE);
        let mut pace = Pace::default();
        let much = |id: u64| (id * 100_000..id * 100_000 + 50_000).collect::<Vec<u64>>();
        for id in 0..10 {
            pace.accepted(id, much(id), now);
        }
        assert!(pace.said * size_of::<u64>() <= MAX_SAID, "{}", pace.said);
        // A finding with no room is never held back; the others are, and one can say more.
        assert!(pace.has_said(0, now, &much(0)[..9]) && !pace.has_said(9, now, &much(9)[..9]));
        pace.accepted(0, vec![7_777_777], now);
        assert!(pace.has_said(0, now, &[0, 7_777_777]));
        // It is all given back.
        assert_eq!(pace.due(later, false), [0; 0]);
        assert_eq!((pace.said, pace.held, pace.recent.len()), (0, 0, 0));
    }
}
