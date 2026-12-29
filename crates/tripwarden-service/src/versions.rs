//! Whether what a user decides, having read an older version of a finding, holds for the last one.
//!
//! A program that starts again and again changes its finding all the time, and reading it is
//! enough to accept the version that waits. What was read is the same when only times changed, or
//! one run of a program took the place of another that nothing tells apart. Whoever starts
//! programs chooses what changes, so what is not known is never taken for the same.

use std::collections::{BTreeSet, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::num::NonZeroU64;

use tripwarden_core::{Action, Finding, ProcessKey, Program, RuleId, Subject, WinPath};
use tripwarden_store::{StoredFinding, path_digest};

use crate::findings::Findings;
use crate::proxies::without_proxies;

/// Versions remembered of a finding, one for all those that say the same in turn.
const MAX_SEEN: usize = 8;
/// And for how the clues were numbered in them: at most this many groups of equal ones.
const MAX_GROUPS: usize = 8;

/// The latest versions of a finding since its state last changed, the last one at the end.
#[derive(Clone, Default)]
pub(crate) struct Versions {
    seen: Vec<Seen>,
    numbered: Vec<Numbered>,
    /// The programs whose proxies it warns about, as [`path_digest`], and since which version.
    pub warned: Vec<(NonZeroU64, u64)>,
}

/// Versions one after the other in which the user reads the same.
#[derive(Clone)]
struct Seen {
    first: u64,
    last: u64,
    /// All that is in it, but its proxies: see [`without_proxies`].
    steady: u64,
    read: Read,
}

/// What a version says, with the runs of a program that nothing tells apart as one.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Read {
    /// All but the actions that end a process: a program that starts again and again is caught
    /// running or not, and is the same.
    said: u64,
    /// The actions, each at its number.
    actions: u64,
}

/// Versions one after the other in which a number means the same clue. Those of a program that
/// starts again come one after the other, so they are kept as groups.
#[derive(Clone)]
struct Numbered {
    first: u64,
    last: u64,
    /// What each clue is and how many there are; `None` when there are too many groups.
    groups: Option<Vec<(u64, usize)>>,
}

/// What the user decides about a finding.
#[derive(Clone, Copy)]
pub(crate) enum Decision<'a> {
    /// Run the actions at these positions.
    Run(&'a [u32]),
    /// Close it as it is.
    Dismiss,
    /// Hear no more about the clue at this position.
    Ignore(u32),
}

impl Versions {
    /// With one more version.
    pub fn next(mut self, revision: u64, finding: &Finding) -> Self {
        let since = |program| {
            let known = self.warned.iter().find(|(known, _)| *known == program);
            known.map_or(revision, |&(_, since)| since)
        };
        let programs = finding.proxy_programs.iter().map(path_digest);
        self.warned = programs.map(|program| (program, since(program))).collect();

        let runs = Runs::of(finding);
        let (steady, read) = (without_proxies(finding), runs.read(finding, &[]));
        match self.seen.last_mut() {
            // A version that had no place on the disk gets a lower number when it finds one.
            Some(last) if last.last < revision && (last.steady, last.read) == (steady, read) => {
                last.last = revision;
            }
            _ => self.seen.push(Seen {
                first: revision,
                last: revision,
                steady,
                read,
            }),
        }
        let groups = runs.groups(finding);
        match self.numbered.last_mut() {
            Some(last) if last.last < revision && continues(&last.groups, &groups) => {
                last.last = revision;
                last.groups = groups;
            }
            _ => self.numbered.push(Numbered {
                first: revision,
                last: revision,
                groups,
            }),
        }
        let excess = self.seen.len().saturating_sub(MAX_SEEN);
        self.seen.drain(..excess);
        let excess = self.numbered.len().saturating_sub(MAX_SEEN);
        self.numbered.drain(..excess);
        self
    }

    /// Whether the user read in the version `seen` what the last one says about what they decide.
    fn says_the_same(&self, seen: u64, decision: Decision) -> bool {
        let holds = |first, last| (first..=last).contains(&seen);
        let then = self.seen.iter().rfind(|then| holds(then.first, then.last));
        let (Some(then), Some(now)) = (then, self.seen.last()) else {
            return false;
        };
        if then.steady == now.steady {
            return true;
        }
        then.read.said == now.read.said
            && match decision {
                // A number means another action when the list has changed.
                Decision::Run(_) => then.read.actions == now.read.actions,
                Decision::Dismiss => true,
                Decision::Ignore(clue) => {
                    let mut numbered = self.numbered.iter();
                    let then = numbered.rfind(|then| holds(then.first, then.last));
                    let then = then.and_then(|then| then.at(clue));
                    let now = self.numbered.last().and_then(|now| now.at(clue));
                    then.is_some() && then == now
                }
            }
    }
}

impl Numbered {
    /// What the clue at a position is.
    fn at(&self, clue: u32) -> Option<u64> {
        let mut left = usize::try_from(clue).ok()?;
        for &(what, count) in self.groups.as_ref()? {
            if left < count {
                return Some(what);
            }
            left -= count;
        }
        None
    }
}

/// Whether every number of `before` means the same in `after`, which can have more.
fn continues(before: &Option<Vec<(u64, usize)>>, after: &Option<Vec<(u64, usize)>>) -> bool {
    let (Some(before), Some(after)) = (before, after) else {
        return false;
    };
    let Some(((what, count), whole)) = before.split_last() else {
        return false;
    };
    after.starts_with(whole)
        && after
            .get(whole.len())
            .is_some_and(|(other, more)| other == what && more >= count)
}

/// The processes of a finding, each as the program it is a run of.
struct Runs(HashMap<ProcessKey, u64>);

impl Runs {
    fn of(finding: &Finding) -> Self {
        let programs: HashMap<_, _> = finding
            .programs
            .iter()
            .map(|program| (program.process, program))
            .collect();
        let of = |program: &Program| {
            // Of the program that started it only its number is said when it is not here.
            let parent = program.parent.map(|parent| {
                let known = programs.get(&parent);
                known.map_or(digest(&(0, parent)), |parent| itself(parent))
            });
            digest(&(itself(program), parent, program.suspected))
        };
        let programs = finding.programs.iter();
        Self(programs.map(|p| (p.process, of(p))).collect())
    }

    fn get(&self, process: ProcessKey) -> u64 {
        self.0
            .get(&process)
            .copied()
            .unwrap_or_else(|| digest(&(1, process)))
    }

    /// What each clue is, whenever it was raised.
    fn clues(&self, finding: &Finding) -> impl Iterator<Item = u64> {
        finding.clues.iter().map(|clue| {
            // A proxy goes on and off as often as its program likes.
            let change = clue.change.filter(|_| clue.rule != RuleId::UnsignedProxy);
            let what = (clue.rule, clue.weight, &clue.detail, change);
            match &clue.subject {
                Subject::Process(process) => digest(&(what, 0, self.get(*process))),
                subject => digest(&(what, 1, subject)),
            }
        })
    }

    /// `replaces` are findings whose place it takes that it does not name itself.
    fn read(&self, finding: &Finding, replaces: &[u64]) -> Read {
        fn once(digests: impl Iterator<Item = u64>) -> BTreeSet<u64> {
            digests.collect()
        }
        let ends = |action: &&Action| matches!(action, Action::TerminateProcess(_));
        let lasting = finding.actions.iter().filter(|action| !ends(action));
        let superseded = finding.supersedes.iter().chain(replaces);
        let said = digest(&(
            finding.level,
            once(self.clues(finding)),
            once(self.0.values().copied()),
            once(finding.files.iter().map(digest)),
            once(lasting.map(digest)),
            superseded.collect::<BTreeSet<_>>(),
        ));
        let actions: Vec<u64> = finding
            .actions
            .iter()
            .map(|action| match action {
                Action::TerminateProcess(process) => digest(&(0, self.get(*process))),
                action => digest(&(1, action)),
            })
            .collect();
        Read {
            said,
            actions: digest(&actions),
        }
    }

    fn groups(&self, finding: &Finding) -> Option<Vec<(u64, usize)>> {
        let mut groups: Vec<(u64, usize)> = Vec::new();
        for clue in self.clues(finding) {
            if let Some((_, count)) = groups.last_mut().filter(|(what, _)| *what == clue) {
                *count += 1;
            } else if groups.len() == MAX_GROUPS {
                return None;
            } else {
                groups.push((clue, 1));
            }
        }
        Some(groups)
    }
}

/// What tells one run of a program from another: the file and its content, and the command line.
/// When one of them is not known, or not whole, only the process itself is the same.
fn itself(program: &Program) -> u64 {
    let known = program.image.is_some()
        && program.command_line.is_some()
        && program.command_omitted == 0
        && program
            .facts
            .as_ref()
            .is_some_and(|facts| facts.sha256.is_some() && facts.unexamined.is_none());
    let process = (!known).then_some(program.process);
    let line = (&program.command_line, program.command_omitted);
    digest(&(process, &program.image, line, &program.facts))
}

fn digest(what: &impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    what.hash(&mut hasher);
    hasher.finish()
}

impl Findings {
    /// Whether what the user decides, having read the version `seen`, holds for the finding as it
    /// is now: when what they read is the same, unless one of the actions to run now leaves
    /// without its program a proxy that version did not warn about.
    pub fn still_holds(&self, stored: &StoredFinding, seen: u64, decision: Decision) -> bool {
        let StoredFinding { entry, finding } = stored;
        if seen == entry.revision {
            return true;
        }
        let Some(versions) = self.versions(entry.id) else {
            return false;
        };
        let is_untold = |program: &WinPath| {
            let program = path_digest(program);
            let mut warned = versions.warned.iter();
            warned.any(|&(known, since)| known == program && since > seen)
        };
        let chosen = match decision {
            Decision::Run(chosen) => chosen,
            Decision::Dismiss | Decision::Ignore(_) => &[],
        };
        let mut actions = chosen
            .iter()
            .filter_map(|&position| finding.actions.get(usize::try_from(position).ok()?));
        versions.says_the_same(seen, decision)
            && !actions.any(|action| finding.program_of(action).is_some_and(is_untold))
    }

    /// Whether a version that waits says what the last one does, so that running the actions of
    /// one is running those of the other.
    pub fn runs_the_same(&self, waiting: &Finding) -> bool {
        let Some(known) = self.known.get(&waiting.id) else {
            return false;
        };
        let last = known.versions.seen.last();
        last.is_some_and(|last| last.read == Runs::of(waiting).read(waiting, &known.replaces))
    }
}

#[cfg(test)]
mod tests {
    use tripwarden_core::Level;

    use super::*;
    use crate::room_tests::finding;

    /// A finding with this many clues that are all different.
    fn clues(count: u64) -> Finding {
        let mut one = finding(1, Level::Review);
        let clue = one.clues[0].clone();
        one.clues = (0..count)
            .map(|number| {
                let mut clue = clue.clone();
                clue.detail = Some(number.to_string());
                clue
            })
            .collect();
        one
    }

    #[test]
    fn only_a_few_versions_are_remembered() {
        let mut versions = Versions::default();
        for revision in 1..=1_000 {
            versions = versions.next(revision, &clues(revision % 7 + 1));
        }
        assert_eq!(versions.seen.len(), MAX_SEEN);
        assert_eq!(versions.numbered.len(), MAX_SEEN);
        // The same was said seven versions ago, and before that nobody knows.
        assert!(versions.says_the_same(993, Decision::Dismiss));
        assert!(versions.says_the_same(993, Decision::Ignore(0)));
        assert!(!versions.says_the_same(994, Decision::Dismiss));
        assert!(!versions.says_the_same(986, Decision::Dismiss));
        assert!(!versions.says_the_same(1_001, Decision::Dismiss));
        // One that says the same all the time is one, however long.
        for revision in 1_001..=5_000 {
            versions = versions.next(revision, &clues(1_000 % 7 + 1));
        }
        assert!(versions.says_the_same(1_000, Decision::Run(&[])));
        assert_eq!(versions.seen.len(), MAX_SEEN);
    }

    #[test]
    fn clues_of_too_many_kinds_have_no_number_that_lasts() {
        for (count, lasts) in [(MAX_GROUPS as u64, true), (MAX_GROUPS as u64 + 1, false)] {
            let first = clues(count);
            let mut second = first.clone();
            // The time alone is another.
            second.clues[0].at.0 += 1;
            let versions = Versions::default().next(1, &first).next(2, &second);
            assert!(versions.says_the_same(1, Decision::Dismiss));
            let ignores = |clue| versions.says_the_same(1, Decision::Ignore(clue));
            assert_eq!(ignores(0), lasts, "{count}");
            assert!(!ignores(100));
        }
    }

    #[test]
    fn a_version_that_got_a_lower_number_is_told_apart() {
        // One that found no place on the disk had a very high number.
        let high = 1 << 60;
        let versions = Versions::default()
            .next(high, &clues(1))
            .next(5, &clues(2))
            .next(6, &clues(2));
        assert!(versions.says_the_same(5, Decision::Dismiss));
        assert!(!versions.says_the_same(high, Decision::Dismiss));
        let versions = versions.next(7, &clues(1));
        assert!(versions.says_the_same(high, Decision::Dismiss));
        assert!(!versions.says_the_same(5, Decision::Dismiss));
        // Also when nothing else has changed.
        let versions = Versions::default().next(high, &clues(1)).next(5, &clues(1));
        for seen in [high, 5] {
            assert!(versions.says_the_same(seen, Decision::Ignore(0)), "{seen}");
        }
    }

    #[test]
    fn a_program_that_no_clue_names_is_something_to_read() {
        let before = clues(1);
        let mut after = before.clone();
        after.programs.push(Program {
            process: ProcessKey {
                pid: 9,
                started: tripwarden_core::Timestamp(9),
            },
            parent: None,
            image: Some(WinPath::new(r"C:\x\other.exe")),
            command_line: Some("other.exe".into()),
            command_omitted: 0,
            facts: None,
            suspected: true,
        });
        // The programs that were only running are no part of what `without_proxies` compares.
        after.clues[0].at.0 += 1;
        let versions = Versions::default().next(1, &before).next(2, &after);
        assert!(!versions.says_the_same(1, Decision::Dismiss));
    }
}
