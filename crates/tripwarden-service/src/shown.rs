//! Whether what a user decides, having been shown an older version of a finding, holds for the
//! last one.
//!
//! A program that starts again and again changes its finding all the time, and asking for it is
//! enough to accept the version that waits. What was shown is the same when only times changed,
//! or one run of a program took the place of another that nothing tells apart. Whoever starts
//! programs chooses what changes, so what is not known is never taken for the same.
//!
//! Only what an administrator asked for is remembered, because only they decide. A revision that
//! was only listed or told as news was read by nobody, so findings that change, however many,
//! take nothing from these; and neither does a program that asks for them all the time.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::num::NonZeroU64;

use tripwarden_core::{Action, Finding, ProcessKey, Program, RuleId, Subject};
use tripwarden_store::{StoredFinding, path_digest};

use crate::core::Core;
use crate::digest::digest;

/// Versions remembered of one finding, the latest shown.
const MAX_OF_ONE: usize = 32;
/// And of all: more than the findings there can be, so that each keeps the last one shown.
const MAX_SHOWN: usize = 4_096;
/// Groups of equal clues one after the other, and programs with a proxy, of a version that can
/// still be acted on when it is an older one.
const MAX_GROUPS: usize = 8;

/// The versions of the open findings that were shown, by finding, since its state last changed.
#[derive(Default)]
pub(crate) struct Shown {
    of: BTreeMap<u64, VecDeque<Version>>,
    count: usize,
}

struct Version {
    revision: u64,
    read: Read,
    /// What each clue is and how many there are one after the other: those of a program that
    /// starts again are. `None` when there are too many groups.
    groups: Option<Box<[(u64, usize)]>>,
    /// The programs whose proxies it warned about; `None` when they are too many.
    warned: Option<Box<[NonZeroU64]>>,
}

/// What a version says, with the runs of a program that nothing tells apart as one.
#[derive(PartialEq, Eq)]
struct Read {
    /// All but the actions that end a process: a program that starts again and again is caught
    /// running or not, and is the same.
    said: u64,
    /// The actions, each at its number.
    actions: u64,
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

impl Version {
    fn of(revision: u64, finding: &Finding) -> Self {
        let runs = Runs::of(finding);
        let warned = finding.proxy_programs.iter().map(path_digest);
        Self {
            revision,
            read: runs.read(finding, &[]),
            groups: runs.groups(finding),
            warned: (finding.proxy_programs.len() <= MAX_GROUPS).then(|| warned.collect()),
        }
    }

    /// Whether who was shown this one reads in `now`, which is `finding`, the same about what
    /// they decide.
    fn holds_for(&self, now: &Self, finding: &Finding, decision: Decision) -> bool {
        self.read.said == now.read.said
            && match decision {
                Decision::Dismiss => true,
                Decision::Ignore(clue) => {
                    let then = self.clue(clue);
                    then.is_some() && then == now.clue(clue)
                }
                // A number means another action when the list has changed.
                Decision::Run(chosen) => {
                    self.read.actions == now.read.actions
                        && chosen
                            .iter()
                            .all(|&position| self.warned_of(finding, position))
                }
            }
    }

    /// Whether it warned of the proxy that the action at this position leaves without its
    /// program, if there is one.
    fn warned_of(&self, finding: &Finding, position: u32) -> bool {
        let position = usize::try_from(position).ok();
        let action = position.and_then(|position| finding.actions.get(position));
        let program = action.and_then(|action| finding.program_of(action));
        program
            .filter(|program| finding.proxy_programs.contains(program))
            .is_none_or(|program| {
                let warned = self.warned.as_ref();
                warned.is_some_and(|warned| warned.contains(&path_digest(program)))
            })
    }

    /// What the clue at a position is.
    fn clue(&self, position: u32) -> Option<u64> {
        let mut left = usize::try_from(position).ok()?;
        for &(what, count) in self.groups.as_ref()? {
            if left < count {
                return Some(what);
            }
            left -= count;
        }
        None
    }
}

impl Shown {
    fn add(&mut self, id: u64, version: Version) {
        let of = self.of.entry(id).or_default();
        // Shown again it is the latest, and says the same.
        let before = of.len();
        of.retain(|known| known.revision != version.revision);
        of.push_back(version);
        if of.len() > MAX_OF_ONE {
            of.pop_front();
        }
        self.count = self.count + of.len() - before;
        if self.count > MAX_SHOWN {
            self.give_up_one();
        }
    }

    /// Forgets the oldest version of the finding with the most: whoever has many shown cannot
    /// make the last one of another go.
    fn give_up_one(&mut self) {
        let most = self
            .of
            .iter_mut()
            .max_by_key(|(_, versions)| versions.len());
        let Some((&id, versions)) = most else {
            return;
        };
        versions.pop_front();
        if versions.is_empty() {
            self.of.remove(&id);
        }
        self.count -= 1;
    }

    /// The finding is closed or opened: what was shown before was another matter.
    pub fn forget(&mut self, id: u64) {
        self.count -= self.of.remove(&id).map_or(0, |versions| versions.len());
    }

    /// Keeps only the findings that are still known.
    pub fn retain(&mut self, is_known: impl Fn(u64) -> bool) {
        self.of.retain(|&id, _| is_known(id));
        self.count = self.of.values().map(VecDeque::len).sum();
    }

    fn version(&self, id: u64, revision: u64) -> Option<&Version> {
        let mut versions = self.of.get(&id)?.iter();
        versions.find(|version| version.revision == revision)
    }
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

    fn groups(&self, finding: &Finding) -> Option<Box<[(u64, usize)]>> {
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
        Some(groups.into())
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

impl Core {
    /// Remembers a version of an open finding that is being shown.
    pub(crate) fn note_shown(&mut self, stored: &StoredFinding) {
        let StoredFinding { entry, finding } = stored;
        self.shown
            .add(entry.id, Version::of(entry.revision, finding));
    }

    /// Whether what the user decides, having seen the version `seen`, holds for the finding as it
    /// is now: when nothing but proxies went on or off since, or what they were shown is the
    /// same. In both cases not when one of the actions to run now leaves without its program a
    /// proxy that version did not warn about.
    pub(crate) fn still_holds(
        &self,
        stored: &StoredFinding,
        seen: u64,
        decision: Decision,
    ) -> bool {
        let StoredFinding { entry, finding } = stored;
        if seen == entry.revision {
            return true;
        }
        let chosen = match decision {
            Decision::Run(chosen) => chosen,
            Decision::Dismiss | Decision::Ignore(_) => &[],
        };
        let actions = chosen
            .iter()
            .filter_map(|&position| finding.actions.get(usize::try_from(position).ok()?));
        self.findings.only_proxies_since(stored, seen, actions)
            || self.shown.version(entry.id, seen).is_some_and(|then| {
                let now = Version::of(entry.revision, finding);
                then.holds_for(&now, finding, decision)
            })
    }

    /// Whether a version that waits says what the last one does, so that running the actions of
    /// one is running those of the other.
    pub(crate) fn runs_the_same(&self, waiting: &Finding, last: &Finding) -> bool {
        let known = self.findings.known.get(&waiting.id);
        known.is_some_and(|known| {
            let last = Runs::of(last).read(last, &[]);
            Runs::of(waiting).read(waiting, &known.replaces) == last
        })
    }
}

#[cfg(test)]
mod tests {
    use tripwarden_core::{Level, Timestamp, WinPath};

    use super::*;
    use crate::room_tests::finding;

    /// A finding with this many clues that are all different.
    fn clues(count: usize) -> Finding {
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

    fn holds(then: &Finding, now: &Finding, decision: Decision) -> bool {
        Version::of(1, then).holds_for(&Version::of(2, now), now, decision)
    }

    #[test]
    fn who_has_much_shown_takes_the_place_of_nobody() {
        let mut shown = Shown::default();
        let one = clues(1);
        let mut add = |id, revision| {
            shown.add(id, Version::of(revision, &one));
            let count: usize = shown.of.values().map(VecDeque::len).sum();
            assert_eq!(count, shown.count);
            assert!(count <= MAX_SHOWN);
        };
        // The one that is being decided about, and all the others there can be.
        add(0, 1);
        for revision in 2..=5 {
            for id in 1..=2_200 {
                add(id, revision);
            }
        }
        // Again and again the same.
        for _ in 0..100 {
            add(1, 5);
        }
        assert!(shown.version(0, 1).is_some());
        assert!((1..=2_200).all(|id| shown.version(id, 5).is_some()));
        assert_eq!(shown.count, MAX_SHOWN);

        // With no room left, one that changes more than the others gives up its own.
        for revision in 1_000..2_000 {
            shown.add(5, Version::of(revision, &one));
        }
        assert!(shown.version(5, 1_999).is_some() && shown.version(5, 1_990).is_none());
        assert!(shown.version(0, 1).is_some());
        shown.forget(5);
        shown.retain(|id| id == 0);
        assert_eq!(shown.count, 1);
        shown.forget(0);
        assert_eq!((shown.count, shown.of.len()), (0, 0));
    }

    #[test]
    fn of_one_finding_only_the_latest_shown_are_remembered() {
        let mut shown = Shown::default();
        for revision in 1..=1_000 {
            shown.add(1, Version::of(revision, &clues(1)));
        }
        assert_eq!(shown.count, MAX_OF_ONE);
        let known = |revision| shown.version(1, revision).is_some();
        assert!(known(1_000) && known(969) && !known(968) && !known(1_001));
        // Shown again it takes no place of another.
        for _ in 0..100 {
            shown.add(1, Version::of(1_000, &clues(1)));
        }
        assert!(shown.version(1, 969).is_some());
    }

    #[test]
    fn nothing_is_kept_of_a_finding_that_is_closed_or_opened() {
        use tripwarden_protocol::{Caller, Request};
        use tripwarden_store::State;

        let dir = tempfile::tempdir().unwrap();
        let mut core = crate::tests::open(dir.path(), crate::tests::at(0));
        crate::room_tests::accept(&mut core, clues(1), 1);
        let now = crate::tests::at(2);
        let show_to = |core: &mut Core, caller| {
            core.handle(&Request::Finding { id: 1 }, caller, now);
            core.shown.count
        };
        // Nor of what is shown to who cannot decide.
        assert_eq!(show_to(&mut core, Caller::User), 0);
        let show = |core: &mut Core| show_to(core, Caller::Administrator);
        assert_eq!(show(&mut core), 1);
        for state in [State::Dismissed, State::Open, State::SetAside] {
            core.set_state(1, state, now, &mut Vec::new()).unwrap();
            assert_eq!(core.shown.count, 0, "{state:?}");
            let expected = usize::from(state != State::Dismissed);
            assert_eq!(show(&mut core), expected, "{state:?}");
        }
        let mut other = clues(1);
        (other.id, other.supersedes) = (2, vec![1]);
        crate::room_tests::accept(&mut core, other, 3);
        assert_eq!(core.shown.count, 0);
    }

    #[test]
    fn a_version_takes_little_memory_whatever_it_says() {
        let mut one = clues(100);
        one.proxy_programs = (0..1_000)
            .map(|n| WinPath::new(format!(r"C:\x\{n}.exe")))
            .collect();
        let version = Version::of(1, &one);
        assert!(version.groups.is_none() && version.warned.is_none());
        let most = MAX_GROUPS * (size_of::<(u64, usize)>() + size_of::<NonZeroU64>());
        assert!(MAX_SHOWN * (size_of::<Version>() + most) <= 1_200_000);
    }

    #[test]
    fn clues_of_too_many_kinds_have_no_number_that_lasts() {
        for (count, lasts) in [(MAX_GROUPS, true), (MAX_GROUPS + 1, false)] {
            let then = clues(count);
            let mut now = then.clone();
            // The time alone is another.
            now.clues[0].at.0 += 1;
            assert!(holds(&then, &now, Decision::Dismiss));
            assert_eq!(holds(&then, &now, Decision::Ignore(0)), lasts, "{count}");
            assert!(!holds(&then, &now, Decision::Ignore(100)));
        }
    }

    #[test]
    fn a_program_that_no_clue_names_is_something_to_read() {
        let then = clues(1);
        let mut now = then.clone();
        now.programs.push(Program {
            process: ProcessKey {
                pid: 9,
                started: Timestamp(9),
            },
            parent: None,
            image: Some(WinPath::new(r"C:\x\other.exe")),
            command_line: Some("other.exe".into()),
            command_omitted: 0,
            facts: None,
            suspected: true,
        });
        assert!(!holds(&then, &now, Decision::Dismiss));
    }

    #[test]
    fn an_action_that_leaves_a_proxy_alone_needs_its_warning() {
        let then = clues(1);
        let mut now = then.clone();
        let file = now.files[0].path.clone();
        now.proxy_programs = vec![file.clone()];
        assert!(!holds(&then, &now, Decision::Run(&[0])));
        assert!(holds(&then, &now, Decision::Dismiss));
        assert!(holds(&now, &now, Decision::Run(&[0])));
        assert!(holds(&now, &then, Decision::Run(&[0])));
        // One that warned of more than are remembered is not trusted.
        let mut many = now.clone();
        many.proxy_programs = vec![file; MAX_GROUPS + 1];
        assert!(!holds(&many, &now, Decision::Run(&[0])));
    }
}
