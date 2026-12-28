//! What the clues of a finding say, kept short, to tell a new fact from one known already.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::num::NonZeroU64;

use tripwarden_core::{Change, Clue, Finding, RuleId, Sha256, Subject, Timestamp, Weight, WinPath};
use tripwarden_store::{MovedFile, path_digest};

/// Facts remembered of one finding at most: those of its clues, and as many of earlier findings.
const MAX_FACTS: usize = 200;

/// The content of a file that was moved to quarantine after the clue. A value and not a field of
/// its own, because facts are many.
const MOVED: NonZeroU64 = NonZeroU64::MAX;

/// A clue without its text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Fact {
    /// Which rule fired and on what.
    pub pair: u64,
    /// When the clue was raised.
    at: Timestamp,
    /// The content of the file the clue is about, when known.
    content: Option<NonZeroU64>,
    /// Where that file is, as [`path_digest`]: a quarantine names it so.
    file: Option<NonZeroU64>,
}

/// The facts of a finding, in the order of its clues.
pub(crate) fn of(finding: &Finding) -> Vec<Fact> {
    let fact = |clue| Fact {
        pair: pair(clue),
        at: clue.at,
        content: content(finding, clue),
        file: file_of(clue).map(|file| path_digest(on_disk(finding, file))),
    };
    finding.clues.iter().map(fact).collect()
}

/// Sorted, once each, and no more than can be remembered: the first of the list stay.
pub(crate) fn remembered(mut facts: Vec<Fact>) -> Vec<Fact> {
    facts.truncate(MAX_FACTS);
    facts.sort_unstable();
    facts.dedup();
    facts.shrink_to_fit();
    facts
}

/// Those of a sorted list about the same thing.
fn about(known: &[Fact], pair: u64) -> &[Fact] {
    let start = known.partition_point(|fact| fact.pair < pair);
    let len = known[start..].partition_point(|fact| fact.pair == pair);
    &known[start..start + len]
}

/// Whether a sorted list has something about the same thing.
pub(crate) fn mentions(known: &[Fact], fact: &Fact) -> bool {
    !about(known, fact.pair).is_empty()
}

/// Whether a clue says what is `known` already: the same event read again, or a thing that is
/// still there. `closed` when the user has dealt with it: finding it there later is news.
pub(crate) fn is_known(
    clue: &Clue,
    fact: &Fact,
    known: &[Fact],
    closed: bool,
    now: Timestamp,
) -> bool {
    let known = about(known, fact.pair);
    // Of a file that was moved away only the clue itself is known: finding it there is news.
    let is_moved = |known: &&Fact| known.content == Some(MOVED);
    if known
        .iter()
        .filter(is_moved)
        .any(|moved| moved.at == fact.at)
    {
        return true;
    }
    let known = || known.iter().filter(|known| !is_moved(known));
    let Some(latest) = known().map(|known| known.at).max() else {
        return false;
    };
    let mut contents = known().filter_map(|known| known.content).peekable();
    let compared = fact.content.is_some() && contents.peek().is_some();
    if compared && !contents.any(|content| Some(content) == fact.content) {
        return false;
    }
    if clue.change == Some(Change::Present) || known().any(|known| known.at == fact.at) {
        return true;
    }
    match clue.subject {
        // Its number and its start say which one it is.
        Subject::Process(_) => true,
        // Detections are read again from the history of Defender at every start, the oldest
        // first. When the clock is behind the latest known, nothing can be told from the times.
        Subject::Defender if clue.rule == RuleId::RecurringDetection => {
            fact.at < latest && latest <= now
        }
        // Defender off is read again at every start, and so are files.
        Subject::Defender => !closed,
        Subject::File(_) => !closed && compared,
        Subject::Autostart(_)
        | Subject::Exclusion { .. }
        | Subject::Extension(_)
        | Subject::Proxy(_)
        | Subject::Hosts(_)
        | Subject::Shortcut(_)
        | Subject::HostsUnread(_)
        | Subject::FolderUnread { .. }
        | Subject::Tripwarden => false,
    }
}

/// What [`Fact::pair`] is for Defender being off.
pub(crate) fn defender_off() -> u64 {
    pair(&Clue {
        rule: RuleId::DefenderWeakened,
        weight: Weight::Strong,
        at: Timestamp(0),
        subject: Subject::Defender,
        detail: None,
        change: None,
    })
}

fn pair(clue: &Clue) -> u64 {
    let mut hasher = DefaultHasher::new();
    clue.rule.hash(&mut hasher);
    match &clue.subject {
        Subject::Exclusion { kind, value } => (kind, value.to_lowercase()).hash(&mut hasher),
        // The same subject for every threat.
        Subject::Defender => clue.detail.hash(&mut hasher),
        subject => subject.hash(&mut hasher),
    }
    hasher.finish()
}

/// A digest of the content of the file a clue is about.
fn content(finding: &Finding, clue: &Clue) -> Option<NonZeroU64> {
    let mut hasher = DefaultHasher::new();
    content_of(finding, file_of(clue)?)?.hash(&mut hasher);
    NonZeroU64::new(hasher.finish()).or(Some(NonZeroU64::MIN))
}

/// The file a clue is about, when its content says whether it is the same thing.
fn file_of(clue: &Clue) -> Option<&WinPath> {
    match &clue.subject {
        Subject::File(path) => Some(path),
        // For the other rule on these entries the file is a program of Windows, which changes
        // with every update.
        Subject::Autostart(entry) if clue.rule == RuleId::AutostartUnsigned => {
            entry.target.as_ref()
        }
        _ => None,
    }
}

/// Marks what a finding says of a file that was moved to quarantine since. `moved` is sorted by
/// file. What a run moved after `revision`, the last one of the finding, came later whatever the
/// clock said; so does what the finding itself moved.
pub(crate) fn mark_moved(facts: &mut [Fact], finding: u64, revision: u64, moved: &[MovedFile]) {
    for fact in facts {
        if was_moved(fact, finding, revision, moved) {
            fact.content = Some(MOVED);
        }
    }
}

fn was_moved(fact: &Fact, finding: u64, revision: u64, moved: &[MovedFile]) -> bool {
    let Some(file) = fact.file else { return false };
    let start = moved.partition_point(|moved| moved.file < file);
    let same = moved[start..].iter().take_while(|moved| moved.file == file);
    same.into_iter()
        .any(|moved| moved.finding == finding || moved.run > revision || moved.at >= fact.at)
}

fn on_disk<'a>(finding: &'a Finding, path: &'a WinPath) -> &'a WinPath {
    let mut facts = finding.facts().filter(|facts| facts.path == *path);
    facts
        .find_map(|facts| facts.real_path.as_deref())
        .unwrap_or(path)
}

fn content_of(finding: &Finding, path: &WinPath) -> Option<Sha256> {
    let programs = finding.programs.iter();
    let run = programs.filter(|program| program.image.as_ref() == Some(path));
    let read = finding.files.iter().filter(|facts| facts.path == *path);
    read.chain(run.filter_map(|program| program.facts.as_ref()))
        .find_map(|facts| facts.sha256)
}
