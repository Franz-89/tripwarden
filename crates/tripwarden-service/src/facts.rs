//! What the clues of a finding say, kept short, to tell a new fact from one known already.

use std::hash::{DefaultHasher, Hash, Hasher};

use tripwarden_core::{Change, Clue, Finding, RuleId, Sha256, Subject, Timestamp, Weight, WinPath};

/// Facts remembered of one finding at most: those of its clues, and as many of earlier findings.
const MAX_FACTS: usize = 200;

/// A clue without its text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Fact {
    /// Which rule fired and on what.
    pub pair: u64,
    /// When the clue was raised.
    at: Timestamp,
    /// The content of the file the clue is about, when known.
    content: Option<u64>,
}

/// The facts of a finding, in the order of its clues.
pub(crate) fn of(finding: &Finding) -> Vec<Fact> {
    let fact = |clue| Fact {
        pair: pair(clue),
        at: clue.at,
        content: content(finding, clue),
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
    let Some(latest) = known.iter().map(|known| known.at).max() else {
        return false;
    };
    let mut contents = known.iter().filter_map(|known| known.content).peekable();
    let compared = fact.content.is_some() && contents.peek().is_some();
    if compared && !contents.any(|content| Some(content) == fact.content) {
        return false;
    }
    if clue.change == Some(Change::Present) || known.iter().any(|known| known.at == fact.at) {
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
        | Subject::Shortcut(_) => false,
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
fn content(finding: &Finding, clue: &Clue) -> Option<u64> {
    let mut hasher = DefaultHasher::new();
    content_of(finding, file_of(clue)?)?.hash(&mut hasher);
    Some(hasher.finish())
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

/// What the clues about any of `files` are about, as [`Fact::pair`].
pub(crate) fn about_files(finding: &Finding, files: &[WinPath]) -> Vec<u64> {
    let clues = finding.clues.iter();
    let about = clues.filter(|clue| file_of(clue).is_some_and(|file| files.contains(file)));
    about.map(pair).collect()
}

fn content_of(finding: &Finding, path: &WinPath) -> Option<Sha256> {
    let programs = finding.programs.iter();
    let run = programs.filter(|program| program.image.as_ref() == Some(path));
    let read = finding.files.iter().filter(|facts| facts.path == *path);
    read.chain(run.filter_map(|program| program.facts.as_ref()))
        .find_map(|facts| facts.sha256)
}
