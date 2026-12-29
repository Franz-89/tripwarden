//! Stateful engine: remembers what the events said, raises clues and joins them into findings.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{BuildHasher, Hash, Hasher, RandomState};
use std::sync::Arc;

mod chains;
mod closed;
mod configured;
mod memory;

pub use memory::{Limit, Limits, is_excerpt, may_be_excerpt};

use sha2::Digest;
use tripwarden_core::{
    Action, AnalysisOutcome, AutostartEntry, AutostartKind, Browser, Change, Clue, Engine, Event,
    EventKind, ExclusionKind, ExtensionSource, FileAnalysis, FileFacts, Finding, IgnoreEntry,
    Level, ProcessKey, Program, ProxyKind, ProxySetting, RuleId, Sha256, Signature, Subject,
    Timestamp, Unexamined, UserScope, Weight, WinPath,
};

use crate::actions::is_about_starter;
use crate::definitions::{
    SystemFolders, broad_exclusion, downloads_and_runs, hidden_powershell, is_abused_tool,
    is_document_program, is_interpreter, is_powershell, is_separator_name, is_shell,
    is_windows_name, launches_hidden_interpreter, only_encoded, program_name,
};
use crate::places::hosts_site;
use crate::size;
use crate::tables::{ENCODED_FROM_TRUSTED, TEST_THREATS, weight};

const MINUTE: i64 = 60_000;
const DAY: i64 = 24 * 60 * MINUTE;
/// Clues further apart than this do not add up, and ended processes are forgotten after it.
const CLUE_WINDOW: i64 = 10 * MINUTE;
/// A finding accepts new clues for this long after its last one.
const FINDING_LIFETIME: i64 = DAY;
const DETECTION_WINDOW: i64 = 30 * DAY;
/// Facts read this long after a start still describe the file that was started.
const FACTS_DELAY: i64 = 2 * MINUTE;
/// Blocks of the same threat that make it a recurring one.
const DETECTIONS: usize = 3;
/// A file whose program runs is taken for gone when it is still not there this long after it was
/// first missed: whoever runs it can put it away for a moment. Longer than the first tries of who
/// reads the files, which come within two minutes and find it back, and shorter than the last,
/// after ten.
const GONE_DELAY: i64 = 5 * MINUTE;
/// Subject of a script whose process is unknown.
const UNKNOWN_POWERSHELL: &str = "powershell.exe";
/// How far ahead of the engine's time an event may be and still move it at once.
const CLOCK_STEP: i64 = 5 * MINUTE;
const SWEEP_INTERVAL: i64 = 30_000;
const SWEEP_EVENTS: u32 = 1_000;
/// How often the tables may give back their room: each time their records are moved.
const GIVE_BACK_INTERVAL: i64 = MINUTE;

const MAX_THREATS: usize = 10_000;
const MAX_THREAT_CHARS: usize = 200;
const MAX_CLUES: usize = 100;
/// Processes one finding keeps in memory, those above its clues included.
const MAX_GROUP_PROCESSES: usize = 1_000;
const MAX_SUSPECTS: usize = 256;
const MAX_WATCHED: usize = 256;
const MAX_ANCESTORS: usize = 64;
/// Longest command line kept of a process.
const MAX_COMMAND: usize = 2_048;
/// Longest finding, as JSON. A line of the store and a message hold 8 MiB, and something more
/// than the finding.
const MAX_FINDING_BYTES: usize = 4 << 20;
/// What a finding that got too long is brought back to, so that the next clue finds room.
const CUT_FINDING_BYTES: usize = 3 << 20;
/// A clue longer than this, with all it names, stays only when the others leave room.
const LONG_CLUE_BYTES: usize = CUT_FINDING_BYTES / 8;

/// What the engine must know about the PC and the user's choices.
#[derive(Debug, Clone)]
pub struct Config {
    pub folders: SystemFolders,
    /// Programs that never join the programs they start, in addition to the built-in ones.
    pub separators: Vec<WinPath>,
    /// Clues the user does not want to hear about again.
    pub ignored: Vec<IgnoreEntry>,
    /// Id of the first finding; pass one above the last id already stored.
    pub first_id: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            folders: SystemFolders::default(),
            separators: Vec::new(),
            ignored: Vec::new(),
            first_id: 1,
        }
    }
}

/// Rules engine of section 7 of the design document.
pub struct RulesEngine {
    pub(crate) config: Config,
    limits: Limits,
    next_id: u64,
    /// Of the digests of texts, so that nobody can write two that have the same.
    keys: RandomState,
    /// Time by which things are forgotten, taken from the events: the engine has no clock.
    now: i64,
    /// Time of an event far ahead of `now`, waiting for another to confirm it.
    ahead: Option<i64>,
    /// Date given to what the current event touches: `now`, or the event's own later time.
    stamp: i64,
    last_sweep: i64,
    events_since_sweep: u32,
    gave_back: i64,
    processes: HashMap<ProcessKey, Process>,
    running: HashMap<u32, ProcessKey>,
    by_image: HashMap<WinPath, Vec<ProcessKey>>,
    /// Encoded PowerShells by the process that started them, whose signature decides their
    /// weight. Unlike `watched` they stay, because the facts can change again. Kept apart from
    /// the processes, few of which start one.
    encoded_children: HashMap<ProcessKey, BTreeSet<ProcessKey>>,
    files: HashMap<WinPath, FileRecord>,
    autostarts: HashMap<AutostartKey, Autostart>,
    by_target: HashMap<WinPath, Vec<AutostartKey>>,
    settings: HashMap<Setting, Slot>,
    threats: HashMap<String, Vec<i64>>,
    proxies: Vec<configured::Proxy>,
    hosts_held: Option<configured::Held>,
    memory: memory::Memory,
    groups: BTreeMap<u64, Group>,
    /// The finding that each one that joined another went to, while that is open.
    became: HashMap<u64, u64>,
    /// What can be done from the closed findings that another may follow.
    closed: HashMap<u64, closed::Closed>,
    /// The bytes of what they offer, or more.
    closed_bytes: usize,
    /// Those that offer less since the last sweep, because something was undone.
    withdrawn: BTreeSet<u64>,
    /// For each process that findings gave up, which ones.
    given_up: HashMap<ProcessKey, BTreeSet<u64>>,
    /// The same by the digest of their files, with how many of each finding: an autostart entry
    /// leads to them also when nothing else is remembered of them.
    given_up_files: HashMap<u64, BTreeMap<u64, u32>>,
    /// For each program file, the findings with processes running it and how many.
    member_files: HashMap<WinPath, BTreeMap<u64, u32>>,
    /// Findings whose clues concern a file that no known process runs.
    file_groups: HashMap<WinPath, BTreeSet<u64>>,
    dirty: BTreeSet<u64>,
}

/// A process instance. `known` is false when only its key was mentioned so far.
struct Process {
    known: bool,
    parent: Option<ProcessKey>,
    image: Option<WinPath>,
    command_line: Option<String>,
    /// The same as in the record of the file, until something else is read of it: a build runs
    /// one file thousands of times.
    facts: Option<Arc<FileFacts>>,
    at: i64,
    alive: bool,
    end_seen: bool,
    /// Engine time of the end, or of the first mention for processes never seen starting.
    ended: i64,
    raised: BTreeSet<RuleId>,
    /// Findings that need this process to be remembered.
    groups: BTreeSet<u64>,
    /// Children whose rules depend on facts about this process that are still missing.
    watched: Vec<ProcessKey>,
    /// A PowerShell whose command line says nothing worse than that the command is encoded.
    only_encoded: bool,
    /// One of its script blocks downloads and runs.
    script_runs: bool,
    /// `command_line` has the sign of what was cut, which is no part of the line.
    line_cut: bool,
    /// Characters of the whole line that `command_line` does not have. Windows has no line of
    /// more than 32,767, so this is enough, and it takes no more memory in the record.
    line_omitted: u16,
}

impl Process {
    fn mentioned(now: i64) -> Self {
        Self {
            known: false,
            parent: None,
            image: None,
            command_line: None,
            facts: None,
            at: now,
            alive: false,
            end_seen: false,
            ended: now,
            raised: BTreeSet::new(),
            groups: BTreeSet::new(),
            watched: Vec::new(),
            only_encoded: false,
            script_runs: false,
            line_cut: false,
            line_omitted: 0,
        }
    }

    fn name(&self) -> &str {
        self.image.as_ref().map_or("", program_name)
    }

    /// Takes facts read after the start; returns whether anything changed. With `replace` they
    /// describe the file as it was started, otherwise they only fill gaps for the same content.
    /// `recent` when they were read soon after the start.
    fn learn(&mut self, new: &Arc<FileFacts>, replace: bool, recent: bool) -> bool {
        let Some(old) = &mut self.facts else {
            self.facts = Some(Arc::clone(new));
            return true;
        };
        // A file that cannot be examined now is not the one an earlier start vouched for.
        if replace && (new.sha256.is_some() || new.unexamined.is_some()) {
            let changed = *old != *new;
            *old = Arc::clone(new);
            return changed;
        } else if vouches_too_late(old, new, recent) {
            return false;
        } else if old.sha256.is_none() || new.sha256.is_none() || old.sha256 == new.sha256 {
            let mut both = FileFacts::clone(old);
            // The same content: where it is taken from is where the path leads now.
            both.real_path = match new.sha256 {
                Some(_) => new.real_path.clone(),
                None => both.real_path.take().or_else(|| new.real_path.clone()),
            };
            both.sha256 = both.sha256.or(new.sha256);
            both.signature = both.signature.take().or_else(|| new.signature.clone());
            both.from_internet = both.from_internet.or(new.from_internet);
            both.hidden = both.hidden.or(new.hidden);
            both.unexamined = match both.signature {
                Some(_) => None,
                None => new.unexamined.or(both.unexamined),
            };
            if both == **old {
                return false;
            }
            // Its own only where it says something else than the record of the file.
            *old = if both == **new {
                Arc::clone(new)
            } else {
                Arc::new(both)
            };
            return true;
        }
        false
    }
}

#[derive(Default)]
struct FileRecord {
    facts: Option<Arc<FileFacts>>,
    /// Time of the last facts: they describe every process started before it.
    read_at: i64,
    /// In a box, because few files have one, and a table has places for tens of thousands.
    analysis: Option<Box<FileAnalysis>>,
    /// In a box, as the analysis, and only while it says something.
    past: Option<Box<Past>>,
    used: i64,
}

/// What few files have.
#[derive(Default)]
struct Past {
    /// The last bad thing found in it. It outlives the analysis: a file that cannot be read any
    /// more is not a better one.
    bad: Option<Bad>,
    /// Since when it is not there, while its program runs and the facts are those of before.
    missing_since: Option<i64>,
}

impl FileRecord {
    fn bad(&self) -> Option<&Bad> {
        self.past.as_ref()?.bad.as_ref()
    }

    fn missing_since(&self) -> Option<i64> {
        self.past.as_ref()?.missing_since
    }

    /// The file was seen, or is taken for gone. Returns whether it was missed.
    fn no_longer_missing(&mut self) -> bool {
        let missed = self
            .past
            .as_mut()
            .and_then(|past| past.missing_since.take());
        self.past.take_if(|past| past.bad.is_none());
        missed.is_some()
    }
}

/// A content that something bad was found in.
struct Bad {
    content: Sha256,
    /// What was last read of the file, whichever content it had then.
    read: Option<Arc<FileFacts>>,
}

/// Where an autostart entry is configured, whatever it starts. A digest, because a name can have
/// 16,383 characters and the key is kept more than once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct AutostartKey([u8; 32]);

impl AutostartKey {
    fn new(entry: &AutostartEntry) -> Self {
        let kind = match entry.kind {
            AutostartKind::RunKey => 0,
            AutostartKind::StartupFolder => 1,
            AutostartKind::ScheduledTask => 2,
            AutostartKind::Service => 3,
            AutostartKind::WmiSubscription => 4,
            AutostartKind::Winlogon => 5,
        };
        // One digest inside the other: where one text ends and the next begins cannot be moved.
        let location = sha2::Sha256::digest(entry.location.to_lowercase());
        let whole = sha2::Sha256::new()
            .chain_update([kind])
            .chain_update(location)
            .chain_update(entry.name.to_lowercase());
        Self(whole.finalize().into())
    }
}

struct Autostart {
    entry: AutostartEntry,
    /// Digest of the whole command, when the entry has only an excerpt of it.
    cut: Option<[u8; 32]>,
    at: i64,
    suspects: Vec<ProcessKey>,
    raised: BTreeSet<RuleId>,
    /// Clues of a finding that no longer accepts updates.
    dormant: Vec<Waiting>,
    slot: Slot,
}

impl Autostart {
    /// Whether this is the same entry with the same command, also when only an excerpt is left.
    fn is(&self, entry: &AutostartEntry) -> bool {
        let known = &self.entry;
        known.kind == entry.kind
            && known.location == entry.location
            && known.name == entry.name
            && known.target == entry.target
            && match self.cut {
                None => known.command == entry.command,
                Some(digest) => digest == command_digest(&entry.command),
            }
    }
}

fn command_digest(command: &str) -> [u8; 32] {
    sha2::Sha256::digest(command).into()
}

/// What a clue about an autostart entry needs to come back: its subject is the entry, and its
/// processes may be forgotten by then.
struct Waiting {
    rule: RuleId,
    weight: Weight,
    at: Timestamp,
    change: Option<Change>,
    from: i64,
    to: i64,
    undecided: bool,
    ignored: bool,
}

impl Waiting {
    fn new(entry: &Entry) -> Self {
        Self {
            rule: entry.clue.rule,
            weight: entry.clue.weight,
            at: entry.clue.at,
            change: entry.clue.change,
            from: entry.from,
            to: entry.to,
            undecided: entry.undecided,
            ignored: entry.ignored,
        }
    }

    fn about(self, autostart: AutostartEntry) -> Entry {
        let subject = Subject::Autostart(autostart);
        let mut entry = Entry::new(self.rule, self.at.0, subject);
        entry.clue.weight = self.weight;
        entry.clue.change = self.change;
        entry.from = self.from;
        entry.to = self.to;
        entry.undecided = self.undecided;
        entry.ignored = self.ignored;
        entry
    }
}

/// A Defender setting that can be the subject of a clue.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Setting {
    DefenderOff,
    Exclusion(ExclusionKind, String),
    Threat(String),
    Extension(Browser, String, ExtensionSource, UserScope),
    Proxy(ProxyKind, String, UserScope),
    /// A listed site, and whether the lines only block it.
    Hosts(&'static str, bool),
    HostsUnread,
    FolderUnread(String),
    Shortcut(WinPath, UserScope),
}

/// Links something that lasts to the finding it belongs to.
#[derive(Default)]
struct Slot {
    /// Followed through `became`, because that finding may have joined another.
    group: Option<u64>,
    /// Whether a clue of that finding is about it, which keeps it in memory. A finding gives up
    /// clues when it has too many: the thing then only leads to it, for as long as it is
    /// remembered.
    named: bool,
    /// Finding that no longer accepts updates; the next one replaces it.
    expired: Option<u64>,
    /// Last change that mattered; `Removed` when the thing is no longer there.
    change: Option<Change>,
    seen: i64,
}

/// Where the slot of a clue is.
#[derive(PartialEq, Eq, Hash)]
enum Home {
    Autostart(AutostartKey),
    Setting(Setting),
}

impl Home {
    fn of(clue: &Clue) -> Option<Self> {
        match &clue.subject {
            Subject::Autostart(entry) => Some(Self::Autostart(AutostartKey::new(entry))),
            _ => Setting::of(clue).map(Self::Setting),
        }
    }
}

/// A clue with what is needed to join it to others.
#[derive(Clone)]
pub(crate) struct Entry {
    pub(crate) clue: Clue,
    /// Direct parent named by the rule.
    parent: Option<ProcessKey>,
    suspects: Vec<ProcessKey>,
    /// Period covered by the clue and its repetitions.
    from: i64,
    to: i64,
    /// From the process the clue is attributed to up to the top of its family.
    chain: Vec<ProcessKey>,
    /// File of the subject, when it can join clues.
    file: Option<WinPath>,
    /// Raised before enough was known to tell whether the user ignores it.
    undecided: bool,
    /// Found to be ignored after it was raised.
    ignored: bool,
    /// Raised because the program that started a tool could not be examined, which a signature
    /// found later disproves.
    presumed: bool,
    /// Processes this clue makes its finding remember.
    members: Vec<ProcessKey>,
    /// Raised by the event being processed.
    fresh: bool,
    said: Said,
}

/// What is needed at every event of the texts of a clue, which are long and rarely change. It is
/// set when the clue enters a finding and when its subject changes.
#[derive(Clone, Copy, Default)]
struct Said {
    /// Of the subject and the detail.
    digest: u64,
    /// The clue as written.
    bytes: usize,
}

impl Said {
    fn new(clue: &Clue, keys: &RandomState) -> Self {
        Self {
            digest: keys.hash_one((&clue.subject, &clue.detail)),
            bytes: size::clue(clue),
        }
    }
}

impl Entry {
    fn new(rule: RuleId, at: i64, subject: Subject) -> Self {
        Self {
            clue: Clue {
                rule,
                weight: weight(rule),
                at: Timestamp(at),
                subject,
                detail: None,
                change: None,
            },
            parent: None,
            suspects: Vec::new(),
            from: at,
            to: at,
            chain: Vec::new(),
            file: None,
            undecided: false,
            ignored: false,
            presumed: false,
            members: Vec::new(),
            fresh: false,
            said: Said::default(),
        }
    }

    fn same_clue(&self, other: &Self) -> bool {
        self.clue.rule == other.clue.rule
            && self.clue.subject == other.clue.subject
            && self.clue.detail == other.clue.detail
    }

    fn near(&self, other: &Self) -> bool {
        self.from.saturating_sub(other.to) <= CLUE_WINDOW
            && other.from.saturating_sub(self.to) <= CLUE_WINDOW
    }
}

#[derive(Default)]
struct Group {
    entries: Vec<Entry>,
    supersedes: BTreeSet<u64>,
    /// Closed findings that this one goes on from, and will supersede when it offers all that
    /// can still be done from them.
    follows: BTreeSet<u64>,
    /// Processes of the clues, with the number of clues that name each.
    members: BTreeMap<ProcessKey, u32>,
    /// Processes above those of the clues that it does not keep any more, with a digest of the
    /// file of each that is in the chain of a clue.
    given_up: BTreeMap<ProcessKey, Option<u64>>,
    files: Vec<WinPath>,
    /// Engine time of the last clue.
    touched: i64,
    /// Digest of the finding last returned to the caller.
    reported: Option<u64>,
    /// The level it had before clues were given up because of their length.
    level: Option<Level>,
    /// The level of the finding as last written.
    graded: Option<Level>,
    /// The length of the finding as last written, and the bytes of the processes that it keeps
    /// without showing them.
    bytes: usize,
}

/// What a clue is about, for telling repetitions apart: a file, whichever process ran it. As
/// digests, because it is looked up several times.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Thing {
    File(u64),
    Other(u64),
}

/// Position of a process among its ancestors.
struct Lineage {
    chain: Vec<ProcessKey>,
    /// Process above the chain whose later facts may extend it.
    boundary: Option<ProcessKey>,
    is_separator: bool,
}

struct Links {
    chain: Vec<ProcessKey>,
    members: Vec<ProcessKey>,
    file: Option<WinPath>,
    /// Files that join this clue to autostart entries, without a time limit.
    lasting_files: Vec<WinPath>,
}

impl Engine for RulesEngine {
    fn observe(&mut self, event: &Event) -> Vec<Finding> {
        let at = event.at.0;
        // What a pause made too old is forgotten before the event can join it.
        if self.advance_clock(at) {
            self.sweep();
        }
        match &event.kind {
            EventKind::ProcessStarted {
                process,
                parent,
                image,
                command_line,
            } => self.process_started(
                at,
                *process,
                *parent,
                image.as_ref(),
                command_line.as_deref(),
            ),
            EventKind::ProcessEnded { process } => self.process_ended(*process),
            EventKind::ScriptBlock { process, text, .. } => self.script_block(at, *process, text),
            EventKind::DefenderDetection { threat, .. } => self.defender_detection(at, threat),
            EventKind::DefenderState {
                enabled,
                replaced_by_other,
                suspects,
            } => self.defender_state(at, *enabled, *replaced_by_other, suspects),
            EventKind::DefenderExclusion {
                change,
                kind,
                value,
                suspects,
            } => self.defender_exclusion(at, *change, *kind, value, suspects),
            EventKind::Autostart {
                change,
                entry,
                suspects,
            } => self.autostart(at, *change, entry, suspects),
            EventKind::BrowserExtension {
                change,
                extension,
                managed,
                suspects,
            } => self.extension(at, *change, extension, *managed, suspects),
            EventKind::Proxy {
                change,
                proxy,
                suspects,
            } => self.proxy(at, *change, proxy, suspects),
            EventKind::Hosts {
                change,
                entry,
                suspects,
            } => self.hosts_line(at, *change, entry, suspects),
            EventKind::Shortcut {
                change,
                shortcut,
                suspects,
            } => self.shortcut(at, *change, shortcut, suspects),
            EventKind::HostsUnread {
                change,
                reason,
                suspects,
            } => self.hosts_unread(at, *change, *reason, suspects),
            EventKind::FolderUnread {
                change,
                location,
                reason,
                suspects,
            } => self.folder_unread(at, *change, location, *reason, suspects),
            EventKind::FileFacts { facts } => self.file_facts(at, facts),
            EventKind::FileAnalysis { analysis } => self.file_analysis(at, analysis),
            EventKind::EventsLost { .. } => {}
        }
        self.events_since_sweep += 1;
        if self.now.saturating_sub(self.last_sweep) >= SWEEP_INTERVAL
            || (self.events_since_sweep >= SWEEP_EVENTS && self.over_limits())
        {
            self.sweep();
        }
        let findings = self.report();
        self.keep_within_limits();
        findings
    }
}

impl RulesEngine {
    pub fn new(config: Config) -> Self {
        Self::with_limits(config, Limits::default())
    }

    /// An engine that holds more or less than usual, for example to try what it forgets without
    /// filling the tables of a real one.
    pub fn with_limits(config: Config, limits: Limits) -> Self {
        Self {
            next_id: config.first_id,
            keys: RandomState::new(),
            config,
            limits,
            now: i64::MIN,
            ahead: None,
            stamp: i64::MIN,
            last_sweep: i64::MIN,
            events_since_sweep: 0,
            gave_back: i64::MIN,
            processes: HashMap::new(),
            running: HashMap::new(),
            by_image: HashMap::new(),
            encoded_children: HashMap::new(),
            files: HashMap::new(),
            autostarts: HashMap::new(),
            by_target: HashMap::new(),
            settings: HashMap::new(),
            threats: HashMap::new(),
            proxies: Vec::new(),
            hosts_held: None,
            memory: memory::Memory::default(),
            groups: BTreeMap::new(),
            became: HashMap::new(),
            closed: HashMap::new(),
            closed_bytes: 0,
            withdrawn: BTreeSet::new(),
            given_up: HashMap::new(),
            given_up_files: HashMap::new(),
            member_files: HashMap::new(),
            file_groups: HashMap::new(),
            dirty: BTreeSet::new(),
        }
    }

    /// Replaces the ignore list. It applies to later clues: findings already returned stay.
    pub fn set_ignored(&mut self, ignored: Vec<IgnoreEntry>) {
        self.config.ignored = ignored;
    }

    /// Moves the engine's time forward. A single event dated far in the future, by a wrong or
    /// tampered clock, must not make everything look old; after a real pause the next event is
    /// about as far ahead, and confirms the first.
    /// Returns whether a pause was just confirmed.
    fn advance_clock(&mut self, at: i64) -> bool {
        let mut confirmed = false;
        if self.now == i64::MIN || at <= self.now.saturating_add(CLOCK_STEP) {
            self.now = self.now.max(at);
            self.ahead = None;
        } else if let Some(first) = self
            .ahead
            .filter(|first| first.abs_diff(at) <= CLOCK_STEP.unsigned_abs())
        {
            self.now = at.max(first);
            self.ahead = None;
            confirmed = true;
        } else {
            self.ahead = Some(at);
        }
        self.stamp = self.now.max(at);
        confirmed
    }

    // --- Events ---------------------------------------------------------------------------------

    fn process_started(
        &mut self,
        at: i64,
        key: ProcessKey,
        parent: Option<ProcessKey>,
        image: Option<&WinPath>,
        command_line: Option<&str>,
    ) {
        let mentioned_before = self.processes.contains_key(&key);
        if self.processes.get(&key).is_some_and(|known| known.known) {
            return;
        }
        // A PID in use belongs to its most recent process: an older one has ended.
        let newest = match self.running.get(&key.pid).copied() {
            Some(other) if other.started > key.started => false,
            Some(other) => {
                self.process_ended(other);
                true
            }
            None => true,
        };

        let now = self.stamp;
        let cached = image.and_then(|path| {
            let record = self.files.get_mut(path)?;
            record.used = now;
            record.facts.clone()
        });
        let parent = parent.filter(|&parent| parent != key);
        let name = image.map_or("", program_name);
        // Judged on the whole command line, before it is shortened.
        let command = command_line.filter(|_| is_powershell(name));
        let encoded = command.is_some_and(|text| only_encoded(text, name));
        let process = self.mention(key);
        let before = process.size();
        process.known = true;
        process.at = at;
        process.parent = parent;
        process.image = image.cloned();
        match command_line {
            Some(line) if line.len() > MAX_COMMAND => process.cut_line(line, MAX_COMMAND),
            line => process.command_line = line.map(str::to_owned),
        }
        process.facts = cached;
        process.only_encoded = encoded;
        process.alive = newest && !process.end_seen;
        let after = process.size();
        let joined: Vec<u64> = process.groups.iter().copied().collect();
        if process.alive {
            self.running.insert(key.pid, key);
        }
        self.memory.processes.change(before, after);
        if let Some(path) = image {
            // Most files are run by one process at a time.
            self.by_image
                .entry(path.clone())
                .or_insert_with(|| Vec::with_capacity(1))
                .push(key);
            for id in joined {
                self.index_member(path, id);
            }
        }

        if let Some(parent) = parent {
            if encoded {
                self.encoded_children.entry(parent).or_default().insert(key);
            }
            let parent = self.mention(parent);
            let waits = (is_interpreter(name) && !parent.known)
                || (is_abused_tool(name) && signature(parent.facts.as_deref()).is_none());
            if waits && parent.watched.len() < MAX_WATCHED {
                parent.watched.push(key);
            }
        }

        if let Some(path) = image {
            self.adopt_file_clues(path, key, at);
        }
        if command
            .is_some_and(|text| hidden_powershell(text, Some(name)) || downloads_and_runs(text))
        {
            self.raise_for_process(RuleId::SuspiciousPowershell, key, at, at);
        }
        // A script block seen first may have raised the clue already.
        self.weigh_powershell(key);
        self.evaluate_process(key);
        if mentioned_before {
            self.weigh_children(key);
            self.reconsider_process(key);
            self.evaluate_watched(key);
            self.relink_groups_of(key);
        }
    }

    fn process_ended(&mut self, key: ProcessKey) {
        let now = self.stamp;
        let process = self.mention(key);
        process.alive = false;
        process.end_seen = true;
        process.ended = now;
        let groups = process.groups.clone();
        self.dirty.extend(groups);
        if self.running.get(&key.pid) == Some(&key) {
            self.running.remove(&key.pid);
        }
        // Nothing runs any more that could put its file back.
        let image = self.program_file(key).map(|(image, _)| image);
        let gone = image.filter(|image| self.is_missing(image) && !self.is_running(image));
        if let Some(gone) = gone.cloned() {
            self.file_facts(now, &unknown_file(gone));
        }
    }

    fn script_block(&mut self, at: i64, process: Option<ProcessKey>, text: &str) {
        if !downloads_and_runs(text) {
            return;
        }
        match process {
            Some(key) => {
                self.mention(key).script_runs = true;
                self.raise_for_process(RuleId::SuspiciousPowershell, key, at, at);
                self.weigh_powershell(key);
            }
            // Nobody knows which process ran it: name the program, without claiming a folder.
            None => {
                let subject = Subject::File(WinPath::new(UNKNOWN_POWERSHELL));
                self.raise(Entry::new(RuleId::SuspiciousPowershell, at, subject), None);
            }
        }
    }

    fn defender_detection(&mut self, at: i64, threat: &str) {
        // Names are short: one that is not would be kept as long as it came.
        let threat = shorten_to(threat, MAX_THREAT_CHARS);
        let name = threat.to_lowercase();
        let times = self.threats.entry(name.clone()).or_default();
        if times.contains(&at) {
            return;
        }
        times.push(at);
        times.sort_unstable();
        if times.len() > DETECTIONS {
            times.remove(0);
        }
        let (first, last) = (times[0], times[times.len() - 1]);
        if times.len() < DETECTIONS || last.saturating_sub(first) > DETECTION_WINDOW {
            return;
        }
        let mut entry = Entry::new(RuleId::RecurringDetection, last, Subject::Defender);
        entry.clue.detail = Some(threat);
        if TEST_THREATS.contains(&name.as_str()) {
            entry.clue.weight = Weight::Weak;
        }
        self.raise_for_setting(Setting::Threat(name), Change::Added, entry);
    }

    fn defender_state(
        &mut self,
        at: i64,
        enabled: bool,
        replaced_by_other: Option<bool>,
        suspects: &[ProcessKey],
    ) {
        // With another antivirus registered, Defender being off is how Windows should be.
        if enabled || replaced_by_other == Some(true) {
            self.setting_removed(&Setting::DefenderOff);
        } else if replaced_by_other == Some(false) {
            let mut entry = Entry::new(RuleId::DefenderWeakened, at, Subject::Defender);
            entry.suspects = self.mention_all(suspects);
            self.raise_for_setting(Setting::DefenderOff, Change::Added, entry);
        }
    }

    fn defender_exclusion(
        &mut self,
        at: i64,
        change: Change,
        kind: ExclusionKind,
        value: &str,
        suspects: &[ProcessKey],
    ) {
        let setting = Setting::exclusion(kind, value);
        if change == Change::Removed {
            self.setting_removed(&setting);
            return;
        }
        let rule = if broad_exclusion(&self.config.folders, kind, value) {
            RuleId::DefenderWeakened
        } else {
            RuleId::DefenderNarrowExclusion
        };
        let subject = Subject::Exclusion {
            kind,
            value: value.to_owned(),
        };
        let mut entry = Entry::new(rule, at, subject);
        entry.clue.change = Some(change);
        entry.suspects = self.mention_all(suspects);
        self.raise_for_setting(setting, change, entry);
    }

    fn autostart(
        &mut self,
        at: i64,
        change: Change,
        entry: &AutostartEntry,
        suspects: &[ProcessKey],
    ) {
        let key = AutostartKey::new(entry);
        let now = self.stamp;
        if change == Change::Removed {
            let before = self.autostart_bytes(&key);
            if let Some(known) = self.autostarts.get_mut(&key) {
                known.slot.change = Some(change);
                known.slot.seen = now;
                known.dormant = Vec::new();
                self.count_autostart(&key, before);
                self.dirty.extend(self.finding_of_entry(&key));
                self.withdraw(&key);
            }
            return;
        }

        let mut slot = Slot::default();
        if let Some(known) = self.autostarts.get_mut(&key) {
            known.slot.seen = now;
            let unchanged = known.is(entry);
            let expired = known.slot.group.is_none() && known.slot.expired.is_some();
            let renewed = known.slot.is_renewed_by(change);
            if unchanged && known.cut.is_some() {
                self.make_whole(&key, entry);
            }
            if unchanged && !expired && !renewed {
                return;
            }
            if let Some(known) = self.autostarts.get_mut(&key) {
                slot = std::mem::take(&mut known.slot);
            }
            // The finding may propose to undo what is about to be replaced.
            slot.group = self.joined(&slot);
            self.dirty.extend(slot.group);
            if unchanged {
                self.drop_clues(
                    slot.group,
                    |clue| matches!(&clue.subject, Subject::Autostart(old) if old == entry),
                );
                let home = Home::Autostart(key);
                slot.named = slot.group.is_some_and(|id| self.names(id, &home));
            }
        }
        slot.change = Some(change);
        slot.seen = now;
        self.forget_autostarts(std::slice::from_ref(&key));
        if let Some(target) = &entry.target {
            self.by_target.entry(target.clone()).or_default().push(key);
        }
        let suspects = self.mention_all(suspects);
        self.autostarts.insert(
            key,
            Autostart {
                entry: entry.clone(),
                cut: None,
                at,
                suspects,
                raised: BTreeSet::new(),
                dormant: Vec::new(),
                slot,
            },
        );
        self.count_autostart(&key, 0);
        self.evaluate_autostart(&key);
        if let Some(target) = &entry.target {
            self.evaluate_file(target, at);
        }
    }

    /// Gives back the command to an entry that kept an excerpt, and to the clues about it: an
    /// action can undo it again.
    fn make_whole(&mut self, key: &AutostartKey, entry: &AutostartEntry) {
        let before = self.autostart_bytes(key);
        let Some(known) = self.autostarts.get_mut(key) else {
            return;
        };
        known.cut = None;
        let excerpt = std::mem::replace(&mut known.entry, entry.clone());
        self.count_autostart(key, before);
        let Some(id) = self.finding_of_entry(key) else {
            return;
        };
        for clue in self
            .groups
            .get_mut(&id)
            .into_iter()
            .flat_map(|group| &mut group.entries)
        {
            if matches!(&clue.clue.subject, Subject::Autostart(of) if *of == excerpt) {
                clue.clue.subject = Subject::Autostart(entry.clone());
                clue.said = Said::new(&clue.clue, &self.keys);
                self.dirty.insert(id);
            }
        }
    }

    fn file_facts(&mut self, at: i64, facts: &FileFacts) {
        let path = &facts.path;
        if is_gone(facts) && self.may_come_back(at, path) {
            return;
        }
        let record = self.files.entry(path.clone()).or_default();
        let before = record.counted(path);
        record.used = self.stamp;
        let previous_read = record.facts.is_some().then_some(record.read_at);
        record.read_at = record.read_at.max(at);
        let was_missing = record.no_longer_missing();
        if record.facts.as_deref() == Some(facts) {
            if was_missing {
                let after = record.counted(path);
                self.memory.files.change(before, after);
                self.tell_again_of(path);
            }
            return;
        }
        if let (Some(new), Some(analysis)) = (&facts.sha256, &record.analysis)
            && analysis.sha256.is_some_and(|old| old != *new)
        {
            record.analysis = None;
        }
        let content = |facts: &FileFacts| (facts.sha256, facts.unexamined);
        let same_content = record.facts.as_deref().map(content) == Some(content(facts));
        let facts = &Arc::new(facts.clone());
        record.facts = Some(Arc::clone(facts));
        if let Some(bad) = record.past.as_mut().and_then(|past| past.bad.as_mut())
            && facts.sha256.is_some()
        {
            bad.read = Some(Arc::clone(facts));
        }
        let after = record.counted(path);
        self.memory.files.change(before, after);

        let mut changed = BTreeSet::new();
        for key in self.by_image.get(path).cloned().unwrap_or_default() {
            let Some(process) = self.processes.get_mut(&key) else {
                continue;
            };
            let before = process.size();
            let read_since_start = previous_read.is_some_and(|read| read >= process.at);
            let recent = at.saturating_sub(process.at) <= FACTS_DELAY;
            if process.learn(facts, !read_since_start && recent, recent) {
                let after = process.size();
                self.memory.processes.change(before, after);
                self.reconsider_process(key);
                self.evaluate_process(key);
                self.evaluate_watched(key);
                self.weigh_children(key);
                changed.extend(self.findings_of(key));
            }
        }
        // What ran stays what it was, but whether the file can still be read or taken away is
        // told too.
        if !same_content || was_missing {
            self.tell_again_of(path);
        }
        // Once each, however many processes of the file a finding has.
        for id in changed {
            if self.groups.contains_key(&id) {
                self.relink(id);
            }
        }
        self.evaluate_file(path, at);
        self.evaluate_proxies(path);
        for key in self.by_target.get(path).cloned().unwrap_or_default() {
            self.evaluate_autostart(&key);
            if let Some(group) = self.finding_of_entry(&key) {
                self.relink(group);
            }
        }
        let about_file: Vec<u64> = self
            .file_groups
            .get(path)
            .into_iter()
            .flatten()
            .copied()
            .collect();
        self.reconsider(&about_file, &Subject::File(path.clone()));
        for group in about_file {
            self.relink(group);
        }
    }

    /// Whether a file that is not there keeps the facts of before for now: its program runs, and
    /// may have put it away for a moment. Without a second reading they stay, which is harmless:
    /// whatever is done to the file finds nothing there.
    fn may_come_back(&mut self, at: i64, path: &WinPath) -> bool {
        if !self.is_running(path) {
            return false;
        }
        let Some(record) = self.files.get_mut(path) else {
            return false;
        };
        if record.facts.as_deref().is_none_or(is_gone) {
            return false;
        }
        record.used = self.stamp;
        let before = record.counted(path);
        let past = record.past.get_or_insert_default();
        let first = past.missing_since.is_none();
        // A clock that went back must not make it wait for longer.
        let since = past.missing_since.map_or(at, |since| since.min(at));
        past.missing_since = Some(since);
        let after = record.counted(path);
        self.memory.files.change(before, after);
        if first {
            self.tell_again_of(path);
        }
        at.saturating_sub(since) < GONE_DELAY
    }

    /// The findings that name a file are reported again, if what they say of it is another thing.
    fn tell_again_of(&mut self, path: &WinPath) {
        let run = self.by_image.get(path).into_iter().flatten();
        let run = run.flat_map(|key| self.findings_of(*key));
        let about = self.file_groups.get(path).into_iter().flatten().copied();
        let started = self.by_target.get(path).into_iter().flatten();
        let started = started.filter_map(|key| self.finding_of_entry(key));
        let findings: Vec<u64> = run.chain(about).chain(started).collect();
        self.dirty.extend(findings);
    }

    fn file_analysis(&mut self, at: i64, analysis: &FileAnalysis) {
        let path = &analysis.path;
        let record = self.files.entry(path.clone()).or_default();
        let before = record.counted(path);
        record.used = self.stamp;
        record.analysis = Some(Box::new(analysis.clone()));
        if let Some(content) = analysis.sha256
            && !analysis_clues(analysis).is_empty()
            && record.bad().is_none_or(|bad| bad.content != content)
        {
            let read = record.facts.clone();
            record.past.get_or_insert_default().bad = Some(Bad { content, read });
        }
        let after = record.counted(path);
        self.memory.files.change(before, after);

        // Every instance that still runs or is already in a finding, else the latest one.
        let same_file: Vec<ProcessKey> = self
            .by_image
            .get(path)
            .into_iter()
            .flatten()
            .copied()
            .filter(|key| {
                let facts = self
                    .processes
                    .get(key)
                    .and_then(|process| process.facts.as_deref());
                match (facts.and_then(|facts| facts.sha256), analysis.sha256) {
                    (Some(started), Some(analyzed)) => started == analyzed,
                    _ => true,
                }
            })
            .collect();
        let mut subjects: Vec<ProcessKey> = same_file
            .iter()
            .copied()
            .filter(|key| {
                self.processes
                    .get(key)
                    .is_some_and(|process| process.alive || !process.groups.is_empty())
            })
            .collect();
        if subjects.is_empty() {
            subjects.extend(same_file.iter().max_by_key(|key| key.started));
        }
        // A finding holds no more clues than this; the latest instances matter most.
        subjects.sort_unstable_by_key(|key| std::cmp::Reverse(key.started));
        subjects.truncate(MAX_CLUES);
        for (rule, weight, detail) in analysis_clues(analysis) {
            for &key in &subjects {
                // An analysis belongs to the clues that asked for it, however long it took.
                let from = self.last_clue_of(key).map_or(at, |last| last.min(at));
                let mut entry = Entry::new(rule, at, Subject::Process(key));
                entry.from = from;
                entry.clue.weight = weight;
                entry.clue.detail = detail.clone();
                self.raise_entry_for_process(entry, key);
            }
            if subjects.is_empty() {
                let mut entry = Entry::new(rule, at, Subject::File(path.clone()));
                entry.clue.weight = weight;
                entry.clue.detail = detail;
                if !self.is_ignored(&entry) {
                    self.raise(entry, None);
                }
            }
        }
    }

    // --- Rules ----------------------------------------------------------------------------------

    /// Raises the clues that depend on what is known by now about a process and its parent.
    fn evaluate_process(&mut self, key: ProcessKey) {
        let Some(process) = self.processes.get(&key) else {
            return;
        };
        let Some(image) = &process.image else {
            return;
        };
        let at = process.at;
        let name = process.name();
        let facts = process.facts.as_deref();
        let parent = process
            .parent
            .and_then(|parent| self.processes.get(&parent))
            .filter(|parent| parent.known);
        let mut rules = Vec::new();
        if is_unsigned(facts)
            && (self.config.folders.is_unusual(image)
                || facts.is_some_and(|facts| facts.hidden == Some(true)))
        {
            rules.push(RuleId::UnsignedUnusualFolder);
        }
        if self.runs_unexamined(image, facts) {
            rules.push(RuleId::UnexaminedProgram);
        }
        if self.imitates_windows(image, facts) {
            rules.push(RuleId::SystemNameImitation);
        }
        if let Some(parent) = parent {
            if is_interpreter(name) && is_document_program(parent.name()) {
                rules.push(RuleId::DocumentSpawnsInterpreter);
            }
            if is_abused_tool(name)
                && (is_unsigned(parent.facts.as_deref()) || self.started_unexamined(parent))
            {
                rules.push(RuleId::AbusedWindowsTool);
            }
        }
        rules.retain(|rule| !process.raised.contains(rule));

        // The file was analyzed during an earlier start and has not changed.
        let hash = facts.and_then(|facts| facts.sha256);
        let analyzed: Vec<_> = self
            .files
            .get(image)
            .and_then(|record| record.analysis.as_deref())
            .filter(|analysis| hash.is_some() && analysis.sha256 == hash)
            .map(analysis_clues)
            .unwrap_or_default()
            .into_iter()
            .filter(|(rule, ..)| !process.raised.contains(rule))
            .collect();

        for rule in rules {
            self.raise_for_process(rule, key, at, at);
        }
        for (rule, weight, detail) in analyzed {
            let mut entry = Entry::new(rule, at, Subject::Process(key));
            entry.clue.weight = weight;
            entry.clue.detail = detail;
            self.raise_entry_for_process(entry, key);
        }
    }

    /// Evaluates the children that were waiting to know more about this process.
    fn evaluate_watched(&mut self, key: ProcessKey) {
        let Some(process) = self.processes.get_mut(&key) else {
            return;
        };
        let children = if process.known && signature(process.facts.as_deref()).is_some() {
            std::mem::take(&mut process.watched)
        } else {
            process.watched.clone()
        };
        for child in children {
            self.evaluate_process(child);
            self.reconsider_process(child);
        }
    }

    /// Gives the PowerShell clue of a process the weight that what is known now calls for. It can
    /// go down as well as up, so the finding keeps its id and may lower its level.
    fn weigh_powershell(&mut self, key: ProcessKey) {
        let Some(process) = self.processes.get(&key) else {
            return;
        };
        let trusted_parent = || {
            let parent = process
                .parent
                .and_then(|parent| self.processes.get(&parent));
            matches!(
                signature(parent.and_then(|parent| parent.facts.as_deref())),
                Some(Signature::Trusted { .. })
            )
        };
        let weight = if process.only_encoded && !process.script_runs && trusted_parent() {
            ENCODED_FROM_TRUSTED
        } else {
            weight(RuleId::SuspiciousPowershell)
        };
        for &id in &process.groups {
            let Some(group) = self.groups.get_mut(&id) else {
                continue;
            };
            for entry in &mut group.entries {
                if entry.clue.rule == RuleId::SuspiciousPowershell
                    && entry.clue.subject == Subject::Process(key)
                    && entry.clue.weight != weight
                {
                    entry.clue.weight = weight;
                    self.dirty.insert(id);
                }
            }
        }
    }

    fn weigh_children(&mut self, key: ProcessKey) {
        let children: Vec<ProcessKey> = self
            .encoded_children
            .get(&key)
            .map(|children| children.iter().copied().collect())
            .unwrap_or_default();
        for child in children {
            self.weigh_powershell(child);
        }
    }

    fn evaluate_autostart(&mut self, key: &AutostartKey) {
        let Some(known) = self.autostarts.get(key) else {
            return;
        };
        if known.slot.change == Some(Change::Removed) {
            return;
        }
        let entry = &known.entry;
        let mut rules = Vec::new();
        // An excerpt was judged when it was whole.
        if known.cut.is_none() && launches_hidden_interpreter(&entry.command, entry.target.as_ref())
        {
            rules.push(RuleId::AutostartHiddenInterpreter);
        }
        if let Some(target) = &entry.target {
            let facts = self.facts_of(target);
            if is_unsigned(facts) && self.config.folders.is_user_writable(target) {
                rules.push(RuleId::AutostartUnsigned);
            }
            // Wherever it lies: the entry runs it.
            if is_unexamined(facts) {
                rules.push(RuleId::UnexaminedProgram);
            }
        }
        rules.retain(|rule| !known.raised.contains(rule));
        for rule in rules {
            let Some(known) = self.autostarts.get_mut(key) else {
                return;
            };
            known.raised.insert(rule);
            let mut entry = Entry::new(rule, known.at, Subject::Autostart(known.entry.clone()));
            entry.clue.change = known.slot.change;
            entry.suspects = known.suspects.clone();
            if self.is_ignored(&entry) {
                continue;
            }
            let Some(known) = self.autostarts.get_mut(key) else {
                return;
            };
            let expired = known.slot.expired.take();
            let home = self.finding_of_entry(key);
            self.raise_replacing(entry, home, expired);
        }
    }

    /// Raises clues about a file that no known process runs.
    fn evaluate_file(&mut self, path: &WinPath, at: i64) {
        if self.by_image.contains_key(path) || !self.imitates_windows(path, self.facts_of(path)) {
            return;
        }
        let entry = Entry::new(RuleId::SystemNameImitation, at, Subject::File(path.clone()));
        let already_raised = self
            .file_groups
            .get(path)
            .into_iter()
            .flatten()
            .filter_map(|id| self.groups.get(id))
            .any(|group| group.entries.iter().any(|other| other.same_clue(&entry)));
        if !already_raised && !self.is_ignored(&entry) {
            self.raise(entry, None);
        }
    }

    /// Whether a running program counts as one that could not be examined: it lies where the
    /// user can replace it, or starts by itself. Large programs installed elsewhere are common.
    fn runs_unexamined(&self, image: &WinPath, facts: Option<&FileFacts>) -> bool {
        is_unexamined(facts)
            && (self.config.folders.is_user_writable(image) || self.by_target.contains_key(image))
    }

    fn started_unexamined(&self, process: &Process) -> bool {
        process
            .image
            .as_ref()
            .is_some_and(|image| self.runs_unexamined(image, process.facts.as_deref()))
    }

    /// Whether what a clue says was disproved by facts read later. A finding cannot be taken
    /// back, so the clue stays in memory and counts again if the file cannot be read once more.
    fn is_disproved(&self, entry: &Entry) -> bool {
        match (entry.clue.rule, &entry.clue.subject) {
            (RuleId::UnexaminedProgram, Subject::Process(key)) => self
                .program_file(*key)
                .is_some_and(|(_, facts)| signature(facts).is_some()),
            (RuleId::UnexaminedProgram, Subject::Autostart(entry)) => entry
                .target
                .as_ref()
                .is_some_and(|target| signature(self.facts_of(target)).is_some()),
            (RuleId::UnsignedProxy, Subject::Proxy(proxy)) if entry.presumed => {
                proxy.local_program.as_ref().is_some_and(|program| {
                    let facts = self.facts_of(program);
                    signature(facts).is_some() && !is_unsigned(facts)
                })
            }
            (RuleId::AbusedWindowsTool, Subject::Process(key)) if entry.presumed => self
                .parent_of(*key)
                .and_then(|parent| self.program_file(parent))
                .is_some_and(|(_, facts)| signature(facts).is_some() && !is_unsigned(facts)),
            _ => false,
        }
    }

    fn imitates_windows(&self, path: &WinPath, facts: Option<&FileFacts>) -> bool {
        facts.is_some_and(|facts| facts.signature != Some(Signature::Microsoft))
            && is_windows_name(program_name(path))
            && !self.config.folders.in_protected_windows(path)
    }

    // --- Clues ----------------------------------------------------------------------------------

    fn raise_for_process(&mut self, rule: RuleId, key: ProcessKey, from: i64, to: i64) {
        let mut entry = Entry::new(rule, to, Subject::Process(key));
        entry.from = from;
        if matches!(
            rule,
            RuleId::DocumentSpawnsInterpreter | RuleId::AbusedWindowsTool
        ) {
            entry.parent = self.processes.get(&key).and_then(|process| process.parent);
        }
        entry.presumed = rule == RuleId::AbusedWindowsTool
            && entry
                .parent
                .and_then(|parent| self.processes.get(&parent))
                .is_some_and(|parent| is_unexamined(parent.facts.as_deref()));
        self.raise_entry_for_process(entry, key);
    }

    fn raise_entry_for_process(&mut self, entry: Entry, key: ProcessKey) {
        if self.is_ignored(&entry) {
            return;
        }
        let process = self.mention(key);
        let first = process.raised.is_empty();
        process.raised.insert(entry.clue.rule);
        let is_shell = is_shell(process.name());
        self.raise(entry, None);
        // A shell with a clue of its own no longer separates the programs it starts.
        if first && is_shell {
            self.relink_groups_of(key);
        }
    }

    fn raise_for_setting(&mut self, setting: Setting, change: Change, entry: Entry) {
        if self.is_ignored(&entry) {
            return;
        }
        let now = self.stamp;
        self.count_new_setting(&setting);
        let slot = self.settings.entry(setting.clone()).or_default();
        slot.seen = now;
        let renewed = slot.is_renewed_by(change);
        // One that is closed is still an answer: the setting was told then.
        let known_home = slot.group;
        let home = self
            .settings
            .get(&setting)
            .and_then(|slot| self.joined(slot))
            .or(known_home);
        if let Some(home) = home
            && !renewed
            && !matches!(setting, Setting::Threat(_))
            && !self.says_otherwise(home, &setting, &entry.clue.subject)
        {
            return;
        }
        let slot = self.settings.entry(setting.clone()).or_default();
        slot.change = Some(change);
        let expired = slot.expired.take();
        self.drop_clues(home, |clue| {
            clue.rule == entry.clue.rule && Setting::of(clue).as_ref() == Some(&setting)
        });
        let home = home.or_else(|| self.hosts_home(&setting));
        self.raise_replacing(entry, home, expired);
    }

    fn setting_removed(&mut self, setting: &Setting) {
        let now = self.stamp;
        if let Some(slot) = self.settings.get_mut(setting) {
            slot.change = Some(Change::Removed);
            slot.seen = now;
            self.dirty.extend(
                self.settings
                    .get(setting)
                    .and_then(|slot| self.joined(slot)),
            );
        }
    }

    fn raise_replacing(&mut self, entry: Entry, home: Option<u64>, expired: Option<u64>) {
        let id = self.raise(entry, home);
        self.follow(id, expired);
    }

    /// Adds a clue to the finding it belongs to, or to a new one, and returns the id.
    fn raise(&mut self, mut entry: Entry, home: Option<u64>) -> u64 {
        entry.fresh = true;
        entry.undecided = self.may_be_ignored_later(&entry);
        if entry.undecided {
            self.watch_starter(&entry);
        }
        let id = home
            .filter(|id| self.groups.contains_key(id))
            .unwrap_or(self.next_id);
        if id == self.next_id {
            self.next_id += 1;
        }
        self.groups.entry(id).or_default().touched = self.stamp;
        self.add_entry(id, entry);
        self.relink(id)
    }

    fn add_entry(&mut self, id: u64, mut entry: Entry) {
        match &entry.clue.subject {
            Subject::Autostart(target) => {
                if let Some(known) = self.autostarts.get_mut(&AutostartKey::new(target)) {
                    known.slot.group = Some(id);
                    known.slot.named = true;
                }
            }
            Subject::File(path) => {
                self.file_groups.entry(path.clone()).or_default().insert(id);
            }
            _ => {
                if let Some(slot) =
                    Setting::of(&entry.clue).and_then(|setting| self.settings.get_mut(&setting))
                {
                    slot.group = Some(id);
                    slot.named = true;
                }
            }
        }
        let Some(group) = self.groups.get_mut(&id) else {
            return;
        };
        if let Subject::File(path) = &entry.clue.subject
            && !group.files.contains(path)
        {
            group.files.push(path.clone());
        }
        if let Some(same) = group.entries.iter_mut().find(|old| old.same_clue(&entry)) {
            same.from = same.from.min(entry.from);
            same.to = same.to.max(entry.to);
            same.clue.at = same.clue.at.min(entry.clue.at);
            return;
        }
        let gave_up = !group.given_up.is_empty();
        let members = entry.members.clone();
        entry.said = Said::new(&entry.clue, &self.keys);
        group.entries.push(entry);
        let crowded = group.entries.len() > 4 * MAX_CLUES;
        for member in members {
            self.join(id, member);
        }
        if gave_up {
            self.keep_named(id);
        }
        // Trimmed once the event is done, unless it brings very many clues.
        if crowded {
            self.trim(id);
        }
    }

    /// Removes clues about to be replaced by a newer version of themselves. The caller sees to
    /// the slot of what they were about, which may get no new one.
    fn drop_clues(&mut self, id: Option<u64>, replaced: impl Fn(&Clue) -> bool) {
        let Some(id) = id else {
            return;
        };
        let Some(group) = self.groups.get_mut(&id) else {
            return;
        };
        let (gone, kept) = std::mem::take(&mut group.entries)
            .into_iter()
            .partition::<Vec<_>, _>(|entry| replaced(&entry.clue));
        group.entries = kept;
        self.forget_given_up(id, &gone);
        for member in gone.into_iter().flat_map(|entry| entry.members) {
            self.leave(id, member);
        }
    }

    /// Takes the hold of a finding off what the clues it gave up were about, unless another of
    /// its clues is about the same: a finding holds a hundred clues, and would otherwise keep in
    /// memory all that ever joined it.
    fn let_go(&mut self, id: u64, gone: &[Entry]) {
        let mut homes: HashSet<Home> = gone
            .iter()
            .filter_map(|entry| Home::of(&entry.clue))
            .collect();
        if homes.is_empty() {
            return;
        }
        for entry in self
            .groups
            .get(&id)
            .into_iter()
            .flat_map(|group| &group.entries)
        {
            if let Some(home) = Home::of(&entry.clue) {
                homes.remove(&home);
            }
        }
        for home in homes {
            let slot = match &home {
                Home::Autostart(key) => self.autostarts.get_mut(key).map(|known| &mut known.slot),
                Home::Setting(setting) => self.settings.get_mut(setting),
            };
            if let Some(slot) = slot {
                slot.named = false;
            }
        }
    }

    /// Whether a clue of the finding is about this.
    fn names(&self, id: u64, home: &Home) -> bool {
        self.groups.get(&id).is_some_and(|group| {
            let mut clues = group.entries.iter().map(|entry| &entry.clue);
            clues.any(|clue| Home::of(clue).as_ref() == Some(home))
        })
    }

    /// The open finding that something leads to: the one its clue was in, or the one that this
    /// joined since.
    fn joined(&self, slot: &Slot) -> Option<u64> {
        self.open_now(slot.group?)
    }

    fn open_now(&self, mut id: u64) -> Option<u64> {
        // Always to a lower number, so this ends.
        while let Some(&other) = self.became.get(&id) {
            id = other;
        }
        self.groups.contains_key(&id).then_some(id)
    }

    fn finding_of_entry(&self, key: &AutostartKey) -> Option<u64> {
        self.joined(&self.autostarts.get(key)?.slot)
    }

    // --- Limits ---------------------------------------------------------------------------------

    fn join(&mut self, id: u64, member: ProcessKey) {
        let Some(group) = self.groups.get_mut(&id) else {
            return;
        };
        let clues = group.members.entry(member).or_default();
        *clues += 1;
        if *clues > 1 {
            return;
        }
        let process = self.mention(member);
        process.groups.insert(id);
        if let Some(image) = process.image.clone() {
            self.index_member(&image, id);
        }
    }

    fn leave(&mut self, id: u64, member: ProcessKey) {
        let Some(group) = self.groups.get_mut(&id) else {
            return;
        };
        let Some(clues) = group.members.get_mut(&member) else {
            return;
        };
        *clues -= 1;
        if *clues == 0 {
            group.members.remove(&member);
            self.release(id, member);
        }
    }

    /// Takes a finding off a process, which may then be forgotten.
    fn release(&mut self, id: u64, member: ProcessKey) {
        let Some(process) = self.processes.get_mut(&member) else {
            return;
        };
        process.groups.remove(&id);
        if let Some(image) = &process.image
            && let Some(ids) = self.member_files.get_mut(image)
        {
            if let Some(count) = ids.get_mut(&id) {
                *count -= 1;
                if *count == 0 {
                    ids.remove(&id);
                }
            }
            if ids.is_empty() {
                self.member_files.remove(image);
            }
        }
    }

    fn index_member(&mut self, image: &WinPath, id: u64) {
        *self
            .member_files
            .entry(image.clone())
            .or_default()
            .entry(id)
            .or_default() += 1;
    }

    fn thing(&self, entry: &Entry) -> Thing {
        let file = match &entry.clue.subject {
            Subject::File(path) => Some(path),
            Subject::Process(key) => self.program_file(*key).map(|(image, _)| image),
            _ => None,
        };
        file.map_or(Thing::Other(entry.said.digest), |path| {
            Thing::File(self.keys.hash_one(path))
        })
    }

    /// The clues of a finding in the order they are given up when it holds too much: repetitions
    /// of a rule on a file first, then the oldest of the weakest. The last to go are a file the
    /// finding has just seen for the first time and, before it, the only clue of a rule, on which
    /// the level depends.
    fn expendable(&self, entries: &[Entry]) -> Vec<usize> {
        let rank = |index: usize| {
            let entry = &entries[index];
            (entry.clue.weight, entry.to, index)
        };
        let things: Vec<Thing> = entries.iter().map(|entry| self.thing(entry)).collect();
        let mut files: HashMap<Thing, usize> = HashMap::new();
        // The clue that stands for all repetitions of a rule on a file.
        let mut survivors: HashMap<(RuleId, Thing), usize> = HashMap::new();
        for (index, (entry, &thing)) in entries.iter().zip(&things).enumerate() {
            *files.entry(thing).or_default() += 1;
            if !entry.ignored && !self.is_disproved(entry) {
                let survivor = survivors.entry((entry.clue.rule, thing)).or_insert(index);
                if rank(index) > rank(*survivor) {
                    *survivor = index;
                }
            }
        }
        let mut rules: HashMap<RuleId, usize> = HashMap::new();
        for (rule, _) in survivors.keys() {
            *rules.entry(*rule).or_default() += 1;
        }
        let mut order: Vec<(u8, usize)> = entries
            .iter()
            .zip(&things)
            .enumerate()
            .map(|(index, (entry, &thing))| {
                let class = if survivors.get(&(entry.clue.rule, thing)) != Some(&index) {
                    0
                } else if entry.fresh && files[&thing] == 1 {
                    3
                } else if rules[&entry.clue.rule] == 1 {
                    2
                } else {
                    1
                };
                (class, index)
            })
            .collect();
        order.sort_by_key(|&(class, index)| (class, rank(index)));
        order.into_iter().map(|(_, index)| index).collect()
    }

    /// Brings a finding back within its limits of clues and processes.
    fn trim(&mut self, id: u64) {
        let Some(group) = self.groups.get(&id) else {
            return;
        };
        let mut left = group.entries.len();
        let within =
            |left: usize, processes: usize| left <= MAX_CLUES && processes <= MAX_GROUP_PROCESSES;
        if within(left, group.members.len()) {
            return;
        }
        if group.members.len() > MAX_GROUP_PROCESSES {
            // An eighth less, so that this is not done again for the next one.
            self.give_up_chain(id, MAX_GROUP_PROCESSES - MAX_GROUP_PROCESSES / 8, 0);
        }
        let Some(group) = self.groups.get(&id) else {
            return;
        };
        if within(left, group.members.len()) {
            return;
        }
        let order = self.expendable(&group.entries);
        let mut gone = vec![false; group.entries.len()];
        for index in order {
            let processes = self.groups.get(&id).map_or(0, |group| group.members.len());
            if within(left, processes) {
                break;
            }
            let Some(group) = self.groups.get_mut(&id) else {
                return;
            };
            gone[index] = true;
            left -= 1;
            for member in std::mem::take(&mut group.entries[index].members) {
                self.leave(id, member);
            }
        }
        self.remove_clues(id, gone);
    }

    /// Brings a finding back to a length that can be saved and sent. The same clues as in
    /// `trim` go first; the level stays the one it had.
    fn cut(&mut self, id: u64, level: Level) {
        let Some(group) = self.groups.get(&id) else {
            return;
        };
        let mut programs: HashSet<ProcessKey> = HashSet::new();
        let mut files: HashSet<&WinPath> = HashSet::new();
        let mut order = self.expendable(&group.entries);
        order.reverse();
        order.sort_by_cached_key(|&index| {
            let entry = &group.entries[index];
            self.length(entry, &programs, &files) > LONG_CLUE_BYTES
        });
        let mut gone = vec![true; group.entries.len()];
        let mut room = CUT_FINDING_BYTES;
        for (position, index) in order.into_iter().enumerate() {
            let entry = &group.entries[index];
            let length = self.length(entry, &programs, &files);
            // A finding has at least one clue. The collector reads no text so long that it
            // could not be saved with one.
            if length <= room || position == 0 {
                gone[index] = false;
                room = room.saturating_sub(length);
                programs.extend(self.named_programs(entry));
                files.extend(named_file(&entry.clue));
            }
        }
        for (index, _) in gone.iter().enumerate().filter(|(_, gone)| **gone) {
            let members = self
                .groups
                .get_mut(&id)
                .map(|group| std::mem::take(&mut group.entries[index].members));
            for member in members.into_iter().flatten() {
                self.leave(id, member);
            }
        }
        self.remove_clues(id, gone);
        if let Some(group) = self.groups.get_mut(&id) {
            group.level = group.level.max(Some(level));
        }
    }

    /// What a clue adds at most to a finding that has some programs and files already.
    fn length(
        &self,
        entry: &Entry,
        programs: &HashSet<ProcessKey>,
        files: &HashSet<&WinPath>,
    ) -> usize {
        let named = self.named_programs(entry).into_iter();
        let programs = named.filter(|key| !programs.contains(key)).map(|key| {
            let program = self.program(key, false);
            // Its file may be put in quarantine, and the process ended.
            let file = program.facts.as_ref().map_or(0, size::file);
            size::program(&program) + file + size::action(&Action::TerminateProcess(key))
        });
        let file = named_file(&entry.clue).filter(|path| !files.contains(path));
        let file = file.map_or(0, |path| 2 * size::file(&self.facts_or_unknown(path)));
        // What an action undoes is written as in the clue.
        2 * size::clue(&entry.clue) + programs.sum::<usize>() + file
    }

    /// The programs that a finding lists because of a clue.
    fn named_programs(&self, entry: &Entry) -> BTreeSet<ProcessKey> {
        let mut named: BTreeSet<ProcessKey> = entry.suspects.iter().copied().collect();
        named.extend(entry.parent);
        if let Subject::Process(key) = entry.clue.subject {
            named.insert(key);
            if entry.clue.rule == RuleId::SuspiciousPowershell {
                named.extend(self.parent_of(key));
            }
        }
        named
    }

    fn remove_clues(&mut self, id: u64, gone: Vec<bool>) {
        let Some(group) = self.groups.get_mut(&id) else {
            return;
        };
        let mut gone = gone.into_iter();
        let (gone, kept) = std::mem::take(&mut group.entries)
            .into_iter()
            .partition::<Vec<_>, _>(|_| gone.next() == Some(true));
        group.entries = kept;
        let mut files: Vec<WinPath> = gone
            .iter()
            .filter_map(|entry| match &entry.clue.subject {
                Subject::File(path) => Some(path.clone()),
                _ => None,
            })
            .collect();
        files.retain(|path| {
            !group
                .entries
                .iter()
                .any(|entry| entry.clue.subject == Subject::File(path.clone()))
        });
        group.files.retain(|file| !files.contains(file));
        for path in files {
            self.forget_file_group(&path, id);
        }
        self.let_go(id, &gone);
        self.forget_given_up(id, &gone);
    }

    /// Hands clues about a file to the process that turns out to run it.
    fn adopt_file_clues(&mut self, path: &WinPath, key: ProcessKey, at: i64) {
        let Some(ids) = self.file_groups.get(path) else {
            return;
        };
        for id in ids.clone() {
            let Some(group) = self.groups.get_mut(&id) else {
                continue;
            };
            let mut adopted = Vec::new();
            for entry in &mut group.entries {
                if entry.clue.subject == Subject::File(path.clone())
                    && entry.from.saturating_sub(at) <= CLUE_WINDOW
                    && at.saturating_sub(entry.to) <= CLUE_WINDOW
                {
                    entry.clue.subject = Subject::Process(key);
                    entry.said = Said::new(&entry.clue, &self.keys);
                    adopted.push(entry.clue.rule);
                }
            }
            if adopted.is_empty() {
                continue;
            }
            let still_named = group
                .entries
                .iter()
                .any(|entry| entry.clue.subject == Subject::File(path.clone()));
            if !still_named {
                group.files.retain(|file| file != path);
                self.forget_file_group(path, id);
            }
            self.mention(key).raised.extend(adopted);
            self.relink(id);
        }
    }

    /// Has the parent of a process tell its child's clue when more is known about it.
    fn watch_starter(&mut self, entry: &Entry) {
        if let Subject::Process(key) = entry.clue.subject
            && is_about_starter(entry.clue.rule)
            && let Some(parent) = self.parent_of(key)
        {
            let watched = &mut self.mention(parent).watched;
            if watched.len() < MAX_WATCHED && !watched.contains(&key) {
                watched.push(key);
            }
        }
    }

    /// Applies the ignore list to clues about `subject` that could not be checked when raised.
    fn reconsider(&mut self, ids: &[u64], subject: &Subject) {
        for &id in ids {
            let count = self.groups.get(&id).map_or(0, |group| group.entries.len());
            for index in 0..count {
                let Some(entry) = self
                    .groups
                    .get(&id)
                    .and_then(|group| group.entries.get(index))
                    .filter(|entry| entry.undecided && entry.clue.subject == *subject)
                else {
                    continue;
                };
                let ignored = self.is_ignored(entry);
                let undecided = !ignored && self.may_be_ignored_later(entry);
                if undecided {
                    let entry = entry.clone();
                    self.watch_starter(&entry);
                }
                if let Some(group) = self.groups.get_mut(&id) {
                    group.entries[index].ignored = ignored;
                    group.entries[index].undecided = undecided;
                }
                if ignored {
                    self.dirty.insert(id);
                }
            }
        }
    }

    fn reconsider_process(&mut self, key: ProcessKey) {
        let Some(process) = self.processes.get(&key) else {
            return;
        };
        let ids: Vec<u64> = process.groups.iter().copied().collect();
        self.reconsider(&ids, &Subject::Process(key));
    }

    // --- Groups ---------------------------------------------------------------------------------

    fn lineage(&self, key: ProcessKey) -> Lineage {
        let mut line = vec![key];
        let mut above = None;
        while let Some(parent) = self
            .processes
            .get(line.last().unwrap_or(&key))
            .and_then(|p| p.parent)
        {
            let known = self
                .processes
                .get(&parent)
                .is_some_and(|parent| parent.known);
            if !known || line.len() == MAX_ANCESTORS {
                above = Some(parent);
                break;
            }
            line.push(parent);
        }

        // From the top down, because a shell separates only below another separator.
        let mut root = line.len() - 1;
        let mut separates = true;
        for index in (0..line.len()).rev() {
            if separates {
                root = index;
            }
            separates = self.is_separator(line[index], separates);
        }
        let boundary = match line.get(root + 1) {
            Some(shell) => self
                .processes
                .get(shell)
                .is_some_and(|process| is_shell(process.name()))
                .then_some(*shell),
            None => above,
        };
        line.truncate(root + 1);
        Lineage {
            chain: line,
            boundary,
            is_separator: separates,
        }
    }

    /// Whether a process starts programs that have nothing to do with each other.
    fn is_separator(&self, key: ProcessKey, below_separator: bool) -> bool {
        let Some(process) = self.processes.get(&key) else {
            return false;
        };
        let Some(image) = &process.image else {
            return false;
        };
        let trusted = matches!(
            signature(process.facts.as_deref()),
            Some(Signature::Microsoft | Signature::Trusted { .. })
        ) || self.config.folders.in_protected_windows(image);
        (is_separator_name(process.name()) && trusted)
            || self.config.separators.contains(image)
            || (is_shell(process.name()) && below_separator && process.raised.is_empty())
    }

    /// Whether clues about this file can be joined: never for files that everything uses, and only
    /// once the signature is known or known to be out of reach.
    fn joins(&self, path: &WinPath, facts: Option<&FileFacts>) -> bool {
        (signature(facts).is_some_and(|signature| *signature != Signature::Microsoft)
            || is_unexamined(facts))
            && !self.config.folders.in_protected_windows(path)
    }

    fn links(&self, entry: &Entry) -> Links {
        let lasts = entry.clue.change == Some(Change::Present);
        let mut links = Links {
            chain: Vec::new(),
            members: Vec::new(),
            file: None,
            lasting_files: Vec::new(),
        };
        let lineage = match (&entry.clue.subject, entry.suspects.as_slice()) {
            (Subject::Process(key), _) => Some(self.lineage(*key)),
            (_, [suspect]) if !lasts => {
                Some(self.lineage(*suspect)).filter(|lineage| !lineage.is_separator)
            }
            _ => None,
        };
        if let Some(lineage) = lineage {
            links.members.extend(&lineage.chain);
            links.members.extend(lineage.boundary);
            links.chain = lineage.chain;
        }
        links.members.extend(entry.parent);
        // Remembered so that the finding can name it, even above a separator.
        if entry.clue.rule == RuleId::SuspiciousPowershell
            && let Subject::Process(key) = entry.clue.subject
        {
            links.members.extend(self.parent_of(key));
        }
        links.members.extend(&entry.suspects);

        for key in &links.chain {
            if let Some(process) = self.processes.get(key)
                && let Some(image) = &process.image
                && self.joins(image, process.facts.as_deref())
            {
                if entry.clue.subject == Subject::Process(*key) {
                    links.file = Some(image.clone());
                }
                links.lasting_files.push(image.clone());
            }
        }
        match &entry.clue.subject {
            Subject::File(path) if self.joins(path, self.facts_of(path)) => {
                links.file = Some(path.clone());
                links.lasting_files.push(path.clone());
            }
            Subject::Autostart(AutostartEntry {
                target: Some(target),
                ..
            })
            | Subject::Proxy(ProxySetting {
                local_program: Some(target),
                ..
            }) if self.joins(target, self.facts_of(target)) => {
                links.lasting_files.push(target.clone());
            }
            _ => {}
        }
        links
    }

    /// Joins a group to every group its clues belong with, given what is known now.
    fn relink(&mut self, id: u64) -> u64 {
        let mut found = BTreeSet::new();
        let mut started = HashSet::new();
        let count = self.groups.get(&id).map_or(0, |group| group.entries.len());
        for index in 0..count {
            let Some(entry) = self
                .groups
                .get(&id)
                .and_then(|group| group.entries.get(index))
            else {
                break;
            };
            // Changed in place: a clue can have a long text.
            let links = self.links(entry);
            let mut members = links.members;
            members.sort_unstable();
            members.dedup();
            // What was given up does not come back, unless a clue names it.
            if self
                .groups
                .get(&id)
                .is_some_and(|group| !group.given_up.is_empty())
            {
                for key in self.named_programs(entry) {
                    self.no_more_given_up(id, key);
                }
                if let Some(group) = self.groups.get(&id) {
                    members.retain(|key| !group.given_up.contains_key(key));
                }
            }
            let Some(entry) = self
                .groups
                .get_mut(&id)
                .and_then(|group| group.entries.get_mut(index))
            else {
                break;
            };
            entry.chain = links.chain;
            entry.file = links.file;
            let before = std::mem::replace(&mut entry.members, members.clone());
            if let Some(entry) = self
                .groups
                .get(&id)
                .and_then(|group| group.entries.get(index))
            {
                self.find_related(entry, &links.lasting_files, &mut found);
            }
            started.extend(links.lasting_files);
            if before != members {
                // Join first, so that a process kept is never released in between.
                for member in members {
                    self.join(id, member);
                }
                for member in before {
                    self.leave(id, member);
                }
            }
        }

        // Once for each file, however many clues lead to it and however many entries start it.
        let mut revived = BTreeSet::new();
        for key in started
            .iter()
            .filter_map(|file| self.by_target.get(file))
            .flatten()
        {
            if let Some(known) = self.autostarts.get(key) {
                if !known.dormant.is_empty() {
                    revived.insert(*key);
                }
                found.extend(self.joined(&known.slot));
            }
        }

        let mut id = id;
        for other in found {
            id = self.merge(id, other);
        }
        for key in revived {
            self.revive(id, &key);
        }
        self.dirty.insert(id);
        id
    }

    fn find_related(&self, entry: &Entry, lasting_files: &[WinPath], found: &mut BTreeSet<u64>) {
        let has = |id: u64, matches: &dyn Fn(&Entry) -> bool| {
            self.groups
                .get(&id)
                .is_some_and(|group| group.entries.iter().any(matches))
        };
        let running = |path: &WinPath| {
            self.member_files
                .get(path)
                .into_iter()
                .flat_map(|ids| ids.keys().copied())
        };
        let about_file = |path: &WinPath| self.file_groups.get(path).into_iter().flatten().copied();

        // Same family of processes, within the time window.
        if let Some(root) = entry.chain.last() {
            found.extend(self.findings_of(*root).filter(|&id| {
                // A family whose top was given up, and then forgotten, begins lower by now.
                let group = self.groups.get(&id);
                let lower = group.is_some_and(|group| !group.given_up.is_empty());
                has(id, &|other| {
                    let same =
                        other.chain.last() == Some(root) || (lower && other.chain.contains(root));
                    same && other.near(entry)
                })
            }));
        }
        // Same file, within the time window.
        if let Some(file) = &entry.file {
            let same = |other: &Entry| other.file.as_ref() == Some(file) && other.near(entry);
            let mut candidates: BTreeSet<u64> = about_file(file).collect();
            candidates.extend(running(file));
            found.extend(candidates.into_iter().filter(|&id| has(id, &same)));
        }
        if let Subject::File(path) = &entry.clue.subject {
            found.extend(about_file(path).filter(|&id| {
                has(id, &|other| {
                    other.clue.subject == entry.clue.subject && other.near(entry)
                })
            }));
        }
        // Proxies and what serves them, whenever it runs. The caller looks for autostart entries.
        for file in lasting_files {
            let served = self
                .proxies
                .iter()
                .filter(|known| known.setting.local_program.as_ref() == Some(file));
            found.extend(served.filter_map(|known| {
                self.joined(self.settings.get(&Setting::proxy(&known.setting))?)
            }));
            if matches!(
                entry.clue.subject,
                Subject::Autostart(_) | Subject::Proxy(_)
            ) {
                let runs_it = |key: &ProcessKey| {
                    self.program_file(*key)
                        .is_some_and(|(image, _)| image == file)
                };
                found.extend(
                    running(file).filter(|&id| has(id, &|other| other.chain.iter().any(runs_it))),
                );
                found.extend(about_file(file));
                // The top of a family that a finding does not keep any more.
                let gave_up = self.given_up_files.get(&self.keys.hash_one(file));
                found.extend(gave_up.into_iter().flatten().map(|(&id, _)| id));
            }
        }
    }

    /// Joins two groups under the lower id, which the caller already knows.
    fn merge(&mut self, first: u64, second: u64) -> u64 {
        let (keep, gone) = (first.min(second), first.max(second));
        if keep == gone || !self.groups.contains_key(&keep) {
            return first;
        }
        let Some(old) = self.groups.remove(&gone) else {
            return first;
        };
        self.dirty.remove(&gone);
        self.became.insert(gone, keep);
        self.memory.findings.change(old.bytes, 0);
        for path in &old.files {
            self.forget_file_group(path, gone);
        }
        for &member in old.members.keys() {
            self.release(gone, member);
        }
        for (key, file) in old.given_up {
            self.unlist_given_up(gone, key, file);
            self.now_given_up(keep, key, file);
        }
        if let Some(group) = self.groups.get_mut(&keep) {
            group.touched = group.touched.max(old.touched);
            group.level = group.level.max(old.level);
            group.supersedes.extend(old.supersedes);
            group.follows.extend(old.follows);
            if old.reported.is_some() {
                group.supersedes.insert(gone);
            }
        }
        for entry in old.entries {
            self.add_entry(keep, entry);
        }
        keep
    }

    /// Brings the clues of an autostart entry, whose finding is closed, into a new finding.
    fn revive(&mut self, id: u64, key: &AutostartKey) {
        let before = self.autostart_bytes(key);
        let Some(known) = self.autostarts.get_mut(key) else {
            return;
        };
        let clues = std::mem::take(&mut known.dormant);
        let autostart = known.entry.clone();
        let expired = known.slot.expired.take();
        self.count_autostart(key, before);
        for waiting in clues {
            self.add_entry(id, waiting.about(autostart.clone()));
        }
        self.follow(id, expired);
    }

    fn relink_groups_of(&mut self, key: ProcessKey) {
        let groups: Vec<u64> = self.findings_of(key).collect();
        for id in groups {
            // An earlier round may have joined this group to another.
            if self.groups.contains_key(&id) {
                self.relink(id);
            }
        }
    }

    // --- Findings -------------------------------------------------------------------------------

    /// Returns the findings touched by the last event that differ from what was last returned.
    fn report(&mut self) -> Vec<Finding> {
        let mut findings = Vec::new();
        for id in std::mem::take(&mut self.dirty) {
            self.trim(id);
            let Some(mut finding) = self.finding(id) else {
                continue;
            };
            let mut written = self.written(id, &finding);
            let mut chain = self.chain_bytes(id, &finding);
            if written.bytes + chain > MAX_FINDING_BYTES && chain > 0 {
                // Nobody sees these lines: they go before any clue does.
                self.shorten_chain(id, &finding);
                chain = self.chain_bytes(id, &finding);
            }
            if written.bytes + chain > MAX_FINDING_BYTES && chain > 0 {
                // Then these programs, and only at last a clue.
                let excess = written.bytes + chain - CUT_FINDING_BYTES;
                self.give_up_chain(id, usize::MAX, excess);
                chain = self.chain_bytes(id, &finding);
            }
            if written.bytes + chain > MAX_FINDING_BYTES {
                self.cut(id, finding.level);
                finding = self.finding(id).unwrap_or(finding);
                written = self.written(id, &finding);
                chain = self.chain_bytes(id, &finding);
            }
            let superseded = self.now_superseded(id, &finding);
            written.bytes += size::ids(superseded.len());
            finding.supersedes.extend(superseded);
            finding.supersedes.sort_unstable();
            self.count_finding(id, written.bytes + chain + self.given_up_bytes(id));
            let digest = self.keys.hash_one((written.digest, &finding.supersedes));
            if let Some(group) = self.groups.get_mut(&id) {
                group.graded = Some(finding.level);
                for entry in &mut group.entries {
                    entry.fresh = false;
                }
                if group.reported != Some(digest) {
                    group.reported = Some(digest);
                    findings.push(finding);
                }
            }
        }
        findings
    }

    /// The clues that a finding tells, and whether they are only what does not hold any more. A
    /// finding cannot be taken back: one left with only ignored or disproved clues keeps them, and
    /// proposes nothing.
    fn told<'a>(&self, group: &'a Group) -> (Vec<&'a Entry>, bool) {
        let entries: Vec<&Entry> = group
            .entries
            .iter()
            .filter(|entry| !entry.ignored && !self.is_disproved(entry))
            .collect();
        if entries.is_empty() {
            (group.entries.iter().collect(), true)
        } else {
            (entries, false)
        }
    }

    /// How long the finding just made of a group is, and a digest of all but what it supersedes.
    /// The long texts of the clues, and of the actions that undo what they say, are not read
    /// again.
    fn written(&self, id: u64, finding: &Finding) -> Said {
        let entries: Vec<&Entry> = self
            .groups
            .get(&id)
            .map_or(Vec::new(), |group| in_time(&self.told(group).0).collect());
        let mut hasher = self.keys.build_hasher();
        let mut bytes = size::without_clues_and_actions(finding);
        finding.level.hash(&mut hasher);
        for Entry { clue, said, .. } in &entries {
            (clue.rule, clue.weight, clue.at, clue.change, said.digest).hash(&mut hasher);
            bytes += said.bytes;
        }
        finding.programs.hash(&mut hasher);
        finding.files.hash(&mut hasher);
        finding.proxy_programs.hash(&mut hasher);
        // The actions are in the order of the clues.
        let mut from = 0;
        for action in &finding.actions {
            let undone = |entry: &&Entry| match (action, &entry.clue.subject) {
                (Action::RemoveAutostart(of), Subject::Autostart(entry)) => of == entry,
                (
                    Action::RemoveExclusion { kind, value },
                    Subject::Exclusion {
                        kind: of,
                        value: said,
                    },
                ) => kind == of && value == said,
                _ => false,
            };
            let after = entries.iter().skip(from).position(undone);
            if let Some(entry) = after.and_then(|after| entries.get(from + after)) {
                from += after.unwrap_or_default();
                (true, entry.said.digest).hash(&mut hasher);
                // Written as in the clue, which has nothing besides it.
                bytes += entry.said.bytes;
            } else {
                (false, action).hash(&mut hasher);
                bytes += size::action(action);
            }
        }
        Said {
            digest: hasher.finish(),
            bytes,
        }
    }

    /// A finding as it stands; `None` when it has no clue.
    fn finding(&self, id: u64) -> Option<Finding> {
        let group = self.groups.get(&id)?;
        if group.entries.is_empty() {
            return None;
        }
        let (entries, silent) = self.told(group);
        let clues: Vec<Clue> = in_time(&entries).map(|entry| entry.clue.clone()).collect();
        let mut programs = self.programs(&entries);
        let level = if silent {
            // What was disproved weighs nothing.
            let true_still = entries.iter().filter(|entry| !self.is_disproved(entry));
            level(
                &true_still
                    .map(|entry| entry.clue.clone())
                    .collect::<Vec<_>>(),
            )
        } else {
            let now = level(&clues);
            group.level.unwrap_or(now).max(now)
        };
        // What the actions go by is what the user is shown, and what they are checked against
        // before they are done.
        for facts in programs
            .iter_mut()
            .filter_map(|program| program.facts.as_mut())
        {
            self.show_last_read(facts, &clues);
        }
        let actions = if silent {
            Vec::new()
        } else {
            self.actions(level, &clues, &programs)
        };
        // Only now: these are named for the reader, and no action is about them.
        self.add_powershell_starters(&entries, &mut programs);
        let mut files = self.idle_files(&entries, &programs);
        for facts in &mut files {
            self.show_last_read(facts, &clues);
        }
        let mut finding = Finding {
            id,
            level,
            actions,
            clues,
            programs,
            files,
            proxy_programs: Vec::new(),
            supersedes: group.supersedes.iter().copied().collect(),
        };
        finding.proxy_programs = self.proxies_broken_by(&finding);
        Some(finding)
    }

    fn programs(&self, entries: &[&Entry]) -> Vec<Program> {
        let mut named = BTreeMap::new();
        for suspect in entries.iter().flat_map(|entry| &entry.suspects) {
            named.insert(*suspect, true);
        }
        for entry in entries {
            if let Subject::Process(key) = entry.clue.subject {
                named.insert(key, false);
            }
            if let Some(parent) = entry.parent {
                named.insert(parent, false);
            }
        }
        let mut programs: Vec<Program> = named
            .into_iter()
            .map(|(key, suspected)| self.program(key, suspected))
            .collect();
        programs.sort_by_key(|program| (program.process.started, program.process.pid));
        programs
    }

    fn program(&self, key: ProcessKey, suspected: bool) -> Program {
        let process = self.processes.get(&key);
        Program {
            command_omitted: process.map_or(0, |process| process.line_omitted.into()),
            process: key,
            parent: process.and_then(|process| process.parent),
            image: process.and_then(|process| process.image.clone()),
            command_line: process.and_then(|process| process.command_line.clone()),
            facts: process.and_then(|process| process.facts.as_deref().cloned()),
            suspected,
        }
    }

    /// Adds the programs that started the PowerShell of a clue, when they are known and nothing
    /// else names them. Whether to act on them is not decided by this rule.
    fn add_powershell_starters(&self, entries: &[&Entry], programs: &mut Vec<Program>) {
        for entry in entries {
            if entry.clue.rule == RuleId::SuspiciousPowershell
                && let Subject::Process(key) = entry.clue.subject
                && let Some(parent) = self.parent_of(key)
                && self
                    .processes
                    .get(&parent)
                    .is_some_and(|parent| parent.known)
                && !programs.iter().any(|program| program.process == parent)
            {
                programs.push(self.program(parent, false));
            }
        }
        programs.sort_by_key(|program| (program.process.started, program.process.pid));
    }

    /// Facts about the files named by clues that none of the listed programs runs.
    fn idle_files(&self, entries: &[&Entry], programs: &[Program]) -> Vec<FileFacts> {
        let mut files: Vec<FileFacts> = Vec::new();
        for entry in entries {
            let Some(path) = named_file(&entry.clue) else {
                continue;
            };
            let listed = files.iter().any(|facts| facts.path == *path)
                || programs
                    .iter()
                    .any(|program| program.image.as_ref() == Some(path));
            if !listed {
                files.push(self.facts_or_unknown(path));
            }
        }
        files
    }

    fn facts_or_unknown(&self, path: &WinPath) -> FileFacts {
        let known = self.facts_of(path).cloned();
        known.unwrap_or_else(|| unknown_file(path.clone()))
    }

    // --- Memory ---------------------------------------------------------------------------------

    /// The record of a process, created when an event names it for the first time.
    fn mention(&mut self, key: ProcessKey) -> &mut Process {
        let now = self.stamp;
        let held = &mut self.memory.processes;
        self.processes.entry(key).or_insert_with(|| {
            let process = Process::mentioned(now);
            held.change(0, process.size());
            process
        })
    }

    fn mention_all(&mut self, keys: &[ProcessKey]) -> Vec<ProcessKey> {
        let keys: Vec<ProcessKey> = keys.iter().copied().take(MAX_SUSPECTS).collect();
        for key in &keys {
            self.mention(*key);
        }
        keys
    }

    pub(crate) fn facts_of(&self, path: &WinPath) -> Option<&FileFacts> {
        self.files.get(path)?.facts.as_deref()
    }

    /// Whether the file was not there when last looked for, and may come back.
    pub(crate) fn is_missing(&self, path: &WinPath) -> bool {
        let record = self.files.get(path);
        record.is_some_and(|record| record.missing_since().is_some())
    }

    /// Whether a program started from this file runs.
    fn is_running(&self, path: &WinPath) -> bool {
        let started = self.by_image.get(path).into_iter().flatten();
        started.into_iter().any(|key| self.is_alive(*key))
    }

    /// Whether the last bad result about this path was about this content.
    pub(crate) fn was_found_bad(&self, facts: &FileFacts) -> bool {
        let bad = self.files.get(&facts.path).and_then(FileRecord::bad);
        bad.is_some_and(|bad| facts.sha256 == Some(bad.content))
    }

    /// Whether the file may still be where these facts found it, with that content. Behind a link
    /// it may whatever is seen there now: whoever made the link can take it away, or lead it
    /// elsewhere, and the file stays where it is.
    pub(crate) fn may_be_there(&self, facts: &FileFacts) -> bool {
        let Some(now) = self.facts_of(&facts.path) else {
            return true;
        };
        let moved = facts.real_path.is_some() && facts.real_path != now.real_path;
        moved || !is_gone(now) && (now.sha256.is_none() || now.sha256 == facts.sha256)
    }

    /// What was last read of a file that is there and cannot be read any more, when something bad
    /// was found in it once. What is done to the file checks the content anyway.
    pub(crate) fn before_it_was_hidden(&self, facts: &FileFacts) -> Option<&FileFacts> {
        if facts.sha256.is_some() || facts.unexamined.is_none() {
            return None;
        }
        self.files.get(&facts.path)?.bad()?.read.as_deref()
    }

    pub(crate) fn parent_of(&self, key: ProcessKey) -> Option<ProcessKey> {
        self.processes.get(&key)?.parent
    }

    pub(crate) fn program_file(&self, key: ProcessKey) -> Option<(&WinPath, Option<&FileFacts>)> {
        let process = self.processes.get(&key)?;
        Some((process.image.as_ref()?, process.facts.as_deref()))
    }

    pub(crate) fn is_alive(&self, key: ProcessKey) -> bool {
        self.processes
            .get(&key)
            .is_some_and(|process| process.alive)
    }

    pub(crate) fn separates(&self, key: ProcessKey) -> bool {
        self.lineage(key).is_separator
    }

    /// Whether the autostart entry is still there, with the same command. Not known of one that
    /// kept an excerpt: an action compares the command with what it undoes.
    pub(crate) fn is_configured(&self, entry: &AutostartEntry) -> bool {
        self.autostarts
            .get(&AutostartKey::new(entry))
            .is_some_and(|known| {
                known.cut.is_none()
                    && known.entry == *entry
                    && known.slot.change != Some(Change::Removed)
            })
    }

    /// Whether the Defender setting a clue is about is still there.
    pub(crate) fn is_set(&self, clue: &Clue) -> bool {
        Setting::of(clue)
            .and_then(|setting| self.settings.get(&setting))
            .is_some_and(|slot| slot.change != Some(Change::Removed))
    }

    fn last_clue_of(&self, key: ProcessKey) -> Option<i64> {
        self.findings_of(key)
            .filter_map(|id| self.groups.get(&id))
            .flat_map(|group| &group.entries)
            .filter(|entry| entry.chain.contains(&key))
            .map(|entry| entry.to)
            .max()
    }

    fn forget_file_group(&mut self, path: &WinPath, id: u64) {
        if let Some(ids) = self.file_groups.get_mut(path) {
            ids.remove(&id);
            if ids.is_empty() {
                self.file_groups.remove(path);
            }
        }
    }

    /// All at once: a flood can give thousands of entries the same target.
    fn forget_autostarts(&mut self, keys: &[AutostartKey]) {
        let mut targets = HashSet::new();
        for key in keys {
            if let Some(known) = self.autostarts.remove(key) {
                self.memory.autostarts.change(known.size(), 0);
                targets.extend(known.entry.target);
            }
        }
        for target in targets {
            if let Some(keys) = self.by_target.get_mut(&target) {
                keys.retain(|key| self.autostarts.contains_key(key));
                if keys.is_empty() {
                    self.by_target.remove(&target);
                }
            }
        }
    }

    /// Whether an open finding has a clue about this, which therefore stays.
    fn is_held(&self, slot: &Slot) -> bool {
        slot.named && slot.group.is_some_and(|id| self.groups.contains_key(&id))
    }

    fn over_limits(&self) -> bool {
        self.processes.len() > self.limits.processes.records
            || self.files.len() > self.limits.files.records
            || self.autostarts.len() > self.limits.autostarts.records
            || self.settings.len() > self.limits.settings.records
            || self.threats.len() > MAX_THREATS
    }

    /// Forgets what is too old, then the oldest of whatever is still too much.
    fn sweep(&mut self) {
        self.last_sweep = self.now;
        self.events_since_sweep = 0;
        self.memory.look_again();
        let now = self.now;

        let closed: Vec<u64> = self
            .groups
            .iter()
            .filter(|(id, group)| {
                now.saturating_sub(group.touched) > FINDING_LIFETIME && !self.dirty.contains(id)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in closed {
            self.close_group(id);
        }
        self.became = self
            .became
            .keys()
            .filter_map(|&id| Some((id, self.open_now(id)?)))
            .collect();

        let ended: Vec<ProcessKey> = self
            .processes
            .iter()
            .filter(|(_, process)| {
                !process.alive
                    && process.groups.is_empty()
                    && now.saturating_sub(process.ended) > CLUE_WINDOW
            })
            .map(|(key, _)| *key)
            .collect();
        self.forget_processes(&ended);
        if self.processes.len() > self.limits.processes.records {
            self.shed_processes();
        }

        if self.files.len() > self.limits.files.records {
            self.shed_files();
        }

        let gone: Vec<AutostartKey> = self
            .autostarts
            .iter()
            .filter(|(_, known)| {
                !self.is_held(&known.slot) && known.slot.change == Some(Change::Removed)
            })
            .map(|(key, _)| *key)
            .collect();
        self.forget_autostarts(&gone);
        if self.autostarts.len() > self.limits.autostarts.records {
            self.shed_autostarts();
        }
        if self.settings.len() > self.limits.settings.records {
            self.shed_settings();
        }

        self.threats.retain(|_, times| {
            times
                .last()
                .is_some_and(|last| now.saturating_sub(*last) <= DETECTION_WINDOW)
        });
        let by_age = self
            .threats
            .iter()
            .map(|(name, times)| (name.clone(), times.last().copied()));
        for name in oldest(by_age, self.threats.len(), MAX_THREATS) {
            self.threats.remove(&name);
        }

        self.review_closed();

        if now.saturating_sub(self.gave_back) >= GIVE_BACK_INTERVAL {
            self.gave_back = now;
            self.give_back();
        }
    }

    /// Whether something lasting is about the file, so that its record stays.
    fn is_needed(&self, path: &WinPath) -> bool {
        self.by_target.contains_key(path)
            || self.member_files.contains_key(path)
            || self.file_groups.contains_key(path)
            || self
                .proxies
                .iter()
                .any(|known| known.setting.local_program.as_ref() == Some(path))
    }

    fn forget_processes(&mut self, keys: &[ProcessKey]) {
        let mut images = BTreeMap::new();
        for key in keys {
            let Some(process) = self.processes.remove(key) else {
                continue;
            };
            self.memory.processes.change(process.size(), 0);
            if self.running.get(&key.pid) == Some(key) {
                self.running.remove(&key.pid);
            }
            if process.only_encoded
                && let Some(parent) = process.parent
                && let Some(children) = self.encoded_children.get_mut(&parent)
            {
                children.remove(key);
                if children.is_empty() {
                    self.encoded_children.remove(&parent);
                }
            }
            if let Some(image) = process.image {
                images.insert(image.text.clone(), image);
            }
        }
        for path in images.values() {
            if let Some(keys) = self.by_image.get_mut(path) {
                keys.retain(|key| self.processes.contains_key(key));
                if keys.is_empty() {
                    self.by_image.remove(path);
                }
            }
        }
    }

    /// Stops updating a finding. Clues about autostart entries wait for something new to join.
    ///
    /// Never one that has something to say: whatever is in `dirty` is returned first, so that a
    /// finding is known to the caller before it can close, however full the table is.
    fn close_group(&mut self, id: u64) {
        debug_assert!(!self.dirty.contains(&id), "finding {id} was not returned");
        self.remember_closed(id);
        let Some(group) = self.groups.remove(&id) else {
            return;
        };
        self.memory.findings.change(group.bytes, 0);
        for path in &group.files {
            self.forget_file_group(path, id);
        }
        for &member in group.members.keys() {
            self.release(id, member);
        }
        for (&key, &file) in &group.given_up {
            self.unlist_given_up(id, key, file);
        }
        for entry in group.entries {
            if let Subject::Autostart(target) = &entry.clue.subject {
                let keeps = self.keeps(target);
                if let Some(known) = self.autostarts.get_mut(&AutostartKey::new(target)) {
                    known.slot.group = None;
                    known.slot.expired = Some(id);
                    if keeps {
                        let key = AutostartKey::new(target);
                        let before = self.autostart_bytes(&key);
                        if let Some(known) = self.autostarts.get_mut(&key) {
                            known.dormant.push(Waiting::new(&entry));
                        }
                        self.count_autostart(&key, before);
                    }
                }
            } else if let Some(slot) =
                Setting::of(&entry.clue).and_then(|setting| self.settings.get_mut(&setting))
            {
                slot.group = None;
                slot.expired = Some(id);
            }
        }
    }
}

impl Slot {
    /// Whether seeing the thing again says something new.
    fn is_renewed_by(&self, change: Change) -> bool {
        match self.change {
            Some(Change::Removed) => true,
            Some(Change::Present) => change == Change::Added,
            Some(Change::Added) | None => false,
        }
    }
}

impl Setting {
    pub(crate) fn exclusion(kind: ExclusionKind, value: &str) -> Self {
        let value = value.trim().to_lowercase().replace('/', "\\");
        let value = match kind {
            ExclusionKind::Extension => value.trim_start_matches('.'),
            ExclusionKind::Path | ExclusionKind::Process => value.trim_end_matches('\\'),
        };
        Self::Exclusion(kind, value.to_owned())
    }

    /// The setting a clue is about, if any.
    fn of(clue: &Clue) -> Option<Self> {
        match &clue.subject {
            Subject::Exclusion { kind, value } => Some(Self::exclusion(*kind, value)),
            Subject::Defender if clue.rule == RuleId::RecurringDetection => clue
                .detail
                .as_ref()
                .map(|threat| Self::Threat(threat.to_lowercase())),
            Subject::Defender => Some(Self::DefenderOff),
            Subject::Extension(extension) => Some(Self::extension(extension)),
            Subject::Proxy(proxy) => Some(Self::proxy(proxy)),
            Subject::Hosts(line) => {
                hosts_site(line).map(|(site, blocked)| Self::Hosts(site, blocked))
            }
            Subject::Shortcut(shortcut) => Some(Self::shortcut(shortcut)),
            Subject::HostsUnread(_) => Some(Self::HostsUnread),
            Subject::FolderUnread { location, .. } => Some(Self::folder(location)),
            Subject::Process(_)
            | Subject::File(_)
            | Subject::Autostart(_)
            | Subject::Tripwarden => None,
        }
    }
}

/// The file a clue is about, when no process is named instead.
fn named_file(clue: &Clue) -> Option<&WinPath> {
    match &clue.subject {
        Subject::File(path) => Some(path),
        Subject::Autostart(entry) => entry.target.as_ref(),
        Subject::Proxy(proxy) => proxy.local_program.as_ref(),
        _ => None,
    }
}

pub(crate) fn signature(facts: Option<&FileFacts>) -> Option<&Signature> {
    facts?.signature.as_ref()
}

/// What is known of a file nobody read, or that is not there.
fn unknown_file(path: WinPath) -> FileFacts {
    FileFacts {
        path,
        real_path: None,
        sha256: None,
        signature: None,
        from_internet: None,
        hidden: None,
        unexamined: None,
    }
}

/// A file that was looked for and is not there: nothing at all is known of it.
pub(crate) fn is_gone(facts: &FileFacts) -> bool {
    let FileFacts {
        path: _,
        real_path,
        sha256,
        signature,
        from_internet,
        hidden,
        unexamined,
    } = facts;
    real_path.is_none()
        && sha256.is_none()
        && signature.is_none()
        && from_internet.is_none()
        && hidden.is_none()
        && unexamined.is_none()
}

/// A file that is there and whose signature could not be read.
pub(crate) fn is_unexamined(facts: Option<&FileFacts>) -> bool {
    facts.is_some_and(|facts| facts.unexamined.is_some() && facts.signature.is_none())
}

/// Whether later facts would clear a file that could not be examined, though they are not about
/// what was started: one too large to read was another file, and one held could have been
/// replaced by then.
fn vouches_too_late(old: &FileFacts, new: &FileFacts, recent: bool) -> bool {
    let vouches = matches!(
        new.signature,
        Some(Signature::Microsoft | Signature::Trusted { .. })
    );
    vouches
        && match old.unexamined {
            Some(Unexamined::TooLarge) => true,
            Some(Unexamined::Held | Unexamined::Unreadable) => !recent,
            None => false,
        }
}

pub(crate) fn is_unsigned(facts: Option<&FileFacts>) -> bool {
    matches!(
        signature(facts),
        Some(Signature::Unsigned | Signature::Invalid)
    )
}

fn analysis_clues(analysis: &FileAnalysis) -> Vec<(RuleId, Weight, Option<String>)> {
    let mut clues = Vec::new();
    if let Some(known) = &analysis.known {
        let rule = RuleId::KnownMalware;
        clues.push((rule, weight(rule), known.name.clone()));
    }
    if let AnalysisOutcome::Completed { yara } = &analysis.outcome {
        for found in yara {
            let rule = RuleId::YaraMatch;
            clues.push((
                rule,
                found.weight.min(weight(rule)),
                Some(found.rule.clone()),
            ));
        }
    }
    clues
}

/// Risk of a set of clues, counting each rule once. A program that could not be examined counts
/// as an unsigned one: large installers unpack unsigned helpers, and the two add nothing to each
/// other.
fn level(clues: &[Clue]) -> Level {
    level_of(clues.iter().map(|clue| (clue.rule, clue.weight)))
}

fn level_of(clues: impl Iterator<Item = (RuleId, Weight)>) -> Level {
    let mut rules: BTreeMap<RuleId, Weight> = BTreeMap::new();
    for (rule, of_clue) in clues {
        let rule = match rule {
            RuleId::UnexaminedProgram => RuleId::UnsignedUnusualFolder,
            // The same place as its lines.
            RuleId::UnreadHosts => RuleId::HostsRedirect,
            rule => rule,
        };
        let weight = rules.entry(rule).or_insert(of_clue);
        *weight = of_clue.max(*weight);
    }
    match (rules.values().max(), rules.len()) {
        (Some(Weight::Strong), _) | (Some(Weight::Medium), 2..) => Level::High,
        (Some(Weight::Medium), _) | (Some(Weight::Weak), 2..) => Level::Review,
        _ => Level::Info,
    }
}

/// Clues in the order in which a finding tells them.
fn in_time<'a>(entries: &[&'a Entry]) -> impl Iterator<Item = &'a Entry> {
    let mut entries = entries.to_vec();
    entries.sort_by_key(|entry| entry.clue.at);
    entries.into_iter()
}

fn shorten_to(text: &str, chars: usize) -> String {
    match text.char_indices().nth(chars) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}

/// When `len` exceeds `limit`, the oldest items to remove so that a tenth of the limit is free.
fn oldest<K, T: Ord + Copy>(
    items: impl Iterator<Item = (K, T)>,
    len: usize,
    limit: usize,
) -> Vec<K> {
    if len <= limit {
        return Vec::new();
    }
    let excess = len - limit + limit / 10;
    let mut items: Vec<(K, T)> = items.collect();
    if items.len() > excess {
        items.select_nth_unstable_by_key(excess, |(_, age)| *age);
        items.truncate(excess);
    }
    items.into_iter().map(|(key, _)| key).collect()
}
