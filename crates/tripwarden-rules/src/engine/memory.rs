//! Limits in bytes for the tables that keep texts, which the number of their records does not
//! bound. A record is counted when it enters, changes or leaves: going through a table at every
//! event would cost more than the events.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};
use std::hash::Hash;

use tripwarden_core::{
    AnalysisOutcome, AutostartEntry, Change, FileAnalysis, FileFacts, Finding, ProcessKey,
    Signature, Subject, UserScope, WinPath,
};

use super::{
    Autostart, AutostartKey, CLUE_WINDOW, Entry, FACTS_DELAY, FileRecord, Process, RulesEngine,
    Setting, Slot, Waiting, analysis_clues, command_digest, level_of,
};

const MB: usize = 1 << 20;
/// Texts longer than this in a record of a file or of an autostart entry are not ordinary.
/// Windows documents 260 characters for a command of a `Run` key, 262 for one given to `schtasks`
/// and 260 for a path without the long form; with names of 255 at most, an entry stays under
/// 1,100.
const LONG_TEXT: usize = 4_096;
/// Most names of a waiting entry, for it to be an ordinary one. With this, all those that the
/// limit of number lets wait are within that of bytes.
const LONG_NAMES: usize = 700;
/// What is remembered of the finding that the clues of an entry were in, for an ordinary one.
const CLOSED: usize = 256;
/// Longest command kept when memory is short: of an entry whose clues wait, and of a process.
const EXCERPT: usize = 256;
/// What an excerpt has in the place of the middle of a text.
const CUT: &str = " … ";
/// A table with fewer places than this is left as it is: it takes some hundred KB at most.
const SMALL_TABLE: usize = 1_024;
/// The two counts that shared things have beside them.
const SHARED: usize = 2 * size_of::<usize>();
/// What a record takes beside itself and its texts: the slots of the tables that lead to it.
const AROUND: usize = 64;

/// Most that one table holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    pub records: usize,
    pub bytes: usize,
}

/// Most that the tables of the engine hold. The default is what the program runs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub processes: Limit,
    pub files: Limit,
    pub autostarts: Limit,
    /// Exclusions, extensions, proxies and the other settings that rules are about.
    pub settings: Limit,
    /// Open findings, their bytes counted as they are written.
    pub findings: Limit,
}

impl Default for Limits {
    fn default() -> Self {
        let limit = |records, megabytes| Limit {
            records,
            bytes: megabytes * MB,
        };
        Self {
            processes: limit(20_000, 16),
            files: limit(20_000, 16),
            autostarts: limit(10_000, 16),
            settings: limit(10_000, 8),
            findings: limit(2_000, 16),
        }
    }
}

/// The bytes of one table.
#[derive(Default)]
pub(super) struct Held {
    bytes: usize,
    /// Not looked at again below this: when what cannot leave is over the limit by itself, trying
    /// at every event would go through the whole table each time.
    check_at: usize,
}

impl Held {
    pub(super) fn change(&mut self, before: usize, after: usize) {
        self.bytes = (self.bytes + after).saturating_sub(before);
    }

    fn is_over(&self, limit: usize) -> bool {
        self.bytes > limit.max(self.check_at)
    }

    fn looked(&mut self, limit: usize) {
        self.check_at = if self.bytes > limit {
            self.bytes + limit / 4
        } else {
            0
        };
    }
}

/// The bytes of each table that has a limit.
#[derive(Default)]
pub(super) struct Memory {
    pub(super) processes: Held,
    pub(super) files: Held,
    pub(super) autostarts: Held,
    pub(super) settings: Held,
    pub(super) findings: Held,
}

impl Memory {
    /// What could not be removed before may be removable now.
    pub(super) fn look_again(&mut self) {
        let tables = [
            &mut self.processes,
            &mut self.files,
            &mut self.autostarts,
            &mut self.settings,
            &mut self.findings,
        ];
        for table in tables {
            table.check_at = 0;
        }
    }
}

/// The facts of a file are shared by its record and by the processes that run it, and count
/// whole in each: any of them may be the last that keeps them. So the tables never hold more
/// than is counted, and less when they share.
fn facts_bytes(facts: &FileFacts) -> usize {
    let signer = match &facts.signature {
        Some(Signature::Trusted { signer }) => signer.len(),
        _ => 0,
    };
    let real = facts.real_path.as_deref();
    let real = real.map_or(0, |real| size_of_val(real) + real.text.len());
    SHARED + size_of::<FileFacts>() + facts.path.text.len() + real + signer
}

fn analysis_bytes(analysis: &FileAnalysis) -> usize {
    let known = analysis
        .known
        .as_ref()
        .and_then(|known| known.name.as_ref())
        .map_or(0, String::len);
    let yara = match &analysis.outcome {
        AnalysisOutcome::Completed { yara } => yara
            .iter()
            .map(|found| size_of_val(found) + found.rule.len())
            .sum(),
        _ => 0,
    };
    size_of::<FileAnalysis>() + analysis.path.text.len() + known + yara
}

impl Process {
    /// Keeps an excerpt of `line`, which is its whole command line or what was left of it, and
    /// counts what is missing.
    pub(super) fn cut_line(&mut self, line: &str, most: usize) {
        let chars =
            |line: &str, cut| line.chars().count() - if cut { CUT.chars().count() } else { 0 };
        let (short, cut) = cut(line, most);
        let missing = chars(line, self.line_cut).saturating_sub(chars(&short, cut));
        self.line_omitted = u16::try_from(missing)
            .unwrap_or(u16::MAX)
            .saturating_add(self.line_omitted);
        self.line_cut = cut;
        self.command_line = Some(short);
    }

    /// When it started, or ended if it did.
    fn last_seen(&self) -> i64 {
        if self.alive { self.at } else { self.ended }
    }

    pub(super) fn size(&self) -> usize {
        // The path is also the key of the processes that run it.
        let image = self.image.as_ref().map_or(0, |path| 2 * path.text.len());
        size_of::<(ProcessKey, Process)>()
            + AROUND
            + image
            + self.command_line.as_ref().map_or(0, String::len)
            + self.facts.as_deref().map_or(0, facts_bytes)
    }
}

impl FileRecord {
    /// What the record is counted to take: nothing before it says anything, as when it is new.
    pub(super) fn counted(&self, path: &WinPath) -> usize {
        if self.facts.is_none() && self.analysis.is_none() {
            return 0;
        }
        // The path is kept as the key and in the facts.
        size_of::<FileRecord>()
            + AROUND
            + path.text.len()
            + self.facts.as_deref().map_or(0, facts_bytes)
            + self.analysis.as_deref().map_or(0, analysis_bytes)
            + self.past.as_deref().map_or(0, |past| {
                let read = past.bad.as_ref().and_then(|bad| bad.read.as_deref());
                size_of_val(past) + read.map_or(0, facts_bytes)
            })
    }
}

impl Autostart {
    /// What names the entry and its file.
    fn names(&self) -> usize {
        let entry = &self.entry;
        // The target is also the key of the entries that start it.
        let target = entry.target.as_ref().map_or(0, |path| 2 * path.text.len());
        entry.location.len() + entry.name.len() + target
    }

    pub(super) fn size(&self) -> usize {
        size_of::<(AutostartKey, Autostart)>()
            + size_of::<AutostartKey>()
            + AROUND
            + self.names()
            + self.entry.command.len()
            + self.suspects.len() * size_of::<ProcessKey>()
            + self.dormant.len() * size_of::<Waiting>()
            + if self.dormant.is_empty() { 0 } else { CLOSED }
    }

    /// Leaves only an excerpt of a long command, with the digest that recognises it: the rules
    /// judged the whole one.
    pub(super) fn keep_excerpt(&mut self) {
        if self.cut.is_none() && self.entry.command.len() > EXCERPT {
            self.cut = Some(command_digest(&self.entry.command));
            self.entry.command = excerpt(&self.entry.command, EXCERPT);
        }
    }
}

/// The beginning and the end of a long command. Spaces are counted once: many of them would push
/// what the command does out of both.
pub(super) fn excerpt(command: &str, most: usize) -> String {
    cut(command, most).0
}

/// The same, and whether it has [`CUT`] in the place of something.
fn cut(command: &str, most: usize) -> (String, bool) {
    let command = command.trim();
    // Most lines have single spaces and nothing else to look at: they are not copied for this,
    // which counts where thousands of them start in a minute.
    let single = |(&byte, &next): (&u8, &u8)| (next >= b' ') & !((byte == b' ') & (next == b' '));
    let bytes = command.as_bytes();
    let next = bytes.iter().skip(1);
    if command.is_ascii()
        && bytes
            .iter()
            .zip(next)
            .fold(true, |all, pair| all & single(pair))
    {
        return ends(command, most);
    }
    let mut words = String::with_capacity(command.len());
    for word in command.split_whitespace() {
        if !words.is_empty() {
            words.push(' ');
        }
        words.push_str(word);
    }
    ends(&words, most)
}

fn ends(text: &str, most: usize) -> (String, bool) {
    if text.len() <= most {
        return (text.to_owned(), false);
    }
    let head = text.floor_char_boundary(most * 5 / 8);
    let tail = text.ceil_char_boundary(text.len() - most / 4);
    (format!("{}{CUT}{}", &text[..head], &text[tail..]), true)
}

/// Whether a command line may be what the engine leaves of another when memory is short. Only
/// the other tells: whoever starts a program can write a line like this.
pub fn may_be_excerpt(line: &str) -> bool {
    line.len() <= EXCERPT && line.contains(CUT)
}

/// Whether a command line is what the engine leaves of this other when memory is short, with a
/// part of it missing.
pub fn is_excerpt(short: &str, whole: &str) -> bool {
    may_be_excerpt(short) && excerpt(whole, EXCERPT) == short
}

fn setting_bytes(setting: &Setting) -> usize {
    let user = |scope: &UserScope| match scope {
        UserScope::Machine => 0,
        UserScope::User(id) => id.len(),
    };
    let texts = match setting {
        Setting::DefenderOff | Setting::Hosts(..) | Setting::HostsUnread => 0,
        Setting::Exclusion(_, text) | Setting::Threat(text) | Setting::FolderUnread(text) => {
            text.len()
        }
        Setting::Extension(_, text, _, scope) | Setting::Proxy(_, text, scope) => {
            text.len() + user(scope)
        }
        Setting::Shortcut(path, scope) => path.text.len() + user(scope),
    };
    size_of::<(Setting, Slot)>() + AROUND + texts
}

/// A record that may leave its table.
struct Loose<K> {
    key: K,
    bytes: usize,
    /// More is about to be known of it, or to join it: it leaves only when nothing else can.
    awaited: bool,
    /// The lower, the less is lost without it.
    worth: u8,
    /// How much those like it take, for the tables where that counts: see [`by_crowd`].
    crowd: u128,
    seen: i64,
}

/// Of a finding whose clues all wait elsewhere for what comes later.
const COSTLESS: u8 = 0;
/// Of a record of something that is no longer there.
const GONE: u8 = 0;
/// Of one that takes much more than the ordinary ones, or came with too many like it.
const CROWDING: u8 = 1;
const ORDINARY: u8 = 2;
/// Of one that something bad is known about, or that a running program descends from.
const NEEDED: u8 = 4;
/// Of a running program, unless it is the kind that crowds the table.
const RUNNING: u8 = 6;

/// The records in the order they leave. Whoever fills a table chooses how many records come,
/// when and how long: none of these comes before what a record is still needed for. Few of them
/// are taken, so they are not all put in order.
fn in_order<K>(records: Vec<Loose<K>>) -> impl Iterator<Item = Loose<K>> {
    let mut order: BinaryHeap<_> = records
        .iter()
        .enumerate()
        .map(|(index, record)| {
            let Loose {
                awaited,
                worth,
                crowd,
                ..
            } = *record;
            let bytes = Reverse(record.bytes);
            Reverse((awaited, worth, Reverse(crowd), record.seen, bytes, index))
        })
        .collect();
    let mut records: Vec<Option<Loose<K>>> = records.into_iter().map(Some).collect();
    std::iter::from_fn(move || {
        let Reverse((.., index)) = order.pop()?;
        records.get_mut(index)?.take()
    })
}

/// What is left for the records that may leave a table that holds this much in all. Those that
/// cannot leave take room from them, but always leave them a quarter of the limit: otherwise
/// nothing new could be followed.
fn room<K>(loose: &[Loose<K>], holds: Limit, limit: Limit) -> Limit {
    let left = |limit: usize, all: usize, loose: usize| {
        limit
            .saturating_sub(all.saturating_sub(loose))
            .max(limit / 4)
    };
    let bytes = loose.iter().map(|record| record.bytes).sum();
    Limit {
        records: left(limit.records, holds.records, loose.len()),
        bytes: left(limit.bytes, holds.bytes, bytes),
    }
}

/// Has the records leave from the group that takes the most, the oldest of it first, until another
/// group takes more. So whoever floods a table with one kind of record pushes out that kind, and
/// several kinds that grow together shrink together. `load` is what a record counts for.
fn by_crowd<K, G: Ord>(
    records: &mut [&mut Loose<K>],
    group: impl Fn(&Loose<K>) -> G,
    load: impl Fn(&Loose<K>) -> u128,
) {
    let mut left: BTreeMap<G, u128> = BTreeMap::new();
    for record in records.iter() {
        *left.entry(group(record)).or_default() += load(record);
    }
    // The order they have already is by age, or by what an earlier call says.
    records.sort_by_key(|record| (Reverse(record.crowd), record.seen));
    for record in records.iter_mut() {
        if let Some(left) = left.get_mut(&group(record)) {
            // What the group takes when it is its turn.
            record.crowd = *left;
            *left = left.saturating_sub(load(record));
        }
    }
}

/// Sets how much came after each record in its group, none counted for more than the record
/// itself: what takes the most of the table is a flood, whether of many or of a few huge ones,
/// and its oldest leave. A record that just came has nothing after it, however large it is; and
/// one that is there already counts a few huge ones for as little as itself. So whoever wants to
/// push out a record has to fill the table with others that are not larger.
fn by_what_came_after<K: Ord + Copy, G: Ord>(
    records: &mut [&mut Loose<K>],
    group: impl Fn(&Loose<K>) -> G,
) {
    records.sort_unstable_by_key(|record| Reverse((record.seen, record.key)));
    let mut newer: BTreeMap<G, Vec<usize>> = BTreeMap::new();
    for record in records.iter_mut() {
        let newer = newer.entry(group(record)).or_default();
        let after: usize = newer.iter().map(|&bytes| bytes.min(record.bytes)).sum();
        record.crowd = after as u128;
        newer.push(record.bytes);
    }
}

/// What a finding is about, for telling a flood of one kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    /// Somebody had to start a program for it.
    Program,
    /// Written without starting any: the numbers tell apart the kinds of thing.
    Written(u8),
}

impl Kind {
    fn of(entries: &[Entry]) -> Self {
        let mut kinds = entries.iter().map(|entry| match entry.clue.subject {
            Subject::Process(_) => Self::Program,
            Subject::File(_) => Self::Written(0),
            Subject::Autostart(_) => Self::Written(1),
            Subject::Exclusion { .. } => Self::Written(2),
            Subject::Defender => Self::Written(3),
            Subject::Extension(_) => Self::Written(4),
            Subject::Proxy(_) => Self::Written(5),
            Subject::Hosts(_) | Subject::HostsUnread(_) => Self::Written(6),
            Subject::FolderUnread { .. } => Self::Written(10),
            Subject::Shortcut(_) => Self::Written(7),
            Subject::Tripwarden => Self::Written(8),
        });
        // One of several kinds is of none that floods: it took more to make.
        let first = kinds.next().unwrap_or(Self::Written(0));
        kinds.fold(first, |known, kind| match (known, kind) {
            (Self::Program, _) | (_, Self::Program) => Self::Program,
            (known, kind) if known == kind => known,
            _ => Self::Written(9),
        })
    }
}

/// Lets the records just come, of which more is awaited, keep only half of the room, the newest:
/// a flood of them would otherwise push out all that was there before.
fn crowd<K>(records: &mut [Loose<K>], room: Limit) {
    let mut awaited: Vec<&mut Loose<K>> =
        records.iter_mut().filter(|record| record.awaited).collect();
    awaited.sort_unstable_by_key(|record| Reverse(record.seen));
    let (mut number, mut bytes) = (0, 0);
    for record in awaited {
        number += 1;
        bytes += record.bytes;
        if number > room.records / 2 || bytes > room.bytes / 2 {
            record.awaited = false;
            if record.worth == ORDINARY {
                record.worth = CROWDING;
            }
        }
    }
}

/// The records that leave a table with this room for them, if they take more.
fn leaving<K>(loose: Vec<Loose<K>>, room: Limit) -> Vec<K> {
    let mut records = loose.len();
    let mut bytes: usize = loose.iter().map(|record| record.bytes).sum();
    let (most_records, most_bytes) = (room.records, room.bytes);
    // An eighth is freed at once, so that the table is gone through rarely.
    let least = |held: usize, most: usize| if held > most { most - most / 8 } else { most };
    let (least_records, least_bytes) = (least(records, most_records), least(bytes, most_bytes));
    if records <= most_records && bytes <= most_bytes {
        return Vec::new();
    }
    let mut gone = Vec::new();
    let mut only_awaited = false;
    for record in in_order(loose) {
        if record.awaited && !only_awaited {
            only_awaited = true;
            if records <= most_records && bytes <= most_bytes {
                break;
            }
        }
        if records <= least_records && bytes <= least_bytes {
            break;
        }
        records -= 1;
        bytes = bytes.saturating_sub(record.bytes);
        gone.push(record.key);
    }
    gone
}

/// Takes away most of the free places of a table used for less than a quarter. Twice as many as
/// it needs stay, so that the next records do not make it grow again. The capacity leaves out
/// some places of removed records: a table that seems full because of them is cleaned by the
/// records that come next, and gives back a minute later.
fn give_back<K: Eq + Hash, V>(table: &mut HashMap<K, V>) {
    if table.capacity() > SMALL_TABLE && table.len() < table.capacity() / 4 {
        table.shrink_to(2 * table.len());
    }
}

impl RulesEngine {
    /// Gives back the room of the tables that a peak made grow: left alone, they keep it for as
    /// long as the program runs. The others that grow with the PC are trees, which free what
    /// they do not use by themselves.
    pub(super) fn give_back(&mut self) {
        give_back(&mut self.processes);
        give_back(&mut self.running);
        give_back(&mut self.by_image);
        give_back(&mut self.encoded_children);
        give_back(&mut self.files);
        give_back(&mut self.autostarts);
        give_back(&mut self.by_target);
        give_back(&mut self.settings);
        give_back(&mut self.threats);
        give_back(&mut self.given_up);
        give_back(&mut self.given_up_files);
        give_back(&mut self.member_files);
        give_back(&mut self.file_groups);
        give_back(&mut self.closed);
        for processes in self.by_image.values_mut() {
            if processes.capacity() > SMALL_TABLE && processes.len() < processes.capacity() / 4 {
                processes.shrink_to(2 * processes.len());
            }
        }
    }

    /// Counts again a process that may have changed, given what it took before.
    pub(super) fn count_process(&mut self, key: ProcessKey, before: usize) {
        self.memory
            .processes
            .change(before, self.process_bytes(key));
    }

    pub(super) fn process_bytes(&self, key: ProcessKey) -> usize {
        self.processes.get(&key).map_or(0, Process::size)
    }

    pub(super) fn count_autostart(&mut self, key: &AutostartKey, before: usize) {
        self.memory
            .autostarts
            .change(before, self.autostart_bytes(key));
    }

    pub(super) fn autostart_bytes(&self, key: &AutostartKey) -> usize {
        self.autostarts.get(key).map_or(0, Autostart::size)
    }

    pub(super) fn count_new_setting(&mut self, setting: &Setting) {
        if !self.settings.contains_key(setting) {
            self.memory.settings.change(0, setting_bytes(setting));
        }
    }

    pub(super) fn forget_setting(&mut self, setting: &Setting) {
        if self.settings.remove(setting).is_some() {
            self.memory.settings.change(setting_bytes(setting), 0);
        }
    }

    /// The processes that a finding keeps and does not show: those above the ones of its clues,
    /// which later clues join by. In more than one finding, they count in each.
    pub(super) fn chain_bytes(&self, id: u64, finding: &Finding) -> usize {
        let chain = self.chain(id, finding);
        chain.iter().map(|&key| self.process_bytes(key)).sum()
    }

    fn chain(&self, id: u64, finding: &Finding) -> Vec<ProcessKey> {
        let Some(group) = self.groups.get(&id) else {
            return Vec::new();
        };
        let mut shown: Vec<ProcessKey> = finding
            .programs
            .iter()
            .map(|program| program.process)
            .collect();
        shown.sort_unstable();
        let members = group.members.keys().copied();
        members
            .filter(|key| shown.binary_search(key).is_err())
            .collect()
    }

    /// Cuts the command lines of the processes that a finding keeps and does not show.
    pub(super) fn shorten_chain(&mut self, id: u64, finding: &Finding) {
        let chain = self.chain(id, finding);
        self.shorten_members(&chain);
    }

    /// Cuts the command lines of these processes, and counts again every finding that has one.
    fn shorten_members(&mut self, members: &[ProcessKey]) {
        let mut shorter = BTreeSet::new();
        for &member in members {
            if self.shorten_line(member)
                && let Some(process) = self.processes.get(&member)
            {
                shorter.extend(&process.groups);
            }
        }
        for id in shorter {
            if let Some(finding) = self.finding(id) {
                let written = self.written(id, &finding);
                let kept = self.chain_bytes(id, &finding) + self.given_up_bytes(id);
                self.count_finding(id, written.bytes + kept);
            }
        }
    }

    pub(super) fn count_finding(&mut self, id: u64, length: usize) {
        if let Some(group) = self.groups.get_mut(&id) {
            self.memory.findings.change(group.bytes, length);
            group.bytes = length;
        }
    }

    /// Brings every table back within its limit of bytes, and the findings within that of number
    /// too: they only close here, once what the event changed was returned. They come first:
    /// closing one leaves processes, settings and entries that nothing holds any more.
    pub(super) fn keep_within_limits(&mut self) {
        let findings = self.limits.findings;
        if self.groups.len() > findings.records || self.memory.findings.is_over(findings.bytes) {
            self.shed_findings();
        }
        if self.memory.autostarts.is_over(self.limits.autostarts.bytes) {
            self.shed_autostarts();
        }
        if self.memory.settings.is_over(self.limits.settings.bytes) {
            self.shed_settings();
        }
        if self.memory.files.is_over(self.limits.files.bytes) {
            self.shed_files();
        }
        if self.memory.processes.is_over(self.limits.processes.bytes) {
            self.shed_processes();
        }
    }

    /// Closes findings: first those that cost nothing, then, if cutting the lines of their
    /// programs is not enough, the others. One that is closed was returned when it was written,
    /// and stays where the caller keeps it: what is lost is that later clues join it. None does
    /// after `CLUE_WINDOW`, except through an autostart entry, where the clue then waits; so the
    /// recent ones close last.
    fn shed_findings(&mut self) {
        let limit = self.limits.findings;
        let mut costless = self.loose_findings();
        costless.retain(|finding| finding.worth == COSTLESS);
        self.close_some(costless, limit);
        if self.memory.findings.bytes > limit.bytes {
            self.shorten_findings(limit.bytes - limit.bytes / 8);
        }
        self.close_some(self.loose_findings(), limit);
        self.memory.findings.looked(limit.bytes);
        self.memory.processes.check_at = 0;
    }

    fn close_some(&mut self, findings: Vec<Loose<u64>>, limit: Limit) {
        let holds = Limit {
            records: self.groups.len(),
            bytes: self.memory.findings.bytes,
        };
        let room = room(&findings, holds, limit);
        for id in leaving(findings, room) {
            self.close_group(id);
        }
    }

    /// The recent ones leave from the kind that crowds the table: first of all between those that
    /// took a program and those that did not, because anybody can write thousands of shortcuts,
    /// and then among the kinds of these. Without that, the oldest left, which is the real one.
    ///
    /// In a kind the oldest leaves when they are too many. When it is their bytes that are too
    /// many, the one after which the most came: see [`by_what_came_after`].
    fn loose_findings(&self) -> Vec<Loose<u64>> {
        let limit = self.limits.findings;
        let by_bytes = self.memory.findings.bytes > limit.bytes;
        let findings = self.groups.iter();
        let mut findings: Vec<Loose<u64>> = findings
            .map(|(&id, group)| {
                // Every clue goes back to its autostart entry, and joins what comes later as it
                // would from here. Such findings cost nothing to make, at any level. A clue that
                // knows of a program that may have written the entry would lose it.
                let waits = group.entries.iter().all(|entry| {
                    // Its suspects and their families are all members.
                    entry.members.is_empty()
                        && matches!(&entry.clue.subject, Subject::Autostart(of) if self.keeps(of))
                });
                let recent = self.now.saturating_sub(group.touched) <= CLUE_WINDOW;
                Loose {
                    key: id,
                    bytes: group.bytes,
                    awaited: recent,
                    worth: match group.graded {
                        _ if waits => COSTLESS,
                        // One just opened has a low level, and may be the start of the worst.
                        Some(level) if !recent => 1 + level as u8,
                        _ => 1,
                    },
                    crowd: 0,
                    seen: group.touched,
                }
            })
            .collect();
        // What it takes: of the bytes when they are too many, or of both limits.
        let load = |finding: &Loose<u64>| {
            if by_bytes {
                finding.bytes as u128
            } else {
                limit.bytes as u128 + finding.bytes as u128 * limit.records as u128
            }
        };
        let kind = |finding: &Loose<u64>| {
            let group = self.groups.get(&finding.key);
            group.map_or(Kind::Program, |group| Kind::of(&group.entries))
        };
        let mut recent: Vec<&mut Loose<u64>> = findings
            .iter_mut()
            .filter(|finding| finding.awaited && finding.worth != COSTLESS)
            .collect();
        if by_bytes {
            by_what_came_after(&mut recent, kind);
        }
        by_crowd(&mut recent, kind, load);
        by_crowd(&mut recent, |finding| kind(finding) == Kind::Program, load);
        findings
    }

    /// Whether a clue about this entry would wait there once its finding is closed: not if the
    /// entry was removed, or says something else by now.
    pub(super) fn keeps(&self, entry: &AutostartEntry) -> bool {
        self.autostarts
            .get(&AutostartKey::new(entry))
            .is_some_and(|known| {
                known.entry == *entry && known.slot.change != Some(Change::Removed)
            })
    }

    /// Cuts the command lines that findings show or keep, in the order they would close, until
    /// they take no more than this. The rules judged the whole lines; the values that an action
    /// undoes are left alone, because it compares them.
    fn shorten_findings(&mut self, most: usize) {
        for Loose { key: id, .. } in in_order(self.loose_findings()) {
            if self.memory.findings.bytes <= most {
                return;
            }
            let members: Vec<ProcessKey> = self
                .groups
                .get(&id)
                .map(|group| group.members.keys().copied().collect())
                .unwrap_or_default();
            self.shorten_members(&members);
        }
    }

    /// Cuts the command line of a process, if it is long; returns whether it was. One already cut
    /// ends with the sign of it, and is not long.
    fn shorten_line(&mut self, key: ProcessKey) -> bool {
        let before = self.process_bytes(key);
        let Some(process) = self.processes.get_mut(&key) else {
            return false;
        };
        let Some(line) = process
            .command_line
            .take_if(|command| command.len() > EXCERPT)
        else {
            return false;
        };
        process.cut_line(&line, EXCERPT);
        self.count_process(key, before);
        true
    }

    /// Forgets autostart entries without an open finding. The clues of one that is forgotten do
    /// not join those of its program any more, and the entry counts as new when it is listed
    /// again. Until its file is known, no rule has said all it can: it was perhaps just written.
    ///
    /// When it is the bytes that are too many, first go the entries that crowd the table without
    /// a clue. Then the long commands of those that wait are cut, which loses the action until
    /// they are listed again, but not the entry: so what decides is the number of the entries
    /// that wait, and not the length that whoever writes them chooses.
    pub(super) fn shed_autostarts(&mut self) {
        // All the limit is for these: what the entries of open findings take is within the limit
        // of the findings, and a flood of those would leave little room to wait.
        let limit = self.limits.autostarts;
        let mut loose = self.loose_autostarts();
        let mut bytes: usize = loose.iter().map(|entry| entry.bytes).sum();
        if bytes > limit.bytes {
            let least = limit.bytes - limit.bytes / 8;
            loose.sort_unstable_by_key(|entry| (entry.awaited, entry.worth, entry.seen));
            let mut gone = Vec::new();
            for entry in &loose {
                if bytes <= least {
                    break;
                }
                if !entry.awaited && entry.worth <= CROWDING {
                    bytes -= entry.bytes;
                    gone.push(entry.key);
                }
            }
            self.forget_autostarts(&gone);
            for entry in &loose {
                if bytes <= least {
                    break;
                }
                bytes -= self.shorten_waiting(entry.key);
            }
            loose = self.loose_autostarts();
        }
        self.forget_autostarts(&leaving(loose, limit));
        self.memory.autostarts.looked(limit.bytes);
    }

    fn loose_autostarts(&self) -> Vec<Loose<AutostartKey>> {
        let mut loose: Vec<Loose<AutostartKey>> = self
            .autostarts
            .iter()
            .filter(|(_, known)| !self.is_held(&known.slot))
            .map(|(&key, known)| {
                let target = known.entry.target.as_ref();
                let unread = target.is_some_and(|target| self.facts_of(target).is_none());
                let there = known.slot.change != Some(Change::Removed);
                Loose {
                    key,
                    bytes: known.size(),
                    awaited: there && unread && self.is_recent(known.at),
                    worth: if !there {
                        GONE
                    } else if !known.dormant.is_empty() {
                        // Any value that starts a hidden PowerShell has a clue.
                        if known.names() > LONG_NAMES {
                            NEEDED - 1
                        } else {
                            let clues = known.dormant.iter();
                            NEEDED + level_of(clues.map(|clue| (clue.rule, clue.weight))) as u8
                        }
                    } else if known.names() + known.entry.command.len() > LONG_TEXT {
                        CROWDING
                    } else {
                        ORDINARY
                    },
                    crowd: 0,
                    seen: known.slot.seen,
                }
            })
            .collect();
        crowd(&mut loose, self.limits.autostarts);
        loose
    }

    /// Cuts the command of an entry that waits, if it is long; returns the bytes it frees.
    pub(super) fn shorten_waiting(&mut self, key: AutostartKey) -> usize {
        let before = self.autostart_bytes(&key);
        let known = self.autostarts.get_mut(&key);
        let Some(known) = known.filter(|known| !known.dormant.is_empty()) else {
            return 0;
        };
        known.keep_excerpt();
        self.count_autostart(&key, before);
        before - self.autostart_bytes(&key)
    }

    /// Forgets settings without an open finding. All they are kept for is not to be reported
    /// again when they are listed again.
    pub(super) fn shed_settings(&mut self) {
        let limit = self.limits.settings;
        let loose = self
            .settings
            .iter()
            .filter(|(_, slot)| !self.is_held(slot))
            .map(|(setting, slot)| Loose {
                key: setting,
                bytes: setting_bytes(setting),
                awaited: false,
                worth: if slot.change == Some(Change::Removed) {
                    GONE
                } else {
                    ORDINARY
                },
                crowd: 0,
                seen: slot.seen,
            });
        let holds = Limit {
            records: self.settings.len(),
            bytes: self.memory.settings.bytes,
        };
        let loose: Vec<_> = loose.collect();
        let room = room(&loose, holds, limit);
        let gone = leaving(loose, room);
        for setting in gone.into_iter().cloned().collect::<Vec<_>>() {
            self.forget_setting(&setting);
        }
        self.memory.settings.looked(limit.bytes);
    }

    /// Forgets files that nothing lasting is about. What was read of one just seen is for the
    /// program that is about to start from it, and a bad result is for all those that will.
    pub(super) fn shed_files(&mut self) {
        let limit = self.limits.files;
        let mut loose: Vec<Loose<&WinPath>> = self
            .files
            .iter()
            .filter(|(path, _)| !self.is_needed(path))
            .map(|(path, record)| {
                let analysis = record.analysis.as_deref();
                Loose {
                    key: path,
                    bytes: record.counted(path),
                    awaited: self.is_recent(record.used),
                    worth: if analysis.is_some_and(|found| !analysis_clues(found).is_empty()) {
                        NEEDED
                    } else if path.text.len() > LONG_TEXT {
                        CROWDING
                    } else {
                        ORDINARY
                    },
                    crowd: 0,
                    seen: record.used,
                }
            })
            .collect();
        let holds = Limit {
            records: self.files.len(),
            bytes: self.memory.files.bytes,
        };
        let room = room(&loose, holds, limit);
        crowd(&mut loose, room);
        let gone = leaving(loose, room);
        for path in gone.into_iter().cloned().collect::<Vec<_>>() {
            self.forget_file(&path);
        }
        self.memory.files.looked(limit.bytes);
    }

    /// Whether what is still missing may be about to come.
    fn is_recent(&self, at: i64) -> bool {
        self.now.saturating_sub(at) <= FACTS_DELAY
    }

    pub(super) fn forget_file(&mut self, path: &WinPath) {
        if let Some(record) = self.files.remove(path) {
            self.memory.files.change(record.counted(path), 0);
        }
    }

    /// Forgets processes that no finding names; those a finding names always stay, and are
    /// bounded by the limits of the findings.
    ///
    /// First the long command lines are cut, which only shortens what a finding would show of a
    /// process that joins it later: the rules judged the whole line when it started. Then the
    /// ended ones go, except those that ended a moment ago and whose file is still to be read;
    /// then those too, and only at last running ones, whose later events and children are no
    /// longer joined to what they did.
    pub(super) fn shed_processes(&mut self) {
        let limit = self.limits.processes;
        if self.memory.processes.bytes > limit.bytes {
            self.shorten_lines(limit.bytes - limit.bytes / 8);
        }
        let mut above_running = HashSet::new();
        for process in self.processes.values().filter(|process| process.alive) {
            let mut parent = process.parent;
            while let Some(key) = parent
                && above_running.insert(key)
            {
                parent = self.parent_of(key);
            }
        }
        let loose = self
            .processes
            .iter()
            .filter(|(_, process)| process.groups.is_empty())
            .map(|(&key, process)| {
                let waits = process.facts.is_none() && self.is_recent(process.last_seen());
                let image = process.image.as_ref();
                let crowds = !waits && image.is_some_and(|path| path.text.len() > LONG_TEXT);
                Loose {
                    key,
                    bytes: process.size(),
                    awaited: process.alive || waits,
                    worth: match (process.alive, crowds) {
                        (true, false) => RUNNING,
                        (true, true) => RUNNING - 1,
                        _ if above_running.contains(&key) => NEEDED,
                        (false, false) => ORDINARY,
                        (false, true) => CROWDING,
                    },
                    crowd: 0,
                    seen: process.last_seen(),
                }
            });
        let holds = Limit {
            records: self.processes.len(),
            bytes: self.memory.processes.bytes,
        };
        let loose: Vec<_> = loose.collect();
        let room = room(&loose, holds, limit);
        let gone = leaving(loose, room);
        self.forget_processes(&gone);
        self.memory.processes.looked(limit.bytes);
    }

    /// Cuts the long command lines of processes no finding names, the oldest first, until the
    /// table takes no more than this.
    fn shorten_lines(&mut self, most: usize) {
        // Only those with a long line, which is often all it takes: far fewer to put in order.
        let mut long: Vec<(i64, ProcessKey)> = self
            .processes
            .iter()
            .filter(|(_, process)| {
                let line = process.command_line.as_ref();
                process.groups.is_empty() && line.is_some_and(|line| line.len() > EXCERPT)
            })
            .map(|(&key, process)| (process.last_seen(), key))
            .collect();
        long.sort_unstable_by_key(|&(seen, _)| seen);
        for (_, key) in long {
            if self.memory.processes.bytes <= most {
                return;
            }
            self.shorten_line(key);
        }
    }
}

#[cfg(test)]
mod floods;
#[cfg(test)]
pub(super) mod tests;
