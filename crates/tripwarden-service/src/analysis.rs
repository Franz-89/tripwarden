//! Which files are looked at more closely, one at a time and each content once.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use tripwarden_core::{
    AnalysisOutcome, FileAnalysis, FileFacts, Finding, Level, RuleId, Sha256, Signature, Subject,
    Timestamp, Weight, WinPath,
};

use crate::clock::Timer;

/// Files waiting to be analysed at most. Only one is analysed at a time. The findings of those
/// that find no place are read again when half of the queue is free.
const MAX_WAITING: usize = 1_000;
/// Bytes that the queue and what is remembered of the files may take. A full queue and every
/// content remembered fit in it when paths are of ordinary length; without a limit, a hundred
/// copies of each waiting file took from 28 MB up.
const MAX_BYTES: usize = 4 << 20;
/// After this long an answer is no longer expected.
const PATIENCE: i64 = 5 * 60_000;
/// Contents remembered. Beyond them all are forgotten: at worst a file is analysed again.
const MAX_CONTENTS: usize = 5_000;
/// Places remembered of one content. Those of autostart entries take that of the others.
const MAX_COPIES: usize = 100;

/// What makes two files the same one. In this module two paths are the same only when their text
/// is: the rules ignore differences, such as `ſ` for `s`, that the file system does not.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Key {
    Content(Sha256),
    /// The content could not be read.
    Path(String),
}

impl Key {
    fn text(&self) -> usize {
        match self {
            Self::Content(_) => 0,
            Self::Path(path) => path.capacity(),
        }
    }
}

/// What goes first: the level of the finding, then whether an autostart entry runs the file.
type Importance = (Level, bool);

struct Wanted {
    key: Key,
    path: WinPath,
    importance: Importance,
    /// Grows with every request: the first asked goes first.
    order: u64,
}

impl Wanted {
    fn rank(&self) -> (Importance, Reverse<u64>) {
        (self.importance, Reverse(self.order))
    }

    fn bytes(&self) -> usize {
        size_of::<Self>() + self.key.text() + self.path.text.capacity()
    }
}

struct Place {
    path: WinPath,
    /// An autostart entry runs it.
    autostart: bool,
    /// The last finding that asked for it.
    finding: u64,
    /// Other findings asked for it before that one: only they themselves know which.
    shared: bool,
    /// Nothing was asked for it, because another place was waiting already.
    untried: bool,
}

#[derive(Default)]
struct Content {
    /// In a box, because most of those that wait have none.
    result: Option<Box<FileAnalysis>>,
    /// Every place where it was found.
    places: Vec<Place>,
    /// Waiting, or being analysed.
    pending: bool,
    /// It was found in more places than can be remembered.
    crowded: bool,
}

impl Content {
    fn bytes(&self) -> usize {
        let paths = self.places.iter().map(|place| place.path.text.capacity());
        let result = self.result.as_deref().map_or(0, |result| {
            let text = match &result.outcome {
                AnalysisOutcome::Completed { yara } => yara
                    .iter()
                    .map(|found| {
                        let author = found.author.as_ref().map_or(0, String::capacity);
                        size_of_val(found) + found.rule.capacity() + author
                    })
                    .sum(),
                AnalysisOutcome::NotAnalyzed { reason } => reason.capacity(),
            };
            let name = result.known.as_ref().and_then(|known| known.name.as_ref());
            let name = name.map_or(0, String::capacity);
            size_of_val(result) + result.path.text.capacity() + text + name
        });
        self.places.capacity() * size_of::<Place>() + paths.sum::<usize>() + result
    }
}

/// What a content takes besides what [`Content::bytes`] counts. A table keeps up to one empty
/// place for each full one.
fn entry_bytes(key: &Key) -> usize {
    2 * size_of::<(Key, Content)>() + key.text()
}

/// A finding with files that found no place in the queue.
struct LeftOut {
    /// An autostart entry runs one of the files.
    autostart: bool,
    /// The first left out is the first read again.
    order: u64,
    /// The first of its files to ask for: those before it have been.
    from: usize,
    /// It is of an earlier run, whose results are only in its clues.
    earlier: bool,
}

/// What came of asking for one file.
enum Asked {
    /// It waits, or nothing more can be learned about it.
    Taken,
    Known(FileAnalysis),
    NoRoom,
}

#[derive(Default)]
pub(crate) struct Analyses {
    contents: HashMap<Key, Content>,
    waiting: Vec<Wanted>,
    /// What `contents` and `waiting` take.
    bytes: usize,
    /// What was asked, and since when.
    running: Option<(Wanted, Timer)>,
    /// Findings to be read again, because some of their files were not asked for.
    left_out: BTreeMap<u64, LeftOut>,
    /// Findings to be read again when more is known about a content found in too many places.
    crowd: BTreeSet<u64>,
    /// A file that more than one finding wants left the queue: they are all to be read again.
    lost_shared: bool,
    asked: u64,
    /// The analyzer does not work: what waits stays where it is.
    pub stopped: bool,
}

impl Analyses {
    /// Asks for the files of a finding with at least a medium clue. Returns the results already
    /// known for files with the same content in another place: the engine ties a result to a
    /// path, and a copy would otherwise go unnoticed.
    pub fn want(&mut self, finding: &Finding) -> Vec<FileAnalysis> {
        self.forget(finding.id);
        self.want_from(finding, 0, false)
    }

    /// Asks for the files of a finding that were left out.
    pub fn want_again(&mut self, finding: &Finding) -> Vec<FileAnalysis> {
        let left = self.left_out.remove(&finding.id);
        let (from, earlier) = left.map_or((0, false), |left| (left.from, left.earlier));
        self.want_from(finding, from, earlier)
    }

    /// Asks later for the files of a finding of an earlier run, whose queue was not saved. Those
    /// that an analysis has already said something about are not looked at again.
    pub fn want_after_restart(&mut self, finding: &Finding) {
        let judged = judged(finding);
        let files = files_of(finding);
        let mut files = files
            .iter()
            .filter(|(_, facts)| !judged.contains(&(facts.path.text.as_str(), facts.sha256)));
        // They are sorted: an autostart entry runs the first one, or none.
        if let Some(&(autostart, _)) = files.next() {
            self.leave_out(finding.id, autostart, 0);
            if let Some(left) = self.left_out.get_mut(&finding.id) {
                left.earlier = true;
            }
        }
    }

    fn want_from(&mut self, finding: &Finding, from: usize, earlier: bool) -> Vec<FileAnalysis> {
        let files = files_of(finding);
        let judged = if earlier {
            judged(finding)
        } else {
            HashSet::new()
        };

        let mut known = Vec::new();
        let mut room = true;
        for (at, (autostart, facts)) in files.into_iter().enumerate().skip(from) {
            if judged.contains(&(facts.path.text.as_str(), facts.sha256)) {
                continue;
            }
            let importance = (finding.level, autostart);
            match self.want_file(finding.id, facts, importance, room) {
                Asked::Taken => {}
                Asked::Known(result) => known.push(result),
                // The others are less important still; what is known is given all the same.
                Asked::NoRoom if room => {
                    room = false;
                    self.leave_out(finding.id, autostart, at);
                    if let Some(left) = self.left_out.get_mut(&finding.id) {
                        left.earlier |= earlier;
                    }
                }
                Asked::NoRoom => {}
            }
        }
        known
    }

    /// `room` when the file may enter the queue.
    fn want_file(
        &mut self,
        finding: u64,
        facts: &FileFacts,
        importance: Importance,
        room: bool,
    ) -> Asked {
        let path = &facts.path;
        let (_, autostart) = importance;
        let key = match facts.sha256 {
            Some(sha256) => Key::Content(sha256),
            None => Key::Path(path.text.clone()),
        };
        let place = Place {
            path: path.clone(),
            autostart,
            finding,
            shared: false,
            untried: false,
        };
        let Some(content) = self.contents.get_mut(&key) else {
            return if room && self.enqueue(key, vec![place], importance) {
                Asked::Taken
            } else {
                Asked::NoRoom
            };
        };
        // One analysis answers for every copy, so the most important one says when.
        if content.pending
            && let Some(waiting) = self.waiting.iter_mut().find(|wanted| wanted.key == key)
        {
            let (level, by_itself) = waiting.importance;
            waiting.importance = (level.max(importance.0), by_itself || autostart);
        }
        if let Some(known) = content
            .places
            .iter_mut()
            .find(|known| known.path.text == path.text)
        {
            known.autostart |= autostart;
            known.shared |= known.finding != finding;
            known.finding = finding;
            return Asked::Taken;
        }
        let result = content
            .result
            .as_deref()
            .map(|result| at_path(result, path));
        let pending = content.pending;
        if result.is_none() && !pending {
            // Nothing was learned from the others: this one is worth a try.
            if !room {
                return Asked::NoRoom;
            }
            let mut places = self
                .remove(&key)
                .map_or(Vec::new(), |content| content.places);
            if places.len() >= MAX_COPIES {
                places.swap_remove(0);
            }
            places.push(place);
            return if self.enqueue(key, places, importance) {
                Asked::Taken
            } else {
                Asked::NoRoom
            };
        }
        let place = Place {
            untried: pending,
            ..place
        };
        if !self.add_place(&key, place) {
            // It gets the result when there is one, because its finding is read again.
            self.crowd.extend(pending.then_some(finding));
        }
        result.map_or(Asked::Taken, Asked::Known)
    }

    /// Remembers one more place of a content; `false` when there is no room for it.
    fn add_place(&mut self, key: &Key, place: Place) -> bool {
        let too_long = self.bytes + size_of::<Place>() + place.path.text.capacity() > MAX_BYTES;
        let mut displaced = None;
        let added = self.change(key, |content| {
            let full = content.places.len() >= MAX_COPIES;
            if too_long || (full && !place.autostart) {
                content.crowded |= content.pending;
                return false;
            }
            if full {
                // The latest of the others gives up its place, or the first of all.
                let gone = content.places.iter().rposition(|place| !place.autostart);
                let gone = content.places.remove(gone.unwrap_or(0));
                content.crowded |= content.pending;
                displaced = content.pending.then_some((gone.finding, gone.shared));
            }
            content.places.push(place);
            true
        });
        if let Some((finding, shared)) = displaced {
            self.crowd.insert(finding);
            self.lost_shared |= shared;
        }
        added.unwrap_or(false)
    }

    /// Puts a file at the end of the queue. The least important one leaves it when there is no
    /// room; `false` when that is the new one.
    fn enqueue(&mut self, key: Key, mut places: Vec<Place>, importance: Importance) -> bool {
        // Most contents are in one place only.
        places.shrink_to_fit();
        let Some(path) = places.last().map(|place| place.path.clone()) else {
            return false;
        };
        self.asked += 1;
        let wanted = Wanted {
            key: key.clone(),
            path,
            importance,
            order: self.asked,
        };
        let content = Content {
            places,
            pending: true,
            ..Content::default()
        };
        let more = wanted.bytes() + entry_bytes(&key) + content.bytes();
        if self.bytes + more > MAX_BYTES || self.contents.len() >= MAX_CONTENTS {
            self.forget_settled();
        }
        while self.waiting.len() >= MAX_WAITING || self.bytes + more > MAX_BYTES {
            let all = 0..self.waiting.len();
            let Some(least) = all.min_by_key(|&at| self.waiting[at].rank()) else {
                // Alone in the queue, it is taken however long it is.
                break;
            };
            if self.waiting[least].rank() > wanted.rank() {
                return false;
            }
            let dropped = self.take(least);
            let Some(content) = self.remove(&dropped.key) else {
                continue;
            };
            for place in content.places {
                self.lost_shared |= place.shared;
                self.leave_out(place.finding, place.autostart, 0);
            }
            self.release(content.crowded);
        }
        self.bytes += more;
        self.contents.insert(key, content);
        self.waiting.push(wanted);
        true
    }

    fn leave_out(&mut self, finding: u64, autostart: bool, from: usize) {
        self.asked += 1;
        let order = self.asked;
        let left = self.left_out.entry(finding).or_insert(LeftOut {
            autostart,
            order,
            from,
            earlier: false,
        });
        left.autostart |= autostart;
        left.from = left.from.min(from);
    }

    /// Whether a file that more than one finding wants has left the queue since this was last
    /// asked. No list of those findings is kept, which could be long for every file: the open
    /// ones are read again, a few at a time.
    pub fn take_lost_shared(&mut self) -> bool {
        std::mem::take(&mut self.lost_shared)
    }

    /// Reads all the files of a finding again when there is room.
    pub fn read_again(&mut self, finding: u64) {
        self.leave_out(finding, false, 0);
    }

    /// Whether files were left out and most of the queue is free: not at every free place, or
    /// findings would be read again all the time.
    pub fn has_room(&self) -> bool {
        let none = self.left_out.is_empty() && !self.lost_shared;
        if none || self.waiting.len() > MAX_WAITING / 2 {
            return false;
        }
        let bytes = self.waiting.iter().map(|wanted| {
            let content = self.contents.get(&wanted.key).map_or(0, Content::bytes);
            wanted.bytes() + entry_bytes(&wanted.key) + content
        });
        bytes.sum::<usize>() <= MAX_BYTES / 2
    }

    /// Whether enough files wait for now: then no more findings are read again.
    pub fn is_filled(&self) -> bool {
        self.waiting.len() > MAX_WAITING / 4 * 3
    }

    /// The findings to be read again. At the same level the greatest of what comes with them
    /// goes first.
    pub fn left_out(&self) -> impl Iterator<Item = (u64, (bool, Reverse<u64>))> {
        let all = self.left_out.iter();
        all.map(|(&id, left)| (id, (left.autostart, Reverse(left.order))))
    }

    /// How many files are in the queue, the one being analyzed among them.
    pub fn queued(&self) -> u32 {
        let all = self.waiting.len() + usize::from(self.running.is_some());
        u32::try_from(all).unwrap_or(u32::MAX)
    }

    #[cfg(test)]
    pub fn remembered(&self) -> usize {
        self.contents.len()
    }

    /// Nobody waits for the files of a finding any more.
    pub fn forget(&mut self, finding: u64) {
        self.left_out.remove(&finding);
        self.crowd.remove(&finding);
    }

    /// Keeps only the findings that are still known.
    pub fn retain(&mut self, is_known: impl Fn(u64) -> bool) {
        self.left_out.retain(|&id, _| is_known(id));
        self.crowd.retain(|&id| is_known(id));
    }

    /// The findings that waited for a crowded content are read again.
    fn release(&mut self, crowded: bool) {
        if crowded {
            for finding in std::mem::take(&mut self.crowd) {
                self.leave_out(finding, false, 0);
            }
        }
    }

    /// Whether a file is being analysed.
    pub fn is_running(&self) -> bool {
        self.running.is_some()
    }

    pub fn has_waiting(&self) -> bool {
        !self.waiting.is_empty()
    }

    /// The next file to analyse, if none is being analysed and the analyzer is not `busy` with
    /// another.
    pub fn next(&mut self, now: Timestamp, busy: bool) -> Option<WinPath> {
        if let Some((_, since)) = &mut self.running
            && since.passed(now, PATIENCE)
            && let Some((lost, _)) = self.running.take()
        {
            self.try_a_copy(lost);
        }
        if self.stopped || busy || self.running.is_some() {
            return None;
        }
        let first = (0..self.waiting.len()).max_by_key(|&at| self.waiting[at].rank())?;
        let wanted = self.take(first);
        let path = wanted.path.clone();
        self.running = Some((wanted, Timer::started(now)));
        Some(path)
    }

    /// Takes a result, asked for or not. Returns the same for the other places of that content.
    pub fn answer(&mut self, analysis: &FileAnalysis) -> Vec<FileAnalysis> {
        let answers = |running: &mut (Wanted, Timer)| running.0.path.text == analysis.path.text;
        let asked = self.running.take_if(answers).map(|(wanted, _)| wanted);
        let read = analysis.sha256.map(Key::Content);
        let key = match (read, asked) {
            (Some(read), Some(asked)) if matches!(asked.key, Key::Path(_)) => {
                // Known by its path until now; the same path must not be asked for again.
                self.settle(asked.key, analysis);
                read
            }
            (Some(read), Some(asked)) => {
                if read != asked.key {
                    // The file is no longer the one that was asked about.
                    self.try_a_copy(asked);
                }
                read
            }
            (Some(read), None) => read,
            (None, Some(asked)) if matches!(asked.key, Key::Content(_)) => {
                // Gone or unreadable: a copy may still be there.
                self.try_a_copy(asked);
                return Vec::new();
            }
            (None, Some(asked)) => asked.key,
            (None, None) => return Vec::new(),
        };
        self.settle(key, analysis)
    }

    /// A file was read for a request. A finding about it that does not know its content need not
    /// have it read again.
    pub fn was_read(&mut self, analysis: &FileAnalysis) {
        self.settle(Key::Path(analysis.path.text.clone()), analysis);
    }

    fn settle(&mut self, key: Key, analysis: &FileAnalysis) -> Vec<FileAnalysis> {
        // The same content may be waiting in another place.
        if let Some(at) = self.waiting.iter().position(|wanted| wanted.key == key) {
            self.take(at);
        }
        if !self.contents.contains_key(&key) {
            if self.contents.len() >= MAX_CONTENTS || self.bytes > MAX_BYTES {
                self.forget_settled();
            }
            self.bytes += entry_bytes(&key);
            self.contents.insert(key.clone(), Content::default());
        }
        let place = Place {
            path: analysis.path.clone(),
            autostart: false,
            finding: 0,
            shared: false,
            untried: false,
        };
        let settled = self.change(&key, |content| {
            content.pending = false;
            let known = content.result.as_ref().is_some_and(|result| {
                result.outcome == analysis.outcome && result.known == analysis.known
            });
            content.result = Some(Box::new(analysis.clone()));
            let mut told = Vec::new();
            for place in &mut content.places {
                place.untried = false;
                if !known && place.path.text != analysis.path.text {
                    told.push(at_path(analysis, &place.path));
                }
            }
            let mut paths = content.places.iter().map(|place| &place.path);
            if !paths.any(|path| path.text == analysis.path.text)
                && content.places.len() < MAX_COPIES
            {
                content.places.push(place);
            }
            (told, std::mem::take(&mut content.crowded))
        });
        let (told, crowded) = settled.unwrap_or_default();
        self.release(crowded);
        told
    }

    /// Nothing was learned from one place: the same content may be somewhere else.
    fn try_a_copy(&mut self, wanted: Wanted) {
        let copy = self.change(&wanted.key, |content| {
            content.pending = false;
            let copy = content.places.iter_mut().rfind(|place| place.untried)?;
            copy.untried = false;
            content.pending = true;
            Some(copy.path.clone())
        });
        if let Some(path) = copy.flatten() {
            // After the others: many copies that are gone must not keep them waiting. The file
            // just analysed has left its place, so there is room.
            self.asked += 1;
            let wanted = Wanted {
                path,
                order: self.asked,
                ..wanted
            };
            self.bytes += wanted.bytes();
            self.waiting.push(wanted);
            return;
        }
        let crowded = self.change(&wanted.key, |c| std::mem::take(&mut c.crowded));
        self.release(crowded.unwrap_or(false));
    }

    /// Changes what is remembered of a content, and counts what it takes now.
    fn change<T>(&mut self, key: &Key, change: impl FnOnce(&mut Content) -> T) -> Option<T> {
        let content = self.contents.get_mut(key)?;
        self.bytes -= content.bytes();
        let result = change(content);
        self.bytes += content.bytes();
        Some(result)
    }

    fn remove(&mut self, key: &Key) -> Option<Content> {
        let content = self.contents.remove(key)?;
        self.bytes -= entry_bytes(key) + content.bytes();
        Some(content)
    }

    fn take(&mut self, at: usize) -> Wanted {
        let wanted = self.waiting.swap_remove(at);
        self.bytes -= wanted.bytes();
        wanted
    }

    /// Forgets the contents that nothing is being asked about.
    fn forget_settled(&mut self) {
        let mut freed = 0;
        self.contents.retain(|key, content| {
            if !content.pending {
                freed += entry_bytes(key) + content.bytes();
            }
            content.pending
        });
        self.bytes -= freed;
    }
}

/// The files of a finding that may be analysed, each with whether an autostart entry runs it:
/// those first. None without at least a medium clue.
fn files_of(finding: &Finding) -> Vec<(bool, &FileFacts)> {
    if !finding
        .clues
        .iter()
        .any(|clue| clue.weight >= Weight::Medium)
    {
        return Vec::new();
    }
    let of_programs = finding.programs.iter().filter_map(|p| p.facts.as_ref());
    let mut files: Vec<(bool, &FileFacts)> = of_programs
        .chain(&finding.files)
        .filter(|facts| is_worth_analysing(facts))
        .map(|facts| {
            let autostart = finding.clues.iter().any(|clue| {
                matches!(&clue.subject, Subject::Autostart(entry)
                    if entry.target.as_ref() == Some(&facts.path))
            });
            (autostart, facts)
        })
        .collect();
    files.sort_by_key(|&(autostart, _)| Reverse(autostart));
    files
}

/// The files that a clue of an analysis is about, as they are written, each with the content that
/// was judged: another one may have been at the same path before or since. A copy without a clue of its own is not
/// among them, because the rules know nothing about it.
fn judged(finding: &Finding) -> HashSet<(&str, Option<Sha256>)> {
    let ran = || finding.programs.iter().filter_map(|p| p.facts.as_ref());
    let mut judged = HashSet::new();
    for clue in &finding.clues {
        if !matches!(clue.rule, RuleId::KnownMalware | RuleId::YaraMatch) {
            continue;
        }
        match &clue.subject {
            Subject::File(path) => {
                let there = ran().chain(&finding.files).filter(|f| f.path == *path);
                let contents: HashSet<_> = there.map(|facts| facts.sha256).collect();
                // Of several, which one it was cannot be told.
                if contents.len() == 1 {
                    judged.extend(
                        contents
                            .into_iter()
                            .map(|content| (path.text.as_str(), content)),
                    );
                }
            }
            Subject::Process(key) => {
                let program = finding.programs.iter().find(|p| p.process == *key);
                let facts = program.and_then(|program| program.facts.as_ref());
                judged.extend(facts.map(|facts| (facts.path.text.as_str(), facts.sha256)));
            }
            _ => {}
        }
    }
    judged
}

fn at_path(analysis: &FileAnalysis, path: &WinPath) -> FileAnalysis {
    FileAnalysis {
        path: path.clone(),
        ..analysis.clone()
    }
}

/// Only files on a disk of this PC: opening a network path would hand over the credentials of
/// the service.
pub(crate) fn is_on_a_disk(path: &WinPath) -> bool {
    let bytes = path.text.as_bytes();
    let on_a_drive =
        matches!(bytes, [drive, b':', b'\\' | b'/', _, ..] if drive.is_ascii_alphabetic());
    on_a_drive && !path.lossy
}

/// Files of Microsoft are never suspected.
fn is_worth_analysing(facts: &FileFacts) -> bool {
    is_on_a_disk(&facts.path) && facts.signature != Some(Signature::Microsoft)
}

#[cfg(test)]
mod tests {
    use tripwarden_core::{
        AnalysisOutcome, AutostartEntry, AutostartKind, Clue, RuleId, Subject, YaraMatch,
    };

    use super::*;

    const NOW: Timestamp = Timestamp(1_800_000_000_000);

    fn facts(path: &str, content: u8) -> FileFacts {
        FileFacts {
            real_path: None,
            path: WinPath::new(path),
            sha256: Some(Sha256([content; 32])),
            signature: Some(Signature::Unsigned),
            from_internet: None,
            hidden: None,
            unexamined: None,
        }
    }

    fn finding(level: Level, weight: Weight, files: Vec<FileFacts>) -> Finding {
        Finding {
            id: 1,
            level,
            clues: vec![Clue {
                rule: RuleId::UnsignedUnusualFolder,
                weight,
                at: NOW,
                subject: Subject::Defender,
                detail: None,
                change: None,
            }],
            programs: Vec::new(),
            files,
            actions: Vec::new(),
            proxy_programs: Vec::new(),
            supersedes: Vec::new(),
        }
    }

    fn medium(files: Vec<FileFacts>) -> Finding {
        finding(Level::Review, Weight::Medium, files)
    }

    /// A finding about an autostart entry that starts a file.
    fn started_by_itself(file: FileFacts) -> Finding {
        let mut finding = medium(vec![file.clone()]);
        finding.clues[0].subject = Subject::Autostart(AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKU\S-1-5-21-1\Run".into(),
            name: "Demo".into(),
            command: file.path.text.clone(),
            target: Some(file.path),
        });
        finding
    }

    fn numbered(number: usize) -> FileFacts {
        let mut file = facts(&format!(r"C:\Demo\{number}.exe"), 0);
        file.sha256 = None;
        file
    }

    fn answer(path: &str, content: Option<u8>) -> FileAnalysis {
        FileAnalysis {
            path: WinPath::new(path),
            sha256: content.map(|content| Sha256([content; 32])),
            outcome: match content {
                Some(_) => AnalysisOutcome::Completed {
                    yara: vec![YaraMatch {
                        rule: "demo".into(),
                        weight: Weight::Medium,
                        author: None,
                    }],
                },
                None => AnalysisOutcome::NotAnalyzed {
                    reason: "gone".into(),
                },
            },
            known: None,
        }
    }

    /// Every file asked for, answering each at once.
    fn asked(analyses: &mut Analyses) -> Vec<String> {
        let mut asked = Vec::new();
        while let Some(path) = analyses.next(NOW, false) {
            analyses.answer(&answer(&path.text, None));
            asked.push(path.text);
        }
        asked
    }

    #[test]
    fn only_suspicious_files_on_a_disk_are_analysed() {
        let mut lossy = facts(r"C:\Demo\lossy.exe", 1);
        lossy.path.lossy = true;
        let mut microsoft = facts(r"C:\Demo\microsoft.exe", 2);
        microsoft.signature = Some(Signature::Microsoft);
        let mut unread = facts(r"C:\Demo\unread.exe", 3);
        unread.sha256 = None;
        unread.signature = None;
        let files = vec![
            lossy,
            microsoft,
            unread,
            facts(r"\\server\share\a.exe", 4),
            facts("//server/share/a.exe", 5),
            facts(r"\\?\C:\Demo\a.exe", 6),
            facts("powershell.exe", 7),
            facts("", 8),
            facts(r"C:\", 9),
            facts("d:/demo/good.exe", 10),
        ];
        let mut analyses = Analyses::default();
        analyses.want(&finding(Level::Review, Weight::Weak, files.clone()));
        assert_eq!(analyses.next(NOW, false), None);
        analyses.want(&medium(files));
        let found = asked(&mut analyses);
        assert_eq!(found, [r"C:\Demo\unread.exe", "d:/demo/good.exe"]);
    }

    #[test]
    fn one_content_is_analysed_once_and_its_copies_share_the_result() {
        let mut analyses = Analyses::default();
        let first = medium(vec![facts(r"C:\Demo\a.exe", 1)]);
        analyses.want(&first);
        analyses.want(&first);
        assert!(analyses.next(NOW, false).is_some());
        // Seen while the first is being analysed.
        analyses.want(&medium(vec![facts(r"C:\Demo\b.exe", 1)]));
        assert_eq!(analyses.next(NOW, false), None);
        let result = answer(r"C:\Demo\a.exe", Some(1));
        let told = analyses.answer(&result);
        assert_eq!(told, [answer(r"C:\Demo\b.exe", Some(1))]);
        assert_eq!(analyses.answer(&result), []);
        // Seen afterwards, told once.
        let third = medium(vec![facts(r"C:\Demo\c.exe", 1)]);
        assert_eq!(analyses.want(&third), [answer(r"C:\Demo\c.exe", Some(1))]);
        assert_eq!(analyses.want(&third), []);
        assert_eq!(analyses.next(NOW, false), None);
        // Other content in a known place is another file.
        analyses.want(&medium(vec![facts(r"C:\Demo\a.exe", 2)]));
        assert!(analyses.next(NOW, false).is_some());
    }

    #[test]
    fn when_a_file_is_gone_or_changed_its_copy_is_analysed() {
        for reply in [None, Some(9)] {
            let mut analyses = Analyses::default();
            analyses.want(&medium(vec![
                facts(r"C:\Demo\a.exe", 1),
                facts(r"C:\Demo\b.exe", 1),
            ]));
            assert_eq!(analyses.next(NOW, false).unwrap().text, r"C:\Demo\a.exe");
            assert_eq!(analyses.answer(&answer(r"C:\Demo\a.exe", reply)), []);
            assert_eq!(analyses.next(NOW, false).unwrap().text, r"C:\Demo\b.exe");
            analyses.answer(&answer(r"C:\Demo\b.exe", None));
            // Neither is asked for again.
            analyses.want(&medium(vec![facts(r"C:\Demo\a.exe", 1)]));
            assert_eq!(analyses.next(NOW, false), None);
        }
    }

    #[test]
    fn a_full_queue_keeps_the_files_that_matter() {
        let mut analyses = Analyses::default();
        let name = |number: usize| format!(r"C:\Demo\{number}.exe");
        let file = |number: usize| {
            let mut file = facts(&name(number), 0);
            file.sha256 = None;
            file
        };
        for number in 0..MAX_WAITING + 50 {
            analyses.want(&medium(vec![file(number)]));
        }
        assert_eq!(analyses.waiting.len(), MAX_WAITING);
        let bad = finding(Level::High, Weight::Strong, vec![file(1_000)]);
        analyses.want(&bad);
        assert_eq!(analyses.waiting.len(), MAX_WAITING);
        assert_eq!(analyses.next(NOW, false).unwrap().text, name(1_000));
        analyses.answer(&answer(&name(1_000), None));
        // The others in the order they were asked; what was dropped can be asked for again.
        let found = asked(&mut analyses);
        let kept: Vec<String> = (0..MAX_WAITING - 1).map(name).collect();
        assert_eq!(found, kept);
        analyses.want(&medium(vec![file(MAX_WAITING + 10)]));
        assert_eq!(asked(&mut analyses), [name(MAX_WAITING + 10)]);
    }

    #[test]
    fn a_file_that_comes_after_many_others_is_analysed_all_the_same() {
        let mut analyses = Analyses::default();
        for number in 0..300 {
            analyses.want(&medium(vec![numbered(number)]));
        }
        analyses.want(&medium(vec![facts(r"C:\Demo\sample.exe", 1)]));
        let found = asked(&mut analyses);
        assert_eq!(found.len(), 301);
        assert_eq!(found[300], r"C:\Demo\sample.exe");
    }

    #[test]
    fn what_starts_by_itself_goes_before_the_rest_of_its_level() {
        let mut analyses = Analyses::default();
        analyses.want(&medium(vec![facts(r"C:\Demo\b.exe", 8)]));
        for number in 0..2 * MAX_WAITING {
            analyses.want(&medium(vec![numbered(number)]));
        }
        assert_eq!(analyses.waiting.len(), MAX_WAITING);
        let known_already = numbered(50);
        let new = numbered(3 * MAX_WAITING);
        analyses.want(&finding(
            Level::High,
            Weight::Strong,
            vec![facts(r"C:\Demo\a.exe", 7)],
        ));
        // A copy of a file that waits: one analysis is enough for both.
        analyses.want(&started_by_itself(facts(r"C:\Demo\c.exe", 8)));
        analyses.want(&started_by_itself(known_already));
        analyses.want(&started_by_itself(new));
        let found = asked(&mut analyses);
        let first = [
            r"C:\Demo\a.exe",
            r"C:\Demo\b.exe",
            r"C:\Demo\50.exe",
            &format!(r"C:\Demo\{}.exe", 3 * MAX_WAITING),
            // Nothing was learned from `b`: the next one is its copy.
            r"C:\Demo\c.exe",
        ];
        assert_eq!(found[..5], first);
    }

    #[test]
    fn a_file_of_two_findings_that_gives_up_its_place_is_looked_for_again() {
        let mut analyses = Analyses::default();
        // As many copies as are remembered, the last one wanted by two findings.
        for number in 0..MAX_COPIES {
            analyses.want(&medium(vec![facts(&format!(r"C:\Demo\{number}.exe"), 1)]));
        }
        let last = facts(&format!(r"C:\Demo\{}.exe", MAX_COPIES - 1), 1);
        analyses.want(&Finding {
            id: 2,
            ..medium(vec![last])
        });
        assert!(!analyses.take_lost_shared());
        analyses.want(&started_by_itself(facts(r"C:\Demo\copy.exe", 1)));
        assert!(analyses.take_lost_shared());
    }

    #[test]
    fn a_copy_that_starts_by_itself_always_gets_the_result() {
        for answered_first in [true, false] {
            let mut analyses = Analyses::default();
            let copies = 0..2 * MAX_COPIES;
            for number in copies {
                analyses.want(&medium(vec![facts(&format!(r"C:\Demo\{number}.exe"), 1)]));
            }
            // The last one of those that were kept.
            let last = format!(r"C:\Demo\{}.exe", MAX_COPIES - 1);
            analyses.want(&started_by_itself(facts(&last, 1)));
            assert!(analyses.next(NOW, false).is_some());
            let result = answer(r"C:\Demo\0.exe", Some(1));
            let mut told = Vec::new();
            if answered_first {
                told = analyses.answer(&result);
            }
            let copy = started_by_itself(facts(r"C:\Demo\copy.exe", 1));
            told.extend(analyses.want(&copy));
            if !answered_first {
                told = analyses.answer(&result);
            }
            assert!(told.contains(&answer(r"C:\Demo\copy.exe", Some(1))));
            assert!(told.contains(&answer(&last, Some(1))));
            assert_eq!(analyses.want(&copy), [], "told once");
            let paths = analyses.contents.values().map(|c| c.places.len()).max();
            assert_eq!(paths, Some(MAX_COPIES));
        }
    }

    #[test]
    fn a_missing_answer_or_a_stopped_analyzer_does_not_block_the_queue() {
        let mut analyses = Analyses::default();
        analyses.want(&medium(vec![
            facts(r"C:\Demo\a.exe", 1),
            facts(r"C:\Demo\b.exe", 2),
        ]));
        analyses.stopped = true;
        assert_eq!(analyses.next(NOW, false), None);
        analyses.stopped = false;
        assert_eq!(analyses.next(NOW, false).unwrap().text, r"C:\Demo\a.exe");
        assert_eq!(analyses.next(Timestamp(NOW.0 + PATIENCE - 1), false), None);
        let late = Timestamp(NOW.0 + PATIENCE);
        assert_eq!(analyses.next(late, false).unwrap().text, r"C:\Demo\b.exe");
        // The late answer counts all the same.
        analyses.answer(&answer(r"C:\Demo\a.exe", Some(1)));
        let copy = medium(vec![facts(r"C:\Demo\c.exe", 1)]);
        assert_eq!(analyses.want(&copy).len(), 1);
    }

    /// Counted again from scratch.
    fn bytes(analyses: &Analyses) -> usize {
        let contents = analyses.contents.iter();
        let contents = contents.map(|(key, content)| entry_bytes(key) + content.bytes());
        contents.sum::<usize>() + analyses.waiting.iter().map(Wanted::bytes).sum::<usize>()
    }

    #[test]
    fn long_paths_and_many_copies_take_a_limited_amount_of_memory() {
        for (contents, copies, length) in [(1_500, 1, 100), (100, 110, 1_000), (30, 3, 98_000)] {
            let mut analyses = Analyses::default();
            let mut id = 0;
            for content in 0..contents {
                for copy in 0..copies {
                    id += 1;
                    let path = format!(r"C:\Demo\{content}\{copy}\{}", "x".repeat(length));
                    let mut file = facts(&path, 0);
                    file.sha256.as_mut().unwrap().0[..4]
                        .copy_from_slice(&u32::try_from(content).unwrap().to_le_bytes());
                    let mut finding = medium(vec![file]);
                    finding.id = id;
                    analyses.want(&finding);
                    if id % 40 == 0
                        && let Some(path) = analyses.next(NOW, false)
                    {
                        analyses.answer(&answer(&path.text, None));
                    }
                }
            }
            assert_eq!(analyses.bytes, bytes(&analyses));
            assert!(analyses.bytes <= MAX_BYTES, "{length}: {}", analyses.bytes);
            assert!(!analyses.waiting.is_empty());
            // Whoever found no place is not forgotten.
            assert!(!analyses.left_out.is_empty() || !analyses.crowd.is_empty());
            while let Some(path) = analyses.next(NOW, false) {
                analyses.answer(&answer(&path.text, Some(9)));
            }
            assert_eq!(analyses.bytes, bytes(&analyses));
        }
    }

    #[test]
    fn a_finding_with_very_long_paths_is_asked_for_a_few_files_at_a_time() {
        let long = |number| format!(r"C:\Demo\{number}\{}", "x".repeat(90_000));
        let files: Vec<FileFacts> = (0..60)
            .map(|number| {
                let mut file = facts(&long(number), 0);
                file.sha256 = None;
                file
            })
            .collect();
        let finding = medium(files);
        let mut analyses = Analyses::default();
        analyses.want(&finding);
        let mut found = asked(&mut analyses);
        assert!(found.len() < 60);
        for _ in 0..10 {
            if analyses.has_room() {
                analyses.want_again(&finding);
            }
            found.extend(asked(&mut analyses));
        }
        assert_eq!(found, (0..60).map(long).collect::<Vec<_>>());
    }

    #[test]
    fn a_copy_is_tried_when_nothing_was_learned_from_many_others() {
        let mut analyses = Analyses::default();
        for number in 0..MAX_COPIES {
            analyses.want(&medium(vec![facts(&format!(r"C:\Demo\{number}.exe"), 1)]));
        }
        assert_eq!(asked(&mut analyses).len(), MAX_COPIES);
        analyses.want(&medium(vec![facts(r"C:\Demo\real.exe", 1)]));
        assert_eq!(asked(&mut analyses), [r"C:\Demo\real.exe"]);
    }

    #[test]
    fn what_is_remembered_is_limited() {
        let mut analyses = Analyses::default();
        for number in 0..2 * MAX_CONTENTS {
            let mut content = [0; 32];
            content[..8].copy_from_slice(&number.to_le_bytes());
            let mut result = answer(r"C:\Demo\a.exe", Some(0));
            result.sha256 = Some(Sha256(content));
            analyses.answer(&result);
            assert!(analyses.contents.len() <= MAX_CONTENTS);
        }
        for number in 0..2 * MAX_COPIES {
            analyses.want(&medium(vec![facts(&format!(r"C:\Demo\{number}.exe"), 1)]));
        }
        let content = analyses
            .contents
            .values()
            .map(|content| content.places.len());
        assert_eq!(content.max(), Some(MAX_COPIES));
    }

    /// To the file system these are two files; the rules compare them as one.
    const PLAIN: &str = r"C:\Demo\setup.exe";
    const LONG_S: &str = "C:\\Demo\\\u{17f}etup.exe";

    fn unread(path: &str) -> FileFacts {
        let mut file = facts(path, 0);
        file.sha256 = None;
        file
    }

    #[test]
    fn what_is_known_by_path_is_not_given_to_another_spelling() {
        let mut analyses = Analyses::default();
        analyses.want(&medium(vec![unread(PLAIN)]));
        assert_eq!(asked(&mut analyses), [PLAIN]);
        assert_eq!(analyses.want(&medium(vec![unread(LONG_S)])), []);
        assert_eq!(asked(&mut analyses), [LONG_S]);
    }

    #[test]
    fn a_result_for_another_spelling_is_not_the_one_waited_for() {
        let mut analyses = Analyses::default();
        analyses.want(&medium(vec![unread(PLAIN)]));
        assert!(analyses.next(NOW, false).is_some());
        analyses.answer(&answer(LONG_S, None));
        assert!(analyses.is_running());
    }

    #[test]
    fn another_spelling_of_a_copy_that_is_gone_is_tried() {
        let mut analyses = Analyses::default();
        analyses.want(&medium(vec![facts(PLAIN, 1), facts(LONG_S, 1)]));
        assert_eq!(analyses.next(NOW, false).unwrap().text, PLAIN);
        analyses.answer(&answer(PLAIN, None));
        assert_eq!(asked(&mut analyses), [LONG_S]);
    }

    #[test]
    fn after_a_restart_what_was_said_of_one_spelling_is_not_said_of_another() {
        let mut finding = medium(vec![unread(PLAIN), unread(LONG_S)]);
        finding.clues[0].rule = RuleId::KnownMalware;
        finding.clues[0].subject = Subject::File(WinPath::new(PLAIN));
        let mut analyses = Analyses::default();
        analyses.want_after_restart(&finding);
        analyses.want_again(&finding);
        assert_eq!(asked(&mut analyses), [LONG_S]);
    }
}
