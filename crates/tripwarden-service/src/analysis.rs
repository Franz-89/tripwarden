//! Which files are looked at more closely, one at a time and each content once.

use std::cmp::Reverse;
use std::collections::HashMap;

use tripwarden_core::{
    FileAnalysis, FileFacts, Finding, Level, Sha256, Signature, Subject, Timestamp, Weight, WinPath,
};

use crate::clock::Timer;

/// Files waiting to be analysed at most: about half a megabyte with paths of ordinary length.
/// Only one is analysed at a time, so a flood of harmless programs must not push out what comes
/// after it.
const MAX_WAITING: usize = 1_000;
/// After this long an answer is no longer expected.
const PATIENCE: i64 = 5 * 60_000;
/// Contents remembered. Beyond them all are forgotten: at worst a file is analysed again.
const MAX_CONTENTS: usize = 5_000;
/// Places remembered of one content. Those of autostart entries take that of the others.
const MAX_COPIES: usize = 100;

/// What makes two files the same one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Key {
    Content(Sha256),
    /// The content could not be read.
    Path(WinPath),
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
}

struct Place {
    path: WinPath,
    /// An autostart entry runs it.
    autostart: bool,
}

#[derive(Default)]
struct Content {
    /// In a box, because most of those that wait have none.
    result: Option<Box<FileAnalysis>>,
    /// Every place where it was found.
    paths: Vec<Place>,
    /// Places for which nothing was asked, because another one was waiting already.
    copies: Vec<WinPath>,
    /// Waiting, or being analysed.
    pending: bool,
}

#[derive(Default)]
pub(crate) struct Analyses {
    contents: HashMap<Key, Content>,
    waiting: Vec<Wanted>,
    /// What was asked, and since when.
    running: Option<(Wanted, Timer)>,
    asked: u64,
    /// The analyzer does not work: what waits stays where it is.
    pub stopped: bool,
}

impl Analyses {
    /// Asks for the files of a finding with at least a medium clue. Returns the results already
    /// known for files with the same content in another place: the engine ties a result to a
    /// path, and a copy would otherwise go unnoticed.
    pub fn want(&mut self, finding: &Finding) -> Vec<FileAnalysis> {
        if !finding
            .clues
            .iter()
            .any(|clue| clue.weight >= Weight::Medium)
        {
            return Vec::new();
        }
        let of_programs = finding.programs.iter().filter_map(|p| p.facts.as_ref());
        let mut known = Vec::new();
        for facts in of_programs.chain(&finding.files) {
            if is_worth_analysing(facts) {
                let autostart = finding.clues.iter().any(|clue| {
                    matches!(&clue.subject, Subject::Autostart(entry)
                        if entry.target.as_ref() == Some(&facts.path))
                });
                known.extend(self.want_file(facts, (finding.level, autostart)));
            }
        }
        known
    }

    fn want_file(&mut self, facts: &FileFacts, importance: Importance) -> Option<FileAnalysis> {
        let path = &facts.path;
        let (_, autostart) = importance;
        let key = match facts.sha256 {
            Some(sha256) => Key::Content(sha256),
            None => Key::Path(path.clone()),
        };
        // One analysis answers for every copy, so the most important one says when.
        let pending = self.contents.get(&key).is_some_and(|known| known.pending);
        if pending && let Some(waiting) = self.waiting.iter_mut().find(|wanted| wanted.key == key) {
            let (level, by_itself) = waiting.importance;
            waiting.importance = (level.max(importance.0), by_itself || autostart);
        }
        let content = self.content(key.clone());
        if let Some(place) = content.paths.iter_mut().find(|place| place.path == *path) {
            place.autostart |= autostart;
            return None;
        }
        if content.paths.len() >= MAX_COPIES {
            if !autostart {
                return None;
            }
            // The latest of the others gives up its place, or the first of all: when the result
            // is known they have it already.
            let gone = content.paths.iter().rposition(|place| !place.autostart);
            let gone = content.paths.remove(gone.unwrap_or(0)).path;
            content.copies.retain(|copy| *copy != gone);
        }
        if content.paths.is_empty() {
            // Most contents are in one place only.
            content.paths.reserve_exact(1);
        }
        content.paths.push(Place {
            path: path.clone(),
            autostart,
        });
        if let Some(result) = &content.result {
            return Some(at_path(result, path));
        }
        if content.pending {
            content.copies.push(path.clone());
        } else {
            self.enqueue(key, path.clone(), importance);
        }
        None
    }

    /// When the queue is full the least important file leaves it. It can be asked for again.
    fn enqueue(&mut self, key: Key, path: WinPath, importance: Importance) {
        self.asked += 1;
        if let Some(content) = self.contents.get_mut(&key) {
            content.pending = true;
        }
        self.waiting.push(Wanted {
            key,
            path,
            importance,
            order: self.asked,
        });
        if self.waiting.len() > MAX_WAITING
            && let Some(least) = (0..self.waiting.len()).min_by_key(|&at| self.waiting[at].rank())
        {
            let dropped = self.waiting.swap_remove(least);
            self.contents.remove(&dropped.key);
        }
    }

    /// The next file to analyse, if none is being analysed.
    pub fn next(&mut self, now: Timestamp) -> Option<WinPath> {
        if let Some((_, since)) = &mut self.running
            && since.passed(now, PATIENCE)
            && let Some((lost, _)) = self.running.take()
        {
            self.try_a_copy(lost);
        }
        if self.stopped || self.running.is_some() {
            return None;
        }
        let first = (0..self.waiting.len()).max_by_key(|&at| self.waiting[at].rank())?;
        let wanted = self.waiting.swap_remove(first);
        let path = wanted.path.clone();
        self.running = Some((wanted, Timer::started(now)));
        Some(path)
    }

    /// Takes a result, asked for or not. Returns the same for the other places of that content.
    pub fn answer(&mut self, analysis: &FileAnalysis) -> Vec<FileAnalysis> {
        let answers = |running: &mut (Wanted, Timer)| running.0.path == analysis.path;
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

    fn settle(&mut self, key: Key, analysis: &FileAnalysis) -> Vec<FileAnalysis> {
        // The same content may be waiting in another place.
        self.waiting.retain(|wanted| wanted.key != key);
        let content = self.content(key);
        content.pending = false;
        content.copies.clear();
        let known = content.result.as_ref().is_some_and(|result| {
            result.outcome == analysis.outcome && result.known == analysis.known
        });
        content.result = Some(Box::new(analysis.clone()));
        let paths = content.paths.iter().map(|place| &place.path);
        let known_place = paths.clone().any(|path| *path == analysis.path);
        let others = paths.filter(|&path| *path != analysis.path);
        let told = if known {
            Vec::new()
        } else {
            others.map(|path| at_path(analysis, path)).collect()
        };
        if !known_place && content.paths.len() < MAX_COPIES {
            content.paths.push(Place {
                path: analysis.path.clone(),
                autostart: false,
            });
        }
        told
    }

    /// What is remembered of one content, making room for it if needed.
    fn content(&mut self, key: Key) -> &mut Content {
        if self.contents.len() >= MAX_CONTENTS && !self.contents.contains_key(&key) {
            self.contents.retain(|_, content| content.pending);
        }
        self.contents.entry(key).or_default()
    }

    /// Nothing was learned from one place: the same content may be somewhere else.
    fn try_a_copy(&mut self, wanted: Wanted) {
        let Some(content) = self.contents.get_mut(&wanted.key) else {
            return;
        };
        content.pending = false;
        if let Some(path) = content.copies.pop() {
            self.enqueue(wanted.key, path, wanted.importance);
        }
    }
}

fn at_path(analysis: &FileAnalysis, path: &WinPath) -> FileAnalysis {
    FileAnalysis {
        path: path.clone(),
        ..analysis.clone()
    }
}

/// Only files on a disk of this PC: opening a network path would hand over the credentials of
/// the service. Files of Microsoft are never suspected.
fn is_worth_analysing(facts: &FileFacts) -> bool {
    let bytes = facts.path.text.as_bytes();
    let on_a_disk =
        matches!(bytes, [drive, b':', b'\\' | b'/', _, ..] if drive.is_ascii_alphabetic());
    on_a_disk && !facts.path.lossy && facts.signature != Some(Signature::Microsoft)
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
        while let Some(path) = analyses.next(NOW) {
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
        assert_eq!(analyses.next(NOW), None);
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
        assert!(analyses.next(NOW).is_some());
        // Seen while the first is being analysed.
        analyses.want(&medium(vec![facts(r"C:\Demo\b.exe", 1)]));
        assert_eq!(analyses.next(NOW), None);
        let result = answer(r"C:\Demo\a.exe", Some(1));
        let told = analyses.answer(&result);
        assert_eq!(told, [answer(r"C:\Demo\b.exe", Some(1))]);
        assert_eq!(analyses.answer(&result), []);
        // Seen afterwards, told once.
        let third = medium(vec![facts(r"C:\Demo\c.exe", 1)]);
        assert_eq!(analyses.want(&third), [answer(r"C:\Demo\c.exe", Some(1))]);
        assert_eq!(analyses.want(&third), []);
        assert_eq!(analyses.next(NOW), None);
        // Other content in a known place is another file.
        analyses.want(&medium(vec![facts(r"C:\Demo\a.exe", 2)]));
        assert!(analyses.next(NOW).is_some());
    }

    #[test]
    fn when_a_file_is_gone_or_changed_its_copy_is_analysed() {
        for reply in [None, Some(9)] {
            let mut analyses = Analyses::default();
            analyses.want(&medium(vec![
                facts(r"C:\Demo\a.exe", 1),
                facts(r"C:\Demo\b.exe", 1),
            ]));
            assert_eq!(analyses.next(NOW).unwrap().text, r"C:\Demo\a.exe");
            assert_eq!(analyses.answer(&answer(r"C:\Demo\a.exe", reply)), []);
            assert_eq!(analyses.next(NOW).unwrap().text, r"C:\Demo\b.exe");
            analyses.answer(&answer(r"C:\Demo\b.exe", None));
            // Neither is asked for again.
            analyses.want(&medium(vec![facts(r"C:\Demo\a.exe", 1)]));
            assert_eq!(analyses.next(NOW), None);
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
        assert_eq!(analyses.next(NOW).unwrap().text, name(1_000));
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
            assert!(analyses.next(NOW).is_some());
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
            let paths = analyses.contents.values().map(|c| c.paths.len()).max();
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
        assert_eq!(analyses.next(NOW), None);
        analyses.stopped = false;
        assert_eq!(analyses.next(NOW).unwrap().text, r"C:\Demo\a.exe");
        assert_eq!(analyses.next(Timestamp(NOW.0 + PATIENCE - 1)), None);
        let late = Timestamp(NOW.0 + PATIENCE);
        assert_eq!(analyses.next(late).unwrap().text, r"C:\Demo\b.exe");
        // The late answer counts all the same.
        analyses.answer(&answer(r"C:\Demo\a.exe", Some(1)));
        let copy = medium(vec![facts(r"C:\Demo\c.exe", 1)]);
        assert_eq!(analyses.want(&copy).len(), 1);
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
            .map(|content| content.paths.len());
        assert_eq!(content.max(), Some(MAX_COPIES));
    }
}
