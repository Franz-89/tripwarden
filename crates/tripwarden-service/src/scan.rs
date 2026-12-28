//! Files read because somebody asked.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};

use tripwarden_core::{
    AnalysisOutcome, FileAnalysis, Finding, MalwareSource, RuleId, Signature, Subject, Timestamp,
    WinPath,
};
use tripwarden_protocol::{ErrorCode, NotExamined, Response, ScanReport};

use crate::analysis::is_on_a_disk;
use crate::clock::Timer;
use crate::core::{Core, Output, Reading};
use crate::jobs::Reply;

/// Requests for a file that wait at a time at most, for all callers together; the next one is
/// answered `Busy`.
pub const MAX_ASKED: usize = 8;
/// A request is answered without a result, and its place is free again, this long after its
/// reading began: longer than any reading that comes back. In milliseconds, as a [`Timestamp`].
pub const READING_PATIENCE: i64 = 5 * 60_000;
/// And this long after it was made when its reading has not begun: room for the requests ahead of
/// it, and for the files of findings that take turns with them. In milliseconds. An answer comes
/// at the latest after this and [`READING_PATIENCE`], and the next [`Core::tick`].
pub const QUEUE_PATIENCE: i64 = 30 * 60_000;
/// Longest path that Windows takes, in UTF-16 units.
const MAX_PATH_UNITS: usize = 32_767;
/// Characters kept of why a file was not examined.
const MAX_REASON: usize = 500;
/// Files remembered to have a finding about what is in them. Beyond them all are forgotten: at
/// worst an answer does not name a finding that told the user nothing new.
const MAX_FOUND: usize = 5_000;

struct Asked {
    request: u64,
    path: WinPath,
    /// Since it was made, and then since its reading began.
    since: Timer,
    /// The reading that will answer it has begun.
    reading: bool,
}

/// The requests for files, and the one being read for them.
#[derive(Default)]
pub(crate) struct Scans {
    /// The first asked first.
    asked: Vec<Asked>,
    /// The reading that requests wait for: its file, its number and since when.
    running: Option<(WinPath, u64, Timer)>,
    /// The last file handed out was a requested one: one of the findings goes next.
    had_turn: bool,
    /// The finding about what is in a file, by a hash of the exact text of its path. The rules
    /// say nothing the second time they see the same, so it cannot be asked of them. The hash
    /// has a key of its own, so that no path can be chosen to have that of another.
    found: HashMap<u64, u64>,
    hasher: RandomState,
}

impl Scans {
    pub fn is_reading(&self) -> bool {
        self.running.is_some()
    }

    /// Whether the next file to read is a requested one. `others` when files of findings wait.
    pub fn takes_turn(&self, others: bool) -> bool {
        let waiting = self.asked.iter().any(|asked| !asked.reading);
        waiting && self.running.is_none() && !(self.had_turn && others)
    }

    /// Begins the reading for the first request that waits, and for those of the same path.
    ///
    /// A path is the same here only when its text is: the rules take `ſetup.exe` for
    /// `setup.exe`, and a folder can tell capital letters apart, so one reading for two
    /// spellings could give a malicious file the answer of another.
    pub fn next(&mut self, number: u64, now: Timestamp) -> Option<WinPath> {
        let path = self.asked.iter().find(|asked| !asked.reading)?.path.clone();
        for asked in &mut self.asked {
            if !asked.reading && asked.path.text == path.text {
                asked.reading = true;
                asked.since = Timer::started(now);
            }
        }
        self.had_turn = true;
        self.running = Some((path.clone(), number, Timer::started(now)));
        Some(path)
    }

    /// A file of a finding was handed out.
    pub fn gave_way(&mut self) {
        self.had_turn = false;
    }

    /// The requests answered by a result of this reading for this path; `None` when it is not
    /// the one that requests wait for.
    pub fn take(&mut self, reading: Reading, path: &WinPath) -> Option<Vec<u64>> {
        self.running.take_if(|(running, number, _)| {
            *number == reading.number && running.text == path.text
        })?;
        Some(self.remove(|asked| asked.reading))
    }

    /// The requests that waited too long. A reading that does not come back leaves its place.
    pub fn expired(&mut self, now: Timestamp) -> Vec<u64> {
        if let Some((_, _, since)) = &mut self.running
            && since.passed(now, READING_PATIENCE)
        {
            self.running = None;
        }
        self.remove(|asked| {
            let patience = if asked.reading {
                READING_PATIENCE
            } else {
                QUEUE_PATIENCE
            };
            asked.since.passed(now, patience)
        })
    }

    /// Every request. The reading under way stays: the next one still waits for it.
    fn take_all(&mut self) -> Vec<u64> {
        self.remove(|_| true)
    }

    fn remove(&mut self, mut is_over: impl FnMut(&mut Asked) -> bool) -> Vec<u64> {
        let over = self.asked.extract_if(.., |asked| is_over(asked));
        over.map(|asked| asked.request).collect()
    }

    /// Remembers which files a finding has something to say about the content of.
    pub fn note(&mut self, finding: &Finding) {
        for clue in &finding.clues {
            if !matches!(clue.rule, RuleId::KnownMalware | RuleId::YaraMatch) {
                continue;
            }
            let path = match &clue.subject {
                Subject::File(path) => Some(path),
                Subject::Process(key) => finding
                    .programs
                    .iter()
                    .find(|program| program.process == *key)
                    .and_then(|program| program.image.as_ref()),
                _ => None,
            };
            if let Some(path) = path {
                if self.found.len() >= MAX_FOUND {
                    self.found.clear();
                }
                self.found
                    .insert(self.hasher.hash_one(&path.text), finding.id);
            }
        }
    }

    /// The finding about what is in the file of this path.
    fn found_in(&self, path: &WinPath) -> Option<u64> {
        self.found.get(&self.hasher.hash_one(&path.text)).copied()
    }
}

/// Whether the service reads a file that was asked for by this path: an absolute one on a disk,
/// written as it is. Network paths and devices do not begin with a drive; the rest refuses
/// streams, relative parts, patterns, folders, and names that Windows would take for another: it
/// drops dots and spaces at the end of a name, and gives some names to devices. Short names are
/// for whoever hosts the service to resolve: only the disk knows them.
///
/// Such a path is refused, never repaired: the answer must be about the file that was named.
fn may_read(path: &WinPath) -> bool {
    let text = &path.text;
    is_on_a_disk(path)
        && text.encode_utf16().count() <= MAX_PATH_UNITS
        // What a lossy conversion leaves: the name is not the real one.
        && !text.contains('\u{fffd}')
        && text.get(2..).and_then(|rest| rest.strip_prefix('\\')).is_some_and(|rest| {
            rest.split('\\').all(|part| {
                !part.is_empty()
                    && !part.ends_with(['.', ' '])
                    && !part.contains(|c: char| c.is_control() || r#"/:*?"<>|"#.contains(c))
                    && !is_device(part)
            })
        })
}

/// A device keeps its name with any extension, and with spaces before it.
fn is_device(part: &str) -> bool {
    let name = part.split('.').next().unwrap_or_default();
    let name = name.trim_end_matches(' ').to_ascii_uppercase();
    let numbered = name
        .strip_prefix("COM")
        .or_else(|| name.strip_prefix("LPT"));
    // Windows counts the superscripts one to three as digits here.
    let digit = |c: char| c.is_ascii_digit() || "\u{b9}\u{b2}\u{b3}".contains(c);
    matches!(
        name.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || numbered.is_some_and(|rest| {
        let mut rest = rest.chars();
        rest.next().is_some_and(digit) && rest.next().is_none()
    })
}

impl Core {
    pub(crate) fn scan_file(
        &mut self,
        path: &str,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Result<Reply, ErrorCode> {
        let path = WinPath::new(path);
        if !may_read(&path) {
            return Err(ErrorCode::InvalidRequest);
        }
        if self.stopping {
            return Err(ErrorCode::Busy);
        }
        if self.analyses.stopped {
            let report = unread(NotExamined::AnalyzerStopped);
            return Ok(Reply::Now(scanned(report)));
        }
        if self.scans.asked.len() >= MAX_ASKED {
            return Err(ErrorCode::Busy);
        }
        let request = self.jobs.number();
        self.scans.asked.push(Asked {
            request,
            path,
            since: Timer::started(now),
            reading: false,
        });
        self.ask_for_analysis(now, out);
        Ok(Reply::Later(request))
    }

    /// Whoever made this request for a file is gone: it leaves its place to others and gets no
    /// answer. The others who wait, also for the same file, get theirs. A reading that has begun
    /// goes on, and what it finds is reported all the same; one that has not is never made when
    /// nobody else wants it.
    ///
    /// `request` is the number of a [`Reply::Later`]. That of an action changes nothing: what an
    /// administrator wants done is done, whoever is there to hear of it.
    pub fn cancel_scan(&mut self, request: u64) {
        self.scans.remove(|asked| asked.request == request);
    }

    /// Takes the result of a reading made for these requests. Only what has something in it goes
    /// to the rules: a walk through a folder must not fill what they remember of files.
    /// `hash_lists` when this reading looked the file up in a list.
    pub(crate) fn take_requested(
        &mut self,
        requests: Vec<u64>,
        analysis: FileAnalysis,
        hash_lists: bool,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) {
        let (yara, not_examined) = match &analysis.outcome {
            AnalysisOutcome::Completed { yara } => (yara.clone(), None),
            AnalysisOutcome::NotAnalyzed { reason } => {
                let reason = reason.chars().take(MAX_REASON).collect();
                (Vec::new(), Some(NotExamined::Failed { reason }))
            }
        };
        let found = analysis.known.is_some() || !yara.is_empty();
        if found {
            self.analyses.was_read(&analysis);
            self.take_analysis(now, analysis.clone(), now, out);
        }
        if requests.is_empty() {
            return;
        }
        let finding = found.then(|| self.scans.found_in(&analysis.path));
        let finding = finding
            .flatten()
            .map(|id| self.findings.current(id))
            .filter(|&id| self.findings.has(id));
        let listed = analysis
            .known
            .as_ref()
            .is_some_and(|known| known.source == MalwareSource::HashList);
        // Only a comparison that was made to the end has the rules in it.
        let compared = matches!(analysis.outcome, AnalysisOutcome::Completed { .. });
        let report = ScanReport {
            read_path: None,
            sha256: analysis.sha256,
            signature: finding.and_then(|id| self.signature(id, &analysis)),
            known: analysis.known,
            yara,
            finding,
            not_examined,
            hash_lists: hash_lists || listed,
            yara_rules: compared,
        };
        answer(requests, &report, out);
    }

    /// The signature that a finding gives for the content that was just read.
    fn signature(&self, finding: u64, analysis: &FileAnalysis) -> Option<Signature> {
        let stored = self.archive.finding(finding).ok().flatten()?;
        let programs = stored.finding.programs.into_iter();
        let run = programs.filter_map(|program| program.facts);
        stored
            .finding
            .files
            .into_iter()
            .chain(run)
            .filter(|facts| {
                facts.path.text == analysis.path.text && facts.sha256 == analysis.sha256
            })
            .find_map(|facts| facts.signature)
    }

    /// Answers these requests without a result.
    pub(crate) fn give_up(&self, requests: Vec<u64>, why: NotExamined, out: &mut Vec<Output>) {
        answer(requests, &unread(why), out);
    }

    pub(crate) fn give_up_all(&mut self, why: NotExamined, out: &mut Vec<Output>) {
        let requests = self.scans.take_all();
        self.give_up(requests, why, out);
    }
}

/// A report about a file that was not read: no source was consulted for it.
fn unread(why: NotExamined) -> ScanReport {
    ScanReport {
        read_path: None,
        sha256: None,
        signature: None,
        known: None,
        yara: Vec::new(),
        not_examined: Some(why),
        hash_lists: false,
        yara_rules: false,
        finding: None,
    }
}

fn scanned(report: ScanReport) -> Response {
    Response::Scanned(Box::new(report))
}

/// Who asked comes before who only listens.
fn answer(requests: Vec<u64>, report: &ScanReport, out: &mut Vec<Output>) {
    let answers = requests.into_iter().map(|request| Output::Answer {
        request,
        response: scanned(report.clone()),
    });
    out.splice(0..0, answers);
}

#[cfg(test)]
impl Core {
    /// The result of a file, with the reading that asked for it when one waits for it.
    pub(crate) fn result(&mut self, analysis: FileAnalysis, now: Timestamp) -> Vec<Output> {
        let running = self.scans.running.as_ref();
        let asked = running.filter(|(path, ..)| path.text == analysis.path.text);
        let reading = asked.map_or_else(Reading::default, |&(_, number, _)| Reading {
            number,
            requested: true,
            hash_lists: false,
        });
        self.analyzed(analysis, reading, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{at, open};
    use tripwarden_protocol::{Caller, Request};

    #[test]
    fn requests_waiting_take_little_memory_however_long_their_paths() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        let mut taken = 0;
        for number in 0..1_000 {
            // Three bytes each in UTF-8, one unit in UTF-16: the most a path can take.
            let path = format!(r"C:\{number:03}{}", "€".repeat(MAX_PATH_UNITS - 6));
            let request = Request::ScanFile { path };
            let (reply, _) = core.handle(&request, Caller::Administrator, at(1));
            taken += usize::from(matches!(reply, Reply::Later(_)));
        }
        assert_eq!(taken, MAX_ASKED);
        let paths = core
            .scans
            .asked
            .iter()
            .map(|asked| asked.path.text.capacity());
        let running = core
            .scans
            .running
            .iter()
            .map(|(path, ..)| path.text.capacity());
        let bytes: usize =
            paths.chain(running).sum::<usize>() + core.scans.asked.capacity() * size_of::<Asked>();
        println!("{bytes} bytes held for {taken} requests");
        assert!(bytes < 1 << 20, "{bytes}");
    }
}
