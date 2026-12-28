//! Looks at one file at a time, on a thread of its own: the hash list, then the YARA rules in the
//! analyzer program, then Defender.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Read, Seek};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256 as Hasher};
use tripwarden_core::{
    AnalysisOutcome, FileAnalysis, KnownMalware, MalwareSource, Sha256, WinPath,
};
use tripwarden_intel::{HashIndex, current_rules, open_latest};
use tripwarden_protocol::{Part, Settings};
use tripwarden_service::Reading;
use tripwarden_win::analyzer::{self, Analyzer};
use tripwarden_win::defender_scan::{DefenderScan, scan_file};
use tripwarden_win::install;

use super::log::Log;
use super::queue::{Message, Queue};

/// Larger files are not read to take their digest.
const MAX_HASHED_BYTES: u64 = 256 << 20;
/// Most files kept to be compared with the rules once the analyzer program is used again.
const MAX_MISSED: usize = 100;

/// What the analysis of one file uses.
pub(crate) trait Tools: 'static {
    /// Follows the settings and takes up the rules that are there now; returns the parts that now
    /// work, or do not. While rules are `expected`, having none is not yet a failure.
    fn apply(&mut self, settings: Settings, expected: bool) -> Vec<(Part, bool)>;
    /// The digest of the content; `None` when it cannot be read.
    fn hash(&mut self, path: &WinPath) -> Option<Sha256>;
    /// Whether the digest is in the list of known malware, if there is one.
    fn listed(&mut self, sha256: &Sha256) -> bool;
    /// The result of the analyzer program, if it is there and wanted.
    fn yara(&mut self, path: &WinPath) -> Option<FileAnalysis>;
    fn defender(&mut self, path: &WinPath) -> DefenderScan;
    /// Whether the analyzer program keeps failing by itself, whatever the file.
    fn broken(&self) -> bool;
    /// Whether it is being left alone for a while, and compares nothing.
    fn paused(&self) -> bool;
    /// Tries the program again while it is broken.
    fn retry(&mut self);
}

fn not_analyzed(path: &WinPath, reason: &str) -> FileAnalysis {
    FileAnalysis {
        path: path.clone(),
        sha256: None,
        outcome: AnalysisOutcome::NotAnalyzed {
            reason: reason.into(),
        },
        known: None,
    }
}

/// The result for one file. Only the analyzer decides the outcome. A clean or missing answer of
/// Defender has no place in it, and is only told in the second value, for the log.
pub(crate) fn inspect(tools: &mut impl Tools, path: &WinPath) -> (FileAnalysis, Option<String>) {
    let sha256 = tools.hash(path);
    let listed = sha256.is_some_and(|sha256| tools.listed(&sha256));
    let mut analysis = tools
        .yara(path)
        .unwrap_or_else(|| not_analyzed(path, "The file was not compared with YARA rules."));
    if let (Some(read), Some(analyzed)) = (sha256, analysis.sha256)
        && read != analyzed
    {
        let changed = not_analyzed(path, "The file changed while it was analyzed.");
        return (changed, None);
    }
    analysis.path = path.clone();
    analysis.sha256 = analysis.sha256.or(sha256);
    let mut unknown = None;
    if listed {
        analysis.known = Some(KnownMalware {
            name: None,
            source: MalwareSource::HashList,
        });
    } else {
        // The slowest of the three: asked only when nothing is certain yet.
        match tools.defender(path) {
            DefenderScan::Threat { name } => {
                analysis.known = Some(KnownMalware {
                    name: Some(name),
                    source: MalwareSource::Defender,
                });
            }
            DefenderScan::Clean => {}
            DefenderScan::Unknown { reason } => unknown = Some(reason),
        }
    }
    (analysis, unknown)
}

enum Job {
    Analyze(WinPath, Reading),
    /// The settings, and whether rules are still expected.
    Apply(Settings, bool),
}

/// Since when the thread has been working on the job it has, if it has one.
#[derive(Clone, Default)]
struct Since(Arc<Mutex<Option<Instant>>>);

impl Since {
    fn lock(&self) -> MutexGuard<'_, Option<Instant>> {
        // Nothing is left half done under this lock.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The way to the analysis thread, which ends once this is dropped and it is done. No job is
/// refused: the core asks for one file at a time, and for none while this thread is stuck.
pub(crate) struct Worker {
    jobs: Sender<Job>,
    since: Since,
    queue: Arc<Queue>,
    log: Arc<Log>,
}

impl Worker {
    /// `tools` makes them on the thread, at the start and again after a panic.
    pub fn start<T: Tools>(
        tools: impl FnMut() -> T + Send + 'static,
        retry: Duration,
        queue: Arc<Queue>,
        log: Arc<Log>,
    ) -> io::Result<Self> {
        let (jobs, incoming) = mpsc::channel();
        let since = Since::default();
        let (to_core, to_log) = (Arc::clone(&queue), Arc::clone(&log));
        let working = since.clone();
        // Never joined: an analysis under way must not hold up the stop.
        thread::Builder::new()
            .name("tripwarden-analysis".into())
            .spawn(move || work(tools, retry, &incoming, &working, &to_core, &to_log))?;
        Ok(Self {
            jobs,
            since,
            queue,
            log,
        })
    }

    /// Whether one job has taken longer than `limit` and is still going on.
    pub fn stuck(&self, limit: Duration) -> bool {
        self.since
            .lock()
            .is_some_and(|since| since.elapsed() >= limit)
    }

    /// The result comes back through the queue: one for every file that was looked at.
    pub fn analyze(&self, path: WinPath, reading: Reading) {
        self.give(Job::Analyze(path, reading));
    }

    /// Also after new rules: taken between two files, it never interrupts one.
    pub fn apply(&self, settings: Settings, rules_expected: bool) {
        self.give(Job::Apply(settings, rules_expected));
    }

    fn give(&self, job: Job) {
        // Only when the thread is gone. A file gets no result: it was not examined.
        if self.jobs.send(job).is_err() {
            self.log.line("the analysis thread is gone");
            self.queue.push_result(Message::Part(Part::Analyzer, true));
        }
    }
}

fn work<T: Tools>(
    mut make: impl FnMut() -> T,
    retry: Duration,
    jobs: &Receiver<Job>,
    since: &Since,
    queue: &Queue,
    log: &Log,
) {
    let mut tools: Option<T> = None;
    let mut settings = None;
    // What was last said of the analyzer program.
    let mut broken = false;
    // Files that were not compared with the rules because the program was left alone.
    let mut missed: VecDeque<(WinPath, Reading)> = VecDeque::new();
    loop {
        // The job before this one is done.
        *since.lock() = None;
        let paused = tools.as_ref().is_some_and(T::paused);
        // Either way the YARA rules are not working.
        let now = paused || tools.as_ref().is_some_and(T::broken);
        if now != broken {
            broken = now;
            queue.push_result(Message::AnalyzerProgram { broken });
        }
        let next = if broken {
            jobs.recv_timeout(retry)
        } else if missed.is_empty() {
            jobs.recv().map_err(|_| RecvTimeoutError::Disconnected)
        } else {
            // What the service asks for goes first.
            match jobs.try_recv() {
                Ok(job) => Ok(job),
                Err(TryRecvError::Disconnected) => return,
                Err(TryRecvError::Empty) => match missed.pop_front() {
                    Some((path, reading)) => Ok(Job::Analyze(path, reading)),
                    None => continue,
                },
            }
        };
        let job = match next {
            Ok(job) => job,
            Err(RecvTimeoutError::Disconnected) => return,
            // Without a file to analyze only this can tell that it works again.
            Err(RecvTimeoutError::Timeout) => {
                *since.lock() = Some(Instant::now());
                if let Some(working) = &mut tools
                    && working.broken()
                    && catch_unwind(AssertUnwindSafe(|| working.retry())).is_err()
                {
                    log.line("the analysis failed unexpectedly");
                    tools = None;
                }
                continue;
            }
        };
        *since.lock() = Some(Instant::now());
        // Goes back with the result; a job about no file has none.
        let mut reading = Reading::default();
        let path = match &job {
            Job::Analyze(path, asked) => {
                reading = *asked;
                Some(path.clone())
            }
            Job::Apply(new, expected) => {
                settings = Some((*new, *expected));
                None
            }
        };
        let done = catch_unwind(AssertUnwindSafe(|| {
            if tools.is_none() {
                let tools = tools.insert(make());
                // Made anew: told what it was told before.
                if let (Job::Analyze(..), Some((settings, expected))) = (&job, settings) {
                    tell(tools.apply(settings, expected), queue);
                }
            }
            let tools = tools.as_mut()?;
            match &job {
                Job::Analyze(path, _) => Some(inspect(tools, path)),
                Job::Apply(settings, expected) => {
                    tell(tools.apply(*settings, *expected), queue);
                    None
                }
            }
        }));
        let (analysis, unknown) = match done {
            Ok(Some(found)) => found,
            Ok(None) => continue,
            Err(_) => {
                log.line("the analysis failed unexpectedly");
                tools = None;
                let Some(path) = &path else { continue };
                (not_analyzed(path, "The analysis failed."), None)
            }
        };
        if let AnalysisOutcome::NotAnalyzed { reason } = &analysis.outcome {
            log.line(&format!("a file was not analyzed: {reason}"));
        }
        if let Some(reason) = unknown {
            log.line(&format!("Defender gave no answer about a file: {reason}"));
        }
        if matches!(analysis.outcome, AnalysisOutcome::NotAnalyzed { .. })
            && analysis.known.is_none()
            && tools.as_ref().is_some_and(T::paused)
            && !missed.iter().any(|(path, _)| *path == analysis.path)
        {
            if missed.len() >= MAX_MISSED {
                missed.pop_front();
            }
            missed.push_back((analysis.path.clone(), reading));
        }
        queue.push_result(Message::Analyzed(analysis, reading));
    }
}

fn tell(parts: Vec<(Part, bool)>, queue: &Queue) {
    for (part, failed) in parts {
        queue.push_result(Message::Part(part, failed));
    }
}

/// The tools of this PC.
pub(crate) struct WindowsTools {
    program: PathBuf,
    data: PathBuf,
    hashes: PathBuf,
    log: Arc<Log>,
    analyzer: Option<Analyzer>,
    index: Option<HashIndex>,
    /// The file opened for its digest, kept for the analyzer: opening it twice would let
    /// whoever holds it up do so twice.
    opened: Option<(WinPath, Result<File, String>)>,
    /// The compiled rules in use, when they are wanted and the program is there.
    rules: Option<PathBuf>,
}

impl WindowsTools {
    /// `program` is the analyzer program; the rules and the hash lists are in `data`.
    pub fn new(program: PathBuf, data: &Path, log: Arc<Log>) -> Self {
        Self {
            program,
            data: data.to_owned(),
            hashes: data.join("hashes"),
            log,
            analyzer: None,
            index: None,
            opened: None,
            rules: None,
        }
    }

    #[cfg(test)]
    pub fn rules(&self) -> Option<&Path> {
        self.rules.as_deref()
    }

    /// The compiled rules to use: those of the last update, or else those written by hand. The
    /// second value says that the former are damaged.
    fn find_rules(&self) -> (Option<PathBuf>, bool) {
        let by_hand = || Some(self.data.join("rules.bin")).filter(|path| path.is_file());
        match current_rules(&self.data.join("rules")) {
            Ok(Some(current)) => (Some(current.path), false),
            Ok(None) => (by_hand(), false),
            Err(error) => {
                self.log.line(&error.to_string());
                (by_hand(), true)
            }
        }
    }
}

impl Tools for WindowsTools {
    fn apply(&mut self, settings: Settings, expected: bool) -> Vec<(Part, bool)> {
        let program = self.program.is_file();
        let (found, damaged) = if settings.yara_rules {
            self.find_rules()
        } else {
            (None, false)
        };
        let missing = found.is_none() && !expected;
        let rules_failed = settings.yara_rules && (!program || damaged || missing);
        let rules = found.filter(|_| program);
        // Rules written since the installation are closed to the container of the analyzer.
        if let Some(rules) = &rules
            && let Err(error) = install::grant_rules(rules)
        {
            self.log
                .line(&format!("the analyzer cannot be given the rules: {error}"));
        }
        // Other rules are for another analyzer.
        if rules != self.rules {
            self.analyzer = None;
            self.rules = rules;
        }
        let mut lists_failed = false;
        if !settings.hash_lists {
            self.index = None;
        } else if self.index.is_none() {
            // No list is not a failure: there may never have been one.
            match open_latest(&self.hashes) {
                Ok(latest) => {
                    lists_failed = latest.index.is_none() && !latest.rejected.is_empty();
                    for (_, error) in &latest.rejected {
                        self.log
                            .line(&format!("a hash index cannot be used: {error}"));
                    }
                    self.index = latest.index;
                }
                Err(error) => {
                    lists_failed = true;
                    self.log
                        .line(&format!("the hash indexes cannot be read: {error}"));
                }
            }
        }
        vec![
            (Part::YaraRules, rules_failed),
            (Part::HashLists, lists_failed),
        ]
    }

    fn hash(&mut self, path: &WinPath) -> Option<Sha256> {
        let mut file = analyzer::open(path);
        let digest = file.as_ref().ok().and_then(digest);
        // The analyzer reads it from the start.
        if let Ok(open) = &mut file
            && let Err(error) = open.rewind()
        {
            file = Err(format!("The file cannot be read: {error}"));
        }
        self.opened = Some((path.clone(), file));
        digest
    }

    fn listed(&mut self, sha256: &Sha256) -> bool {
        let Some(index) = &self.index else {
            return false;
        };
        index.contains(sha256).unwrap_or_else(|error| {
            self.log
                .line(&format!("the hash index cannot be read: {error}"));
            false
        })
    }

    fn yara(&mut self, path: &WinPath) -> Option<FileAnalysis> {
        // Taken also when it is not wanted: nothing else has a use for it.
        let opened = self.opened.take().filter(|(of, _)| of == path);
        let rules = self.rules.as_ref()?;
        let analyzer = self
            .analyzer
            .get_or_insert_with(|| Analyzer::new(&self.program, rules));
        Some(match opened {
            Some((_, file)) => analyzer.analyze_opened(path, file),
            None => analyzer.analyze(path),
        })
    }

    fn defender(&mut self, path: &WinPath) -> DefenderScan {
        scan_file(path)
    }

    fn broken(&self) -> bool {
        self.analyzer.as_ref().is_some_and(Analyzer::broken)
    }

    fn paused(&self) -> bool {
        self.analyzer.as_ref().is_some_and(Analyzer::paused)
    }

    fn retry(&mut self) {
        // The program itself: a file that is surely there, and harmless.
        let program = WinPath::new(self.program.to_string_lossy());
        if let Some(analyzer) = &mut self.analyzer {
            analyzer.analyze(&program);
        }
    }
}

fn digest(file: &File) -> Option<Sha256> {
    let mut content = file.take(MAX_HASHED_BYTES + 1);
    let mut hasher = Hasher::new();
    let mut buffer = vec![0; 64 << 10];
    let mut length = 0;
    loop {
        match content.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                hasher.update(&buffer[..read]);
                length += read as u64;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    (length <= MAX_HASHED_BYTES).then(|| Sha256(hasher.finalize().into()))
}
