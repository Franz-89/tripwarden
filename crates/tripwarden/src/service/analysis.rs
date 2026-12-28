//! Looks at one file at a time, on the only thread of the service that starts programs: the
//! hash list, then the YARA rules in the analyzer program, then Defender.

use std::fs::File;
use std::io::{self, Read};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread;

use sha2::{Digest, Sha256 as Hasher};
use tripwarden_core::{
    AnalysisOutcome, FileAnalysis, KnownMalware, MalwareSource, Sha256, WinPath,
};
use tripwarden_intel::{HashIndex, open_latest};
use tripwarden_protocol::{Part, Settings};
use tripwarden_win::analyzer::Analyzer;
use tripwarden_win::defender_scan::{DefenderScan, scan_file};

use super::log::Log;
use super::queue::{Message, Queue};

/// Jobs that may wait for the thread; the core asks for one file at a time.
const JOBS_WAITING: usize = 8;
/// Larger files are not read to take their digest.
const MAX_HASHED_BYTES: u64 = 256 << 20;

/// What the analysis of one file uses.
pub(crate) trait Tools: 'static {
    /// Follows the settings; returns the parts that now work, or do not.
    fn apply(&mut self, settings: Settings) -> Vec<(Part, bool)>;
    /// The digest of the content; `None` when it cannot be read.
    fn hash(&mut self, path: &WinPath) -> Option<Sha256>;
    /// Whether the digest is in the list of known malware, if there is one.
    fn listed(&mut self, sha256: &Sha256) -> bool;
    /// The result of the analyzer program, if it is there and wanted.
    fn yara(&mut self, path: &WinPath) -> Option<FileAnalysis>;
    fn defender(&mut self, path: &WinPath) -> DefenderScan;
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
    Analyze(WinPath),
    Apply(Settings),
}

/// The way to the analysis thread, which ends once this is dropped and it is done.
pub(crate) struct Worker {
    jobs: SyncSender<Job>,
    queue: Arc<Queue>,
    log: Arc<Log>,
}

impl Worker {
    /// `tools` makes them on the thread, at the start and again after a panic.
    pub fn start<T: Tools>(
        tools: impl FnMut() -> T + Send + 'static,
        queue: Arc<Queue>,
        log: Arc<Log>,
    ) -> io::Result<Self> {
        let (jobs, incoming) = mpsc::sync_channel(JOBS_WAITING);
        let (to_core, to_log) = (Arc::clone(&queue), Arc::clone(&log));
        // Never joined: an analysis under way must not hold up the stop.
        thread::Builder::new()
            .name("tripwarden-analysis".into())
            .spawn(move || work(tools, &incoming, &to_core, &to_log))?;
        Ok(Self { jobs, queue, log })
    }

    /// The result comes back through the queue: one for every call.
    pub fn analyze(&self, path: WinPath) {
        if self.jobs.try_send(Job::Analyze(path.clone())).is_err() {
            let analysis = not_analyzed(&path, "The analysis is not available.");
            self.queue.push_result(Message::Analyzed(analysis));
        }
    }

    pub fn apply(&self, settings: Settings) {
        if self.jobs.try_send(Job::Apply(settings)).is_err() {
            self.log
                .line("the settings could not be given to the analysis");
        }
    }
}

fn work<T: Tools>(mut make: impl FnMut() -> T, jobs: &Receiver<Job>, queue: &Queue, log: &Log) {
    let mut tools: Option<T> = None;
    let mut settings = None;
    for job in jobs {
        let path = match &job {
            Job::Analyze(path) => Some(path.clone()),
            Job::Apply(new) => {
                settings = Some(*new);
                None
            }
        };
        let done = catch_unwind(AssertUnwindSafe(|| {
            if tools.is_none() {
                let tools = tools.insert(make());
                // Made anew: told what it was told before.
                if let (Job::Analyze(_), Some(settings)) = (&job, settings) {
                    tell(tools.apply(settings), queue);
                }
            }
            let tools = tools.as_mut()?;
            match &job {
                Job::Analyze(path) => Some(inspect(tools, path)),
                Job::Apply(settings) => {
                    tell(tools.apply(*settings), queue);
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
        queue.push_result(Message::Analyzed(analysis));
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
    rules: PathBuf,
    hashes: PathBuf,
    log: Arc<Log>,
    analyzer: Option<Analyzer>,
    index: Option<HashIndex>,
    /// The YARA rules are wanted and their two files are there.
    yara: bool,
}

impl WindowsTools {
    /// `program` is the analyzer program; the rules and the hash lists are in `data`.
    pub fn new(program: PathBuf, data: &Path, log: Arc<Log>) -> Self {
        Self {
            program,
            rules: data.join("rules.bin"),
            hashes: data.join("hashes"),
            log,
            analyzer: None,
            index: None,
            yara: false,
        }
    }
}

impl Tools for WindowsTools {
    fn apply(&mut self, settings: Settings) -> Vec<(Part, bool)> {
        let there = self.program.is_file() && self.rules.is_file();
        self.yara = settings.yara_rules && there;
        if !self.yara {
            self.analyzer = None;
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
            (Part::YaraRules, settings.yara_rules && !there),
            (Part::HashLists, lists_failed),
        ]
    }

    fn hash(&mut self, path: &WinPath) -> Option<Sha256> {
        let file = tripwarden_win::open_local_file(path)?;
        digest(&file)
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
        if !self.yara {
            return None;
        }
        let analyzer = self
            .analyzer
            .get_or_insert_with(|| Analyzer::new(&self.program, &self.rules));
        Some(analyzer.analyze(path))
    }

    fn defender(&mut self, path: &WinPath) -> DefenderScan {
        scan_file(path)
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
