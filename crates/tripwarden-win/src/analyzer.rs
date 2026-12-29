//! Analyzes files with `tripwarden-scan`, run in the sandbox.
//!
//! The service opens the file and sends only its content. The program is not trusted: whatever it
//! does, the answer is either a complete, consistent result for that content, or "not analyzed".

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use sha2::{Digest, Sha256 as Hasher};
use tripwarden_core::event::WinPath;
use tripwarden_core::file::{AnalysisOutcome, FileAnalysis, Sha256};
use tripwarden_core::finding::Weight;

use crate::facts_worker::FileStamp;
use crate::file_facts::{file_stamp, stamp_of};
use crate::sandbox::{self, Sandboxed};
use crate::winpath::{OpenError, open_local_file};

/// Larger files are not analyzed; the program has the same limit.
const MAX_FILE_BYTES: u64 = 64 << 20;
/// Longest answer accepted, with its newline.
const MAX_ANSWER_BYTES: usize = 1 << 20;
/// Longest time for one file, from the start of the program to its answer.
const FILE_LIMIT: Duration = Duration::from_secs(15);
/// A program idle for longer is replaced: it ends by itself after 30 s without work, and could do
/// so while a request is on its way.
const REUSE_LIMIT: Duration = Duration::from_secs(20);
/// Failures in a row after which the next attempt waits.
const FAILURES_BEFORE_WAITING: u32 = 3;
const FIRST_WAIT: Duration = Duration::from_secs(30);
const LONGEST_WAIT: Duration = Duration::from_secs(10 * 60);
/// Most files remembered as failed; beyond it the memory starts over.
const MAX_FAILED_FILES: usize = 1024;

/// Exit codes of a program that never got to the file: it could not load its rules
/// (`tripwarden-scan` ends with 1), or Windows could not load the program.
const NOT_THE_FILE: [u32; 6] = [
    1,
    0xC000_0022,
    0xC000_007B,
    0xC000_0135,
    0xC000_0139,
    0xC000_0142,
];

/// Analyzes one file at a time. Meant for one worker thread: [`Analyzer::analyze`] blocks.
pub struct Analyzer {
    program: PathBuf,
    rules: PathBuf,
    /// The running program and when it last answered.
    child: Option<(Sandboxed, Instant)>,
    last_id: u64,
    /// The rules file as it was at the last request.
    rules_stamp: Option<FileStamp>,
    /// Files whose analysis failed, as they were then.
    failed: HashMap<String, FileStamp>,
    failures: u32,
    /// Failures in a row that say nothing about a file: the program did not start, or could
    /// not work.
    program_failures: u32,
    wait_until: Option<Instant>,
    peak_memory: Option<usize>,
}

/// Opens a file to analyze it, or says why it cannot be.
pub fn open(path: &WinPath) -> Result<File, String> {
    open_local_file(path).map_err(|error| match error {
        OpenError::NotAccepted(reason) => reason.to_owned(),
        OpenError::System(error) => format!("The file cannot be opened: {error}"),
    })
}

/// Why an exchange with the program gave no answer.
enum Fault {
    /// The file is not what it was when it was opened.
    Changed,
    /// The program ended or closed its output, within the time limit, before a byte of an answer.
    Silent,
    Program(&'static str),
}

impl Analyzer {
    /// `program` is `tripwarden-scan` and `rules` a compiled rules file, both with their full
    /// path. The container must be able to read the rules: see [`crate::sandbox`].
    pub fn new(program: impl Into<PathBuf>, rules: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            rules: rules.into(),
            child: None,
            last_id: 0,
            rules_stamp: None,
            failed: HashMap::new(),
            failures: 0,
            program_failures: 0,
            wait_until: None,
            peak_memory: None,
        }
    }

    /// The most memory the program that served the last request has held, in bytes.
    pub fn peak_memory(&self) -> Option<usize> {
        self.peak_memory
    }

    /// Whether the program has failed by itself several times in a row: it cannot start, or
    /// cannot load its rules. A file that alone makes it fail does not count.
    /// Whether the program is being left alone after several failures: meanwhile no file is
    /// compared with the rules.
    pub fn paused(&self) -> bool {
        self.wait_until.is_some_and(|until| Instant::now() < until)
    }

    pub fn broken(&self) -> bool {
        self.program_failures >= FAILURES_BEFORE_WAITING
    }

    /// Compares the file at `path` with the rules. Never executes or interprets it here.
    pub fn analyze(&mut self, path: &WinPath) -> FileAnalysis {
        self.analyze_opened(path, open(path))
    }

    /// [`analyze`] of a file already opened by [`open`], so that whoever also wants it for
    /// something else is held up by another program only once.
    ///
    /// [`analyze`]: Analyzer::analyze
    pub fn analyze_opened(&mut self, path: &WinPath, file: Result<File, String>) -> FileAnalysis {
        let (sha256, outcome) = self
            .run(path, file)
            .unwrap_or_else(|reason| (None, AnalysisOutcome::NotAnalyzed { reason }));
        FileAnalysis {
            path: path.clone(),
            sha256,
            outcome,
            known: None,
        }
    }

    fn run(
        &mut self,
        path: &WinPath,
        file: Result<File, String>,
    ) -> Result<(Option<Sha256>, AnalysisOutcome), String> {
        let deadline = Instant::now() + FILE_LIMIT;
        let Some(rules) = file_stamp(&self.rules) else {
            return Err("The rules file is missing.".into());
        };
        // New rules are loaded by a new program, and nothing learnt with the old ones counts.
        if self.rules_stamp != Some(rules) {
            self.rules_stamp = Some(rules);
            self.child = None;
            self.failed.clear();
            self.failures = 0;
            self.program_failures = 0;
            self.wait_until = None;
        }

        let file = file?;
        let Some(stamp) = stamp_of(&file) else {
            return Err("The file cannot be read.".into());
        };
        if stamp.size > MAX_FILE_BYTES {
            return Err("The file is larger than 64 MB.".into());
        }
        if self.failed.get(&path.text) == Some(&stamp) {
            return Err(
                "The analysis of this file failed before, and the file has not changed.".into(),
            );
        }
        if self.paused() {
            return Err(
                "The analysis program failed several times; it is tried again later.".into(),
            );
        }

        let kept = self.child.take().and_then(|(child, used)| {
            (used.elapsed() < REUSE_LIMIT && child.wait(Duration::ZERO).is_none()).then_some(child)
        });
        let reused = kept.is_some();
        let mut child = match kept {
            Some(child) => child,
            None => self.start()?,
        };

        let (mut id, mut answer) = self.ask(&child, path, &file, stamp.size, deadline);
        // A kept program may have been ending as the file was sent: that says nothing of the
        // file, which a new one gets in the time that is left.
        if reused && matches!(answer, Err(Fault::Silent)) && Instant::now() < deadline {
            (&file)
                .seek(SeekFrom::Start(0))
                .map_err(|_| "The file cannot be read.")?;
            child = self.start()?;
            (id, answer) = self.ask(&child, path, &file, stamp.size, deadline);
        }
        let answer = answer.and_then(|(line, sha256)| {
            if stamp_of(&file) != Some(stamp) {
                return Err(Fault::Changed);
            }
            let outcome = check(&line, id, sha256)
                .ok_or(Fault::Program("The analysis program gave a wrong answer."))?;
            Ok((sha256, outcome))
        });

        match answer {
            Ok((sha256, outcome)) => {
                self.failures = 0;
                self.program_failures = 0;
                self.wait_until = None;
                if matches!(outcome, AnalysisOutcome::Completed { .. }) {
                    self.child = Some((child, Instant::now()));
                } else {
                    // The program gave this file up, and may be ending because of it.
                    self.remember(path, stamp);
                }
                Ok((Some(sha256), outcome))
            }
            Err(Fault::Changed) => Err("The file changed while it was read.".into()),
            Err(fault) => {
                let reason = match fault {
                    Fault::Program(reason) => reason,
                    _ => "The analysis program stopped without an answer.",
                };
                let code = child.wait(Duration::from_secs(1));
                if code.is_some_and(|code| NOT_THE_FILE.contains(&code)) {
                    self.program_failures = self.program_failures.saturating_add(1);
                    self.count_failure();
                    return Err("The analysis program could not work: \
                                its rules or the program itself cannot be loaded."
                        .into());
                }
                // It got to the file, so it starts and has its rules.
                self.program_failures = 0;
                self.count_failure();
                self.remember(path, stamp);
                Err(reason.into())
            }
        }
    }

    fn start(&mut self) -> Result<Sandboxed, String> {
        let args = [OsStr::new("--rules"), self.rules.as_os_str()];
        sandbox::start(&self.program, &args).map_err(|error| {
            self.program_failures = self.program_failures.saturating_add(1);
            self.count_failure();
            format!("The analysis program could not be started: {error}")
        })
    }

    /// Sends one file to `child`: the number of the request and what came back.
    fn ask(
        &mut self,
        child: &Sandboxed,
        path: &WinPath,
        file: &File,
        size: u64,
        deadline: Instant,
    ) -> (u64, Result<(Vec<u8>, Sha256), Fault>) {
        self.last_id += 1;
        let id = self.last_id;
        let header = serde_json::json!({"id": id, "path": path.text, "size": size});
        let header = format!("{header}\n");
        let answer = exchange(child, header.as_bytes(), file, size, deadline);
        self.peak_memory = child.peak_memory();
        (id, answer)
    }

    fn remember(&mut self, path: &WinPath, stamp: FileStamp) {
        if self.failed.len() >= MAX_FAILED_FILES {
            self.failed.clear();
        }
        self.failed.insert(path.text.clone(), stamp);
    }

    fn count_failure(&mut self) {
        self.failures = self.failures.saturating_add(1);
        let wait = pause(self.failures, self.program_failures);
        self.wait_until = wait.map(|wait| Instant::now() + wait);
    }
}

/// How long to leave the program alone: longer each time only while it fails by itself. Files
/// that make it fail must not keep every other file from being compared.
fn pause(failures: u32, program_failures: u32) -> Option<Duration> {
    let wait = wait_after(failures)?;
    Some(if program_failures > 0 {
        wait
    } else {
        wait.min(FIRST_WAIT)
    })
}

/// How long to leave the program alone after this many failures in a row.
fn wait_after(failures: u32) -> Option<Duration> {
    let doublings = failures.checked_sub(FAILURES_BEFORE_WAITING)?.min(16);
    Some((FIRST_WAIT * (1 << doublings)).min(LONGEST_WAIT))
}

/// Sends one request and reads its answer line, killing the program at `deadline`. Writing and
/// reading each have a thread, so that neither waits for the other. Returns the line and the
/// SHA-256 of the content sent.
fn exchange(
    child: &Sandboxed,
    header: &[u8],
    file: &File,
    size: u64,
    deadline: Instant,
) -> Result<(Vec<u8>, Sha256), Fault> {
    let (Some(input), Some(output)) = (child.stdin.as_ref(), child.stdout.as_ref()) else {
        return Err(Fault::Program("The analysis program has no pipes."));
    };
    let late = AtomicBool::new(false);
    let (done, finished) = mpsc::channel();
    let (sent, received) = thread::scope(|scope| {
        let done_writing = done.clone();
        let writer = scope.spawn(move || {
            let sent = send(input, header, file, size);
            if matches!(sent, Err(Fault::Changed)) {
                // It waits for bytes that will not come.
                child.kill();
            }
            // Nobody listens after the time limit.
            let _ = done_writing.send(());
            sent
        });
        let reader = scope.spawn(move || {
            let received = receive(output);
            if received.is_err() {
                // A program that is ending gets the time to say with which code.
                child.wait(Duration::from_millis(500));
                child.kill();
            }
            let _ = done.send(());
            received
        });
        for _ in 0..2 {
            let left = deadline.saturating_duration_since(Instant::now());
            if finished.recv_timeout(left).is_err() {
                late.store(true, Ordering::SeqCst);
                // Breaks both pipes, so that both threads end.
                child.kill();
                break;
            }
        }
        (writer.join(), reader.join())
    });
    if late.load(Ordering::SeqCst) {
        return Err(Fault::Program("The analysis took too long."));
    }
    const BROKEN: Fault = Fault::Program("The exchange with the analysis program failed.");
    let sent = sent.map_err(|_| BROKEN)?;
    if matches!(sent, Err(Fault::Changed)) {
        return Err(Fault::Changed);
    }
    let line = received.map_err(|_| BROKEN)??;
    Ok((line, sent?))
}

/// Writes the request line and `size` bytes of the file.
fn send(mut to: &File, header: &[u8], mut file: &File, size: u64) -> Result<Sha256, Fault> {
    const STOPPED: Fault = Fault::Program("The analysis program stopped while it was being sent.");
    to.write_all(header).map_err(|_| STOPPED)?;
    let mut hasher = Hasher::new();
    let mut buffer = vec![0; 64 << 10];
    let mut left = size;
    while left > 0 {
        let wanted = buffer
            .len()
            .min(usize::try_from(left).unwrap_or(usize::MAX));
        let read = match file.read(&mut buffer[..wanted]) {
            Ok(0) => return Err(Fault::Changed),
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Fault::Changed),
        };
        hasher.update(&buffer[..read]);
        to.write_all(&buffer[..read]).map_err(|_| STOPPED)?;
        left -= read as u64;
    }
    // More than the size means that the file has grown.
    if !matches!(file.read(&mut buffer[..1]), Ok(0)) {
        return Err(Fault::Changed);
    }
    Ok(Sha256(hasher.finalize().into()))
}

/// Reads one line, of at most [`MAX_ANSWER_BYTES`] and with nothing after it.
fn receive(mut from: &File) -> Result<Vec<u8>, Fault> {
    let mut line = Vec::new();
    let mut buffer = vec![0; 64 << 10];
    loop {
        let read = match from.read(&mut buffer) {
            Ok(0) | Err(_) if line.is_empty() => return Err(Fault::Silent),
            Ok(0) | Err(_) => {
                return Err(Fault::Program(
                    "The analysis program stopped without an answer.",
                ));
            }
            Ok(read) => read,
        };
        let new = &buffer[..read];
        let end = new.iter().position(|byte| *byte == b'\n');
        line.extend_from_slice(&new[..end.unwrap_or(read)]);
        if line.len() >= MAX_ANSWER_BYTES || end.is_some_and(|end| end + 1 != read) {
            return Err(Fault::Program("The analysis program gave a wrong answer."));
        }
        if end.is_some() {
            return Ok(line);
        }
    }
}

#[derive(Deserialize)]
struct Answer {
    id: u64,
    analysis: FileAnalysis,
}

/// The outcome in the answer `line`, if it is an answer to request `id` about the content with
/// digest `sha256` that the program could have given.
fn check(line: &[u8], id: u64, sha256: Sha256) -> Option<AnalysisOutcome> {
    const MAX_MATCHES: usize = 100;
    const MAX_NAME: usize = 256;
    let answer: Answer = serde_json::from_slice(line).ok()?;
    let analysis = answer.analysis;
    if answer.id != id || analysis.known.is_some() {
        return None;
    }
    let plain = |text: &str| text.len() <= MAX_NAME && !text.contains(char::is_control);
    match analysis.outcome {
        AnalysisOutcome::Completed { yara } => {
            let sound = analysis.sha256 == Some(sha256)
                && yara.len() <= MAX_MATCHES
                && yara.iter().all(|found| {
                    // A rule match alone is never a strong clue.
                    found.weight != Weight::Strong
                        && plain(&found.rule)
                        && found.author.as_deref().is_none_or(plain)
                });
            sound.then_some(AnalysisOutcome::Completed { yara })
        }
        AnalysisOutcome::NotAnalyzed { reason } => {
            let sound = analysis.sha256.is_none_or(|other| other == sha256) && plain(&reason);
            sound.then_some(AnalysisOutcome::NotAnalyzed { reason })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_that_fail_do_not_keep_the_others_waiting_for_long() {
        let seconds = |failures, of_program| pause(failures, of_program).map(|wait| wait.as_secs());
        assert_eq!(seconds(2, 0), None);
        assert_eq!(seconds(3, 0), Some(30));
        assert_eq!(seconds(8, 0), Some(30));
        assert_eq!(seconds(8, 1), Some(600));
    }

    #[test]
    fn the_wait_doubles_up_to_ten_minutes() {
        let seconds = |failures| wait_after(failures).map(|wait| wait.as_secs());
        assert_eq!(seconds(0), None);
        assert_eq!(seconds(2), None);
        assert_eq!(seconds(3), Some(30));
        assert_eq!(seconds(4), Some(60));
        assert_eq!(seconds(7), Some(480));
        assert_eq!(seconds(8), Some(600));
        assert_eq!(seconds(u32::MAX), Some(600));
    }
}
