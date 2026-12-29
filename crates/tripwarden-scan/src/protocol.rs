//! The request and response protocol of the analysis program.
//!
//! A request is one JSON line, `{"id":1,"path":"...","size":123}`, followed by `size` bytes of
//! content. Each request gets one JSON line in answer, `{"id":1,"analysis":{...}}` or
//! `{"id":1,"error":"..."}`.

use std::io::{self, BufRead, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tripwarden_core::event::WinPath;
use tripwarden_core::file::{AnalysisOutcome, FileAnalysis};

use crate::analysis::{MAX_FILE_BYTES, MAX_SCAN_TIME, too_large};

/// Longest request line accepted, without its ending, `\n` or `\r\n`.
const MAX_LINE_BYTES: u64 = 1 << 20;

/// Limits applied while serving requests.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Larger contents are read, dropped and answered as not analyzed. Values above
    /// [`MAX_FILE_BYTES`] count as [`MAX_FILE_BYTES`].
    pub max_file_bytes: u64,
    /// Longest wait for the next complete request.
    pub idle: Duration,
    /// Longest wait for an analysis, after which serving ends.
    pub analysis: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_file_bytes: MAX_FILE_BYTES,
            idle: Duration::from_secs(30),
            // Leaves the rules engine the time to stop by itself at its own limit.
            analysis: MAX_SCAN_TIME + Duration::from_secs(5),
        }
    }
}

/// Why [`serve`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The input ended between two requests.
    InputClosed,
    /// No request began within the idle time.
    Idle,
    /// A request began and was not completed within the idle time.
    Stalled,
    /// The input cannot be interpreted, so the start of the next request is unknown.
    BadRequest(&'static str),
    /// The input ended before the whole content of a request.
    Truncated,
    /// An analysis did not give a result; its thread may still be running.
    AnalysisFailed,
    /// The output cannot be written.
    OutputClosed,
}

enum Incoming {
    Request {
        id: u64,
        path: String,
        /// `None` when the content is over the size limit and was dropped.
        content: Option<Vec<u8>>,
    },
    Truncated {
        id: u64,
    },
    Bad(&'static str),
    End,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    id: u64,
    path: String,
    size: u64,
}

#[derive(Serialize)]
struct Answer<'a> {
    id: u64,
    #[serde(flatten)]
    body: Body<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Body<'a> {
    Analysis(&'a FileAnalysis),
    Error(&'a str),
}

/// Answers the requests read from `input` until it ends or serving cannot go on.
///
/// Only one content is held in memory: the next request is read after the previous one has been
/// answered. The threads reading `input` and running `analyzer` can outlive the call, so the
/// caller is expected to end the process afterwards.
pub fn serve<I, O, A>(input: I, output: &mut O, analyzer: A, limits: Limits) -> End
where
    I: BufRead + Send + 'static,
    O: Write,
    A: Fn(WinPath, &[u8]) -> FileAnalysis + Send + Sync + 'static,
{
    const UNREADABLE: End = End::BadRequest("the input could not be read");
    let analyzer = Arc::new(analyzer);
    // Set by the reader as soon as the first byte of a request arrives.
    let started = Arc::new(AtomicBool::new(false));
    let (want, wanted) = mpsc::sync_channel(1);
    let (sender, incoming) = mpsc::sync_channel(1);
    let reader_started = Arc::clone(&started);
    // A caller can lower the limit, not raise it: the whole content is held in memory.
    let max_file_bytes = limits.max_file_bytes.min(MAX_FILE_BYTES);
    let reader = thread::Builder::new().spawn(move || {
        read_requests(input, &wanted, &sender, &reader_started, max_file_bytes);
    });
    if reader.is_err() {
        return UNREADABLE;
    }

    loop {
        started.store(false, Ordering::SeqCst);
        // A failure to send shows up as a disconnection below.
        let _ = want.send(());
        let request = match incoming.recv_timeout(limits.idle) {
            Ok(request) => request,
            Err(RecvTimeoutError::Timeout) if started.load(Ordering::SeqCst) => {
                return End::Stalled;
            }
            Err(RecvTimeoutError::Timeout) => return End::Idle,
            Err(RecvTimeoutError::Disconnected) => return UNREADABLE,
        };
        let (id, path, content) = match request {
            Incoming::Request { id, path, content } => (id, WinPath::new(path), content),
            Incoming::Truncated { id } => {
                let body = Body::Error("the content is shorter than the declared size");
                return match answer(output, id, body) {
                    Ok(()) => End::Truncated,
                    Err(_) => End::OutputClosed,
                };
            }
            Incoming::Bad(reason) => return End::BadRequest(reason),
            Incoming::End => return End::InputClosed,
        };
        let (analysis, failed) = match content {
            None => (too_large(path), false),
            Some(content) => run(&analyzer, path, content, limits.analysis),
        };
        if answer(output, id, Body::Analysis(&analysis)).is_err() {
            return End::OutputClosed;
        }
        if failed {
            return End::AnalysisFailed;
        }
    }
}

/// Runs one analysis on its own thread. The flag is `true` when it gave no result.
fn run<A>(
    analyzer: &Arc<A>,
    path: WinPath,
    content: Vec<u8>,
    max_time: Duration,
) -> (FileAnalysis, bool)
where
    A: Fn(WinPath, &[u8]) -> FileAnalysis + Send + Sync + 'static,
{
    let (sender, result) = mpsc::sync_channel(1);
    let analyzer = Arc::clone(analyzer);
    let label = path.clone();
    // If the thread cannot start, `sender` is dropped and the channel reports it.
    let _ = thread::Builder::new().spawn(move || {
        // Nobody listens after the time limit.
        let _ = sender.send(analyzer(label, &content));
    });
    let reason = match result.recv_timeout(max_time) {
        Ok(analysis) => return (analysis, false),
        Err(RecvTimeoutError::Timeout) => "The analysis took too long.",
        Err(RecvTimeoutError::Disconnected) => "The analysis stopped unexpectedly.",
    };
    let analysis = FileAnalysis {
        path,
        sha256: None,
        outcome: AnalysisOutcome::NotAnalyzed {
            reason: reason.into(),
        },
        known: None,
    };
    (analysis, true)
}

fn answer(output: &mut impl Write, id: u64, body: Body<'_>) -> io::Result<()> {
    let mut line = serde_json::to_vec(&Answer { id, body }).map_err(io::Error::other)?;
    line.push(b'\n');
    output.write_all(&line)?;
    output.flush()
}

/// Reads one request each time `wanted` asks for it.
fn read_requests(
    mut input: impl BufRead,
    wanted: &Receiver<()>,
    sender: &SyncSender<Incoming>,
    started: &AtomicBool,
    max_file_bytes: u64,
) {
    while wanted.recv().is_ok() {
        let incoming = read_request(&mut input, started, max_file_bytes);
        let more = matches!(incoming, Incoming::Request { .. });
        if sender.send(incoming).is_err() || !more {
            return;
        }
    }
}

fn read_request(input: &mut impl BufRead, started: &AtomicBool, max_file_bytes: u64) -> Incoming {
    const UNREADABLE: Incoming = Incoming::Bad("the input could not be read");
    loop {
        match input.fill_buf() {
            Ok([]) => return Incoming::End,
            Ok(_) => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return UNREADABLE,
        }
    }
    started.store(true, Ordering::SeqCst);

    let mut line = Vec::new();
    // Room for the longest line and its two-byte ending.
    let mut limited = input.by_ref().take(MAX_LINE_BYTES + 2);
    if limited.read_until(b'\n', &mut line).is_err() {
        return UNREADABLE;
    }
    let ended = line.pop_if(|byte| *byte == b'\n').is_some();
    if ended {
        line.pop_if(|byte| *byte == b'\r');
    }
    if line.len() as u64 > MAX_LINE_BYTES {
        return Incoming::Bad("the request line is too long");
    }
    if !ended {
        return Incoming::Bad("the request line has no end");
    }
    // The JSON reader would also accept the fields as an array.
    let request = match serde_json::from_slice::<Request>(&line) {
        Ok(request) if line.trim_ascii_start().starts_with(b"{") => request,
        _ => return Incoming::Bad("the request line is not valid"),
    };
    drop(line);

    let Request { id, path, size } = request;
    let mut body = input.by_ref().take(size);
    let (read, content) = if size > max_file_bytes {
        (io::copy(&mut body, &mut io::sink()), None)
    } else {
        // The size is within the limit: reserving it at once avoids copies while growing.
        let mut content = Vec::with_capacity(size as usize);
        let read = body.read_to_end(&mut content).map(|read| read as u64);
        (read, Some(content))
    };
    match read {
        Ok(read) if read == size => Incoming::Request { id, path, content },
        _ => Incoming::Truncated { id },
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufReader, Cursor};
    use std::sync::mpsc::Sender;
    use std::time::Instant;

    use serde_json::Value;

    use super::*;

    const SHORT: Duration = Duration::from_millis(200);

    /// An input that stays open until the sender is dropped.
    struct Open(Receiver<Vec<u8>>, Cursor<Vec<u8>>);

    impl Read for Open {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            loop {
                let read = self.1.read(buf)?;
                if read > 0 || buf.is_empty() {
                    return Ok(read);
                }
                let Ok(next) = self.0.recv() else {
                    return Ok(0);
                };
                self.1 = Cursor::new(next);
            }
        }
    }

    fn open(bytes: &[u8]) -> (Sender<Vec<u8>>, BufReader<Open>) {
        let (sender, receiver) = mpsc::channel();
        sender.send(bytes.to_vec()).unwrap();
        let input = BufReader::new(Open(receiver, Cursor::new(Vec::new())));
        (sender, input)
    }

    fn done(path: WinPath, _: &[u8]) -> FileAnalysis {
        FileAnalysis {
            path,
            sha256: None,
            outcome: AnalysisOutcome::Completed { yara: Vec::new() },
            known: None,
        }
    }

    fn limits() -> Limits {
        Limits {
            idle: SHORT,
            analysis: Duration::from_secs(5),
            ..Limits::default()
        }
    }

    /// For the tests that end by themselves: a busy PC must not look like a request that stopped.
    fn patient() -> Limits {
        Limits {
            idle: Duration::from_secs(30),
            ..limits()
        }
    }

    fn lines(output: &[u8]) -> Vec<Value> {
        output
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect()
    }

    fn request(id: u64, content: &str) -> Vec<u8> {
        let size = content.len();
        format!("{{\"id\":{id},\"path\":\"a\",\"size\":{size}}}\n{content}").into_bytes()
    }

    #[test]
    fn silence_ends_as_idle() {
        let (_sender, input) = open(b"");
        let mut output = Vec::new();
        let begun = Instant::now();
        assert_eq!(serve(input, &mut output, done, limits()), End::Idle);
        assert!(begun.elapsed() >= SHORT);
        assert!(output.is_empty());
    }

    #[test]
    fn unfinished_line_or_content_ends_as_stalled() {
        let cut_line: &[u8] = b"{\"id\":1,";
        let cut_content: &[u8] = b"{\"id\":1,\"path\":\"a\",\"size\":9}\nabc";
        for bytes in [cut_line, cut_content] {
            let (_sender, input) = open(bytes);
            let mut output = Vec::new();
            assert_eq!(serve(input, &mut output, done, limits()), End::Stalled);
            assert!(output.is_empty());
        }
    }

    #[test]
    fn time_spent_analyzing_is_not_idle_time() {
        let (sender, input) = open(&request(1, "x"));
        sender.send(request(2, "y")).unwrap();
        let mut output = Vec::new();
        let slow = |path, content: &[u8]| {
            thread::sleep(SHORT * 2);
            done(path, content)
        };
        assert_eq!(serve(input, &mut output, slow, limits()), End::Idle);
        assert_eq!(lines(&output).len(), 2);
    }

    #[test]
    fn analysis_without_a_result_is_answered_and_ends_serving() {
        type Analyzer = fn(WinPath, &[u8]) -> FileAnalysis;
        let slow: Analyzer = |path, content| {
            thread::sleep(Duration::from_secs(2));
            done(path, content)
        };
        let broken: Analyzer = |_, _| std::panic::resume_unwind(Box::new(()));
        for (analyzer, reason) in [
            (slow, "The analysis took too long."),
            (broken, "The analysis stopped unexpectedly."),
        ] {
            let mut bytes = request(7, "x");
            bytes.extend(request(8, "y"));
            let limits = Limits {
                analysis: SHORT,
                ..patient()
            };
            let mut output = Vec::new();
            let end = serve(Cursor::new(bytes), &mut output, analyzer, limits);
            assert_eq!(end, End::AnalysisFailed);
            let answers = lines(&output);
            assert_eq!(answers.len(), 1);
            assert_eq!(answers[0]["id"], 7);
            assert_eq!(answers[0]["analysis"]["outcome"]["status"], "not_analyzed");
            assert_eq!(answers[0]["analysis"]["outcome"]["reason"], reason);
        }
    }

    #[test]
    fn line_limit_does_not_count_the_line_ending() {
        for ending in ["\n", "\r\n"] {
            for over in [0, 1] {
                let (head, tail) = (r#"{"id":1,"path":""#, r#"","size":0}"#);
                let length = MAX_LINE_BYTES as usize + over - head.len() - tail.len();
                let bytes = format!("{head}{}{tail}{ending}", "a".repeat(length));
                let mut output = Vec::new();
                let end = serve(Cursor::new(bytes), &mut output, done, limits());
                let expected = if over == 0 {
                    End::InputClosed
                } else {
                    End::BadRequest("the request line is too long")
                };
                assert_eq!(end, expected, "{ending:?}, {over} over");
                assert_eq!(lines(&output).len(), 1 - over);
            }
        }
    }

    #[test]
    fn contents_over_the_limit_are_dropped() {
        let mut bytes = request(1, "12345");
        bytes.extend(request(2, "1234"));
        let limits = Limits {
            max_file_bytes: 4,
            ..limits()
        };
        let mut output = Vec::new();
        let end = serve(Cursor::new(bytes), &mut output, done, limits);
        assert_eq!(end, End::InputClosed);
        let answers = lines(&output);
        assert_eq!(answers[0]["analysis"]["outcome"]["status"], "not_analyzed");
        assert_eq!(answers[1]["analysis"]["outcome"]["status"], "completed");
    }

    #[test]
    fn higher_limits_do_not_raise_the_largest_content() {
        let size = MAX_FILE_BYTES + 1;
        let header = format!("{{\"id\":1,\"path\":\"a\",\"size\":{size}}}\n");
        let input = Cursor::new(header).chain(BufReader::new(io::repeat(0).take(size)));
        let limits = Limits {
            max_file_bytes: u64::MAX,
            // The real idle time: a busy PC can take longer to read all this than the short one.
            ..Limits::default()
        };
        let mut output = Vec::new();
        let end = serve(input, &mut output, done, limits);
        assert_eq!(end, End::InputClosed);
        assert_eq!(
            lines(&output)[0]["analysis"]["outcome"]["status"],
            "not_analyzed"
        );
    }

    #[test]
    fn closed_output_ends_serving() {
        struct Closed;
        impl Write for Closed {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let input = Cursor::new(request(1, "x"));
        let end = serve(input, &mut Closed, done, patient());
        assert_eq!(end, End::OutputClosed);
    }
}
