//! The two benchmarks, with the guards that stop the recorder and delete temporary folders.

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use windows_sys::Win32::System::Threading::CREATE_NEW_PROCESS_GROUP;

use crate::report::{self, Pair, Summary};
use crate::win;

const POLL: Duration = Duration::from_millis(100);
const READY_LIMIT: Duration = Duration::from_secs(30);
/// How long a recorder may take to drain its queues after it was told to stop.
const STOP_LIMIT: Duration = Duration::from_secs(600);
const SAMPLE_EVERY: Duration = Duration::from_secs(60);

pub enum Error {
    NotElevated,
    Failed(String),
}

impl From<String> for Error {
    fn from(msg: String) -> Self {
        Self::Failed(msg)
    }
}

impl From<&str> for Error {
    fn from(msg: &str) -> Self {
        Self::Failed(msg.to_owned())
    }
}

/// A new folder under the system temporary folder, deleted when dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn create() -> Result<Self, Error> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let name = format!("tripwarden-bench-{}-{nanos}", std::process::id());
        let path = std::env::temp_dir().join(name);
        // Fails if the folder exists, so only a folder made here is ever deleted.
        fs::create_dir(&path).map_err(|_| "failed to create a temporary folder")?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // A scanner can hold a fresh build output for a moment.
        for _ in 0..20 {
            if fs::remove_dir_all(&self.0).is_ok() {
                return;
            }
            thread::sleep(POLL);
        }
        eprintln!("warning: a temporary folder could not be removed");
    }
}

/// A running `tripwarden record`, stopped by closing its stdin, also when dropped.
struct Recorder {
    child: Child,
    lines: Receiver<String>,
}

impl Recorder {
    /// Returns once the recorder says that its trace runs.
    fn start(exe: &Path, seconds: Option<u64>, out: &Path) -> Result<Self, Error> {
        let mut command = Command::new(exe);
        command
            .args(["record", "--facts", "--until-stdin-closes", "--out"])
            .arg(out);
        if let Some(seconds) = seconds {
            command.arg("--seconds").arg(seconds.to_string());
        }
        // Its own process group: Ctrl+C does not kill it before it stops its ETW sessions.
        // Its errors name the output file, so they are not shown.
        let mut child = command
            .creation_flags(CREATE_NEW_PROCESS_GROUP)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "failed to start tripwarden record")?;

        let (line_tx, lines) = mpsc::channel();
        let stdout = child.stdout.take();
        let recorder = Self { child, lines };
        let stdout = stdout.ok_or("no output pipe for tripwarden record")?;
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if line_tx.send(line).is_err() {
                    break;
                }
            }
        });

        match recorder.lines.recv_timeout(READY_LIMIT) {
            Ok(line) if line == "recording" => Ok(recorder),
            Err(RecvTimeoutError::Disconnected) => Err(recorder.failure()),
            _ => Err("tripwarden record did not report that it is recording".into()),
        }
    }

    /// The error of a recorder that ended on its own.
    fn failure(mut self) -> Error {
        match wait_for(&mut self.child, READY_LIMIT) {
            Some(status) if status.code() == Some(2) => Error::NotElevated,
            Some(status) => failed("tripwarden record", status),
            None => "tripwarden record stopped answering".into(),
        }
    }

    fn has_exited(&mut self) -> bool {
        !matches!(self.child.try_wait(), Ok(None))
    }

    /// Stops the recording and returns its summary.
    fn stop(mut self) -> Result<Summary, Error> {
        drop(self.child.stdin.take());
        match wait_for(&mut self.child, STOP_LIMIT) {
            Some(status) if status.success() => {
                let text: Vec<String> = self.lines.iter().collect();
                Ok(report::parse_summary(&text.join("\n"))?)
            }
            _ => Err(self.failure()),
        }
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        if wait_for(&mut self.child, READY_LIMIT).is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn wait_for(child: &mut Child, limit: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(None) if Instant::now() < deadline => thread::sleep(POLL),
            result => return result.ok().flatten(),
        }
    }
}

fn failed(step: &str, status: ExitStatus) -> Error {
    let code = status
        .code()
        .map_or("none".to_owned(), |code| code.to_string());
    Error::Failed(format!("{step} failed (exit code {code})"))
}

/// Runs cargo to the end, keeping its output, which holds paths, off the screen.
fn cargo(step: &str, dir: &Path, args: &[&str], target: Option<&Path>) -> Result<Output, Error> {
    win::check_interrupted()?;
    let program = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut command = Command::new(program);
    command.args(args).current_dir(dir).stdin(Stdio::null());
    if let Some(target) = target {
        command.env("CARGO_TARGET_DIR", target);
    }
    let output = command
        .output()
        .map_err(|_| format!("failed to start {step}"))?;
    win::check_interrupted()?;
    if !output.status.success() {
        return Err(failed(step, output.status));
    }
    Ok(output)
}

/// Checks the preconditions of both benchmarks and builds the recorder in release.
fn prepare() -> Result<PathBuf, Error> {
    if !win::is_elevated() {
        return Err(Error::NotElevated);
    }
    win::catch_interrupts()?;
    let output = cargo(
        "the release build of tripwarden",
        Path::new(env!("CARGO_MANIFEST_DIR")),
        &[
            "build",
            "--release",
            "--package",
            "tripwarden",
            "--message-format=json",
        ],
        None,
    )?;
    output
        .stdout
        .split(|&byte| byte == b'\n')
        .filter_map(|line| serde_json::from_slice::<Value>(line).ok())
        .filter(|message| message["target"]["name"] == "tripwarden")
        .find_map(|message| message["executable"].as_str().map(PathBuf::from))
        .ok_or_else(|| "cargo did not report the tripwarden executable".into())
}

pub fn idle(minutes: u64) -> Result<String, Error> {
    let exe = prepare()?;
    let temp = TempDir::create()?;
    let out = temp.0.join("idle.jsonl");
    let mut recorder = Recorder::start(&exe, Some(minutes * 60), &out)?;

    let mut samples = Vec::new();
    let (mut before, mut since) = (win::system_times(), Instant::now());
    loop {
        win::check_interrupted()?;
        let done = recorder.has_exited();
        // The last interval can end just short of a full minute.
        let short_of_one = done && (samples.len() as u64) < minutes;
        if since.elapsed() >= SAMPLE_EVERY || short_of_one {
            let after = win::system_times();
            if let (Some(before), Some(after)) = (before, after) {
                samples.extend(report::busy_percent(before, after));
            }
            (before, since) = (after, Instant::now());
        }
        if done {
            break;
        }
        thread::sleep(POLL);
    }

    let summary = recorder.stop()?;
    Ok(report::idle_report(minutes, &summary, &samples))
}

pub fn build(project: &Path, runs: usize) -> Result<String, Error> {
    if !project.join("Cargo.toml").is_file() {
        return Err("--project must be a folder containing Cargo.toml".into());
    }
    let name = std::path::absolute(project)
        .ok()
        .and_then(|path| Some(path.file_name()?.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "project".to_owned());

    let exe = prepare()?;
    let temp = TempDir::create()?;
    cargo(
        "cargo fetch --locked (is Cargo.lock present and up to date?)",
        project,
        &["fetch", "--locked"],
        Some(&temp.0.join("fetch")),
    )?;

    let timed_build = |target: &str| -> Result<f64, Error> {
        let target = temp.0.join(target);
        let start = Instant::now();
        cargo(
            "cargo build --offline --locked",
            project,
            &["build", "--offline", "--locked"],
            Some(&target),
        )?;
        let seconds = start.elapsed().as_secs_f64();
        // Frees disk space now; whatever stays is deleted with `temp`.
        let _ = fs::remove_dir_all(&target);
        Ok(seconds)
    };
    timed_build("warmup")?;

    let mut pairs = Vec::new();
    for index in 0..runs {
        let recorded = || -> Result<(f64, Summary), Error> {
            let out = temp.0.join(format!("record-{index}.jsonl"));
            let recorder = Recorder::start(&exe, None, &out)?;
            let seconds = timed_build(&format!("with-{index}"))?;
            Ok((seconds, recorder.stop()?))
        };
        let plain = || timed_build(&format!("without-{index}"));
        let (without_seconds, (with_seconds, summary)) = if report::recorder_first(index) {
            let with = recorded()?;
            (plain()?, with)
        } else {
            (plain()?, recorded()?)
        };
        pairs.push(Pair {
            without_seconds,
            with_seconds,
            lost: summary.lost,
            recorder_cpu_seconds: summary.cpu_seconds_total,
        });
    }

    Ok(report::build_report(&name, &pairs)?)
}
