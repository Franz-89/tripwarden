//! Compiles the published rules with `tripwarden-scan`, run in the sandbox.
//!
//! The text goes to its standard input and the compiled file comes back on its standard output, so
//! the text is never on the disk and the program needs no file. It is not trusted: whatever it
//! does, it ends within the limits, and nothing it says reaches an error or a log.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256 as Hasher};
use tripwarden_core::Sha256;
use tripwarden_intel::{Compile, CompileError, Compiled};

use crate::sandbox;

/// Longest time for one compilation, from the start of the program to its end.
const LIMIT: Duration = Duration::from_secs(2 * 60);
/// Largest compiled file accepted.
const MAX_BYTES: u64 = 256 << 20;
/// Longest number of rules, which is the first line of the answer.
const MAX_COUNT_DIGITS: usize = 20;

/// The compiler of this PC.
#[derive(Debug)]
pub struct RulesCompiler {
    program: PathBuf,
    version: String,
    limit: Duration,
    most: u64,
}

impl RulesCompiler {
    /// `program` is `tripwarden-scan`, with its full path. Its content as it is now identifies
    /// the compiler, so a new program may compile again at once.
    pub fn new(program: impl Into<PathBuf>) -> io::Result<Self> {
        let program = program.into();
        // The program is a few megabytes.
        let digest = Sha256(Hasher::digest(fs::read(&program)?).into());
        Ok(Self {
            version: digest.to_string(),
            program,
            limit: LIMIT,
            most: MAX_BYTES,
        })
    }

    /// Runs the program, and writes what it compiled to `target`. Returns the number of rules.
    fn run(&self, rules: &str, mut target: File) -> Option<u64> {
        let deadline = Instant::now() + self.limit;
        let args = ["--compile", "-", "--output", "-"].map(OsStr::new);
        let mut child = sandbox::start(&self.program, &args).ok()?;
        let (mut input, output) = (child.stdin.take()?, child.stdout.take()?);
        let (done, finished) = mpsc::channel();
        let (sent, received) = thread::scope(|scope| {
            let done_writing = done.clone();
            let writer = scope.spawn(move || {
                let sent = input.write_all(rules.as_bytes());
                // The program compiles once its input has ended.
                drop(input);
                let _ = done_writing.send(());
                sent
            });
            let (child, most) = (&child, self.most);
            let target = &mut target;
            let reader = scope.spawn(move || {
                let received = receive(output, target, most);
                if received.is_err() {
                    child.kill();
                }
                let _ = done.send(());
                received
            });
            for _ in 0..2 {
                let left = deadline.saturating_duration_since(Instant::now());
                if finished.recv_timeout(left).is_err() {
                    // Breaks both pipes, so that both threads end.
                    child.kill();
                    break;
                }
            }
            (writer.join(), reader.join())
        });
        sent.ok()?.ok()?;
        let count = received.ok()?.ok()?;
        // A program killed for being late has another code.
        let left = deadline.saturating_duration_since(Instant::now());
        (child.wait(left) == Some(0)).then_some(count)
    }
}

impl Compile for RulesCompiler {
    fn version(&self) -> String {
        self.version.clone()
    }

    fn compile(&mut self, rules: &str, target: &Path) -> Result<Compiled, CompileError> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(target)
            .map_err(|_| CompileError::Failed)?;
        let done = match self.run(rules, file) {
            Some(0) => Err(CompileError::NoRules),
            Some(rules) => Ok(Compiled { rules }),
            None => Err(CompileError::Failed),
        };
        if done.is_err() {
            // The file is new, made above.
            let _ = fs::remove_file(target);
        }
        done
    }
}

/// Reads the line with the number of rules, then copies at most `most` bytes to `target`.
fn receive(mut from: impl Read, target: &mut impl Write, most: u64) -> io::Result<u64> {
    let wrong = || io::Error::from(io::ErrorKind::InvalidData);
    let mut buffer = vec![0; 64 << 10];
    let mut line = Vec::new();
    let mut count = None;
    let mut length = 0;
    loop {
        let read = match from.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            // The end of a pipe.
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => break,
            Err(error) => return Err(error),
        };
        let mut content = buffer.get(..read).ok_or_else(wrong)?;
        if count.is_none() {
            let end = content.iter().position(|&byte| byte == b'\n');
            line.extend_from_slice(&content[..end.unwrap_or(content.len())]);
            if line.len() > MAX_COUNT_DIGITS || !line.iter().all(u8::is_ascii_digit) {
                return Err(wrong());
            }
            let Some(end) = end else { continue };
            let text = str::from_utf8(&line).map_err(|_| wrong())?;
            count = Some(text.parse().map_err(|_| wrong())?);
            content = &content[end + 1..];
        }
        length += content.len() as u64;
        if length > most {
            return Err(wrong());
        }
        target.write_all(content)?;
    }
    count.ok_or_else(wrong)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder removed at the end, also when the test fails.
    struct Folder(PathBuf);

    impl Drop for Folder {
        fn drop(&mut self) {
            // A program that has just been killed may hold its file for a moment.
            for _ in 0..100 {
                if fs::remove_dir_all(&self.0).is_ok() {
                    return;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    }

    /// The probe under the name that says how it behaves as a compiler.
    fn compiler(behaviour: &str) -> (Folder, RulesCompiler) {
        let test = std::env::current_exe().expect("test program");
        let probe = test
            .ancestors()
            .map(|folder| folder.join("examples/sandbox_probe.exe"))
            .find(|path| path.is_file())
            .expect("the probe is built by `cargo test` without a target filter");
        // One for each test: they run at the same time.
        let folder = std::env::temp_dir().join(format!(
            "tripwarden-compiler-{}-{:?}-{behaviour}",
            std::process::id(),
            thread::current().id()
        ));
        fs::create_dir_all(&folder).expect("create folder");
        let folder = Folder(folder);
        let program = folder.0.join(format!("{behaviour}.exe"));
        fs::copy(probe, &program).expect("copy the probe");
        let compiler = RulesCompiler::new(program).expect("compiler");
        (folder, compiler)
    }

    /// The error of a behaviour, after which no file is left.
    fn refused(behaviour: &str, rules: &str, most: u64) -> CompileError {
        let (folder, mut compiler) = compiler(behaviour);
        compiler.limit = Duration::from_secs(3);
        compiler.most = most;
        let target = folder.0.join("compiled");
        let begun = Instant::now();
        let error = compiler.compile(rules, &target).unwrap_err();
        assert!(begun.elapsed() < Duration::from_secs(10), "{behaviour}");
        assert!(!target.exists(), "{behaviour}");
        error
    }

    #[test]
    fn what_the_program_writes_after_the_number_is_the_file() {
        let (folder, mut compiler) = compiler("echo");
        let target = folder.0.join("compiled");
        // More than the pipes hold, in both directions.
        let rules = "invented text of a test\n".repeat(100_000);
        let compiled = compiler.compile(&rules, &target).unwrap();
        assert_eq!(compiled, Compiled { rules: 1234 });
        assert!(fs::read(&target).unwrap() == rules.as_bytes());
    }

    #[test]
    fn a_file_that_is_there_is_left_alone() {
        let (folder, mut compiler) = compiler("echo");
        let target = folder.0.join("compiled");
        fs::write(&target, "before").unwrap();
        let error = compiler.compile("text", &target).unwrap_err();
        assert_eq!(error, CompileError::Failed);
        assert_eq!(fs::read(&target).unwrap(), b"before");
    }

    #[test]
    fn a_program_that_neither_reads_nor_writes_is_killed_at_the_limit() {
        let rules = "x".repeat(1 << 20);
        for behaviour in ["silent", "lingers"] {
            assert_eq!(refused(behaviour, &rules, MAX_BYTES), CompileError::Failed);
        }
    }

    #[test]
    fn a_wrong_answer_leaves_no_file() {
        for behaviour in ["long-number", "no-newline", "words", "fails", "quiet"] {
            assert_eq!(refused(behaviour, "text", MAX_BYTES), CompileError::Failed);
        }
        assert_eq!(refused("none", "text", MAX_BYTES), CompileError::NoRules);
    }

    #[test]
    fn a_program_that_writes_too_much_is_stopped() {
        assert_eq!(refused("endless", "text", 1 << 20), CompileError::Failed);
    }

    #[test]
    fn the_version_is_the_digest_of_the_program() {
        let (folder, compiler) = compiler("echo");
        let program = folder.0.join("echo.exe");
        let digest = Sha256(Hasher::digest(fs::read(&program).unwrap()).into());
        assert_eq!(compiler.version(), digest.to_string());
        RulesCompiler::new(folder.0.join("missing.exe")).unwrap_err();
    }
}
