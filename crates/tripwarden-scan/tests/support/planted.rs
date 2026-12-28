//! A program copied beside files named as the libraries it loads, as in a Downloads folder in
//! which another put them, must not load them. The files are harmless: they are text, and a
//! program that tries to load one does not start.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use windows_sys::Win32::System::Diagnostics::Debug::{SEM_FAILCRITICALERRORS, SetErrorMode};

/// Planted whether or not the program names them.
const ALWAYS: [&str; 10] = [
    "bcrypt.dll",
    "cryptbase.dll",
    "crypt32.dll",
    "tdh.dll",
    "userenv.dll",
    "vcruntime140.dll",
    "vcruntime140_1.dll",
    "version.dll",
    "wevtapi.dll",
    "wintrust.dll",
];

/// Every name of a library written in the program, imported now or loaded later.
fn named(program: &[u8]) -> BTreeSet<String> {
    let part = |byte: &u8| byte.is_ascii_alphanumeric() || b"_-.".contains(byte);
    let mut names: BTreeSet<String> = ALWAYS.iter().map(|&name| name.to_owned()).collect();
    for end in 4..=program.len() {
        if program[end - 4..end].eq_ignore_ascii_case(b".dll") {
            let start = program[..end - 4]
                .iter()
                .rposition(|byte| !part(byte))
                .map_or(0, |at| at + 1);
            if start < end - 4 {
                let name = String::from_utf8_lossy(&program[start..end]);
                names.insert(name.to_ascii_lowercase());
            }
        }
    }
    names
}

struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Runs a copy of `program` among the planted files; returns its exit code and what it said.
pub fn run_among_planted_libraries(program: &str, arguments: &[&str]) -> (Option<i32>, String) {
    let folder = Folder(std::env::temp_dir().join(format!(
        "tripwarden-planted-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    )));
    fs::create_dir_all(&folder.0).unwrap();
    let copy = folder.0.join("program.exe");
    fs::copy(program, &copy).unwrap();
    for name in named(&fs::read(&copy).unwrap()) {
        fs::write(folder.0.join(name), "not a library").unwrap();
    }
    // A library that cannot be loaded would otherwise ask on the screen; the child inherits this.
    // SAFETY: only changes how this process and its children report errors.
    unsafe { SetErrorMode(SEM_FAILCRITICALERRORS) };
    let mut child = Command::new(&copy)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            child.kill().unwrap();
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    let said = [output.stdout, output.stderr].concat();
    (
        output.status.code(),
        String::from_utf8_lossy(&said).into_owned(),
    )
}
