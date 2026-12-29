//! A folder that the sandbox can read, holding a copy of a program.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use tripwarden_win::sandbox::container_sid;

/// The program built from `examples/sandbox_probe.rs` by `cargo test`.
pub fn probe() -> PathBuf {
    built("examples/sandbox_probe.exe")
}

/// A file below the folder of the build profile that runs the tests.
pub fn built(name: &str) -> PathBuf {
    let test = std::env::current_exe().unwrap();
    let found = test
        .ancestors()
        .map(|folder| folder.join(name))
        .find(|path| path.is_file());
    found
        .unwrap_or_else(|| panic!("{name} was not built; run `cargo test` without a target filter"))
}

/// Runs `command` to its end. Started without the guard it could inherit the pipes of a sandboxed
/// program of another test, and hold them open for as long as it runs.
pub fn run(command: &mut Command) -> Output {
    command.stdin(Stdio::null());
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let starting = tripwarden_win::starting_programs();
    let child = command.spawn();
    drop(starting);
    child.unwrap().wait_with_output().unwrap()
}

/// A temporary folder, removed at the end. Only the folders made here change permissions.
pub struct Folder(pub PathBuf);

impl Folder {
    /// A folder like any other of the user's.
    pub fn private() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "tripwarden-sandbox-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    /// A folder whose files the sandbox can read and run.
    pub fn shared() -> Self {
        let folder = Self::private();
        folder.grant(&container_sid().unwrap());
        folder
    }

    /// Lets the identifier `sid` read what is put in the folder from now on.
    pub fn grant(&self, sid: &str) {
        let grant = format!("*{sid}:(OI)(CI)(RX)");
        let icacls =
            Path::new(&std::env::var_os("SystemRoot").unwrap()).join("System32/icacls.exe");
        let arguments = [self.0.as_os_str(), OsStr::new("/grant"), OsStr::new(&grant)];
        let done = run(Command::new(icacls).args(arguments));
        assert!(done.status.success(), "icacls: {done:?}");
    }

    pub fn file(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, content).unwrap();
        path
    }

    pub fn copy(&self, program: &Path) -> PathBuf {
        let path = self.0.join(program.file_name().unwrap());
        fs::copy(program, &path).unwrap();
        path
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        // A program that has just been killed may hold its file for a moment.
        for _ in 0..100 {
            if fs::remove_dir_all(&self.0).is_ok() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}
