//! Tests of the actions. Everything they touch is theirs: files in a folder of their own,
//! keys below `HKCU\Software\TripwardenTest-<pid>-<name>` and processes they start. What would
//! change the system itself is ignored.

mod attacks;
mod autostart;
mod held;
mod locks;
mod machine;
mod managed;
mod process;
mod quarantine;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use tripwarden_actions::{Failure, System};
use tripwarden_core::{Action, WinPath};
use windows_sys::Win32::System::Registry::{
    HKEY_CURRENT_USER, REG_DWORD, REG_SZ, RRF_RT_ANY, RegDeleteTreeW, RegDeleteValueW,
    RegGetValueW, RegSetKeyValueW,
};

use super::registry::{Hive, RegistryPlace};
use super::{Places, WindowsSystem};
use crate::autostart::registry::wide;
use crate::winpath::canonical;

#[derive(Clone, Copy)]
pub(super) enum Fault {
    /// The program stops here: nothing after this runs.
    Crash,
    /// The step here fails.
    Fail(Failure),
    /// The disk is full after this many bytes of the stage.
    DiskFull(u64),
}

impl Fault {
    pub(super) fn happen(self) -> Result<(), Failure> {
        match self {
            Self::Crash => std::panic::panic_any("interrupted"),
            Self::Fail(failure) => Err(failure),
            Self::DiskFull(_) => Ok(()),
        }
    }
}

/// A folder and a registry key of one test, removed at the end.
pub(super) struct Sandbox {
    pub folder: PathBuf,
    pub key: String,
}

impl Sandbox {
    pub(super) fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let number = NEXT.fetch_add(1, Ordering::SeqCst);
        let name = format!("{}-{number}", std::process::id());
        let temp = std::env::temp_dir().to_string_lossy().into_owned();
        let temp = canonical(&crate::file_facts::long_path(temp));
        let folder = Path::new(&temp).join(format!("tripwarden-actions-{name}"));
        std::fs::create_dir_all(&folder).expect("create the folder");
        for below in ["Windows", "startup", "Tasks", "files"] {
            std::fs::create_dir_all(folder.join(below)).expect("create a folder");
        }
        Self {
            folder,
            key: format!(r"Software\TripwardenTest-{name}"),
        }
    }

    pub(super) fn places(&self) -> Places {
        let place = |below: &str| RegistryPlace {
            hive: Hive::CurrentUser,
            prefix: format!(r"{}\{below}", self.key),
        };
        Places {
            windows: self.folder.join("Windows"),
            quarantine: self.quarantine(),
            machine: place("HKLM"),
            users: place("HKU"),
            startup: vec![self.text("startup")],
            tasks: self.folder.join("Tasks"),
        }
    }

    /// The quarantine folder, in a folder that only the code makes.
    pub(super) fn quarantine(&self) -> PathBuf {
        self.folder.join("data").join("quarantine")
    }

    pub(super) fn system(&self) -> WindowsSystem {
        let mut system = WindowsSystem::new(self.places());
        system.set_finding(7);
        system
    }

    pub(super) fn text(&self, below: &str) -> String {
        self.folder.join(below).to_string_lossy().into_owned()
    }

    pub(super) fn file(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.folder.join("files").join(name);
        std::fs::write(&path, content).expect("write a file of the test");
        path
    }

    /// A junction `link` to the folder `target`, both of the test.
    pub(super) fn junction(&self, link: &Path, target: &Path) {
        let done = Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J"])
            .args([link, target])
            .output()
            .expect("run mklink");
        assert!(done.status.success(), "{done:?}");
    }

    pub(super) fn set_value(&self, below: &str, name: &str, kind: u32, data: &[u8]) {
        let path = wide(&format!(r"{}\{below}", self.key));
        let name = wide(name);
        // SAFETY: NUL-terminated strings and the size of `data`; the key is of this test.
        let status = unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                path.as_ptr(),
                name.as_ptr(),
                kind,
                data.as_ptr().cast(),
                data.len() as u32,
            )
        };
        assert_eq!(status, 0);
    }

    pub(super) fn set_text(&self, below: &str, name: &str, text: &str) {
        self.set_value(below, name, REG_SZ, &utf16(text));
    }

    pub(super) fn set_number(&self, below: &str, name: &str, number: u32) {
        self.set_value(below, name, REG_DWORD, &number.to_le_bytes());
    }

    /// The type and bytes of a value, `None` when there is none.
    pub(super) fn value(&self, below: &str, name: &str) -> Option<(u32, Vec<u8>)> {
        let path = wide(&format!(r"{}\{below}", self.key));
        let name = wide(name);
        let mut data = vec![0u8; 64 * 1024];
        let (mut kind, mut size) = (0, data.len() as u32);
        // SAFETY: `data` holds `size` bytes; the raw value is asked, without expansion.
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                path.as_ptr(),
                name.as_ptr(),
                RRF_RT_ANY | 0x1000_0000,
                &mut kind,
                data.as_mut_ptr().cast(),
                &mut size,
            )
        };
        data.truncate(size as usize);
        (status == 0).then_some((kind, data))
    }

    pub(super) fn delete_value(&self, below: &str, name: &str) {
        let key = super::registry::open(
            &self.places().machine,
            below.strip_prefix(r"HKLM\").expect("a machine key"),
            windows_sys::Win32::System::Registry::KEY_SET_VALUE,
            false,
        )
        .expect("open")
        .expect("the key");
        let name = wide(name);
        // SAFETY: a key of this test, open to write, and a NUL-terminated name.
        assert_eq!(unsafe { RegDeleteValueW(key.0, name.as_ptr()) }, 0);
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let key = wide(&self.key);
        // SAFETY: removes the key this test made and what is below it.
        unsafe {
            RegDeleteTreeW(HKEY_CURRENT_USER, key.as_ptr());
            windows_sys::Win32::System::Registry::RegDeleteKeyW(HKEY_CURRENT_USER, key.as_ptr());
        }
        for _ in 0..100 {
            if std::fs::remove_dir_all(&self.folder).is_ok() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}

pub(super) fn utf16(text: &str) -> Vec<u8> {
    wide(text)
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

pub(super) fn win_path(path: &Path) -> WinPath {
    WinPath::new(path.to_string_lossy().into_owned())
}

/// Prepares and runs one action, as `run` does, and gives the undo data.
pub(super) fn act(system: &mut WindowsSystem, action: &Action) -> Result<Vec<u8>, Failure> {
    let undo = system
        .prepare(action)?
        .expect("an action that can be undone");
    match action {
        Action::Quarantine { path, sha256 } => system.quarantine(path, sha256),
        Action::RemoveAutostart(entry) => system.remove_autostart(entry),
        Action::RemoveExclusion { kind, value } => system.remove_exclusion(*kind, value),
        _ => panic!("not an action with undo data"),
    }?;
    Ok(undo)
}
