//! Carries out on this PC the actions of `tripwarden-actions`: [`WindowsSystem`] is its
//! [`System`].
//!
//! Every action is preceded by [`System::prepare`], which names what will be needed to take it
//! back, and checks again, immediately before changing anything, that the thing is still the one
//! the user saw. Where things are is given by [`Places`], so that tests use keys and folders of
//! their own.

mod defender;
pub(crate) mod file;
mod manager;
mod process;
mod protected;
mod quarantine;
mod registry;
pub(crate) mod relative;
mod service;
mod startup;
mod task;
mod wmi;

#[cfg(test)]
mod tests;

use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use tripwarden_actions::{Failure, System};
use tripwarden_core::{
    Action, AutostartEntry, AutostartKind, ExclusionKind, ProcessKey, Sha256, WinPath,
};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_OWNER, ERROR_INVALID_STATE,
    ERROR_OPERATION_ABORTED, ERROR_PATH_NOT_FOUND, ERROR_PRIVILEGE_NOT_HELD,
    ERROR_UNKNOWN_REVISION,
};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

use crate::autostart;
use crate::winpath::{canonical, patience};
use manager::{Manager, Windows};

pub use registry::{Hive, RegistryPlace};
pub use relative::{Reached, open_followed, open_unredirected};

/// Version of the undo data.
const UNDO_VERSION: u32 = 1;
/// Largest undo data.
const MAX_UNDO_BYTES: usize = 1 << 20;

/// Where the things that actions change are.
#[derive(Debug, Clone)]
pub struct Places {
    /// The Windows folder, whose content is never touched.
    pub windows: PathBuf,
    /// The quarantine folder, which only the system and administrators may enter.
    /// The folder it is in must belong to one of them too, and let nobody else delete or rename
    /// in it. Both are made so when they are missing; one that another made is refused, and
    /// taking it over is for the installation.
    pub quarantine: PathBuf,
    /// What `HKLM` in an entry stands for.
    pub machine: RegistryPlace,
    /// What `HKU` in an entry stands for.
    pub users: RegistryPlace,
    /// The startup folders from which entries may be removed.
    pub startup: Vec<String>,
    /// The folder of the task files.
    pub tasks: PathBuf,
}

impl Places {
    /// The places of this PC, with containers kept in `quarantine`. Nothing is changed.
    pub fn of_this_pc(quarantine: PathBuf) -> io::Result<Self> {
        let windows = windows_folder()?;
        let env = autostart::variables();
        let mut found = autostart::Inventory::default();
        let users = autostart::users(&env, &mut found)
            .into_iter()
            .map(|user| (user.env.get("USERPROFILE"), user.startup));
        let startup = own_startup(users, autostart::common_startup(&env, &mut found));
        Ok(Self {
            tasks: windows.join(r"System32\Tasks"),
            windows,
            quarantine,
            machine: RegistryPlace {
                hive: Hive::LocalMachine,
                prefix: String::new(),
            },
            users: RegistryPlace {
                hive: Hive::Users,
                prefix: String::new(),
            },
            startup,
        })
    }
}

/// The startup folders from which entries may be removed, of users given as the folder of their
/// profile and the startup folder they name.
fn own_startup(
    users: impl Iterator<Item = (Option<String>, Option<String>)>,
    common: Option<String>,
) -> Vec<String> {
    // The folder is named by the user's own registry: it must be in their profile, which only
    // the system says.
    let mut folders: Vec<String> = users
        .filter_map(|(profile, startup)| {
            let (profile, startup) = (profile?, startup?);
            let folder = WinPath::new(canonical(&startup));
            (file::is_drive_path(&folder.text) && folder.starts_with_folder(&canonical(&profile)))
                .then_some(startup)
        })
        .collect();
    folders.extend(common);
    folders
}

/// The Windows folder as the system gives it, not as the environment tells it.
pub fn windows_folder() -> io::Result<PathBuf> {
    let mut buffer = [0u16; 1024];
    // SAFETY: `buffer` holds the number of units passed.
    let length = unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), 1024) } as usize;
    match buffer.get(..length) {
        Some(units) if length > 0 => Ok(String::from_utf16_lossy(units).into()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// What a Win32 error code means for an action. A refusal of access is never "gone".
fn win32(code: u32) -> Failure {
    match code {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Failure::AlreadyGone,
        ERROR_ACCESS_DENIED | ERROR_PRIVILEGE_NOT_HELD | ERROR_INVALID_OWNER => Failure::NotAllowed,
        // Given up: another holds the file or folder.
        ERROR_OPERATION_ABORTED => Failure::Refused,
        code => Failure::Other(code as i32),
    }
}

fn failure(error: &io::Error) -> Failure {
    error
        .raw_os_error()
        .map_or(Failure::Other(-1), |code| win32(code as u32))
}

/// What a COM or WMI error means for an action.
fn hresult(status: i32) -> Failure {
    match status as u32 {
        // `E_ACCESSDENIED` and `WBEM_E_ACCESS_DENIED`.
        0x8007_0005 | 0x8004_1003 => Failure::NotAllowed,
        // `ERROR_FILE_NOT_FOUND`, `ERROR_PATH_NOT_FOUND` and `WBEM_E_NOT_FOUND`.
        0x8007_0002 | 0x8007_0003 | 0x8004_1002 => Failure::AlreadyGone,
        _ => Failure::Other(status),
    }
}

/// What was read before an action, all that is needed to take it back.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Undo {
    /// A file, also one of a startup folder.
    Quarantine {
        item: u64,
        path: String,
        sha256: Sha256,
    },
    RunKey {
        location: String,
        name: String,
        value: registry::Raw,
    },
    Winlogon {
        location: String,
        name: String,
        before: registry::Raw,
        after: registry::Raw,
    },
    /// The start type the service had before it was disabled.
    Service {
        name: String,
        start: u32,
    },
    Task {
        entry: AutostartEntry,
    },
    Wmi {
        entry: AutostartEntry,
        bindings: Vec<wmi::Binding>,
    },
    Exclusion {
        exclusion: ExclusionKind,
        value: String,
    },
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    v: u32,
    #[serde(flatten)]
    undo: Undo,
}

fn encode(undo: &Undo) -> Result<Vec<u8>, Failure> {
    // Serializing these types cannot fail.
    serde_json::to_vec(&Envelope {
        v: UNDO_VERSION,
        undo: undo.clone(),
    })
    .ok()
    .filter(|bytes| bytes.len() <= MAX_UNDO_BYTES)
    .ok_or(Failure::Refused)
}

fn decode(bytes: &[u8]) -> Result<Undo, Failure> {
    (bytes.len() <= MAX_UNDO_BYTES)
        .then(|| serde_json::from_slice::<Envelope>(bytes).ok())
        .flatten()
        .filter(|envelope| envelope.v == UNDO_VERSION)
        .map(|envelope| envelope.undo)
        .ok_or(Failure::Other(ERROR_UNKNOWN_REVISION as i32))
}

/// Carries out actions on this PC, one at a time.
pub struct WindowsSystem {
    places: Places,
    manager: Box<dyn Manager + Send>,
    /// The finding whose actions run, written in the containers.
    finding: u64,
    /// The last action prepared and what was read for it.
    pending: Option<(Action, Undo)>,
    hook: Hook,
}

impl WindowsSystem {
    pub fn new(places: Places) -> Self {
        Self {
            places,
            manager: Box::new(Windows),
            finding: 0,
            pending: None,
            hook: Hook::default(),
        }
    }

    /// The finding whose actions run next.
    pub fn set_finding(&mut self, finding: u64) {
        self.finding = finding;
    }

    /// Takes what `prepare` read for `action`; without it nothing could be taken back.
    fn prepared(&mut self, action: &Action) -> Result<Undo, Failure> {
        self.pending
            .take()
            .filter(|(prepared, _)| prepared == action)
            .map(|(_, undo)| undo)
            .ok_or(Failure::Other(ERROR_INVALID_STATE as i32))
    }

    fn read_for(&mut self, action: &Action) -> Result<Option<Undo>, Failure> {
        // A name that was not valid text is read with U+FFFD in it: asked for like that it is
        // not found, and would be told as gone while it stays.
        let names: &[&str] = match action {
            Action::RemoveAutostart(entry) => &[&entry.location, &entry.name],
            Action::RemoveExclusion { value, .. } => &[value],
            _ => &[],
        };
        if names
            .iter()
            .any(|name| name.contains(char::REPLACEMENT_CHARACTER))
        {
            return Err(Failure::Refused);
        }
        let undo = match action {
            Action::TerminateProcess(_) | Action::EnableDefender => {
                if matches!(action, Action::EnableDefender) {
                    defender::check_enable(&self.places)?;
                }
                return Ok(None);
            }
            Action::Quarantine { path, sha256 } => quarantine::prepare(path, *sha256)?,
            Action::RemoveAutostart(entry) => match entry.kind {
                AutostartKind::RunKey => registry::prepare_run(&self.places, entry)?,
                AutostartKind::Winlogon => registry::prepare_winlogon(&self.places, entry)?,
                AutostartKind::StartupFolder => startup::prepare(&self.places, entry)?,
                AutostartKind::Service => {
                    service::prepare(&self.places, &mut *self.manager, entry)?
                }
                AutostartKind::ScheduledTask => {
                    task::prepare(&self.places, &mut *self.manager, entry)?
                }
                AutostartKind::WmiSubscription => wmi::prepare(&mut *self.manager, entry)?,
            },
            Action::RemoveExclusion { kind, value } => {
                defender::prepare(&self.places, *kind, value)?
            }
        };
        Ok(Some(undo))
    }
}

impl System for WindowsSystem {
    fn prepare(&mut self, action: &Action) -> Result<Option<Vec<u8>>, Failure> {
        self.pending = None;
        // What follows for this action spends from the same time.
        patience::new_file();
        let Some(undo) = self.read_for(action)? else {
            return Ok(None);
        };
        let bytes = encode(&undo)?;
        self.pending = Some((action.clone(), undo));
        Ok(Some(bytes))
    }

    fn terminate(&mut self, process: &ProcessKey) -> Result<(), Failure> {
        process::terminate(*process)
    }

    fn quarantine(&mut self, path: &WinPath, sha256: &Sha256) -> Result<(), Failure> {
        let action = Action::Quarantine {
            path: path.clone(),
            sha256: *sha256,
        };
        let Undo::Quarantine { item, path, sha256 } = self.prepared(&action)? else {
            return Err(Failure::Other(ERROR_INVALID_STATE as i32));
        };
        let request = quarantine::Request {
            item,
            path: &path,
            sha256,
            finding: self.finding,
            startup: false,
        };
        quarantine::quarantine(&self.places, &self.hook, &request)
    }

    fn remove_autostart(&mut self, entry: &AutostartEntry) -> Result<(), Failure> {
        let undo = self.prepared(&Action::RemoveAutostart(entry.clone()))?;
        match &undo {
            Undo::RunKey { value, .. } => registry::remove_run(&self.places, entry, value),
            Undo::Winlogon { before, after, .. } => {
                registry::remove_winlogon(&self.places, entry, before, after)
            }
            Undo::Quarantine { item, path, sha256 } => {
                startup::matches(&self.places, entry)?;
                let request = quarantine::Request {
                    item: *item,
                    path,
                    sha256: *sha256,
                    finding: self.finding,
                    startup: true,
                };
                quarantine::quarantine(&self.places, &self.hook, &request)
            }
            Undo::Service { .. } => service::remove(&self.places, &mut *self.manager, entry),
            Undo::Task { .. } => task::remove(&self.places, &mut *self.manager, entry),
            Undo::Wmi { bindings, .. } => wmi::remove(&mut *self.manager, entry, bindings),
            Undo::Exclusion { .. } => Err(Failure::Other(ERROR_INVALID_STATE as i32)),
        }
    }

    fn remove_exclusion(&mut self, kind: ExclusionKind, value: &str) -> Result<(), Failure> {
        let action = Action::RemoveExclusion {
            kind,
            value: value.to_owned(),
        };
        let Undo::Exclusion { exclusion, value } = self.prepared(&action)? else {
            return Err(Failure::Other(ERROR_INVALID_STATE as i32));
        };
        defender::remove(&self.places, &mut *self.manager, exclusion, &value)
    }

    fn enable_defender(&mut self) -> Result<(), Failure> {
        defender::enable(&self.places, &mut *self.manager)
    }

    fn undo(&mut self, undo: &[u8]) -> Result<(), Failure> {
        patience::new_file();
        let places = &self.places;
        match decode(undo)? {
            Undo::Quarantine { item, path, sha256 } => {
                quarantine::restore(places, &self.hook, item, &path, sha256)
            }
            Undo::RunKey {
                location,
                name,
                value,
            } => registry::undo_run(places, &location, &name, &value),
            Undo::Winlogon {
                location,
                name,
                before,
                after,
            } => registry::undo_winlogon(places, &location, &name, &before, &after),
            Undo::Service { name, start } => service::undo(&mut *self.manager, &name, start),
            Undo::Task { entry } => task::undo(places, &mut *self.manager, &entry),
            Undo::Wmi { entry, bindings } => wmi::undo(&mut *self.manager, &entry, &bindings),
            Undo::Exclusion { exclusion, value } => {
                defender::undo(places, &mut *self.manager, exclusion, &value)
            }
        }
    }

    /// The size of the container of a file.
    fn held_size(&mut self, undo: &[u8]) -> Result<u64, Failure> {
        patience::new_file();
        quarantine::held_size(&self.places, container_of(undo)?)
    }

    fn discard(&mut self, undo: &[u8]) -> Result<(), Failure> {
        patience::new_file();
        quarantine::discard(&self.places, container_of(undo)?)
    }
}

/// The number of the container that `undo` names. The other kinds of undo data carry all they
/// restore: nothing is kept for them anywhere else.
fn container_of(undo: &[u8]) -> Result<u64, Failure> {
    match decode(undo)? {
        Undo::Quarantine { item, .. } => Ok(item),
        _ => Err(Failure::AlreadyGone),
    }
}

/// The points at which a quarantine or a restore can be interrupted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Restoring: the folders down to the place of the file are held, nothing is made in them.
    Walked,
    /// The file has its name and is not yet known to the disk.
    Flushing,
    /// The container is being written: part of it is on disk.
    Writing,
    /// The container is whole and verified, under its temporary name.
    Verified,
    /// The container has its name; the original is still there.
    Sealed,
    /// The original is deleted.
    Deleted,
    /// Restoring: the temporary file is being written.
    Restoring,
    /// The temporary file is whole, with its streams, security, times and attributes.
    Prepared,
    /// The file that was found in its place has the content of the kept one.
    Compared,
    /// The file has its name; the container is still there.
    Restored,
}

/// Lets the tests interrupt an action, make a step of it fail, or run out of disk. Outside
/// tests it does nothing.
#[derive(Default)]
struct Hook {
    #[cfg(test)]
    at: Option<(Stage, tests::Fault)>,
    /// What a test does while the action is at a stage.
    #[cfg(test)]
    run: Option<(Stage, Box<dyn Fn() + Send>)>,
}

impl Hook {
    #[cfg_attr(not(test), allow(clippy::unused_self, clippy::unnecessary_wraps))]
    fn reach(&self, stage: Stage) -> Result<(), Failure> {
        #[cfg(test)]
        if let Some((at, run)) = &self.run
            && *at == stage
        {
            run();
        }
        #[cfg(test)]
        if let Some((at, fault)) = self.at
            && at == stage
        {
            return fault.happen();
        }
        let _ = stage;
        Ok(())
    }

    /// How many bytes can still be written before the disk is full.
    #[cfg_attr(not(test), allow(clippy::unused_self))]
    fn room(&self, stage: Stage) -> u64 {
        #[cfg(test)]
        if let Some((at, tests::Fault::DiskFull(room))) = self.at
            && at == stage
        {
            return room;
        }
        let _ = stage;
        u64::MAX
    }
}
