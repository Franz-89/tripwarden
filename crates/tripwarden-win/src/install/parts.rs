//! What an installation adds to the registry and to the Start menu. The registry is behind a
//! trait, so that tests never touch the one of this PC.

use std::io;
use std::path::PathBuf;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ,
    REG_OPTION_NON_VOLATILE, REG_SZ, RegCreateKeyExW, RegDeleteKeyExW, RegDeleteValueW,
    RegOpenKeyExW, RegSetValueExW,
};

use super::closing::{self, Processes};
use super::flow::{Closed, Desktop, Outcome, Part, Step};
use super::scm::NAME;
use super::shortcut;
use crate::autostart::registry::{Key, RUN_KEYS, Value, wide};

/// What starts for every user who signs in.
const RUN: &str = RUN_KEYS[0];
const SOURCE: &str = r"SYSTEM\CurrentControlSet\Services\EventLog\Application\Tripwarden";
/// The program of Windows that writes to the event log for scripts: its messages from 1 to 1000
/// are the text they are given and nothing else. With a message file of our own, the viewer of
/// the events would load our program and keep it from being deleted.
const MESSAGES: &str = r"%SystemRoot%\System32\EventCreate.exe";
/// The number of our messages in [`MESSAGES`].
pub const EVENT_ID: u32 = 1;
/// Errors, warnings and information.
const TYPES: u32 = 7;

/// A value to be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Data {
    Text(String),
    /// Text with variables in it.
    Expanding(String),
    Number(u32),
}

impl Data {
    fn is(&self, value: &Value) -> bool {
        match (self, value) {
            (Self::Text(ours) | Self::Expanding(ours), Value::Text(found)) => ours == found,
            (Self::Number(ours), Value::Number(found)) => ours == found,
            _ => false,
        }
    }
}

/// What a key holds.
#[derive(Debug, Default)]
pub(crate) struct Contents {
    pub values: Vec<(String, Value)>,
    /// Whether there are keys below it.
    pub keys: bool,
}

/// The registry below `HKEY_LOCAL_MACHINE`. Names are compared ignoring case, as Windows does.
pub(crate) trait Registry {
    fn value(&mut self, key: &str, name: &str) -> io::Result<Option<Value>>;
    /// `None` when there is no such key.
    fn contents(&mut self, key: &str) -> io::Result<Option<Contents>>;
    /// Writes a value, and makes the key when it is missing.
    fn set(&mut self, key: &str, name: &str, data: &Data) -> io::Result<()>;
    fn delete_value(&mut self, key: &str, name: &str) -> io::Result<()>;
    /// Deletes a key that has no others below it.
    fn delete_key(&mut self, key: &str) -> io::Result<()>;
}

pub(crate) struct Parts<R, P> {
    /// The installed program of the window.
    pub window: PathBuf,
    /// The Start menu of every user, when Windows says where it is.
    pub start_menu: Option<PathBuf>,
    pub registry: R,
    pub processes: P,
}

/// The values of the event source, the one that makes it work last.
fn source() -> [(&'static str, Data); 2] {
    [
        ("TypesSupported", Data::Number(TYPES)),
        ("EventMessageFile", Data::Expanding(MESSAGES.into())),
    ]
}

/// What is found where a part goes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Free,
    Ours,
    /// Ours, and not all there: an earlier run was interrupted.
    Unfinished,
    NotOurs,
}

impl<R: Registry, P> Parts<R, P> {
    /// The path in quotes, so that a space in it cannot make Windows run another program.
    fn command(&self) -> Step<Data> {
        let program = self
            .window
            .to_str()
            .ok_or("the path of the program is not valid Unicode")?;
        Ok(Data::Text(format!("\"{program}\" --tray")))
    }

    fn autostart(&mut self) -> Step<Place> {
        let command = self.command()?;
        let found = self
            .registry
            .value(RUN, NAME)
            .map_err(|error| format!("the autostart cannot be read: {error}"))?;
        Ok(match found {
            None => Place::Free,
            Some(value) if command.is(&value) => Place::Ours,
            Some(_) => Place::NotOurs,
        })
    }

    /// Ours only when nothing is in it that we do not write.
    fn event_source(&mut self) -> Step<Place> {
        let found = self
            .registry
            .contents(SOURCE)
            .map_err(|error| format!("the event source cannot be read: {error}"))?;
        let Some(found) = found else {
            return Ok(Place::Free);
        };
        let ours = |(name, value): &(String, Value)| {
            source()
                .iter()
                .any(|(known, data)| name.eq_ignore_ascii_case(known) && data.is(value))
        };
        Ok(if found.keys || !found.values.iter().all(ours) {
            Place::NotOurs
        } else if found.values.len() < source().len() {
            Place::Unfinished
        } else {
            Place::Ours
        })
    }

    fn shortcut(&self) -> io::Result<PathBuf> {
        let menu = self.start_menu.as_ref();
        menu.map(|menu| menu.join(shortcut::NAME))
            .ok_or_else(|| io::Error::other("the Start menu is unknown"))
    }
}

fn source_is_not_ours() -> Outcome {
    Outcome::NotOurs(format!(r"the key HKLM\{SOURCE}"))
}

fn autostart_is_not_ours() -> Outcome {
    Outcome::NotOurs(format!(r"the value {NAME} of HKLM\{RUN}"))
}

impl<R: Registry, P: Processes> Desktop for Parts<R, P> {
    fn close(&mut self) -> Closed {
        closing::close(&mut self.processes)
    }

    fn add(&mut self, part: Part) -> Step<Outcome> {
        match part {
            Part::EventSource => {
                match self.event_source()? {
                    Place::Ours => return Ok(Outcome::Unchanged),
                    Place::NotOurs => return Ok(source_is_not_ours()),
                    Place::Free | Place::Unfinished => {}
                }
                for (name, data) in source() {
                    self.registry
                        .set(SOURCE, name, &data)
                        .map_err(|error| format!("the event source cannot be made: {error}"))?;
                }
                Ok(Outcome::Changed)
            }
            Part::Shortcut => self
                .shortcut()
                .and_then(|path| shortcut::add(&path, &self.window))
                .map_err(|error| format!("the shortcut cannot be made: {error}")),
            Part::Autostart => {
                match self.autostart()? {
                    Place::Ours => return Ok(Outcome::Unchanged),
                    Place::NotOurs => return Ok(autostart_is_not_ours()),
                    Place::Free | Place::Unfinished => {}
                }
                let command = self.command()?;
                self.registry
                    .set(RUN, NAME, &command)
                    .map_err(|error| format!("the autostart cannot be written: {error}"))?;
                Ok(Outcome::Changed)
            }
        }
    }

    fn remove(&mut self, part: Part) -> Step<Outcome> {
        let failed =
            |what: &str, error: io::Error| format!("the {what} cannot be removed: {error}");
        match part {
            Part::EventSource => {
                match self.event_source()? {
                    Place::Free => return Ok(Outcome::Unchanged),
                    Place::NotOurs => return Ok(source_is_not_ours()),
                    Place::Ours | Place::Unfinished => {}
                }
                self.registry
                    .delete_key(SOURCE)
                    .map_err(|error| failed("event source", error))?;
                Ok(Outcome::Changed)
            }
            Part::Shortcut => self
                .shortcut()
                .and_then(|path| shortcut::remove(&path, &self.window))
                .map_err(|error| failed("shortcut", error)),
            Part::Autostart => {
                match self.autostart()? {
                    Place::Free => return Ok(Outcome::Unchanged),
                    Place::NotOurs => return Ok(autostart_is_not_ours()),
                    Place::Ours | Place::Unfinished => {}
                }
                self.registry
                    .delete_value(RUN, NAME)
                    .map_err(|error| failed("autostart", error))?;
                Ok(Outcome::Changed)
            }
        }
    }
}

/// The registry of this PC.
pub(crate) struct LocalMachine;

fn done(status: u32) -> io::Result<()> {
    match status {
        ERROR_SUCCESS => Ok(()),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

/// What is no longer there needs no removal.
fn gone(status: u32) -> io::Result<()> {
    match status {
        ERROR_FILE_NOT_FOUND => Ok(()),
        status => done(status),
    }
}

fn read<T>(result: Result<T, u32>) -> io::Result<T> {
    result.map_err(|code| io::Error::from_raw_os_error(code as i32))
}

impl Registry for LocalMachine {
    fn value(&mut self, key: &str, name: &str) -> io::Result<Option<Value>> {
        match read(Key::open(HKEY_LOCAL_MACHINE, key))? {
            Some(key) => read(key.value(name)),
            None => Ok(None),
        }
    }

    fn contents(&mut self, key: &str) -> io::Result<Option<Contents>> {
        let Some(key) = read(Key::open(HKEY_LOCAL_MACHINE, key))? else {
            return Ok(None);
        };
        Ok(Some(Contents {
            values: read(key.values())?,
            keys: !read(key.subkeys())?.is_empty(),
        }))
    }

    fn set(&mut self, key: &str, name: &str, data: &Data) -> io::Result<()> {
        let (path, name) = (wide(key), wide(name));
        let mut key: HKEY = ptr::null_mut();
        // SAFETY: `path` is NUL-terminated and `key` receives the handle, closed by `Key`.
        done(unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                path.as_ptr(),
                0,
                ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE | KEY_WOW64_64KEY,
                ptr::null(),
                &mut key,
                ptr::null_mut(),
            )
        })?;
        let key = Key(key);
        let text =
            |text: &str| -> Vec<u8> { wide(text).into_iter().flat_map(u16::to_le_bytes).collect() };
        let (kind, bytes) = match data {
            Data::Text(value) => (REG_SZ, text(value)),
            Data::Expanding(value) => (REG_EXPAND_SZ, text(value)),
            Data::Number(value) => (REG_DWORD, value.to_le_bytes().to_vec()),
        };
        // SAFETY: the key is open, `name` NUL-terminated and `bytes` as long as stated.
        done(unsafe {
            RegSetValueExW(
                key.0,
                name.as_ptr(),
                0,
                kind,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        })
    }

    fn delete_value(&mut self, key: &str, name: &str) -> io::Result<()> {
        let (path, name) = (wide(key), wide(name));
        let mut key: HKEY = ptr::null_mut();
        // SAFETY: `path` is NUL-terminated and `key` receives the handle, closed by `Key`.
        done(unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                path.as_ptr(),
                0,
                KEY_SET_VALUE | KEY_WOW64_64KEY,
                &mut key,
            )
        })?;
        let key = Key(key);
        // SAFETY: the key is open and `name` NUL-terminated.
        gone(unsafe { RegDeleteValueW(key.0, name.as_ptr()) })
    }

    fn delete_key(&mut self, key: &str) -> io::Result<()> {
        let path = wide(key);
        // SAFETY: `path` is NUL-terminated. A key with others below it is refused.
        gone(unsafe { RegDeleteKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), KEY_WOW64_64KEY, 0) })
    }
}

#[cfg(test)]
mod tests;
