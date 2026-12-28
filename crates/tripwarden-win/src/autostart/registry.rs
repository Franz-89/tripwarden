//! Autostart entries kept in the registry. Keys are only ever opened for reading.

use std::ptr;

use tripwarden_core::{AutostartKind, WinPath};
use windows_sys::Win32::Foundation::{
    ERROR_BUSY, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, FILETIME,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ,
    REG_MULTI_SZ, REG_SZ, RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW,
    RegQueryInfoKeyW, RegQueryValueExW,
};

use super::{Inventory, Variables, quote};
use crate::winpath::canonical;

/// Longest registry value read; autostart commands are far shorter.
const MAX_DATA_BYTES: u32 = 1024 * 1024;
/// Longest value name the registry allows, with its terminator.
const MAX_NAME_UNITS: usize = 16_384;

pub(crate) const RUN_KEYS: [&str; 6] = [
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
];
pub(crate) const WINLOGON: &str = r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon";
const PROFILES: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
pub(crate) const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Value {
    Text(String),
    /// The strings of a list, one to a line.
    Lines(String),
    Number(u32),
    Other,
    /// Longer than is read.
    TooLarge,
}

fn decode(kind: u32, data: &[u8]) -> Value {
    match kind {
        REG_SZ | REG_EXPAND_SZ => {
            let units: Vec<u16> = data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&unit| u16::from_le_bytes(unit))
                .take_while(|&unit| unit != 0)
                .collect();
            Value::Text(String::from_utf16_lossy(&units))
        }
        REG_MULTI_SZ => {
            let units: Vec<u16> = data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&unit| u16::from_le_bytes(unit))
                .collect();
            // The NULs at the end close the value; an empty line inside is a line.
            let end = units.iter().rposition(|&unit| unit != 0);
            let lines = units[..end.map_or(0, |last| last + 1)]
                .split(|&unit| unit == 0)
                .map(String::from_utf16_lossy);
            Value::Lines(lines.collect::<Vec<_>>().join("\n"))
        }
        REG_DWORD => match data.try_into() {
            Ok(bytes) => Value::Number(u32::from_le_bytes(bytes)),
            Err(_) => Value::Other,
        },
        _ => Value::Other,
    }
}

pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn os_error(code: u32) -> String {
    format!("Win32 error {code}")
}

/// Most times a key that keeps changing is listed again.
const REREADS: usize = 3;

/// What `read` gives while the key, whose last write time `stamp` tells, does not change:
/// an enumeration can skip an item when others are added or removed during it.
fn stable<T>(
    mut stamp: impl FnMut() -> Result<u64, u32>,
    mut read: impl FnMut() -> Result<T, u32>,
) -> Result<T, u32> {
    for _ in 0..=REREADS {
        let before = stamp()?;
        let found = read();
        if stamp()? == before {
            return found;
        }
    }
    Err(ERROR_BUSY)
}

/// A key open for reading.
pub(crate) struct Key(pub(crate) HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: `self.0` was opened by `RegOpenKeyExW` and is closed only here.
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

impl Key {
    /// `None` when the key does not exist. `parent` is a root or an open key.
    pub(crate) fn open(parent: HKEY, path: &str) -> Result<Option<Self>, u32> {
        let path = wide(path);
        let mut key: HKEY = ptr::null_mut();
        // SAFETY: `path` is NUL-terminated and `key` receives the handle.
        let status = unsafe {
            RegOpenKeyExW(
                parent,
                path.as_ptr(),
                0,
                KEY_READ | KEY_WOW64_64KEY,
                &mut key,
            )
        };
        match status {
            ERROR_SUCCESS => Ok(Some(Self(key))),
            ERROR_FILE_NOT_FOUND => Ok(None),
            code => Err(code),
        }
    }

    /// When a value or subkey was last written, added or removed.
    fn last_write(&self) -> Result<u64, u32> {
        let mut time = FILETIME::default();
        // SAFETY: the key is open; only the time is asked for, the other outputs may be null.
        let status = unsafe {
            RegQueryInfoKeyW(
                self.0,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut time,
            )
        };
        match status {
            ERROR_SUCCESS => {
                Ok((u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime))
            }
            code => Err(code),
        }
    }

    pub(crate) fn subkeys(&self) -> Result<Vec<String>, u32> {
        Ok(self.subkeys_up_to(usize::MAX)?.0)
    }

    pub(crate) fn values(&self) -> Result<Vec<(String, Value)>, u32> {
        Ok(self.values_up_to(usize::MAX, usize::MAX)?.0)
    }

    /// At most `count` of the subkeys, and whether there are more.
    pub(crate) fn subkeys_up_to(&self, count: usize) -> Result<(Vec<String>, bool), u32> {
        stable(|| self.last_write(), || self.list_subkeys(count))
    }

    /// At most `count` of the values, and no more once their data has taken `bytes`; and
    /// whether there are more.
    pub(crate) fn values_up_to(
        &self,
        count: usize,
        bytes: usize,
    ) -> Result<(Vec<(String, Value)>, bool), u32> {
        stable(|| self.last_write(), || self.list_values(count, bytes))
    }

    fn list_subkeys(&self, count: usize) -> Result<(Vec<String>, bool), u32> {
        let mut names = Vec::new();
        // A key name has at most 255 characters.
        let mut name = [0u16; 256];
        let mut more = false;
        for index in 0.. {
            let mut length = name.len() as u32;
            // SAFETY: `name` holds `length` units; the unused outputs may be null.
            let status = unsafe {
                RegEnumKeyExW(
                    self.0,
                    index,
                    name.as_mut_ptr(),
                    &mut length,
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            match status {
                ERROR_SUCCESS if names.len() >= count => {
                    more = true;
                    break;
                }
                ERROR_SUCCESS => {
                    names.push(String::from_utf16_lossy(&name[..length as usize]));
                }
                ERROR_NO_MORE_ITEMS => break,
                code => return Err(code),
            }
        }
        Ok((names, more))
    }

    fn list_values(&self, count: usize, bytes: usize) -> Result<(Vec<(String, Value)>, bool), u32> {
        let mut values = Vec::new();
        let mut name = vec![0u16; MAX_NAME_UNITS];
        let mut data = vec![0u8; 4096];
        let mut index = 0;
        let mut taken = 0_usize;
        let mut more = false;
        loop {
            let full = values.len() >= count || taken >= bytes;
            let mut name_length = name.len() as u32;
            let mut size = data.len() as u32;
            let mut kind = 0;
            // SAFETY: `name` and `data` hold the number of units and bytes passed.
            let status = unsafe {
                RegEnumValueW(
                    self.0,
                    index,
                    name.as_mut_ptr(),
                    &mut name_length,
                    ptr::null(),
                    &mut kind,
                    data.as_mut_ptr(),
                    &mut size,
                )
            };
            let value = match status {
                ERROR_SUCCESS | ERROR_MORE_DATA if full => {
                    more = true;
                    break;
                }
                ERROR_SUCCESS => {
                    taken = taken.saturating_add(size as usize);
                    decode(kind, &data[..size as usize])
                }
                ERROR_NO_MORE_ITEMS => break,
                // Read the same value again with room for it.
                ERROR_MORE_DATA if size as usize > data.len() && size <= MAX_DATA_BYTES => {
                    data.resize(size as usize, 0);
                    continue;
                }
                // Too large to be a command: the name is still not valid, so it is not kept.
                ERROR_MORE_DATA => {
                    name_length = 0;
                    Value::TooLarge
                }
                code => return Err(code),
            };
            let name = String::from_utf16_lossy(&name[..name_length as usize]);
            values.push((name, value));
            index += 1;
        }
        Ok((values, more))
    }

    pub(crate) fn value(&self, name: &str) -> Result<Option<Value>, u32> {
        let name = wide(name);
        let mut data = vec![0u8; 1024];
        loop {
            let mut size = data.len() as u32;
            let mut kind = 0;
            // SAFETY: `name` is NUL-terminated and `data` holds `size` bytes.
            let status = unsafe {
                RegQueryValueExW(
                    self.0,
                    name.as_ptr(),
                    ptr::null(),
                    &mut kind,
                    data.as_mut_ptr(),
                    &mut size,
                )
            };
            match status {
                ERROR_SUCCESS => return Ok(Some(decode(kind, &data[..size as usize]))),
                ERROR_FILE_NOT_FOUND => return Ok(None),
                ERROR_MORE_DATA if size as usize > data.len() && size <= MAX_DATA_BYTES => {
                    data.resize(size as usize, 0);
                }
                ERROR_MORE_DATA => return Ok(Some(Value::TooLarge)),
                code => return Err(code),
            }
        }
    }
}

/// Opens a key, reporting a failure; a missing key is not one.
fn open(root: HKEY, path: &str, location: &str, found: &mut Inventory) -> Option<Key> {
    match Key::open(root, path) {
        Ok(key) => key,
        Err(code) => {
            found.fail(location, os_error(code));
            None
        }
    }
}

/// The text of a value; `None` when absent, unreadable (counted) or failed (reported).
fn text(key: &Key, name: &str, location: &str, found: &mut Inventory) -> Option<String> {
    match key.value(name) {
        Ok(Some(Value::Text(text))) => Some(text),
        Ok(Some(_)) => {
            found.unreadable += 1;
            None
        }
        Ok(None) => None,
        Err(code) => {
            found.fail(location, os_error(code));
            None
        }
    }
}

/// `Run`, `RunOnce` and Winlogon of the machine.
pub(super) fn machine(env: &Variables, found: &mut Inventory) {
    hive(HKEY_LOCAL_MACHINE, "HKLM", "", env, found);
}

/// `Run`, `RunOnce` and Winlogon of the loaded hive of a user.
pub(super) fn user(sid: &str, env: &Variables, found: &mut Inventory) {
    hive(
        HKEY_USERS,
        &format!(r"HKU\{sid}"),
        &format!(r"{sid}\"),
        env,
        found,
    );
}

fn hive(root: HKEY, display: &str, prefix: &str, env: &Variables, found: &mut Inventory) {
    for path in RUN_KEYS {
        let location = format!(r"{display}\{path}");
        run_key(root, &format!("{prefix}{path}"), &location, env, found);
    }

    let location = format!(r"{display}\{WINLOGON}");
    winlogon(root, &format!("{prefix}{WINLOGON}"), &location, env, found);
}

/// The programs of `Shell` and `Userinit` of one Winlogon key, if it exists.
pub(crate) fn winlogon(
    root: HKEY,
    path: &str,
    location: &str,
    env: &Variables,
    found: &mut Inventory,
) {
    let Some(key) = open(root, path, location, found) else {
        return;
    };
    for name in ["Shell", "Userinit"] {
        let Some(value) = text(&key, name, location, found) else {
            continue;
        };
        for command in programs(&value) {
            let target = env.target(command);
            found.add(
                AutostartKind::Winlogon,
                location,
                name,
                command.to_owned(),
                target,
            );
        }
    }
}

/// The commands of the values of one `Run` key, if it exists.
pub(crate) fn run_key(
    root: HKEY,
    path: &str,
    location: &str,
    env: &Variables,
    found: &mut Inventory,
) {
    let Some(key) = open(root, path, location, found) else {
        return;
    };
    match key.values() {
        Ok(values) => {
            for (name, value) in values {
                let Value::Text(command) = value else {
                    found.unreadable += 1;
                    continue;
                };
                if !command.trim().is_empty() {
                    let target = env.target(&command);
                    found.add(AutostartKind::RunKey, location, &name, command, target);
                }
            }
        }
        Err(code) => found.fail(location, os_error(code)),
    }
}

/// Winlogon runs each item of a comma separated list.
pub(crate) fn programs(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
}

/// Started with Windows, not a driver and not the copy made for one logon session.
fn is_automatic_service(start: u32, kind: u32) -> bool {
    const AUTOMATIC: u32 = 2;
    const WIN32: u32 = 0x30;
    const USER_INSTANCE: u32 = 0x80;
    start == AUTOMATIC && kind & WIN32 != 0 && kind & USER_INSTANCE == 0
}

pub(super) fn services(env: &Variables, found: &mut Inventory) {
    let root_location = format!(r"HKLM\{SERVICES}");
    let Some(services) = open(HKEY_LOCAL_MACHINE, SERVICES, &root_location, found) else {
        return;
    };
    let names = match services.subkeys() {
        Ok(names) => names,
        Err(code) => return found.fail(&root_location, os_error(code)),
    };
    for name in names {
        let location = format!(r"{root_location}\{name}");
        service(services.0, &name, &location, env, found);
    }
}

/// The automatic service `name`, a subkey of `services`; nothing for any other key.
pub(crate) fn service(
    services: HKEY,
    name: &str,
    location: &str,
    env: &Variables,
    found: &mut Inventory,
) {
    let Some(key) = open(services, name, location, found) else {
        return;
    };
    let number = |value: &str| match key.value(value) {
        Ok(Some(Value::Number(number))) => Ok(Some(number)),
        Ok(_) => Ok(None),
        Err(code) => Err(code),
    };
    let (start, kind) = match (number("Start"), number("Type")) {
        (Ok(Some(start)), Ok(Some(kind))) => (start, kind),
        (Err(code), _) | (_, Err(code)) => return found.fail(location, os_error(code)),
        // Keys without both numbers are not services.
        _ => return,
    };
    if !is_automatic_service(start, kind) {
        return;
    }
    let Some(command) = text(&key, "ImagePath", location, found) else {
        return;
    };
    let mut target = env.target(&image_path(&command));
    if target.as_ref().is_some_and(is_service_host) {
        let parameters = format!(r"{location}\Parameters");
        if let Some(key) = open(key.0, "Parameters", &parameters, found)
            && let Some(library) = text(&key, "ServiceDll", &parameters, found)
        {
            target = env.target(&quote(&library));
        }
    }
    found.add(AutostartKind::Service, location, name, command, target);
}

/// The service manager reads a path that starts with `System32` from the Windows folder.
fn image_path(command: &str) -> String {
    let relative = r"system32\";
    let trimmed = command.trim_start_matches('"');
    match trimmed.get(..relative.len()) {
        Some(head) if head.eq_ignore_ascii_case(relative) => {
            command.replacen(trimmed, &format!(r"\SystemRoot\{trimmed}"), 1)
        }
        _ => command.to_owned(),
    }
}

fn is_service_host(path: &WinPath) -> bool {
    path.file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("svchost.exe"))
}

/// A user of this PC and what is needed to read their autostarts.
#[derive(Clone)]
pub(crate) struct User {
    pub sid: String,
    /// Whether the hive is loaded in `HKEY_USERS`.
    pub loaded: bool,
    pub env: Variables,
    /// The startup folder, when the profile folder is known.
    pub startup: Option<String>,
}

/// The users with a loaded hive or a profile.
pub(crate) fn users(machine: &Variables, found: &mut Inventory) -> Vec<User> {
    let loaded: Vec<String> = match Key::open(HKEY_USERS, "") {
        Ok(Some(key)) => key.subkeys().unwrap_or_else(|code| {
            found.fail("HKU", os_error(code));
            Vec::new()
        }),
        Ok(None) => Vec::new(),
        Err(code) => {
            found.fail("HKU", os_error(code));
            Vec::new()
        }
    };
    // `.DEFAULT` is another name for the hive of the system account.
    let mut sids: Vec<String> = loaded
        .into_iter()
        .filter(|sid| sid.starts_with("S-") && !sid.ends_with("_Classes"))
        .collect();
    let loaded_count = sids.len();

    let location = format!(r"HKLM\{PROFILES}");
    let profiles = open(HKEY_LOCAL_MACHINE, PROFILES, &location, found);
    if let Some(profiles) = &profiles {
        match profiles.subkeys() {
            Ok(names) => {
                for sid in names {
                    // Accounts of people, local or from a domain or the cloud.
                    let person = sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-");
                    if person && !sids.contains(&sid) {
                        sids.push(sid);
                    }
                }
            }
            Err(code) => found.fail(&location, os_error(code)),
        }
    }

    sids.into_iter()
        .enumerate()
        .map(|(index, sid)| {
            let profile = profiles.as_ref().and_then(|profiles| {
                let location = format!(r"{location}\{sid}");
                let key = open(profiles.0, &sid, &location, found)?;
                let path = text(&key, "ProfileImagePath", &location, found)?;
                Some(machine.expand(&path))
            });
            user_details(sid, index < loaded_count, profile, machine, found)
        })
        .collect()
}

fn user_details(
    sid: String,
    loaded: bool,
    profile: Option<String>,
    machine: &Variables,
    found: &mut Inventory,
) -> User {
    let mut env = machine.clone();
    let mut startup = None;
    if let Some(profile) = profile {
        env.set("USERPROFILE", profile.clone());
        env.set("APPDATA", format!(r"{profile}\AppData\Roaming"));
        env.set("LOCALAPPDATA", format!(r"{profile}\AppData\Local"));
    }
    if loaded {
        let folders =
            format!(r"{sid}\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders");
        let location = format!(r"HKU\{folders}");
        if let Some(key) = open(HKEY_USERS, &folders, &location, found) {
            // The folders may have been moved.
            for (value, variable) in [("AppData", "APPDATA"), ("Local AppData", "LOCALAPPDATA")] {
                if let Some(path) = text(&key, value, &location, found) {
                    let path = env.expand(&path);
                    env.set(variable, path);
                }
            }
            startup =
                text(&key, "Startup", &location, found).map(|path| canonical(&env.expand(&path)));
        }
        let variables = format!(r"{sid}\Environment");
        let location = format!(r"HKU\{variables}");
        if let Some(key) = open(HKEY_USERS, &variables, &location, found) {
            for name in ["TEMP", "TMP"] {
                if let Some(path) = text(&key, name, &location, found) {
                    let path = env.expand(&path);
                    env.set(name, path);
                }
            }
        }
    }
    let startup = startup.or_else(|| {
        env.get("APPDATA")
            .map(|appdata| format!(r"{appdata}\Microsoft\Windows\Start Menu\Programs\Startup"))
    });
    User {
        sid,
        loaded,
        env,
        startup,
    }
}

/// The startup folder shared by all users.
pub(crate) fn common_startup(env: &Variables, found: &mut Inventory) -> Option<String> {
    let path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders";
    let location = format!(r"HKLM\{path}");
    open(HKEY_LOCAL_MACHINE, path, &location, found)
        .and_then(|key| text(&key, "Common Startup", &location, found))
        .or_else(|| {
            env.get("ProgramData")
                .map(|data| format!(r"{data}\Microsoft\Windows\Start Menu\Programs\Startup"))
        })
        .map(|path| canonical(&path))
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::System::Registry::{
        REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ,
    };

    use super::*;

    #[test]
    fn decodes_strings_and_numbers_and_nothing_else() {
        let text: Vec<u8> = "a b\0junk"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(decode(REG_SZ, &text), Value::Text("a b".to_owned()));
        assert_eq!(
            decode(REG_EXPAND_SZ, &text[..5]),
            Value::Text("a ".to_owned())
        );
        assert_eq!(decode(REG_DWORD, &[2, 0, 0, 0]), Value::Number(2));
        assert_eq!(decode(REG_DWORD, &[2]), Value::Other);
        assert_eq!(decode(REG_BINARY, &text), Value::Other);
        let list: Vec<u8> = "a\0b\0\0c"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(
            decode(REG_MULTI_SZ, &list),
            Value::Lines("a\nb\n\nc".to_owned())
        );
    }

    #[test]
    fn a_key_that_changes_while_it_is_listed_is_listed_again() {
        let mut stamps = [1, 2, 2, 2].into_iter();
        let mut reads = 0;
        let read = stable(
            || Ok(stamps.next().unwrap_or(2)),
            || {
                reads += 1;
                Ok(reads)
            },
        );
        assert_eq!(read, Ok(2));
        let mut stamp = 0;
        let mut reads = 0;
        let read = stable(
            || {
                stamp += 1;
                Ok(stamp)
            },
            || {
                reads += 1;
                Ok(())
            },
        );
        assert!(read.is_err());
        assert_eq!(reads, 4);
    }

    #[test]
    fn keeps_automatic_services_only() {
        for kind in [0x10, 0x20, 0x110, 0x50, 0x60] {
            assert!(is_automatic_service(2, kind), "{kind:#x}");
        }
        // Drivers, per-user instances (renamed at every logon) and services not started alone.
        for (start, kind) in [
            (2, 0x1),
            (2, 0x2),
            (2, 0xD0),
            (2, 0xE0),
            (3, 0x10),
            (0, 0x20),
        ] {
            assert!(!is_automatic_service(start, kind), "{start} {kind:#x}");
        }
    }

    #[test]
    fn splits_the_programs_of_a_winlogon_value() {
        let items: Vec<&str> = programs(r"C:\Windows\system32\userinit.exe, b.exe,").collect();
        assert_eq!(items, [r"C:\Windows\system32\userinit.exe", "b.exe"]);
    }
}
