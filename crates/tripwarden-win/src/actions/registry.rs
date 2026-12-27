//! Removing and putting back values of `Run` keys and Winlogon.
//!
//! No registry link is followed: a user can make a key of theirs lead anywhere, and this program
//! would then write there with far more rights than theirs.

use std::ptr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use tripwarden_actions::Failure;
use tripwarden_core::AutostartEntry;
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::System::Registry::NtCreateKey;
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_INVALID_NAME, ERROR_MORE_DATA, ERROR_SUCCESS, OBJ_CASE_INSENSITIVE,
    OBJ_OPENLINK, RtlNtStatusToDosError, UNICODE_STRING,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_QUERY_VALUE, KEY_SET_VALUE,
    KEY_WOW64_64KEY, REG_EXPAND_SZ, REG_LINK, REG_OPTION_NON_VOLATILE, REG_OPTION_OPEN_LINK,
    REG_SZ, RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};

use super::{Places, Undo, protected, win32};
use crate::autostart::registry::{RUN_KEYS, WINLOGON, programs, run_key, wide, winlogon};
use crate::autostart::{Inventory, Variables, users, variables};

/// Largest value kept to be put back.
const MAX_VALUE_BYTES: u32 = 256 * 1024;

/// A root of the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hive {
    LocalMachine,
    Users,
    CurrentUser,
}

/// Where the keys of an entry are: below `prefix` in `hive`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryPlace {
    pub hive: Hive,
    /// A key path, empty for the root itself.
    pub prefix: String,
}

impl RegistryPlace {
    pub(super) fn root(&self) -> HKEY {
        match self.hive {
            Hive::LocalMachine => HKEY_LOCAL_MACHINE,
            Hive::Users => HKEY_USERS,
            Hive::CurrentUser => HKEY_CURRENT_USER,
        }
    }

    pub(super) fn path(&self, below: &str) -> String {
        match self.prefix.as_str() {
            "" => below.to_owned(),
            prefix => format!(r"{prefix}\{below}"),
        }
    }
}

/// A value as the registry holds it: its type and its bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Raw {
    kind: u32,
    #[serde(serialize_with = "to_hex", deserialize_with = "from_hex")]
    data: Vec<u8>,
}

impl Raw {
    /// The text of a string value, up to its first NUL.
    fn text(&self) -> Option<String> {
        if !matches!(self.kind, REG_SZ | REG_EXPAND_SZ) {
            return None;
        }
        let units: Vec<u16> = self
            .data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&unit| u16::from_le_bytes(unit))
            .take_while(|&unit| unit != 0)
            .collect();
        Some(String::from_utf16_lossy(&units))
    }
}

fn to_hex<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    let text: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    serializer.serialize_str(&text)
}

fn from_hex<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
    let text = String::deserialize(deserializer)?;
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    let digit = |byte: u8| char::from(byte).to_digit(16);
    pairs
        .iter()
        .map(|&[high, low]| u8::try_from(digit(high)? * 16 + digit(low)?).ok())
        .collect::<Option<Vec<u8>>>()
        .filter(|_| rest.is_empty())
        .ok_or_else(|| de::Error::custom("expected pairs of hexadecimal digits"))
}

/// An open key.
pub(super) struct Key(pub(super) HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: opened or created by this module and closed only here.
        unsafe { RegCloseKey(self.0) };
    }
}

impl Key {
    /// The value `name`; `None` when there is none.
    fn value(&self, name: &str) -> Result<Option<Raw>, Failure> {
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
                ERROR_SUCCESS => {
                    data.truncate(size as usize);
                    return Ok(Some(Raw { kind, data }));
                }
                ERROR_FILE_NOT_FOUND => return Ok(None),
                ERROR_MORE_DATA if size as usize > data.len() && size <= MAX_VALUE_BYTES => {
                    data.resize(size as usize, 0);
                }
                // Too large to be kept, so it is not removed either.
                ERROR_MORE_DATA => return Err(Failure::Refused),
                code => return Err(win32(code)),
            }
        }
    }

    fn set(&self, name: &str, value: &Raw) -> Result<(), Failure> {
        let name = wide(name);
        let size = u32::try_from(value.data.len()).map_err(|_| Failure::Refused)?;
        // SAFETY: `name` is NUL-terminated and `data` holds `size` bytes.
        let status = unsafe {
            RegSetValueExW(
                self.0,
                name.as_ptr(),
                0,
                value.kind,
                value.data.as_ptr(),
                size,
            )
        };
        match status {
            ERROR_SUCCESS => Ok(()),
            code => Err(win32(code)),
        }
    }

    fn delete(&self, name: &str) -> Result<(), Failure> {
        let name = wide(name);
        // SAFETY: `name` is NUL-terminated.
        match unsafe { RegDeleteValueW(self.0, name.as_ptr()) } {
            ERROR_SUCCESS => Ok(()),
            code => Err(win32(code)),
        }
    }
}

#[cfg(test)]
type BeforeCreate = Box<dyn Fn(&str)>;

#[cfg(test)]
thread_local! {
    /// What a test does after a key was not found and before it is made.
    pub(super) static BEFORE_CREATE: std::cell::RefCell<Option<BeforeCreate>> =
        const { std::cell::RefCell::new(None) };
}

/// Makes the key `name` below `parent`, or opens what has appeared there meanwhile; a link is
/// opened itself, never followed, so that nothing is made where it leads. The Win32 call has no
/// such choice.
fn create_unfollowed(parent: HKEY, name: &str, access: u32, key: &mut HKEY) -> u32 {
    let mut units: Vec<u16> = name.encode_utf16().collect();
    let Ok(length) = u16::try_from(units.len() * 2) else {
        return ERROR_INVALID_NAME;
    };
    let object = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: units.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent,
        ObjectName: &object,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_OPENLINK,
        SecurityDescriptor: ptr::null(),
        SecurityQualityOfService: ptr::null(),
    };
    // SAFETY: `parent` is a key this module opened; every pointer outlives the call.
    let status = unsafe {
        NtCreateKey(
            key,
            access,
            &attributes,
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            ptr::null_mut(),
        )
    };
    match status {
        0.. => ERROR_SUCCESS,
        // SAFETY: translates a status into a Win32 code.
        _ => unsafe { RtlNtStatusToDosError(status) },
    }
}

/// Opens a key one name at a time, refusing links; `None` when it is not there. With `create`
/// what is missing is made, except directly under the root, where only Windows makes keys.
pub(super) fn open(
    place: &RegistryPlace,
    below: &str,
    access: u32,
    create: bool,
) -> Result<Option<Key>, Failure> {
    let path = place.path(below);
    let access = access | KEY_QUERY_VALUE | KEY_WOW64_64KEY;
    let mut current: Option<Key> = None;
    for (index, part) in path.split('\\').enumerate() {
        let parent = current.as_ref().map_or_else(|| place.root(), |key| key.0);
        let name = wide(part);
        let mut key: HKEY = ptr::null_mut();
        // SAFETY: `name` is NUL-terminated and `key` receives the handle.
        let mut status = unsafe {
            RegOpenKeyExW(
                parent,
                name.as_ptr(),
                REG_OPTION_OPEN_LINK,
                access,
                &mut key,
            )
        };
        if status == ERROR_FILE_NOT_FOUND && create && index > 0 {
            #[cfg(test)]
            BEFORE_CREATE.with_borrow(|run| run.iter().for_each(|run| run(part)));
            status = create_unfollowed(parent, part, access, &mut key);
        }
        match status {
            ERROR_SUCCESS => {}
            ERROR_FILE_NOT_FOUND => return Ok(None),
            code => return Err(win32(code)),
        }
        let key = Key(key);
        if key
            .value("SymbolicLinkValue")?
            .is_some_and(|value| value.kind == REG_LINK)
        {
            return Err(Failure::Changed);
        }
        current = Some(key);
    }
    Ok(current)
}

/// What the location of an entry names: the place, the account, and the key below the account.
struct Location<'a> {
    place: &'a RegistryPlace,
    sid: Option<&'a str>,
    key: &'a str,
}

impl Location<'_> {
    /// The path below the root of the place.
    fn below(&self) -> String {
        match self.sid {
            Some(sid) => format!(r"{sid}\{}", self.key),
            None => self.key.to_owned(),
        }
    }

    /// The environment in which the commands of this account run.
    fn variables(&self) -> Variables {
        let machine = variables();
        let Some(sid) = self.sid else { return machine };
        users(&machine, &mut Inventory::default())
            .into_iter()
            .find(|user| user.sid.eq_ignore_ascii_case(sid))
            .map_or(machine, |user| user.env)
    }
}

fn location<'a>(places: &'a Places, location: &'a str) -> Result<Location<'a>, Failure> {
    if location.contains('\0') {
        return Err(Failure::Refused);
    }
    if let Some(key) = location.strip_prefix(r"HKLM\") {
        return Ok(Location {
            place: &places.machine,
            sid: None,
            key,
        });
    }
    let (sid, key) = location
        .strip_prefix(r"HKU\")
        .and_then(|rest| rest.split_once('\\'))
        .filter(|(sid, _)| sid.starts_with("S-"))
        .ok_or(Failure::Refused)?;
    Ok(Location {
        place: &places.users,
        sid: Some(sid),
        key,
    })
}

/// Fails when the location is in the hive of an account that is not loaded: what is in it is
/// still there, though it cannot be seen.
fn loaded(at: &Location) -> Result<(), Failure> {
    let Some(sid) = at.sid else { return Ok(()) };
    open(at.place, sid, KEY_QUERY_VALUE, false)?
        .map(|_| ())
        .ok_or(Failure::Other(ERROR_FILE_NOT_FOUND as i32))
}

/// The location of a `Run` entry, only if it is one of the keys Windows runs.
fn run_location<'a>(places: &'a Places, at: &'a str) -> Result<Location<'a>, Failure> {
    let found = location(places, at)?;
    RUN_KEYS
        .iter()
        .any(|key| key.eq_ignore_ascii_case(found.key))
        .then_some(found)
        .ok_or(Failure::Refused)
}

/// The value of a `Run` entry, which must still be what the user saw.
fn run_value(places: &Places, entry: &AutostartEntry) -> Result<(Key, Raw), Failure> {
    let at = run_location(places, &entry.location)?;
    // A name with a NUL would be cut, and another value removed.
    if entry.name.contains('\0') {
        return Err(Failure::Refused);
    }
    loaded(&at)?;
    let below = at.below();
    let key = open(at.place, &below, KEY_SET_VALUE, false)?.ok_or(Failure::AlreadyGone)?;
    let value = key.value(&entry.name)?.ok_or(Failure::AlreadyGone)?;
    let mut found = Inventory::default();
    // Read through the key that is held: by its path a link could be followed.
    run_key(key.0, "", &entry.location, &at.variables(), &mut found);
    if !found.entries.contains(entry) {
        return Err(Failure::Changed);
    }
    protected::check(entry)?;
    Ok((key, value))
}

pub(super) fn prepare_run(places: &Places, entry: &AutostartEntry) -> Result<Undo, Failure> {
    let (_, value) = run_value(places, entry)?;
    Ok(Undo::RunKey {
        location: entry.location.clone(),
        name: entry.name.clone(),
        value,
    })
}

pub(super) fn remove_run(
    places: &Places,
    entry: &AutostartEntry,
    prepared: &Raw,
) -> Result<(), Failure> {
    let (key, value) = run_value(places, entry)?;
    // Byte for byte what was kept, or the copy would not give it back.
    if value != *prepared {
        return Err(Failure::Changed);
    }
    key.delete(&entry.name)
}

pub(super) fn undo_run(places: &Places, at: &str, name: &str, value: &Raw) -> Result<(), Failure> {
    let at = run_location(places, at)?;
    // The hive of a user who has signed out is not there: that is not "already gone".
    loaded(&at)?;
    let key = open(at.place, &at.below(), KEY_SET_VALUE, true)?
        .ok_or(Failure::Other(ERROR_FILE_NOT_FOUND as i32))?;
    match key.value(name)? {
        Some(current) if current == *value => Ok(()),
        Some(_) => Err(Failure::Changed),
        None => key.set(name, value),
    }
}

fn winlogon_location<'a>(
    places: &'a Places,
    at: &'a str,
    name: &str,
) -> Result<Location<'a>, Failure> {
    let found = location(places, at)?;
    (found.key.eq_ignore_ascii_case(WINLOGON) && matches!(name, "Shell" | "Userinit"))
        .then_some(found)
        .ok_or(Failure::Refused)
}

/// Whether an item of `Shell` or `Userinit` is the one Windows sets.
fn is_default(name: &str, item: &str, windows: &str) -> bool {
    let item = item
        .trim_matches('"')
        .to_lowercase()
        .replace("%systemroot%", windows)
        .replace("%windir%", windows);
    let (file, folder) = match name {
        "Shell" => ("explorer.exe", windows.to_owned()),
        _ => ("userinit.exe", format!(r"{windows}\system32")),
    };
    item == file || item == format!(r"{folder}\{file}")
}

/// The value of `Shell` or `Userinit` without the item `removed`, with the program Windows sets
/// there, so that it is never empty.
fn without(name: &str, value: &str, removed: &str, windows: &str) -> String {
    let mut items: Vec<String> = programs(value)
        .filter(|&item| item != removed)
        .map(str::to_owned)
        .collect();
    let lower = windows.to_lowercase();
    if !items.iter().any(|item| is_default(name, item, &lower)) {
        let default = match name {
            "Shell" => "explorer.exe".to_owned(),
            _ => format!(r"{windows}\system32\userinit.exe"),
        };
        items.insert(0, default);
    }
    match name {
        "Shell" => items.join(", "),
        // Windows writes this one with a comma at the end.
        _ => format!("{},", items.join(",")),
    }
}

/// The value holding a Winlogon entry, and the value it becomes without it.
fn winlogon_values(places: &Places, entry: &AutostartEntry) -> Result<(Key, Raw, Raw), Failure> {
    let at = winlogon_location(places, &entry.location, &entry.name)?;
    let windows = places.windows.to_string_lossy();
    if is_default(&entry.name, &entry.command, &windows.to_lowercase()) {
        return Err(Failure::Refused);
    }
    loaded(&at)?;
    let below = at.below();
    let key = open(at.place, &below, KEY_SET_VALUE, false)?.ok_or(Failure::AlreadyGone)?;
    let before = key.value(&entry.name)?.ok_or(Failure::AlreadyGone)?;
    let text = before.text().ok_or(Failure::Changed)?;
    // Written back from this text, the other items would be changed.
    if text.contains(char::REPLACEMENT_CHARACTER) {
        return Err(Failure::Refused);
    }
    let mut found = Inventory::default();
    winlogon(key.0, "", &entry.location, &at.variables(), &mut found);
    if !found.entries.contains(entry) {
        return Err(match programs(&text).any(|item| item == entry.command) {
            true => Failure::Changed,
            false => Failure::AlreadyGone,
        });
    }
    protected::check(entry)?;
    let new = without(&entry.name, &text, &entry.command, &windows);
    let after = Raw {
        kind: before.kind,
        data: wide(&new).iter().flat_map(|u| u.to_le_bytes()).collect(),
    };
    Ok((key, before, after))
}

pub(super) fn prepare_winlogon(places: &Places, entry: &AutostartEntry) -> Result<Undo, Failure> {
    let (_, before, after) = winlogon_values(places, entry)?;
    Ok(Undo::Winlogon {
        location: entry.location.clone(),
        name: entry.name.clone(),
        before,
        after,
    })
}

pub(super) fn remove_winlogon(
    places: &Places,
    entry: &AutostartEntry,
    prepared_before: &Raw,
    prepared_after: &Raw,
) -> Result<(), Failure> {
    let (key, before, after) = winlogon_values(places, entry)?;
    if before != *prepared_before || after != *prepared_after {
        return Err(Failure::Changed);
    }
    key.set(&entry.name, &after)
}

pub(super) fn undo_winlogon(
    places: &Places,
    at: &str,
    name: &str,
    before: &Raw,
    after: &Raw,
) -> Result<(), Failure> {
    let at = winlogon_location(places, at, name)?;
    let key = open(at.place, &at.below(), KEY_SET_VALUE, false)?
        .ok_or(Failure::Other(ERROR_FILE_NOT_FOUND as i32))?;
    match key.value(name)? {
        Some(current) if current == *before => Ok(()),
        Some(current) if current == *after => key.set(name, before),
        _ => Err(Failure::Changed),
    }
}
