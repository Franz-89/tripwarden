//! Entries of the startup folders: the shortcut or file itself goes into quarantine.

use std::io;
use std::path::Path;

use tripwarden_actions::Failure;
use tripwarden_core::{AutostartEntry, WinPath};
use windows_sys::Wdk::Storage::FileSystem::FILE_OPEN;
use windows_sys::Win32::Foundation::GENERIC_READ;
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_READ};

use super::relative::{self, Missing, Open};
use super::{Places, Undo, failure, file, protected, quarantine};
use crate::autostart::com::Com;
use crate::autostart::folders::read_folder_of;
use crate::autostart::{Inventory, users, variables};
use crate::winpath::patience::{bounded, exhausted};
use crate::winpath::{canonical, literal};

/// The path of the entry, which must be a file of a startup folder and still what the user saw.
pub(super) fn matches(places: &Places, entry: &AutostartEntry) -> Result<String, Failure> {
    let folder = WinPath::new(canonical(&entry.location));
    let known = places
        .startup
        .iter()
        .any(|startup| WinPath::new(canonical(startup)) == folder);
    let name = entry.name.as_str();
    if !known || matches!(name, "" | "." | "..") || name.contains(['\\', '/', ':', '\0']) {
        return Err(Failure::Refused);
    }
    let path = format!(r"{}\{name}", entry.location);
    // Refuses a folder that leads to the network before it is listed.
    quarantine::accepted(&WinPath::new(path.as_str()))?;
    // Held while it is read, so that it cannot be made to lead elsewhere.
    let _held = relative::parent_of(&path, Missing::Fail)?;
    let machine = variables();
    let env = users(&machine, &mut Inventory::default())
        .into_iter()
        .find(|user| {
            user.startup
                .as_ref()
                .is_some_and(|startup| WinPath::new(startup.as_str()) == folder)
        })
        .map_or(machine, |user| user.env);
    let mut found = Inventory::default();
    {
        let _com = Com::start();
        // It opens the one file of the entry: the others cannot hold up its removal. What it
        // could not read it leaves out, which must not be taken for a change.
        bounded(|| {
            let location = Path::new(&entry.location);
            read_folder_of(location, Some(&entry.name), &env, &mut found);
            Ok(())
        })
        .map_err(|error| failure(&error))?;
        if exhausted() {
            return Err(Failure::Refused);
        }
    }
    if !found.entries.contains(entry) {
        return Err(match std::fs::symlink_metadata(literal(&path)) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Failure::AlreadyGone,
            _ => Failure::Changed,
        });
    }
    protected::check(entry)?;
    Ok(path)
}

pub(super) fn prepare(places: &Places, entry: &AutostartEntry) -> Result<Undo, Failure> {
    let path = matches(places, entry)?;
    let (above, name) = relative::parent_of(&path, Missing::Fail)?;
    let how = Open {
        access: GENERIC_READ,
        share: FILE_SHARE_READ | FILE_SHARE_DELETE,
        disposition: FILE_OPEN,
        options: 0,
    };
    let mut file = relative::open_in(above.last(), name, &how).map_err(|error| failure(&error))?;
    if relative::redirects(&file)? {
        return Err(Failure::Changed);
    }
    let (sha256, _) = file::digest(&mut file)?;
    quarantine::prepare(&WinPath::new(path), sha256)
}
