//! Services are disabled, never deleted.

use tripwarden_actions::Failure;
use tripwarden_core::AutostartEntry;
use windows_sys::Win32::System::Registry::KEY_ENUMERATE_SUB_KEYS;

use super::manager::Manager;
use super::{Places, Undo, protected, registry};
use crate::autostart::registry::{SERVICES, service};
use crate::autostart::{Inventory, variables};

const AUTOMATIC: u32 = 2;
const DISABLED: u32 = 4;

/// The start type of the service of `entry`, which must still be what the user saw and start by
/// itself.
fn current(
    places: &Places,
    manager: &mut dyn Manager,
    entry: &AutostartEntry,
) -> Result<u32, Failure> {
    let name = entry.name.as_str();
    let location = format!(r"HKLM\{SERVICES}\{name}");
    if name.is_empty() || name.contains(['\\', '/', '\0']) || entry.location != location {
        return Err(Failure::Refused);
    }
    let start = match manager.service_start(name)? {
        None | Some(DISABLED) => return Err(Failure::AlreadyGone),
        Some(start) => start,
    };
    let services = registry::open(&places.machine, SERVICES, KEY_ENUMERATE_SUB_KEYS, false)?
        .ok_or(Failure::AlreadyGone)?;
    let mut found = Inventory::default();
    service(services.0, name, &location, &variables(), &mut found);
    if !found.entries.contains(entry) {
        return Err(Failure::Changed);
    }
    protected::check(entry)?;
    Ok(start)
}

pub(super) fn prepare(
    places: &Places,
    manager: &mut dyn Manager,
    entry: &AutostartEntry,
) -> Result<Undo, Failure> {
    Ok(Undo::Service {
        name: entry.name.clone(),
        start: current(places, manager, entry)?,
    })
}

pub(super) fn remove(
    places: &Places,
    manager: &mut dyn Manager,
    entry: &AutostartEntry,
) -> Result<(), Failure> {
    current(places, manager, entry)?;
    manager.set_service_start(&entry.name, DISABLED)
}

pub(super) fn undo(manager: &mut dyn Manager, name: &str, start: u32) -> Result<(), Failure> {
    // Only an automatic service is ever disabled here.
    if start != AUTOMATIC {
        return Err(Failure::Refused);
    }
    match manager.service_start(name)? {
        None => Err(Failure::AlreadyGone),
        Some(current) if current == start => Ok(()),
        Some(DISABLED) => manager.set_service_start(name, start),
        Some(_) => Err(Failure::Changed),
    }
}
