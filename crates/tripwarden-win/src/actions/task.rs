//! Scheduled tasks are disabled: their definition stays where it is, whole.

use std::path::PathBuf;

use tripwarden_actions::Failure;
use tripwarden_core::AutostartEntry;

use super::manager::Manager;
use super::{Places, Undo, protected};
use crate::autostart::tasks::read_task;
use crate::autostart::{Inventory, variables};

/// The file of the task `path`, which is `\folder\name`.
fn file(places: &Places, path: &str) -> Result<PathBuf, Failure> {
    let names = path.strip_prefix('\\').ok_or(Failure::Refused)?;
    let mut file = places.tasks.clone();
    for name in names.split('\\') {
        if name.is_empty() || name.ends_with(['.', ' ']) || name.contains(['/', ':', '\0']) {
            return Err(Failure::Refused);
        }
        file.push(name);
    }
    Ok(file)
}

/// Checks that the task still has the action the user saw.
fn seen(places: &Places, entry: &AutostartEntry) -> Result<(), Failure> {
    let file = file(places, &entry.location)?;
    if std::fs::symlink_metadata(&file)
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    {
        return Err(Failure::AlreadyGone);
    }
    let mut found = Inventory::default();
    crate::winpath::patience::new_file();
    read_task(&file, &entry.location, &variables(), &mut found);
    match found.entries.contains(entry) {
        true => Ok(()),
        false => Err(Failure::Changed),
    }
}

/// The same checks before the undo data is read and immediately before the change.
fn check(
    places: &Places,
    manager: &mut dyn Manager,
    entry: &AutostartEntry,
) -> Result<(), Failure> {
    seen(places, entry)?;
    protected::check(entry)?;
    // A task already disabled must stay so: nothing is recorded to enable it again.
    match manager.task_enabled(&entry.location)? {
        Some(true) => Ok(()),
        _ => Err(Failure::AlreadyGone),
    }
}

pub(super) fn prepare(
    places: &Places,
    manager: &mut dyn Manager,
    entry: &AutostartEntry,
) -> Result<Undo, Failure> {
    check(places, manager, entry)?;
    Ok(Undo::Task {
        entry: entry.clone(),
    })
}

pub(super) fn remove(
    places: &Places,
    manager: &mut dyn Manager,
    entry: &AutostartEntry,
) -> Result<(), Failure> {
    check(places, manager, entry)?;
    manager.set_task_enabled(&entry.location, false)
}

pub(super) fn undo(
    places: &Places,
    manager: &mut dyn Manager,
    entry: &AutostartEntry,
) -> Result<(), Failure> {
    seen(places, entry)?;
    match manager.task_enabled(&entry.location)? {
        None => Err(Failure::AlreadyGone),
        Some(true) => Ok(()),
        Some(false) => manager.set_task_enabled(&entry.location, true),
    }
}
