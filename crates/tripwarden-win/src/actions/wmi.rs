//! A permanent WMI subscription is stopped by deleting the binding of its filter to its
//! consumer. Both stay, so the binding can be made again.

use serde::{Deserialize, Serialize};
use tripwarden_actions::Failure;
use tripwarden_core::AutostartEntry;

use super::Undo;
use super::manager::Manager;
use crate::autostart::variables;
use crate::autostart::wmi::entry as entry_of;

/// One `__FilterToConsumerBinding`: what it joins and how.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Binding {
    /// Its own object path.
    pub path: String,
    pub filter: String,
    pub consumer: String,
    pub delivery_qos: Option<i32>,
    pub deliver_synchronously: Option<bool>,
    pub maintain_security_context: Option<bool>,
    pub slow_down_providers: Option<bool>,
}

impl Binding {
    fn joins(&self, other: &Self) -> bool {
        self.filter.eq_ignore_ascii_case(&other.filter)
            && self.consumer.eq_ignore_ascii_case(&other.consumer)
    }

    /// Whether the consumer of the binding is the object of the entry at `location`.
    fn of(&self, location: &str) -> bool {
        // Both may be written as `[\\server\]root\subscription:Class.Name="..."`.
        fn object(path: &str) -> &str {
            let lower = path.to_ascii_lowercase();
            let prefix = r"root\subscription:";
            lower
                .find(prefix)
                .map_or(path, |at| &path[at + prefix.len()..])
        }
        let split = |path: &str| {
            object(path)
                .split_once('.')
                // WMI takes names without regard to case.
                .map(|(class, key)| (class.to_ascii_lowercase(), key.to_lowercase()))
        };
        split(&self.consumer).is_some_and(|consumer| Some(consumer) == split(location))
    }
}

/// Checks that the consumer is still the one the user saw, and gives its bindings.
fn bindings(manager: &mut dyn Manager, entry: &AutostartEntry) -> Result<Vec<Binding>, Failure> {
    let env = variables();
    let mut found = false;
    let mut same_place = false;
    for consumer in manager.consumers()? {
        let (mut seen, program) = entry_of(&consumer);
        seen.target = program.and_then(|program| env.target(&program));
        same_place |= seen.location == entry.location;
        // The log of the service manager, which every Windows has.
        if seen == *entry {
            if consumer.class == "NTEventLogEventConsumer"
                && consumer.name == "SCM Event Log Consumer"
            {
                return Err(Failure::Refused);
            }
            found = true;
        }
    }
    if !found {
        return Err(match same_place {
            true => Failure::Changed,
            false => Failure::AlreadyGone,
        });
    }
    let mut bindings = manager.bindings()?;
    bindings.retain(|binding| binding.of(&entry.location));
    Ok(bindings)
}

pub(super) fn prepare(manager: &mut dyn Manager, entry: &AutostartEntry) -> Result<Undo, Failure> {
    let bindings = bindings(manager, entry)?;
    if bindings.is_empty() {
        return Err(Failure::AlreadyGone);
    }
    Ok(Undo::Wmi {
        entry: entry.clone(),
        bindings,
    })
}

pub(super) fn remove(
    manager: &mut dyn Manager,
    entry: &AutostartEntry,
    prepared: &[Binding],
) -> Result<(), Failure> {
    let current = bindings(manager, entry)?;
    if current != prepared {
        return Err(Failure::Changed);
    }
    for (done, binding) in current.iter().enumerate() {
        if let Err(failure) = manager.unbind(binding) {
            // A failed action leaves things as they were.
            for removed in &current[..done] {
                let _ = manager.bind(removed);
            }
            return Err(failure);
        }
    }
    Ok(())
}

pub(super) fn undo(
    manager: &mut dyn Manager,
    entry: &AutostartEntry,
    prepared: &[Binding],
) -> Result<(), Failure> {
    let current = bindings(manager, entry)?;
    for binding in prepared {
        if !binding.of(&entry.location) {
            return Err(Failure::Refused);
        }
        if !current.iter().any(|existing| existing.joins(binding)) {
            manager.bind(binding)?;
        }
    }
    Ok(())
}
