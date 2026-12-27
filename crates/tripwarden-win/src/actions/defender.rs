//! Removing an exclusion of Defender and turning its real-time protection on.
//!
//! What is set is read from the registry; it is changed through `MSFT_MpPreference`. What the
//! policy of an organisation sets is left alone.

use tripwarden_actions::Failure;
use tripwarden_core::ExclusionKind;

use super::manager::Manager;
use super::{Places, Undo, win32};
use crate::autostart::registry::{Key, Value};
use crate::defender::{DEFENDER_KEY, POLICY_KEY};

const REAL_TIME: &str = "Real-Time Protection";

/// The key `below` the machine place, `None` when there is none.
fn key(places: &Places, below: &str) -> Result<Option<Key>, Failure> {
    Key::open(places.machine.root(), &places.machine.path(below)).map_err(win32)
}

fn number(places: &Places, below: &str, name: &str) -> Result<Option<u32>, Failure> {
    Ok(match key(places, below)? {
        Some(key) => match key.value(name).map_err(win32)? {
            Some(Value::Number(number)) => Some(number),
            _ => None,
        },
        None => None,
    })
}

/// The exclusion `value` below the Defender key `base`, spelled as it is there.
fn listed(
    places: &Places,
    base: &str,
    kind: ExclusionKind,
    value: &str,
) -> Result<Option<String>, Failure> {
    let folder = match kind {
        ExclusionKind::Path => "Paths",
        ExclusionKind::Extension => "Extensions",
        ExclusionKind::Process => "Processes",
    };
    let Some(key) = key(places, &format!(r"{base}\Exclusions\{folder}"))? else {
        return Ok(None);
    };
    let lower = value.to_lowercase();
    Ok(key
        .values()
        .map_err(win32)?
        .into_iter()
        .map(|(name, _)| name)
        .find(|name| !name.is_empty() && name.to_lowercase() == lower))
}

pub(super) fn prepare(places: &Places, kind: ExclusionKind, value: &str) -> Result<Undo, Failure> {
    if listed(places, POLICY_KEY, kind, value)?.is_some() {
        return Err(Failure::Managed);
    }
    let value = listed(places, DEFENDER_KEY, kind, value)?.ok_or(Failure::AlreadyGone)?;
    Ok(Undo::Exclusion {
        exclusion: kind,
        value,
    })
}

pub(super) fn remove(
    places: &Places,
    manager: &mut dyn Manager,
    kind: ExclusionKind,
    value: &str,
) -> Result<(), Failure> {
    prepare(places, kind, value)?;
    manager.remove_exclusion(kind, value)?;
    // Tamper protection can ignore a change without an error.
    match listed(places, DEFENDER_KEY, kind, value)? {
        Some(_) => Err(Failure::Refused),
        None => Ok(()),
    }
}

pub(super) fn undo(
    places: &Places,
    manager: &mut dyn Manager,
    kind: ExclusionKind,
    value: &str,
) -> Result<(), Failure> {
    if listed(places, DEFENDER_KEY, kind, value)?.is_some() {
        return Ok(());
    }
    if listed(places, POLICY_KEY, kind, value)?.is_some() {
        return Err(Failure::Managed);
    }
    manager.add_exclusion(kind, value)?;
    match listed(places, DEFENDER_KEY, kind, value)? {
        Some(_) => Ok(()),
        None => Err(Failure::Refused),
    }
}

/// Fails when a policy keeps Defender or its real-time protection off.
pub(super) fn check_enable(places: &Places) -> Result<(), Failure> {
    let real_time = format!(r"{POLICY_KEY}\{REAL_TIME}");
    if number(places, POLICY_KEY, "DisableAntiSpyware")? == Some(1)
        || number(places, &real_time, "DisableRealtimeMonitoring")? == Some(1)
    {
        return Err(Failure::Managed);
    }
    Ok(())
}

pub(super) fn enable(places: &Places, manager: &mut dyn Manager) -> Result<(), Failure> {
    check_enable(places)?;
    manager.enable_real_time()?;
    let local = format!(r"{DEFENDER_KEY}\{REAL_TIME}");
    match number(places, &local, "DisableRealtimeMonitoring")? {
        Some(1) => Err(Failure::Refused),
        _ => Ok(()),
    }
}
