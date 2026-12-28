//! Which entries are Windows' own and are never removed.

use std::path::Path;

use tripwarden_actions::Failure;
use tripwarden_core::{AutostartEntry, AutostartKind, Signature, WinPath};
use tripwarden_quarantine::MAX_FILE_BYTES;

use super::{failure, file};
use crate::file_facts::signature_of;
use crate::winpath::{is_local, literal};

/// Programs of Windows that run whatever their command line says: an entry that starts one of
/// them is not Windows' own for that reason.
const INTERPRETERS: [&str; 10] = [
    "cmd",
    "powershell",
    "pwsh",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "conhost",
    "msiexec",
];
/// The tasks of Windows run its libraries with `rundll32` and alike, but no script.
const SCRIPT_HOSTS: usize = 6;

/// Refuses an entry that runs a program signed by Microsoft, unless that program only runs what
/// it is told to. Tasks in the folder of Microsoft are refused unless they run a script host or
/// a program that is not Microsoft's.
pub(super) fn check(entry: &AutostartEntry) -> Result<(), Failure> {
    let of_microsoft = entry.kind == AutostartKind::ScheduledTask
        && entry
            .location
            .get(..11)
            .is_some_and(|head| head.eq_ignore_ascii_case(r"\Microsoft\"));
    let Some(target) = &entry.target else {
        // A task that only names a component cannot be judged: in that folder it stays.
        return match of_microsoft {
            true => Err(Failure::Refused),
            false => Ok(()),
        };
    };
    let trusted: &[&str] = match of_microsoft {
        true => &INTERPRETERS[..SCRIPT_HOSTS],
        false => &INTERPRETERS,
    };
    let name = target.file_name().unwrap_or_default().to_ascii_lowercase();
    let interpreter = trusted.contains(&name.strip_suffix(".exe").unwrap_or(&name));
    match !interpreter && microsoft_signed(target)? {
        true => Err(Failure::Refused),
        false => Ok(()),
    }
}

/// `false` also when there is no file to look at, as for what a removed program left behind.
/// `Refused` when another holds the file, so that it cannot be judged.
fn microsoft_signed(target: &WinPath) -> Result<bool, Failure> {
    if target.lossy || !is_local(&target.text) {
        return Ok(false);
    }
    let path = literal(&target.text);
    let mut file = match file::open_to_read(&path) {
        Ok(file) => file,
        Err(error) => {
            return match failure(&error) {
                Failure::Refused => Err(Failure::Refused),
                _ => Ok(false),
            };
        }
    };
    // Checking a signature reads the whole file: nothing of Windows is that large.
    Ok(file::size(&file).is_ok_and(|size| size <= MAX_FILE_BYTES)
        && signature_of(Path::new(&path), &mut file) == Some(Signature::Microsoft))
}
