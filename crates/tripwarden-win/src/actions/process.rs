//! Ending one process, verified on the same handle that ends it.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use tripwarden_actions::Failure;
use tripwarden_core::ProcessKey;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, FILETIME, GetLastError, HANDLE, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Threading::{
    GetProcessInformation, GetProcessTimes, IsProcessCritical, OpenProcess,
    PROCESS_PROTECTION_LEVEL_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    PROCESS_TERMINATE, PROTECTION_LEVEL_NONE, ProcessProtectionLevelInfo, TerminateProcess,
    WaitForSingleObject,
};

use super::win32;
use crate::collector::Running;
use crate::event::filetime_to_unix_ms;
use crate::process_table::running_processes;

/// Longest wait for a terminated process to end.
const WAIT_MS: u32 = 5_000;
/// A start reported by the event trace is within microseconds of the creation time, which can
/// fall in the next millisecond.
const TOLERANCE_MS: u64 = 1;
/// The exit code of a process ended here.
const EXIT_CODE: u32 = 1;

/// Ends the process `key`, unless it is not the one the user saw, Windows needs it, it is
/// protected, or it is this program or one that started it.
pub(super) fn terminate(key: ProcessKey) -> Result<(), Failure> {
    // The idle process and the system itself.
    if matches!(key.pid, 0 | 4) || key.pid == std::process::id() {
        return Err(Failure::Refused);
    }
    let access = PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
    // SAFETY: no pointers; the handle returned is owned below.
    let handle = unsafe { OpenProcess(access, 0, key.pid) };
    if handle.is_null() {
        // SAFETY: the error of the call above.
        return Err(match unsafe { GetLastError() } {
            ERROR_INVALID_PARAMETER => Failure::AlreadyGone,
            code => win32(code),
        });
    }
    // SAFETY: a handle just opened, closed only by this owner.
    let process = unsafe { OwnedHandle::from_raw_handle(handle) };
    let handle = process.as_raw_handle();

    let created = creation_ms(handle)?;
    if created.abs_diff(key.started.0) > TOLERANCE_MS {
        return Err(Failure::Changed);
    }
    if ended(handle, 0) == WAIT_OBJECT_0 {
        return Err(Failure::AlreadyGone);
    }
    if is_critical(handle)? || is_protected(handle)? {
        return Err(Failure::Refused);
    }
    if is_ancestor(&running_processes(), std::process::id(), key.pid) {
        return Err(Failure::Refused);
    }
    // SAFETY: the handle is open with the right to terminate.
    if unsafe { TerminateProcess(handle, EXIT_CODE) } == 0 {
        // SAFETY: the error of the call above.
        let code = unsafe { GetLastError() };
        // A process that is ending refuses to be ended again.
        return match ended(handle, WAIT_MS) {
            WAIT_OBJECT_0 => Err(Failure::AlreadyGone),
            _ if code == ERROR_ACCESS_DENIED => Err(Failure::Refused),
            _ => Err(win32(code)),
        };
    }
    match ended(handle, WAIT_MS) {
        WAIT_OBJECT_0 => Ok(()),
        _ => Err(Failure::Other(WAIT_TIMEOUT as i32)),
    }
}

fn ended(process: HANDLE, limit_ms: u32) -> u32 {
    // SAFETY: the handle is open with the right to wait on it.
    unsafe { WaitForSingleObject(process, limit_ms) }
}

fn last_error() -> Failure {
    // SAFETY: reads the error of the call that just failed on this thread.
    win32(unsafe { GetLastError() })
}

fn creation_ms(process: HANDLE) -> Result<i64, Failure> {
    let mut creation = FILETIME::default();
    let (mut exit, mut kernel, mut user) = (creation, creation, creation);
    // SAFETY: the handle is open and the four outputs are valid.
    if unsafe { GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user) } == 0 {
        return Err(last_error());
    }
    let ticks = (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime);
    Ok(filetime_to_unix_ms(ticks as i64))
}

fn is_critical(process: HANDLE) -> Result<bool, Failure> {
    let mut critical = 0;
    // SAFETY: the handle is open and `critical` receives one value.
    if unsafe { IsProcessCritical(process, &mut critical) } == 0 {
        return Err(last_error());
    }
    Ok(critical != 0)
}

fn is_protected(process: HANDLE) -> Result<bool, Failure> {
    let mut level = PROCESS_PROTECTION_LEVEL_INFORMATION::default();
    // SAFETY: the structure is the one of this class, with its size.
    let done = unsafe {
        GetProcessInformation(
            process,
            ProcessProtectionLevelInfo,
            (&raw mut level).cast(),
            size_of::<PROCESS_PROTECTION_LEVEL_INFORMATION>() as u32,
        )
    };
    if done == 0 {
        return Err(last_error());
    }
    Ok(level.ProtectionLevel != PROTECTION_LEVEL_NONE)
}

/// Whether `pid` started `of`, directly or through others. A parent that was created after its
/// child is a later holder of the pid, not the parent.
pub(super) fn is_ancestor(running: &[Running], of: u32, pid: u32) -> bool {
    let find = |pid| running.iter().find(|process| process.key.pid == pid);
    let mut child = find(of);
    // No chain is longer than the list: a longer walk would be a loop.
    for _ in 0..running.len() {
        let Some(process) = child else { break };
        let parent = process
            .parent_pid
            .and_then(find)
            .filter(|parent| parent.key.started <= process.key.started);
        if parent.is_some_and(|parent| parent.key.pid == pid) {
            return true;
        }
        child = parent;
    }
    false
}
