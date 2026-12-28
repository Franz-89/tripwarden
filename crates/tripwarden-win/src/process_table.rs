//! Tracks active and recently exited processes so PIDs can be resolved to [`ProcessKey`]s.

use std::collections::HashMap;

use tripwarden_core::{ProcessKey, Timestamp};

#[cfg(windows)]
use crate::collector::Running;

/// How long an exited process is kept for child start events delivered late (10 seconds).
pub const ENDED_RETENTION_MS: i64 = 10_000;

/// Maps OS process identifiers to [`ProcessKey`]s across start, exit, and PID reuse.
#[derive(Debug, Default)]
pub struct ProcessTable {
    active: HashMap<u32, ProcessKey>,
    ended: HashMap<u32, (ProcessKey, Timestamp)>,
}

impl ProcessTable {
    /// Creates a table seeded with an initial snapshot of running processes.
    pub fn new(initial: impl IntoIterator<Item = ProcessKey>) -> Self {
        let mut table = Self::default();
        table.seed(initial);
        table
    }

    /// Adds the processes of a snapshot; an entry with the same pid is replaced only by a newer one.
    pub fn seed(&mut self, snapshot: impl IntoIterator<Item = ProcessKey>) {
        for key in snapshot {
            let entry = self.active.entry(key.pid).or_insert(key);
            if entry.started < key.started {
                *entry = key;
            }
        }
    }

    /// Records a process start and returns its key alongside the resolved parent key (if known).
    pub fn start(
        &mut self,
        pid: u32,
        parent_pid: Option<u32>,
        at: Timestamp,
    ) -> (ProcessKey, Option<ProcessKey>) {
        let parent = parent_pid.and_then(|ppid| self.lookup(ppid, at));
        let key = ProcessKey { pid, started: at };
        self.active.insert(pid, key);
        self.prune(at);
        (key, parent)
    }

    /// Records a process exit, returning its [`ProcessKey`] if the process was known.
    pub fn end(&mut self, pid: u32, at: Timestamp) -> Option<ProcessKey> {
        // A newer entry is a later holder of the pid: it is not the process that ended.
        let key = *self.active.get(&pid).filter(|key| key.started <= at)?;
        self.active.remove(&pid);
        self.ended.insert(pid, (key, at));
        self.prune(at);
        Some(key)
    }

    /// The process that held `pid` at time `at`, or `None` if it is not known.
    pub fn lookup(&self, pid: u32, at: Timestamp) -> Option<ProcessKey> {
        if let Some(&key) = self.active.get(&pid)
            && key.started <= at
        {
            return Some(key);
        }
        let &(key, ended_at) = self.ended.get(&pid)?;
        (key.started <= at && at <= ended_at).then_some(key)
    }

    fn prune(&mut self, now: Timestamp) {
        if self.ended.len() <= 64 {
            return;
        }
        self.ended
            .retain(|_, &mut (_, ended_at)| now.0.saturating_sub(ended_at.0) <= ENDED_RETENTION_MS);
    }
}

/// Captures a snapshot of currently running processes and their creation times.
#[cfg(windows)]
pub fn snapshot_processes() -> Vec<ProcessKey> {
    running_processes().into_iter().map(|p| p.key).collect()
}

/// The running processes with what is known of each without reading its memory; the command
/// lines are not among it.
#[cfg(windows)]
pub(crate) fn running_processes() -> Vec<Running> {
    running_processes_counting().map_or_else(Vec::new, |(running, _)| running)
}

/// As [`running_processes`], with how many processes could not be looked at; `None` when they
/// could not be listed at all.
#[cfg(windows)]
pub(crate) fn running_processes_counting() -> Option<(Vec<Running>, u32)> {
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

    use crate::event::filetime_to_unix_ms;
    use crate::file_facts::long_path;

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is an owned Win32 handle.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    // SAFETY: taking a process list snapshot requires no caller-owned pointers.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap == INVALID_HANDLE_VALUE {
        return None;
    }
    let _snap_guard = HandleGuard(snap);

    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: `snap` is valid and `entry.dwSize` is initialized to `PROCESSENTRY32W`'s size.
    if unsafe { Process32FirstW(snap, &mut entry) } == 0 {
        return None;
    }

    let mut out = Vec::new();
    let mut unread = 0;
    let mut name = vec![0u16; 32 * 1024];
    loop {
        let pid = entry.th32ProcessID;
        if pid != 0 {
            let before = out.len();
            // SAFETY: queries limited info for `pid`; closed by `HandleGuard` if non-null.
            let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if !handle.is_null() {
                let _proc_guard = HandleGuard(handle);
                let mut creation = FILETIME::default();
                let mut exit = FILETIME::default();
                let mut kernel = FILETIME::default();
                let mut user = FILETIME::default();
                // SAFETY: `handle` is open with `PROCESS_QUERY_LIMITED_INFORMATION`.
                let ok = unsafe {
                    GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user)
                };
                if ok != 0 {
                    let ticks = ((u64::from(creation.dwHighDateTime) << 32)
                        | u64::from(creation.dwLowDateTime)) as i64;
                    let mut length = name.len() as u32;
                    // SAFETY: the handle is open and `name` holds `length` units.
                    let named = unsafe {
                        QueryFullProcessImageNameW(handle, 0, name.as_mut_ptr(), &mut length)
                    } != 0;
                    out.push(Running {
                        key: ProcessKey {
                            pid,
                            started: Timestamp(filetime_to_unix_ms(ticks)),
                        },
                        parent_pid: Some(entry.th32ParentProcessID).filter(|&parent| parent != 0),
                        image: named
                            .then(|| String::from_utf16_lossy(&name[..length as usize]))
                            .map(long_path),
                        command_line: None,
                    });
                }
            }
            unread += u32::from(out.len() == before);
        }
        // SAFETY: `snap` and `entry` remain valid across iteration.
        if unsafe { Process32NextW(snap, &mut entry) } == 0 {
            break;
        }
    }
    Some((out, unread))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(ms: i64) -> Timestamp {
        Timestamp(1_700_000_000_000 + ms)
    }

    #[test]
    fn resolves_seeded_and_started_parents_and_returns_none_for_unknown() {
        let seeded = ProcessKey {
            pid: 100,
            started: ts(0),
        };
        let mut table = ProcessTable::new([seeded]);

        let (child, parent) = table.start(200, Some(100), ts(500));
        assert_eq!(
            child,
            ProcessKey {
                pid: 200,
                started: ts(500)
            }
        );
        assert_eq!(parent, Some(seeded));

        let (_, unknown_parent) = table.start(201, Some(999), ts(600));
        assert_eq!(unknown_parent, None);
        assert_eq!(table.end(999, ts(700)), None);
    }

    #[test]
    fn finds_an_ended_parent_only_for_children_started_while_it_ran() {
        let mut table = ProcessTable::default();
        let (parent_key, _) = table.start(100, None, ts(0));
        assert_eq!(table.end(100, ts(1_000)), Some(parent_key));

        // Delivered after the parent's end, but created while it ran.
        let (_, late_parent) = table.start(200, Some(100), ts(900));
        assert_eq!(late_parent, Some(parent_key));

        // Created after the end: the pid belongs to a process whose start was not seen.
        let (_, dead_parent) = table.start(201, Some(100), ts(1_001));
        assert_eq!(dead_parent, None);
    }

    #[test]
    fn forgets_ended_processes_after_the_retention_time() {
        let mut table = ProcessTable::default();
        for pid in 1..=100 {
            table.start(pid, None, ts(0));
            table.end(pid, ts(1_000));
        }
        table.start(500, None, ts(1_001 + ENDED_RETENTION_MS));
        assert!(table.ended.is_empty());
    }

    #[test]
    fn never_attributes_to_a_later_holder_of_the_pid() {
        // The snapshot saw the new holder of pid 50; events of the old one are still queued.
        let newer = ProcessKey {
            pid: 50,
            started: ts(2_000),
        };
        let mut table = ProcessTable::new([newer]);
        let (_, parent) = table.start(60, Some(50), ts(1_000));
        assert_eq!(parent, None);
        assert_eq!(table.end(50, ts(1_500)), None);
        assert_eq!(table.lookup(50, ts(2_500)), Some(newer));
    }

    #[test]
    fn a_second_snapshot_adds_what_the_first_missed_and_keeps_newer_entries() {
        let mut table = ProcessTable::new([ProcessKey {
            pid: 1,
            started: ts(0),
        }]);
        let (started, _) = table.start(2, None, ts(100));
        let reused = ProcessKey {
            pid: 1,
            started: ts(50),
        };
        let missed = ProcessKey {
            pid: 3,
            started: ts(60),
        };
        // A creation time is slightly earlier than the start event of the same process.
        let same_as_started = ProcessKey {
            pid: 2,
            started: ts(99),
        };
        table.seed([reused, missed, same_as_started]);
        assert_eq!(table.lookup(1, ts(200)), Some(reused));
        assert_eq!(table.lookup(3, ts(200)), Some(missed));
        assert_eq!(table.lookup(2, ts(200)), Some(started));
    }

    #[test]
    fn distinguishes_reused_pids_for_new_and_late_children() {
        let mut table = ProcessTable::default();
        let (old_key, _) = table.start(50, None, ts(0));
        assert_eq!(table.end(50, ts(1_000)), Some(old_key));

        // Same PID starts again.
        let (new_key, _) = table.start(50, None, ts(2_000));
        assert_ne!(old_key, new_key);

        // Child started after reuse resolves to the new process.
        let (_, new_parent) = table.start(60, Some(50), ts(2_100));
        assert_eq!(new_parent, Some(new_key));

        // Late child event created before the old process ended resolves to it.
        let (_, old_parent) = table.start(61, Some(50), ts(900));
        assert_eq!(old_parent, Some(old_key));

        assert_eq!(table.end(50, ts(3_000)), Some(new_key));
    }

    #[cfg(windows)]
    #[test]
    fn snapshot_includes_current_process() {
        let my_pid = std::process::id();
        let snapshot = snapshot_processes();
        let found = snapshot
            .into_iter()
            .find(|key| key.pid == my_pid)
            .expect("current process should appear in snapshot");
        assert!(found.started.0 > 0);
    }
}
