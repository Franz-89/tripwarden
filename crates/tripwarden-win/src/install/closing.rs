//! Closes the windows and icons of the installed program, in every session of Windows.
//!
//! Any user can run a program with the name of ours, and can start ours again and again: only
//! those that run from the folder of the programs are closed, and new ones are not waited for
//! without end.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_INVALID_PARAMETER, HWND, INVALID_HANDLE_VALUE, LPARAM, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::SE_DEBUG_NAME;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetClassNameW, GetWindowThreadProcessId, PostMessageW, WM_CLOSE,
};
use windows_sys::core::BOOL;

use super::files::{self, CHANGES};
use super::flow::{Closed, Program, Step};
use super::requests::patient;
use crate::access;
use crate::actions::file::enable_privileges;
use crate::file_facts::short_path;

/// How long those that were asked may take, together, before they are ended.
const ASKED: Duration = Duration::from_secs(5);
/// How long ended processes may take to be gone.
const ENDED: Duration = Duration::from_secs(10);
/// How often those started meanwhile are closed too.
const ROUNDS: usize = 3;
/// How the classes of our windows start, and not those that Windows adds to every program.
const CLASSES: &str = "Tripwarden.";

pub(crate) struct Found<P> {
    /// The processes that run the installed window or icon.
    pub ours: Vec<P>,
    /// Processes with the name of our program that cannot be looked at.
    pub unknown: Vec<u32>,
}

pub(crate) trait Processes {
    type Process;
    fn find(&mut self) -> Step<Found<Self::Process>>;
    fn id(&self, process: &Self::Process) -> u32;
    /// Asks it to close; `false` when it has no window that can be asked from here.
    fn ask(&mut self, process: &Self::Process) -> bool;
    fn end(&mut self, process: &Self::Process);
    /// Waits for its end, and says whether it has ended.
    fn ended(&mut self, process: &Self::Process, within: Duration) -> bool;
}

/// Those that have not ended after `limit`, which is for all of them together.
fn still_there<P: Processes>(
    processes: &mut P,
    waited: Vec<P::Process>,
    limit: Duration,
) -> Vec<P::Process> {
    let start = Instant::now();
    waited
        .into_iter()
        .filter(|process| !processes.ended(process, limit.saturating_sub(start.elapsed())))
        .collect()
}

/// Closes all it can: one that does not end keeps no other from being closed.
pub(super) fn close<P: Processes>(processes: &mut P) -> Closed {
    let mut closed = Closed::default();
    // Those that do not end. While they are kept no other process gets their numbers.
    let mut stuck: Vec<P::Process> = Vec::new();
    if let Err(error) = close_all(processes, &mut closed, &mut stuck) {
        closed.left = Some(format!(
            "the running windows and icons cannot be closed: {error}"
        ));
    } else if !stuck.is_empty() {
        let ids: Vec<String> = stuck
            .iter()
            .map(|process| processes.id(process).to_string())
            .collect();
        let word = if ids.len() == 1 {
            "process"
        } else {
            "processes"
        };
        closed.left = Some(format!(
            "{} ({word} {}) cannot be closed",
            Program::Window.file_name(),
            ids.join(", ")
        ));
    }
    closed
}

fn close_all<P: Processes>(
    processes: &mut P,
    closed: &mut Closed,
    stuck: &mut Vec<P::Process>,
) -> Step {
    let mut found = processes.find()?;
    for _ in 0..ROUNDS {
        if found.ours.is_empty() {
            break;
        }
        let count = found.ours.len();
        let (asked, mut left): (Vec<_>, Vec<_>) = found
            .ours
            .into_iter()
            .partition(|process| processes.ask(process));
        left.extend(still_there(processes, asked, ASKED));
        for process in &left {
            processes.end(process);
        }
        let left = still_there(processes, left, ENDED);
        closed.count += count - left.len();
        stuck.extend(left);
        found = processes.find()?;
        found.ours.retain(|process| {
            let id = processes.id(process);
            !stuck.iter().any(|stuck| processes.id(stuck) == id)
        });
    }
    if !found.ours.is_empty() {
        closed.told.push(
            "warning: something starts the window or the icon again each time it is closed. It \
             goes on with the earlier program until it is closed"
                .into(),
        );
    }
    if let Some(id) = found.unknown.first() {
        closed.told.push(format!(
            "warning: {} running as {} cannot be looked at, the first is process {id}. If it is \
             the icon or the window, close it",
            found.unknown.len(),
            Program::Window.file_name()
        ));
    }
    Ok(())
}

/// The processes of this PC.
pub(crate) struct Windows {
    /// The folder of the installed programs.
    folder: PathBuf,
}

pub(crate) struct Process {
    id: u32,
    handle: OwnedHandle,
}

impl Windows {
    pub fn new(folder: PathBuf) -> Self {
        Self { folder }
    }

    /// The folder as Windows has it, when nobody but an administrator can put a program in it.
    fn real_folder(&self) -> io::Result<Option<Folder>> {
        match files::inspect(&self.folder, CHANGES)? {
            files::Found::Ours(held) => {
                let long = access::final_path(&held)?;
                let short = patient(|| Ok(short_path(&long)))?;
                Ok(long
                    .to_str()
                    .map(|long| Folder::new(long, short.as_deref())))
            }
            files::Found::Missing | files::Found::Foreign => Ok(None),
        }
    }
}

/// The processes with the name of our program.
fn named() -> io::Result<Vec<u32>> {
    // SAFETY: a list of processes, with no pointers of ours.
    let list = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if list == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the handle is new and owned here.
    let list = unsafe { OwnedHandle::from_raw_handle(list) };
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut found = Vec::new();
    // SAFETY: the list is open and `entry` has its size.
    let mut more = unsafe { Process32FirstW(list.as_raw_handle(), &mut entry) } != 0;
    while more {
        let name = entry.szExeFile.split(|&unit| unit == 0).next();
        let name = String::from_utf16_lossy(name.unwrap_or_default());
        if name.eq_ignore_ascii_case(Program::Window.file_name()) {
            found.push(entry.th32ProcessID);
        }
        // SAFETY: as above.
        more = unsafe { Process32NextW(list.as_raw_handle(), &mut entry) } != 0;
    }
    Ok(found)
}

/// The parts of a path, each with its short name (`PROGRA~1`) when it has one.
struct Folder(Vec<[String; 2]>);

impl Folder {
    fn new(long: &str, short: Option<&str>) -> Self {
        let parts = |path: &str| -> Vec<String> {
            path.to_lowercase().split('\\').map(Into::into).collect()
        };
        let long = parts(long);
        let short = short.map(parts).filter(|short| short.len() == long.len());
        let short = short.unwrap_or_else(|| long.clone());
        Self(long.into_iter().zip(short).map(Into::into).collect())
    }

    /// Whether a program is directly in this folder. Its path is only compared, and nothing on
    /// it is looked at: a user chooses where their programs are, and can hold up who looks.
    fn holds(&self, program: &str) -> bool {
        let program = program.to_lowercase();
        let parts: Vec<&str> = program.split('\\').collect();
        let Some((_name, above)) = parts.split_last() else {
            return false;
        };
        above.len() == self.0.len()
            && above
                .iter()
                .zip(&self.0)
                .all(|(part, names)| names.iter().any(|name| name == part))
    }
}

/// The full path of the program that the process runs. One that was renamed while it ran has
/// its new name, in the same folder.
fn program_of(process: &OwnedHandle) -> Option<String> {
    let mut path = vec![0u16; 32 * 1024];
    let mut length = path.len() as u32;
    // SAFETY: the handle is open and `path` holds `length` units.
    let done = unsafe {
        QueryFullProcessImageNameW(process.as_raw_handle(), 0, path.as_mut_ptr(), &mut length)
    };
    path.get(..length as usize)
        .filter(|_| done != 0)
        .map(String::from_utf16_lossy)
}

impl Processes for Windows {
    type Process = Process;

    fn find(&mut self) -> Step<Found<Process>> {
        let failed = |error: io::Error| format!("the running programs cannot be listed: {error}");
        let mut found = Found {
            ours: Vec::new(),
            unknown: Vec::new(),
        };
        let Some(folder) = self.real_folder().map_err(failed)? else {
            return Ok(found);
        };
        // Without it the processes of other users cannot be opened.
        enable_privileges(&[SE_DEBUG_NAME]);
        let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | PROCESS_TERMINATE;
        for id in named().map_err(failed)? {
            // SAFETY: no pointers; the handle is checked and owned below.
            let handle = unsafe { OpenProcess(access, 0, id) };
            if handle.is_null() {
                // This error says that the process has ended meanwhile.
                let ended = Some(ERROR_INVALID_PARAMETER as i32);
                if io::Error::last_os_error().raw_os_error() != ended {
                    found.unknown.push(id);
                }
                continue;
            }
            // SAFETY: the handle is new and owned here. While it is open the number is not
            // given to another process.
            let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
            match program_of(&handle) {
                Some(program) if folder.holds(&program) => {
                    found.ours.push(Process { id, handle });
                }
                Some(_) => {}
                None if has_ended(&handle, Duration::ZERO) => {}
                None => found.unknown.push(id),
            }
        }
        Ok(found)
    }

    fn id(&self, process: &Process) -> u32 {
        process.id
    }

    fn ask(&mut self, process: &Process) -> bool {
        ask(process.id)
    }

    fn end(&mut self, process: &Process) {
        // SAFETY: the handle is open with the right to do it. A failure is seen by the wait.
        unsafe { TerminateProcess(process.handle.as_raw_handle(), 1) };
    }

    fn ended(&mut self, process: &Process, within: Duration) -> bool {
        has_ended(&process.handle, within)
    }
}

fn has_ended(process: &OwnedHandle, within: Duration) -> bool {
    let limit = within.as_millis().min(u128::from(u32::MAX - 1)) as u32;
    // SAFETY: the handle is open with the right to wait for it.
    unsafe { WaitForSingleObject(process.as_raw_handle(), limit) == WAIT_OBJECT_0 }
}

struct Asked {
    process: u32,
    any: bool,
}

/// Posts a request to close to our windows of a process. Windows of other sessions are not seen
/// from here.
fn ask(process: u32) -> bool {
    let mut asked = Asked {
        process,
        any: false,
    };
    // SAFETY: the callback gets a pointer to `asked`, which outlives the call.
    unsafe { EnumWindows(Some(ask_window), (&raw mut asked) as LPARAM) };
    asked.any
}

unsafe extern "system" fn ask_window(window: HWND, asked: LPARAM) -> BOOL {
    let mut process = 0;
    let mut class = [0u16; 64];
    // SAFETY: `asked` is the pointer given to `EnumWindows` above, used by nothing else
    // meanwhile; the outputs are writable and as long as stated. A window may go away at any
    // time: then the calls fail.
    unsafe {
        let asked = &mut *(asked as *mut Asked);
        GetWindowThreadProcessId(window, &mut process);
        if process == asked.process {
            let length = GetClassNameW(window, class.as_mut_ptr(), class.len() as i32);
            let class = class.get(..length as usize).unwrap_or_default();
            if String::from_utf16_lossy(class).starts_with(CLASSES) {
                asked.any |= PostMessageW(window, WM_CLOSE, 0, 0) != 0;
            }
        }
    }
    1
}

#[cfg(test)]
mod tests;
