//! The service control manager of this PC, for the service of Tripwarden.

use std::ffi::c_void;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::ptr;
use std::thread;
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_CANNOT_ACCEPT_CTRL, ERROR_SERVICE_DOES_NOT_EXIST,
    ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SERVICE_NOT_ACTIVE, ERROR_SERVICE_SPECIFIC_ERROR,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_ACTION,
    SC_ACTION_NONE, SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE,
    SC_STATUS_PROCESS_INFO, SERVICE_ALL_ACCESS, SERVICE_AUTO_START,
    SERVICE_CONFIG_DELAYED_AUTO_START_INFO, SERVICE_CONFIG_DESCRIPTION,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
    SERVICE_CONFIG_PRESHUTDOWN_INFO, SERVICE_CONFIG_SERVICE_SID_INFO, SERVICE_CONTROL_STOP,
    SERVICE_DELAYED_AUTO_START_INFO, SERVICE_DESCRIPTIONW, SERVICE_DISABLED, SERVICE_ERROR_NORMAL,
    SERVICE_FAILURE_ACTIONS_FLAG, SERVICE_FAILURE_ACTIONSW, SERVICE_NO_CHANGE,
    SERVICE_PRESHUTDOWN_INFO, SERVICE_RUNNING, SERVICE_SID_INFO, SERVICE_SID_TYPE_UNRESTRICTED,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOPPED,
    SERVICE_WIN32_OWN_PROCESS, SetServiceObjectSecurity, StartServiceW,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};

use super::flow::{Services, State, Step};
use super::supervise::{START_LIMIT, STOP_LIMIT};
use super::wait::{self, Control, Phase};
use crate::access::Descriptor;

pub(crate) const NAME: &str = "Tripwarden";
const DESCRIPTION: &str = "Watches for malware beside Microsoft Defender and tells what it finds. \
                           It only observes until a user asks for an action.";
/// The default of Windows, stated: administrators and the system control the service; users
/// who are logged on, and services, may only ask about it.
const PERMISSIONS: &str = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)\
                           (A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";
/// The waits before the service is started again after it failed; after the last one it is
/// left stopped.
const RESTARTS_MS: [u32; 3] = [5_000, 30_000, 120_000];
/// A day without a failure forgets the earlier ones.
const FORGET_AFTER_S: u32 = 24 * 60 * 60;
/// Longest the shutdown of Windows waits for the service, above its own limit for a stop.
const PRESHUTDOWN_MS: u32 = 40_000;

const LOOK: Duration = Duration::from_millis(250);
/// As long as the service may take to start, and longer.
const START_LOOKS: u32 = looks(START_LIMIT);
/// A starting service takes no stop: its start is waited out first.
const STOP_LOOKS: u32 = looks(START_LIMIT.saturating_add(STOP_LIMIT));
/// Longest a stopped service's process may take to end.
const END_LIMIT_MS: u32 = 60_000;

const fn looks(limit: Duration) -> u32 {
    let room = Duration::from_secs(30);
    (limit.saturating_add(room).as_millis() / LOOK.as_millis()) as u32
}

/// The command line of the service: the path in quotes, so that a space in it cannot make
/// Windows run another program.
fn command_line(program: &str) -> String {
    format!("\"{program}\" service")
}

struct Handle(SC_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: an open handle of the service control manager, closed once.
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn failed(what: &str, error: &io::Error) -> String {
    format!("the service cannot be {what}: {error}")
}

fn last_is(code: u32) -> bool {
    io::Error::last_os_error().raw_os_error() == Some(code as i32)
}

pub(crate) struct Scm {
    /// The installed program that the service runs.
    program: PathBuf,
    /// The process of the service, when one has been seen.
    process: Option<OwnedHandle>,
}

impl Scm {
    pub fn new(program: PathBuf) -> Self {
        Self {
            program,
            process: None,
        }
    }
}

/// The service, taking note of its process.
struct Watched<'a> {
    service: Handle,
    process: &'a mut Option<OwnedHandle>,
}

fn manager(access: u32) -> io::Result<Handle> {
    // SAFETY: the local computer and its active database.
    let handle = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), access) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(Handle(handle))
}

/// The service, or `None` when there is none.
fn open(manager: &Handle) -> io::Result<Option<Handle>> {
    let name = wide(NAME);
    // SAFETY: the manager is open and the name NUL-terminated.
    let handle = unsafe { OpenServiceW(manager.0, name.as_ptr(), SERVICE_ALL_ACCESS) };
    if !handle.is_null() {
        return Ok(Some(Handle(handle)));
    }
    if last_is(ERROR_SERVICE_DOES_NOT_EXIST) {
        return Ok(None);
    }
    Err(io::Error::last_os_error())
}

fn existing() -> io::Result<Handle> {
    open(&manager(SC_MANAGER_CONNECT)?)?
        .ok_or_else(|| io::Error::from_raw_os_error(ERROR_SERVICE_DOES_NOT_EXIST as i32))
}

fn check(done: i32) -> io::Result<()> {
    if done == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn set<T>(service: &Handle, level: u32, value: &T) -> io::Result<()> {
    // SAFETY: each caller passes the structure that belongs to `level`; what it points to
    // lives across the call.
    check(unsafe { ChangeServiceConfig2W(service.0, level, ptr::from_ref(value).cast::<c_void>()) })
}

/// Everything about the service beside what it is created with.
fn settle(service: &Handle) -> io::Result<()> {
    let mut description = wide(DESCRIPTION);
    let description = SERVICE_DESCRIPTIONW {
        lpDescription: description.as_mut_ptr(),
    };
    set(service, SERVICE_CONFIG_DESCRIPTION, &description)?;
    let delayed = SERVICE_DELAYED_AUTO_START_INFO {
        fDelayedAutostart: 1,
    };
    set(service, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, &delayed)?;

    let mut actions: Vec<SC_ACTION> = RESTARTS_MS
        .iter()
        .map(|&delay| SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: delay,
        })
        .collect();
    // The last action is repeated for every later failure.
    actions.push(SC_ACTION {
        Type: SC_ACTION_NONE,
        Delay: 0,
    });
    let actions = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: FORGET_AFTER_S,
        lpRebootMsg: ptr::null_mut(),
        lpCommand: ptr::null_mut(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    set(service, SERVICE_CONFIG_FAILURE_ACTIONS, &actions)?;
    // Also when the service stops by itself with an error, not only when it crashes.
    let also = SERVICE_FAILURE_ACTIONS_FLAG {
        fFailureActionsOnNonCrashFailures: 1,
    };
    set(service, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &also)?;
    let sid = SERVICE_SID_INFO {
        dwServiceSidType: SERVICE_SID_TYPE_UNRESTRICTED,
    };
    set(service, SERVICE_CONFIG_SERVICE_SID_INFO, &sid)?;
    let preshutdown = SERVICE_PRESHUTDOWN_INFO {
        dwPreshutdownTimeout: PRESHUTDOWN_MS,
    };
    set(service, SERVICE_CONFIG_PRESHUTDOWN_INFO, &preshutdown)?;

    let permissions = Descriptor::new(PERMISSIONS)?;
    // SAFETY: the service is open and the descriptor valid.
    check(unsafe {
        SetServiceObjectSecurity(service.0, DACL_SECURITY_INFORMATION, permissions.as_ptr())
    })
}

fn configure(program: &str) -> io::Result<()> {
    let manager = manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
    let name = wide(NAME);
    let command = wide(&command_line(program));
    let account = wide("LocalSystem");
    // No password, and nothing it depends on.
    let empty = [0u16; 2];
    let service = match open(&manager)? {
        Some(service) => {
            // SAFETY: the service is open and every string NUL-terminated.
            check(unsafe {
                ChangeServiceConfigW(
                    service.0,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    command.as_ptr(),
                    ptr::null(),
                    ptr::null_mut(),
                    empty.as_ptr(),
                    account.as_ptr(),
                    empty.as_ptr(),
                    name.as_ptr(),
                )
            })?;
            service
        }
        None => {
            // SAFETY: the manager is open and every string NUL-terminated.
            let created = unsafe {
                CreateServiceW(
                    manager.0,
                    name.as_ptr(),
                    name.as_ptr(),
                    SERVICE_ALL_ACCESS,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    command.as_ptr(),
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null(),
                    ptr::null(),
                    ptr::null(),
                )
            };
            if created.is_null() {
                return Err(io::Error::last_os_error());
            }
            Handle(created)
        }
    };
    settle(&service)
}

impl Services for Scm {
    fn hold(&mut self) -> Step {
        hold().map_err(|error| failed("kept from starting", &error))
    }

    fn state(&mut self) -> Step<State> {
        let asked = |error| failed("asked about", &error);
        let manager = manager(SC_MANAGER_CONNECT).map_err(asked)?;
        Ok(match open(&manager).map_err(asked)? {
            None => State::Absent,
            Some(service) => match phase(&service)?.0 {
                Phase::Stopped(_) => State::Stopped,
                _ => State::Active,
            },
        })
    }

    fn configure(&mut self) -> Step {
        let program = self
            .program
            .to_str()
            .ok_or("the path of the program is not valid Unicode")?;
        configure(program).map_err(|error| {
            if error.raw_os_error() == Some(ERROR_SERVICE_MARKED_FOR_DELETE as i32) {
                return "the earlier service is still being removed: close the Services window \
                        and run this again, or restart Windows"
                    .into();
            }
            failed("set up", &error)
        })
    }

    fn delete(&mut self) -> Step {
        let removed = |error| failed("removed", &error);
        let service = existing().map_err(removed)?;
        // SAFETY: the service is open.
        match check(unsafe { DeleteService(service.0) }) {
            Err(error) if error.raw_os_error() != Some(ERROR_SERVICE_MARKED_FOR_DELETE as i32) => {
                Err(removed(error))
            }
            _ => Ok(()),
        }
    }

    fn start(&mut self) -> Step {
        let service = existing().map_err(|error| failed("started", &error))?;
        let process = &mut self.process;
        wait::until_running(&mut Watched { service, process }, START_LOOKS)
    }

    fn stop(&mut self) -> Step {
        let service = existing().map_err(|error| failed("stopped", &error))?;
        let process = &mut self.process;
        wait::until_stopped(&mut Watched { service, process }, STOP_LOOKS)?;
        // Stopped is what the service says; its process may still be ending.
        if let Some(process) = &self.process {
            // SAFETY: the handle is open.
            if unsafe { WaitForSingleObject(process.as_raw_handle(), END_LIMIT_MS) }
                != WAIT_OBJECT_0
            {
                return Err("the process of the service does not end".into());
            }
            self.process = None;
        }
        Ok(())
    }
}

/// A disabled service is started neither by a user nor by Windows after a failure.
fn hold() -> io::Result<()> {
    let service = existing()?;
    // SAFETY: the service is open; nothing but the start type changes.
    let done = check(unsafe {
        ChangeServiceConfigW(
            service.0,
            SERVICE_NO_CHANGE,
            SERVICE_DISABLED,
            SERVICE_NO_CHANGE,
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        )
    });
    match done {
        // One that is being removed cannot be started either.
        Err(error) if error.raw_os_error() == Some(ERROR_SERVICE_MARKED_FOR_DELETE as i32) => {
            Ok(())
        }
        done => done,
    }
}

/// What the service says it does, and its process when it has one.
fn phase(service: &Handle) -> Step<(Phase, u32)> {
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0;
    // SAFETY: the service is open and the buffer is as long as stated.
    check(unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            (&raw mut status).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    })
    .map_err(|error| failed("asked about", &error))?;
    let phase = match status.dwCurrentState {
        SERVICE_STOPPED if status.dwWin32ExitCode == ERROR_SERVICE_SPECIFIC_ERROR => {
            Phase::Stopped(status.dwServiceSpecificExitCode)
        }
        SERVICE_STOPPED => Phase::Stopped(status.dwWin32ExitCode),
        SERVICE_START_PENDING => Phase::StartPending,
        SERVICE_RUNNING => Phase::Running,
        _ => Phase::StopPending,
    };
    Ok((phase, status.dwProcessId))
}

impl Control for Watched<'_> {
    fn phase(&mut self) -> Step<Phase> {
        let (phase, id) = phase(&self.service)?;
        if id != 0 && !matches!(phase, Phase::Stopped(_)) {
            // SAFETY: only the right to wait for the process is asked for.
            let process = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, id) };
            if !process.is_null() {
                // SAFETY: the handle is new and owned here.
                *self.process = Some(unsafe { OwnedHandle::from_raw_handle(process) });
            }
        }
        Ok(phase)
    }

    fn send_start(&mut self) -> Step {
        // SAFETY: the service is open; no arguments.
        match check(unsafe { StartServiceW(self.service.0, 0, ptr::null()) }) {
            Err(error) if error.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING as i32) => {
                Err(failed("started", &error))
            }
            _ => Ok(()),
        }
    }

    fn send_stop(&mut self) -> Step {
        let mut status = SERVICE_STATUS::default();
        // SAFETY: the service is open and `status` receives one structure.
        match check(unsafe { ControlService(self.service.0, SERVICE_CONTROL_STOP, &mut status) }) {
            Err(error)
                if !matches!(
                    error.raw_os_error().map(|code| code as u32),
                    Some(ERROR_SERVICE_CANNOT_ACCEPT_CTRL | ERROR_SERVICE_NOT_ACTIVE)
                ) =>
            {
                Err(failed("stopped", &error))
            }
            _ => Ok(()),
        }
    }

    fn pause(&mut self) {
        thread::sleep(LOOK);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_waits_as_long_as_the_service_may_take() {
        assert!(LOOK * START_LOOKS > START_LIMIT);
        // A starting service takes no stop: its start is waited out first.
        assert!(LOOK * STOP_LOOKS > START_LIMIT + STOP_LIMIT);
    }

    #[test]
    fn the_program_is_quoted() {
        assert_eq!(
            command_line(r"C:\Program Files\Tripwarden\tripwarden.exe"),
            r#""C:\Program Files\Tripwarden\tripwarden.exe" service"#
        );
    }

    #[test]
    fn only_the_system_and_administrators_control_the_service() {
        Descriptor::new(PERMISSIONS).expect("a valid descriptor");
        // Change, start, stop, pause, delete, and taking over the permissions.
        let control = ["DC", "RP", "WP", "DT", "SD", "WD", "WO"];
        for entry in PERMISSIONS.split('(').skip(1) {
            let fields: Vec<_> = entry.trim_end_matches(')').split(';').collect();
            let (rights, who) = (fields[2].as_bytes(), fields[5]);
            if who == "SY" || who == "BA" {
                continue;
            }
            for right in rights.chunks(2) {
                assert!(!control.iter().any(|no| no.as_bytes() == right), "{entry}");
            }
        }
    }
}
