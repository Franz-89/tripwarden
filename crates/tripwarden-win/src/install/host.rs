//! The service as the service control manager runs it: what it is told, and when.

use std::io;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::thread;

use windows_sys::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_SPECIFIC_ERROR, NO_ERROR,
};
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_ERROR_TYPE, RegisterEventSourceW, ReportEventW,
};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_PRESHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_PRESHUTDOWN, SERVICE_CONTROL_SHUTDOWN,
    SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW,
    SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
};

use super::parts::EVENT_ID;
use super::scm::NAME;
use super::supervise::{Report, STOP_LIMIT, Seen, supervise};

/// What runs as the service.
pub trait Hosted: Clone + Send + 'static {
    /// Runs until it is told to stop.
    fn run(&self) -> Result<(), String>;
    /// Whether the core is running.
    fn ready(&self) -> bool;
    fn stop(&self);
    fn stopping(&self) -> bool;
    /// Whether a user of the service asked it to stop.
    fn stop_asked(&self) -> bool;
    /// Adds a line to the log of the service.
    fn note(&self, problem: &str);
}

/// Longest a start may go without a new checkpoint.
const START_HINT_MS: u32 = 10_000;

type Work = Box<dyn FnOnce(SERVICE_STATUS_HANDLE) + Send>;

/// What the entry point, which takes nothing of ours, is to run.
static WORK: Mutex<Option<Work>> = Mutex::new(None);
static STOP_ASKED: AtomicBool = AtomicBool::new(false);

/// Hands this process to the service control manager and returns when the service has ended.
/// It fails when the manager did not start the program.
pub fn host(hosted: impl Hosted) -> io::Result<()> {
    *WORK.lock().unwrap_or_else(PoisonError::into_inner) =
        Some(Box::new(move |status| serve(hosted, status)));
    let mut name: Vec<u16> = NAME.encode_utf16().chain([0]).collect();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: the table ends with an empty entry and lives, with the name, until the call
    // returns, which is when the service has ended.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Runs on a thread that Windows makes.
unsafe extern "system" fn service_main(_count: u32, _arguments: *mut *mut u16) {
    let name: Vec<u16> = NAME.encode_utf16().chain([0]).collect();
    // SAFETY: a NUL-terminated name, and a handler that takes no context.
    let status =
        unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(on_control), ptr::null()) };
    if status.is_null() {
        return;
    }
    let work = WORK.lock().unwrap_or_else(PoisonError::into_inner).take();
    if let Some(work) = work {
        work(status);
    }
}

/// Only takes note: the service is stopped, and its state told, by the thread that serves.
unsafe extern "system" fn on_control(
    control: u32,
    _kind: u32,
    _data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_PRESHUTDOWN | SERVICE_CONTROL_SHUTDOWN => {
            STOP_ASKED.store(true, Ordering::SeqCst);
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

fn status_of(report: Report) -> SERVICE_STATUS {
    let mut status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        ..Default::default()
    };
    match report {
        Report::StartPending { checkpoint } => {
            status.dwCurrentState = SERVICE_START_PENDING;
            status.dwCheckPoint = checkpoint;
            status.dwWaitHint = START_HINT_MS;
        }
        Report::Running => {
            status.dwCurrentState = SERVICE_RUNNING;
            status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_PRESHUTDOWN;
        }
        Report::StopPending { checkpoint } => {
            status.dwCurrentState = SERVICE_STOP_PENDING;
            status.dwCheckPoint = checkpoint;
            status.dwWaitHint = STOP_LIMIT.as_millis() as u32;
        }
        Report::Stopped { code } => {
            status.dwCurrentState = SERVICE_STOPPED;
            if code != 0 {
                status.dwWin32ExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
                status.dwServiceSpecificExitCode = code;
            }
        }
    }
    status
}

fn serve(hosted: impl Hosted, handle: SERVICE_STATUS_HANDLE) {
    let report = |report| {
        let status = status_of(report);
        // SAFETY: the handle came from the registration; the structure lives across the call.
        unsafe { SetServiceStatus(handle, &status) };
    };
    let running = hosted.clone();
    let worker = thread::Builder::new()
        .name("tripwarden-service".into())
        .spawn(move || {
            let result = running.run();
            if let Err(error) = &result {
                // The log in the data folder may be what could not be opened.
                event(error);
            }
            result.is_ok()
        });
    let mut worker = match worker {
        Ok(worker) => Some(worker),
        Err(error) => {
            event(&format!("the service thread cannot start: {error}"));
            None
        }
    };
    let mut ended = worker.is_none().then_some(false);
    let look = || {
        let controlled = STOP_ASKED.load(Ordering::SeqCst);
        if controlled && !hosted.stopping() {
            hosted.stop();
        }
        if let Some(done) = worker.take_if(|worker| worker.is_finished()) {
            ended = Some(done.join().unwrap_or(false));
        }
        Seen {
            ready: hosted.ready(),
            stopping: controlled || hosted.stopping(),
            asked: controlled || hosted.stop_asked(),
            ended,
        }
    };
    if let Some(problem) = supervise(look, report, thread::sleep) {
        hosted.note(problem);
        event(problem);
    }
}

/// One error in the Application event log of Windows.
fn event(message: &str) {
    let name: Vec<u16> = NAME.encode_utf16().chain([0]).collect();
    let text: Vec<u16> = message.encode_utf16().take(30_000).chain([0]).collect();
    // SAFETY: the local computer and a NUL-terminated source name.
    let source = unsafe { RegisterEventSourceW(ptr::null(), name.as_ptr()) };
    if source.is_null() {
        return;
    }
    let strings = [text.as_ptr()];
    // SAFETY: the source is open; one NUL-terminated string and no data.
    unsafe {
        ReportEventW(
            source,
            EVENTLOG_ERROR_TYPE,
            0,
            EVENT_ID,
            ptr::null_mut(),
            1,
            0,
            strings.as_ptr(),
            ptr::null(),
        );
        DeregisterEventSource(source);
    }
}
