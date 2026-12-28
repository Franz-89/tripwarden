//! Process start and end events from two ETW sessions: the kernel logger, which carries the
//! command line, and `Microsoft-Windows-Kernel-Process`, which carries the full image path even
//! for a process that has already exited.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ferrisetw::native::time::FileTime;
use ferrisetw::parser::Parser;
use ferrisetw::provider::{Provider, kernel_providers};
use ferrisetw::trace::{KernelTrace, LoggingMode, TraceProperties, TraceTrait, UserTrace};
use ferrisetw::{EventRecord, SchemaLocator};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, ERROR_SUCCESS,
    GetLastError, STILL_ACTIVE,
};
use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows_sys::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, ControlTraceW, EVENT_TRACE_CONTROL, EVENT_TRACE_CONTROL_QUERY,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_PROPERTIES, QueryAllTracesW, WNODE_FLAG_TRACED_GUID,
};
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::device_path::DeviceMap;
use crate::join::{Joiner, KernelStart, ManifestStart};

pub use crate::event::{RawEvent, RawProcess};

/// Kernel logger process opcodes.
const OPCODE_PROCESS_START: u8 = 1;
const OPCODE_PROCESS_END: u8 = 2;

/// `Microsoft-Windows-Kernel-Process`, its process keyword and its `ProcessStart` event.
const MANIFEST_PROVIDER: u128 = 0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716;
const MANIFEST_KEYWORD_PROCESS: u64 = 0x10;
const MANIFEST_PROCESS_START: u16 = 1;

/// FILETIME ticks between 1601-01-01 and the Unix epoch.
const FILETIME_UNIX_EPOCH: i128 = 116_444_736_000_000_000;

/// Added to the session name to name the second session.
const MANIFEST_SESSION_SUFFIX: &str = "-Image";

/// An event waits for its partner at most `JOIN_HOLD` plus one `JOIN_TICK`: 2 s.
const JOIN_HOLD: Duration = Duration::from_millis(1_750);
const JOIN_TICK: Duration = Duration::from_millis(250);

/// Largest number of events held while waiting for a partner.
const JOIN_CAPACITY: usize = 4096;

/// Maximum UTF-16 buffer capacity for logger/log file names in `EVENT_TRACE_PROPERTIES`.
const TRACE_NAME_BUF_LEN: usize = 1024;
/// More than the sessions that Windows runs at once.
const MAX_SESSIONS: usize = 128;

/// Event delivery counters for a [`ProcessTrace`] session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceStats {
    /// Events delivered to the callback.
    pub received: u64,
    pub lost: u64,
    /// Start or end events not delivered because their process id could not be read.
    pub undecoded: u64,
}

/// Error returned by [`ProcessTrace`] operations.
#[derive(Debug)]
pub struct TraceError {
    message: String,
    os_code: Option<u32>,
}

impl TraceError {
    pub(crate) fn from_message(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            os_code: None,
        }
    }

    fn from_win32(context: &str, code: u32) -> Self {
        Self {
            message: format!("{context}: Win32 error {code}"),
            os_code: Some(code),
        }
    }

    fn from_ferrisetw(err: ferrisetw::trace::TraceError) -> Self {
        let os_code = match &err {
            ferrisetw::trace::TraceError::EtwNativeError(
                ferrisetw::native::EvntraceNativeError::IoError(io_err),
            ) => io_err.raw_os_error().and_then(|c| u32::try_from(c).ok()),
            _ => None,
        };
        Self {
            message: err.to_string(),
            os_code,
        }
    }

    /// Returns `true` if the failure was caused by insufficient privileges (`ERROR_ACCESS_DENIED`).
    pub fn is_access_denied(&self) -> bool {
        self.os_code == Some(ERROR_ACCESS_DENIED)
    }
}

impl fmt::Display for TraceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for TraceError {}

type Callback = Box<dyn FnMut(RawEvent) + Send>;

/// What the two ETW threads and the timer share.
struct Delivery {
    joiner: Joiner,
    on_event: Callback,
    ready: Vec<RawEvent>,
}

struct Shared {
    delivery: Mutex<Delivery>,
    /// Origin of the times passed to the joiner.
    epoch: Instant,
    received: AtomicU64,
    undecoded: AtomicU64,
}

impl Shared {
    /// Runs `step` on the joiner and delivers what it releases, keeping the joiner's order.
    fn deliver(&self, step: impl FnOnce(&mut Joiner, Duration, &mut Vec<RawEvent>)) {
        let Ok(mut guard) = self.delivery.lock() else {
            return;
        };
        let Delivery {
            joiner,
            on_event,
            ready,
        } = &mut *guard;
        step(joiner, self.epoch.elapsed(), ready);
        for event in ready.drain(..) {
            self.received.fetch_add(1, Ordering::Relaxed);
            on_event(event);
        }
    }
}

/// Live ETW process trace: a kernel logger session and a manifest provider session.
pub struct ProcessTrace {
    kernel_wide: Vec<u16>,
    manifest_wide: Vec<u16>,
    kernel: Option<KernelTrace>,
    manifest: Option<UserTrace>,
    threads: Vec<JoinHandle<()>>,
    timer: Option<(mpsc::Sender<()>, JoinHandle<()>)>,
    shared: Arc<Shared>,
}

impl ProcessTrace {
    /// Starts the two real-time process ETW sessions, `session` and `session` + `-Image`.
    ///
    /// If leftover sessions with exactly these names are running, only those are stopped before
    /// starting the new ones. If either cannot start, none is left running.
    pub fn start(
        session: &str,
        on_event: impl FnMut(RawEvent) + Send + 'static,
    ) -> Result<Self, TraceError> {
        if session.is_empty() || session.contains('\0') {
            return Err(TraceError::from_message("invalid ETW session name"));
        }
        let manifest_session = format!("{session}{MANIFEST_SESSION_SUFFIX}");
        let wide = |name: &str| name.encode_utf16().chain(std::iter::once(0)).collect();

        let shared = Arc::new(Shared {
            delivery: Mutex::new(Delivery {
                joiner: Joiner::new(JOIN_CAPACITY, JOIN_HOLD),
                on_event: Box::new(on_event),
                ready: Vec::new(),
            }),
            epoch: Instant::now(),
            received: AtomicU64::new(0),
            undecoded: AtomicU64::new(0),
        });
        // Dropping `this` on an early return stops whatever has already started.
        let mut this = Self {
            kernel_wide: wide(session),
            manifest_wide: wide(&manifest_session),
            kernel: None,
            manifest: None,
            threads: Vec::new(),
            timer: None,
            shared,
        };

        let kernel_shared = Arc::clone(&this.shared);
        let provider = Provider::kernel(&kernel_providers::PROCESS_PROVIDER)
            .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
                on_kernel_event(&kernel_shared, record, locator);
            })
            .build();
        let (trace, handle) = KernelTrace::new()
            .named(session.to_owned())
            .set_trace_properties(trace_properties())
            .stop_if_exist(true)
            .enable(provider)
            .start()
            .map_err(TraceError::from_ferrisetw)?;
        this.kernel = Some(trace);
        this.threads.push(spawn("tripwarden-etw", move || {
            let _ = KernelTrace::process_from_handle(handle);
        })?);

        let manifest_shared = Arc::clone(&this.shared);
        let mut devices = DeviceMap::default();
        let provider = Provider::by_guid(MANIFEST_PROVIDER)
            .any(MANIFEST_KEYWORD_PROCESS)
            .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
                on_manifest_event(&manifest_shared, &mut devices, record, locator);
            })
            .build();
        let (trace, handle) = UserTrace::new()
            .named(manifest_session)
            .set_trace_properties(trace_properties())
            .stop_if_exist(true)
            .enable(provider)
            .start()
            .map_err(TraceError::from_ferrisetw)?;
        this.manifest = Some(trace);
        this.threads.push(spawn("tripwarden-etw-image", move || {
            let _ = UserTrace::process_from_handle(handle);
        })?);

        let timer_shared = Arc::clone(&this.shared);
        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let timer = spawn("tripwarden-join", move || {
            while stop_rx.recv_timeout(JOIN_TICK) == Err(RecvTimeoutError::Timeout) {
                timer_shared.deliver(Joiner::expire);
            }
        })?;
        this.timer = Some((stop_tx, timer));

        Ok(this)
    }

    /// Queries the current received and lost event counts of both sessions.
    pub fn stats(&self) -> Result<TraceStats, TraceError> {
        let lost =
            control_session_lost(&self.kernel_wide, EVENT_TRACE_CONTROL_QUERY)?.saturating_add(
                control_session_lost(&self.manifest_wide, EVENT_TRACE_CONTROL_QUERY)?,
            );
        Ok(self.counters(lost))
    }

    /// Flushes and stops both ETW sessions, delivers every event still held and returns the
    /// final event statistics.
    pub fn stop(mut self) -> Result<TraceStats, TraceError> {
        // Stopping a session via ControlTraceW flushes buffered events to the real-time
        // consumer so ProcessTrace drains them before returning, and returns final lost counts.
        let kernel = control_session_lost(&self.kernel_wide, EVENT_TRACE_CONTROL_STOP);
        let manifest = control_session_lost(&self.manifest_wide, EVENT_TRACE_CONTROL_STOP);

        // Unblock ProcessTrace via CloseTrace before joining if stopping a session failed.
        if kernel.is_err() {
            drop(self.kernel.take());
        }
        if manifest.is_err() {
            drop(self.manifest.take());
        }
        self.join_threads();
        self.shared.deliver(|joiner, _, ready| joiner.drain(ready));

        let lost = kernel?.saturating_add(manifest?);
        Ok(self.counters(lost))
    }

    fn counters(&self, lost: u64) -> TraceStats {
        TraceStats {
            received: self.shared.received.load(Ordering::Acquire),
            lost,
            undecoded: self.shared.undecoded.load(Ordering::Acquire),
        }
    }

    /// Waits for the ETW and timer threads, then closes the consumer handles.
    fn join_threads(&mut self) {
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
        if let Some((stop_tx, handle)) = self.timer.take() {
            drop(stop_tx);
            let _ = handle.join();
        }
        drop(self.kernel.take());
        drop(self.manifest.take());
    }
}

impl Drop for ProcessTrace {
    fn drop(&mut self) {
        // Dropping a trace closes the consumer handle and stops only its own control handle,
        // so it will never stop a newer session started under the same name.
        drop(self.kernel.take());
        drop(self.manifest.take());
        self.join_threads();
    }
}

fn trace_properties() -> TraceProperties {
    TraceProperties {
        buffer_size: 64,
        min_buffer: 0,
        max_buffer: 0,
        flush_timer: Duration::from_secs(1),
        log_file_mode: LoggingMode::EVENT_TRACE_REAL_TIME_MODE
            | LoggingMode::EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING,
    }
}

fn spawn(name: &str, body: impl FnOnce() + Send + 'static) -> Result<JoinHandle<()>, TraceError> {
    thread::Builder::new()
        .name(name.to_owned())
        .spawn(body)
        .map_err(|err| TraceError::from_message(format!("failed to spawn {name} thread: {err}")))
}

/// The process that owns a session called `prefix` + its pid, with or without the suffix of
/// the second session.
fn session_owner(name: &str, prefix: &str) -> Option<u32> {
    let rest = name.strip_prefix(prefix)?;
    let pid = rest.strip_suffix(MANIFEST_SESSION_SUFFIX).unwrap_or(rest);
    pid.bytes().all(|b| b.is_ascii_digit()).then_some(())?;
    pid.parse().ok()
}

/// Whether there is no process with this pid any more. When in doubt, there is one.
fn process_gone(pid: u32) -> bool {
    // SAFETY: no pointer is passed, and the handle is closed before returning.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return GetLastError() == ERROR_INVALID_PARAMETER;
        }
        let mut code = 0;
        let exited = GetExitCodeProcess(process, &mut code) != 0 && code != STILL_ACTIVE as u32;
        CloseHandle(process);
        exited
    }
}

/// Stops the sessions called `prefix` + the pid of a process that is gone: what a run that did
/// not end in order has left. Returns how many were stopped.
pub fn stop_orphaned_sessions(prefix: &str) -> Result<usize, TraceError> {
    let mut buffers: Vec<ControlPropertiesBuf> = (0..MAX_SESSIONS)
        .map(|_| ControlPropertiesBuf::new())
        .collect();
    let mut pointers: Vec<*mut EVENT_TRACE_PROPERTIES> = buffers
        .iter_mut()
        .map(|buffer| std::ptr::from_mut(buffer).cast())
        .collect();
    let mut count = 0;
    // SAFETY: each pointer is to a whole buffer whose sizes and offsets are set, and there are
    // as many as told.
    let status = unsafe { QueryAllTracesW(pointers.as_mut_ptr(), MAX_SESSIONS as u32, &mut count) };
    if status != ERROR_SUCCESS && status != ERROR_MORE_DATA {
        return Err(TraceError::from_win32("QueryAllTracesW failed", status));
    }
    let mut stopped = 0;
    for buffer in buffers.iter().take(count as usize) {
        let length = buffer.logger_name.iter().position(|&c| c == 0);
        let Some(length) = length else { continue };
        let name = String::from_utf16_lossy(&buffer.logger_name[..length]);
        if session_owner(&name, prefix).is_some_and(process_gone) {
            control_session_lost(&buffer.logger_name[..=length], EVENT_TRACE_CONTROL_STOP)?;
            stopped += 1;
        }
    }
    Ok(stopped)
}

#[repr(C)]
struct ControlPropertiesBuf {
    props: EVENT_TRACE_PROPERTIES,
    logger_name: [u16; TRACE_NAME_BUF_LEN],
    log_file_name: [u16; TRACE_NAME_BUF_LEN],
}

impl ControlPropertiesBuf {
    fn new() -> Self {
        let mut props = EVENT_TRACE_PROPERTIES::default();
        props.Wnode.BufferSize = size_of::<Self>() as u32;
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.LoggerNameOffset = std::mem::offset_of!(Self, logger_name) as u32;
        props.LogFileNameOffset = std::mem::offset_of!(Self, log_file_name) as u32;
        Self {
            props,
            logger_name: [0; TRACE_NAME_BUF_LEN],
            log_file_name: [0; TRACE_NAME_BUF_LEN],
        }
    }
}

fn control_session_lost(
    session_wide: &[u16],
    control_code: EVENT_TRACE_CONTROL,
) -> Result<u64, TraceError> {
    let mut buf = ControlPropertiesBuf::new();
    let zero_handle = CONTROLTRACE_HANDLE { Value: 0 };
    // SAFETY: `session_wide` is NUL-terminated and `buf.props` has its BufferSize and offsets set.
    let status = unsafe {
        ControlTraceW(
            zero_handle,
            session_wide.as_ptr(),
            &mut buf.props,
            control_code,
        )
    };

    if status == ERROR_SUCCESS
        || (control_code == EVENT_TRACE_CONTROL_STOP && status == ERROR_MORE_DATA)
    {
        let lost = u64::from(buf.props.EventsLost) + u64::from(buf.props.RealTimeBuffersLost);
        Ok(lost)
    } else {
        Err(TraceError::from_win32("ControlTraceW failed", status))
    }
}

fn on_kernel_event(shared: &Shared, record: &EventRecord, locator: &SchemaLocator) {
    let opcode = record.opcode();
    if opcode != OPCODE_PROCESS_START && opcode != OPCODE_PROCESS_END {
        // Ignore rundown events (opcodes 3 and 4) and other auxiliary opcodes.
        return;
    }

    let filetime = record.raw_timestamp();
    let schema = locator.event_schema(record).ok();
    let parser = schema.as_ref().map(|s| Parser::create(record, s));

    // The header's process id is the creator's on a start event, so it is no substitute.
    let Some(pid) = parser
        .as_ref()
        .and_then(|p| p.try_parse::<u32>("ProcessId").ok())
    else {
        shared.undecoded.fetch_add(1, Ordering::Relaxed);
        return;
    };

    if opcode == OPCODE_PROCESS_END {
        shared.deliver(|joiner, now, ready| joiner.end(pid, filetime, now, ready));
        return;
    }

    let start = KernelStart {
        pid,
        parent_pid: parser
            .as_ref()
            .and_then(|p| p.try_parse::<u32>("ParentId").ok()),
        filetime,
        command_line: parser
            .as_ref()
            .and_then(|p| p.try_parse::<String>("CommandLine").ok())
            .filter(|s| !s.is_empty()),
    };
    shared.deliver(|joiner, now, ready| joiner.kernel_start(start, now, ready));
}

fn on_manifest_event(
    shared: &Shared,
    devices: &mut DeviceMap,
    record: &EventRecord,
    locator: &SchemaLocator,
) {
    if record.event_id() != MANIFEST_PROCESS_START {
        return;
    }
    let Ok(schema) = locator.event_schema(record) else {
        return;
    };
    let parser = Parser::create(record, &schema);
    // Without a pid there is nothing to join; the kernel logger still reports the process.
    let Ok(pid) = parser.try_parse::<u32>("ProcessID") else {
        return;
    };
    let created = parser
        .try_parse::<FileTime>("CreateTime")
        .ok()
        .and_then(|t| i64::try_from(t.as_unix_timestamp_nanos() / 100 + FILETIME_UNIX_EPOCH).ok())
        .unwrap_or_else(|| record.raw_timestamp());

    let start = ManifestStart {
        pid,
        parent_pid: parser.try_parse::<u32>("ParentProcessID").ok(),
        created,
        image: parser
            .try_parse::<String>("ImageName")
            .ok()
            .and_then(|nt_path| devices.drive_path(&nt_path, query_drive_devices)),
    };
    shared.deliver(|joiner, now, ready| joiner.manifest_start(start, now, ready));
}

/// The device behind each drive letter, as pairs of device name and drive.
fn query_drive_devices() -> Vec<(String, String)> {
    let mut drives = Vec::new();
    let mut target = [0u16; TRACE_NAME_BUF_LEN];
    for letter in b'A'..=b'Z' {
        let drive = [u16::from(letter), u16::from(b':'), 0];
        // SAFETY: `drive` is NUL-terminated and `target` holds the number of units passed.
        let written = unsafe {
            QueryDosDeviceW(
                drive.as_ptr(),
                target.as_mut_ptr(),
                TRACE_NAME_BUF_LEN as u32,
            )
        };
        if written == 0 {
            continue;
        }
        // The result is a list of strings; the first is the current mapping.
        let end = target.iter().position(|&c| c == 0).unwrap_or(0);
        let device = String::from_utf16_lossy(&target[..end]);
        if device.starts_with(r"\Device\") {
            drives.push((device, format!("{}:", char::from(letter))));
        }
    }
    drives
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_the_system_drive_of_this_machine() {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_owned());
        assert!(
            query_drive_devices()
                .iter()
                .any(|(_, letter)| letter.eq_ignore_ascii_case(&drive))
        );
    }

    #[test]
    fn a_session_of_a_development_run_is_told_by_the_pid_in_its_name() {
        let owner = |name| session_owner(name, "Run-");
        assert_eq!(owner("Run-12"), Some(12));
        assert_eq!(owner("Run-12-Image"), Some(12));
        for other in ["Service", "Run-", "Run-x", "Run-+1", "Run-1-Other"] {
            assert_eq!(owner(other), None, "{other}");
        }
    }

    #[test]
    fn a_running_process_is_not_gone() {
        assert!(!process_gone(std::process::id()));
        // No process has a pid that is not a multiple of four this high.
        assert!(process_gone(u32::MAX - 1));
    }

    #[test]
    fn rejects_empty_or_nul_session_name() {
        assert!(ProcessTrace::start("", |_| {}).is_err());
        assert!(ProcessTrace::start("bad\0name", |_| {}).is_err());
    }
}
