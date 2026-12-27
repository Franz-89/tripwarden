use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ferrisetw::parser::Parser;
use ferrisetw::provider::{Provider, kernel_providers};
use ferrisetw::trace::{KernelTrace, LoggingMode, TraceProperties, TraceTrait};
use ferrisetw::{EventRecord, SchemaLocator};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, ERROR_SUCCESS,
    FILETIME, GetLastError, HANDLE,
};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, ControlTraceW, EVENT_TRACE_CONTROL, EVENT_TRACE_CONTROL_QUERY,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_PROPERTIES, WNODE_FLAG_TRACED_GUID,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

/// Kernel Process provider opcodes.
const OPCODE_PROCESS_START: u8 = 1;
const OPCODE_PROCESS_END: u8 = 2;

/// Milliseconds between Windows FILETIME epoch (1601-01-01) and Unix epoch (1970-01-01).
const FILETIME_UNIX_EPOCH_MS: i64 = 11_644_473_600_000;

/// Maximum UTF-16 buffer capacity for logger/log file names in `EVENT_TRACE_PROPERTIES`.
const TRACE_NAME_BUF_LEN: usize = 1024;

/// Initial UTF-16 buffer length for `QueryFullProcessImageNameW`.
const INITIAL_IMAGE_PATH_LEN: usize = 512;

/// Maximum UTF-16 buffer length for `QueryFullProcessImageNameW`.
const MAX_IMAGE_PATH_LEN: usize = 32_768;

/// Largest gap, in FILETIME ticks (100 ns), between a start event and the creation time of the
/// process that now holds its pid for the two to be considered the same process (50 ms).
const CREATION_TIME_TOLERANCE: u64 = 500_000;

/// Process creation metadata delivered by ETW.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawProcess {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub time_ms: i64,
    pub image: Option<String>,
    pub command_line: Option<String>,
}

/// Process lifecycle events produced by [`ProcessTrace`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawEvent {
    Started(RawProcess),
    Ended { pid: u32, time_ms: i64 },
}

/// Event delivery counters for a [`ProcessTrace`] session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceStats {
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
    fn from_message(message: impl Into<String>) -> Self {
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

/// Live ETW kernel process trace session.
pub struct ProcessTrace {
    session_wide: Vec<u16>,
    trace: Option<KernelTrace>,
    thread: Option<JoinHandle<()>>,
    received: Arc<AtomicU64>,
    undecoded: Arc<AtomicU64>,
}

impl ProcessTrace {
    /// Starts a real-time kernel process ETW trace under `session`.
    ///
    /// If a leftover session with the exact same name is already running, only that session is
    /// stopped before starting the new one.
    pub fn start(
        session: &str,
        on_event: impl FnMut(RawEvent) + Send + 'static,
    ) -> Result<Self, TraceError> {
        if session.is_empty() || session.contains('\0') {
            return Err(TraceError::from_message("invalid ETW session name"));
        }

        let session_wide: Vec<u16> = session.encode_utf16().chain(std::iter::once(0)).collect();
        let received = Arc::new(AtomicU64::new(0));
        let received_cb = Arc::clone(&received);
        let undecoded = Arc::new(AtomicU64::new(0));
        let undecoded_cb = Arc::clone(&undecoded);
        let callback = Mutex::new(on_event);

        let provider = Provider::kernel(&kernel_providers::PROCESS_PROVIDER)
            .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
                match decode_process_event(record, locator) {
                    Decoded::Event(event) => {
                        received_cb.fetch_add(1, Ordering::Relaxed);
                        if let Ok(mut cb) = callback.lock() {
                            cb(event);
                        }
                    }
                    Decoded::Undecoded => {
                        undecoded_cb.fetch_add(1, Ordering::Relaxed);
                    }
                    Decoded::Ignored => {}
                }
            })
            .build();

        let props = TraceProperties {
            buffer_size: 64,
            min_buffer: 0,
            max_buffer: 0,
            flush_timer: Duration::from_secs(1),
            log_file_mode: LoggingMode::EVENT_TRACE_REAL_TIME_MODE
                | LoggingMode::EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING,
        };

        let (trace, trace_handle) = KernelTrace::new()
            .named(session.to_owned())
            .set_trace_properties(props)
            .stop_if_exist(true)
            .enable(provider)
            .start()
            .map_err(TraceError::from_ferrisetw)?;

        let thread = thread::Builder::new()
            .name("tripwarden-etw".to_owned())
            .spawn(move || {
                let _ = KernelTrace::process_from_handle(trace_handle);
            })
            .map_err(|err| {
                TraceError::from_message(format!("failed to spawn ETW thread: {err}"))
            })?;

        Ok(Self {
            session_wide,
            trace: Some(trace),
            thread: Some(thread),
            received,
            undecoded,
        })
    }

    /// Queries the current received and lost event counts for this session.
    pub fn stats(&self) -> Result<TraceStats, TraceError> {
        let lost = control_session_lost(&self.session_wide, EVENT_TRACE_CONTROL_QUERY)?;
        Ok(TraceStats {
            received: self.received.load(Ordering::Acquire),
            lost,
            undecoded: self.undecoded.load(Ordering::Acquire),
        })
    }

    /// Flushes and stops the ETW session, waits for pending callbacks to finish, and returns
    /// the final event statistics.
    pub fn stop(mut self) -> Result<TraceStats, TraceError> {
        // Stopping the session via ControlTraceW flushes buffered events to the real-time
        // consumer so ProcessTrace drains them before returning, and returns final lost counts.
        let stop_result = control_session_lost(&self.session_wide, EVENT_TRACE_CONTROL_STOP);

        if stop_result.is_err() {
            // Unblock ProcessTrace via CloseTrace before joining if stopping the session failed.
            drop(self.trace.take());
        }

        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }

        // Close the consumer handle after the processing thread has exited.
        drop(self.trace.take());

        let lost = stop_result?;
        let received = self.received.load(Ordering::Acquire);
        let undecoded = self.undecoded.load(Ordering::Acquire);
        Ok(TraceStats {
            received,
            lost,
            undecoded,
        })
    }
}

impl Drop for ProcessTrace {
    fn drop(&mut self) {
        // Dropping KernelTrace closes the consumer handle and stops only its own control handle,
        // so it will never stop a newer session started under the same name.
        drop(self.trace.take());
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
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

fn filetime_to_unix_ms(filetime_100ns: i64) -> i64 {
    (filetime_100ns / 10_000).saturating_sub(FILETIME_UNIX_EPOCH_MS)
}

/// Outcome of decoding one kernel record.
enum Decoded {
    Event(RawEvent),
    /// A start or end event whose process id could not be read.
    Undecoded,
    Ignored,
}

fn decode_process_event(record: &EventRecord, locator: &SchemaLocator) -> Decoded {
    let opcode = record.opcode();
    if opcode != OPCODE_PROCESS_START && opcode != OPCODE_PROCESS_END {
        // Ignore rundown events (opcodes 3 and 4) and other auxiliary opcodes.
        return Decoded::Ignored;
    }

    let filetime = record.raw_timestamp();
    let time_ms = filetime_to_unix_ms(filetime);
    let schema = locator.event_schema(record).ok();
    let parser = schema.as_ref().map(|s| Parser::create(record, s));

    // The header's process id is the creator's on a start event, so it is no substitute.
    let Some(pid) = parser
        .as_ref()
        .and_then(|p| p.try_parse::<u32>("ProcessId").ok())
    else {
        return Decoded::Undecoded;
    };

    if opcode == OPCODE_PROCESS_END {
        return Decoded::Event(RawEvent::Ended { pid, time_ms });
    }

    let parent_pid = parser
        .as_ref()
        .and_then(|p| p.try_parse::<u32>("ParentId").ok());
    let command_line = parser
        .as_ref()
        .and_then(|p| p.try_parse::<String>("CommandLine").ok())
        .filter(|s| !s.is_empty());
    let image = query_full_process_image_name(pid, filetime);

    Decoded::Event(RawEvent::Started(RawProcess {
        pid,
        parent_pid,
        time_ms,
        image,
        command_line,
    }))
}

/// Creation time of the process behind `handle`, as a FILETIME.
fn process_creation_filetime(handle: HANDLE) -> Option<i64> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: `handle` grants limited query access and all four outputs are valid FILETIMEs.
    let ok = unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
    if ok == 0 {
        return None;
    }
    let ticks = (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime);
    i64::try_from(ticks).ok()
}

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an open Win32 handle owned exclusively by this guard.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Full image path of the process that had `pid` at `event_filetime`.
///
/// Events arrive late, so the pid may already belong to a newer process: `None` in that case.
fn query_full_process_image_name(pid: u32, event_filetime: i64) -> Option<String> {
    if pid == 0 {
        return None;
    }

    // SAFETY: opens a limited-query handle to `pid`; closed by `OwnedHandle`.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let _guard = OwnedHandle(handle);

    if process_creation_filetime(handle)?.abs_diff(event_filetime) > CREATION_TIME_TOLERANCE {
        return None;
    }

    let mut capacity = INITIAL_IMAGE_PATH_LEN;
    loop {
        let mut buf = vec![0u16; capacity];
        let mut len = u32::try_from(buf.len()).ok()?;
        // SAFETY: `handle` is open for PROCESS_QUERY_LIMITED_INFORMATION and `buf` has `len` u16s.
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
        if ok != 0 {
            let text = String::from_utf16_lossy(&buf[..(len as usize)]);
            return (!text.is_empty()).then_some(text);
        }

        // SAFETY: reads the thread-local error code set by QueryFullProcessImageNameW.
        let err = unsafe { GetLastError() };
        if err == ERROR_INSUFFICIENT_BUFFER && capacity < MAX_IMAGE_PATH_LEN {
            capacity = (capacity * 2).min(MAX_IMAGE_PATH_LEN);
            continue;
        }
        return None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_filetime_to_unix_ms() {
        // 1970-01-01T00:00:00Z in Windows FILETIME (100-ns ticks since 1601-01-01).
        assert_eq!(filetime_to_unix_ms(116_444_736_000_000_000), 0);
        // 1970-01-01T00:00:01.234Z.
        assert_eq!(filetime_to_unix_ms(116_444_736_012_340_000), 1_234);
    }

    #[test]
    fn queries_image_name_only_for_the_process_of_the_event() {
        use windows_sys::Win32::System::Threading::GetCurrentProcess;

        // SAFETY: returns the current-process pseudo-handle, which needs no closing.
        let current = unsafe { GetCurrentProcess() };
        let created = process_creation_filetime(current).expect("creation time");
        let pid = std::process::id();

        let image = query_full_process_image_name(pid, created + 400_000);
        assert!(
            image.as_deref().is_some_and(|p| p.ends_with(".exe")),
            "expected full .exe path for current process, got {image:?}"
        );
        // An event 1 s older or newer than this process belongs to another holder of the pid.
        assert_eq!(
            query_full_process_image_name(pid, created - 10_000_000),
            None
        );
        assert_eq!(
            query_full_process_image_name(pid, created + 10_000_000),
            None
        );
    }

    #[test]
    fn rejects_empty_or_nul_session_name() {
        assert!(ProcessTrace::start("", |_| {}).is_err());
        assert!(ProcessTrace::start("bad\0name", |_| {}).is_err());
    }
}
