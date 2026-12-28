//! Overlapped input and output: each wait ends with the data, a time limit or a signal.

use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_OPERATION_ABORTED,
    ERROR_PIPE_NOT_CONNECTED, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects,
};

/// How much is read at a time.
const CHUNK: usize = 4 * 1024;
/// The most that is waited for the other side once a connection is to be closed.
pub(super) const PARTING: Duration = Duration::from_secs(1);

pub(super) struct Event(OwnedHandle);

impl Event {
    /// Stays set until it is reset.
    pub(super) fn manual() -> io::Result<Self> {
        Self::new(1)
    }

    /// Set until one wait has seen it.
    pub(super) fn auto() -> io::Result<Self> {
        Self::new(0)
    }

    fn new(manual: i32) -> io::Result<Self> {
        // SAFETY: no name and default security.
        let event = unsafe { CreateEventW(ptr::null(), manual, 0, ptr::null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the handle is new and owned here.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(event) }))
    }

    pub(super) fn set(&self) {
        // SAFETY: the event is open.
        unsafe { SetEvent(self.raw()) };
    }

    pub(super) fn raw(&self) -> HANDLE {
        self.0.as_raw_handle()
    }

    /// Of a manual event: a wait on an automatic one would reset it.
    pub(super) fn is_set(&self) -> bool {
        matches!(wait(&[self.raw()], Some(Instant::now())), Ok(Some(0)))
    }
}

/// The position of the first signalled handle, or `None` when `deadline` passed.
pub(super) fn wait(handles: &[HANDLE], deadline: Option<Instant>) -> io::Result<Option<usize>> {
    let millis = match deadline {
        None => INFINITE,
        Some(deadline) => {
            let left = deadline.saturating_duration_since(Instant::now());
            // Rounded up, so that a wait does not end before its deadline.
            u32::try_from(left.as_nanos().div_ceil(1_000_000))
                .unwrap_or(INFINITE - 1)
                .min(INFINITE - 1)
        }
    };
    // SAFETY: the slice holds open handles, and as many as stated.
    let result =
        unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, millis) };
    if result == WAIT_TIMEOUT {
        return Ok(None);
    }
    let index = result.wrapping_sub(WAIT_OBJECT_0) as usize;
    if index < handles.len() {
        Ok(Some(index))
    } else {
        Err(io::Error::last_os_error())
    }
}

fn timed_out() -> io::Error {
    io::ErrorKind::TimedOut.into()
}

/// Not `Interrupted`, which readers and writers try again.
pub(super) fn told_to_stop() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "told to stop")
}

fn gone(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error().map(|code| code as u32),
        Some(ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | ERROR_NO_DATA)
    )
}

/// Cancels an operation and waits until Windows is done with its buffer.
///
/// # Safety
/// `overlapped` belongs to an operation started on `handle`, which is open.
pub(super) unsafe fn cancel_io(handle: HANDLE, overlapped: *const OVERLAPPED) {
    let mut moved = 0;
    // SAFETY: the caller's promise; the second call returns when the operation has ended.
    unsafe {
        CancelIoEx(handle, overlapped);
        GetOverlappedResult(handle, overlapped, &mut moved, 1);
    }
}

/// The bytes moved by an operation that has ended.
///
/// # Safety
/// As for [`cancel_io`].
pub(super) unsafe fn result(handle: HANDLE, overlapped: *const OVERLAPPED) -> io::Result<usize> {
    let mut moved = 0;
    // SAFETY: the caller's promise; `moved` receives one value.
    if unsafe { GetOverlappedResult(handle, overlapped, &mut moved, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(moved as usize)
}

/// Whether a call that was to start an operation did.
fn started(done: i32) -> io::Result<()> {
    if done != 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_IO_PENDING as i32) {
        Ok(())
    } else {
        Err(error)
    }
}

pub(super) enum Arrived {
    /// There are bytes to read.
    Data,
    /// The other side is gone.
    Closed,
    /// The wake event was set; a read stays under way.
    Woken,
}

/// One connection over an open pipe handle. A read may stay under way between two calls.
pub(super) struct Pipe {
    // Heap memory: Windows writes into both while a read is under way.
    overlapped: Box<OVERLAPPED>,
    buffer: Box<[u8; CHUNK]>,
    start: usize,
    end: usize,
    pending: bool,
    /// Set when a write was first told to hurry: no write goes on after it.
    parting: Option<Instant>,
    read: Event,
    write: Event,
    handle: Arc<OwnedHandle>,
}

// SAFETY: the pointers inside `OVERLAPPED` are only an event handle, usable from any thread, and
// an operation can be waited for and cancelled from any thread.
unsafe impl Send for Pipe {}

impl Pipe {
    pub(super) fn new(handle: Arc<OwnedHandle>) -> io::Result<Self> {
        Ok(Self {
            overlapped: Box::default(),
            buffer: Box::new([0; CHUNK]),
            start: 0,
            end: 0,
            pending: false,
            parting: None,
            read: Event::manual()?,
            write: Event::manual()?,
            handle,
        })
    }

    pub(super) fn raw(&self) -> HANDLE {
        self.handle.as_raw_handle()
    }

    pub(super) fn parting(&self) -> Option<Instant> {
        self.parting
    }

    /// Throws away what was read and not yet taken.
    pub(super) fn discard(&mut self) {
        self.start = self.end;
    }

    /// Waits for bytes. An error of kind `TimedOut` leaves the connection usable; one of kind
    /// `ConnectionAborted` says that one of `stop` was set.
    pub(super) fn receive(
        &mut self,
        stop: &[HANDLE],
        wake: Option<HANDLE>,
        deadline: Option<Instant>,
    ) -> io::Result<Arrived> {
        loop {
            if self.start < self.end {
                return Ok(Arrived::Data);
            }
            if !self.pending {
                *self.overlapped = OVERLAPPED {
                    hEvent: self.read.raw(),
                    ..OVERLAPPED::default()
                };
                // SAFETY: the handle is open; the buffer and the structure live on the heap
                // until the read has ended, which `drop` makes sure of.
                let done = unsafe {
                    ReadFile(
                        self.handle.as_raw_handle(),
                        self.buffer.as_mut_ptr(),
                        CHUNK as u32,
                        ptr::null_mut(),
                        &mut *self.overlapped,
                    )
                };
                match started(done) {
                    Ok(()) => self.pending = true,
                    Err(error) if gone(&error) => return Ok(Arrived::Closed),
                    Err(error) => return Err(error),
                }
            }
            // In order of precedence: a caller that never stops sending is still stopped, and
            // does not hold back what is to be sent to it.
            let mut handles = stop.to_vec();
            handles.extend(wake);
            handles.push(self.read.raw());
            match wait(&handles, deadline)? {
                None => return Err(timed_out()),
                Some(index) if index < stop.len() => return Err(told_to_stop()),
                Some(index) if index + 1 < handles.len() => return Ok(Arrived::Woken),
                Some(_) => {}
            }
            self.pending = false;
            // SAFETY: the read on this handle has ended.
            match unsafe { result(self.raw(), &*self.overlapped) } {
                Ok(count) => (self.start, self.end) = (0, count),
                // Cancelled because the thread that started it ended: start again.
                Err(error) if error.raw_os_error() == Some(ERROR_OPERATION_ABORTED as i32) => {}
                Err(error) if gone(&error) => return Ok(Arrived::Closed),
                Err(error) => return Err(error),
            }
        }
    }

    /// One of `stop` cancels the write at once; the first of `hurry` to be set leaves it at
    /// most [`PARTING`] more, so that a message being read is not cut halfway.
    fn send(
        &mut self,
        bytes: &[u8],
        stop: &[HANDLE],
        hurry: &[HANDLE],
        deadline: Instant,
    ) -> io::Result<usize> {
        let mut overlapped = OVERLAPPED {
            hEvent: self.write.raw(),
            ..OVERLAPPED::default()
        };
        let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        // SAFETY: the handle is open; `bytes` and `overlapped` outlive the write, because every
        // path below ends it before returning.
        let done = unsafe {
            WriteFile(
                self.raw(),
                bytes.as_ptr(),
                length,
                ptr::null_mut(),
                &mut overlapped,
            )
        };
        started(done)?;
        let deadline = self
            .parting
            .map_or(deadline, |parting| parting.min(deadline));
        let mut handles = stop.to_vec();
        handles.push(self.write.raw());
        // After the write itself: one that has ended is not told to hurry.
        if self.parting.is_none() {
            handles.extend(hurry);
        }
        let mut waited = wait(&handles, Some(deadline));
        if matches!(waited, Ok(Some(index)) if index > stop.len()) {
            let parting = Instant::now() + PARTING;
            self.parting = Some(parting);
            handles.truncate(stop.len() + 1);
            waited = wait(&handles, Some(deadline.min(parting)));
        }
        if matches!(waited, Ok(Some(index)) if index == stop.len()) {
            // SAFETY: the write on this handle has ended.
            return unsafe { result(self.raw(), &overlapped) };
        }
        // SAFETY: the write was started on this handle.
        unsafe { cancel_io(self.raw(), &overlapped) };
        Err(match waited {
            Ok(Some(_)) => told_to_stop(),
            Ok(None) => timed_out(),
            Err(error) => error,
        })
    }

    /// Reading and writing that end by `deadline`, or when one of `stop` is set.
    pub(super) fn within<'a>(&'a mut self, stop: &'a [HANDLE], deadline: Instant) -> Within<'a> {
        Within {
            pipe: self,
            stop,
            hurry: &[],
            deadline,
        }
    }

    /// Writing that ends by `deadline`, or soon after one of `hurry` is set.
    pub(super) fn finishing<'a>(
        &'a mut self,
        hurry: &'a [HANDLE],
        deadline: Instant,
    ) -> Within<'a> {
        Within {
            pipe: self,
            stop: &[],
            hurry,
            deadline,
        }
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        if self.pending {
            // SAFETY: the read was started on this handle, still open.
            unsafe { cancel_io(self.raw(), &*self.overlapped) };
        }
    }
}

pub(super) struct Within<'a> {
    pipe: &'a mut Pipe,
    stop: &'a [HANDLE],
    hurry: &'a [HANDLE],
    deadline: Instant,
}

impl Read for Within<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // A sender of one byte at a time must not stretch the limit.
        if Instant::now() > self.deadline {
            return Err(timed_out());
        }
        match self.pipe.receive(self.stop, None, Some(self.deadline))? {
            Arrived::Data => {
                let pipe = &mut *self.pipe;
                let count = buf.len().min(pipe.end - pipe.start);
                buf[..count].copy_from_slice(&pipe.buffer[pipe.start..pipe.start + count]);
                pipe.start += count;
                Ok(count)
            }
            Arrived::Closed | Arrived::Woken => Ok(0),
        }
    }
}

impl Write for Within<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.pipe.send(buf, self.stop, self.hurry, self.deadline)
    }

    /// Nothing is kept here. `FlushFileBuffers` would wait for the other side without limit.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
