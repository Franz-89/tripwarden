//! The pipe of the service, opened when it can be: another program may have its name, and
//! protection goes on without it until the name is free.

use std::io;
use std::ptr;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tripwarden_win::pipe::{Limits, Server};
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_WARNING_TYPE, RegisterEventSourceW, ReportEventW,
};

use super::log::Log;
use super::queue::Queue;
use super::requests::{ANSWER, Requests};

/// The first wait after a failure, doubled after each other one up to the longest.
const FIRST_WAIT: Duration = Duration::from_millis(500);
const LONGEST_WAIT: Duration = Duration::from_secs(60);
/// How often a taken name is looked at again, at the latest.
const LOOK: Duration = Duration::from_millis(50);

/// Requests for files that the core lets wait at most; it does not export the number.
const SCANS_WAITING: usize = 8;

pub(crate) const CONNECTIONS: usize = 32;

/// An administrator has room for the connections of scans that wait, and still gets through
/// with `status`, `check` and a stop. An ordinary user keeps the usual few.
pub(crate) fn limits() -> Limits {
    Limits {
        connections: CONNECTIONS,
        more_for_administrators: SCANS_WAITING,
        reserved: 8,
        ..Limits::default()
    }
}

/// The pipe and the thread that opens it. It stays open until [`OpenPipe::close`], after the
/// last answer and the last news of the service.
pub(crate) struct OpenPipe {
    close: Sender<()>,
    thread: JoinHandle<()>,
}

impl OpenPipe {
    pub fn close(self) {
        drop(self.close);
        let _ = self.thread.join();
    }
}

/// Opens the pipe `name` on a thread of its own, trying again until it can.
pub(crate) fn keep_open(
    name: String,
    queue: Arc<Queue>,
    log: Arc<Log>,
    tell: impl Fn(&str) + Send + 'static,
) -> io::Result<OpenPipe> {
    let (close, closed) = mpsc::channel();
    let thread = thread::Builder::new()
        .name("tripwarden-pipe-open".into())
        .spawn(move || serve(&name, &queue, &log, &tell, &closed))?;
    Ok(OpenPipe { close, thread })
}

/// One warning in the Application event log of Windows: a user who cannot reach the service
/// may not be allowed to read its own log.
pub(crate) fn warn_in_windows(message: &str) {
    let source: Vec<u16> = "Tripwarden".encode_utf16().chain([0]).collect();
    let text: Vec<u16> = message.encode_utf16().take(30_000).chain([0]).collect();
    // SAFETY: the local computer and a NUL-terminated source name.
    let source = unsafe { RegisterEventSourceW(ptr::null(), source.as_ptr()) };
    if source.is_null() {
        return;
    }
    let strings = [text.as_ptr()];
    // SAFETY: the source is open; one NUL-terminated string, no identifier and no data.
    unsafe {
        ReportEventW(
            source,
            EVENTLOG_WARNING_TYPE,
            0,
            0,
            ptr::null_mut(),
            1,
            0,
            strings.as_ptr(),
            ptr::null(),
        );
        DeregisterEventSource(source);
    }
}

fn serve(name: &str, queue: &Arc<Queue>, log: &Log, tell: &dyn Fn(&str), closed: &Receiver<()>) {
    let mut wait = FIRST_WAIT;
    let mut told = None;
    let mut warned = false;
    loop {
        let requests = Requests {
            queue: Arc::clone(queue),
            wait: ANSWER,
        };
        let why = match Server::start(name, requests, limits()) {
            Ok(mut server) => {
                log.line("the pipe is open");
                // Nothing is ever sent: it ends when the service drops the other end.
                let _ = closed.recv();
                server.stop();
                return;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                if !warned {
                    warned = true;
                    tell(&format!(
                        "another program already has the pipe name {name}, so no command reaches \
                         the service. Protection goes on; the name is taken as soon as it is free."
                    ));
                }
                format!("another program already has the pipe name {name}")
            }
            Err(error) => format!("the pipe cannot be opened: {error}"),
        };
        // Each reason once: the log is not filled while the name stays taken.
        if told.as_ref() != Some(&why) {
            log.line(&format!("{why}; it is tried again"));
            told = Some(why);
        }
        let next = Instant::now() + wait;
        wait = (wait * 2).min(LONGEST_WAIT);
        while Instant::now() < next {
            if closed.recv_timeout(LOOK) != Err(RecvTimeoutError::Timeout) {
                return;
            }
        }
    }
}
