//! The pipe of the service, opened when it can be: another program may have its name, and
//! protection goes on without it until the name is free.

use std::io;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tripwarden_win::pipe::{Limits, Server};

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
pub(crate) fn keep_open(name: String, queue: Arc<Queue>, log: Arc<Log>) -> io::Result<OpenPipe> {
    let (close, closed) = mpsc::channel();
    let thread = thread::Builder::new()
        .name("tripwarden-pipe-open".into())
        .spawn(move || serve(&name, &queue, &log, &closed))?;
    Ok(OpenPipe { close, thread })
}

fn serve(name: &str, queue: &Arc<Queue>, log: &Log, closed: &Receiver<()>) {
    let mut wait = FIRST_WAIT;
    let mut told = None;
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
