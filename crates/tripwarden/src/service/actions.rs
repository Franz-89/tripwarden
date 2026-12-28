//! Runs actions on a thread of their own, with a time limit: a service, a task or a file that
//! another program holds must not stop the service.

use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use tripwarden_actions::{Failure, System};
use tripwarden_core::{Action, AutostartEntry, ExclusionKind, ProcessKey, Sha256, WinPath};
use tripwarden_win::actions::WindowsSystem;
use windows_sys::Win32::Foundation::{ERROR_INTERNAL_ERROR, WAIT_TIMEOUT};

use super::queue::Queue;

/// A [`System`] that is told which finding the next actions are about.
pub(crate) trait Actor: System + Send + 'static {
    fn set_finding(&mut self, finding: u64);
}

impl Actor for WindowsSystem {
    fn set_finding(&mut self, finding: u64) {
        WindowsSystem::set_finding(self, finding);
    }
}

type Job<S> = Box<dyn FnOnce(&mut S) + Send>;

/// How much longer than the limit an action on a file of `size` bytes may take: it is read and
/// written again, even on a slow disk at this pace.
pub(crate) fn extra_time(size: u64) -> Duration {
    const BYTES_PER_SECOND: u64 = 10 << 20;
    const MOST: u64 = 10 * 60;
    Duration::from_secs((size / BYTES_PER_SECOND).min(MOST))
}

/// The size of a file on a drive of this PC, from its folder entry; zero when it is elsewhere or
/// cannot be told.
fn size_of_file(path: &WinPath) -> u64 {
    let local = matches!(path.text.as_bytes(), [_, b':', b'\\', ..]);
    let metadata = local.then(|| std::fs::symlink_metadata(&path.text).ok());
    metadata.flatten().map_or(0, |metadata| metadata.len())
}

type Late = Arc<dyn Fn(String) + Send + Sync>;

/// The [`System`] of the core thread. An answer that does not come in time is a failure, never a
/// success, and while that call is still running every other one is refused.
pub(crate) struct Proxy<S> {
    jobs: Sender<Job<S>>,
    busy: Arc<AtomicBool>,
    finding: u64,
    /// Longest wait for one call.
    limit: Duration,
    /// Once the service is stopping, the wait ends this long after it was asked to.
    last_wait: Duration,
    queue: Arc<Queue>,
    /// Told how a call that was given up on ended.
    late: Late,
}

impl<S: Actor> Proxy<S> {
    pub fn start(
        mut system: S,
        limit: Duration,
        last_wait: Duration,
        queue: Arc<Queue>,
    ) -> io::Result<Self> {
        let (jobs, incoming) = mpsc::channel::<Job<S>>();
        // Never joined: a call that hangs would hang the stop as well.
        thread::Builder::new()
            .name("tripwarden-actions".into())
            .spawn(move || {
                for job in incoming {
                    job(&mut system);
                }
            })?;
        Ok(Self {
            jobs,
            busy: Arc::new(AtomicBool::new(false)),
            finding: 0,
            limit,
            last_wait,
            queue,
            late: Arc::new(|_| {}),
        })
    }

    pub fn set_finding(&mut self, finding: u64) {
        self.finding = finding;
    }

    /// Whether a call that was given up on has still not come back. To be asked between calls.
    pub fn stuck(&self) -> bool {
        self.busy.load(Ordering::SeqCst)
    }

    pub fn on_late(&mut self, late: impl Fn(String) + Send + Sync + 'static) {
        self.late = Arc::new(late);
    }

    /// Makes one call about `item`, waiting `extra` time beyond the limit for it.
    fn call<T: Send + 'static>(
        &mut self,
        item: String,
        extra: Duration,
        call: impl FnOnce(&mut S) -> Result<T, Failure> + Send + 'static,
    ) -> Result<T, Failure> {
        const UNKNOWN: Failure = Failure::Other(ERROR_INTERNAL_ERROR as i32);
        // Too late for this one: it would act with nobody to hear how it went.
        let stopping = self.queue.stopping_since();
        if stopping.is_some_and(|at| at.elapsed() >= self.last_wait) {
            return Err(Failure::Refused);
        }
        if self.busy.swap(true, Ordering::SeqCst) {
            return Err(Failure::Refused);
        }
        let (reply, answer) = mpsc::channel();
        let busy = Arc::clone(&self.busy);
        let finding = self.finding;
        let late = Arc::clone(&self.late);
        let job: Job<S> = Box::new(move |system| {
            // After a panic the answer is not known; the thread goes on.
            let result = catch_unwind(AssertUnwindSafe(|| {
                system.set_finding(finding);
                call(system)
            }));
            busy.store(false, Ordering::SeqCst);
            if let Ok(result) = result
                && let Err(unheard) = reply.send(result)
            {
                let how = match unheard.0 {
                    Ok(_) => "succeeded".to_owned(),
                    Err(failure) => format!("failed ({failure:?})"),
                };
                late(format!(
                    "finding {finding}: {item} {how} after it was given up on"
                ));
            }
        });
        if self.jobs.send(job).is_err() {
            return Err(UNKNOWN);
        }
        let deadline = Instant::now() + self.limit + extra;
        loop {
            let stop = self.queue.stopping_since().map(|at| at + self.last_wait);
            let end = stop.map_or(deadline, |stop| stop.min(deadline));
            let left = end.saturating_duration_since(Instant::now());
            match answer.recv_timeout(left.min(Duration::from_millis(100))) {
                Ok(result) => return result,
                Err(RecvTimeoutError::Disconnected) => return Err(UNKNOWN),
                Err(RecvTimeoutError::Timeout) if left.is_zero() => {
                    return Err(Failure::Other(WAIT_TIMEOUT as i32));
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
    }
}

impl<S: Actor> System for Proxy<S> {
    fn prepare(&mut self, action: &Action) -> Result<Option<Vec<u8>>, Failure> {
        let action = action.clone();
        let extra = match &action {
            Action::Quarantine { path, .. } => extra_time(size_of_file(path)),
            _ => Duration::ZERO,
        };
        let item = format!("preparing {action:?}");
        self.call(item, extra, move |system| system.prepare(&action))
    }

    fn terminate(&mut self, process: &ProcessKey) -> Result<(), Failure> {
        let process = *process;
        let item = format!("closing process {}", process.pid);
        self.call(item, Duration::ZERO, move |system| {
            system.terminate(&process)
        })
    }

    fn quarantine(&mut self, path: &WinPath, sha256: &Sha256) -> Result<(), Failure> {
        let (path, sha256) = (path.clone(), *sha256);
        let item = format!("the quarantine of {}", path.text);
        let extra = extra_time(size_of_file(&path));
        self.call(item, extra, move |system| system.quarantine(&path, &sha256))
    }

    fn remove_autostart(&mut self, entry: &AutostartEntry) -> Result<(), Failure> {
        let entry = entry.clone();
        let item = format!("the removal of the autostart entry {}", entry.name);
        self.call(item, Duration::ZERO, move |system| {
            system.remove_autostart(&entry)
        })
    }

    fn remove_exclusion(&mut self, kind: ExclusionKind, value: &str) -> Result<(), Failure> {
        let value = value.to_owned();
        let item = format!("the removal of the exclusion {value}");
        self.call(item, Duration::ZERO, move |system| {
            system.remove_exclusion(kind, &value)
        })
    }

    fn enable_defender(&mut self) -> Result<(), Failure> {
        let item = "turning Defender on".to_owned();
        self.call(item, Duration::ZERO, |system| system.enable_defender())
    }

    fn undo(&mut self, undo: &[u8]) -> Result<(), Failure> {
        let undo = undo.to_vec();
        let item = "an undo".to_owned();
        self.call(item, Duration::ZERO, move |system| system.undo(&undo))
    }

    fn held_size(&mut self, undo: &[u8]) -> Result<u64, Failure> {
        let undo = undo.to_vec();
        let item = "the size of what is kept".to_owned();
        self.call(item, Duration::ZERO, move |system| system.held_size(&undo))
    }

    fn discard(&mut self, undo: &[u8]) -> Result<(), Failure> {
        let undo = undo.to_vec();
        let item = "a deletion from quarantine".to_owned();
        self.call(item, Duration::ZERO, move |system| system.discard(&undo))
    }
}
