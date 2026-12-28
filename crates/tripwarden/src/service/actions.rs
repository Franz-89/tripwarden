//! Runs the jobs of the core on a thread of their own, one at a time and each with a time limit:
//! a service, a task or a file that another program holds must not stop the service, nor make it
//! wait. The core thread never waits for this one, nor this one for the core thread: a job is
//! sent to it, and its result comes back through the queue.

use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::{Duration, Instant};

use tripwarden_actions::{self as actions, Failure, System};
use tripwarden_core::{Action, AutostartEntry, ExclusionKind, ProcessKey, Sha256, WinPath};
use tripwarden_service::{Job, JobResult};
use tripwarden_win::actions::WindowsSystem;

use super::log::Log;
use super::queue::{Message, Queue};

/// A [`System`] that is told which finding the next actions are about.
pub(crate) trait Actor: System + Send + 'static {
    fn set_finding(&mut self, finding: u64);
}

impl Actor for WindowsSystem {
    fn set_finding(&mut self, finding: u64) {
        WindowsSystem::set_finding(self, finding);
    }
}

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

/// How long a job is waited for.
fn time_for(job: &actions::Job, limit: Duration) -> Duration {
    match job {
        actions::Job::Prepare(Action::Quarantine { path, .. })
        | actions::Job::Execute(Action::Quarantine { path, .. }) => {
            limit + extra_time(size_of_file(path))
        }
        // It may put back a large file, and the job does not say its size.
        actions::Job::Undo(_) => limit + extra_time(u64::MAX),
        _ => limit,
    }
}

/// What a job is about, for the log.
fn about(job: &actions::Job) -> String {
    match job {
        actions::Job::Prepare(action) => format!("preparing {action:?}"),
        actions::Job::Execute(action) => match action {
            Action::TerminateProcess(process) => format!("closing process {}", process.pid),
            Action::Quarantine { path, .. } => format!("the quarantine of {}", path.text),
            Action::RemoveAutostart(entry) => {
                format!("the removal of the autostart entry {}", entry.name)
            }
            Action::RemoveExclusion { value, .. } => {
                format!("the removal of the exclusion {value}")
            }
            Action::EnableDefender => "turning Defender on".to_owned(),
        },
        actions::Job::Undo(_) => "an undo".to_owned(),
        actions::Job::Discard(_) => "a deletion from quarantine".to_owned(),
        actions::Job::Measure(_) => "the sizes of what is kept".to_owned(),
    }
}

const WAITING: u8 = 0;
const RUNNING: u8 = 1;
const ENDED: u8 = 2;
const GIVEN_UP: u8 = 3;

/// How far a job sent to the thread has come, as both threads see it.
#[derive(Default)]
pub(crate) struct Progress(AtomicU8);

/// What giving up on a job found.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum GivenUp {
    /// It had not begun, and now it never will.
    NeverRuns,
    /// It cannot be cancelled: the thread is on it until it comes back.
    Running,
    /// It has ended: its result is on the way.
    Ended,
}

impl Progress {
    /// For the thread of the actions: `false` when the job must not run.
    pub fn start(&self) -> bool {
        self.change(WAITING, RUNNING)
    }

    /// For the thread of the actions: `true` when nobody waits any more for what it ran.
    pub fn end(&self) -> bool {
        self.0.swap(ENDED, Ordering::SeqCst) == GIVEN_UP
    }

    pub fn has_ended(&self) -> bool {
        self.0.load(Ordering::SeqCst) == ENDED
    }

    /// For the core thread.
    pub fn give_up(&self) -> GivenUp {
        if self.change(WAITING, GIVEN_UP) {
            GivenUp::NeverRuns
        } else if self.change(RUNNING, GIVEN_UP) {
            GivenUp::Running
        } else {
            GivenUp::Ended
        }
    }

    fn change(&self, from: u8, to: u8) -> bool {
        let order = Ordering::SeqCst;
        self.0.compare_exchange(from, to, order, order).is_ok()
    }
}

/// A job sent to the thread.
struct Sent {
    job: Job,
    progress: Arc<Progress>,
}

/// The job whose result is waited for.
struct UnderWay {
    number: u64,
    until: Instant,
    progress: Arc<Progress>,
}

/// The thread of the actions, as the core thread sees it.
pub(crate) struct Actions {
    thread: Sender<Sent>,
    /// For one job, before what a large file adds.
    limit: Duration,
    under_way: Option<UnderWay>,
    /// The number of a job that was given up on and has not come back.
    stuck: Option<u64>,
    log: Arc<Log>,
}

impl Actions {
    /// Starts the thread, the only one to use `system`.
    pub fn start(
        system: impl Actor,
        limit: Duration,
        queue: Arc<Queue>,
        log: Arc<Log>,
    ) -> io::Result<Self> {
        let (thread, incoming) = mpsc::channel();
        let told = Arc::clone(&log);
        // Never joined: a call that hangs would hang the stop as well.
        thread::Builder::new()
            .name("tripwarden-actions".into())
            .spawn(move || work(system, incoming, &queue, &told))?;
        Ok(Self {
            thread,
            limit,
            under_way: None,
            stuck: None,
            log,
        })
    }

    /// Sends a job to the thread. While that is still on one given up on, returns the job as
    /// refused instead: nothing runs beside it, and nothing waits for it.
    pub fn run(&mut self, job: Job) -> Option<JobResult> {
        if self.stuck.is_some() {
            return Some(job.run(&mut Refusing));
        }
        let progress = Arc::<Progress>::default();
        self.under_way = Some(UnderWay {
            number: job.number(),
            until: Instant::now() + time_for(job.what(), self.limit),
            progress: Arc::clone(&progress),
        });
        // Without a thread no result comes, and the limit says so.
        let _ = self.thread.send(Sent { job, progress });
        None
    }

    /// The thread has come back from the job with this number.
    pub fn came_back(&mut self, number: u64) {
        self.under_way.take_if(|job| job.number == number);
        if self.stuck.take_if(|stuck| *stuck == number).is_some() {
            self.log.line("the action came back");
        }
    }

    /// Until when the job under way is waited for: its limit, or `stop` if that comes first.
    pub fn deadline(&self, stop: Option<Instant>) -> Option<Instant> {
        let until = self.under_way.as_ref()?.until;
        Some(stop.map_or(until, |stop| stop.min(until)))
    }

    /// Gives up on the job under way if its time is over, and returns its number.
    pub fn expired(&mut self, stop: Option<Instant>) -> Option<u64> {
        if Instant::now() < self.deadline(stop)? {
            return None;
        }
        // A result that is on the way is not thrown away for being late in being read.
        if self.under_way.as_ref()?.progress.has_ended() {
            return None;
        }
        self.give_up()
    }

    /// Gives up on the job under way, if there is one, and returns its number.
    pub fn give_up(&mut self) -> Option<u64> {
        let job = self.under_way.take()?;
        if job.progress.give_up() == GivenUp::Running {
            self.stuck = Some(job.number);
            self.log
                .line("an action does not end: no other is run until it does");
        }
        Some(job.number)
    }
}

/// The thread of the actions: the jobs in the order in which they come.
fn work(mut system: impl Actor, incoming: mpsc::Receiver<Sent>, queue: &Queue, log: &Log) {
    for Sent { job, progress } in incoming {
        if !progress.start() {
            continue;
        }
        let mut watched = Watched {
            system: &mut system,
            failure: None,
        };
        // After a panic nobody knows what happened; the thread goes on.
        let result = catch_unwind(AssertUnwindSafe(|| {
            watched.system.set_finding(job.finding());
            job.run(&mut watched)
        }));
        let late = progress.end();
        let (finding, item) = (job.finding(), about(job.what()));
        if result.is_err() {
            log.line(&format!(
                "finding {finding}: an action failed unexpectedly: {item}"
            ));
        } else if late {
            let how = watched.failure.map_or_else(
                || "succeeded".to_owned(),
                |failure| format!("failed ({failure:?})"),
            );
            log.line(&format!(
                "finding {finding}: {item} {how} after it was given up on"
            ));
        }
        queue.push_result(Message::Job {
            number: job.number(),
            result: result.ok().map(Box::new),
        });
    }
}

/// Keeps how the last call failed, for the log: a [`JobResult`] does not tell.
struct Watched<'a, S> {
    system: &'a mut S,
    failure: Option<Failure>,
}

impl<S> Watched<'_, S> {
    fn note<T>(&mut self, result: Result<T, Failure>) -> Result<T, Failure> {
        self.failure = result.as_ref().err().copied();
        result
    }
}

impl<S: System> System for Watched<'_, S> {
    fn prepare(&mut self, action: &Action) -> Result<Option<Vec<u8>>, Failure> {
        let result = self.system.prepare(action);
        self.note(result)
    }

    fn terminate(&mut self, process: &ProcessKey) -> Result<(), Failure> {
        let result = self.system.terminate(process);
        self.note(result)
    }

    fn quarantine(&mut self, path: &WinPath, sha256: &Sha256) -> Result<(), Failure> {
        let result = self.system.quarantine(path, sha256);
        self.note(result)
    }

    fn remove_autostart(&mut self, entry: &AutostartEntry) -> Result<(), Failure> {
        let result = self.system.remove_autostart(entry);
        self.note(result)
    }

    fn remove_exclusion(&mut self, kind: ExclusionKind, value: &str) -> Result<(), Failure> {
        let result = self.system.remove_exclusion(kind, value);
        self.note(result)
    }

    fn enable_defender(&mut self) -> Result<(), Failure> {
        let result = self.system.enable_defender();
        self.note(result)
    }

    fn undo(&mut self, undo: &[u8]) -> Result<(), Failure> {
        let result = self.system.undo(undo);
        self.note(result)
    }

    fn held_size(&mut self, undo: &[u8]) -> Result<u64, Failure> {
        let result = self.system.held_size(undo);
        self.note(result)
    }

    fn discard(&mut self, undo: &[u8]) -> Result<(), Failure> {
        let result = self.system.discard(undo);
        self.note(result)
    }
}

/// Stands for the system while its thread is on a job given up on. Sizes and deletions are
/// refused by the trait itself.
struct Refusing;

impl System for Refusing {
    fn prepare(&mut self, _: &Action) -> Result<Option<Vec<u8>>, Failure> {
        Err(Failure::Refused)
    }

    fn terminate(&mut self, _: &ProcessKey) -> Result<(), Failure> {
        Err(Failure::Refused)
    }

    fn quarantine(&mut self, _: &WinPath, _: &Sha256) -> Result<(), Failure> {
        Err(Failure::Refused)
    }

    fn remove_autostart(&mut self, _: &AutostartEntry) -> Result<(), Failure> {
        Err(Failure::Refused)
    }

    fn remove_exclusion(&mut self, _: ExclusionKind, _: &str) -> Result<(), Failure> {
        Err(Failure::Refused)
    }

    fn enable_defender(&mut self) -> Result<(), Failure> {
        Err(Failure::Refused)
    }

    fn undo(&mut self, _: &[u8]) -> Result<(), Failure> {
        Err(Failure::Refused)
    }
}
