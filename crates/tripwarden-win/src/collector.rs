//! Joins the event sources and hands their [`Event`]s to the caller over a bounded channel.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tripwarden_core::{Event, EventKind, ProcessKey, Timestamp, WinPath};

use crate::event::RawEvent;
use crate::process_table::ProcessTable;

/// How long a closing collector waits for room for its last loss report.
const CLOSE_WAIT: Duration = Duration::from_secs(5);

/// The caller's channel: never blocks while collecting, counts what does not fit and reports it.
pub(crate) struct Outbox {
    state: Mutex<OutboxState>,
    lost: AtomicU64,
}

struct OutboxState {
    /// `None` once closed.
    events: Option<SyncSender<Event>>,
    /// Lost events not yet reported with `EventsLost`.
    unreported: u64,
    /// The last thing queued was a loss report.
    reported_last: bool,
}

impl Outbox {
    pub(crate) fn new(events: SyncSender<Event>) -> Self {
        Self {
            state: Mutex::new(OutboxState {
                events: Some(events),
                unreported: 0,
                reported_last: false,
            }),
            lost: AtomicU64::new(0),
        }
    }

    /// Queues `event`, or counts it as lost and returns `false`.
    pub(crate) fn send(&self, event: Event) -> bool {
        let Ok(mut state) = self.state.lock() else {
            self.lost.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        // A pending report goes first, but never twice in a row: under a long overload the
        // reports must not take every free slot.
        if !state.reported_last {
            state.report();
        }
        let queued = state
            .events
            .as_ref()
            .is_some_and(|tx| tx.try_send(event).is_ok());
        if queued {
            state.reported_last = false;
        } else {
            state.unreported += 1;
            self.lost.fetch_add(1, Ordering::Relaxed);
        }
        queued
    }

    /// Queues `event`, waiting a while for room unless `give_up`: for what is not urgent and
    /// comes all at once. It is counted as lost when it still does not fit.
    pub(crate) fn send_waiting(&self, event: Event, give_up: &AtomicBool) -> bool {
        let deadline = Instant::now() + CLOSE_WAIT;
        let mut event = event;
        loop {
            let Ok(mut state) = self.state.lock() else {
                break;
            };
            if !state.reported_last {
                state.report();
            }
            let Some(events) = state.events.as_ref() else {
                break;
            };
            match events.try_send(event) {
                Ok(()) => {
                    state.reported_last = false;
                    return true;
                }
                Err(TrySendError::Full(back)) => event = back,
                Err(TrySendError::Disconnected(_)) => break,
            }
            drop(state);
            if give_up.load(Ordering::Acquire) || Instant::now() >= deadline {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        self.lose();
        false
    }

    /// Counts an event that was lost before it reached the channel.
    pub(crate) fn lose(&self) {
        self.lost.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut state) = self.state.lock() {
            state.unreported += 1;
        }
    }

    /// Reports pending losses if there is room.
    pub(crate) fn flush(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.report();
        }
    }

    /// Reports what is still pending, together with `lost_elsewhere`, and releases the channel.
    pub(crate) fn close(&self, lost_elsewhere: u64) {
        let (events, count) = match self.state.lock() {
            Ok(mut state) => (
                state.events.take(),
                std::mem::take(&mut state.unreported).saturating_add(lost_elsewhere),
            ),
            Err(_) => return,
        };
        let Some(events) = events else {
            return;
        };
        if count == 0 {
            return;
        }
        // The caller may only start reading after `stop` returns: the wait is bounded.
        let deadline = Instant::now() + CLOSE_WAIT;
        let mut report = loss_report(count);
        while let Err(TrySendError::Full(back)) = events.try_send(report) {
            if Instant::now() >= deadline {
                break;
            }
            report = back;
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// Events that did not fit since the start.
    pub(crate) fn lost(&self) -> u64 {
        self.lost.load(Ordering::Acquire)
    }
}

impl OutboxState {
    fn report(&mut self) {
        if self.unreported == 0 {
            return;
        }
        let queued = self
            .events
            .as_ref()
            .is_some_and(|tx| tx.try_send(loss_report(self.unreported)).is_ok());
        if queued {
            self.unreported = 0;
            self.reported_last = true;
        }
    }
}

fn loss_report(count: u64) -> Event {
    Event {
        at: now_timestamp(),
        kind: EventKind::EventsLost { count },
    }
}

pub(crate) fn now_timestamp() -> Timestamp {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0);
    Timestamp(ms)
}

/// A path decoded by a source; a replacement character means the real name is different.
pub(crate) fn event_path(text: String) -> WinPath {
    WinPath {
        lossy: text.contains(char::REPLACEMENT_CHARACTER),
        text,
    }
}

/// The event for `raw`, or `None` for the end of a process that was never known.
fn to_event(table: &mut ProcessTable, raw: RawEvent) -> Option<Event> {
    match raw {
        RawEvent::Started(info) => {
            let at = Timestamp(info.time_ms);
            let (process, parent) = table.start(info.pid, info.parent_pid, at);
            Some(Event {
                at,
                kind: EventKind::ProcessStarted {
                    process,
                    parent,
                    image: info.image.map(event_path),
                    command_line: info.command_line,
                },
            })
        }
        RawEvent::Ended { pid, time_ms } => {
            let at = Timestamp(time_ms);
            table.end(pid, at).map(|process| Event {
                at,
                kind: EventKind::ProcessEnded { process },
            })
        }
    }
}

/// A process that was already running when collecting started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Running {
    pub key: ProcessKey,
    pub parent_pid: Option<u32>,
    pub image: Option<String>,
    pub command_line: Option<String>,
}

/// Gives each process the command line WMI told for it, when it is the same process.
#[cfg(windows)]
pub(crate) fn add_command_lines(running: &mut [Running], told: &[(u32, i64, String)]) {
    let told: std::collections::HashMap<u32, (i64, &String)> = told
        .iter()
        .map(|(pid, created, line)| (*pid, (*created, line)))
        .collect();
    for process in running {
        process.command_line = told
            .get(&process.key.pid)
            // WMI and the process times round differently.
            .filter(|(created, _)| created.abs_diff(process.key.started.0) <= 1)
            .map(|(_, line)| (*line).clone());
    }
}

/// The `ProcessStarted` events of `running`, oldest first. A parent is named only while it is
/// the same process: one that started after its child is a later holder of the pid.
fn initial_events(table: &mut ProcessTable, mut running: Vec<Running>) -> Vec<Event> {
    running.sort_by_key(|process| process.key.started);
    table.seed(running.iter().map(|process| process.key));
    running
        .into_iter()
        .map(|process| {
            let at = process.key.started;
            let parent = process
                .parent_pid
                .filter(|&pid| pid != process.key.pid)
                .and_then(|pid| table.lookup(pid, at));
            process_started(process, parent)
        })
        .collect()
}

/// The `ProcessStarted` events of `running` for a check, oldest first. One that `table` holds
/// keeps the key it was told with, so that the rules know it for the same. One that ended
/// meanwhile is left out, and so is an unknown one so young that the trace is about to tell it.
pub(crate) fn announced_again(
    table: &mut ProcessTable,
    mut running: Vec<Running>,
    now: Timestamp,
) -> Vec<Event> {
    let same = |held: ProcessKey, listed: ProcessKey| {
        held.started.0.abs_diff(listed.started.0) <= SAME_PROCESS_MS.unsigned_abs()
    };
    running.sort_by_key(|process| process.key.started);
    let mut told = Vec::with_capacity(running.len());
    for mut process in running {
        let pid = process.key.pid;
        let by_then = Timestamp(process.key.started.0.saturating_add(SAME_PROCESS_MS));
        match table
            .lookup(pid, by_then)
            .filter(|&held| same(held, process.key))
        {
            Some(held) if table.lookup(pid, now) == Some(held) => process.key = held,
            // It has ended since the list was taken.
            Some(_) => continue,
            None if now.0.saturating_sub(process.key.started.0) < TRACE_DELAY_MS => continue,
            None => table.seed([process.key]),
        }
        told.push(process);
    }
    let events = told.into_iter().map(|process| {
        let at = process.key.started;
        let parent = process
            .parent_pid
            .filter(|&parent| parent != process.key.pid)
            .and_then(|parent| table.lookup(parent, at));
        process_started(process, parent)
    });
    events.collect()
}

fn process_started(process: Running, parent: Option<ProcessKey>) -> Event {
    Event {
        at: process.key.started,
        kind: EventKind::ProcessStarted {
            process: process.key,
            parent,
            image: process.image.map(event_path),
            command_line: process.command_line,
        },
    }
}

/// How long the trace may take to tell that a process started.
const TRACE_DELAY_MS: i64 = 10_000;

/// Two reports of a pid this close in time are of one process.
const SAME_PROCESS_MS: i64 = 1000;

/// Tells apart the processes that both the first listing and the trace report.
#[derive(Default)]
pub(crate) struct Announcements {
    /// The listing has been sent.
    closed: bool,
    /// Seen by the trace before that.
    traced: HashMap<u32, i64>,
    listed: HashMap<u32, i64>,
}

impl Announcements {
    /// The trace saw `pid` start at `at`; `false` when the listing already told it.
    fn traced(&mut self, pid: u32, at: i64) -> bool {
        let same = |other: i64| other.abs_diff(at) <= SAME_PROCESS_MS.unsigned_abs();
        if self.listed.get(&pid).is_some_and(|&other| same(other)) {
            self.listed.remove(&pid);
            return false;
        }
        if !self.closed {
            self.traced.insert(pid, at);
        }
        true
    }

    /// Whether the listing is to tell `process`: not when the trace already has.
    fn list(&mut self, process: ProcessKey) -> bool {
        let at = process.started.0;
        let told = self
            .traced
            .get(&process.pid)
            .is_some_and(|&other| other.abs_diff(at) <= SAME_PROCESS_MS.unsigned_abs());
        if !told {
            self.listed.insert(process.pid, at);
        }
        !told
    }

    fn close(&mut self) {
        self.closed = true;
        self.traced.clear();
    }
}

#[cfg(windows)]
mod live {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::mpsc::{self, RecvTimeoutError, SyncSender, TrySendError};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    use tripwarden_core::{Event, EventKind, UserScope};

    use super::{
        Announcements, Outbox, add_command_lines, initial_events, now_timestamp, to_event,
    };
    use crate::autostart::process_command_lines;
    use crate::changes::Baseline;
    use crate::check::{CheckReport, CheckRun};
    use crate::event::RawEvent;
    use crate::facts_worker::{self, FactsCounts, FactsJob, FactsSender, Progress};
    use crate::file_facts::long_path;
    use crate::monitor::{INBOX_CAPACITY, Message, Monitor, Setup, Shared};
    use crate::places::Place;
    use crate::process_table::{ProcessTable, running_processes, snapshot_processes};
    use crate::process_trace::{ProcessTrace, TraceError, TraceStats};

    const FACTS_CHANNEL_CAPACITY: usize = 4096;
    /// Where the facts of unchanged files are kept between runs, in the data folder.
    const FACTS_FILE: &str = "file_facts.cache";
    /// How often a pending loss report is retried when no event arrives.
    const LOSS_REPORT_TICK: Duration = Duration::from_millis(250);

    const PROCESSES: &str = "processes";
    const FILE_FACTS: &str = "file_facts";

    /// What a [`Collector`] records.
    #[derive(Debug, Clone)]
    pub struct CollectorOptions {
        /// Name of the ETW session.
        pub session: String,
        /// Also send the facts of the programs that start. Those of autostart targets are
        /// always sent.
        pub facts: bool,
        /// What an earlier run saw, to report what changed since.
        pub previous: Option<Baseline>,
        /// A folder only administrators can write, where the collector keeps what spares it
        /// work in the next run; `None` to keep nothing.
        pub data: Option<PathBuf>,
    }

    /// Whether a source is working; `error` is `None` while it is.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SourceStatus {
        pub name: &'static str,
        pub error: Option<String>,
    }

    /// Event counters of a [`Collector`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct CollectorStats {
        /// Events delivered by the sources.
        pub received: u64,
        /// Events lost by a source or because a channel was full.
        pub lost: u64,
        pub undecoded: u64,
    }

    /// Live counters that stay readable after [`Collector::stop`].
    pub struct CollectorCounters {
        outbox: Arc<Outbox>,
        started: AtomicU64,
        without_image: AtomicU64,
        without_command_line: AtomicU64,
        facts: Arc<Progress>,
    }

    impl CollectorCounters {
        /// What the file facts thread has done.
        pub fn facts(&self) -> FactsCounts {
            self.facts.counts()
        }

        /// Events that did not fit in a channel, part of [`CollectorStats::lost`].
        pub fn channel_lost(&self) -> u64 {
            self.outbox.lost()
        }

        /// Process start events seen.
        pub fn started(&self) -> u64 {
            self.started.load(Ordering::Acquire)
        }

        pub fn started_without_image(&self) -> u64 {
            self.without_image.load(Ordering::Acquire)
        }

        pub fn started_without_command_line(&self) -> u64 {
            self.without_command_line.load(Ordering::Acquire)
        }
    }

    /// The queue to the facts thread; emptied to let that thread finish.
    pub(crate) type FactsQueue = Arc<Mutex<Option<FactsSender>>>;

    /// A running thread, stopped by dropping the sender it listens to.
    struct Worker<T> {
        stop: T,
        thread: JoinHandle<()>,
    }

    /// Every event source joined into one stream of [`Event`]s.
    pub struct Collector {
        // Declared first so that dropping a collector stops the trace before the rest.
        trace: Result<ProcessTrace, TraceError>,
        monitor: Monitor,
        counters: Arc<CollectorCounters>,
        facts: Worker<FactsQueue>,
        facts_stopping: Arc<AtomicBool>,
        loss_report: Worker<mpsc::Sender<()>>,
        /// The full check under way, until its end has been told.
        check: Option<Arc<CheckRun>>,
    }

    impl Collector {
        /// Starts every source; one that cannot start, the process trace too, does not stop
        /// the others and is told by [`Collector::status`]. The processes already running are
        /// sent first, as started when they were created. Events are dropped, counted and reported with `EventsLost`
        /// while `events` is full.
        pub fn start(
            options: CollectorOptions,
            events: SyncSender<Event>,
        ) -> Result<Self, TraceError> {
            let outbox = Arc::new(Outbox::new(events));
            let progress = Arc::new(Progress::default());
            let counters = Arc::new(CollectorCounters {
                outbox: Arc::clone(&outbox),
                started: AtomicU64::new(0),
                without_image: AtomicU64::new(0),
                without_command_line: AtomicU64::new(0),
                facts: Arc::clone(&progress),
            });

            let facts_stopping = Arc::new(AtomicBool::new(false));
            let (tx, rx) = mpsc::sync_channel(FACTS_CHANNEL_CAPACITY);
            let facts_outbox = Arc::clone(&outbox);
            let stopping = Arc::clone(&facts_stopping);
            let file = options.data.map(|data| data.join(FACTS_FILE));
            let worker_progress = Arc::clone(&progress);
            let thread = spawn("tripwarden-facts", move || {
                facts_worker::run(
                    rx,
                    &facts_outbox,
                    Instant::now,
                    &stopping,
                    file.as_deref(),
                    &worker_progress,
                );
            })?;
            let sender = FactsSender { tx, progress };
            let facts = Worker {
                stop: Arc::new(Mutex::new(Some(sender))),
                thread,
            };

            let (stop, ticks) = mpsc::channel::<()>();
            let tick_outbox = Arc::clone(&outbox);
            let thread = spawn("tripwarden-loss", move || {
                while ticks.recv_timeout(LOSS_REPORT_TICK) == Err(RecvTimeoutError::Timeout) {
                    tick_outbox.flush();
                }
            })?;
            let loss_report = Worker { stop, thread };

            // Asked before the trace starts, so that its events do not wait for the answer.
            let command_lines = process_command_lines().unwrap_or_default();
            // A snapshot before the trace, so that the first events find their parents.
            let table = Arc::new(Mutex::new(ProcessTable::new(snapshot_processes())));
            let announced = Arc::new(Mutex::new(Announcements::default()));
            let cb_announced = Arc::clone(&announced);
            let cb_table = Arc::clone(&table);
            let cb_counters = Arc::clone(&counters);
            let cb_facts = options.facts.then(|| Arc::clone(&facts.stop));
            let shared = Arc::new(Shared::default());
            let cb_shared = Arc::clone(&shared);
            let (sender, inbox) = mpsc::sync_channel(INBOX_CAPACITY);
            let cb_sender = sender.clone();
            // Held until the running processes are sent: the trace's events come after them.
            let mut first = announced.lock().ok();
            let trace = ProcessTrace::start(&options.session, move |event| {
                let new = match (&event, cb_announced.lock()) {
                    (RawEvent::Started(info), Ok(mut told)) => told.traced(info.pid, info.time_ms),
                    _ => true,
                };
                if new {
                    let monitor = (&cb_sender, &*cb_shared);
                    on_process_event(event, &cb_table, &cb_counters, cb_facts.as_ref(), monitor);
                }
            });

            // Those created from now on are all reported by the trace.
            let live = trace.is_ok().then(now_timestamp);
            if let (Some(told), Ok(mut table)) = (&mut first, table.lock()) {
                let mut running = running_processes();
                running
                    .retain(|p| live.is_none_or(|live| p.key.started <= live) && told.list(p.key));
                add_command_lines(&mut running, &command_lines);
                for event in initial_events(&mut table, running) {
                    let EventKind::ProcessStarted {
                        process,
                        image,
                        command_line,
                        ..
                    } = &event.kind
                    else {
                        continue;
                    };
                    // The monitor is not reading yet: what does not fit is only a suspect less.
                    let _ = sender.try_send(Message::Started {
                        process: *process,
                        image: image.as_ref().map(|path| path.text.clone()),
                        command_line: command_line.clone(),
                    });
                    let image = image.as_ref().map(|path| path.text.clone());
                    outbox.send(event);
                    if options.facts
                        && let Some(image) = image
                        && let Ok(queue) = facts.stop.lock()
                        && let Some(queue) = queue.as_ref()
                        && queue.try_send(FactsJob::Background(image)).is_err()
                    {
                        outbox.lose();
                    }
                }
                told.close();
            }
            drop(first);

            let setup = Setup {
                outbox: Arc::clone(&outbox),
                facts: Arc::clone(&facts.stop),
                table,
                previous: options.previous,
                shared,
            };
            let monitor = Monitor::start(setup, sender, inbox).map_err(|err| {
                outbox.close(0);
                TraceError::from_message(err)
            })?;

            Ok(Self {
                trace,
                monitor,
                counters,
                facts,
                facts_stopping,
                loss_report,
                check: None,
            })
        }

        /// Begins a full check of the PC: every autostart source, Defender and the running
        /// processes are read and sent again, and every file they name is read again. Follow it
        /// with [`Collector::check_report`]. Nothing changes while one is under way.
        pub fn start_check(&mut self) {
            if self.check.as_ref().is_some_and(|run| !run.is_cancelled()) {
                return;
            }
            let run = Arc::new(CheckRun::default());
            self.monitor.check(Arc::clone(&run));
            self.check = Some(run);
        }

        /// Leaves the check under way. [`Collector::check_report`] tells its end at once.
        pub fn stop_check(&mut self) {
            if let Some(run) = &self.check {
                run.cancel();
            }
        }

        /// How far the check has come; `None` when there is none. All that it found is in the
        /// event channel, or was taken from it, by the time it says so. The report of its end
        /// is given once.
        pub fn check_report(&mut self) -> Option<CheckReport> {
            let run = self.check.as_ref()?;
            // A thread that is gone would never end it.
            if self.monitor.is_finished() || self.facts.thread.is_finished() {
                run.cancel();
            }
            let report = run.report();
            if report.end.is_some() {
                self.check = None;
            }
            Some(report)
        }

        /// Why processes are not being traced, when they are not.
        pub fn trace_error(&self) -> Option<&TraceError> {
            self.trace.as_ref().err()
        }

        /// The state of each source.
        pub fn status(&self) -> Vec<SourceStatus> {
            let error = match &self.trace {
                Ok(trace) => trace.stats().err().map(|err| err.to_string()),
                Err(err) => Some(err.to_string()),
            };
            let mut status = vec![SourceStatus {
                name: PROCESSES,
                error,
            }];
            status.push(SourceStatus {
                name: FILE_FACTS,
                error: self
                    .facts
                    .thread
                    .is_finished()
                    .then(|| "the file facts thread stopped".to_owned()),
            });
            status.extend(self.monitor.status());
            status
        }

        /// Whether what existed at the start has all been sent, so that it is in the channel
        /// or was taken from it. Without `previous` it waits until every source has answered,
        /// since an inventory without one would make its entries look added later;
        /// [`Collector::status`] tells which has not. With `previous`, a source that failed
        /// counts as read.
        pub fn inventory_listed(&self) -> bool {
            self.monitor.listed()
        }

        /// The places of which the machine or a user has been read whole since the last
        /// call. All it has of each was sent as present before this returns, so it is in the
        /// channel or was taken from it.
        pub fn take_places_listed(&self) -> Vec<(Place, UserScope)> {
            self.monitor.take_places_listed()
        }

        /// Counters that can still be read after `stop`.
        pub fn counters(&self) -> Arc<CollectorCounters> {
            Arc::clone(&self.counters)
        }

        /// The current event counters.
        pub fn stats(&self) -> Result<CollectorStats, TraceError> {
            let trace = match &self.trace {
                Ok(trace) => trace.stats()?,
                Err(_) => NO_TRACE,
            };
            Ok(total(trace, &self.counters))
        }

        /// Stops every source, delivers what is queued and releases the event channel.
        pub fn stop(self) -> Result<CollectorStats, TraceError> {
            let Self {
                trace,
                monitor,
                counters,
                facts,
                facts_stopping,
                loss_report,
                check,
            } = self;
            if let Some(run) = check {
                run.cancel();
            }

            // A failed stop is reported only after the queued events are delivered.
            let stopped = trace.map_or(Ok(NO_TRACE), ProcessTrace::stop);

            // Both are told to end before either is waited for.
            facts_stopping.store(true, Ordering::Release);
            monitor.join();
            // Without its sender the facts thread drains its queue and returns.
            if let Ok(mut queue) = facts.stop.lock() {
                queue.take();
            }
            let _ = facts.thread.join();
            drop(loss_report.stop);
            let _ = loss_report.thread.join();

            let lost_elsewhere = stopped
                .as_ref()
                .map_or(0, |stats| stats.lost.saturating_add(stats.undecoded));
            counters.outbox.close(lost_elsewhere);

            Ok(total(stopped?, &counters))
        }
    }

    const NO_TRACE: TraceStats = TraceStats {
        received: 0,
        lost: 0,
        undecoded: 0,
    };

    fn total(trace: TraceStats, counters: &CollectorCounters) -> CollectorStats {
        CollectorStats {
            received: trace.received,
            lost: trace.lost.saturating_add(counters.channel_lost()),
            undecoded: trace.undecoded,
        }
    }

    /// Runs on the ETW threads: it must never block.
    fn on_process_event(
        mut event: RawEvent,
        table: &Mutex<ProcessTable>,
        counters: &CollectorCounters,
        facts: Option<&FactsQueue>,
        (monitor, shared): (&SyncSender<Message>, &Shared),
    ) {
        let mut facts_path = None;
        if let RawEvent::Started(info) = &mut event {
            // A program can be started by its short name; its folder was just read, so this is quick.
            info.image = info.image.take().map(long_path);
            counters.started.fetch_add(1, Ordering::Relaxed);
            if info.image.is_none() {
                counters.without_image.fetch_add(1, Ordering::Relaxed);
            }
            if info.command_line.is_none() {
                counters
                    .without_command_line
                    .fetch_add(1, Ordering::Relaxed);
            }
            if facts.is_some() {
                facts_path = info.image.clone();
            }
        }

        let log_event = table.lock().ok().and_then(|mut t| to_event(&mut t, event));
        if let Some(log_event) = log_event {
            let message = match &log_event.kind {
                EventKind::ProcessStarted {
                    process,
                    image,
                    command_line,
                    ..
                } => Some(Message::Started {
                    process: *process,
                    image: image.as_ref().map(|path| path.text.clone()),
                    command_line: command_line.clone(),
                }),
                EventKind::ProcessEnded { process } => Some(Message::Ended {
                    process: *process,
                    at: log_event.at,
                }),
                _ => None,
            };
            if let Some(message) = message
                && let Err(TrySendError::Full(_)) = monitor.try_send(message)
            {
                shared.missed.fetch_add(1, Ordering::Relaxed);
            }
            counters.outbox.send(log_event);
        }

        if let (Some(path), Some(queue)) = (facts_path, facts)
            && let Ok(guard) = queue.lock()
            && let Some(tx) = guard.as_ref()
            && tx.try_send(FactsJob::Started(path)).is_err()
        {
            counters.outbox.lose();
        }
    }

    fn spawn(
        name: &str,
        body: impl FnOnce() + Send + 'static,
    ) -> Result<JoinHandle<()>, TraceError> {
        thread::Builder::new()
            .name(name.to_owned())
            .spawn(body)
            .map_err(|err| {
                TraceError::from_message(format!("failed to spawn {name} thread: {err}"))
            })
    }
}

#[cfg(windows)]
pub(crate) use live::FactsQueue;
#[cfg(windows)]
pub use live::{Collector, CollectorCounters, CollectorOptions, CollectorStats, SourceStatus};

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;
    use crate::event::RawProcess;

    fn event(at: i64) -> Event {
        Event {
            at: Timestamp(at),
            kind: EventKind::EventsLost { count: 1000 },
        }
    }

    #[test]
    fn a_full_channel_counts_and_reports_as_soon_as_there_is_room() {
        let (tx, rx) = mpsc::sync_channel(2);
        let outbox = Outbox::new(tx);
        assert!(outbox.send(event(1)));
        assert!(outbox.send(event(2)));
        assert!(!outbox.send(event(3)));
        assert!(!outbox.send(event(4)));
        assert_eq!(outbox.lost(), 2);

        assert_eq!(rx.try_iter().count(), 2);
        assert!(outbox.send(event(5)));
        let after: Vec<Event> = rx.try_iter().collect();
        assert_eq!(after.len(), 2);
        assert_eq!(after[0].kind, EventKind::EventsLost { count: 2 });
        assert_eq!(after[1], event(5));
    }

    #[test]
    fn a_pending_loss_is_reported_without_further_events() {
        let (tx, rx) = mpsc::sync_channel(1);
        let outbox = Outbox::new(tx);
        assert!(outbox.send(event(1)));
        assert!(!outbox.send(event(2)));
        outbox.flush();
        assert_eq!(rx.try_iter().count(), 1);
        outbox.flush();
        outbox.flush();
        let marker: Vec<EventKind> = rx.try_iter().map(|e| e.kind).collect();
        assert_eq!(marker, [EventKind::EventsLost { count: 1 }]);
    }

    #[test]
    fn markers_never_take_every_free_slot() {
        let (tx, rx) = mpsc::sync_channel(1);
        let outbox = Outbox::new(tx);
        assert!(outbox.send(event(0)));
        assert!(!outbox.send(event(1)));
        let mut delivered = 0;
        for at in 2..12 {
            rx.try_recv().expect("one slot is taken");
            if outbox.send(event(at)) {
                delivered += 1;
            }
        }
        assert!(delivered >= 4, "delivered {delivered}");
    }

    #[test]
    fn closing_reports_what_is_still_unreported_and_releases_the_channel() {
        let (tx, rx) = mpsc::sync_channel(4);
        let outbox = Outbox::new(tx);
        for at in 0..6 {
            outbox.send(event(at));
        }
        assert_eq!(rx.try_iter().count(), 4);
        outbox.close(3);
        let kinds: Vec<EventKind> = rx.iter().map(|e| e.kind).collect();
        assert_eq!(kinds, [EventKind::EventsLost { count: 5 }]);
        assert_eq!(outbox.lost(), 2);
    }

    #[test]
    fn what_can_wait_is_queued_when_there_is_room() {
        let (tx, rx) = mpsc::sync_channel(1);
        let outbox = Outbox::new(tx);
        let go_on = AtomicBool::new(false);
        assert!(outbox.send(event(1)));
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| outbox.send_waiting(event(2), &go_on));
            std::thread::sleep(Duration::from_millis(30));
            assert_eq!(rx.recv(), Ok(event(1)));
            assert!(waiting.join().expect("join"));
        });
        assert_eq!(outbox.lost(), 0);
        assert!(!outbox.send_waiting(event(3), &AtomicBool::new(true)));
        assert_eq!(outbox.lost(), 1);
    }

    #[test]
    fn a_loss_before_the_channel_is_counted_and_reported() {
        let (tx, rx) = mpsc::sync_channel(1);
        let outbox = Outbox::new(tx);
        outbox.lose();
        outbox.flush();
        assert_eq!(outbox.lost(), 1);
        assert_eq!(
            rx.try_recv().map(|e| e.kind),
            Ok(EventKind::EventsLost { count: 1 })
        );
    }

    #[cfg(windows)]
    #[test]
    fn without_the_trace_the_other_sources_still_run() {
        let (tx, rx) = mpsc::sync_channel(8192);
        let options = CollectorOptions {
            // No trace can have this name.
            session: String::new(),
            facts: false,
            previous: None,
            data: None,
        };
        let collector = Collector::start(options, tx).expect("start without the trace");
        assert!(collector.trace_error().is_some());
        let status = collector.status();
        let of = |name| status.iter().find(|s| s.name == name).expect("a source");
        assert!(of("processes").error.is_some());
        assert!(of("registry").error.is_none() || of("registry").name == "registry");
        collector.stop().expect("stop");
        let mine = rx.iter().any(|event| {
            matches!(&event.kind, EventKind::ProcessStarted { process, image: Some(_), .. }
                if process.pid == std::process::id())
        });
        assert!(mine, "the processes already running are sent");
    }

    fn started_of(events: &[Event]) -> Vec<(u32, i64)> {
        events
            .iter()
            .map(|event| match event.kind {
                EventKind::ProcessStarted { process, .. } => (process.pid, process.started.0),
                ref other => panic!("{other:?}"),
            })
            .collect()
    }

    #[test]
    fn a_process_announced_again_keeps_the_identity_it_had() {
        let now = 100_000;
        let mut table = ProcessTable::default();
        // Told by the trace a little after the time the system gives for its creation.
        table.start(10, None, Timestamp(1_005));
        // Ended while the check was listing.
        table.start(20, None, Timestamp(2_000));
        table.end(20, Timestamp(50_000));
        // The end of an earlier holder of this pid was lost.
        table.start(30, None, Timestamp(500));
        let list = vec![
            running(10, 1_000, 1),
            running(20, 2_000, 10),
            running(30, 9_000, 10),
            // Never told: its start was lost.
            running(40, 3_000, 10),
            // Just started: the trace is about to tell it.
            running(50, now - 1_000, 10),
        ];
        let events = announced_again(&mut table, list, Timestamp(now));
        assert_eq!(started_of(&events), [(10, 1_005), (40, 3_000), (30, 9_000)]);
        // From now on the end of the ones that were missing is told.
        assert!(table.end(40, Timestamp(now)).is_some());
        assert_eq!(
            table.lookup(30, Timestamp(now)).map(|key| key.started.0),
            Some(9_000)
        );
    }

    fn running(pid: u32, started: i64, parent: u32) -> Running {
        Running {
            key: ProcessKey {
                pid,
                started: Timestamp(started),
            },
            parent_pid: Some(parent),
            image: Some(format!(r"C:\{pid}.exe")),
            command_line: None,
        }
    }

    #[test]
    fn running_processes_are_told_oldest_first_with_their_real_parent() {
        let mut table = ProcessTable::default();
        // 30 names as parent a pid that a younger process holds now.
        let list = vec![
            running(20, 200, 10),
            running(30, 100, 40),
            running(10, 50, 1),
            running(40, 300, 10),
        ];
        let told: Vec<(u32, i64, Option<u32>)> = initial_events(&mut table, list)
            .into_iter()
            .map(|event| match event.kind {
                EventKind::ProcessStarted {
                    process, parent, ..
                } => (process.pid, event.at.0, parent.map(|p| p.pid)),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(
            told,
            [
                (10, 50, None),
                (30, 100, None),
                (20, 200, Some(10)),
                (40, 300, Some(10))
            ]
        );
        assert!(table.lookup(20, Timestamp(250)).is_some());
    }

    #[test]
    fn a_process_is_told_by_the_trace_or_by_the_listing_not_both() {
        let key = |pid, at| ProcessKey {
            pid,
            started: Timestamp(at),
        };
        let mut told = Announcements::default();
        assert!(told.traced(1, 5_000));
        assert!(!told.list(key(1, 4_999)));
        assert!(told.list(key(2, 4_000)));
        // A pid used again much later is another process.
        assert!(told.list(key(3, 4_000)));
        told.close();
        assert!(!told.traced(2, 4_001), "it comes late from the trace");
        assert!(told.traced(2, 9_000));
        assert!(told.traced(3, 9_000));
    }

    #[test]
    fn converts_process_events_and_links_the_parent() {
        let parent = ProcessKey {
            pid: 1,
            started: Timestamp(100),
        };
        let mut table = ProcessTable::new([parent]);
        let started = RawEvent::Started(RawProcess {
            pid: 2,
            parent_pid: Some(1),
            time_ms: 200,
            image: Some(r"C:\a.exe".to_owned()),
            command_line: Some("a -x".to_owned()),
        });
        let child = ProcessKey {
            pid: 2,
            started: Timestamp(200),
        };
        assert_eq!(
            to_event(&mut table, started),
            Some(Event {
                at: Timestamp(200),
                kind: EventKind::ProcessStarted {
                    process: child,
                    parent: Some(parent),
                    image: Some(WinPath::new(r"C:\a.exe")),
                    command_line: Some("a -x".to_owned()),
                },
            })
        );
        let ended = |pid| RawEvent::Ended { pid, time_ms: 300 };
        assert_eq!(
            to_event(&mut table, ended(2)).map(|e| e.kind),
            Some(EventKind::ProcessEnded { process: child })
        );
        assert_eq!(to_event(&mut table, ended(77)), None);
    }

    #[test]
    fn a_replaced_character_marks_the_path_as_altered() {
        assert!(!event_path(r"C:\Users\user\a.exe".to_owned()).lossy);
        assert!(event_path("C:\\\u{FFFD}.exe".to_owned()).lossy);
    }
}
