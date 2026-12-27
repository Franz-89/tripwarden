//! Joins the event sources and hands their [`Event`]s to the caller over a bounded channel.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tripwarden_core::{Event, EventKind, Timestamp, WinPath};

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

#[cfg(windows)]
mod live {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::mpsc::{self, RecvTimeoutError, SyncSender, TrySendError};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    use tripwarden_core::{Event, EventKind};

    use super::{Outbox, to_event};
    use crate::changes::Baseline;
    use crate::event::RawEvent;
    use crate::facts_worker::{self, FactsJob};
    use crate::file_facts::long_path;
    use crate::monitor::{INBOX_CAPACITY, Message, Monitor, Setup, Shared};
    use crate::process_table::{ProcessTable, snapshot_processes};
    use crate::process_trace::{ProcessTrace, TraceError, TraceStats};

    const FACTS_CHANNEL_CAPACITY: usize = 4096;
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
    }

    impl CollectorCounters {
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
    pub(crate) type FactsQueue = Arc<Mutex<Option<SyncSender<FactsJob>>>>;

    /// A running thread, stopped by dropping the sender it listens to.
    struct Worker<T> {
        stop: T,
        thread: JoinHandle<()>,
    }

    /// Every event source joined into one stream of [`Event`]s.
    pub struct Collector {
        // Declared first so that dropping a collector stops the trace before the rest.
        trace: ProcessTrace,
        monitor: Monitor,
        counters: Arc<CollectorCounters>,
        facts: Worker<FactsQueue>,
        facts_stopping: Arc<AtomicBool>,
        loss_report: Worker<mpsc::Sender<()>>,
    }

    impl Collector {
        /// Starts every source. Events are dropped, counted and reported with `EventsLost`
        /// while `events` is full.
        pub fn start(
            options: CollectorOptions,
            events: SyncSender<Event>,
        ) -> Result<Self, TraceError> {
            let outbox = Arc::new(Outbox::new(events));
            let counters = Arc::new(CollectorCounters {
                outbox: Arc::clone(&outbox),
                started: AtomicU64::new(0),
                without_image: AtomicU64::new(0),
                without_command_line: AtomicU64::new(0),
            });

            let facts_stopping = Arc::new(AtomicBool::new(false));
            let (tx, rx) = mpsc::sync_channel(FACTS_CHANNEL_CAPACITY);
            let facts_outbox = Arc::clone(&outbox);
            let stopping = Arc::clone(&facts_stopping);
            let thread = spawn("tripwarden-facts", move || {
                facts_worker::run(rx, &facts_outbox, Instant::now, &stopping);
            })?;
            let facts = Worker {
                stop: Arc::new(Mutex::new(Some(tx))),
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

            // One snapshot before the trace and one after it, so that no running process is
            // missed.
            let table = Arc::new(Mutex::new(ProcessTable::new(snapshot_processes())));
            let cb_table = Arc::clone(&table);
            let cb_counters = Arc::clone(&counters);
            let cb_facts = options.facts.then(|| Arc::clone(&facts.stop));
            let shared = Arc::new(Shared::default());
            let cb_shared = Arc::clone(&shared);
            let (sender, inbox) = mpsc::sync_channel(INBOX_CAPACITY);
            let cb_sender = sender.clone();
            let started = ProcessTrace::start(&options.session, move |event| {
                let monitor = (&cb_sender, &*cb_shared);
                on_process_event(event, &cb_table, &cb_counters, cb_facts.as_ref(), monitor);
            });
            let trace = match started {
                Ok(trace) => trace,
                Err(err) => {
                    // Whatever still holds the outbox, the caller's channel must close.
                    outbox.close(0);
                    return Err(err);
                }
            };

            // Locked while the snapshot is taken: no event can change the table in between.
            if let Ok(mut table) = table.lock() {
                table.seed(snapshot_processes());
            }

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
            })
        }

        /// The state of each source.
        pub fn status(&self) -> Vec<SourceStatus> {
            let mut status = vec![SourceStatus {
                name: PROCESSES,
                error: self.trace.stats().err().map(|err| err.to_string()),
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

        /// Counters that can still be read after `stop`.
        pub fn counters(&self) -> Arc<CollectorCounters> {
            Arc::clone(&self.counters)
        }

        /// The current event counters.
        pub fn stats(&self) -> Result<CollectorStats, TraceError> {
            Ok(total(self.trace.stats()?, &self.counters))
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
            } = self;

            // A failed stop is reported only after the queued events are delivered.
            let stopped = trace.stop();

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

    use tripwarden_core::ProcessKey;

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
    fn a_failed_start_releases_the_event_channel() {
        let (tx, rx) = mpsc::sync_channel(1);
        let options = CollectorOptions {
            session: String::new(),
            facts: true,
            previous: None,
        };
        assert!(Collector::start(options, tx).is_err());
        assert_eq!(rx.recv(), Err(mpsc::RecvError));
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
