//! The thread that owns the collector: it moves its events to the queue of the core, waiting
//! while that is full, so that the collector goes on counting its own losses.

use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tripwarden_core::{Event, UserScope};
use tripwarden_service::Place;
use tripwarden_win::{
    Baseline, CheckCounts, CheckEnd, CheckReport, Collector, CollectorOptions, FactsCounts,
};

use super::log::Log;
use super::queue::{FromSource, Queue};

/// Room in the channel of the collector, also for the processes running at the start, which are
/// sent before anything is read.
const CHANNEL: usize = 8192;
/// How often the progress of a check is told at most.
const PROGRESS_EVERY: Duration = Duration::from_millis(250);
/// How often the state of the sources is looked at.
const STATUS_EVERY: Duration = Duration::from_secs(1);
/// The trace session of the installed service. Starting it takes over the one that a crash of
/// the service has left.
pub(crate) const INSTALLED_SESSION: &str = "TripwardenService";
/// What the trace session of a development run is called, before its pid.
const RUN_SESSION: &str = "TripwardenRun-";

/// The collector, or what a test puts in its place.
pub(crate) trait Source: Send + 'static {
    /// Everything that existed at the start has been sent.
    fn listed(&self) -> bool;
    /// The places read whole for one user since the last call. Their events are in the channel,
    /// or were taken from it, by the time it says so.
    fn places_listed(&mut self) -> Vec<(Place, UserScope)>;
    /// Each source, with why it does not work.
    fn status(&self) -> Vec<(&'static str, Option<String>)>;
    /// Events lost so far that no `EventsLost` tells while collecting.
    fn lost_elsewhere(&self) -> u64;
    /// What has been done about the facts of files.
    fn facts(&self) -> FactsCounts;
    /// Begins a full check of the PC; nothing while one is under way.
    fn start_check(&mut self);
    /// Leaves the check under way.
    fn stop_check(&mut self);
    /// How far the check has come. Its events are in the channel, or were taken from it, by the
    /// time it says so.
    fn check_report(&mut self) -> Option<CheckReport>;
    /// Sends what is left, then drops the sender of the events. Returns the last [`facts`].
    ///
    /// [`facts`]: Source::facts
    fn stop(self) -> Result<FactsCounts, String>;
}

/// The collector of this PC, comparing with what an earlier run saw and keeping in `data` what
/// spares the next one work.
pub(crate) fn collect(
    data: PathBuf,
    session: String,
    previous: Option<Baseline>,
    events: SyncSender<Event>,
) -> Result<Collector, String> {
    let options = CollectorOptions {
        session,
        facts: true,
        previous,
        data: Some(data),
    };
    Collector::start(options, events).map_err(|error| error.to_string())
}

/// The trace session of this development run, which no other run has: one never stops the
/// trace of another. What runs that are gone have left is stopped first.
pub(crate) fn run_session() -> String {
    if let Err(error) = tripwarden_win::stop_orphaned_sessions(RUN_SESSION) {
        eprintln!("trace sessions of earlier runs cannot be looked for: {error}");
    }
    format!("{RUN_SESSION}{}", std::process::id())
}

impl Source for Collector {
    fn listed(&self) -> bool {
        self.inventory_listed()
    }

    fn places_listed(&mut self) -> Vec<(Place, UserScope)> {
        use tripwarden_win::Place as Read;
        self.take_places_listed()
            .into_iter()
            .map(|(place, scope)| {
                let place = match place {
                    Read::Extensions => Place::Extensions,
                    Read::Proxy => Place::Proxies,
                    Read::Hosts => Place::Hosts,
                    Read::Shortcuts => Place::Shortcuts,
                };
                (place, scope)
            })
            .collect()
    }

    fn status(&self) -> Vec<(&'static str, Option<String>)> {
        Collector::status(self)
            .into_iter()
            .map(|source| (source.name, source.error))
            .collect()
    }

    fn lost_elsewhere(&self) -> u64 {
        let channel = self.counters().channel_lost();
        self.stats()
            .map_or(0, |stats| stats.lost.saturating_sub(channel))
    }

    fn facts(&self) -> FactsCounts {
        self.counters().facts()
    }

    fn start_check(&mut self) {
        Collector::start_check(self);
    }

    fn stop_check(&mut self) {
        Collector::stop_check(self);
    }

    fn check_report(&mut self) -> Option<CheckReport> {
        Collector::check_report(self)
    }

    fn stop(self) -> Result<FactsCounts, String> {
        let counters = self.counters();
        Collector::stop(self).map_err(|error| error.to_string())?;
        Ok(counters.facts())
    }
}

fn done(facts: FactsCounts) -> String {
    format!(
        "{} files read, {} from the cache",
        facts.examined, facts.cached
    )
}

/// Starts the source on a thread of its own and follows it until the service stops.
pub(crate) fn follow<S: Source>(
    start: impl FnOnce(SyncSender<Event>) -> Result<S, String> + Send + 'static,
    queue: Arc<Queue>,
    log: Arc<Log>,
) -> io::Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("tripwarden-events".into())
        .spawn(move || run(start, &queue, &log))
}

fn run<S: Source>(
    start: impl FnOnce(SyncSender<Event>) -> Result<S, String>,
    queue: &Queue,
    log: &Arc<Log>,
) {
    // Dropped last, when the collector has been too: a panic is not the end of it in silence.
    let _gone = Gone(queue);
    let (sender, events) = mpsc::sync_channel(CHANNEL);
    let mut source = match start(sender) {
        Ok(source) => Some(source),
        Err(error) => {
            log.line(&format!("the collector did not start: {error}"));
            queue.push_source(FromSource::Status(vec![("collector", Some(error))]));
            queue.push_source(FromSource::Done);
            return;
        }
    };
    let mut stopping: Option<JoinHandle<()>> = None;
    // When the core takes nothing more, the source is stopped all the same, and what it had
    // still to say is counted.
    let mut closed = false;
    let mut discarded = 0u64;
    let mut hand = |event: Event, closed: &mut bool| {
        if !queue.push_source(FromSource::Event(Box::new(event))) {
            *closed = true;
            discarded += 1;
        }
    };
    let (mut listed, mut told, mut lost) = (false, None, 0);
    let (started, mut examined) = (Instant::now(), false);
    let mut look = Instant::now();
    // The check under way: its number, with what was last told of it.
    let mut checking: Option<(u64, Option<CheckReport>)> = None;
    // The number of the latest check asked of this thread.
    let mut last_check = 0;
    let mut tell_check = Instant::now();
    loop {
        if (closed || queue.stopping_since().is_some())
            && let Some(source) = source.take()
        {
            if checking.take().is_some() {
                log.line("check stopped by the end of the service");
            }
            // It may wait for room for its last events: they are taken meanwhile.
            let log = Arc::clone(log);
            let spawned = thread::Builder::new()
                .name("tripwarden-stop".into())
                .spawn(move || {
                    match source.stop() {
                        // Not lost: the next start finds them again.
                        Ok(facts) if facts.waiting > 0 => log.line(&format!(
                            "{} autostart targets left for the next start ({})",
                            facts.waiting,
                            done(facts)
                        )),
                        Ok(facts) => log.line(&format!("file facts: {}", done(facts))),
                        Err(error) => {
                            log.line(&format!("the collector did not stop cleanly: {error}"));
                        }
                    }
                });
            stopping = spawned.ok();
        }
        match events.recv_timeout(Duration::from_millis(50)) {
            Ok(event) => hand(event, &mut closed),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        let Some(source) = &mut source else { continue };
        if let Some((number, on)) = queue.take_check() {
            // The one under way, if it has another number, was given up by the core.
            if checking.is_some_and(|(current, _)| current != number) {
                source.stop_check();
                checking = None;
            }
            let known = std::mem::replace(&mut last_check, number) == number;
            if on {
                source.start_check();
                checking.get_or_insert((number, None));
            } else if checking.is_some() {
                source.stop_check();
            } else if !known {
                // Stopped before it was looked at: it never started. One already asked of this
                // thread has ended, and has told so.
                let never = CheckReport {
                    counts: CheckCounts::default(),
                    end: Some(CheckEnd::Stopped),
                };
                closed |= !queue.push_source(FromSource::Check(number, never));
            }
        }
        if let Some((number, told)) = &mut checking
            && let Some(report) = source.check_report()
            && (report.end.is_some() || (Instant::now() >= tell_check && *told != Some(report)))
        {
            tell_check = Instant::now() + PROGRESS_EVERY;
            *told = Some(report);
            // As for the list: what the report counts is in the channel by now.
            for event in events.try_iter().take(CHANNEL) {
                hand(event, &mut closed);
            }
            closed |= !queue.push_source(FromSource::Check(*number, report));
            if report.end.is_some() {
                checking = None;
            }
        }
        // Asked before the channel is read: all that was listed is then in it, and no more
        // than it holds is in front of the mark.
        if !listed && source.listed() {
            listed = true;
            for event in events.try_iter().take(CHANNEL) {
                hand(event, &mut closed);
            }
            closed |= !queue.push_source(FromSource::Listed);
        }
        let places = source.places_listed();
        if !places.is_empty() {
            for event in events.try_iter().take(CHANNEL) {
                hand(event, &mut closed);
            }
            for (place, scope) in places {
                closed |= !queue.push_source(FromSource::PlaceListed(place, scope));
            }
        }
        if Instant::now() >= look {
            look = Instant::now() + STATUS_EVERY;
            let status = source.status();
            if told.as_ref() != Some(&status) {
                closed |= !queue.push_source(FromSource::Status(status.clone()));
                told = Some(status);
            }
            let facts = source.facts();
            if listed && !examined && facts.waiting == 0 {
                examined = true;
                log.line(&format!(
                    "first examination done: {}, in {} s",
                    done(facts),
                    started.elapsed().as_secs()
                ));
            }
            let now = source.lost_elsewhere();
            if now > lost {
                closed |= !queue.push_source(FromSource::Lost(now - lost));
                lost = now;
            }
        }
    }
    if let Some(stopping) = stopping {
        let _ = stopping.join();
    }
    if discarded > 0 {
        log.line(&format!("{discarded} events of the collector not examined"));
    }
    queue.push_source(FromSource::Done);
}

/// Tells the core, when the thread of the collector panics, that nothing more will come.
struct Gone<'a>(&'a Queue);

impl Drop for Gone<'_> {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.push_source(FromSource::Done);
        }
    }
}
