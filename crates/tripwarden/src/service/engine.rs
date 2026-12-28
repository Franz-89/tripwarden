//! The core thread: the only owner of [`Core`]. It takes one message at a time from the queue,
//! calls `tick` about once a second also under load, and does what the core asks for.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tripwarden_core::{Event, EventKind};
use tripwarden_protocol::{
    Caller, ClosingReason, ErrorCode, News, Part, Request, Response, Settings, Who,
};
use tripwarden_service::{CheckProgress, Core, CoreConfig, Output, Reply};
use tripwarden_win::{Baseline, CheckEnd, CheckReport};

use super::actions::{Actions, Actor};
use super::analysis::{Tools, Worker};
use super::log::{Log, now};
use super::queue::{Asked, FromSource, Message, Queue, Subscriber};
use super::source::{Source, follow};
use super::updates::{Sources, Updates};

/// Subscribers beyond the connections the pipe allows are surely gone ones.
const SUBSCRIBERS: usize = super::pipe::CONNECTIONS;
/// How often lost events are written in the log at most.
const LOSSES_EVERY: Duration = Duration::from_secs(10);
/// Time given to the last news and answers to leave.
const PARTING: Duration = Duration::from_millis(100);

/// The waits of the service; tests shorten them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    pub tick: Duration,
    /// For one job on the PC, before what a large file adds.
    pub action: Duration,
    /// For the whole stop.
    pub stop: Duration,
    /// For one job of the analysis before it is called stuck.
    pub analysis: Duration,
    /// Between two attempts to get an analyzer that cannot work going again.
    pub retry: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            tick: Duration::from_secs(1),
            action: Duration::from_secs(60),
            stop: Duration::from_secs(20),
            analysis: Duration::from_secs(3 * 60),
            retry: Duration::from_secs(30),
        }
    }
}

impl Limits {
    /// A job still running this long after the stop is no longer waited for.
    fn last_action(self) -> Duration {
        self.stop * 2 / 5
    }

    /// What is still queued this long after the stop is left, so that the core can close.
    fn drain(self) -> Duration {
        self.stop * 3 / 4
    }
}

/// What the service is made of: the real parts, or those of a test.
pub(crate) struct Parts<F, M, A> {
    /// Starts the collector with what an earlier run saw.
    pub source: F,
    /// Makes the tools of the analysis.
    pub tools: M,
    pub actor: A,
    /// What keeps the rules current; `None` downloads nothing.
    pub updates: Option<Sources>,
}

/// Runs the service until it is told to stop through `queue`, then stops it within the limit.
pub(crate) fn serve<S, F, T, M, A>(
    config: CoreConfig,
    parts: Parts<F, M, A>,
    queue: Arc<Queue>,
    log: Arc<Log>,
    limits: Limits,
) -> Result<(), String>
where
    S: Source,
    F: FnOnce(Option<Baseline>, SyncSender<Event>) -> Result<S, String> + Send + 'static,
    T: Tools,
    M: FnMut() -> T + Send + 'static,
    A: Actor,
{
    let (done, finished) = mpsc::channel();
    let core = {
        let queue = Arc::clone(&queue);
        thread::Builder::new()
            .name("tripwarden-core".into())
            .spawn(move || {
                let result = run(config, parts, &queue, &log, limits);
                // Also releases the collector thread, which then stops the collector.
                queue.close();
                let _ = done.send(result);
            })
            .map_err(|error| format!("the core thread cannot start: {error}"))?
    };
    let result = loop {
        match finished.recv_timeout(Duration::from_millis(100)) {
            Ok(result) => break result,
            Err(RecvTimeoutError::Disconnected) => {
                queue.stop();
                queue.close();
                break Err("the core thread stopped unexpectedly".to_owned());
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
        if queue
            .stopping_since()
            .is_some_and(|at| at.elapsed() >= limits.stop)
        {
            return Err("the service did not stop in time".to_owned());
        }
    };
    let _ = core.join();
    // Until the collector has ended, its trace session may be running.
    let collector = result?;
    while !collector.is_finished() {
        if queue
            .stopping_since()
            .is_none_or(|at| at.elapsed() >= limits.stop)
        {
            return Err("the collector did not stop in time".to_owned());
        }
        thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

fn run<S, F, T, M, A>(
    config: CoreConfig,
    parts: Parts<F, M, A>,
    queue: &Arc<Queue>,
    log: &Arc<Log>,
    limits: Limits,
) -> Result<JoinHandle<()>, String>
where
    S: Source,
    F: FnOnce(Option<Baseline>, SyncSender<Event>) -> Result<S, String> + Send + 'static,
    T: Tools,
    M: FnMut() -> T + Send + 'static,
    A: Actor,
{
    let actions = Actions::start(
        parts.actor,
        limits.action,
        Arc::clone(queue),
        Arc::clone(log),
    )
    .map_err(|error| format!("the actions thread cannot start: {error}"))?;
    let worker = Worker::start(
        parts.tools,
        limits.retry,
        Arc::clone(queue),
        Arc::clone(log),
    )
    .map_err(|error| format!("the analysis thread cannot start: {error}"))?;
    let updates = parts
        .updates
        .map(|sources| {
            let folder = config.dir.join("rules");
            Updates::start(folder, sources, Arc::clone(queue), Arc::clone(log))
        })
        .transpose()
        .map_err(|error| format!("the updates thread cannot start: {error}"))?;
    let (core, outputs) = Core::open(config, now()).map_err(|error| error.to_string())?;
    let previous = core.inventory().map(|inventory| Baseline {
        entries: inventory.autostarts,
        exclusions: inventory.exclusions,
    });
    let mut engine = Engine {
        core,
        actions,
        worker,
        rules_expected: updates.is_some(),
        updates,
        waiting: HashMap::new(),
        settings: None,
        subscribers: Vec::new(),
        log: Arc::clone(log),
        queue: Arc::clone(queue),
        failing: BTreeMap::new(),
        listed: false,
        collected: false,
        lost: 0,
        lost_told: 0,
        stuck: false,
        checking: false,
        check_number: 0,
        rules_missing: false,
        program_broken: false,
        answered_stopping: false,
    };
    engine.act(outputs);
    // Nothing is watched until the collector says so.
    let outputs = engine.core.part_failed(Part::Collector, true);
    engine.act(outputs);
    let start = parts.source;
    let collector = follow(
        move |events| start(previous, events),
        Arc::clone(queue),
        Arc::clone(log),
    )
    .map_err(|error| format!("the collector thread cannot start: {error}"))?;
    queue.set_ready();
    log.line("the service started");

    let mut tick = Instant::now() + limits.tick;
    let mut losses = Instant::now();
    loop {
        if Instant::now() >= tick {
            tick = Instant::now() + limits.tick;
            engine.watch(limits.analysis);
            let outputs = engine.core.tick(now());
            engine.act(outputs);
        }
        if Instant::now() >= losses && engine.lost > engine.lost_told {
            losses = Instant::now() + LOSSES_EVERY;
            engine.tell_losses();
        }
        let stopped = queue.stopping_since();
        let last_action = stopped.map(|at| at + limits.last_action());
        engine.expire(last_action);
        if stopped.is_some_and(|at| at.elapsed() >= limits.drain()) {
            break;
        }
        // Once the collector has said its last word, only what is already there is taken, and
        // the job under way is waited for.
        let last = stopped.is_some() && engine.collected;
        let job_ends = engine.actions.deadline(last_action);
        let until = match job_ends {
            Some(at) => tick.min(at),
            None if last => Instant::now(),
            None => tick,
        };
        match queue.pop(until) {
            Some(message) => engine.take(message),
            None if last && job_ends.is_none() => break,
            None => {}
        }
    }
    engine.close();
    Ok(collector)
}

/// A request whose answer comes later.
struct Waiting {
    reply: SyncSender<Response>,
    /// That of the request, by which it is found again if its caller leaves.
    claimed: Arc<AtomicBool>,
}

struct Engine {
    core: Core,
    actions: Actions,
    worker: Worker,
    updates: Option<Updates>,
    /// An update is still to be tried: having no rules is not yet a failure.
    rules_expected: bool,
    /// Who waits for the end of actions or for a file to be read, by the number of the request.
    waiting: HashMap<u64, Waiting>,
    /// The settings last applied.
    settings: Option<Settings>,
    subscribers: Vec<Box<dyn Subscriber>>,
    log: Arc<Log>,
    queue: Arc<Queue>,
    /// The sources that do not work, and why.
    failing: BTreeMap<&'static str, String>,
    listed: bool,
    /// The collector has nothing more to say.
    collected: bool,
    lost: u64,
    lost_told: u64,
    /// One job of the analysis thread does not end.
    stuck: bool,
    /// A check was asked of the source and has not ended.
    checking: bool,
    /// The number of the latest check: what the source says of another one is out of date.
    check_number: u64,
    /// The two reasons for which the YARA rules are a failed part.
    rules_missing: bool,
    program_broken: bool,
    /// Someone was answered while stopping: the answer needs time to leave.
    answered_stopping: bool,
}

impl Engine {
    fn stopping(&self) -> bool {
        self.queue.stopping_since().is_some()
    }

    fn take(&mut self, message: Message) {
        let outputs = match message {
            Message::Source(from) => self.heard(from),
            Message::Request(asked) => return self.answer(asked),
            Message::Left(claimed) => return self.forget(&claimed),
            Message::Subscribe(subscriber) => return self.subscribe(subscriber),
            Message::Analyzed(analysis, reading, facts) => {
                // Known before the result: what is found then proposes the quarantine.
                if let Some(facts) = facts {
                    let kind = EventKind::FileFacts { facts: *facts };
                    let outputs = self.core.observe(&Event { at: now(), kind }, now());
                    self.act(outputs);
                }
                self.core.analyzed(analysis, reading, now())
            }
            Message::Job { number, result } => {
                self.actions.came_back(number);
                match result {
                    Some(result) => self.core.job_done(*result, now()),
                    None => self.core.job_lost(number, now()),
                }
            }
            Message::AnalyzerProgram { broken } => {
                self.log.line(if broken {
                    "the analyzer program cannot work"
                } else {
                    "the analyzer program works again"
                });
                self.program_broken = broken;
                self.yara_state()
            }
            Message::Part(part, failed) => {
                if failed {
                    self.log.line(&format!("not working: {part:?}"));
                }
                if part == Part::YaraRules {
                    self.rules_missing = failed;
                    self.yara_state()
                } else {
                    self.core.part_failed(part, failed)
                }
            }
            Message::RulesChanged => {
                self.rules_expected = false;
                if let Some(settings) = self.settings {
                    self.worker.apply(settings, false);
                }
                return;
            }
            // No step is begun from here on, also when no user asked for the stop.
            Message::Stop => {
                self.log.line("stopping");
                self.core.stop(now())
            }
        };
        self.act(outputs);
    }

    /// The program compares files with the YARA rules and does nothing else: without it the
    /// hash lists and Defender go on.
    fn yara_state(&mut self) -> Vec<Output> {
        let failed = self.rules_missing || self.program_broken;
        self.core.part_failed(Part::YaraRules, failed)
    }

    /// Looks for a thread that has not come back from what it was asked.
    fn watch(&mut self, analysis: Duration) {
        let stuck = self.worker.stuck(analysis);
        if stuck != self.stuck {
            self.stuck = stuck;
            self.log.line(if stuck {
                "the analysis of one file does not end"
            } else {
                "the analysis came back"
            });
            let outputs = self.core.part_failed(Part::Analyzer, stuck);
            self.act(outputs);
        }
    }

    /// Gives up on a job whose time is over.
    fn expire(&mut self, stop: Option<Instant>) {
        if let Some(number) = self.actions.expired(stop) {
            let outputs = self.core.job_lost(number, now());
            self.act(outputs);
        }
    }

    fn heard(&mut self, from: FromSource) -> Vec<Output> {
        match from {
            FromSource::Event(event) => {
                if let EventKind::EventsLost { count } = event.kind {
                    self.lost = self.lost.saturating_add(count);
                }
                self.core.observe(&event, now())
            }
            FromSource::Listed => {
                if !self.listed {
                    self.listed = true;
                    self.core.inventory_read();
                    self.log.line("everything on this PC has been listed once");
                }
                Vec::new()
            }
            FromSource::PlaceListed(place, scope) => {
                self.core.places_listed(place, &scope);
                Vec::new()
            }
            FromSource::Status(status) => self.sources(status),
            FromSource::Lost(count) => {
                self.lost = self.lost.saturating_add(count);
                self.core.lost(count)
            }
            FromSource::Check(number, report) => self.checked(number, report),
            FromSource::Done => {
                self.collected = true;
                let mut outputs = if std::mem::take(&mut self.checking) {
                    self.core.check(self.cut_off())
                } else {
                    Vec::new()
                };
                // A collector that ends by itself has failed.
                if !self.stopping() {
                    self.log.line("the collector ended");
                    outputs.extend(self.core.part_failed(Part::Collector, true));
                }
                outputs
            }
        }
    }

    fn checked(&mut self, number: u64, report: CheckReport) -> Vec<Output> {
        if !self.checking || number != self.check_number {
            return Vec::new();
        }
        let CheckReport { counts, end } = report;
        let mut outputs = self.core.check(CheckProgress::Running {
            done: counts.done,
            total: counts.total,
        });
        let Some(end) = end else {
            return outputs;
        };
        self.checking = false;
        let (how, progress) = match end {
            CheckEnd::Complete => ("complete", CheckProgress::Complete),
            CheckEnd::Stopped => ("stopped", self.cut_off()),
        };
        outputs.extend(self.core.check(progress));
        self.log.line(&format!(
            "check {how}: {} of {} items examined, {} files read; not examined: {} files, \
             {} processes, {} autostart entries with no file to read, {} places",
            counts.done,
            counts.total,
            counts.files,
            counts.files_unread,
            counts.processes_unread,
            counts.without_file,
            counts.places_unread
        ));
        outputs
    }

    /// How a check that did not read everything ended.
    fn cut_off(&self) -> CheckProgress {
        if self.stopping() {
            CheckProgress::ServiceStopping
        } else {
            CheckProgress::Stopped
        }
    }

    fn sources(&mut self, status: Vec<(&'static str, Option<String>)>) -> Vec<Output> {
        /// What these tell is past, how much was missed: the sources go on working.
        const MISSED: [&str; 2] = ["suspects", "log_records"];
        let mut outputs = Vec::new();
        for (name, error) in status {
            let before = self.failing.get(name);
            if before == error.as_ref() {
                continue;
            }
            match error {
                Some(error) => {
                    self.log.line(&format!("source {name}: {error}"));
                    self.failing.insert(name, error);
                    // How many records a log dropped is not known: each time counts as one.
                    if name == "log_records" {
                        self.lost = self.lost.saturating_add(1);
                        outputs.extend(self.core.lost(1));
                    }
                }
                None => {
                    self.log.line(&format!("source {name}: works again"));
                    self.failing.remove(name);
                }
            }
        }
        let failed = self.failing.keys().any(|name| !MISSED.contains(name));
        outputs.extend(self.core.part_failed(Part::Collector, failed));
        outputs
    }

    fn answer(&mut self, asked: Asked) {
        // The caller gave up: what it asked for is not done behind its back.
        if asked.claimed.swap(true, Ordering::SeqCst) {
            return;
        }
        if self.stopping() {
            let _ = asked.reply.send(Response::Error(ErrorCode::Busy));
            return;
        }
        let who = Who {
            caller: asked.caller,
            user: asked.user,
        };
        let (reply, outputs) = self.core.handle(&asked.request, who, now());
        match reply {
            Reply::Now(response) => {
                let _ = asked.reply.send(response);
            }
            Reply::Later(number) => {
                let waiting = Waiting {
                    reply: asked.reply,
                    claimed: asked.claimed,
                };
                self.waiting.insert(number, waiting);
            }
        }
        self.act(outputs);
    }

    /// Whoever asked for a file is gone. Nothing is found once it has its answer.
    fn forget(&mut self, claimed: &Arc<AtomicBool>) {
        let mut waiting = self.waiting.iter();
        let found = waiting.find(|(_, waiting)| Arc::ptr_eq(&waiting.claimed, claimed));
        if let Some((&number, _)) = found {
            self.waiting.remove(&number);
            self.core.cancel_scan(number);
        }
    }

    fn subscribe(&mut self, subscriber: Box<dyn Subscriber>) {
        self.subscribers.push(subscriber);
        if self.subscribers.len() <= SUBSCRIBERS {
            return;
        }
        // A subscriber that is gone shows it only when something is sent to it.
        let (reply, _) = self.core.handle(&Request::Status, Caller::User, now());
        if let Reply::Now(Response::Status(status)) = reply {
            self.tell(&News::Status(status));
        }
    }

    fn tell(&mut self, news: &News) {
        self.subscribers
            .retain(|subscriber| subscriber.send(news.clone()));
    }

    fn tell_losses(&mut self) {
        let new = self.lost - self.lost_told;
        self.lost_told = self.lost;
        self.log.line(&format!("{new} events lost"));
    }

    fn act(&mut self, outputs: Vec<Output>) {
        let mut outputs = VecDeque::from(outputs);
        while let Some(output) = outputs.pop_front() {
            match output {
                Output::Job(job) => {
                    if let Some(refused) = self.actions.run(job) {
                        outputs.extend(self.core.job_done(refused, now()));
                    }
                }
                Output::Answer { request, response } => {
                    if let Some(waiting) = self.waiting.remove(&request) {
                        // Whoever asked may be gone.
                        let _ = waiting.reply.send(response);
                        self.answered_stopping |= self.stopping();
                    }
                }
                Output::News(news) => self.tell(&news),
                Output::Notify {
                    finding,
                    level,
                    more,
                } => self.log.line(&format!(
                    "notify: finding {finding}, level {level:?}, {more} more held back"
                )),
                // Once stopping, no new program is started.
                Output::Analyze { path, reading } => {
                    if !self.stopping() {
                        if reading.requested() {
                            self.worker.read_asked(path, reading);
                        } else {
                            self.worker.analyze(path, reading);
                        }
                    }
                }
                Output::StartCheck => self.want_check(true),
                Output::StopCheck => self.want_check(false),
                Output::StopProtection => self.queue.ask_stop(),
                Output::SettingsChanged(settings) => {
                    self.log.line(&format!(
                        "settings: observe_only={}, hash_lists={}, yara_rules={}, \
                         full_script_logging={} (not applied yet)",
                        settings.observe_only,
                        settings.hash_lists,
                        settings.yara_rules,
                        settings.full_script_logging
                    ));
                    self.settings = Some(settings);
                    self.worker.apply(settings, self.rules_expected);
                    if let Some(updates) = &self.updates {
                        updates.want(settings.yara_rules);
                    }
                }
            }
        }
        for problem in self.core.take_problems() {
            self.log.line(&format!("store: {problem:?}"));
        }
    }

    /// The source thread does it, unless there is none any more.
    fn want_check(&mut self, on: bool) {
        if self.collected {
            let outputs = self.core.check(CheckProgress::Stopped);
            self.act(outputs);
        } else {
            if on {
                self.check_number += 1;
                self.checking = true;
            }
            self.queue.want_check(self.check_number, on);
        }
    }

    fn close(mut self) {
        // Whoever still waits for an action is answered before the pipe closes.
        let outputs = self.core.stop(now());
        self.act(outputs);
        if let Some(number) = self.actions.give_up() {
            let outputs = self.core.job_lost(number, now());
            self.act(outputs);
        }
        // The collector never said how the check ended.
        if std::mem::take(&mut self.checking) {
            let outputs = self.core.check(CheckProgress::ServiceStopping);
            self.act(outputs);
        }
        if self.lost > self.lost_told {
            self.tell_losses();
        }
        if !self.collected {
            self.log
                .line("closing without the last events of the collector");
        }
        let left = self.queue.close();
        if left > 0 {
            self.log.line(&format!("{left} events not examined"));
        }
        if !self.subscribers.is_empty() {
            self.tell(&News::Closing(ClosingReason::ServiceStopping));
        }
        if !self.subscribers.is_empty() || self.answered_stopping {
            thread::sleep(PARTING);
        }
        if !self.core.close(now()) {
            self.log.line("not everything could be saved");
        }
        self.log.line("the service stopped");
    }
}
