//! The service with a collector, analysis tools and actions that are not those of this PC: each
//! test has a data folder of its own, and nothing reaches the system.

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

mod checks;
mod commands;
mod rules;

use tripwarden_actions::{Failure, System};
use tripwarden_core::{
    Action, AutostartEntry, AutostartKind, Change, Event, EventKind, ExclusionKind, FileFacts,
    ProcessKey, Sha256, Signature, WinPath,
};
use tripwarden_protocol::{
    Caller, ErrorCode, News, Part, Request, Response, Setting, Settings, Status,
};
use tripwarden_rules::SystemFolders;
use tripwarden_service::CoreConfig;
use tripwarden_win::defender_scan::DefenderScan;
use tripwarden_win::pipe::{Handler, Limits as PipeLimits, Server};
use tripwarden_win::{Baseline, CheckEnd, CheckReport, FactsCounts};
use windows_sys::Win32::Foundation::{ERROR_INTERNAL_ERROR, WAIT_TIMEOUT};

use super::actions::{Actor, Proxy};
use super::analysis::{Tools, Worker, inspect};
use super::engine::{Limits, Parts, serve};
use super::log::{Log, date, now};
use super::pipe;
use super::queue::{Asked, EVENTS_WAITING, FromSource, Message, Queue, Subscriber};
use super::requests::Requests;
use super::source::{Source, follow};
use super::updates::Sources;

const SOON: Duration = Duration::from_secs(10);
const LIMITS: Limits = Limits {
    tick: Duration::from_millis(50),
    action: Duration::from_millis(300),
    stop: Duration::from_secs(5),
    analysis: Duration::from_millis(500),
    retry: Duration::from_millis(50),
};

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + SOON;
    while !done() {
        assert!(Instant::now() < deadline, "no {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

#[derive(Default)]
struct Collected {
    events: Mutex<Option<SyncSender<Event>>>,
    previous: Mutex<Option<Option<Baseline>>>,
    status: Mutex<Vec<(&'static str, Option<String>)>>,
    listed: AtomicBool,
    stopped: AtomicBool,
    panic: AtomicBool,
    facts: Mutex<FactsCounts>,
    checks_started: AtomicUsize,
    /// What the next look at the check gives.
    report: Mutex<Option<CheckReport>>,
}

struct FakeSource(Arc<Collected>);

impl Source for FakeSource {
    fn listed(&self) -> bool {
        assert!(!self.0.panic.load(Ordering::SeqCst), "a test panic");
        self.0.listed.load(Ordering::SeqCst)
    }

    fn status(&self) -> Vec<(&'static str, Option<String>)> {
        self.0.status.lock().unwrap().clone()
    }

    fn lost_elsewhere(&self) -> u64 {
        0
    }

    fn facts(&self) -> FactsCounts {
        *self.0.facts.lock().unwrap()
    }

    fn start_check(&mut self) {
        self.0.report.lock().unwrap().take();
        self.0.checks_started.fetch_add(1, Ordering::SeqCst);
    }

    fn stop_check(&mut self) {
        let mut report = self.0.report.lock().unwrap();
        let counts = report.map(|report| report.counts).unwrap_or_default();
        *report = Some(CheckReport {
            counts,
            end: Some(CheckEnd::Stopped),
        });
    }

    fn check_report(&mut self) -> Option<CheckReport> {
        *self.0.report.lock().unwrap()
    }

    fn stop(self) -> Result<FactsCounts, String> {
        self.0.stopped.store(true, Ordering::SeqCst);
        self.0.events.lock().unwrap().take();
        Ok(*self.0.facts.lock().unwrap())
    }
}

/// What the analysis tools do with the next file.
#[derive(Default)]
enum Behaviour {
    #[default]
    Answer,
    Panic,
    Hang(Receiver<()>),
}

#[derive(Default)]
struct Analysis {
    next: Mutex<Behaviour>,
    threat: AtomicBool,
    listed: AtomicBool,
    started: AtomicUsize,
    defender: AtomicUsize,
    broken: AtomicBool,
    /// The analyzer program is being left alone, and compares nothing.
    paused: AtomicBool,
    /// How many files were compared with the rules.
    compared: AtomicUsize,
    /// How many times the settings were applied.
    applied: AtomicUsize,
    /// The files of the YARA rules are there.
    rules: AtomicBool,
    repaired: AtomicBool,
    read: Mutex<Option<Sha256>>,
    analyzed: Mutex<Option<Sha256>>,
}

struct FakeTools(Arc<Analysis>);

impl Tools for FakeTools {
    fn apply(&mut self, settings: Settings, expected: bool) -> Vec<(Part, bool)> {
        self.0.applied.fetch_add(1, Ordering::SeqCst);
        let there = self.0.rules.load(Ordering::SeqCst);
        vec![(Part::YaraRules, settings.yara_rules && !there && !expected)]
    }

    fn hash(&mut self, _: &WinPath) -> Option<Sha256> {
        // Of the file asked for, not of one that appears while this one is being read.
        let read = *self.0.read.lock().unwrap();
        self.0.started.fetch_add(1, Ordering::SeqCst);
        let next = std::mem::take(&mut *self.0.next.lock().unwrap());
        match next {
            Behaviour::Answer => {}
            Behaviour::Panic => panic!("a test panic"),
            Behaviour::Hang(release) => {
                let _ = release.recv();
            }
        }
        read
    }

    fn listed(&mut self, _: &Sha256) -> bool {
        self.0.listed.load(Ordering::SeqCst)
    }

    fn yara(&mut self, path: &WinPath) -> Option<tripwarden_core::FileAnalysis> {
        let sha256 = (*self.0.analyzed.lock().unwrap())?;
        if self.0.paused.load(Ordering::SeqCst) {
            return Some(tripwarden_core::FileAnalysis {
                path: path.clone(),
                sha256: None,
                outcome: tripwarden_core::AnalysisOutcome::NotAnalyzed {
                    reason: "paused".into(),
                },
                known: None,
            });
        }
        self.0.compared.fetch_add(1, Ordering::SeqCst);
        Some(tripwarden_core::FileAnalysis {
            path: path.clone(),
            sha256: Some(sha256),
            outcome: tripwarden_core::AnalysisOutcome::Completed { yara: Vec::new() },
            known: None,
        })
    }

    fn broken(&self) -> bool {
        self.0.broken.load(Ordering::SeqCst)
    }

    fn paused(&self) -> bool {
        self.0.paused.load(Ordering::SeqCst)
    }

    fn retry(&mut self) {
        // As if the program could start again.
        if self.0.repaired.load(Ordering::SeqCst) {
            self.0.broken.store(false, Ordering::SeqCst);
        }
    }

    fn defender(&mut self, _: &WinPath) -> DefenderScan {
        self.0.defender.fetch_add(1, Ordering::SeqCst);
        if self.0.threat.load(Ordering::SeqCst) {
            DefenderScan::Threat {
                name: "Test".into(),
            }
        } else {
            DefenderScan::Clean
        }
    }
}

#[derive(Default)]
struct FakeSystem {
    calls: Arc<Mutex<Vec<(u64, &'static str)>>>,
    finding: u64,
    hang: Option<Receiver<()>>,
}

impl FakeSystem {
    fn called(&mut self, what: &'static str) -> Result<(), Failure> {
        self.calls.lock().unwrap().push((self.finding, what));
        if let Some(release) = self.hang.take() {
            let _ = release.recv();
        }
        Ok(())
    }
}

impl System for FakeSystem {
    fn prepare(&mut self, _: &Action) -> Result<Option<Vec<u8>>, Failure> {
        self.called("prepare").map(|()| None)
    }

    fn terminate(&mut self, _: &ProcessKey) -> Result<(), Failure> {
        self.called("terminate")
    }

    fn quarantine(&mut self, _: &WinPath, _: &Sha256) -> Result<(), Failure> {
        self.called("quarantine")
    }

    fn remove_autostart(&mut self, _: &AutostartEntry) -> Result<(), Failure> {
        self.called("remove_autostart")
    }

    fn remove_exclusion(&mut self, _: ExclusionKind, _: &str) -> Result<(), Failure> {
        self.called("remove_exclusion")
    }

    fn enable_defender(&mut self) -> Result<(), Failure> {
        self.called("enable_defender")
    }

    fn undo(&mut self, _: &[u8]) -> Result<(), Failure> {
        self.called("undo")
    }
}

impl Actor for FakeSystem {
    fn set_finding(&mut self, finding: u64) {
        self.finding = finding;
    }
}

struct Running {
    queue: Arc<Queue>,
    collected: Arc<Collected>,
    analysis: Arc<Analysis>,
    calls: Arc<Mutex<Vec<(u64, &'static str)>>>,
    service: Option<JoinHandle<Result<(), String>>>,
}

fn start(dir: &Path) -> Running {
    start_with(dir, FakeSystem::default())
}

fn start_with(dir: &Path, system: FakeSystem) -> Running {
    let running = start_after(dir, system, None, None);
    wait_for("collector", || running.status().protecting);
    running
}

fn start_after(
    dir: &Path,
    system: FakeSystem,
    go: Option<Receiver<()>>,
    updates: Option<Sources>,
) -> Running {
    let queue = Arc::new(Queue::default());
    let collected = Arc::new(Collected::default());
    let analysis = Arc::new(Analysis::default());
    let calls = Arc::clone(&system.calls);
    let source = Arc::clone(&collected);
    let tools = Arc::clone(&analysis);
    let parts = Parts {
        source: move |previous, events| {
            if let Some(go) = go {
                let _ = go.recv();
            }
            *source.previous.lock().unwrap() = Some(previous);
            *source.events.lock().unwrap() = Some(events);
            Ok(FakeSource(source))
        },
        tools: move || FakeTools(Arc::clone(&tools)),
        actor: system,
        updates,
    };
    let config = CoreConfig {
        dir: dir.to_owned(),
        folders: SystemFolders::default(),
        separators: Vec::new(),
    };
    let log = Arc::new(Log::open(dir).unwrap());
    let served = Arc::clone(&queue);
    let service = thread::spawn(move || serve(config, parts, served, log, LIMITS));
    Running {
        queue,
        collected,
        analysis,
        calls,
        service: Some(service),
    }
}

impl Running {
    fn ask(&self, request: Request) -> Response {
        let requests = Requests {
            queue: Arc::clone(&self.queue),
            wait: SOON,
        };
        requests.handle(&request, Caller::Administrator)
    }

    fn status(&self) -> Status {
        match self.ask(Request::Status) {
            Response::Status(status) => status,
            other => panic!("{other:?}"),
        }
    }

    fn send(&self, kind: EventKind) {
        let events = self.collected.events.lock().unwrap().clone().unwrap();
        events.send(Event { at: now(), kind }).unwrap();
    }

    /// Stops the service and says how long it took.
    fn stop(&mut self) -> Duration {
        let start = Instant::now();
        self.queue.stop();
        self.ended();
        start.elapsed()
    }

    fn ended(&mut self) {
        let service = self.service.take().unwrap();
        wait_for("end of the service", || service.is_finished());
        service.join().unwrap().unwrap();
        assert!(self.collected.stopped.load(Ordering::SeqCst));
    }

    /// Events that keep coming until the collector is stopped.
    fn flood(&self) -> JoinHandle<()> {
        let events = self.collected.events.lock().unwrap().clone().unwrap();
        let collected = Arc::clone(&self.collected);
        thread::spawn(move || {
            let mut pid = 0;
            while !collected.stopped.load(Ordering::SeqCst) {
                pid += 1;
                let process = ProcessKey {
                    pid,
                    started: now(),
                };
                let event = Event {
                    at: now(),
                    kind: EventKind::ProcessEnded { process },
                };
                if let Err(TrySendError::Disconnected(_)) = events.try_send(event) {
                    break;
                }
            }
        })
    }
}

fn exclusion(change: Change) -> EventKind {
    EventKind::DefenderExclusion {
        change,
        kind: ExclusionKind::Path,
        value: r"C:\".into(),
        suspects: Vec::new(),
    }
}

/// A program that is worth analyzing: unsigned, hidden, from the Internet, started with Windows.
fn suspect(running: &Running, number: u8) {
    let path = WinPath::new(format!(r"C:\Users\user\AppData\Roaming\demo{number}.exe"));
    running.send(EventKind::FileFacts {
        facts: FileFacts {
            path: path.clone(),
            sha256: Some(Sha256([number; 32])),
            signature: Some(Signature::Unsigned),
            from_internet: Some(true),
            hidden: Some(true),
            unexamined: None,
        },
    });
    running.send(EventKind::Autostart {
        change: Change::Added,
        entry: AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
            name: format!("demo{number}"),
            command: path.text.clone(),
            target: Some(path),
        },
        suspects: Vec::new(),
    });
    *running.analysis.read.lock().unwrap() = Some(Sha256([number; 32]));
}

fn log_of(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("service.log")).unwrap()
}

fn open_findings(status: &Status) -> u32 {
    status.open_review + status.open_high
}

#[test]
fn a_full_queue_makes_the_source_wait_and_lets_requests_through() {
    let queue = Arc::new(Queue::default());
    for _ in 0..EVENTS_WAITING {
        assert!(queue.push_source(FromSource::Lost(1)));
    }
    let source = {
        let queue = Arc::clone(&queue);
        thread::spawn(move || queue.push_source(FromSource::Done))
    };
    thread::sleep(Duration::from_millis(100));
    assert!(!source.is_finished(), "it must wait for room");
    queue.push_result(Message::Part(Part::Store, false));
    // Not behind the thousands of events.
    let first = queue.pop(Instant::now()).unwrap();
    let second = queue.pop(Instant::now()).unwrap();
    assert!(matches!(first, Message::Part(..)) || matches!(second, Message::Part(..)));
    wait_for("room", || source.is_finished());
    assert!(source.join().unwrap());

    queue.stop();
    assert!(matches!(queue.pop(Instant::now()), Some(Message::Stop)));
    let source = {
        let queue = Arc::clone(&queue);
        thread::spawn(move || {
            queue.push_source(FromSource::Lost(1)) && queue.push_source(FromSource::Lost(1))
        })
    };
    thread::sleep(Duration::from_millis(50));
    queue.close();
    assert!(!source.join().unwrap(), "closing releases who waits");
}

#[test]
fn a_hanging_action_fails_and_refuses_the_others_until_it_ends() {
    let (release, hang) = mpsc::channel();
    let system = FakeSystem {
        hang: Some(hang),
        ..FakeSystem::default()
    };
    let queue = Arc::new(Queue::default());
    let mut proxy = Proxy::start(system, LIMITS.action, Duration::from_secs(1), queue).unwrap();
    let timeout = Failure::Other(WAIT_TIMEOUT as i32);
    assert_eq!(proxy.enable_defender(), Err(timeout));
    let start = Instant::now();
    assert_eq!(proxy.enable_defender(), Err(Failure::Refused));
    assert_eq!(proxy.held_size(&[]), Err(Failure::Refused));
    assert!(start.elapsed() < Duration::from_millis(100));
    release.send(()).unwrap();
    wait_for("the end of the call", || proxy.enable_defender().is_ok());
}

#[test]
fn an_action_that_ends_after_its_limit_is_reported_with_its_item() {
    let (release, hang) = mpsc::channel();
    let system = FakeSystem {
        hang: Some(hang),
        ..FakeSystem::default()
    };
    let limit = Duration::from_millis(100);
    let queue = Arc::new(Queue::default());
    let mut proxy = Proxy::start(system, limit, limit, queue).unwrap();
    let (late, reported) = mpsc::channel();
    proxy.on_late(move |text| late.send(text).unwrap());
    let path = WinPath::new(r"C:\Users\user\held.exe");
    let timeout = Failure::Other(WAIT_TIMEOUT as i32);
    assert_eq!(proxy.quarantine(&path, &Sha256([0; 32])), Err(timeout));
    assert!(reported.try_recv().is_err());
    release.send(()).unwrap();
    let text = reported.recv_timeout(SOON).unwrap();
    assert!(
        text.contains("held.exe") && text.contains("succeeded"),
        "{text}"
    );
}

#[test]
fn a_large_file_is_given_longer() {
    let mib = 1 << 20;
    assert_eq!(super::actions::extra_time(0), Duration::ZERO);
    assert_eq!(
        super::actions::extra_time(600 * mib),
        Duration::from_secs(60)
    );
    assert_eq!(
        super::actions::extra_time(u64::MAX),
        Duration::from_secs(600)
    );
}

#[test]
fn a_stop_ends_the_wait_for_an_action_and_a_panic_is_not_a_success() {
    let (_release, hang) = mpsc::channel::<()>();
    let system = FakeSystem {
        hang: Some(hang),
        ..FakeSystem::default()
    };
    let queue = Arc::new(Queue::default());
    queue.stop();
    let long = Duration::from_secs(60);
    let last = Duration::from_millis(200);
    let mut proxy = Proxy::start(system, long, last, Arc::clone(&queue)).unwrap();
    let start = Instant::now();
    let timeout = Failure::Other(WAIT_TIMEOUT as i32);
    assert_eq!(proxy.enable_defender(), Err(timeout));
    assert!(start.elapsed() < SOON);

    struct Panics;
    impl System for Panics {
        fn prepare(&mut self, _: &Action) -> Result<Option<Vec<u8>>, Failure> {
            panic!("a test panic")
        }
        fn terminate(&mut self, _: &ProcessKey) -> Result<(), Failure> {
            Ok(())
        }
        fn quarantine(&mut self, _: &WinPath, _: &Sha256) -> Result<(), Failure> {
            Ok(())
        }
        fn remove_autostart(&mut self, _: &AutostartEntry) -> Result<(), Failure> {
            Ok(())
        }
        fn remove_exclusion(&mut self, _: ExclusionKind, _: &str) -> Result<(), Failure> {
            Ok(())
        }
        fn enable_defender(&mut self) -> Result<(), Failure> {
            Ok(())
        }
        fn undo(&mut self, _: &[u8]) -> Result<(), Failure> {
            Ok(())
        }
    }
    impl Actor for Panics {
        fn set_finding(&mut self, _: u64) {}
    }
    let mut proxy = Proxy::start(Panics, long, long, Arc::new(Queue::default())).unwrap();
    let unknown = Failure::Other(ERROR_INTERNAL_ERROR as i32);
    assert_eq!(proxy.prepare(&Action::EnableDefender), Err(unknown));
    assert_eq!(proxy.enable_defender(), Ok(()));
}

#[test]
fn requests_are_answered_during_a_flood_and_a_stop_ends_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    let flood = service.flood();
    thread::sleep(Duration::from_millis(300));
    for _ in 0..20 {
        let start = Instant::now();
        assert!(service.status().protecting);
        assert!(start.elapsed() < Duration::from_secs(2));
    }
    assert!(service.stop() < LIMITS.stop);
    flood.join().unwrap();
}

#[test]
fn a_hanging_action_and_then_a_stop() {
    let dir = tempfile::tempdir().unwrap();
    let (_release, hang) = mpsc::channel::<()>();
    let system = FakeSystem {
        hang: Some(hang),
        ..FakeSystem::default()
    };
    let mut service = start_with(dir.path(), system);
    service.send(exclusion(Change::Added));
    wait_for("finding", || open_findings(&service.status()) == 1);
    let Response::Findings(page) = service.ask(Request::Findings {
        cursor: None,
        limit: tripwarden_protocol::PageLimit::new(10).unwrap(),
    }) else {
        panic!("no findings");
    };
    let found = &page.items[0];
    let run = Request::RunActions {
        finding: found.id,
        revision: found.revision,
        actions: vec![0],
    };
    // Observe only: nothing reaches the system.
    assert_eq!(
        service.ask(run.clone()),
        Response::Error(ErrorCode::ObserveOnly)
    );
    assert!(service.calls.lock().unwrap().is_empty());
    let off = Request::ChangeSetting(Setting::ObserveOnly(false));
    assert_eq!(service.ask(off), Response::Done);

    let Response::Ran(ran) = service.ask(run) else {
        panic!("not run");
    };
    let timeout = tripwarden_protocol::Failure::Other(WAIT_TIMEOUT as i32);
    let failed = tripwarden_protocol::Outcome::Failed(timeout);
    assert_eq!(ran.steps[0].outcome, Some(failed));
    assert_eq!(*service.calls.lock().unwrap(), [(found.id, "prepare")]);
    assert_eq!(open_findings(&service.status()), 1, "never a success");
    assert!(service.stop() < LIMITS.stop);
}

#[test]
fn every_file_is_analyzed_on_the_thread_that_survives_a_panic() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    *service.analysis.next.lock().unwrap() = Behaviour::Panic;
    service.analysis.threat.store(true, Ordering::SeqCst);
    suspect(&service, 1);
    wait_for("answer after the panic", || {
        log_of(dir.path()).contains("the analysis failed unexpectedly")
    });
    // The next file is asked for only because the first was answered.
    suspect(&service, 2);
    wait_for("the threat", || service.status().open_high == 1);
    assert_eq!(service.analysis.defender.load(Ordering::SeqCst), 1);
    assert!(service.status().failed_parts.contains(&Part::YaraRules));
    service.stop();
}

#[test]
fn a_hanging_analysis_holds_neither_the_requests_nor_the_stop() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    let (_release, hang): (Sender<()>, _) = mpsc::channel();
    *service.analysis.next.lock().unwrap() = Behaviour::Hang(hang);
    suspect(&service, 1);
    wait_for("analysis", || {
        service.analysis.started.load(Ordering::SeqCst) == 1
    });
    assert!(service.status().protecting);
    assert!(service.stop() < LIMITS.stop);
}

#[test]
fn stops_during_a_panic_and_a_flood() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    *service.analysis.next.lock().unwrap() = Behaviour::Panic;
    suspect(&service, 1);
    let flood = service.flood();
    // The request that stops is answered first.
    assert_eq!(service.ask(Request::StopProtection), Response::Done);
    service.ended();
    flood.join().unwrap();
}

#[test]
fn a_restart_keeps_what_it_knew_and_tells_nothing_twice() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    assert_eq!(*service.collected.previous.lock().unwrap(), Some(None));
    service.send(exclusion(Change::Added));
    service.collected.listed.store(true, Ordering::SeqCst);
    wait_for("finding", || open_findings(&service.status()) == 1);
    wait_for("the list", || log_of(dir.path()).contains("listed once"));
    service.stop();
    let notified = |dir| log_of(dir).matches("notify: finding").count();
    assert_eq!(notified(dir.path()), 1);

    let mut service = start(dir.path());
    let previous = service.collected.previous.lock().unwrap().clone();
    let known = previous.unwrap().expect("an inventory").exclusions;
    assert_eq!(known, [(ExclusionKind::Path, r"C:\".to_owned())]);
    service.send(exclusion(Change::Present));
    service.collected.listed.store(true, Ordering::SeqCst);
    wait_for("the list", || {
        log_of(dir.path()).matches("listed once").count() == 2
    });
    assert_eq!(open_findings(&service.status()), 1);
    service.stop();
    assert_eq!(notified(dir.path()), 1);
    assert!(!log_of(dir.path()).contains("not examined"));
}

#[test]
fn a_stop_before_everything_is_listed_leaves_no_inventory() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    service.send(exclusion(Change::Present));
    wait_for("finding", || open_findings(&service.status()) == 1);
    service.stop();
    let mut service = start(dir.path());
    assert_eq!(*service.collected.previous.lock().unwrap(), Some(None));
    service.stop();
}

struct Listener(Arc<Mutex<Vec<News>>>);

impl Subscriber for Listener {
    fn send(&self, news: News) -> bool {
        self.0.lock().unwrap().push(news);
        true
    }
}

#[test]
fn the_log_tells_the_first_examination_and_what_a_stop_leaves_for_later() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    let counts = |waiting| FactsCounts {
        examined: 3,
        cached: 2,
        waiting,
    };
    *service.collected.facts.lock().unwrap() = counts(1);
    service.collected.listed.store(true, Ordering::SeqCst);
    thread::sleep(Duration::from_millis(1500));
    assert!(!log_of(dir.path()).contains("first examination"));
    *service.collected.facts.lock().unwrap() = counts(0);
    wait_for("first examination", || {
        log_of(dir.path()).contains("first examination done: 3 files read, 2 from the cache")
    });
    *service.collected.facts.lock().unwrap() = counts(4);
    service.stop();
    let log = log_of(dir.path());
    assert!(log.contains("4 autostart targets left for the next start"));
    assert!(!log.contains("events lost"));
}

#[test]
fn failed_sources_are_a_failed_part_and_subscribers_hear_of_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    let heard = Arc::new(Mutex::new(Vec::new()));
    let listener = Box::new(Listener(Arc::clone(&heard)));
    assert!(service.queue.push(Message::Subscribe(listener), SOON));
    let collector = |status: &Status| status.failed_parts.contains(&Part::Collector);

    *service.collected.status.lock().unwrap() = vec![("suspects", Some("2 missed".into()))];
    wait_for("the source", || log_of(dir.path()).contains("suspects"));
    assert!(!collector(&service.status()));
    // Records missed once are a loss, not a source that has stopped working.
    *service.collected.status.lock().unwrap() = vec![("log_records", Some("1 missed".into()))];
    wait_for("loss of records", || service.status().lost_events == 1);
    assert!(!collector(&service.status()));
    assert!(log_of(dir.path()).contains("log_records"));
    *service.collected.status.lock().unwrap() = vec![("wmi", Some("not\nread".into()))];
    wait_for("failure", || collector(&service.status()));
    *service.collected.status.lock().unwrap() = vec![("wmi", None)];
    wait_for("recovery", || !collector(&service.status()));
    assert!(log_of(dir.path()).contains(r"source wmi: not\nread"));

    service.send(EventKind::EventsLost { count: 3 });
    wait_for("loss", || service.status().lost_events == 4);
    service.stop();
    let heard = heard.lock().unwrap();
    assert!(
        heard
            .iter()
            .any(|news| matches!(news, News::Status(s) if collector(s)))
    );
    assert!(matches!(heard.last(), Some(News::Closing(_))));
}

#[test]
fn defender_is_asked_only_when_nothing_is_certain() {
    let analysis = Arc::new(Analysis::default());
    let mut tools = FakeTools(Arc::clone(&analysis));
    let path = WinPath::new(r"C:\Users\user\a.exe");
    *analysis.read.lock().unwrap() = Some(Sha256([1; 32]));
    analysis.listed.store(true, Ordering::SeqCst);
    let (found, _) = inspect(&mut tools, &path);
    assert!(found.known.is_some());
    assert_eq!(analysis.defender.load(Ordering::SeqCst), 0);

    analysis.listed.store(false, Ordering::SeqCst);
    *analysis.analyzed.lock().unwrap() = Some(Sha256([1; 32]));
    let (found, _) = inspect(&mut tools, &path);
    assert_eq!(found.known, None);
    assert_eq!(found.sha256, Some(Sha256([1; 32])));
    assert_eq!(analysis.defender.load(Ordering::SeqCst), 1);

    // Another content by the time the analyzer read it: nothing is said of either.
    *analysis.analyzed.lock().unwrap() = Some(Sha256([2; 32]));
    let (found, _) = inspect(&mut tools, &path);
    assert_eq!((found.sha256, found.known), (None, None));
}

#[test]
fn the_log_keeps_one_old_file_and_one_line_per_entry() {
    let dir = tempfile::tempdir().unwrap();
    let log = Log::open(dir.path()).unwrap();
    log.line("a\r\nb\u{1b}[2J");
    assert!(log_of(dir.path()).ends_with("a\\r\\nb\\u{1b}[2J\n"));
    for _ in 0..1200 {
        log.line(&"x".repeat(1900));
    }
    let size = |name| std::fs::metadata(dir.path().join(name)).unwrap().len();
    assert!(size("service.log") <= 1 << 20 && size("service.old.log") <= 1 << 20);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    assert_eq!(
        date(tripwarden_core::Timestamp(1_709_251_199_000)),
        "2024-02-29 23:59:59 UTC"
    );
    assert_eq!(
        date(tripwarden_core::Timestamp(0)),
        "1970-01-01 00:00:00 UTC"
    );
}

/// Needs an administrator, as the service does: without the right to give the folder to
/// administrators the first step fails.
#[test]
fn the_data_folder_is_made_closed_and_an_open_one_is_refused() {
    use super::folder::hold;

    // In the user's own folder, as a run while developing.
    let dir = tempfile::tempdir().unwrap();
    let open = dir.path().join("open");
    std::fs::create_dir(&open).unwrap();
    assert!(hold(&open, true).unwrap_err().contains("open to others"));
    assert!(hold(Path::new("relative"), true).is_err());
    assert!(hold(Path::new(r"\\server\share\data"), true).is_err());

    let data = dir.path().join("sub").join("data");
    // Refused before anything is made.
    let refused = hold(&data, false).unwrap_err();
    assert!(refused.contains("an ordinary user"), "{refused}");
    assert!(!dir.path().join("sub").exists());
    let held = match hold(&data, true) {
        Ok(held) => held,
        Err(error) => {
            println!("not an administrator, skipped: {error}");
            return;
        }
    };
    assert!(held.path().ends_with(r"sub\data"), "{:?}", held.path());
    assert!(hold(&data, true).unwrap_err().contains("another service"));
    assert!(std::fs::rename(&data, dir.path().join("moved")).is_err());
    drop(held);
    hold(&data, true).unwrap();

    let link = dir.path().join("link");
    let made = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .args([&link, &dir.path().join("sub")])
        .output()
        .unwrap();
    assert!(made.status.success());
    assert!(hold(&link, true).unwrap_err().contains("is a link"));
    // Also in the middle of the path.
    let through = hold(&link.join("data"), true).unwrap_err();
    assert!(through.contains("is a link"), "{through}");
    assert!(hold(&link.join("new"), true).is_err());
    assert!(!dir.path().join("sub").join("new").exists());
    std::fs::remove_dir(&link).unwrap();
}

#[test]
fn the_folders_of_windows_are_not_an_ordinary_users_to_replace() {
    use std::os::windows::fs::OpenOptionsExt;
    use tripwarden_win::access::replaceable;

    let is = |path: &str, root: bool| {
        // Backup semantics open a folder; `READ_CONTROL` and attributes only.
        let folder = std::fs::OpenOptions::new()
            .access_mode(0x0002_0080)
            .custom_flags(0x0200_0000)
            .open(path)
            .unwrap();
        replaceable(&folder, root).unwrap()
    };
    let drive = std::env::var("SystemDrive").unwrap();
    assert!(!is(&format!(r"{drive}\"), true));
    for path in [r"ProgramData", r"Windows", r"Program Files", r"Users"] {
        assert!(!is(&format!(r"{drive}\{path}"), false), "{path}");
    }
    assert!(is(&std::env::var("USERPROFILE").unwrap(), false));
}

#[test]
fn nothing_is_sent_to_the_actions_once_their_time_is_over() {
    let system = FakeSystem::default();
    let calls = Arc::clone(&system.calls);
    let queue = Arc::new(Queue::default());
    queue.stop();
    let mut proxy = Proxy::start(system, LIMITS.action, Duration::ZERO, queue).unwrap();
    assert_eq!(proxy.enable_defender(), Err(Failure::Refused));
    thread::sleep(Duration::from_millis(100));
    assert!(calls.lock().unwrap().is_empty());
}

fn asked(caller: Caller) -> Message {
    let (reply, _) = mpsc::sync_channel(1);
    Message::Request(Asked {
        request: Request::Status,
        caller,
        user: None,
        reply,
        claimed: Arc::new(AtomicBool::new(false)),
    })
}

/// Stands for the work of the core on one message.
fn busy_for(time: Duration) {
    let start = Instant::now();
    while start.elapsed() < time {
        std::hint::spin_loop();
    }
}

#[test]
fn events_have_the_larger_share_of_the_time_and_administrators_do_not_wait() {
    let queue = Queue::default();
    for _ in 0..EVENTS_WAITING {
        queue.push_source(FromSource::Lost(1));
    }
    let (mut events, mut users) = (Duration::ZERO, Duration::ZERO);
    let mut taken = 0;
    for _ in 0..300 {
        // A user who asks again as soon as there is room.
        while queue.push(asked(Caller::User), Duration::ZERO) {}
        let cost = match queue.pop(Instant::now()).unwrap() {
            Message::Source(_) => {
                taken += 1;
                Duration::from_micros(200)
            }
            _ => Duration::from_millis(2),
        };
        busy_for(cost);
        match cost.as_micros() {
            200 => events += cost,
            _ => users += cost,
        }
    }
    assert!(
        events >= users * 2,
        "{events:?} of events, {users:?} of users"
    );
    assert!(taken < 300, "users are answered too");

    assert!(queue.push(asked(Caller::Administrator), Duration::ZERO));
    let soon = (0..2).any(|_| {
        matches!(
            queue.pop(Instant::now()),
            Some(Message::Request(asked)) if asked.caller == Caller::Administrator
        )
    });
    assert!(soon, "the administrator waited behind users");
}

#[test]
fn a_stuck_analysis_is_a_failed_part_until_it_comes_back() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    let failed = |service: &Running| service.status().failed_parts.contains(&Part::Analyzer);
    let (release, hang) = mpsc::channel::<()>();
    *service.analysis.next.lock().unwrap() = Behaviour::Hang(hang);
    suspect(&service, 1);
    wait_for("analysis", || {
        service.analysis.started.load(Ordering::SeqCst) == 1
    });
    suspect(&service, 2);
    wait_for("the failed part", || failed(&service));
    release.send(()).unwrap();
    wait_for("recovery", || !failed(&service));
    // What waited is examined now.
    wait_for("the second file", || {
        service.analysis.started.load(Ordering::SeqCst) == 2
    });
    service.stop();
}

#[test]
fn no_file_is_refused_for_want_of_room() {
    let dir = tempfile::tempdir().unwrap();
    let queue = Arc::new(Queue::default());
    let analysis = Arc::new(Analysis::default());
    let (release, hang) = mpsc::channel::<()>();
    *analysis.next.lock().unwrap() = Behaviour::Hang(hang);
    let tools = Arc::clone(&analysis);
    let log = Arc::new(Log::open(dir.path()).unwrap());
    let worker = Worker::start(
        move || FakeTools(Arc::clone(&tools)),
        LIMITS.retry,
        Arc::clone(&queue),
        log,
    )
    .unwrap();
    for number in 0..40 {
        worker.analyze(WinPath::new(format!(r"C:\Demo\{number}.exe")));
    }
    assert!(
        queue.pop(Instant::now()).is_none(),
        "answered without looking"
    );
    release.send(()).unwrap();
    for _ in 0..40 {
        assert!(matches!(
            queue.pop(Instant::now() + SOON),
            Some(Message::Analyzed(_))
        ));
    }
}

#[test]
fn an_analyzer_program_that_cannot_work_stops_only_the_yara_rules() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    let failed = |service: &Running| service.status().failed_parts;
    let want = |service: &Running, wanted| {
        let answer = service.ask(Request::ChangeSetting(Setting::YaraRules(wanted)));
        assert_eq!(answer, Response::Done);
    };
    service.analysis.rules.store(true, Ordering::SeqCst);
    want(&service, false);
    want(&service, true);
    wait_for("the rules", || failed(&service).is_empty());

    service.analysis.broken.store(true, Ordering::SeqCst);
    suspect(&service, 1);
    wait_for("the failed part", || failed(&service) == [Part::YaraRules]);
    // The hash list and Defender still look at files.
    suspect(&service, 2);
    wait_for("the second file", || {
        service.analysis.defender.load(Ordering::SeqCst) == 2
    });
    // The files of the rules are there, but that does not make the program work.
    want(&service, true);
    suspect(&service, 3);
    wait_for("the third file", || {
        service.analysis.defender.load(Ordering::SeqCst) == 3
    });
    assert_eq!(failed(&service), [Part::YaraRules]);

    service.analysis.repaired.store(true, Ordering::SeqCst);
    wait_for("recovery", || failed(&service).is_empty());
    service.stop();
}

#[test]
fn files_met_while_the_analyzer_rests_are_compared_afterwards() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    let failed = |service: &Running| service.status().failed_parts;
    service.analysis.rules.store(true, Ordering::SeqCst);
    for wanted in [false, true] {
        let change = Request::ChangeSetting(Setting::YaraRules(wanted));
        assert_eq!(service.ask(change), Response::Done);
    }
    *service.analysis.analyzed.lock().unwrap() = Some(Sha256([1; 32]));
    service.analysis.paused.store(true, Ordering::SeqCst);
    suspect(&service, 1);
    wait_for("the file", || {
        service.analysis.defender.load(Ordering::SeqCst) == 1
    });
    wait_for("the failed part", || failed(&service) == [Part::YaraRules]);
    assert_eq!(service.analysis.compared.load(Ordering::SeqCst), 0);

    service.analysis.paused.store(false, Ordering::SeqCst);
    wait_for("the comparison", || {
        service.analysis.compared.load(Ordering::SeqCst) == 1
    });
    wait_for("recovery", || failed(&service).is_empty());
    service.stop();
}

/// A service whose collector starts only when told to, or never.
fn start_slowly(dir: &Path) -> (Running, Sender<()>) {
    let (go, wait) = mpsc::channel();
    (
        start_after(dir, FakeSystem::default(), Some(wait), None),
        go,
    )
}

#[test]
fn nothing_is_protected_before_the_collector_has_started_nor_after_its_thread_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let (mut service, go) = start_slowly(dir.path());
    assert!(!service.status().protecting);
    go.send(()).unwrap();
    wait_for("protection", || service.status().protecting);
    service.collected.panic.store(true, Ordering::SeqCst);
    wait_for("the end of protection", || !service.status().protecting);
    service.queue.stop();
    let ended = service.service.take().unwrap();
    wait_for("end of the service", || ended.is_finished());
}

#[test]
fn events_left_in_the_channel_of_the_collector_are_counted() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(Log::open(dir.path()).unwrap());
    let queue = Arc::new(Queue::default());
    queue.close();
    let collected = Arc::new(Collected::default());
    let source = Arc::clone(&collected);
    let thread = follow(
        move |events| {
            for _ in 0..10 {
                let process = ProcessKey {
                    pid: 1,
                    started: now(),
                };
                let kind = EventKind::ProcessEnded { process };
                events.send(Event { at: now(), kind }).unwrap();
            }
            *source.events.lock().unwrap() = Some(events);
            Ok(FakeSource(source))
        },
        queue,
        log,
    )
    .unwrap();
    wait_for("the end of the collector", || thread.is_finished());
    assert!(log_of(dir.path()).contains("10 events of the collector not examined"));
}

#[test]
fn a_pipe_name_that_is_taken_is_tried_again_and_stops_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(Log::open(dir.path()).unwrap());
    let queue = Arc::new(Queue::default());
    let name = format!(r"\\.\pipe\tripwarden-test-{}-taken", std::process::id());
    let other = Server::start(
        &name,
        Requests {
            queue: Arc::new(Queue::default()),
            wait: SOON,
        },
        PipeLimits::default(),
    )
    .unwrap();
    let pipe = pipe::keep_open(name, Arc::clone(&queue), Arc::clone(&log)).unwrap();
    wait_for("the failure", || log_of(dir.path()).contains("tried again"));
    let mut other = other;
    other.stop();
    drop(other);
    wait_for("the pipe", || {
        log_of(dir.path()).contains("the pipe is open")
    });
    let closing = thread::spawn(move || pipe.close());
    wait_for("the end", || closing.is_finished());
}

#[test]
fn the_core_is_told_as_running_only_when_it_is_there() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    assert!(service.queue.is_ready());
    service.stop();

    // A core that cannot open, as with a Windows folder that is none, is never running.
    let queue = Arc::new(Queue::default());
    let parts = Parts {
        source: |_, _| Ok(FakeSource(Arc::default())),
        tools: || FakeTools(Arc::default()),
        actor: FakeSystem::default(),
        updates: None,
    };
    let config = CoreConfig {
        dir: dir.path().to_owned(),
        folders: SystemFolders {
            windows: String::new(),
            ..SystemFolders::default()
        },
        separators: Vec::new(),
    };
    let log = Arc::new(Log::open(dir.path()).unwrap());
    serve(config, parts, Arc::clone(&queue), log, LIMITS).unwrap_err();
    assert!(!queue.is_ready());
}
