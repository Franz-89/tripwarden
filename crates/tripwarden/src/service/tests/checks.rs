//! Full checks: how the service follows one, and what the real core makes of all being told
//! again.

use tripwarden_core::Timestamp;
use tripwarden_protocol::{CheckOutcome, UserId, Who};
use tripwarden_service::{CheckProgress, Core, Output};
use tripwarden_win::{CheckCounts, CheckEnd, CheckReport};

use super::*;

fn report(done: u32, total: u32, end: Option<CheckEnd>) -> CheckReport {
    CheckReport {
        counts: CheckCounts {
            done,
            total,
            ..CheckCounts::default()
        },
        end,
    }
}

impl Running {
    fn tells(&self, done: u32, total: u32, end: Option<CheckEnd>) {
        *self.collected.report.lock().unwrap() = Some(report(done, total, end));
    }

    fn checks_started(&self) -> usize {
        self.collected.checks_started.load(Ordering::SeqCst)
    }

    fn start_check(&self) {
        let response = self.ask(Request::StartCheck);
        assert!(
            matches!(response, Response::CheckStarted { .. }),
            "{response:?}"
        );
    }

    fn wait_for_end(&self) {
        wait_for("the end of the check", || !self.status().check_running);
    }
}

fn progress(news: &Mutex<Vec<News>>) -> Vec<(u32, u32)> {
    let news = news.lock().unwrap();
    news.iter()
        .filter_map(|news| match *news {
            News::CheckProgress { done, total } => Some((done, total)),
            _ => None,
        })
        .collect()
}

#[test]
fn a_check_is_followed_to_its_end() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    let news = Arc::new(Mutex::new(Vec::new()));
    let listener = Box::new(Listener(Arc::clone(&news)));
    assert!(service.queue.push(Message::Subscribe(listener), SOON));
    service.start_check();
    wait_for("the check", || service.checks_started() == 1);
    assert!(service.status().check_running);
    service.tells(2, 10, None);
    wait_for("progress", || progress(&news) == [(2, 10)]);
    service.tells(9, 10, Some(CheckEnd::Complete));
    service.wait_for_end();
    assert_eq!(progress(&news), [(2, 10), (9, 10)]);
    assert!(log_of(dir.path()).contains("check complete: 9 of 10 items examined"));
    service.stop();
}

#[test]
fn a_second_start_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    service.start_check();
    wait_for("the check", || service.checks_started() == 1);
    let second = service.ask(Request::StartCheck);
    assert!(
        matches!(second, Response::CheckRunning { .. }),
        "{second:?}"
    );
    thread::sleep(Duration::from_millis(200));
    assert_eq!(service.checks_started(), 1);
    service.tells(1, 1, Some(CheckEnd::Complete));
    service.wait_for_end();
    service.start_check();
    wait_for("another check", || service.checks_started() == 2);
    service.stop();
}

#[test]
fn a_check_can_be_stopped() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    service.start_check();
    wait_for("the check", || service.checks_started() == 1);
    let asked = Instant::now();
    assert_eq!(service.ask(Request::StopCheck), Response::Done);
    service.wait_for_end();
    assert!(asked.elapsed() < Duration::from_secs(1));
    assert!(log_of(dir.path()).contains("check stopped"));
    service.stop();
}

#[test]
fn the_end_of_the_service_ends_the_check() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    service.start_check();
    wait_for("the check", || service.checks_started() == 1);
    assert!(service.stop() < Duration::from_secs(2));
    assert!(service.collected.stopped.load(Ordering::SeqCst));
    assert!(log_of(dir.path()).contains("check stopped"));
}

#[test]
fn a_check_without_a_collector_ends_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    service.collected.panic.store(true, Ordering::SeqCst);
    wait_for("the end of protection", || !service.status().protecting);
    service.start_check();
    service.wait_for_end();
    assert_eq!(service.checks_started(), 0);
    service.queue.stop();
    let ended = service.service.take().unwrap();
    wait_for("end of the service", || ended.is_finished());
}

#[test]
fn only_a_complete_check_makes_up_for_lost_events() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    service.send(EventKind::EventsLost { count: 5 });
    wait_for("the loss", || service.status().lost_events == 5);
    // A source that could not be read.
    service.start_check();
    wait_for("the check", || service.checks_started() == 1);
    service.tells(3, 4, Some(CheckEnd::Stopped));
    service.wait_for_end();
    assert_eq!(service.status().lost_events, 5);
    service.start_check();
    wait_for("the check", || service.checks_started() == 2);
    service.tells(4, 4, Some(CheckEnd::Complete));
    service.wait_for_end();
    assert_eq!(service.status().lost_events, 0);
    service.stop();
}

const MINUTE: i64 = 60_000;
const HOUR: i64 = 60 * MINUTE;

/// What a check says about a PC with something of each kind, at `at`.
fn everything(at: Timestamp) -> Vec<Event> {
    let process = ProcessKey {
        pid: 4_000,
        started: Timestamp(1_800_000_000_000),
    };
    let program = WinPath::new(r"C:\Users\user\AppData\Local\Temp\demo.exe");
    let entry = AutostartEntry {
        kind: AutostartKind::RunKey,
        location: r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run".into(),
        name: "demo".into(),
        command: "powershell -w hidden -c calc".into(),
        target: Some(program.clone()),
    };
    let facts = FileFacts {
        real_path: None,
        path: program.clone(),
        sha256: Some(Sha256([7; 32])),
        signature: Some(Signature::Unsigned),
        from_internet: Some(true),
        hidden: Some(false),
        unexamined: None,
    };
    let kinds = [
        EventKind::Autostart {
            change: Change::Present,
            entry,
            suspects: Vec::new(),
        },
        EventKind::DefenderState {
            enabled: false,
            replaced_by_other: Some(false),
            suspects: Vec::new(),
        },
        exclusion(Change::Present),
        EventKind::ProcessStarted {
            process,
            parent: None,
            image: Some(program),
            command_line: None,
        },
        EventKind::FileFacts { facts },
    ];
    kinds.map(|kind| Event { at, kind }).into()
}

#[test]
fn what_a_check_tells_again_is_neither_found_nor_notified_twice() {
    let dir = tempfile::tempdir().unwrap();
    let config = CoreConfig {
        dir: dir.path().to_owned(),
        folders: SystemFolders::default(),
        separators: Vec::new(),
    };
    let start = 1_800_000_000_000;
    let (mut core, _) = Core::open(config, Timestamp(start)).unwrap();
    let mut outputs = Vec::new();
    for event in everything(Timestamp(start)) {
        outputs.extend(core.observe(&event, Timestamp(start)));
    }
    core.inventory_read();
    outputs.extend(core.tick(Timestamp(start + MINUTE)));
    let notified = |outputs: &[Output]| {
        outputs
            .iter()
            .filter(|output| matches!(output, Output::Notify { .. }))
            .count()
    };
    assert!(notified(&outputs) > 0, "something is worth a notification");
    let open = |outputs: &[Output]| {
        let mut high = 0;
        for output in outputs {
            if let Output::News(News::Status(status)) = output {
                high = status.open_review + status.open_high;
            }
        }
        high
    };
    let before = open(&outputs);
    assert!(before > 0);
    let inventory = core.inventory().unwrap();

    // Soon after, and after the findings have stopped taking clues.
    for later in [HOUR, 25 * HOUR] {
        let now = Timestamp(start + later);
        let mut again = core.tick(now);
        again.extend(core.check(CheckProgress::Running { done: 0, total: 0 }));
        for event in everything(now) {
            again.extend(core.observe(&event, now));
        }
        again.extend(core.check(CheckProgress::Complete));
        again.extend(core.tick(Timestamp(now.0 + MINUTE)));
        assert_eq!(notified(&again), 0, "after {later} ms: {again:?}");
        for output in &again {
            if let Output::News(News::Status(status)) = output {
                assert_eq!(status.open_review + status.open_high, before, "{later}");
            }
        }
        assert_eq!(core.inventory().unwrap(), inventory, "nothing looks added");
    }
}

#[test]
fn a_stop_that_comes_after_the_end_of_a_check_tells_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    service.start_check();
    wait_for("the check", || service.checks_started() == 1);
    service.tells(1, 1, Some(CheckEnd::Complete));
    service.wait_for_end();
    // The core asked for the stop before it had the report of the end.
    service.queue.want_check(1, false);
    thread::sleep(Duration::from_millis(300));
    assert!(!log_of(dir.path()).contains("check stopped"));
    service.stop();
}

#[test]
fn a_report_of_an_earlier_check_does_not_end_the_one_that_runs() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    service.start_check();
    wait_for("the check", || service.checks_started() == 1);
    service.tells(1, 1, Some(CheckEnd::Complete));
    service.wait_for_end();
    service.start_check();
    wait_for("another check", || service.checks_started() == 2);
    let late = report(0, 0, Some(CheckEnd::Stopped));
    assert!(service.queue.push_source(FromSource::Check(1, late)));
    thread::sleep(Duration::from_millis(300));
    assert!(service.status().check_running);
    service.stop();
}

/// How the last check of `service` ended.
fn last_outcome(service: &Running) -> Option<CheckOutcome> {
    match service.ask(Request::LastCheck) {
        Response::LastCheck { check, .. } => check.map(|check| check.outcome),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_check_that_the_source_cannot_finish_is_incomplete() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    service.start_check();
    wait_for("the check", || service.checks_started() == 1);
    service.tells(3, 4, Some(CheckEnd::Stopped));
    service.wait_for_end();
    assert_eq!(last_outcome(&service), Some(CheckOutcome::Incomplete));
    service.stop();
}

#[test]
fn the_end_of_the_service_is_told_as_the_end_of_its_check() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    let news = Arc::new(Mutex::new(Vec::new()));
    let listener = Box::new(Listener(Arc::clone(&news)));
    assert!(service.queue.push(Message::Subscribe(listener), SOON));
    service.start_check();
    wait_for("the check", || service.checks_started() == 1);
    service.stop();
    let cut_off = |news: &News| matches!(news, News::CheckEnded(check) if check.outcome == CheckOutcome::ServiceStopping);
    assert!(news.lock().unwrap().iter().any(cut_off), "{news:?}");
}

#[test]
fn the_user_that_the_pipe_tells_reaches_the_core() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    let requests = Requests {
        queue: Arc::clone(&service.queue),
        wait: SOON,
    };
    let user = |id: &str| Who {
        caller: Caller::User,
        user: Some(UserId::new(id)),
    };
    let ask = |request, who| requests.handle_for(&request, who);
    let first = ask(Request::StartCheck, user("S-1-5-21-1-1001"));
    assert!(matches!(first, Response::CheckStarted { .. }), "{first:?}");
    assert_eq!(
        ask(Request::StopCheck, user("S-1-5-21-1-1002")),
        Response::Error(ErrorCode::OthersCheck)
    );
    assert_eq!(
        ask(Request::StopCheck, user("S-1-5-21-1-1001")),
        Response::Done
    );
    service.stop();
}
