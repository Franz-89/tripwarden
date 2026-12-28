//! Actions that are slow, that break down, or that the service stops in the middle of.

use tripwarden_protocol::{Failure as Told, FindingView, Outcome, PageLimit, Run};

use super::super::actions::{GivenUp, Progress};
use super::*;

/// No job of these tests is given up on by itself.
const PATIENT: Limits = Limits {
    action: Duration::from_secs(60),
    ..LIMITS
};

const DONE: Option<Outcome> = Some(Outcome::Done);
const REFUSED: Option<Outcome> = Some(Outcome::Failed(Told::Refused));
const TIMED_OUT: Option<Outcome> = Some(Outcome::Failed(Told::Other(WAIT_TIMEOUT as i32)));

/// A system whose first call of this name does not come back until the sender says so, or is
/// dropped.
fn held_at(call: &'static str) -> (FakeSystem, Sender<()>) {
    let (release, hang) = mpsc::channel();
    let system = FakeSystem {
        hang: Some((call, hang)),
        ..FakeSystem::default()
    };
    (system, release)
}

/// A service that may act, with this system and these waits.
fn acting(dir: &Path, system: FakeSystem, limits: Limits) -> Running {
    let running = start_limited(dir, system, None, None, limits);
    wait_for("collector", || running.status().protecting);
    let off = Request::ChangeSetting(Setting::ObserveOnly(false));
    assert_eq!(running.ask(off), Response::Done);
    running
}

fn page() -> PageLimit {
    PageLimit::new(10).unwrap()
}

/// The finding with this many actions, once there is one.
fn found(service: &Running, actions: usize) -> FindingView {
    let mut view = None;
    wait_for("finding with its actions", || {
        let request = Request::Findings {
            cursor: None,
            limit: page(),
        };
        let Response::Findings(findings) = service.ask(request) else {
            return false;
        };
        view = findings.items.iter().find_map(|summary| {
            match service.ask(Request::Finding { id: summary.id }) {
                Response::Finding(view) if view.finding.actions.len() == actions => Some(*view),
                _ => None,
            }
        });
        view.is_some()
    });
    view.unwrap()
}

/// Asks to run every action of a finding.
fn everything(view: &FindingView) -> Request {
    Request::RunActions {
        finding: view.finding.id,
        revision: view.revision,
        actions: (0..u32::try_from(view.finding.actions.len()).unwrap()).collect(),
    }
}

/// The finding of an exclusion of the whole disk: one action, a preparation and a change.
fn excluded(service: &Running) -> Request {
    service.send(exclusion(Change::Added));
    everything(&found(service, 1))
}

/// Asks on another thread, as a connection of the pipe does.
fn ask_elsewhere(service: &Running, request: Request, wait: Duration) -> JoinHandle<Response> {
    let requests = Requests {
        queue: Arc::clone(&service.queue),
        wait,
    };
    thread::spawn(move || requests.handle(&request, Caller::Administrator))
}

fn outcomes(response: Response) -> Vec<Option<Outcome>> {
    let Response::Ran(run) = response else {
        panic!("not run: {response:?}");
    };
    run.steps.iter().map(|step| step.outcome).collect()
}

fn history(service: &Running) -> Vec<Run> {
    let request = Request::History {
        cursor: None,
        limit: page(),
    };
    match service.ask(request) {
        Response::History(runs) => runs.items,
        other => panic!("{other:?}"),
    }
}

fn calls(service: &Running) -> Vec<&'static str> {
    let calls = service.calls.lock().unwrap();
    calls.iter().map(|&(_, call)| call).collect()
}

fn called(service: &Running, call: &'static str) {
    wait_for(call, || calls(service).contains(&call));
}

#[test]
fn events_and_lists_go_on_while_an_action_is_slow() {
    let dir = tempfile::tempdir().unwrap();
    let (system, release) = held_at("remove_exclusion");
    let mut service = acting(dir.path(), system, PATIENT);
    let request = excluded(&service);
    let asked = ask_elsewhere(&service, request, SOON);
    called(&service, "remove_exclusion");

    suspect(&service, 1);
    wait_for("another finding", || open_findings(&service.status()) == 2);
    let cursor = None;
    for request in [
        Request::Findings {
            cursor,
            limit: page(),
        },
        Request::History {
            cursor,
            limit: page(),
        },
        Request::QuarantineList {
            cursor,
            limit: page(),
        },
    ] {
        let response = service.ask(request);
        assert!(!matches!(response, Response::Error(_)), "{response:?}");
    }
    assert!(!asked.is_finished());
    release.send(()).unwrap();
    assert_eq!(outcomes(asked.join().unwrap()), [DONE]);
    service.stop();
}

#[test]
fn jobs_run_one_at_a_time_in_the_order_they_come() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = acting(dir.path(), FakeSystem::default(), PATIENT);
    service.analysis.threat.store(true, Ordering::SeqCst);
    suspect(&service, 1);
    let view = found(&service, 2);
    assert_eq!(outcomes(service.ask(everything(&view))), [DONE; 2]);
    // What was quarantined is measured after the run.
    called(&service, "held_size");
    // Each preparation right before its change, then what was quarantined is measured.
    let expected = [
        "prepare",
        "quarantine",
        "prepare",
        "remove_autostart",
        "held_size",
    ];
    assert_eq!(calls(&service), expected);
    let ids: Vec<_> = service.calls.lock().unwrap().iter().map(|c| c.0).collect();
    assert_eq!(ids[..4], [view.finding.id; 4]);
    service.stop();
}

#[test]
fn a_job_past_its_limit_is_lost_and_nothing_runs_beside_it() {
    let dir = tempfile::tempdir().unwrap();
    let (system, release) = held_at("prepare");
    let mut service = acting(dir.path(), system, LIMITS);
    let request = excluded(&service);
    assert_eq!(outcomes(service.ask(request.clone())), [TIMED_OUT]);
    assert_eq!(open_findings(&service.status()), 1, "never a success");

    // Refused at once, and not kept for later.
    assert_eq!(outcomes(service.ask(request.clone())), [REFUSED]);
    assert_eq!(calls(&service), ["prepare"]);

    release.send(()).unwrap();
    wait_for("the return", || {
        log_of(dir.path()).contains("the action came back")
    });
    assert!(log_of(dir.path()).contains("succeeded after it was given up on"));
    // The late result changes nothing that was recorded.
    let recorded: Vec<_> = history(&service)
        .iter()
        .map(|run| run.steps[0].outcome)
        .collect();
    assert_eq!(recorded, [REFUSED, TIMED_OUT]);
    assert_eq!(calls(&service), ["prepare"], "what was refused never runs");
    assert_eq!(outcomes(service.ask(request)), [DONE]);
    assert_eq!(calls(&service), ["prepare", "prepare", "remove_exclusion"]);
    service.stop();
}

#[test]
fn a_panic_in_a_job_loses_it_and_the_service_goes_on() {
    let dir = tempfile::tempdir().unwrap();
    let system = FakeSystem {
        panic: true,
        ..FakeSystem::default()
    };
    let mut service = acting(dir.path(), system, PATIENT);
    let request = excluded(&service);
    assert_eq!(outcomes(service.ask(request.clone())), [TIMED_OUT]);
    assert!(log_of(dir.path()).contains("an action failed unexpectedly"));
    assert_eq!(outcomes(service.ask(request)), [DONE]);
    service.stop();
}

#[test]
fn a_stop_during_a_change_answers_and_records_that_nobody_knows() {
    let dir = tempfile::tempdir().unwrap();
    let (system, _release) = held_at("remove_exclusion");
    let mut service = acting(dir.path(), system, PATIENT);
    let request = excluded(&service);
    let asked = ask_elsewhere(&service, request, SOON);
    called(&service, "remove_exclusion");

    let took = service.stop();
    assert!(took >= LIMITS.stop * 2 / 5, "it has its time: {took:?}");
    assert!(took < LIMITS.stop, "{took:?}");
    assert_eq!(outcomes(asked.join().unwrap()), [None]);

    let mut service = start(dir.path());
    let runs = history(&service);
    assert_eq!(runs[0].steps[0].outcome, None);
    assert_eq!(calls(&service), [""; 0]);
    service.stop();
}

#[test]
fn a_change_that_ends_while_stopping_is_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let (system, release) = held_at("remove_exclusion");
    let mut service = acting(dir.path(), system, PATIENT);
    let request = excluded(&service);
    let asked = ask_elsewhere(&service, request, SOON);
    called(&service, "remove_exclusion");
    service.queue.stop();
    wait_for("the stop", || log_of(dir.path()).contains("stopping"));
    release.send(()).unwrap();
    service.ended();
    assert_eq!(outcomes(asked.join().unwrap()), [DONE]);
}

#[test]
fn turning_the_actions_off_during_a_preparation_refuses_the_change() {
    let dir = tempfile::tempdir().unwrap();
    let (system, release) = held_at("prepare");
    let mut service = acting(dir.path(), system, PATIENT);
    let request = excluded(&service);
    let asked = ask_elsewhere(&service, request, SOON);
    called(&service, "prepare");
    let on = Request::ChangeSetting(Setting::ObserveOnly(true));
    assert_eq!(service.ask(on), Response::Done);
    release.send(()).unwrap();
    assert_eq!(outcomes(asked.join().unwrap()), [REFUSED]);
    assert_eq!(calls(&service), ["prepare"]);
    service.stop();
}

#[test]
fn sizes_being_read_delay_no_event() {
    let dir = tempfile::tempdir().unwrap();
    let (system, release) = held_at("held_size");
    let mut service = acting(dir.path(), system, PATIENT);
    service.analysis.threat.store(true, Ordering::SeqCst);
    suspect(&service, 1);
    let view = found(&service, 2);
    assert_eq!(outcomes(service.ask(everything(&view))), [DONE; 2]);
    called(&service, "held_size");
    service.send(exclusion(Change::Added));
    // Its finding shows that the event was taken.
    found(&service, 1);
    release.send(()).unwrap();
    service.stop();
}

#[test]
fn who_asked_for_an_action_waits_as_long_as_it_may_take() {
    let dir = tempfile::tempdir().unwrap();
    let (system, release) = held_at("remove_exclusion");
    let mut service = acting(dir.path(), system, PATIENT);
    let request = excluded(&service);
    let short = Duration::from_millis(100);
    let asked = ask_elsewhere(&service, request, short);
    called(&service, "remove_exclusion");
    thread::sleep(short * 4);
    assert!(!asked.is_finished(), "answered while the action goes on");
    release.send(()).unwrap();
    assert_eq!(outcomes(asked.join().unwrap()), [DONE]);
    service.stop();
}

#[test]
fn a_job_given_up_while_it_waits_never_runs() {
    let waiting = Progress::default();
    assert_eq!(waiting.give_up(), GivenUp::NeverRuns);
    assert!(!waiting.start());

    let running = Progress::default();
    assert!(running.start());
    assert_eq!(running.give_up(), GivenUp::Running);
    assert!(running.end(), "nobody waits for it");

    let ended = Progress::default();
    assert!(ended.start());
    assert!(!ended.end());
    assert_eq!(ended.give_up(), GivenUp::Ended);
}
