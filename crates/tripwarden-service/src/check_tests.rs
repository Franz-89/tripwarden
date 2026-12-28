//! Full checks: who may stop them, how often they can be asked for and what is told at the end.

use tripwarden_core::{Level, Sha256, Weight};
use tripwarden_protocol::{
    Caller, CheckOutcome, CheckResult, ErrorCode, News, Request, Response, Starter, StoppedBy,
    UserId, Who,
};

use crate::room_tests::{accept, finding};
use crate::tests::{DAY, at, open};
use crate::{CheckProgress, Core, Output, Reply};

/// Seconds that a user waits between two checks.
const WAIT: i64 = 300;

fn user(number: u32) -> Who {
    Who {
        caller: Caller::User,
        user: Some(UserId::new(format!("S-1-5-21-1-{number}"))),
    }
}

fn administrator(number: u32) -> Who {
    Who {
        caller: Caller::Administrator,
        ..user(number)
    }
}

fn unknown() -> Who {
    Caller::User.into()
}

fn ask(core: &mut Core, seconds: i64, who: &Who, request: Request) -> (Response, Vec<Output>) {
    let (Reply::Now(response), outputs) = core.handle(&request, who.clone(), at(seconds)) else {
        panic!("{request:?} has to wait");
    };
    (response, outputs)
}

fn start(core: &mut Core, seconds: i64, who: &Who) -> Response {
    ask(core, seconds, who, Request::StartCheck).0
}

fn stop(core: &mut Core, seconds: i64, who: &Who) -> (Response, Vec<Output>) {
    ask(core, seconds, who, Request::StopCheck)
}

fn started(core: &mut Core, seconds: i64, who: &Who) -> u64 {
    match start(core, seconds, who) {
        Response::CheckStarted { number } => number,
        other => panic!("{other:?}"),
    }
}

fn ended(outputs: &[Output]) -> Vec<CheckResult> {
    outputs
        .iter()
        .filter_map(|output| match output {
            Output::News(News::CheckEnded(result)) => Some(*result),
            _ => None,
        })
        .collect()
}

fn end(core: &mut Core, progress: CheckProgress) -> CheckResult {
    let results = ended(&core.check(progress));
    let [result] = results[..] else {
        panic!("{results:?}");
    };
    result
}

fn last(core: &mut Core, who: &Who) -> (Option<CheckResult>, bool) {
    match ask(core, 0, who, Request::LastCheck).0 {
        Response::LastCheck { check, yours } => (check, yours),
        other => panic!("{other:?}"),
    }
}

const REFUSED: Response = Response::Error(ErrorCode::OthersCheck);

#[test]
fn while_one_check_runs_another_request_says_which_and_whose() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let number = started(&mut core, 1, &user(1));
    let running = |by, yours| Response::CheckRunning { number, by, yours };
    assert_eq!(start(&mut core, 2, &user(1)), running(Starter::User, true));
    assert_eq!(start(&mut core, 2, &user(2)), running(Starter::User, false));
    assert_eq!(
        start(&mut core, 2, &unknown()),
        running(Starter::User, false)
    );
    end(&mut core, CheckProgress::Complete);
    let next = started(&mut core, 3, &administrator(2));
    assert!(next > number);
    let by = Starter::Administrator;
    let yours = false;
    let expected = Response::CheckRunning {
        number: next,
        by,
        yours,
    };
    assert_eq!(start(&mut core, 4, &user(1)), expected);
}

#[test]
fn only_who_asked_or_an_administrator_stops_a_check() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    // Nothing to stop is not a refusal.
    assert_eq!(stop(&mut core, 1, &user(2)), (Response::Done, Vec::new()));
    started(&mut core, 1, &user(1));
    for who in [user(2), unknown()] {
        assert_eq!(stop(&mut core, 2, &who), (REFUSED, Vec::new()), "{who:?}");
    }
    assert!(core.status().check_running);
    let asked = (Response::Done, vec![Output::StopCheck]);
    assert_eq!(stop(&mut core, 3, &user(1)), asked);
    end(&mut core, CheckProgress::Stopped);
    started(&mut core, 4, &user(2));
    assert_eq!(stop(&mut core, 5, &administrator(9)), asked);
}

#[test]
fn a_caller_without_identifier_is_nobody_elses_equal() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    started(&mut core, 1, &unknown());
    assert_eq!(stop(&mut core, 2, &unknown()).0, REFUSED);
    assert_eq!(
        stop(&mut core, 2, &Caller::Administrator.into()).0,
        Response::Done
    );
}

#[test]
fn a_check_that_the_service_began_is_stopped_by_an_administrator_only() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    core.check(CheckProgress::Running { done: 0, total: 0 });
    for who in [user(1), unknown()] {
        assert_eq!(stop(&mut core, 1, &who).0, REFUSED);
    }
    let by = Starter::Service;
    let yours = false;
    let expected = Response::CheckRunning {
        number: 1,
        by,
        yours,
    };
    assert_eq!(start(&mut core, 1, &user(1)), expected);
    assert_eq!(stop(&mut core, 2, &administrator(1)).0, Response::Done);
}

#[test]
fn a_check_asked_for_with_elevation_is_not_stopped_without() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    started(&mut core, 0, &administrator(1));
    let refused = Response::Error(ErrorCode::OthersCheck);
    assert_eq!(stop(&mut core, 1, &user(1)).0, refused);
    assert_eq!(stop(&mut core, 2, &administrator(1)).0, Response::Done);
    let result = end(&mut core, CheckProgress::Stopped);
    assert_eq!(result.outcome, CheckOutcome::Stopped(StoppedBy::Author));
}

#[test]
fn a_user_waits_before_the_next_check_also_after_stopping_one() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    started(&mut core, 0, &user(1));
    stop(&mut core, 1, &user(1));
    end(&mut core, CheckProgress::Stopped);
    let too_soon = |seconds| Response::CheckTooSoon { seconds };
    let (response, outputs) = ask(&mut core, 2, &user(1), Request::StartCheck);
    assert_eq!((response, outputs), (too_soon(298), Vec::new()));
    assert!(!core.status().check_running);
    // Part of a second is waited as a whole one.
    let now = tripwarden_core::Timestamp(at(WAIT).0 - 1);
    let (reply, _) = core.handle(&Request::StartCheck, user(1), now);
    assert!(matches!(reply, Reply::Now(response) if response == too_soon(1)));
    started(&mut core, 3, &user(2));
    end(&mut core, CheckProgress::Complete);
    started(&mut core, WAIT, &user(1));
}

#[test]
fn an_administrator_does_not_wait_and_makes_no_user_wait() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    for seconds in 0..3 {
        started(&mut core, seconds, &administrator(1));
        end(&mut core, CheckProgress::Complete);
    }
    started(&mut core, 3, &user(1));
}

#[test]
fn callers_without_identifier_wait_together() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    started(&mut core, 0, &unknown());
    end(&mut core, CheckProgress::Complete);
    let expected = Response::CheckTooSoon { seconds: 299 };
    assert_eq!(start(&mut core, 1, &unknown()), expected);
}

#[test]
fn a_clock_that_jumps_locks_nobody_out_for_longer_than_the_wait() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let day = DAY / 1_000;
    for seconds in [0, -day, day] {
        started(&mut core, seconds, &user(1));
        end(&mut core, CheckProgress::Complete);
    }
}

#[test]
fn many_users_do_not_make_the_service_forget_one_of_them() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let mut refused = None;
    for number in 0..1_000 {
        match start(&mut core, i64::from(number.min(100)), &user(number)) {
            Response::CheckStarted { .. } => {
                end(&mut core, CheckProgress::Complete);
            }
            other => {
                refused = Some((number, other));
                break;
            }
        }
    }
    // Room for 64: the next one waits until the oldest of them is let go.
    let seconds = 300 - 64;
    assert_eq!(refused, Some((64, Response::CheckTooSoon { seconds })));
    let expected = Response::CheckTooSoon { seconds: 200 };
    assert_eq!(start(&mut core, 100, &user(0)), expected);
    started(&mut core, WAIT, &user(64));
}

#[test]
fn the_end_tells_the_number_the_outcome_and_what_was_read() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let number = started(&mut core, 1, &user(1));
    assert!(ended(&core.check(CheckProgress::Running { done: 7, total: 9 })).is_empty());
    let expected = CheckResult {
        number,
        by: Starter::User,
        outcome: CheckOutcome::Complete,
        items_read: 7,
        items_not_read: 2,
        analyses_waiting: 0,
    };
    assert_eq!(end(&mut core, CheckProgress::Complete), expected);
    assert_eq!(core.check(CheckProgress::Complete), []);
    assert_eq!(core.check(CheckProgress::Stopped), []);
}

#[test]
fn the_end_says_who_stopped_it_or_that_nobody_did() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let by_author = CheckOutcome::Stopped(StoppedBy::Author);
    let by_administrator = CheckOutcome::Stopped(StoppedBy::Administrator);
    for (seconds, stoppers, outcome) in [
        (0, vec![user(1)], by_author),
        (1_000, vec![administrator(2)], by_administrator),
        (2_000, vec![administrator(1)], by_author),
        // The first who asked is the one who stopped it.
        (3_000, vec![user(1), administrator(2)], by_author),
        (4_000, vec![], CheckOutcome::Incomplete),
    ] {
        started(&mut core, seconds, &user(1));
        for who in &stoppers {
            stop(&mut core, seconds, who);
        }
        let result = end(&mut core, CheckProgress::Stopped);
        assert_eq!(result.outcome, outcome, "{stoppers:?}");
    }
    // It may end before the request to stop is heard.
    started(&mut core, 5_000, &user(1));
    stop(&mut core, 5_000, &user(1));
    let result = end(&mut core, CheckProgress::Complete);
    assert_eq!(result.outcome, CheckOutcome::Complete);
}

#[test]
fn a_check_cut_off_by_the_end_of_the_service_is_told_as_such() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    core.lost(5);
    started(&mut core, 0, &user(1));
    let result = end(&mut core, CheckProgress::ServiceStopping);
    assert_eq!(result.outcome, CheckOutcome::ServiceStopping);
    // What was lost is not made up for.
    assert_eq!(core.status().lost_events, 5);
}

#[test]
fn the_end_counts_the_files_that_still_wait_to_be_analyzed() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    started(&mut core, 0, &user(1));
    for id in 1..=3 {
        let mut one = finding(id, Level::Review);
        one.clues[0].weight = Weight::Medium;
        // Three contents: copies of one are analyzed once.
        one.files[0].sha256 = Some(Sha256([u8::try_from(id).unwrap(); 32]));
        accept(&mut core, one, 1);
    }
    let result = end(&mut core, CheckProgress::Complete);
    assert_eq!(result.analyses_waiting, 3);
}

#[test]
fn who_comes_later_can_ask_how_the_last_check_ended() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    assert_eq!(last(&mut core, &user(1)), (None, false));
    started(&mut core, 1, &user(1));
    let result = end(&mut core, CheckProgress::Complete);
    assert_eq!(last(&mut core, &user(1)), (Some(result), true));
    assert_eq!(last(&mut core, &user(2)), (Some(result), false));
    assert_eq!(last(&mut core, &unknown()), (Some(result), false));
    // The one under way has not ended.
    started(&mut core, 2, &user(2));
    assert_eq!(last(&mut core, &user(1)), (Some(result), true));
    core.close(at(3));
    // Kept in memory only.
    let mut core = open(dir.path(), at(4));
    assert_eq!(last(&mut core, &user(1)), (None, false));
}

#[test]
fn a_check_is_stopped_by_its_number_only_while_it_is_under_way() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let first = started(&mut core, 1, &user(1));
    end(&mut core, CheckProgress::Complete);
    let second = started(&mut core, 2, &administrator(2));
    let stop =
        |core: &mut Core, who: &Who, number| ask(core, 3, who, Request::StopCheckNumber { number });
    let gone = Response::Error(ErrorCode::NotFound);
    for number in [first, second + 1, 0, u64::MAX] {
        for who in [user(1), administrator(1)] {
            let (response, outputs) = stop(&mut core, &who, number);
            assert_eq!((response, outputs), (gone.clone(), Vec::new()), "{number}");
        }
    }
    // The number gives no right that the caller does not have.
    assert_eq!(stop(&mut core, &user(1), second).0, REFUSED);
    let (response, outputs) = stop(&mut core, &administrator(2), second);
    assert_eq!(response, Response::Done);
    assert!(outputs.contains(&Output::StopCheck));
    let result = end(&mut core, CheckProgress::Stopped);
    assert_eq!(result.outcome, CheckOutcome::Stopped(StoppedBy::Author));
    assert_eq!(stop(&mut core, &administrator(2), second).0, gone);
}

/// Seconds that a check may take.
const LONGEST: i64 = 30 * 60;

/// The service ticks every `step` seconds from `from` to `until`, `until` included.
fn ticks(core: &mut Core, from: i64, until: i64, step: i64) -> Vec<Output> {
    let mut outputs = Vec::new();
    let mut seconds = from;
    while seconds <= until {
        outputs.extend(core.tick(at(seconds)));
        seconds += step;
    }
    outputs
}

#[test]
fn a_check_that_does_not_end_is_given_up() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let number = started(&mut core, 0, &user(1));
    core.check(CheckProgress::Running { done: 7, total: 9 });
    let outputs = ticks(&mut core, 0, LONGEST - 1, 1);
    assert_eq!(ended(&outputs), []);
    assert!(!outputs.contains(&Output::StopCheck));
    let outputs = core.tick(at(LONGEST));
    let result = ended(&outputs)[0];
    assert_eq!(
        (result.number, result.outcome, result.items_not_read),
        (number, CheckOutcome::Incomplete, 2)
    );
    assert!(outputs.contains(&Output::StopCheck));
    assert!(!core.status().check_running);

    // What still comes of it starts nothing and changes nothing.
    for late in [
        CheckProgress::Running { done: 8, total: 9 },
        CheckProgress::Complete,
    ] {
        assert_eq!(core.check(late), [], "{late:?}");
        assert!(!core.status().check_running);
    }
    assert_eq!(last(&mut core, &user(1)), (Some(result), true));
    // Its end was told: what comes now is of another check.
    core.check(CheckProgress::Running { done: 1, total: 9 });
    assert!(core.status().check_running);
}

#[test]
fn a_new_check_after_one_given_up_is_followed() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let first = started(&mut core, 0, &user(1));
    ticks(&mut core, 0, LONGEST, 1);
    // The one given up never says that it ended.
    let second = started(&mut core, LONGEST + 1, &user(1));
    assert!(second > first);
    core.check(CheckProgress::Running { done: 3, total: 3 });
    let result = end(&mut core, CheckProgress::Complete);
    assert_eq!(
        (result.number, result.outcome, result.items_read),
        (second, CheckOutcome::Complete, 3)
    );
}

#[test]
fn a_check_that_was_asked_to_stop_and_does_not_says_who_asked() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    started(&mut core, 0, &user(1));
    stop(&mut core, 1, &user(1));
    let outputs = ticks(&mut core, 1, 1 + LONGEST, 1);
    let outcome = ended(&outputs)[0].outcome;
    assert_eq!(outcome, CheckOutcome::Stopped(StoppedBy::Author));
}

#[test]
fn a_clock_that_jumps_neither_ends_a_check_nor_keeps_it_forever() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    started(&mut core, 0, &user(1));
    let mut outputs = ticks(&mut core, 0, 10, 1);
    // Ahead by a day, as after the PC has slept: that time was not spent reading.
    outputs.extend(ticks(&mut core, DAY, DAY + 10, 1));
    // Back to where it was.
    outputs.extend(ticks(&mut core, 0, 10, 1));
    assert_eq!(ended(&outputs), []);
    // Back again and again: the time between the jumps still adds up.
    for _ in 0..LONGEST / 10 {
        outputs.extend(ticks(&mut core, 0, 10, 1));
    }
    assert_eq!(ended(&outputs).len(), 1);
}
