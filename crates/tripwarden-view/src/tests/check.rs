use tripwarden_core::Level;
use tripwarden_protocol::{CheckOutcome, ErrorCode, Part, Request};

use super::service::Service;
use super::*;

fn state(bench: &Bench) -> CheckState {
    bench.model.status().check.state
}

fn text(bench: &Bench) -> String {
    bench.model.status().check.text
}

fn press(bench: &mut Bench) {
    let button = bench.model.status().check.button.unwrap();
    bench.user(button.press.unwrap());
}

fn last(bench: &Bench) -> Request {
    bench.sent.last().unwrap().1.clone()
}

#[test]
fn a_check_goes_from_the_button_to_its_end() {
    let mut bench = Bench::window(Service::new());
    assert_eq!(state(&bench), CheckState::Ready);
    bench.held = true;
    press(&mut bench);
    assert_eq!(state(&bench), CheckState::Starting);
    // A second press asks for nothing.
    bench.user(UserAct::CheckNow);
    assert_eq!(bench.count(|one| *one == Request::StartCheck), 1);
    bench.answer_held();
    bench.input(Input::News(News::Status(bench.service.status())));
    assert_eq!(state(&bench), CheckState::Running { done: 0, total: 0 });
    let (done, total) = (30, 900);
    bench.input(Input::News(News::CheckProgress { done, total }));
    assert_eq!(text(&bench), "Checking: 30 of 900");

    press(&mut bench);
    assert_eq!(last(&bench), Request::StopCheckNumber { number: 1 });
    let check = bench.model.status().check;
    assert_eq!(check.button.unwrap().press, Err("Stopping…".into()));
    let news = bench.service.end_check(CheckOutcome::Complete);
    bench.news(news);
    let status = bench.model.status();
    assert_eq!(status.check.state, CheckState::Ready);
    let line = "The last check went through to the end. When: today, 19:00.";
    assert_eq!(status.lines, [line]);
}

#[test]
fn a_check_that_ended_before_its_start_was_told_is_not_running() {
    let mut bench = Bench::window(Service::new());
    bench.held = true;
    press(&mut bench);
    let news = bench.service.end_check(CheckOutcome::Incomplete);
    bench.news(news);
    bench.answer_held();
    assert_eq!(state(&bench), CheckState::Ready);
}

#[test]
fn a_check_found_under_way_can_be_stopped_unless_it_is_of_another() {
    for ours in [true, false] {
        let mut service = Service::new();
        service.begin_check(ours);
        let mut bench = Bench::window(service);
        assert_eq!(state(&bench), CheckState::Running { done: 0, total: 0 });
        assert_eq!(bench.count(|one| *one == Request::StartCheck), 0);
        press(&mut bench);
        assert_eq!(last(&bench), Request::StopCheck);
        let check = bench.model.status().check;
        if ours {
            assert_eq!(check.button.unwrap().text, "Stopping…");
        } else {
            assert_eq!(check.state, CheckState::Others { done: 0, total: 0 });
            assert!(check.button.is_none() && check.note.is_some());
            let sent = bench.sent.len();
            bench.user(UserAct::StopCheck);
            assert_eq!(bench.sent.len(), sent);
        }
    }
}

#[test]
fn a_check_asked_for_while_one_is_running_shows_that_one() {
    let mut bench = Bench::window(Service::new());
    // The state that says so has not come yet.
    bench.service.begin_check(false);
    press(&mut bench);
    assert_eq!(state(&bench), CheckState::Others { done: 0, total: 0 });
}

#[test]
fn the_window_counts_down_once_a_second_and_the_icon_does_not() {
    let mut service = Service::new();
    service.too_soon = Some(90);
    let mut bench = Bench::window(service);
    press(&mut bench);
    assert_eq!(state(&bench), CheckState::Wait { seconds: 90 });
    assert_eq!(text(&bench), "Again in 1:30");
    let redraws = bench.redraws;
    bench.wait(10 * SECOND);
    assert_eq!(state(&bench), CheckState::Wait { seconds: 80 });
    assert_eq!(bench.redraws, redraws + 10);
    // News in between do not draw it more often.
    for _ in 0..50 {
        bench.input(Input::News(News::Status(bench.service.status())));
    }
    assert_eq!(bench.redraws, redraws + 10);
    let sent = bench.sent.len();
    bench.user(UserAct::CheckNow);
    assert_eq!(bench.sent.len(), sent, "it is still too soon");
    bench.wait(81 * SECOND);
    assert_eq!(state(&bench), CheckState::Ready);

    let mut service = Service::new();
    service.too_soon = Some(90);
    let mut icon = Bench::ready(Kind::Tray, service);
    press(&mut icon);
    let (redraws, woken) = (icon.redraws, icon.woken);
    icon.wait(89 * SECOND);
    assert_eq!((icon.redraws, icon.woken), (redraws, woken));
    assert_eq!(text(&icon), "Again in a few minutes");
    icon.wait(2 * SECOND);
    assert_eq!(state(&icon), CheckState::Ready);
}

#[test]
fn a_wait_without_end_is_not_believed() {
    let mut service = Service::new();
    service.too_soon = Some(u32::MAX);
    let mut bench = Bench::window(service);
    press(&mut bench);
    assert_eq!(state(&bench), CheckState::Wait { seconds: 3_600 });
    // The clock goes back: the wait starts again and lasts no longer.
    bench.now -= 7 * 86_400 * SECOND;
    bench.wake();
    assert_eq!(state(&bench), CheckState::Wait { seconds: 3_600 });
}

#[test]
fn a_check_that_does_not_begin_says_so() {
    let mut bench = Bench::window(Service::new());
    let is_start: fn(&Request) -> bool = |one| *one == Request::StartCheck;
    let error = Response::Error(ErrorCode::Internal);
    bench.service.instead.push((is_start, error));
    press(&mut bench);
    let check = bench.model.status().check;
    assert_eq!(check.state, CheckState::Ready);
    assert!(check.note.unwrap().contains("could not begin"));
    bench.service.instead.clear();
    press(&mut bench);
    assert_eq!(bench.model.status().check.note, None);
}

#[test]
fn no_check_can_be_asked_for_without_protection_or_connection() {
    let mut service = Service::new();
    service.protecting = false;
    service.failed_parts = vec![Part::Collector];
    let mut bench = Bench::window(service);
    for _ in 0..2 {
        let status = bench.model.status();
        assert_eq!(status.tone, Tone::Off);
        assert_eq!(status.check.state, CheckState::Unavailable);
        assert!(status.check.button.unwrap().press.is_err());
        let sent = bench.sent.len();
        bench.user(UserAct::CheckNow);
        assert_eq!(bench.sent.len(), sent);
        bench.drop(Lost::Stopped);
    }
}

#[test]
fn the_tone_is_that_of_the_worst_thing_and_the_rest_is_told_below() {
    let told = |change: fn(&mut Service)| {
        let mut service = Service::new();
        change(&mut service);
        let bench = Bench::window(service);
        let status = bench.model.status();
        (status.tone, status.title, status.lines)
    };
    let (tone, title, lines) = told(|_| ());
    assert_eq!(
        (tone, &*title, lines.len()),
        (Tone::Good, "Tripwarden is watching", 0)
    );
    let (tone, _, lines) = told(|service| service.settings.observe_only = true);
    assert_eq!((tone, lines.len()), (Tone::Good, 1));
    let (tone, title, lines) = told(|service| service.lost_events = 2);
    assert_eq!(
        (tone, &*title),
        (Tone::Attention, "Tripwarden missed something")
    );
    assert!(lines[0].starts_with("2 events came too fast"));
    let (tone, _, lines) = told(|service| service.failed_parts = vec![Part::YaraRules; 300]);
    assert_eq!((tone, lines.len()), (Tone::Attention, 1));
    let (tone, title, lines) = told(|service| {
        service.add(Level::Review, START);
        service.add(Level::High, START);
        service.lost_events = 1;
        service.settings.observe_only = true;
    });
    assert_eq!((tone, &*title), (Tone::Bad, "1 high risk to look at"));
    assert_eq!(lines[0], "1 finding worth checking");
    assert_eq!(lines.len(), 3);
}

#[test]
fn the_last_check_is_told_also_when_it_ended_before() {
    let mut service = Service::new();
    service.begin_check(true);
    service.end_check(CheckOutcome::Complete);
    let mut result = service.last_check.unwrap();
    result.items_not_read = 3;
    result.analyses_waiting = 1;
    service.last_check = Some(result);
    let bench = Bench::window(service);
    let line = "The last check went through to the end. 3 items were not read. \
                At least 1 file was still to be examined: something may still turn up.";
    assert_eq!(bench.model.status().lines, [line]);
}
