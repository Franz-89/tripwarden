use tripwarden_core::Level;
use tripwarden_protocol::{ErrorCode, Request, Response};

use super::service::Service;
use super::*;

fn gaps(times: &[i64]) -> Vec<i64> {
    times
        .windows(2)
        .map(|two| (two[1] - two[0]) / SECOND)
        .collect()
}

#[test]
fn a_service_that_is_missing_is_looked_for_less_and_less_often() {
    let mut bench = Bench::new(Kind::Window);
    bench.reachable = Err(Lost::Stopped);
    bench.input(Input::Woken);
    assert_eq!(bench.model.status().title, "Tripwarden is not running");
    assert_eq!(bench.model.status().tone, Tone::Off);
    let redraws = bench.redraws;
    bench.wait(130 * SECOND);
    assert_eq!(gaps(&bench.connects), [1, 2, 4, 8, 16, 30, 30, 30]);
    assert_eq!(bench.redraws, redraws, "nothing changed meanwhile");

    bench.reachable = Ok(());
    bench.wait(30 * SECOND);
    assert_eq!(bench.model.status().tone, Tone::Good);
}

#[test]
fn a_service_that_accepts_and_drops_is_not_asked_every_second() {
    let mut bench = Bench::new(Kind::Window);
    bench.input(Input::Woken);
    for _ in 0..7 {
        bench.wait(SECOND / 2);
        bench.drop(Lost::Dropped);
        while !bench.up {
            bench.wait(SECOND / 2);
        }
    }
    assert_eq!(gaps(&bench.connects), [1, 2, 4, 8, 16, 30, 30]);

    // One that held is looked for at once.
    bench.wait(30 * SECOND);
    bench.drop(Lost::Dropped);
    let lost_at = bench.now;
    bench.wait(5 * SECOND);
    assert_eq!(bench.connects.last(), Some(&(lost_at + SECOND)));
}

#[test]
fn a_connection_that_never_answers_is_not_a_good_one() {
    let mut bench = Bench::new(Kind::Window);
    bench.input(Input::Woken);
    bench.held = true;
    for wait in [1, 2, 4] {
        bench.drop(Lost::Dropped);
        let lost_at = bench.now;
        bench.wait(40 * SECOND);
        assert_eq!(bench.connects.last(), Some(&(lost_at + wait * SECOND)));
    }
    // Nor is one where every answer fails.
    let mut bench = Bench::new(Kind::Window);
    bench.input(Input::Woken);
    for wait in [1, 2, 4] {
        bench.held = true;
        bench.drop(Lost::Dropped);
        let lost_at = bench.now;
        for _ in 0..40 {
            bench.wait(SECOND);
            bench.no_answers();
        }
        assert_eq!(bench.connects.last(), Some(&(lost_at + wait * SECOND)));
    }
}

#[test]
fn another_version_or_a_stolen_name_is_not_tried_again_soon() {
    for (why, tone) in [
        (Lost::OtherVersion, Tone::Off),
        (Lost::NameTaken, Tone::Bad),
    ] {
        let mut bench = Bench::new(Kind::Window);
        bench.reachable = Err(why);
        bench.input(Input::Woken);
        assert_eq!(bench.model.status().tone, tone);
        bench.wait(61 * SECOND);
        assert_eq!(gaps(&bench.connects), [30, 30]);
    }
}

#[test]
fn the_news_are_asked_for_before_anything_they_could_change() {
    let mut service = Service::new();
    service.add(Level::High, START);
    let mut bench = Bench::window(service);
    let limit = tripwarden_protocol::PageLimit::new(100).unwrap();
    let first = |bench: &Bench, from: usize| -> Vec<Request> {
        let sent = bench.sent[from..].iter().take(3);
        sent.map(|(_, request)| request.clone()).collect()
    };
    let wanted = [
        Request::Subscribe,
        Request::Status,
        Request::Findings {
            cursor: None,
            limit,
        },
    ];
    assert_eq!(first(&bench, 0), wanted);
    let sent = bench.sent.len();
    bench.reconnect();
    assert_eq!(first(&bench, sent), wanted, "all is read again");
}

#[test]
fn nothing_is_awaited_after_the_connection_is_lost() {
    let mut service = Service::new();
    service.add(Level::High, START);
    let mut bench = Bench::with(Kind::Window, service);
    bench.held = true;
    bench.input(Input::Woken);
    let old: Vec<_> = bench.waiting.iter().cloned().collect();
    assert!(old.len() >= 3);
    bench.drop(Lost::Dropped);
    let before = screen(&bench.model);
    for (ticket, _, response) in old.iter().cloned() {
        let answer = Ok(response);
        bench.input(Input::Answer { ticket, answer });
    }
    assert_eq!(screen(&bench.model), before);
    // Nor on the connection that follows, where they are asked again.
    bench.wait(SECOND);
    assert!(bench.up);
    for (ticket, _, response) in old {
        let answer = Ok(response);
        bench.input(Input::Answer { ticket, answer });
    }
    assert!(bench.model.findings().main.is_empty());
    bench.input(Input::Answer {
        ticket: u64::MAX,
        answer: Err(Failed::Unreadable),
    });
    bench.answer_held();
    assert_eq!(bench.main().len(), 1);
}

#[test]
fn a_connection_that_follows_another_without_a_word_begins_from_nothing() {
    let mut service = Service::new();
    service.add(Level::High, START);
    let mut bench = Bench::with(Kind::Window, service);
    bench.held = true;
    bench.input(Input::Woken);
    let old = std::mem::take(&mut bench.waiting);
    bench.input(Input::Connected);
    let before = screen(&bench.model);
    for (ticket, _, response) in old {
        let answer = Ok(response);
        bench.input(Input::Answer { ticket, answer });
    }
    assert_eq!(screen(&bench.model), before);
}

#[test]
fn a_clock_that_goes_back_does_not_stop_the_requests() {
    let mut service = Service::new();
    let ids: Vec<u64> = (0..20).map(|_| service.add(Level::Review, START)).collect();
    let mut bench = Bench::window(service);
    for &id in &ids {
        bench.user(UserAct::OpenCard(id));
    }
    assert!(bench.details_read().len() <= 10);
    bench.now -= 86_400 * SECOND;
    bench.good_clock = false;
    bench.wake();
    bench.wait(3 * SECOND);
    assert_eq!(bench.details_read().len(), 20);
}

#[test]
fn what_was_missed_while_there_were_no_news_is_read_again() {
    let mut service = Service::new();
    let is_subscribe: fn(&Request) -> bool = |request| *request == Request::Subscribe;
    let internal = Response::Error(ErrorCode::Internal);
    service.instead.push((is_subscribe, internal));
    let mut bench = Bench::with(Kind::Window, service);
    bench.input(Input::Woken);
    // Nobody tells of this one.
    let missed = bench.service.add(Level::High, START);
    bench.service.instead.clear();
    bench.wait(5 * SECOND);
    assert_eq!(bench.main(), [missed]);
    assert_eq!(bench.model.status().tone, Tone::Bad);
}

#[test]
fn a_busy_service_is_asked_again_after_a_second_and_a_failing_one_less_and_less() {
    let is_status: fn(&Request) -> bool = |request| *request == Request::Status;
    for (code, waits) in [
        (ErrorCode::Busy, vec![1, 1, 1, 1, 1, 1, 1]),
        (ErrorCode::Internal, vec![1, 2, 4]),
    ] {
        let mut service = Service::new();
        service.instead.push((is_status, Response::Error(code)));
        let mut bench = Bench::with(Kind::Window, service);
        bench.input(Input::Woken);
        bench.wait(7 * SECOND);
        let asked = bench.sent.iter().filter(|(_, one)| is_status(one));
        let times: Vec<i64> = asked.map(|(at, _)| *at).collect();
        assert_eq!(gaps(&times), waits, "{code:?}");
    }
}

#[test]
fn an_answer_of_another_kind_is_a_failure() {
    let mut service = Service::new();
    service.instead.push((|_| true, Response::SetAside(3)));
    let mut bench = Bench::with(Kind::Window, service);
    bench.input(Input::Woken);
    bench.user(UserAct::OpenCard(1));
    for tab in [Tab::History, Tab::Quarantine, Tab::Ignored, Tab::Settings] {
        bench.show(tab);
        bench.wait(60 * SECOND);
    }
    assert_eq!(bench.model.status().tone, Tone::Off);
    assert!(bench.sent.len() < 60, "{} requests", bench.sent.len());
}

/// The clock goes forward and back by any amount, between any two inputs.
#[test]
fn a_hostile_clock_neither_stops_the_model_nor_makes_it_run() {
    for kind in [Kind::Window, Kind::Tray] {
        let mut service = Service::new();
        for number in 0..250 {
            service.add(Level::Info, START + number);
        }
        let high = service.add(Level::High, START);
        let mut bench = Bench::with(kind, service);
        bench.good_clock = false;
        bench.input(Input::Woken);
        let jumps = [
            i64::MAX - 1,
            i64::MIN,
            0,
            START,
            START - 86_400_000 * 400,
            START + 86_400_000 * 40_000,
            -1,
            START + 1,
        ];
        for (round, &jump) in jumps.iter().cycle().take(80).enumerate() {
            bench.now = jump;
            match round % 5 {
                0 => bench.drop(Lost::Dropped),
                1 => bench.user(UserAct::CheckNow),
                2 => {
                    let news = bench.service.change(high, |_| ());
                    bench.news(news);
                }
                3 => bench.show([Tab::History, Tab::Findings][round / 5 % 2]),
                _ => {}
            }
            bench.wake();
        }
        // The steps of the test, not the clock, decide how much is asked.
        assert!(bench.sent.len() < 600, "{} requests", bench.sent.len());
        // From a clock that is right again, everything works within the longest wait.
        bench.now = START;
        bench.sent.clear();
        bench.good_clock = true;
        bench.show(Tab::Findings);
        bench.wake();
        bench.wait(61 * SECOND);
        assert_eq!(bench.model.status().title, "1 high risk to look at");
        if kind == Kind::Window {
            assert_eq!(bench.main(), [high]);
        }
        let news = bench
            .service
            .close(high, tripwarden_protocol::State::Resolved);
        bench.news(news);
        assert_eq!(bench.model.status().tone, Tone::Good);
    }
}
