use tripwarden_core::Level;
use tripwarden_protocol::{ErrorCode, FindingSummary, Request, State};

use super::service::Service;
use super::*;

const MINUTE: i64 = 60 * SECOND;

fn is_page(request: &Request) -> bool {
    matches!(request, Request::Findings { .. })
}

fn told(bench: &Bench) -> Vec<(&str, Option<u64>)> {
    let alerts = bench.alerts.iter();
    alerts.map(|(_, one)| (&*one.title, one.finding)).collect()
}

fn new_high(bench: &mut Bench) -> u64 {
    let id = bench.service.add(Level::High, bench.now);
    bench.news(bench.service.news(id));
    id
}

#[test]
fn a_high_risk_is_told_once_with_the_words_of_its_details() {
    let mut icon = Bench::ready(Kind::Tray, Service::new());
    let id = new_high(&mut icon);
    let wanted = Alert {
        title: "High risk".into(),
        text: "Defender was told to ignore all “.exe” files.".into(),
        finding: Some(id),
    };
    assert_eq!(icon.alerts, [(icon.now, wanted)]);
    for _ in 0..5 {
        let news = icon.service.change(id, |_| ());
        icon.news(news);
        icon.wait(2 * MINUTE);
    }
    icon.reconnect();
    icon.wait(2 * MINUTE);
    assert_eq!(icon.alerts.len(), 1);
    assert_eq!(icon.details_read(), [id]);

    // Closed and open again, it is told again.
    for state in [State::Resolved, State::Open] {
        let news = icon.service.close(id, state);
        icon.news(news);
    }
    assert_eq!(icon.alerts.len(), 2);
}

#[test]
fn what_is_not_a_high_risk_is_not_told() {
    let mut icon = Bench::ready(Kind::Tray, Service::new());
    for level in [Level::Info, Level::Review] {
        let id = icon.service.add(level, START);
        icon.news(icon.service.news(id));
    }
    icon.wait(5 * MINUTE);
    assert!(icon.alerts.is_empty() && icon.details_read().is_empty());
    // Until it becomes one.
    let news = icon
        .service
        .change(2, |view| view.finding.level = Level::High);
    icon.news(news);
    assert_eq!(told(&icon), [("High risk", Some(2))]);
}

#[test]
fn at_most_one_a_minute_and_the_others_wait_for_the_next() {
    let mut icon = Bench::ready(Kind::Tray, Service::new());
    let first = new_high(&mut icon);
    let ids: Vec<u64> = (0..4).map(|_| new_high(&mut icon)).collect();
    // Closed while it waits: there is nothing to say of it.
    let news = icon.service.close(ids[3], State::Dismissed);
    icon.news(news);
    icon.wait(59 * SECOND);
    assert_eq!(told(&icon), [("High risk", Some(first))]);
    icon.wait(SECOND);
    assert_eq!(told(&icon)[1..], [("3 high risks", Some(ids[2]))]);
    let text = &icon.alerts[1].1.text;
    assert!(
        text.starts_with("The latest: Defender was weakened."),
        "{text}"
    );

    let last = new_high(&mut icon);
    let news = icon.service.close(last, State::Resolved);
    icon.news(news);
    icon.wait(5 * MINUTE);
    assert_eq!(icon.alerts.len(), 2);
    assert_eq!(
        icon.details_read(),
        [first],
        "read only for an alert that is due"
    );
}

#[test]
fn those_found_at_the_start_and_after_a_reconnection_are_told_together() {
    let mut service = Service::new();
    let old: Vec<u64> = (0..3)
        .map(|n| service.add(Level::High, START + n))
        .collect();
    for number in 0..250 {
        service.add(Level::Info, START + number);
    }
    let mut icon = Bench::ready(Kind::Tray, service);
    assert_eq!(told(&icon), [("3 high risks", Some(old[2]))]);
    assert_eq!(icon.count(is_page), 3, "only as far as the high ones");
    assert_eq!(icon.main().len(), 0);

    icon.drop(Lost::Dropped);
    let new: Vec<u64> = (0..2)
        .map(|n| icon.service.add(Level::High, START + MINUTE + n))
        .collect();
    // This one was closed and opened again while nobody listened: nothing says so.
    icon.service.close(old[0], State::Resolved);
    icon.service.close(old[0], State::Open);
    icon.service.close(old[1], State::Resolved);
    icon.wait(2 * MINUTE);
    assert_eq!(told(&icon)[1..], [("2 high risks", Some(new[1]))]);
    // This one was seen closed: open again, it is told.
    let news = icon.service.close(old[1], State::Open);
    icon.news(news);
    icon.wait(2 * MINUTE);
    assert_eq!(told(&icon)[2..], [("High risk", Some(old[1]))]);
}

#[test]
fn an_alert_does_not_depend_on_its_details() {
    let is_detail: fn(&Request) -> bool = |one| matches!(one, Request::Finding { .. });
    let from_rules = "Microsoft Defender is off, or was told to skip a large part of the PC.";
    for code in [ErrorCode::TooLarge, ErrorCode::Busy, ErrorCode::NotFound] {
        let mut icon = Bench::ready(Kind::Tray, Service::new());
        let error = Response::Error(code);
        icon.service.instead.push((is_detail, error));
        new_high(&mut icon);
        assert_eq!(icon.alerts[0].1.text, from_rules);
    }
    // No answer, and the connection that falls before one: the end of the service may well be
    // what the finding was about.
    let mut icon = Bench::ready(Kind::Tray, Service::new());
    icon.held = true;
    new_high(&mut icon);
    assert!(icon.alerts.is_empty());
    icon.no_answers();
    assert_eq!(icon.alerts[0].1.text, from_rules);
    let mut icon = Bench::ready(Kind::Tray, Service::new());
    icon.held = true;
    icon.reachable = Err(Lost::Stopped);
    new_high(&mut icon);
    icon.drop(Lost::Dropped);
    assert_eq!(icon.alerts[0].1.text, from_rules);
}

#[test]
fn a_finding_closed_while_its_details_are_read_is_not_told() {
    let mut icon = Bench::ready(Kind::Tray, Service::new());
    icon.held = true;
    let id = icon.service.add(Level::High, START);
    icon.input(Input::News(icon.service.news(id)));
    // The answer says it before the news do.
    let closing = icon.service.close(id, State::Resolved);
    for (_, _, response) in &mut icon.waiting {
        *response = icon.service.answer(&Request::Finding { id });
    }
    icon.answer_held();
    icon.news(closing);
    icon.wait(5 * MINUTE);
    assert!(icon.alerts.is_empty());
}

#[test]
fn a_list_that_cannot_be_read_does_not_hold_back_the_news() {
    let mut service = Service::new();
    service.add(Level::High, START);
    service.add(Level::High, START);
    let is_page: fn(&Request) -> bool = is_page;
    let error = Response::Error(ErrorCode::Internal);
    service.instead.push((is_page, error));
    let mut icon = Bench::ready(Kind::Tray, service);
    assert!(icon.alerts.is_empty());
    new_high(&mut icon);
    assert_eq!(told(&icon), [("High risk", Some(3))]);
}

#[test]
fn one_that_waits_is_told_although_the_service_went_away() {
    let mut icon = Bench::ready(Kind::Tray, Service::new());
    new_high(&mut icon);
    let second = new_high(&mut icon);
    icon.reachable = Err(Lost::Stopped);
    icon.drop(Lost::Dropped);
    icon.wait(MINUTE);
    assert_eq!(told(&icon)[1..], [("High risk", Some(second))]);
    // The absence comes in its turn.
    icon.wait(MINUTE);
    assert_eq!(told(&icon)[2..], [("The service is stopped", None)]);
}

#[test]
fn one_closed_while_away_is_told_if_it_opens_again() {
    let mut service = Service::new();
    let closed = service.add(Level::High, START);
    let open = service.add(Level::High, START);
    let mut icon = Bench::ready(Kind::Tray, service);
    assert_eq!(icon.alerts.len(), 1);
    icon.drop(Lost::Dropped);
    // Too far down to be read: the search ends with the open one.
    icon.service.close(closed, State::Resolved);
    for number in 0..150 {
        icon.service.add(Level::Info, START + number);
    }
    icon.service.change(open, |_| ());
    icon.wait(2 * MINUTE);
    assert_eq!(icon.alerts.len(), 1);
    let news = icon.service.close(closed, State::Open);
    icon.news(news);
    assert_eq!(told(&icon)[1..], [("High risk", Some(closed))]);
}

#[test]
fn a_service_that_stays_away_is_told_once_until_it_is_back() {
    let mut icon = Bench::ready(Kind::Tray, Service::new());
    icon.wait(MINUTE);
    icon.reachable = Err(Lost::Stopped);
    icon.drop(Lost::Dropped);
    icon.wait(59 * SECOND);
    assert!(icon.alerts.is_empty());
    icon.wait(SECOND);
    assert_eq!(told(&icon), [("The service is stopped", None)]);
    icon.wait(60 * MINUTE);
    assert_eq!(icon.alerts.len(), 1);

    icon.reachable = Ok(());
    icon.wait(MINUTE);
    icon.reachable = Err(Lost::NameTaken);
    icon.drop(Lost::Dropped);
    icon.wait(2 * MINUTE);
    let taken = "Another program is taking the place of Tripwarden";
    assert_eq!(told(&icon)[1..], [(taken, None)]);

    // A short absence, such as an update, is not told.
    let mut icon = Bench::ready(Kind::Tray, Service::new());
    icon.wait(MINUTE);
    icon.reconnect();
    icon.wait(10 * MINUTE);
    assert!(icon.alerts.is_empty());
}

#[test]
fn a_service_that_comes_and_goes_was_not_back() {
    let mut icon = Bench::ready(Kind::Tray, Service::new());
    for _ in 0..20 {
        icon.drop(Lost::Dropped);
        while !icon.up {
            icon.wait(SECOND);
        }
        icon.wait(3 * SECOND);
    }
    assert_eq!(told(&icon).len(), 1);
}

#[test]
fn a_flood_of_high_risks_is_told_a_few_times_and_never_the_same_twice() {
    let mut icon = Bench::ready(Kind::Tray, Service::new());
    icon.compares = false;
    let first = new_high(&mut icon);
    let base = icon.service.summary(first);
    let news = |id, revision| {
        News::Finding(FindingSummary {
            id,
            revision,
            ..base.clone()
        })
    };
    for round in 0..3 {
        for id in 10..8_000 {
            icon.input(Input::News(news(id, 100 + round)));
        }
        icon.wait(10 * MINUTE);
        assert_eq!(icon.alerts.len(), 2, "all were told in the first two");
    }
    assert_eq!(told(&icon)[1].0, "2999 high risks");
    let debug = format!("{:?}", icon.model);
    assert!(debug.len() < 300_000, "{} characters", debug.len());
}

#[test]
fn the_icon_rests_while_nothing_happens() {
    let mut service = Service::new();
    service.add(Level::High, START);
    let mut icon = Bench::ready(Kind::Tray, service);
    // What was to be done if the service had stayed away.
    icon.wait(MINUTE);
    let (woken, sent) = (icon.woken, icon.sent.len());
    icon.wait(24 * 60 * MINUTE);
    assert_eq!((icon.woken, icon.sent.len()), (woken, sent));
    // Nor does it follow what is done in a window.
    for act in [
        UserAct::Show(Page::History),
        UserAct::Card {
            page: Page::Findings,
            card: 1,
            open: true,
        },
    ] {
        icon.user(act);
    }
    assert_eq!(icon.sent.len(), sent);
}

/// Whoever wants a high risk unseen floods the service until it is set aside, before the minute
/// between two alerts is over.
#[test]
fn a_high_risk_set_aside_while_it_waits_is_told_all_the_same() {
    let mut icon = Bench::ready(Kind::Tray, Service::new());
    let decoy = new_high(&mut icon);
    let real = new_high(&mut icon);
    for number in 0..1_500 {
        let id = icon.service.add(Level::Review, START + number);
        icon.input(Input::News(icon.service.news(id)));
    }
    let news = icon.service.close(real, State::SetAside);
    icon.news(news);
    assert_eq!(told(&icon), [("High risk", Some(decoy))]);
    icon.wait(MINUTE);
    assert_eq!(told(&icon)[1..], [("High risk", Some(real))]);

    // The same when the service is away in the meantime, also if it is far down in the list.
    let real = new_high(&mut icon);
    icon.drop(Lost::Dropped);
    icon.service.close(real, State::SetAside);
    for number in 0..150 {
        icon.service.add(Level::Info, START + number);
    }
    icon.service.change(decoy, |_| ());
    icon.wait(2 * MINUTE);
    assert_eq!(told(&icon)[2..], [("High risk", Some(real))]);
}

#[test]
fn one_set_aside_is_told_once() {
    let mut icon = Bench::ready(Kind::Tray, Service::new());
    let told_open = new_high(&mut icon);
    let news = icon.service.close(told_open, State::SetAside);
    icon.news(news);
    // Never seen open.
    icon.wait(2 * MINUTE);
    let aside = icon.service.add(Level::High, START);
    let news = icon.service.close(aside, State::SetAside);
    icon.news(news);
    assert_eq!(
        told(&icon),
        [("High risk", Some(told_open)), ("High risk", Some(aside))]
    );

    for round in 0..4 {
        icon.reconnect();
        for id in [told_open, aside] {
            let news = icon.service.change(id, |_| ());
            icon.news(news);
        }
        if round == 2 {
            // Something new about it opens it: it was told already.
            let news = icon.service.close(aside, State::Open);
            icon.news(news);
        }
        icon.wait(2 * MINUTE);
        assert_eq!(icon.alerts.len(), 2, "round {round}");
    }
    // One told open, and set aside while nobody listened.
    icon.drop(Lost::Dropped);
    icon.service.close(aside, State::SetAside);
    icon.wait(2 * MINUTE);
    let news = icon.service.change(aside, |_| ());
    icon.news(news);
    icon.wait(2 * MINUTE);
    assert_eq!(icon.alerts.len(), 2);

    // Decided and open again, it is told again.
    for state in [State::Dismissed, State::Open] {
        let news = icon.service.close(aside, state);
        icon.news(news);
    }
    assert_eq!(told(&icon)[2..], [("High risk", Some(aside))]);
}

#[test]
fn one_set_aside_and_then_decided_is_not_told() {
    for state in [
        State::Resolved,
        State::Ignored,
        State::Dismissed,
        State::Superseded,
    ] {
        let mut icon = Bench::ready(Kind::Tray, Service::new());
        new_high(&mut icon);
        let id = new_high(&mut icon);
        for state in [State::SetAside, state] {
            let news = icon.service.close(id, state);
            icon.news(news);
        }
        icon.wait(5 * MINUTE);
        assert_eq!(icon.alerts.len(), 1, "{state:?}");
    }
}

#[test]
fn those_set_aside_do_not_take_the_place_of_an_open_one() {
    let mut icon = Bench::ready(Kind::Tray, Service::new());
    icon.compares = false;
    let first = new_high(&mut icon);
    let base = icon.service.summary(first);
    let flood = |icon: &mut Bench, ids: std::ops::Range<u64>, state| {
        for id in ids {
            icon.input(Input::News(News::Finding(FindingSummary {
                id,
                state,
                ..base.clone()
            })));
        }
    };
    // More than are remembered, told and not told yet.
    flood(&mut icon, 10..5_000, State::SetAside);
    icon.wait(2 * MINUTE);
    flood(&mut icon, 5_000..10_000, State::SetAside);
    let open = 20_000;
    flood(&mut icon, open..open + 1, State::Open);
    assert!(icon.alerts.last().unwrap().1.finding.is_some());
    icon.wait(2 * MINUTE);
    let before = icon.alerts.len();
    // It was among those told, and is remembered: the open one and the first of all.
    flood(&mut icon, open..open + 1, State::Open);
    flood(&mut icon, first..first + 1, State::Open);
    icon.wait(2 * MINUTE);
    assert_eq!(icon.alerts.len(), before);
    // One more is told.
    flood(&mut icon, 30_000..30_001, State::Open);
    assert_eq!(icon.alerts.last().unwrap().1.finding, Some(30_000));
    let debug = format!("{:?}", icon.model);
    assert!(debug.len() < 400_000, "{} characters", debug.len());
}
