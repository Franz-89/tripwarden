use tripwarden_core::Level;
use tripwarden_protocol::{News, Request, State};

use super::service::Service;
use super::*;

const MINUTE: i64 = 60 * SECOND;

fn is_page(request: &Request) -> bool {
    matches!(request, Request::Findings { .. })
}

/// Two high, two to check, two of information, one closed: from the oldest.
fn some() -> (Service, [u64; 7]) {
    let mut service = Service::new();
    let levels = [
        Level::High,
        Level::Review,
        Level::Info,
        Level::High,
        Level::Review,
        Level::Info,
        Level::Review,
    ];
    let mut at = START - 10 * MINUTE;
    let ids = levels.map(|level| {
        at += MINUTE;
        service.add(level, at)
    });
    service.close(ids[6], State::Resolved);
    (service, ids)
}

#[test]
fn the_first_order_puts_the_high_risks_first_and_then_the_newest() {
    let (service, [high1, review1, info1, high2, review2, info2, closed]) = some();
    let mut bench = Bench::window(service);
    let view = bench.model.findings();
    assert_eq!(ids(&view.list.cards), [high2, high1, review2, review1]);
    assert_eq!(bench.counts(), ["2", "1"]);
    assert!(view.informative.is_some_and(|group| group.open.is_none()));
    assert!(view.list.more.is_none() && view.list.note.is_none());

    bench.user(UserAct::Group { open: true });
    bench.user(UserAct::Closed { open: true });
    assert_eq!(bench.informative(), [info2, info1]);
    assert_eq!(bench.closed(), [closed]);
}

#[test]
fn news_do_not_move_what_is_shown() {
    let (service, [high1, review1, _, high2, review2, ..]) = some();
    let mut bench = Bench::window(service);
    // Changed, also with a later time: each stays where it is.
    for id in [review1, high1] {
        let news = bench
            .service
            .change(id, |view| view.finding.clues[0].at.0 = START);
        bench.news(news);
        assert_eq!(bench.main(), [high2, high1, review2, review1]);
        assert_eq!(bench.card(id).when, "today, 19:00");
    }
    let review3 = bench.service.add(Level::Review, START);
    bench.news(bench.service.news(review3));
    let high3 = bench.service.add(Level::High, START);
    bench.news(bench.service.news(high3));
    let now = [high3, high2, high1, review2, review1, review3];
    assert_eq!(bench.main(), now);

    // A page left and shown again is in order again.
    bench.show(Page::Settings);
    assert_eq!(bench.main(), now);
    bench.show(Page::Findings);
    assert_eq!(bench.main()[..3], [high3, high1, high2]);
    assert_eq!(bench.main()[3..], [review3, review1, review2]);
}

#[test]
fn a_finding_that_becomes_a_high_risk_goes_on_top_unless_it_is_being_read() {
    let (service, [high1, review1, info1, high2, review2, info2, _]) = some();
    let mut bench = Bench::window(service);
    let rise = |bench: &mut Bench, id, to| {
        let news = bench.service.change(id, |view| view.finding.level = to);
        bench.news(news);
    };
    rise(&mut bench, review1, Level::High);
    assert_eq!(bench.main(), [review1, high2, high1, review2]);
    bench.open(review2);
    rise(&mut bench, review2, Level::High);
    assert_eq!(bench.main(), [review1, high2, high1, review2]);
    assert_eq!(bench.card(review2).mark, Some(Mark::Level(Level::High)));
    // Out of a group that nobody looks at.
    rise(&mut bench, info1, Level::Review);
    assert_eq!(bench.main(), [review1, high2, high1, review2, info1]);
    // Being read there: it comes up when its card is closed.
    bench.open(info2);
    rise(&mut bench, info2, Level::High);
    assert_eq!(bench.informative(), [info2]);
    bench.close(info2);
    assert_eq!(bench.main()[0], info2);
    assert!(bench.informative().is_empty());
}

#[test]
fn what_becomes_important_in_a_group_does_not_stay_hidden_when_the_group_closes() {
    let (service, [.., info, _]) = some();
    let mut bench = Bench::window(service);
    bench.open(info);
    let news = bench
        .service
        .change(info, |view| view.finding.level = Level::High);
    bench.news(news);
    bench.user(UserAct::Group { open: false });
    assert_eq!(bench.main()[0], info);
}

#[test]
fn a_card_that_closes_stays_and_says_so_until_the_page_is_shown_afresh() {
    let (service, [high1, review1, _, high2, review2, _, closed]) = some();
    let mut bench = Bench::window(service);
    let news = bench.service.close(high2, State::Dismissed);
    bench.news(news);
    assert_eq!(bench.main(), [high2, high1, review2, review1]);
    let card = bench.card(high2);
    assert_eq!(card.mark, Some(Mark::Tone(Tone::Off)));
    assert_eq!(card.title, "Closed without doing anything");
    assert_eq!(labels(&card), ["Hide details"]);
    assert_eq!(bench.headline(), "There is a high risk to look at");

    bench.show(Page::History);
    bench.show(Page::Findings);
    assert_eq!(bench.main(), [high1, review2, review1]);
    assert_eq!(bench.counts()[1], "2");

    // Open again: it is looked at like a new one.
    let news = bench
        .service
        .change(closed, |view| view.state = State::Open);
    bench.news(news);
    assert_eq!(bench.main(), [high1, review2, review1, closed]);
    let news = bench.service.change(high2, |view| view.state = State::Open);
    bench.news(news);
    assert_eq!(bench.main()[0], high2);
}

#[test]
fn the_highest_risk_opens_by_itself_only_the_first_time() {
    let (service, [high1, _, _, high2, ..]) = some();
    let mut bench = Bench::window(service);
    assert!(bench.card(high2).details.is_some());
    assert!(bench.card(high1).details.is_none());
    bench.close(high2);
    bench.reconnect();
    assert!(bench.card(high2).details.is_none());

    // Nor when the user has opened another, or there is no high risk.
    let (service, [_, review1, ..]) = some();
    let mut bench = Bench::with(Kind::Window, service);
    bench.open(review1);
    bench.input(Input::Woken);
    bench.wait(SECOND);
    assert_eq!(bench.details_read(), [review1]);
    let mut service = Service::new();
    service.add(Level::Review, START);
    assert!(Bench::window(service).details_read().is_empty());
}

#[test]
fn many_harmless_findings_do_not_hide_a_real_one() {
    let mut service = Service::new();
    let review = service.add(Level::Review, START);
    let high = service.add(Level::High, START);
    for number in 0..3_000 {
        service.add(Level::Info, START + number);
    }
    let mut bench = Bench::window(service);
    assert_eq!(bench.main(), [high, review]);
    let view = bench.model.findings();
    assert_eq!(bench.counts(), ["498 or more", "none"]);
    assert!(view.list.more.is_none(), "all there is to look at is here");
    assert!(
        bench
            .model
            .screen(Page::History)
            .footer
            .contains("498 or more")
    );
    // Those kept are the newest.
    bench.user(UserAct::Group { open: true });
    let shown = bench.informative();
    let newest: Vec<u64> = (2_505..=3_002).rev().collect();
    assert_eq!(shown, newest);

    // The icon looks only for the high one.
    let service = std::mem::replace(&mut bench.service, Service::new());
    let tray = Bench::ready(Kind::Tray, service);
    assert_eq!(tray.alerts.len(), 1);
    assert_eq!(tray.alerts[0].1.finding, Some(high));

    // And with a flood that comes while the window is open.
    let mut bench = Bench::window(Service::new());
    let high = bench.service.add(Level::High, START);
    bench.news(bench.service.news(high));
    bench.compares = false;
    for number in 0..3_000 {
        let info = bench.service.add(Level::Info, START + number);
        bench.input(Input::News(bench.service.news(info)));
    }
    assert_eq!(bench.main(), [high]);
}

#[test]
fn only_as_much_as_needed_is_read() {
    let mut service = Service::new();
    for number in 0..1_000 {
        service.add(Level::Info, START + number);
    }
    service.add(Level::High, START);
    let mut bench = Bench::window(service);
    assert_eq!(
        bench.count(is_page),
        1,
        "all that is open is in the first page"
    );
    assert_eq!(bench.kept()[0], 99);

    // More when the user wants, a page at a time, to a limit.
    for page in 2..=11 {
        bench.user(UserAct::LoadMore(List::Informative));
        bench.wait(SECOND);
        assert_eq!(bench.count(is_page), page);
    }
    assert_eq!(bench.counts()[0], "1,000");
    bench.user(UserAct::Group { open: true });
    let view = bench.model.findings();
    let list = view.informative.unwrap().open.unwrap();
    assert!(list.more.is_none() && list.note.is_none());
    bench.user(UserAct::LoadMore(List::Informative));
    assert_eq!(bench.count(is_page), 11);
}

#[test]
fn what_was_given_up_can_be_loaded_again_to_a_limit() {
    let mut service = Service::new();
    service.add(Level::High, START);
    for number in 0..3_000 {
        service.add(Level::Info, START + number);
    }
    let mut bench = Bench::window(service);
    bench.compares = false;
    bench.user(UserAct::Group { open: true });
    let list = |bench: &Bench| bench.model.findings().informative.unwrap().open.unwrap();
    let mut before = 499;
    while let Some(more) = list(&bench).more {
        assert!(!more.waiting);
        bench.user(UserAct::LoadMore(List::Informative));
        bench.wait(SECOND);
        let count = bench.kept()[0];
        assert_eq!(count, before + 100);
        before = count;
    }
    assert_eq!(before, 1_999);
    assert_eq!(bench.main().len(), 1);
    assert!(list(&bench).note.is_some(), "it says that there is more");
    // None is missing in between.
    let shown = bench.informative();
    let newest: Vec<u64> = (1_003..=3_001).rev().collect();
    assert_eq!(shown, newest);
}

#[test]
fn loading_more_goes_on_until_there_is_more() {
    let mut service = Service::new();
    service.add(Level::High, START);
    for number in 0..1_000 {
        service.add(Level::Info, START + number);
        let closed = service.add(Level::Info, START + number);
        service.close(closed, State::Ignored);
    }
    let mut bench = Bench::window(service);
    bench.compares = false;
    // The closed ones gave their place, and half of the next page is there already.
    assert_eq!(bench.kept(), [499, 0]);
    bench.user(UserAct::LoadMore(List::Closed));
    bench.wait(SECOND);
    assert_eq!(bench.kept().iter().sum::<usize>(), 599);
    // Asked for the informative ones, it does not stop at others that are closed.
    let before = bench.kept()[0];
    bench.user(UserAct::LoadMore(List::Informative));
    bench.wait(SECOND);
    assert!(bench.kept()[0] > before);
}

#[test]
fn a_card_being_read_does_not_give_its_place() {
    let mut service = Service::new();
    let id = service.add(Level::Info, START);
    let mut bench = Bench::window(service);
    bench.open(id);
    bench.compares = false;
    for number in 0..1_000 {
        let info = bench.service.add(Level::Info, START + number);
        bench.input(Input::News(bench.service.news(info)));
    }
    assert!(bench.card(id).details.is_some());
    assert_eq!(bench.kept()[0], 500);
}

#[test]
fn nothing_is_searched_while_it_is_not_known_what_there_is() {
    let mut service = Service::new();
    for number in 0..1_000 {
        service.add(Level::Info, START + number);
    }
    let is_status: fn(&Request) -> bool = |request| *request == Request::Status;
    let error = Response::Error(tripwarden_protocol::ErrorCode::Internal);
    service.instead.push((is_status, error));
    let mut bench = Bench::window(service);
    assert_eq!(bench.count(is_page), 1);
    assert_eq!(bench.kept()[0], 100);
    bench.service.instead.clear();
    bench.wait(40 * SECOND);
    assert_eq!(bench.count(is_page), 1);
    assert!(!bench.is_reading());
}

#[test]
fn more_to_look_at_than_the_limit_keeps_the_high_risks() {
    let mut service = Service::new();
    let high = service.add(Level::High, START);
    for number in 0..1_500 {
        service.add(Level::Review, START + number);
    }
    let mut bench = Bench::window(service);
    let main = bench.main();
    assert_eq!((main.len(), main[0]), (500, high));
    assert!(bench.count(is_page) <= 16);
    // The service counts more than there are here, and says so to the end.
    let more = |bench: &Bench| bench.model.findings().list.more.is_some();
    assert!(more(&bench));
    bench.compares = false;
    for _ in 0..11 {
        assert!(more(&bench));
        bench.user(UserAct::LoadMore(List::Findings));
        bench.wait(SECOND);
    }
    assert_eq!(bench.main().len(), 1_501);
    assert!(!more(&bench));
    assert_eq!(bench.headline(), "There is a high risk to look at");
}

#[test]
fn cards_keep_their_place_and_stay_open_when_the_connection_comes_back() {
    let (service, [high1, review1, _, high2, review2, ..]) = some();
    let mut bench = Bench::window(service);
    bench.open(review2);
    let last = bench.service.add(Level::Review, START);
    bench.news(bench.service.news(last));
    let order = [high2, high1, review2, review1, last];
    assert_eq!(bench.main(), order);

    bench.drop(Lost::Dropped);
    assert_eq!(
        bench.main(),
        order,
        "it is still there while the service is away"
    );
    assert!(bench.card(review2).details.is_some());
    // Meanwhile one is closed, one closes while it is being read, and one is new.
    bench.service.close(high1, State::Resolved);
    bench.service.close(review2, State::Resolved);
    let new = bench.service.add(Level::High, START);
    bench.service.forget(review1);
    bench.wait(5 * SECOND);
    assert_eq!(bench.main(), [new, high2, review2, last]);
    let card = bench.card(review2);
    assert!(card.details.is_some() && card.mark == Some(Mark::Tone(Tone::Off)));
    assert_eq!(bench.counts()[1], "2");
}

#[test]
fn a_page_shown_before_it_is_read_again_is_in_order_once_it_is() {
    let (service, [_, _, info, ..]) = some();
    let mut bench = Bench::window(service);
    bench.open(info);
    bench.show(Page::Settings);
    bench.drop(Lost::Dropped);
    // It rises while its card is open, and nobody hears of it.
    bench
        .service
        .change(info, |view| view.finding.level = Level::High);
    bench.show(Page::Findings);
    bench.wait(5 * SECOND);
    assert_eq!(bench.main()[1], info, "among the high risks, by its time");
}

#[test]
fn a_service_that_lost_its_findings_counts_again_from_the_start() {
    let (service, [_, _, _, open, ..]) = some();
    let mut bench = Bench::window(service);
    // The same number is far ahead of where the new one begins.
    let news = bench.service.change(1, |_| ());
    bench.news(news);
    bench.drop(Lost::Dropped);
    let mut service = Service::new();
    let new = service.add(Level::Review, START);
    assert_eq!(service.summary(new).revision, 1);
    bench.service = service;
    bench.wait(5 * SECOND);
    // The one being read says that it is gone, until the user closes it.
    assert_eq!(bench.main(), [open, new]);
    let gone = "Tripwarden no longer has the details of this finding.";
    assert!(details_text(&bench.card(open)).contains(gone));
    bench.close(open);
    assert_eq!(bench.main(), [new]);
    assert_eq!(bench.press(Page::Findings, new, "Details"), None);
    assert_eq!(bench.kept()[0], 0);
}

#[test]
fn news_older_than_what_is_known_are_ignored() {
    let (service, [high1, ..]) = some();
    let mut bench = Bench::window(service);
    let old = bench.service.news(high1);
    let news = bench.service.close(high1, State::Resolved);
    bench.news(news);
    let redraws = bench.redraws;
    bench.input(Input::News(old));
    assert_eq!(bench.card(high1).mark, Some(Mark::Tone(Tone::Off)));
    assert_eq!(bench.redraws, redraws);
}

#[test]
fn the_same_news_and_the_same_state_twice_draw_nothing_again() {
    let (service, [high1, ..]) = some();
    let mut bench = Bench::window(service);
    let news = bench.service.close(high1, State::Resolved);
    bench.news(news.clone());
    let (redraws, sent) = (bench.redraws, bench.sent.len());
    bench.input(Input::News(news));
    bench.input(Input::News(News::Status(bench.service.status())));
    assert_eq!((bench.redraws, bench.sent.len()), (redraws, sent));
}

#[test]
fn a_list_that_cannot_be_read_is_tried_less_and_less_and_goes_on_from_there() {
    let mut service = Service::new();
    let high = service.add(Level::High, START);
    for number in 0..150 {
        service.add(Level::Info, START + number);
    }
    let second: fn(&Request) -> bool = |request| {
        matches!(
            request,
            Request::Findings {
                cursor: Some(_),
                ..
            }
        )
    };
    let broken = Response::Error(tripwarden_protocol::ErrorCode::Internal);
    service.instead.push((second, broken));
    let mut bench = Bench::window(service);
    let tries = bench.count(second);
    assert!((4..=6).contains(&tries), "{tries} tries in 20 seconds");
    let note = bench.model.findings().list.note.unwrap();
    assert_eq!(note, "The findings could not be read. Trying again soon.");
    bench.service.instead.clear();
    bench.wait(30 * SECOND);
    assert_eq!(bench.main(), [high]);
    assert_eq!(bench.model.findings().list.note, None);
}

#[test]
fn a_list_that_never_ends_is_left() {
    let mut service = Service::new();
    service.add(Level::High, START);
    // The state counts a finding that no page has, and each page leads to the same one.
    let item = service.summary(1);
    let item = tripwarden_protocol::FindingSummary {
        level: Level::Info,
        ..item
    };
    let page = tripwarden_protocol::Page {
        items: vec![item; 5_000],
        next: Some(7),
    };
    let is_page: fn(&Request) -> bool = is_page;
    service.instead.push((is_page, Response::Findings(page)));
    let mut bench = Bench::window(service);
    bench.wait(600 * SECOND);
    assert_eq!(bench.count(is_page), 2);
    assert!(!bench.is_reading());
}

/// Numbers are counted here, not time: the memory and the work must not grow with the news.
#[test]
fn a_hundred_thousand_news_leave_little_behind() {
    let mut bench = Bench::window(Service::new());
    bench.compares = false;
    bench.service.add(Level::High, START);
    let news = bench.service.news(1);
    bench.news(news);
    let (sent, redraws) = (bench.sent.len(), bench.redraws);
    let base = bench.service.summary(1);
    for number in 0..100_000_u64 {
        let summary = tripwarden_protocol::FindingSummary {
            id: 10 + number % 60_000,
            revision: 10 + number,
            level: [Level::Info, Level::Info, Level::Review][usize::try_from(number % 3).unwrap()],
            state: if number % 7 == 0 {
                State::Resolved
            } else {
                State::Open
            },
            ..base.clone()
        };
        bench.input(Input::News(News::Finding(summary)));
    }
    let view = bench.model.findings();
    let main = &view.list.cards;
    let kept = main.len() + bench.kept().iter().sum::<usize>();
    assert_eq!(kept, 500);
    assert_eq!(main.last().unwrap().id, 10 + 99_998 % 60_000);
    assert!(
        main.iter().any(|card| card.id == 1),
        "the high risk is there"
    );
    assert_eq!(
        bench.sent.len(),
        sent,
        "nothing is asked for a card that is closed"
    );
    assert!(bench.redraws - redraws <= 100_000);
    let debug = format!("{:?}", bench.model);
    assert!(debug.len() < 500_000, "{} characters", debug.len());
}

/// A flood makes the service set aside a real high risk: nobody has decided anything about it.
#[test]
fn a_high_risk_set_aside_by_a_flood_stays_to_be_looked_at() {
    let mut service = Service::new();
    let real = service.add(Level::High, START);
    let mut bench = Bench::window(service);
    bench.compares = false;
    let flood = |bench: &mut Bench, count: i64, level| {
        for number in 0..count {
            let one = bench.service.add(level, START + number);
            bench.input(Input::News(bench.service.news(one)));
        }
    };
    flood(&mut bench, 300, Level::Info);
    let news = bench.service.close(real, State::SetAside);
    bench.news(news);
    flood(&mut bench, 700, Level::Review);
    assert_eq!(bench.main().len(), 500);
    assert_eq!(bench.main()[0], real);
    assert_eq!(bench.counts()[1], "none");
    let card = bench.card(real);
    assert_eq!(
        (&*card.title, card.mark),
        ("High risk", Some(Mark::Level(Level::High)))
    );
    let words = "Set aside for lack of room: nothing was decided about it.";
    assert!(card.summary.starts_with(words), "{}", card.summary);
    let act = bench.press(Page::Findings, real, "Have Defender check it again");
    assert!(matches!(act, Some(Decision::Act { finding, .. }) if finding == real));
    let dismiss = bench.press(Page::Findings, real, "Dismiss");
    assert!(matches!(dismiss, Some(Decision::Dismiss { .. })));

    // It is still there when the page is shown afresh and when the service comes back.
    bench.show(Page::Settings);
    bench.show(Page::Findings);
    assert_eq!(bench.main()[0], real);
    let news = bench.service.change(real, |_| ());
    bench.news(news);
    bench.close(real);
    bench.reconnect();
    assert_eq!(bench.main()[0], real);
    assert!(bench.card(real).summary.starts_with(words));
    // Decided, it is over like any other.
    let news = bench.service.close(real, State::Dismissed);
    bench.news(news);
    bench.show(Page::Settings);
    bench.show(Page::Findings);
    assert!(!bench.main().contains(&real));
}

#[test]
fn what_is_set_aside_goes_where_the_open_ones_are_and_before_them_when_there_is_no_room() {
    let mut bench = Bench::window(Service::new());
    bench.compares = false;
    let mut take = |level, state, count: usize| {
        let mut ids = Vec::new();
        for _ in 0..count {
            let id = bench.service.add(level, START);
            bench.service.change(id, |view| view.state = state);
            bench.input(Input::News(bench.service.news(id)));
            ids.push(id);
        }
        ids
    };
    let open = State::Open;
    let aside = State::SetAside;
    let information = take(Level::Info, aside, 1)[0];
    let reviews = take(Level::Review, open, 2);
    let high = take(Level::High, open, 1)[0];
    let high_aside = take(Level::High, aside, 1)[0];
    let review_aside = take(Level::Review, aside, 1)[0];
    let closed = take(Level::High, State::Resolved, 1)[0];
    take(Level::High, open, 493);
    bench.user(UserAct::Group { open: true });
    bench.user(UserAct::Closed { open: true });
    assert_eq!(
        (bench.informative(), bench.closed()),
        (vec![information], vec![closed])
    );

    // Each new one takes the place of the least worth.
    let gone = [
        closed,
        information,
        review_aside,
        reviews[0],
        reviews[1],
        high_aside,
        high,
    ];
    for (round, one) in gone.iter().enumerate() {
        let there = |bench: &Bench| [bench.main(), bench.informative(), bench.closed()].concat();
        for later in &gone[round..] {
            assert!(
                there(&bench).contains(later),
                "round {round}: {later} went too soon"
            );
        }
        let id = bench.service.add(Level::High, START);
        bench.input(Input::News(bench.service.news(id)));
        assert!(
            !there(&bench).contains(one),
            "round {round}: {one} is still there"
        );
    }
}

#[test]
fn the_search_for_the_open_ones_does_not_stop_at_those_set_aside() {
    let mut service = Service::new();
    let open = service.add(Level::High, START);
    for number in 0..250 {
        service.add(Level::Info, START + number);
    }
    let aside = service.add(Level::High, START);
    service.close(aside, State::SetAside);
    let mut bench = Bench::window(service);
    assert_eq!(bench.count(is_page), 3);
    assert_eq!(bench.main(), [aside, open]);

    // More of them may be further down: the user can go on.
    for number in 0..150 {
        bench.service.add(Level::Info, START + number);
    }
    bench.service.change(open, |_| ());
    bench.service.change(aside, |_| ());
    let service = std::mem::replace(&mut bench.service, Service::new());
    let bench = Bench::window(service);
    assert!(bench.model.findings().list.more.is_some());
}
