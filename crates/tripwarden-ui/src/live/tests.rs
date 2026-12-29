//! The window and the icon with a service, without Windows showing either.
use super::*;
use crate::{
    driver::Driver,
    pretended::{
        Pretended,
        lists::{HIGH, LINKED},
    },
};
use std::thread;
use tripwarden_protocol::Setting;
use tripwarden_view::{CardView, PageView, Tone};

fn service(pretended: &Pretended) -> Service {
    Service::pretended(&pretended.name, &pretended.owner)
}

fn window(pretended: &Pretended) -> Live {
    Live::window(service(pretended), Waker::default(), None, None).unwrap()
}

/// Lets the window take in what arrives until `there` finds what it looks for.
fn wait<T>(live: &mut Live, there: impl Fn(&Live) -> Option<T>) -> T {
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        Driver::woken(live);
        if let Some(found) = there(live) {
            return found;
        }
        assert!(Instant::now() < until, "it did not happen");
        thread::sleep(Duration::from_millis(5));
    }
}

fn card(live: &Live, id: u64) -> Option<CardView> {
    let PageView::Findings(page) = live.view(Page::Findings).page else {
        return None;
    };
    page.list.cards.into_iter().find(|card| card.id == id)
}

fn tone(live: &Live) -> Option<Tone> {
    match live.view(Page::Findings).page {
        PageView::Findings(page) => Some(page.status.tone),
        _ => None,
    }
}

fn open(live: &mut Live, card: u64) {
    let (page, open) = (Page::Findings, true);
    live.act(UserAct::Card { page, card, open });
}

#[test]
fn the_window_lists_the_findings_and_opens_one() {
    let pretended = Pretended::start().unwrap();
    let mut live = window(&pretended);
    let closed = wait(&mut live, |live| card(live, LINKED));
    assert!(closed.details.is_none());
    open(&mut live, LINKED);
    let details = |live: &Live| card(live, LINKED)?.details;
    let details = wait(&mut live, |live| {
        details(live).filter(|details| !details.timeline.is_empty())
    });
    assert!(!details.sections.is_empty());
}

#[test]
fn news_change_what_is_shown_without_asking() {
    let pretended = Pretended::start().unwrap();
    let mut live = window(&pretended);
    wait(&mut live, |live| card(live, HIGH));
    let subscribed = tripwarden_protocol::Request::Subscribe;
    assert!(pretended.pc().asked.contains(&subscribed));
    pretended.pc().set(Setting::ObserveOnly(true));
    let note = |live: &Live| match live.view(Page::Findings).page {
        PageView::Findings(page) => (!page.status.notes.is_empty()).then_some(()),
        _ => None,
    };
    wait(&mut live, note);
}

#[test]
fn a_service_that_goes_away_and_comes_back_is_found_again() {
    let mut pretended = Pretended::start().unwrap();
    let mut live = window(&pretended);
    wait(&mut live, |live| card(live, HIGH));
    let before = tone(&live);
    pretended.go_away();
    wait(&mut live, |live| (tone(live) != before).then_some(()));
    pretended.come_back().unwrap();
    wait(&mut live, |live| {
        card(live, HIGH).filter(|_| tone(live) == before)
    });
}

#[test]
fn many_news_at_once_do_not_end_the_connection() {
    let pretended = Pretended::start().unwrap();
    let mut live = window(&pretended);
    wait(&mut live, |live| card(live, HIGH));
    // More than the service keeps for a client that does not read, while nobody looks at the
    // window.
    for _ in 0..40 {
        for _ in 0..10 {
            pretended.pc().touch(HIGH);
        }
        thread::sleep(Duration::from_millis(5));
    }
    thread::sleep(Duration::from_millis(300));
    let subscriptions = |pretended: &Pretended| {
        let pc = pretended.pc();
        let asked = pc.asked.iter();
        asked
            .filter(|request| **request == tripwarden_protocol::Request::Subscribe)
            .count()
    };
    Driver::woken(&mut live);
    assert_eq!(subscriptions(&pretended), 1);
}

#[test]
fn a_check_can_be_asked_from_the_icon() {
    let pretended = Pretended::start().unwrap();
    let icon = TrayHandle::default();
    let mut live = Live::tray(service(&pretended), icon, None).unwrap();
    let first = live.tray_view();
    let tray = |live: &mut Live, there: &dyn Fn(&Live) -> bool| {
        wait(live, |live| there(live).then_some(()));
    };
    tray(&mut live, &|live| live.tray_view() != first);
    TrayDriver::check_now(&mut live);
    let start = tripwarden_protocol::Request::StartCheck;
    tray(&mut live, &|_| pretended.pc().asked.contains(&start));
}
