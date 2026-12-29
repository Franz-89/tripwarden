//! What the icon says all the time, and the window when there is no service.

use tripwarden_core::Level;
use tripwarden_protocol::{Part, Request};

use super::service::Service;
use super::*;

const LANGUAGES: [Language; 2] = [Language::Italian, Language::English];

/// A program whose service cannot be reached, for this reason.
fn without(kind: Kind, why: Lost, language: Language) -> Bench {
    let mut bench = Bench::new(kind);
    bench.model = Model::new(kind, context(language));
    bench.reachable = Err(why);
    bench.input(Input::Woken);
    bench
}

fn tooltip(bench: &Bench) -> (Tone, String) {
    let view = bench.model.tray();
    assert!(
        view.tooltip.encode_utf16().count() <= 127,
        "{}",
        view.tooltip
    );
    (view.state, view.tooltip)
}

#[test]
fn the_icon_says_in_a_line_what_the_window_says() {
    let mut icon = Bench::new(Kind::Tray);
    let connecting = "Tripwarden: looking for the service…";
    assert_eq!(tooltip(&icon), (Tone::Off, connecting.into()));
    icon.input(Input::Woken);
    assert_eq!(
        tooltip(&icon),
        (Tone::Good, "Tripwarden: everything works".into())
    );
    let id = icon.service.add(Level::Review, START);
    icon.news(icon.service.news(id));
    let review = "Tripwarden: there is something to look at";
    assert_eq!(tooltip(&icon), (Tone::Attention, review.into()));
    let id = icon.service.add(Level::High, START);
    icon.news(icon.service.news(id));
    let high = "Tripwarden: there is a high risk to look at";
    assert_eq!(tooltip(&icon), (Tone::Bad, high.into()));

    // The menu gives no other sign that a check began, or that it is too soon for one.
    icon.user(UserAct::CheckNow);
    icon.input(Input::News(News::Status(icon.service.status())));
    assert_eq!(tooltip(&icon).1, format!("{high}. Checking the PC."));
    let news = icon
        .service
        .end_check(tripwarden_protocol::CheckOutcome::Complete);
    icon.news(news);
    assert_eq!(tooltip(&icon).1, high);
    icon.service.too_soon = Some(90);
    icon.user(UserAct::CheckNow);
    let soon = "The next check has to wait a few minutes.";
    assert_eq!(tooltip(&icon).1, format!("{high}. {soon}"));

    // The name is said once.
    let icon = without(Kind::Tray, Lost::OtherVersion, Language::English);
    assert_eq!(tooltip(&icon).1, "Tripwarden has another version");
    let icon = without(Kind::Tray, Lost::Stopped, Language::Italian);
    let stopped = "Tripwarden: il servizio è fermo, adesso non controlla niente";
    assert_eq!(tooltip(&icon), (Tone::Off, stopped.into()));
}

/// A check of a thousand items would otherwise wake the icon a thousand times.
#[test]
fn the_icon_is_drawn_only_when_what_it_shows_changes() {
    let mut service = Service::new();
    service.begin_check(true);
    let mut icon = Bench::ready(Kind::Tray, service);
    let redraws = icon.redraws;
    for done in 0..1_000 {
        icon.input(Input::News(News::CheckProgress { done, total: 1_000 }));
    }
    assert_eq!(icon.redraws, redraws);
    // Nor for what only the window says.
    icon.service.settings.yara_rules = false;
    icon.input(Input::News(News::Status(icon.service.status())));
    assert_eq!(icon.redraws, redraws);
    icon.service.failed_parts = vec![Part::Store];
    icon.input(Input::News(News::Status(icon.service.status())));
    assert_eq!(icon.redraws, redraws + 1);
}

/// Windows underlines the letter after `&`, and it chooses the line.
#[test]
fn every_choice_of_the_menu_has_a_letter_of_its_own() {
    for language in LANGUAGES {
        let labels = Model::new(Kind::Tray, context(language)).labels();
        let choices = [
            labels.menu_open,
            labels.menu_check,
            labels.menu_settings,
            labels.menu_close,
        ];
        let letters = choices.map(|label| {
            let mut parts = label.split('&');
            assert!(parts.next().is_some());
            let letter = parts.next().and_then(|after| after.chars().next());
            assert!(parts.next().is_none(), "{label}: one letter only");
            letter.expect(label).to_ascii_lowercase()
        });
        let mut once = letters.to_vec();
        once.sort_unstable();
        once.dedup();
        assert_eq!(once.len(), 4, "{letters:?}");
        // Everywhere else the sign would be drawn, or lost.
        for other in [
            labels.menu_protection,
            labels.no_window_title,
            labels.no_window_text,
            labels.settings,
            labels.close,
            labels.minimize,
            labels.maximize,
        ] {
            assert!(!other.contains('&') && !other.is_empty(), "{other}");
        }
        assert!(labels.no_window_title.encode_utf16().count() <= 63);
        assert!(labels.no_window_text.encode_utf16().count() <= 255);
    }
}

#[test]
fn closing_the_icon_says_what_happens_to_the_protection() {
    let says = |bench: &Bench| bench.model.labels().menu_protection;
    let goes_on = "The protection goes on without the icon";
    let is_off = "The service is stopped: the protection is already off";
    let unknown = "The service does not answer: closing the icon changes nothing";
    let mut icon = Bench::new(Kind::Tray);
    assert_eq!(says(&icon), unknown);
    icon.input(Input::Woken);
    assert_eq!(says(&icon), goes_on);
    icon.service.protecting = false;
    icon.input(Input::News(News::Status(icon.service.status())));
    let broken = "The protection is already off: the window says why";
    assert_eq!(says(&icon), broken);
    icon.drop(Lost::Dropped);
    assert_eq!(says(&icon), unknown);
    for (why, wanted) in [
        (Lost::Stopped, is_off),
        // The service is there, or something in its place.
        (Lost::OtherVersion, unknown),
        (Lost::NameTaken, unknown),
    ] {
        let icon = without(Kind::Tray, why, Language::English);
        assert_eq!(says(&icon), wanted, "{why:?}");
    }
}

#[test]
fn a_window_without_a_service_claims_nothing() {
    let window = without(Kind::Window, Lost::Stopped, Language::Italian);
    let later = "L'elenco si vede quando il servizio riparte.";
    for page in PAGES {
        let screen = window.model.screen(page);
        assert_eq!(screen.footer, "Non collegato al servizio");
        assert!(screen.tabs.iter().all(|tab| tab.badge.is_none()));
        assert_eq!(screen.page.cards().count(), 0);
        let list = match screen.page {
            PageView::Findings(view) => {
                assert_eq!((view.informative, view.closed), (None, None));
                assert_eq!(view.status.tone, Tone::Off);
                assert_eq!(view.status.headline, "Il servizio è fermo");
                let first = "Tripwarden adesso non controlla niente.";
                assert!(view.status.notes[0].starts_with(first));
                let reason = "Il controllo torna disponibile quando il servizio riparte.";
                let reason = reason.to_owned();
                assert_eq!(view.status.check.state, CheckState::Unavailable { reason });
                view.list
            }
            PageView::History(list) | PageView::Quarantine(list) => list,
            PageView::Ignored(header, list) => {
                assert_eq!(
                    (&*header.title, &*header.back),
                    ("Elementi ignorati", "Indietro")
                );
                list
            }
            PageView::Settings(view) => {
                // How the protection is set is not known: no switch can say it.
                assert_eq!(view.groups.len(), 1);
                assert_eq!(view.groups[0].title, "Aspetto");
                assert_eq!(view.notes[0].title, "Protezione");
                let said = "Le impostazioni della protezione si vedono quando il servizio riparte.";
                assert_eq!(view.notes[0].paragraphs, [said]);
                continue;
            }
        };
        assert_eq!(list.note.as_deref(), Some(later));
        assert!(list.more.is_none());
    }
    // Known once, they stay, and cannot be changed.
    let mut window = Bench::window(Service::new());
    window.drop(Lost::Stopped);
    let view = window.model.settings();
    assert_eq!(view.groups.len(), 2);
    let switches = view.groups[1].rows.iter();
    let off = switches.filter(|row| row.off.is_some());
    assert_eq!(off.count(), 4);
}

/// Opened from a notification: the card, and the group it is in, wherever the user was.
#[test]
fn finding_a_card_opens_what_hides_it_and_brings_there() {
    let mut service = Service::new();
    let information = service.add(Level::Info, START);
    let closed = service.add(Level::High, START);
    service.close(closed, tripwarden_protocol::State::Resolved);
    // Before there is a connection, and in the first page of the list.
    let mut bench = Bench::with(Kind::Window, service);
    bench.user(UserAct::Find(information));
    bench.input(Input::Woken);
    bench.wait(SECOND);
    assert!(bench.card(information).details.is_some());
    assert_eq!(bench.informative(), [information]);

    // From another page: its details are read, which only the page of the findings has done.
    bench.show(Page::History);
    bench.user(UserAct::Find(closed));
    bench.wait(SECOND);
    assert_eq!(bench.details_read(), [information, closed]);
    assert_eq!(bench.closed(), [closed]);

    // Open already, in a group that was closed since.
    bench.user(UserAct::Group { open: false });
    assert!(bench.informative().is_empty());
    let sent = bench.sent.len();
    bench.user(UserAct::Find(information));
    assert_eq!(bench.informative(), [information]);
    assert!(bench.card(information).details.is_some());
    assert_eq!(bench.sent.len(), sent, "it was read already");
    let is_page = |one: &Request| matches!(one, Request::Findings { .. });
    assert_eq!(bench.count(is_page), 1);

    // The icon has no cards.
    let mut icon = Bench::ready(Kind::Tray, Service::new());
    let sent = icon.sent.len();
    icon.user(UserAct::Find(1));
    assert_eq!(icon.sent.len(), sent);
}
