//! Every text that the window and the icon show, to look at all of them at once.

use tripwarden_core::{Finding, IgnoreEntry, Level, Timestamp};
use tripwarden_protocol::{IgnoredItem, QuarantinedItem, Run};

use super::service::Service;
use super::*;
use crate::lines::scope;

/// The screens of a window, and the alerts of an icon, that go through every page with these
/// things in them.
pub fn shown(
    language: Language,
    finding: &Finding,
    run: &Run,
    item: &QuarantinedItem,
) -> (Vec<Screen>, Vec<Alert>) {
    let mut service = Service::new();
    for level in [Level::Info, Level::Review, Level::High] {
        let level = Finding {
            level,
            ..finding.clone()
        };
        service.add_finding(level);
    }
    service.runs.push(run.clone());
    service.quarantine.push(item.clone());
    let scopes = finding.clues.iter().flat_map(|clue| {
        let scopes = [false, true].map(|folder| scope(finding, clue, folder));
        scopes.into_iter().flatten().map(|scope| IgnoreEntry {
            rule: clue.rule,
            scope,
        })
    });
    let ignored = scopes.zip(1..).map(|(entry, item)| IgnoredItem {
        item,
        added: Timestamp(START),
        entry,
    });
    service.ignored = ignored.collect();

    let start = |kind, service| {
        let mut bench = Bench::with(kind, service);
        bench.model = Model::new(kind, context(language));
        bench
    };
    let mut icon = Service::new();
    icon.add_finding(finding.clone());
    let mut icon = start(Kind::Tray, icon);
    icon.input(Input::Woken);
    let another = icon.service.add_finding(finding.clone());
    icon.news(icon.service.news(another));
    icon.wait(600 * SECOND);
    icon.reachable = Err(Lost::Stopped);
    icon.drop(Lost::Stopped);
    icon.wait(600 * SECOND);

    let mut window = start(Kind::Window, service);
    let mut screens = vec![screen(&window.model)];
    window.input(Input::Woken);
    for id in 1..=3 {
        window.open(id);
        screens.push(screen(&window.model));
    }
    for tab in PAGES {
        window.show(tab);
        let cards: Vec<u64> = window
            .model
            .screen(tab)
            .page
            .cards()
            .map(|card| card.id)
            .collect();
        for card in cards {
            window.open_on(tab, card, true);
            screens.push(screen(&window.model));
        }
        screens.push(screen(&window.model));
    }
    window.drop(Lost::Stopped);
    screens.push(screen(&window.model));
    screens.push(screen(&icon.model));
    let alerts = icon.alerts.into_iter().map(|(_, alert)| alert);
    (screens, alerts.collect())
}

#[test]
fn every_kind_of_thing_ignored_and_every_page_is_among_what_is_looked_at() {
    let finding = crate::decision_tests::finding();
    let run = crate::decision_tests::run();
    let item = crate::decision_tests::held();
    let (screens, alerts) = shown(Language::English, &finding, &run, &item);
    let last = &screens[screens.len() - 2].pages;
    let cards: Vec<Vec<&CardView>> = last
        .iter()
        .map(|page| page.page.cards().collect())
        .collect();
    let [findings, history, quarantine, _, ignored] = &cards[..] else {
        panic!();
    };
    // By the words before the name.
    let kinds = ignored
        .iter()
        .map(|card| card.title.split('“').next().unwrap());
    let mut kinds: Vec<&str> = kinds.collect();
    kinds.sort_unstable();
    kinds.dedup();
    assert!(kinds.len() >= 8, "{kinds:?}");
    assert_eq!((findings.len(), history.len(), quarantine.len()), (3, 1, 1));
    assert!(findings.iter().any(|card| card.buttons.len() > 4));
    assert_eq!(alerts.len(), 3);
}

/// What the two programs say about the same setting must not differ.
#[test]
fn a_setting_has_one_name() {
    use tripwarden_protocol::{Setting, Settings};
    for language in [Language::Italian, Language::English] {
        let words = &crate::words::words(language).settings;
        let mut window = Bench::window(Service::new());
        window.input(Input::Reader(context(language)));
        let groups = window.model.settings().groups;
        let rows = groups[1].rows.iter();
        let names: Vec<String> = rows.map(|row| row.title.clone()).collect();
        assert_eq!(names[0], words.observe_only);
        assert_eq!(names[3], words.script_logging);
        let fresh = crate::Fresh::Settings(Settings {
            observe_only: false,
            full_script_logging: false,
            hash_lists: false,
            yara_rules: false,
        });
        let decision = Decision::Set(Setting::HashLists(true));
        let asked = crate::confirmation(&decision, &fresh, language);
        let all = serde_json::to_string(&asked).unwrap();
        assert!(all.contains(&names[1]), "{all}");
    }
}
