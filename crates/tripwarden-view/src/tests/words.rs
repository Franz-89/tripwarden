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
        window.user(UserAct::OpenCard(id));
        screens.push(screen(&window.model));
    }
    for tab in [Tab::History, Tab::Quarantine, Tab::Ignored, Tab::Settings] {
        window.show(tab);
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
    let last = &screens[screens.len() - 2];
    let mut kinds: Vec<&str> = last.ignored.rows.iter().map(|row| &*row.what).collect();
    kinds.sort_unstable();
    kinds.dedup();
    assert!(kinds.len() >= 8, "{kinds:?}");
    assert!(!last.history.rows.is_empty() && !last.quarantine.rows.is_empty());
    assert_eq!(last.findings.main.len(), 2);
    assert!(
        !last.findings.main[0]
            .details
            .as_ref()
            .unwrap()
            .timeline
            .is_empty()
    );
    assert_eq!(alerts.len(), 3);
}

/// What the two programs say about the same setting must not differ.
#[test]
fn a_setting_has_one_name() {
    use tripwarden_protocol::{Setting, Settings};
    for language in [Language::Italian, Language::English] {
        let words = &crate::words::words(language).settings;
        let settings = Model::new(Kind::Window, context(language))
            .settings()
            .settings;
        let names: Vec<String> = settings.into_iter().map(|setting| setting.name).collect();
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
        assert!(all.contains(&names[2]), "{all}");
    }
}
