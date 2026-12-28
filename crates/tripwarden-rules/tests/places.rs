//! The other places where a program can settle.

use tripwarden_core::Level::{Info, Review};
use tripwarden_core::{
    Browser, BrowserExtension, Change, Engine, Event, EventKind, ExtensionSource, Finding,
    IgnoreEntry, IgnoreScope, Level, RuleId, Subject, Timestamp, Weight,
};
use tripwarden_rules::{Config, RulesEngine};

const T0: i64 = 1_700_000_000_000;

struct Bench {
    engine: RulesEngine,
    at: i64,
}

impl Bench {
    fn new() -> Self {
        Self::with(Config::default())
    }

    fn with(config: Config) -> Self {
        Self {
            engine: RulesEngine::new(config),
            at: T0,
        }
    }

    fn send(&mut self, kind: EventKind) -> Vec<Finding> {
        self.at += 1_000;
        self.engine.observe(&Event {
            at: Timestamp(self.at),
            kind,
        })
    }
}

/// The level and the weights of the only finding, or nothing.
fn judged(findings: &[Finding]) -> Option<(Level, Vec<(RuleId, Weight)>)> {
    assert!(findings.len() <= 1, "{findings:?}");
    findings.first().map(|finding| {
        assert!(finding.actions.is_empty(), "nothing can be undone yet");
        let clues = finding.clues.iter().map(|c| (c.rule, c.weight)).collect();
        (finding.level, clues)
    })
}

// --- Browser extensions -------------------------------------------------------------------------

const CHROME_STORE: &str = "https://clients2.google.com/service/update2/crx";
const EDGE_STORE: &str = "https://edge.microsoft.com/extensionwebstorebase/v1/crx";

fn extension(browser: Browser, source: ExtensionSource, url: Option<&str>) -> BrowserExtension {
    BrowserExtension {
        browser,
        id: "abcdefghijklmnopabcdefghijklmnop".into(),
        source,
        update_url: url.map(Into::into),
    }
}

fn installed(extension: BrowserExtension, change: Change, managed: Option<bool>) -> EventKind {
    EventKind::BrowserExtension {
        change,
        extension,
        managed,
        suspects: Vec::new(),
    }
}

fn judge_extension(
    browser: Browser,
    source: ExtensionSource,
    url: Option<&str>,
    managed: Option<bool>,
) -> Option<(Level, Vec<(RuleId, Weight)>)> {
    let event = installed(extension(browser, source, url), Change::Added, managed);
    judged(&Bench::new().send(event))
}

#[test]
fn a_policy_forces_an_extension_only_an_organisation_would() {
    use ExtensionSource::Policy;
    let medium = Some((Review, vec![(RuleId::OutsideExtension, Weight::Medium)]));
    for browser in [Browser::Chrome, Browser::Edge, Browser::Firefox] {
        // Even from the store: a home PC has no policy.
        for url in [None, Some(CHROME_STORE)] {
            assert_eq!(judge_extension(browser, Policy, url, Some(false)), medium);
        }
        // On a managed PC, or when it is not known, it is the organisation's business.
        for managed in [Some(true), None] {
            let url = Some("https://ext.invalid/u");
            assert_eq!(judge_extension(browser, Policy, url, managed), None);
        }
    }
}

#[test]
fn a_registry_or_file_extension_needs_a_reason() {
    use Browser::{Chrome, Edge, Firefox};
    let weak = Some((Info, vec![(RuleId::OutsideExtension, Weight::Weak)]));
    let own = [
        (Chrome, CHROME_STORE),
        (
            Chrome,
            "HTTPS://Clients2.Google.Com./service/update2/crx?x=1",
        ),
        (Edge, EDGE_STORE),
        // Edge takes extensions of the Chrome store too.
        (Edge, CHROME_STORE),
        (
            Firefox,
            "https://addons.mozilla.org/firefox/downloads/a.xpi",
        ),
    ];
    let foreign = [
        (Chrome, "https://ext.invalid/update"),
        (Chrome, EDGE_STORE),
        (Chrome, "http://clients2.google.com/service/update2/crx"),
        (
            Chrome,
            "https://clients2.google.com.ext.invalid/service/update2/crx",
        ),
        (
            Chrome,
            "https://clients2.google.com@ext.invalid/service/update2/crx",
        ),
        (
            Chrome,
            "https://ext.invalid\\@clients2.google.com/service/update2/crx",
        ),
        (
            Chrome,
            "https://clients2.google.com:8443/service/update2/crx",
        ),
        (Edge, "https://addons.mozilla.org/x"),
        (Firefox, CHROME_STORE),
    ];
    for source in [ExtensionSource::Registry, ExtensionSource::File] {
        // Whoever manages the PC.
        for managed in [Some(true), Some(false), None] {
            assert_eq!(judge_extension(Chrome, source, None, managed), None);
            for (browser, url) in own {
                let found = judge_extension(browser, source, Some(url), managed);
                assert_eq!(found, None, "{url}");
            }
            for (browser, url) in foreign {
                let found = judge_extension(browser, source, Some(url), managed);
                assert_eq!(found, weak, "{url}");
            }
        }
    }
}

#[test]
fn an_extension_is_followed_and_ignored_as_one_item() {
    let forced = extension(Browser::Chrome, ExtensionSource::Policy, Some(CHROME_STORE));
    let mut bench = Bench::new();
    let send = |bench: &mut Bench, extension: &BrowserExtension, change| {
        bench.send(installed(extension.clone(), change, Some(false)))
    };
    let first = send(&mut bench, &forced, Change::Present);
    assert_eq!(first[0].clues[0].change, Some(Change::Present));
    assert_eq!(
        first[0].clues[0].subject,
        Subject::Extension(forced.clone())
    );
    // Listed again at the next start.
    assert!(send(&mut bench, &forced, Change::Present).is_empty());

    // Another address for the same extension takes the place of the first in the same finding.
    let moved = BrowserExtension {
        update_url: Some("https://ext.invalid/u".into()),
        ..forced.clone()
    };
    let changed = send(&mut bench, &moved, Change::Added);
    assert_eq!(changed[0].id, first[0].id);
    assert_eq!(changed[0].clues.len(), 1);
    assert_eq!(
        changed[0].clues[0].subject,
        Subject::Extension(moved.clone())
    );

    // Removed and added again is news.
    assert!(send(&mut bench, &moved, Change::Removed).is_empty());
    assert_eq!(send(&mut bench, &moved, Change::Added).len(), 1);

    let config = Config {
        ignored: vec![IgnoreEntry {
            rule: RuleId::OutsideExtension,
            scope: IgnoreScope::Extension(forced.clone()),
        }],
        ..Config::default()
    };
    let mut bench = Bench::with(config);
    let upper = BrowserExtension {
        id: forced.id.to_uppercase(),
        ..forced.clone()
    };
    assert!(send(&mut bench, &upper, Change::Added).is_empty());
    // The same id that now comes from elsewhere is not what was ignored.
    assert_eq!(send(&mut bench, &moved, Change::Added).len(), 1);
}

#[test]
fn a_long_text_of_an_extension_is_shortened_after_it_is_judged() {
    let long = "a".repeat(100_000);
    let mut forced = extension(Browser::Chrome, ExtensionSource::File, None);
    forced.id = long.clone();
    forced.update_url = Some(format!("https://ext.invalid/{long}"));
    let found = Bench::new().send(installed(forced, Change::Added, None));
    let Subject::Extension(kept) = &found[0].clues[0].subject else {
        panic!("{found:?}");
    };
    assert!(kept.id.chars().count() <= 129);
    assert!(kept.update_url.as_ref().unwrap().chars().count() <= 2_049);
}
