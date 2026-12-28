//! The other places where a program can settle.

use tripwarden_core::Level::{High, Info, Review};
use tripwarden_core::{
    AutostartEntry, AutostartKind, Browser, BrowserExtension, Change, Engine, Event, EventKind,
    ExtensionSource, FileFacts, Finding, HostsEntry, IgnoreEntry, IgnoreScope, Level, ProcessKey,
    ProxyKind, ProxySetting, RuleId, Sha256, Signature, Subject, Timestamp, Unexamined, Weight,
    WinPath,
};
use tripwarden_rules::{Config, RulesEngine, hosts_entry_matters};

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

// --- Proxy --------------------------------------------------------------------------------------

const TOOL: &str = r"C:\Users\u\AppData\Roaming\net\proxy.exe";

fn proxy(kind: ProxyKind, value: &str, program: Option<&str>) -> ProxySetting {
    ProxySetting {
        kind,
        value: value.into(),
        local_program: program.map(WinPath::new),
    }
}

fn set(proxy: ProxySetting, change: Change) -> EventKind {
    EventKind::Proxy {
        change,
        proxy,
        suspects: Vec::new(),
    }
}

fn facts(path: &str, signature: Option<Signature>, unexamined: Option<Unexamined>) -> EventKind {
    EventKind::FileFacts {
        facts: FileFacts {
            path: WinPath::new(path),
            sha256: unexamined.is_none().then_some(Sha256([7; 32])),
            signature,
            from_internet: None,
            hidden: None,
            unexamined,
        },
    }
}

fn signed(path: &str) -> EventKind {
    let signer = "Example".into();
    facts(path, Some(Signature::Trusted { signer }), None)
}

fn unsigned(path: &str) -> EventKind {
    facts(path, Some(Signature::Unsigned), None)
}

fn local() -> ProxySetting {
    proxy(ProxyKind::Server, "127.0.0.1:8080", Some(TOOL))
}

fn medium_proxy() -> Option<(Level, Vec<(RuleId, Weight)>)> {
    Some((Review, vec![(RuleId::UnsignedProxy, Weight::Medium)]))
}

/// The findings as they stand after all the events.
fn play(events: Vec<EventKind>) -> Vec<Finding> {
    let mut bench = Bench::new();
    let mut live = std::collections::BTreeMap::new();
    for event in events {
        for finding in bench.send(event) {
            for old in &finding.supersedes {
                live.remove(old);
            }
            live.insert(finding.id, finding);
        }
    }
    live.into_values().collect()
}

#[test]
fn a_proxy_on_this_pc_run_by_an_unsigned_program() {
    for kind in [ProxyKind::Server, ProxyKind::Script] {
        let local = proxy(kind, "127.0.0.1:8080", Some(TOOL));
        for change in [Change::Added, Change::Present] {
            let found = play(vec![unsigned(TOOL), set(local.clone(), change)]);
            assert_eq!(judged(&found), medium_proxy());
            assert_eq!(found[0].clues[0].change, Some(change));
            assert_eq!(found[0].files[0].path, WinPath::new(TOOL));
            // What is known about the program may come later.
            let later = play(vec![set(local.clone(), change), unsigned(TOOL)]);
            assert_eq!(judged(&later), medium_proxy());
        }
        // Signed, not yet looked at, or elsewhere: a proxy by itself is nothing.
        assert_eq!(
            play(vec![signed(TOOL), set(local.clone(), Change::Added)]),
            []
        );
        assert_eq!(play(vec![set(local.clone(), Change::Added)]), []);
        let elsewhere = proxy(kind, "proxy.example.invalid:8080", None);
        assert_eq!(
            play(vec![unsigned(TOOL), set(elsewhere, Change::Added)]),
            []
        );
        // Removed before anything was known.
        let events = vec![
            set(local.clone(), Change::Added),
            set(local.clone(), Change::Removed),
            unsigned(TOOL),
        ];
        assert_eq!(play(events), []);
    }
}

#[test]
fn a_proxy_program_that_cannot_be_examined_until_it_is() {
    let held = facts(TOOL, None, Some(Unexamined::TooLarge));
    let found = play(vec![held.clone(), set(local(), Change::Added)]);
    assert_eq!(judged(&found), medium_proxy());
    // Its signature, read later, disproves what was presumed.
    let cleared = play(vec![held, set(local(), Change::Added), signed(TOOL)]);
    assert_eq!(cleared[0].level, Info);
}

#[test]
fn a_proxy_joins_the_other_clues_about_its_program() {
    let autostart = EventKind::Autostart {
        change: Change::Added,
        entry: AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKCU\Run".into(),
            name: "Net".into(),
            command: TOOL.into(),
            target: Some(WinPath::new(TOOL)),
        },
        suspects: Vec::new(),
    };
    let start = EventKind::ProcessStarted {
        process: ProcessKey {
            pid: 7,
            started: Timestamp(T0),
        },
        parent: None,
        image: Some(WinPath::new(r"C:\Users\u\AppData\Local\Temp\x\proxy.exe")),
        command_line: None,
    };
    let temp = r"C:\Users\u\AppData\Local\Temp\x\proxy.exe";
    let there = proxy(ProxyKind::Server, "localhost:8080", Some(temp));
    let entry = set(local(), Change::Added);
    for (events, rule) in [
        (
            vec![unsigned(TOOL), autostart.clone(), entry.clone()],
            RuleId::AutostartUnsigned,
        ),
        (
            vec![unsigned(TOOL), entry, autostart],
            RuleId::AutostartUnsigned,
        ),
        (
            vec![
                unsigned(temp),
                start.clone(),
                set(there.clone(), Change::Added),
            ],
            RuleId::UnsignedUnusualFolder,
        ),
        (
            vec![unsigned(temp), set(there, Change::Added), start],
            RuleId::UnsignedUnusualFolder,
        ),
    ] {
        let found = play(events);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].level, High);
        let mut rules: Vec<RuleId> = found[0].clues.iter().map(|clue| clue.rule).collect();
        rules.sort();
        let mut expected = vec![rule, RuleId::UnsignedProxy];
        expected.sort();
        assert_eq!(rules, expected);
    }
}

#[test]
fn a_proxy_is_followed_and_ignored_as_one_item() {
    let other = r"C:\Users\u\AppData\Roaming\net\other.exe";
    let moved = proxy(ProxyKind::Server, "127.0.0.1:8080", Some(other));
    let mut bench = Bench::new();
    bench.send(unsigned(TOOL));
    bench.send(unsigned(other));
    let first = bench.send(set(local(), Change::Present));
    assert_eq!(first[0].clues[0].subject, Subject::Proxy(local()));
    assert!(bench.send(set(local(), Change::Present)).is_empty());
    // Another program behind the same address takes its place.
    let changed = bench.send(set(moved.clone(), Change::Added));
    assert_eq!(changed[0].id, first[0].id);
    assert_eq!(changed[0].clues.len(), 1);
    assert_eq!(changed[0].clues[0].subject, Subject::Proxy(moved.clone()));

    let config = Config {
        ignored: vec![IgnoreEntry {
            rule: RuleId::UnsignedProxy,
            scope: IgnoreScope::Proxy(local()),
        }],
        ..Config::default()
    };
    let mut bench = Bench::with(config);
    bench.send(unsigned(TOOL));
    bench.send(unsigned(other));
    assert!(bench.send(set(local(), Change::Added)).is_empty());
    assert_eq!(bench.send(set(moved, Change::Added)).len(), 1);
}

#[test]
fn only_the_latest_proxies_wait_for_facts_and_long_values_are_shortened() {
    let mut bench = Bench::new();
    let program = |n: usize| format!(r"C:\Users\u\AppData\Roaming\net\{n}.exe");
    for n in 0..100 {
        let entry = proxy(
            ProxyKind::Server,
            &format!("127.0.0.1:{n}"),
            Some(&program(n)),
        );
        bench.send(set(entry, Change::Added));
    }
    assert!(bench.send(unsigned(&program(0))).is_empty());
    assert_eq!(bench.send(unsigned(&program(99))).len(), 1);

    let long = "127.0.0.1:1;".repeat(10_000);
    let entry = proxy(ProxyKind::Server, &long, Some(TOOL));
    let found = play(vec![unsigned(TOOL), set(entry, Change::Added)]);
    let Subject::Proxy(kept) = &found[0].clues[0].subject else {
        panic!("{found:?}");
    };
    assert!(kept.value.chars().count() <= 2_049);
}

// --- The hosts file -----------------------------------------------------------------------------

fn line(address: &str, host: &str) -> HostsEntry {
    HostsEntry {
        address: address.into(),
        host: host.into(),
    }
}

fn written(entry: HostsEntry, change: Change) -> EventKind {
    EventKind::Hosts {
        change,
        entry,
        suspects: Vec::new(),
    }
}

const BLOCKS: [&str; 6] = [
    "0.0.0.0",
    "127.0.0.1",
    "127.0.0.53",
    "::",
    "::1",
    "::ffff:127.0.0.1",
];
const ELSEWHERE: [&str; 4] = [
    "203.0.113.7",
    "192.168.1.10",
    "2001:db8::7",
    "not-an-address",
];

#[test]
fn only_lines_about_security_updates_and_banks_matter() {
    let security = ["kaspersky.com", "www.VirusTotal.com.", "wdcp.microsoft.com"];
    let updates = [
        "windowsupdate.com",
        "ctldl.windowsupdate.com",
        "update.googleapis.com",
    ];
    let banks = [
        "intesasanpaolo.com",
        "www.paypal.com",
        "particulares.bancosantander.es",
    ];
    let others = [
        "ads.example.invalid",
        "localhost",
        "google.com",
        "microsoft.com",
        // Look-alikes: only whole labels count.
        "notkaspersky.com",
        "kaspersky.com.example.invalid",
        "kaspersky.co",
        "kaspersk\u{443}.com",
        "xpaypal.com",
        "",
        ".",
    ];
    for address in BLOCKS {
        for host in security.into_iter().chain(updates) {
            assert!(
                hosts_entry_matters(&line(address, host)),
                "{address} {host}"
            );
        }
        // Lists that block advertisements and trackers may name banks' own.
        for host in banks.into_iter().chain(others) {
            assert!(
                !hosts_entry_matters(&line(address, host)),
                "{address} {host}"
            );
        }
    }
    for address in ELSEWHERE {
        for host in security.into_iter().chain(updates).chain(banks) {
            assert!(
                hosts_entry_matters(&line(address, host)),
                "{address} {host}"
            );
        }
        for host in others {
            assert!(
                !hosts_entry_matters(&line(address, host)),
                "{address} {host}"
            );
        }
    }
    let long = format!("{}.kaspersky.com", "a.".repeat(200));
    assert!(
        !hosts_entry_matters(&line("0.0.0.0", &long)),
        "no such name"
    );
}

#[test]
fn a_line_that_matters_is_a_medium_clue_and_the_others_nothing() {
    let medium = Some((Review, vec![(RuleId::HostsRedirect, Weight::Medium)]));
    for change in [Change::Added, Change::Present] {
        let found = play(vec![written(line("203.0.113.7", "PayPal.com."), change)]);
        assert_eq!(judged(&found), medium);
        // As it is compared, so that ignoring it keeps working.
        let kept = Subject::Hosts(line("203.0.113.7", "paypal.com"));
        assert_eq!(found[0].clues[0].subject, kept);
        assert_eq!(found[0].clues[0].change, Some(change));
    }
    let ordinary = line("0.0.0.0", "ads.example.invalid");
    assert_eq!(play(vec![written(ordinary, Change::Present)]), []);
}

#[test]
fn a_flood_of_lines_leaves_one_clue_for_a_site_and_hides_no_other() {
    let mut events: Vec<EventKind> = (0..50_000)
        .map(|n| line("0.0.0.0", &format!("a{n}.kaspersky.com")))
        .chain((0..50_000).map(|n| line("0.0.0.0", &format!("a{n}.example.invalid"))))
        .map(|entry| written(entry, Change::Present))
        .collect();
    events.push(written(
        line("203.0.113.7", "a.kaspersky.com"),
        Change::Present,
    ));
    events.push(written(
        line("203.0.113.7", "intesasanpaolo.com"),
        Change::Present,
    ));
    let found = play(events);
    let mut lines: Vec<&Subject> = found
        .iter()
        .flat_map(|finding| &finding.clues)
        .map(|clue| &clue.subject)
        .collect();
    assert_eq!(lines.len(), 3, "{lines:?}");
    lines.retain(|subject| **subject == Subject::Hosts(line("203.0.113.7", "intesasanpaolo.com")));
    assert_eq!(lines.len(), 1);
}

#[test]
fn a_line_is_followed_and_ignored_as_one_item() {
    let first = line("0.0.0.0", "www.avast.com");
    let second = line("0.0.0.0", "files.avast.com");
    let mut bench = Bench::new();
    let send =
        |bench: &mut Bench, entry: &HostsEntry, change| bench.send(written(entry.clone(), change));
    assert_eq!(send(&mut bench, &first, Change::Present).len(), 1);
    assert!(send(&mut bench, &first, Change::Present).is_empty());
    assert!(send(&mut bench, &first, Change::Removed).is_empty());
    assert_eq!(send(&mut bench, &first, Change::Added).len(), 1);

    let ignored = IgnoreEntry {
        rule: RuleId::HostsRedirect,
        scope: IgnoreScope::Hosts(first.clone()),
    };
    let config = Config {
        ignored: vec![ignored.clone()],
        ..Config::default()
    };
    let mut bench = Bench::with(config);
    assert!(send(&mut bench, &line("0.0.0.0", "WWW.Avast.com"), Change::Added).is_empty());
    // Another line, or the same name sent elsewhere, is not what was ignored.
    assert_eq!(send(&mut bench, &second, Change::Added).len(), 1);

    // Ignoring the line that stands for a site must not silence the others.
    let mut bench = Bench::new();
    send(&mut bench, &first, Change::Present);
    bench.engine.set_ignored(vec![ignored]);
    let shown = send(&mut bench, &second, Change::Present);
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].clues.len(), 1);
    assert_eq!(shown[0].clues[0].subject, Subject::Hosts(second));
}
