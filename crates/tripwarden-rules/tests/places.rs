//! The other places where a program can settle.

use tripwarden_core::Level::{High, Info, Review};
use tripwarden_core::{
    Action, AnalysisOutcome, AutostartEntry, AutostartKind, Browser, BrowserExtension,
    BrowserShortcut, Change, Engine, Event, EventKind, ExtensionSource, FileAnalysis, FileFacts,
    Finding, HostsEntry, IgnoreEntry, IgnoreScope, KnownMalware, Level, MalwareSource, ProcessKey,
    ProxyKind, ProxySetting, RuleId, Sha256, Signature, Subject, Timestamp, Unexamined, UserScope,
    Weight, WinPath,
};
use tripwarden_rules::{Config, RulesEngine, hosts_entry_matters};

const T0: i64 = 1_700_000_000_000;
/// What a shortened text carries besides its beginning.
const KEPT_MORE: usize = 73;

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
        scope: Default::default(),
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
    assert!(kept.id.chars().count() <= 128 + KEPT_MORE);
    assert!(kept.update_url.as_ref().unwrap().chars().count() <= 2_048 + KEPT_MORE);
}

// --- Proxy --------------------------------------------------------------------------------------

const TOOL: &str = r"C:\Users\u\AppData\Roaming\net\proxy.exe";

fn proxy(kind: ProxyKind, value: &str, program: Option<&str>) -> ProxySetting {
    ProxySetting {
        scope: Default::default(),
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
            real_path: None,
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
    // Another program behind the same address is another item.
    let changed = bench.send(set(moved.clone(), Change::Added));
    assert_eq!(changed.len(), 1);
    assert_ne!(changed[0].id, first[0].id);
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
    assert!(kept.value.chars().count() <= 2_048 + KEPT_MORE);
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

// --- Browser shortcuts --------------------------------------------------------------------------

const CHROME: &str = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
const FIREFOX: &str = r"C:\Program Files\Mozilla Firefox\firefox.exe";
const LNK: &str = r"C:\Users\u\Desktop\Google Chrome.lnk";

fn shortcut(target: &str, arguments: &str) -> BrowserShortcut {
    BrowserShortcut {
        scope: Default::default(),
        path: WinPath::new(LNK),
        target: WinPath::new(target),
        arguments: arguments.into(),
    }
}

fn saved(shortcut: BrowserShortcut, change: Change) -> EventKind {
    EventKind::Shortcut {
        change,
        shortcut,
        suspects: Vec::new(),
    }
}

/// The level, the weight and the reason a shortcut gives.
fn reason(target: &str, arguments: &str) -> Option<(Level, Weight, String)> {
    let event = saved(shortcut(target, arguments), Change::Present);
    let found = Bench::new().send(event);
    judged(&found).map(|(level, clues)| {
        assert_eq!(clues[0].0, RuleId::BrowserShortcut);
        (level, clues[0].1, found[0].clues[0].detail.clone().unwrap())
    })
}

#[test]
fn an_option_that_takes_the_defences_away_is_a_medium_clue() {
    for (arguments, option) in [
        (
            r#"--load-extension="C:\Users\u\AppData\x y""#,
            "--load-extension",
        ),
        (r#""--Load-Extension=C:\x""#, "--load-extension"),
        ("-load-extension=x", "--load-extension"),
        ("/load-extension=x", "--load-extension"),
        (
            "--profile-directory=Default --disable-web-security",
            "--disable-web-security",
        ),
        ("--proxy-server=203.0.113.7:8080", "--proxy-server"),
        ("--proxy-pac-url=http://x.invalid/a.pac", "--proxy-pac-url"),
        (
            r#"--host-resolver-rules="MAP * 203.0.113.7""#,
            "--host-resolver-rules",
        ),
        ("--remote-debugging-port=9222", "--remote-debugging-port"),
        ("--ignore-certificate-errors", "--ignore-certificate-errors"),
        ("--no-sandbox", "--no-sandbox"),
        ("http://x.invalid/ --no-sandbox", "--no-sandbox"),
    ] {
        let expected = Some((Review, Weight::Medium, option.to_owned()));
        assert_eq!(reason(CHROME, arguments), expected, "{arguments}");
    }
    // A profile option without a name does not swallow the option after it.
    let found = reason(FIREFOX, "-P -start-debugger-server 6000").unwrap();
    assert_eq!(found.2, "--start-debugger-server");
}

#[test]
fn an_address_added_to_a_browser_is_a_weak_clue() {
    for (target, arguments, address) in [
        (CHROME, "http://x.invalid/start", "http://x.invalid/start"),
        (
            CHROME,
            r#"--profile-directory=Default "HTTPS://x.invalid""#,
            "HTTPS://x.invalid",
        ),
        (CHROME, "www.x.invalid", "www.x.invalid"),
        (CHROME, "x.invalid/landing?a=1", "x.invalid/landing?a=1"),
        (CHROME, "data:text/html,hello", "data:text/html,hello"),
        // What a browser still opens.
        (CHROME, "x.invalid.", "x.invalid."),
        (CHROME, "203.0.113.7/landing", "203.0.113.7/landing"),
        (CHROME, "x.xn--p1ai", "x.xn--p1ai"),
        (FIREFOX, "-url x.invalid", "x.invalid"),
        (FIREFOX, "-new-tab https://x.invalid", "https://x.invalid"),
        (
            r"C:\Program Files\Internet Explorer\iexplore.exe",
            "x.invalid:80",
            "x.invalid:80",
        ),
    ] {
        let expected = Some((Info, Weight::Weak, address.to_owned()));
        assert_eq!(reason(target, arguments), expected, "{arguments}");
    }
}

#[test]
fn ordinary_options_and_other_programs_say_nothing() {
    for (target, arguments) in [
        (CHROME, ""),
        (CHROME, r#"--profile-directory="Profile 1""#),
        (CHROME, "--app=https://mail.example.invalid"),
        (CHROME, "--profile-directory=Default --app-id=abcdefgh"),
        (
            CHROME,
            r#"--incognito --start-maximized --user-data-dir="C:\dev\a.b""#,
        ),
        (CHROME, "%1"),
        (CHROME, r"C:\Users\u\Documents\report.html"),
        (CHROME, "C:/Users/u/page.html"),
        (CHROME, "report.pdf"),
        (CHROME, "file:///C:/docs/index.html"),
        (FIREFOX, "-P john.smith -no-remote"),
        (FIREFOX, r#"-profile "D:\firefox.profile""#),
        (FIREFOX, "-private-window"),
        (r"C:\Tools\notes.exe", "--no-sandbox http://x.invalid"),
    ] {
        assert_eq!(reason(target, arguments), None, "{arguments}");
    }
}

#[test]
fn a_shortcut_is_judged_whole_then_followed_and_ignored_as_one_item() {
    let padded = format!("--a={} --load-extension=x", "a".repeat(100_000));
    let found = play(vec![saved(shortcut(CHROME, &padded), Change::Added)]);
    assert_eq!(
        found[0].clues[0].detail.as_deref(),
        Some("--load-extension")
    );
    let Subject::Shortcut(kept) = &found[0].clues[0].subject else {
        panic!("{found:?}");
    };
    assert!(kept.arguments.chars().count() <= 2_048 + KEPT_MORE);
    let long = format!("http://x.invalid/{}", "a".repeat(100_000));
    let found = play(vec![saved(shortcut(CHROME, &long), Change::Added)]);
    assert!(found[0].clues[0].detail.as_ref().unwrap().chars().count() <= 201);

    let first = shortcut(CHROME, "http://a.invalid");
    let second = shortcut(CHROME, "--no-sandbox");
    let mut bench = Bench::new();
    let send = |bench: &mut Bench, shortcut: &BrowserShortcut, change| {
        bench.send(saved(shortcut.clone(), change))
    };
    let shown = send(&mut bench, &first, Change::Present);
    assert_eq!(shown[0].clues[0].subject, Subject::Shortcut(first.clone()));
    assert!(send(&mut bench, &first, Change::Present).is_empty());
    let changed = send(&mut bench, &second, Change::Added);
    assert_eq!(changed[0].id, shown[0].id);
    assert_eq!(changed[0].clues.len(), 1);
    assert_eq!(
        changed[0].clues[0].subject,
        Subject::Shortcut(second.clone())
    );
    assert!(send(&mut bench, &second, Change::Removed).is_empty());
    assert_eq!(send(&mut bench, &second, Change::Added).len(), 1);

    let config = Config {
        ignored: vec![IgnoreEntry {
            rule: RuleId::BrowserShortcut,
            scope: IgnoreScope::Shortcut(first.clone()),
        }],
        ..Config::default()
    };
    let mut bench = Bench::with(config);
    assert!(send(&mut bench, &first, Change::Added).is_empty());
    assert_eq!(send(&mut bench, &second, Change::Added).len(), 1);
}

/// Between two starts of the collector, a change arrives as one more addition.
#[test]
fn another_content_added_where_one_was_added_takes_its_place() {
    let cases = [
        (
            installed(
                extension(Browser::Chrome, ExtensionSource::Policy, None),
                Change::Added,
                Some(false),
            ),
            installed(
                extension(Browser::Chrome, ExtensionSource::Policy, Some(CHROME_STORE)),
                Change::Added,
                Some(false),
            ),
        ),
        (
            saved(shortcut(CHROME, "http://a.invalid"), Change::Added),
            saved(shortcut(CHROME, "--no-sandbox"), Change::Added),
        ),
    ];
    for (first, second) in cases {
        let mut bench = Bench::new();
        let shown = bench.send(first);
        let changed = bench.send(second.clone());
        assert_eq!(changed.len(), 1, "{second:?}");
        assert_eq!(changed[0].id, shown[0].id);
        assert_eq!(changed[0].clues.len(), 1);
        assert_ne!(changed[0].clues[0].subject, shown[0].clues[0].subject);
        assert!(bench.send(second).is_empty());
    }
}

#[test]
fn quoting_tricks_do_not_hide_an_option_of_a_shortcut() {
    let hidden = [
        r#"--x=\" --load-extension=C:\evil"#,
        r"' --load-extension=C:\evil",
        r#"" --load-extension=C:\evil""#,
        "\t\"\t--load-extension=C:\\evil",
        r#""" --load-extension=C:\evil"#,
        // Three quotes in a row are one of the text, and leave what follows unquoted.
        r#""x"" --load-extension=C:\evil "y"#,
        r#"--x=\\\" --load-extension=C:\evil"#,
        r#"a"b c"d --load-extension=C:\evil"#,
    ];
    for arguments in hidden {
        let found = reason(CHROME, arguments).map(|(_, _, reason)| reason);
        assert_eq!(found.as_deref(), Some("--load-extension"), "{arguments:?}");
    }
    // Inside quotes it is part of another argument, and Windows gives it as such.
    for arguments in [
        r#""x --load-extension=C:\evil""#,
        r#"--app="a \" --load-extension=C:\evil""#,
    ] {
        assert_eq!(reason(CHROME, arguments), None, "{arguments:?}");
    }
}

#[test]
fn what_becomes_harmless_counts_as_removed() {
    let weak_extension = |url| {
        let found = extension(Browser::Chrome, ExtensionSource::Registry, Some(url));
        installed(found, Change::Added, None)
    };
    let served = |program| {
        set(
            proxy(ProxyKind::Server, "127.0.0.1:8080", program),
            Change::Added,
        )
    };
    let started = |arguments| saved(shortcut(CHROME, arguments), Change::Added);
    let good = r"C:\Program Files\Filter\filter.exe";
    let cases = [
        (
            weak_extension("https://ext.invalid/u"),
            weak_extension(CHROME_STORE),
        ),
        // Nobody serves it any more, or a signed program does.
        (served(Some(TOOL)), served(None)),
        (served(Some(TOOL)), served(Some(good))),
        (
            started("--no-sandbox"),
            started("--profile-directory=Default"),
        ),
    ];
    for (bad, harmless) in cases {
        let mut bench = Bench::new();
        bench.send(unsigned(TOOL));
        bench.send(signed(good));
        assert!(!bench.send(bad.clone()).is_empty(), "{bad:?}");
        bench.send(harmless);
        assert!(!bench.send(bad.clone()).is_empty(), "back: {bad:?}");
    }
}

#[test]
fn a_signature_read_later_also_makes_a_proxy_harmless() {
    let good = r"C:\Program Files\Filter\filter.exe";
    let served = |program| {
        set(
            proxy(ProxyKind::Server, "h:1", Some(program)),
            Change::Added,
        )
    };
    let mut bench = Bench::new();
    bench.send(unsigned(TOOL));
    assert!(!bench.send(served(TOOL)).is_empty());
    bench.send(served(good));
    bench.send(signed(good));
    assert!(!bench.send(served(TOOL)).is_empty());
}

#[test]
fn a_policy_on_a_pc_that_may_be_managed_is_not_a_removal() {
    let forced = |managed| {
        let found = extension(Browser::Edge, ExtensionSource::Policy, None);
        installed(found, Change::Added, managed)
    };
    let mut bench = Bench::new();
    assert!(!bench.send(forced(Some(false))).is_empty());
    assert!(bench.send(forced(None)).is_empty());
    assert!(bench.send(forced(Some(false))).is_empty());
}

// --- A hosts file that was not read --------------------------------------------------------------

fn unread(change: Change, reason: Unexamined, suspects: Vec<ProcessKey>) -> EventKind {
    EventKind::HostsUnread {
        change,
        reason,
        suspects,
    }
}

#[test]
fn a_hosts_file_that_cannot_be_read_is_said() {
    let cases = [
        (Unexamined::TooLarge, Review, Weight::Medium),
        (Unexamined::Held, Info, Weight::Weak),
        (Unexamined::Unreadable, Info, Weight::Weak),
    ];
    for (reason, level, weight) in cases {
        let found = Bench::new().send(unread(Change::Present, reason, Vec::new()));
        assert_eq!(
            judged(&found),
            Some((level, vec![(RuleId::UnreadHosts, weight)]))
        );
        assert_eq!(found[0].clues[0].subject, Subject::HostsUnread(reason));
    }

    let mut bench = Bench::new();
    let held = unread(Change::Added, Unexamined::Held, Vec::new());
    assert!(!bench.send(held.clone()).is_empty());
    assert!(bench.send(held.clone()).is_empty());
    let large = bench.send(unread(Change::Added, Unexamined::TooLarge, Vec::new()));
    assert_eq!(
        judged(&large),
        Some((Review, vec![(RuleId::UnreadHosts, Weight::Medium)]))
    );
    bench.send(unread(Change::Removed, Unexamined::TooLarge, Vec::new()));
    assert!(!bench.send(held).is_empty());
}

#[test]
fn an_unread_hosts_file_keeps_what_was_read_and_does_not_count_twice() {
    let suspects = vec![ProcessKey {
        pid: 7,
        started: Timestamp(T0),
    }];
    let line = EventKind::Hosts {
        change: Change::Added,
        entry: HostsEntry {
            address: "192.0.2.1".into(),
            host: "paypal.com".into(),
        },
        suspects: suspects.clone(),
    };
    let found = play(vec![
        line,
        unread(Change::Added, Unexamined::Held, suspects),
    ]);
    // The same place: one rule of the two, however weak the second.
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].level, Review);
    assert_eq!(found[0].clues.len(), 2);
}

#[test]
fn the_lines_of_one_kind_make_one_finding() {
    let written = |address: &str, host: &str| EventKind::Hosts {
        change: Change::Present,
        entry: HostsEntry {
            address: address.into(),
            host: host.into(),
        },
        suspects: Vec::new(),
    };
    let found = play(vec![
        written("0.0.0.0", "kaspersky.com"),
        written("192.0.2.1", "paypal.com"),
        written("0.0.0.0", "eset.com"),
        written("192.0.2.1", "poste.it"),
        written("0.0.0.0", "windowsupdate.com"),
    ]);
    let sites: Vec<Vec<&str>> = found
        .iter()
        .map(|finding| {
            let hosts = finding.clues.iter().map(|clue| match &clue.subject {
                Subject::Hosts(line) => line.host.as_str(),
                other => panic!("{other:?}"),
            });
            hosts.collect()
        })
        .collect();
    assert_eq!(
        sites,
        [
            vec!["kaspersky.com", "eset.com", "windowsupdate.com"],
            vec!["paypal.com", "poste.it"],
        ]
    );
}

#[test]
fn options_that_leak_keys_weaken_pages_or_hand_over_firefox_are_dangerous() {
    let medium =
        |target, arguments| reason(target, arguments).map(|(_, weight, reason)| (weight, reason));
    let cases = [
        (
            CHROME,
            r"--ssl-key-log-file=C:\Users\u\keys.log",
            "--ssl-key-log-file",
        ),
        (
            CHROME,
            "--allow-running-insecure-content",
            "--allow-running-insecure-content",
        ),
        (FIREFOX, "-marionette", "--marionette"),
        (FIREFOX, "--Marionette", "--marionette"),
    ];
    for (target, arguments, name) in cases {
        let expected = Some((Weight::Medium, name.to_owned()));
        assert_eq!(medium(target, arguments), expected, "{arguments}");
    }
    // Only Firefox reads it.
    assert_eq!(medium(CHROME, "--marionette"), None);
}

// --- One proxy for each user and kind -----------------------------------------------------------

#[test]
fn a_new_value_of_a_proxy_takes_the_place_of_the_old_one() {
    let elsewhere = proxy(ProxyKind::Server, "proxy.example.invalid:8080", None);
    for change in [Change::Added, Change::Present] {
        // Replaced before anything was known about its program: it is not in force any more.
        let events = vec![
            set(local(), Change::Present),
            set(elsewhere.clone(), change),
            unsigned(TOOL),
        ];
        assert_eq!(play(events), [], "{change:?}");
    }
    // The old value, set again, is news.
    let mut bench = Bench::new();
    bench.send(unsigned(TOOL));
    let first = bench.send(set(local(), Change::Added));
    bench.send(set(elsewhere, Change::Added));
    let back = bench.send(set(local(), Change::Added));
    assert_eq!(back.len(), 1, "{back:?}");
    assert_eq!(back[0].id, first[0].id);
    assert_eq!(back[0].clues.len(), 1);
    assert_eq!(back[0].clues[0].change, Some(Change::Added));
}

#[test]
fn a_proxy_replaces_only_its_own_user_and_kind() {
    let user = |id: &str, mut proxy: ProxySetting| {
        proxy.scope = UserScope::User(id.into());
        proxy
    };
    let script = proxy(ProxyKind::Script, "http://127.0.0.1/a.pac", Some(TOOL));
    let elsewhere = proxy(ProxyKind::Server, "proxy.example.invalid:8080", None);
    for (other, left) in [
        (user("s-1-5-21-A", elsewhere.clone()), 0),
        (user("S-1-5-21-B", elsewhere.clone()), 1),
        (elsewhere.clone(), 1),
    ] {
        let events = vec![
            set(user("S-1-5-21-a", local()), Change::Present),
            set(other.clone(), Change::Added),
            unsigned(TOOL),
        ];
        assert_eq!(play(events).len(), left, "{other:?}");
    }
    let events = vec![
        set(local(), Change::Present),
        set(script, Change::Present),
        unsigned(TOOL),
    ];
    let found = play(events);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].clues.len(), 2, "one of each kind");
}

#[test]
fn a_full_table_of_proxies_takes_from_the_user_with_the_most() {
    let program = |n: u32| format!(r"C:\Users\u\AppData\Roaming\net\{n}.exe");
    let of = |user: u32, kind, n: u32| {
        let mut proxy = proxy(kind, "127.0.0.1:8080", Some(&program(n)));
        proxy.scope = UserScope::User(format!("S-1-5-21-{user}"));
        set(proxy, Change::Present)
    };
    let mut bench = Bench::new();
    // One setting of user 0, the oldest, then two of user 1, then one of 61 others.
    bench.send(of(0, ProxyKind::Server, 0));
    bench.send(of(1, ProxyKind::Server, 1));
    bench.send(of(1, ProxyKind::Script, 2));
    for user in 2..63 {
        bench.send(of(user, ProxyKind::Server, user + 1));
    }
    bench.send(of(100, ProxyKind::Server, 100));
    assert!(
        bench.send(unsigned(&program(1))).is_empty(),
        "user 1 had two"
    );
    for n in [0, 2, 3, 100] {
        assert_eq!(bench.send(unsigned(&program(n))).len(), 1, "{n}");
    }
}

// --- A hosts file held for long -----------------------------------------------------------------

/// Sends a failed reading this many seconds after the start.
fn read_at(bench: &mut Bench, seconds: i64, reason: Unexamined) -> Vec<Finding> {
    bench.at = T0 + seconds * 1_000 - 1_000;
    bench.send(unread(Change::Added, reason, Vec::new()))
}

#[test]
fn a_hosts_file_held_for_long_weighs_more() {
    for reason in [Unexamined::Held, Unexamined::Unreadable] {
        let mut bench = Bench::new();
        let first = read_at(&mut bench, 0, reason);
        assert_eq!(first[0].level, Info);
        for n in 1..4 {
            assert!(read_at(&mut bench, 60 * n, reason).is_empty(), "{n}");
        }
        let fifth = read_at(&mut bench, 240, reason);
        assert_eq!(fifth[0].id, first[0].id);
        assert_eq!(fifth[0].level, Review);
        assert_eq!(fifth[0].clues.len(), 1);
        assert_eq!(fifth[0].clues[0].weight, Weight::Medium);
        assert!(read_at(&mut bench, 300, reason).is_empty(), "said once");
    }
}

#[test]
fn a_moment_or_a_jump_of_the_clock_is_not_long() {
    let held = Unexamined::Held;
    // Many readings within a moment count as one.
    let mut bench = Bench::new();
    read_at(&mut bench, 0, held);
    for n in 1..100 {
        assert!(read_at(&mut bench, n % 59, held).is_empty());
    }
    // A jump ahead, or back, is one reading more and not the time it spans.
    for seconds in [1_000_000, 5, 1_000_010] {
        assert!(read_at(&mut bench, seconds, held).is_empty(), "{seconds}");
    }
    // After the clock went back, the next minute starts from there.
    let mut bench = Bench::new();
    for n in 0..4 {
        read_at(&mut bench, 1_000 + 60 * n, held);
    }
    for seconds in [10, 40] {
        assert!(read_at(&mut bench, seconds, held).is_empty(), "{seconds}");
    }
    assert_eq!(read_at(&mut bench, 70, held)[0].level, Review);
}

/// The `hosts` file is read again, and it is said once.
fn read_again(bench: &mut Bench, seconds: i64) {
    bench.at = T0 + seconds * 1_000 - 1_000;
    bench.send(unread(Change::Removed, Unexamined::Held, Vec::new()));
}

#[test]
fn letting_go_of_the_hosts_file_for_a_moment_does_not_start_the_count_again() {
    let held = Unexamined::Held;
    let mut bench = Bench::new();
    for n in 0..4 {
        read_at(&mut bench, 120 * n, held);
        read_again(&mut bench, 120 * n + 60);
    }
    let fifth = read_at(&mut bench, 480, held);
    assert_eq!(fifth[0].level, Review);

    // Also just short of the time that counts as let go, and when the clock goes back.
    for back_at in [180 + 299, -400] {
        let mut bench = Bench::new();
        for n in 0..4 {
            read_at(&mut bench, 60 * n, held);
        }
        read_again(&mut bench, 180);
        let mut found = read_at(&mut bench, back_at, held);
        found.extend(read_at(&mut bench, back_at + 60, held));
        let last = found.last().map(|finding| finding.level);
        assert_eq!(last, Some(Review), "{back_at}");
    }
}

#[test]
fn a_hosts_file_read_for_some_minutes_starts_the_count_again() {
    let held = Unexamined::Held;
    let mut bench = Bench::new();
    for n in 0..4 {
        read_at(&mut bench, 60 * n, held);
    }
    // Said more than once, the first time counts.
    read_again(&mut bench, 180);
    read_again(&mut bench, 400);
    for n in 0..4 {
        let found = read_at(&mut bench, 480 + 60 * n, held);
        assert!(found.iter().all(|f| f.level == Info), "{found:?}");
    }
    assert_eq!(read_at(&mut bench, 720, held)[0].level, Review);
}

// --- Actions on a program that serves a proxy ---------------------------------------------------

/// The last finding, with whether each of its actions leaves the browser without its proxy.
fn broken(findings: &[Finding]) -> Vec<(&'static str, bool)> {
    let finding = findings.last().expect("a finding");
    finding
        .actions
        .iter()
        .map(|action| {
            let name = match action {
                Action::TerminateProcess(_) => "terminate",
                Action::Quarantine { .. } => "quarantine",
                Action::RemoveAutostart(_) => "autostart",
                _ => "other",
            };
            (name, finding.breaks_proxy(action))
        })
        .collect()
}

fn run_key(target: &str) -> EventKind {
    EventKind::Autostart {
        change: Change::Added,
        entry: AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKCU\Run".into(),
            name: "Net".into(),
            command: target.into(),
            target: Some(WinPath::new(target)),
        },
        suspects: Vec::new(),
    }
}

fn known_malware(path: &str) -> EventKind {
    EventKind::FileAnalysis {
        analysis: FileAnalysis {
            path: WinPath::new(path),
            sha256: Some(Sha256([7; 32])),
            outcome: AnalysisOutcome::Completed { yara: Vec::new() },
            known: Some(KnownMalware {
                name: None,
                source: MalwareSource::HashList,
            }),
        },
    }
}

fn start(pid: u32, image: &str) -> EventKind {
    EventKind::ProcessStarted {
        process: ProcessKey {
            pid,
            started: Timestamp(T0),
        },
        parent: None,
        image: Some(WinPath::new(image)),
        command_line: None,
    }
}

/// Both actions on a running program known as malware.
const ALL_BROKEN: [(&str, bool); 2] = [("terminate", true), ("quarantine", true)];

#[test]
fn the_finding_says_which_actions_leave_a_proxy_unserved_when_it_gave_no_clue() {
    // The clue of the proxy was ignored.
    let config = Config {
        ignored: vec![IgnoreEntry {
            rule: RuleId::UnsignedProxy,
            scope: IgnoreScope::Proxy(local()),
        }],
        ..Config::default()
    };
    let mut bench = Bench::with(config);
    bench.send(unsigned(TOOL));
    bench.send(set(local(), Change::Present));
    bench.send(start(7, TOOL));
    let found = bench.send(run_key(TOOL));
    assert_eq!(broken(&found), [("quarantine", true), ("autostart", true)]);

    // A program with a valid signature, known as malware: the proxy is no clue.
    let mut bench = Bench::new();
    bench.send(signed(TOOL));
    bench.send(set(local(), Change::Present));
    bench.send(start(7, TOOL));
    let found = bench.send(known_malware(TOOL));
    assert_eq!(broken(&found), ALL_BROKEN);

    // A program known as malware that serves no proxy.
    let mut bench = Bench::new();
    bench.send(signed(TOOL));
    bench.send(start(7, TOOL));
    let found = bench.send(known_malware(TOOL));
    assert!(broken(&found).iter().all(|(_, breaks)| !breaks));
}

#[test]
fn a_proxy_set_or_taken_away_later_updates_the_finding() {
    let day = 24 * 60 * 60 * 1_000;
    let mut bench = Bench::new();
    bench.send(signed(TOOL));
    bench.send(start(7, TOOL));
    let found = bench.send(known_malware(TOOL));
    assert!(broken(&found).iter().all(|(_, breaks)| !breaks));
    // Some time later, still within the life of the finding.
    bench.at += day / 2;
    let set_later = bench.send(set(local(), Change::Added));
    assert_eq!(set_later.len(), 1, "{set_later:?}");
    assert_eq!(set_later[0].id, found[0].id);
    assert_eq!(set_later[0].level, found[0].level);
    assert_eq!(broken(&set_later), ALL_BROKEN);
    assert!(bench.send(set(local(), Change::Present)).is_empty());

    // Another value takes its place, served from elsewhere.
    let elsewhere = proxy(ProxyKind::Server, "proxy.example.invalid:8080", None);
    let gone = bench.send(set(elsewhere, Change::Added));
    assert_eq!(gone.len(), 1, "{gone:?}");
    assert!(broken(&gone).iter().all(|(_, breaks)| !breaks));
    assert!(!bench.send(set(local(), Change::Added)).is_empty());
    let removed = bench.send(set(local(), Change::Removed));
    assert!(broken(&removed).iter().all(|(_, breaks)| !breaks));
}

#[test]
fn a_proxy_taken_away_no_longer_warns_whichever_program_its_removal_names() {
    // By then nothing may listen there any more, or something else does.
    for named in [None, Some(r"C:\x\other.exe")] {
        let mut bench = Bench::new();
        bench.send(signed(TOOL));
        bench.send(set(local(), Change::Present));
        bench.send(start(7, TOOL));
        assert_eq!(broken(&bench.send(known_malware(TOOL))), ALL_BROKEN);
        let removed = ProxySetting {
            local_program: named.map(WinPath::new),
            ..local()
        };
        let found = bench.send(set(removed, Change::Removed));
        assert_eq!(found.len(), 1, "{named:?}");
        assert!(broken(&found).iter().all(|(_, breaks)| !breaks));
    }
}

#[test]
fn a_proxy_that_gave_a_finding_of_its_own_still_warns_in_an_older_one() {
    // Set before, with its own finding about another program first.
    let other = r"C:\Users\u\AppData\Roaming\net\other.exe";
    let mut bench = Bench::new();
    bench.send(unsigned(other));
    bench.send(set(
        proxy(ProxyKind::Script, "http://127.0.0.1/a.pac", Some(other)),
        Change::Present,
    ));
    bench.send(signed(TOOL));
    bench.send(set(local(), Change::Present));
    bench.send(start(7, TOOL));
    let found = bench.send(known_malware(TOOL));
    assert_eq!(broken(&found), [("terminate", true), ("quarantine", true)]);
}

#[test]
fn a_proxy_set_later_updates_findings_about_a_file_that_does_not_run() {
    let ignoring = || Config {
        ignored: vec![IgnoreEntry {
            rule: RuleId::UnsignedProxy,
            scope: IgnoreScope::Proxy(local()),
        }],
        ..Config::default()
    };
    for (event, expected) in [
        (
            run_key(TOOL),
            vec![("quarantine", true), ("autostart", true)],
        ),
        (known_malware(TOOL), vec![("quarantine", true)]),
    ] {
        let mut bench = Bench::with(ignoring());
        bench.send(unsigned(TOOL));
        assert!(!bench.send(event).is_empty());
        let found = bench.send(set(local(), Change::Added));
        assert_eq!(broken(&found), expected);
    }
}

#[test]
fn a_proxy_pushed_out_of_the_table_no_longer_warns() {
    let mut bench = Bench::new();
    bench.send(signed(TOOL));
    bench.send(set(local(), Change::Present));
    bench.send(start(7, TOOL));
    let found = bench.send(known_malware(TOOL));
    assert_eq!(broken(&found), ALL_BROKEN);
    let mut last = Vec::new();
    for user in 0..64 {
        let mut other = proxy(ProxyKind::Server, "127.0.0.1:1", Some(r"C:\x\p.exe"));
        other.scope = UserScope::User(format!("S-1-5-21-{user}"));
        last.extend(bench.send(set(other, Change::Present)));
    }
    assert!(broken(&last).iter().all(|(_, breaks)| !breaks));
}

#[test]
fn an_action_on_a_file_behind_a_link_warns_of_the_proxy_it_serves() {
    let real = r"D:\Store\proxy.exe";
    let behind = |path: &str, real: &str| {
        let mut read = signed(path);
        if let EventKind::FileFacts { facts } = &mut read {
            facts.real_path = Some(Box::new(WinPath::new(real)));
        }
        read
    };
    let mut bench = Bench::new();
    bench.send(behind(TOOL, real));
    bench.send(set(local(), Change::Present));
    bench.send(start(7, TOOL));
    let found = bench.send(known_malware(TOOL));
    assert_eq!(broken(&found), ALL_BROKEN);

    // The proxy is known by the link and the finding by the real path, or the other way.
    for (served, found) in [(TOOL, real), (real, TOOL)] {
        let mut bench = Bench::new();
        for path in [TOOL, real] {
            bench.send(if path == real {
                signed(path)
            } else {
                behind(path, real)
            });
        }
        let proxy = proxy(ProxyKind::Server, "127.0.0.1:8080", Some(served));
        bench.send(set(proxy, Change::Present));
        bench.send(start(7, found));
        let finding = bench.send(known_malware(found));
        assert_eq!(broken(&finding), ALL_BROKEN, "{served}");
    }
    // Set once the finding by the real path is there.
    let mut bench = Bench::new();
    bench.send(behind(TOOL, real));
    bench.send(signed(real));
    bench.send(start(7, real));
    let found = bench.send(known_malware(real));
    assert!(broken(&found).iter().all(|(_, breaks)| !breaks));
    let found = bench.send(set(local(), Change::Present));
    assert_eq!(broken(&found), ALL_BROKEN);
    // Another file behind the same folder is not served.
    let mut bench = Bench::new();
    bench.send(behind(TOOL, real));
    bench.send(set(local(), Change::Present));
    let other = r"C:\Users\u\AppData\Roaming\net\other.exe";
    bench.send(behind(other, r"D:\Store\other.exe"));
    bench.send(start(7, other));
    let found = bench.send(known_malware(other));
    assert!(broken(&found).iter().all(|(_, breaks)| !breaks));
}

// --- A folder that was not read whole -----------------------------------------------------------

const STARTUP: &str = r"C:\Users\u\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup";

fn folder_unread(
    change: Change,
    location: &str,
    reason: Unexamined,
    suspects: Vec<ProcessKey>,
) -> EventKind {
    EventKind::FolderUnread {
        change,
        location: WinPath::new(location),
        reason,
        suspects,
    }
}

#[test]
fn a_folder_that_is_not_read_whole_is_a_finding_to_review() {
    let medium = Some((Review, vec![(RuleId::UnreadFolder, Weight::Medium)]));
    for reason in [
        Unexamined::TooLarge,
        Unexamined::Held,
        Unexamined::Unreadable,
    ] {
        for change in [Change::Present, Change::Added] {
            let found = Bench::new().send(folder_unread(change, STARTUP, reason, Vec::new()));
            assert_eq!(judged(&found), medium, "{reason:?} {change:?}");
            let named = Subject::FolderUnread {
                location: WinPath::new(STARTUP),
                reason,
            };
            assert_eq!(found[0].clues[0].subject, named);
        }
    }
}

#[test]
fn an_unread_folder_names_who_may_have_filled_it() {
    let mut bench = Bench::new();
    for (pid, name) in [(7, "one"), (8, "two")] {
        bench.send(start(pid, &format!(r"C:\Tools\{name}.exe")));
    }
    let key = |pid| ProcessKey {
        pid,
        started: Timestamp(T0),
    };
    let full = |suspects| folder_unread(Change::Added, STARTUP, Unexamined::TooLarge, suspects);
    let found = bench.send(full(vec![key(7), key(8)])).remove(0);
    assert_eq!(found.level, Review);
    assert!(
        found.actions.is_empty(),
        "they may have nothing to do with it"
    );
    let named: Vec<_> = found
        .programs
        .iter()
        .map(|program| (program.process.pid, program.suspected))
        .collect();
    assert_eq!(named, [(7, true), (8, true)]);
}

#[test]
fn an_unread_folder_is_followed_as_one_item() {
    let full =
        |location: &str, change| folder_unread(change, location, Unexamined::TooLarge, Vec::new());
    let mut bench = Bench::new();
    let first = bench.send(full(STARTUP, Change::Added)).remove(0);
    // Said again at every round, however it is written.
    assert!(bench.send(full(STARTUP, Change::Added)).is_empty());
    assert!(bench.send(full(STARTUP, Change::Present)).is_empty());
    let other_spelling = format!("{}/", STARTUP.to_uppercase());
    // For another reason it says something else.
    let held = folder_unread(Change::Added, STARTUP, Unexamined::Held, Vec::new());
    let changed = bench.send(held.clone()).remove(0);
    assert_eq!((changed.id, changed.clues.len()), (first.id, 1));
    // Another folder is another finding, which filling the first cannot hide.
    let other = bench
        .send(full(r"C:\Users\u\Desktop", Change::Added))
        .remove(0);
    assert_ne!(other.id, first.id);
    // Read whole, whatever the spelling, and then not again: it is news.
    assert!(bench.send(held.clone()).is_empty());
    bench.send(full(&other_spelling, Change::Removed));
    let back = bench.send(held).remove(0);
    assert_eq!((back.id, back.clues.len()), (first.id, 1));
}

#[test]
fn the_name_of_an_unread_folder_is_kept_short() {
    let mut bench = Bench::new();
    let long = |end: &str| format!(r"C:\{}\{end}", "a".repeat(30_000));
    let mut ids = Vec::new();
    for end in ["one", "two"] {
        let full = folder_unread(Change::Added, &long(end), Unexamined::TooLarge, Vec::new());
        let found = bench.send(full).remove(0);
        let Subject::FolderUnread { location, .. } = &found.clues[0].subject else {
            panic!("{found:?}");
        };
        assert!(location.text.chars().count() <= 2_048 + KEPT_MORE);
        ids.push(found.id);
    }
    assert_ne!(ids[0], ids[1]);
    let gone = folder_unread(
        Change::Removed,
        &long("one"),
        Unexamined::TooLarge,
        Vec::new(),
    );
    bench.send(gone);
    let back = folder_unread(
        Change::Added,
        &long("one"),
        Unexamined::TooLarge,
        Vec::new(),
    );
    assert_eq!(bench.send(back)[0].id, ids[0]);
}
