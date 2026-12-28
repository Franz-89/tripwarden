//! Two users of a PC have settings of their own, even when they read the same.

use tripwarden_core::{
    Browser, BrowserExtension, BrowserShortcut, Change, Engine, Event, EventKind, ExtensionSource,
    FileFacts, Finding, IgnoreEntry, IgnoreScope, ProxyKind, ProxySetting, RuleId, Sha256,
    Signature, Subject, Timestamp, UserScope, WinPath,
};
use tripwarden_rules::{Config, RulesEngine};

const T0: i64 = 1_700_000_000_000;
const ONE: &str = r"C:\Users\one\AppData\Roaming\net\proxy.exe";
const TWO: &str = r"C:\Users\two\AppData\Roaming\web\proxy.exe";

struct Bench {
    engine: RulesEngine,
    at: i64,
}

impl Bench {
    fn with(config: Config) -> Self {
        let mut bench = Self {
            engine: RulesEngine::new(config),
            at: T0,
        };
        for (program, byte) in [(ONE, 1), (TWO, 2)] {
            bench.send(unsigned(program, byte));
        }
        bench
    }

    fn send(&mut self, kind: EventKind) -> Vec<Finding> {
        self.at += 1_000;
        self.engine.observe(&Event {
            at: Timestamp(self.at),
            kind,
        })
    }
}

fn unsigned(path: &str, byte: u8) -> EventKind {
    EventKind::FileFacts {
        facts: FileFacts {
            real_path: None,
            path: WinPath::new(path),
            sha256: Some(Sha256([byte; 32])),
            signature: Some(Signature::Unsigned),
            from_internet: None,
            hidden: None,
            unexamined: None,
        },
    }
}

fn user(number: u32) -> UserScope {
    UserScope::User(format!("S-1-5-21-1111-2222-3333-{number}"))
}

fn proxy(scope: UserScope, value: &str, program: &str) -> ProxySetting {
    ProxySetting {
        scope,
        kind: ProxyKind::Server,
        value: value.into(),
        local_program: Some(WinPath::new(program)),
    }
}

fn set(proxy: ProxySetting, change: Change) -> EventKind {
    EventKind::Proxy {
        change,
        proxy,
        suspects: Vec::new(),
    }
}

fn installed(scope: UserScope, url: &str) -> EventKind {
    EventKind::BrowserExtension {
        change: Change::Added,
        extension: BrowserExtension {
            scope,
            browser: Browser::Chrome,
            id: "abcdefghijklmnopabcdefghijklmnop".into(),
            source: ExtensionSource::Registry,
            update_url: Some(url.into()),
        },
        managed: None,
        suspects: Vec::new(),
    }
}

fn shortcut(scope: UserScope, arguments: &str) -> BrowserShortcut {
    BrowserShortcut {
        scope,
        path: WinPath::new(r"C:\Links\Chrome.lnk"),
        target: WinPath::new(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        arguments: arguments.into(),
    }
}

fn opened(shortcut: BrowserShortcut) -> EventKind {
    EventKind::Shortcut {
        change: Change::Added,
        shortcut,
        suspects: Vec::new(),
    }
}

/// Every subject named by the findings as they stand.
fn subjects(findings: &[Vec<Finding>]) -> Vec<Subject> {
    let mut live = std::collections::BTreeMap::new();
    for finding in findings.iter().flatten() {
        for old in &finding.supersedes {
            live.remove(old);
        }
        live.insert(finding.id, finding.clone());
    }
    live.into_values()
        .flat_map(|finding| finding.clues)
        .map(|clue| clue.subject)
        .collect()
}

#[test]
fn removing_the_proxy_of_one_user_leaves_that_of_another() {
    let mut bench = Bench::with(Config::default());
    let first = proxy(user(1001), "127.0.0.1:8080", ONE);
    let second = proxy(user(1002), "127.0.0.1:8080", TWO);
    let found = [
        bench.send(set(first.clone(), Change::Added)),
        bench.send(set(second.clone(), Change::Added)),
    ];
    assert_eq!(
        subjects(&found),
        [first.clone(), second.clone()].map(Subject::Proxy)
    );

    bench.send(set(second.clone(), Change::Removed));
    // The first is still there, so seeing it again says nothing; the second is new again.
    assert!(bench.send(set(first, Change::Added)).is_empty());
    assert!(!bench.send(set(second, Change::Added)).is_empty());
}

#[test]
fn each_user_has_their_own_extension_and_shortcut() {
    let mut bench = Bench::with(Config::default());
    let found = [
        bench.send(installed(user(1001), "https://one.invalid/u")),
        bench.send(installed(user(1002), "https://two.invalid/u")),
        bench.send(opened(shortcut(user(1001), "--no-sandbox"))),
        bench.send(opened(shortcut(
            UserScope::Machine,
            "--disable-web-security",
        ))),
    ];
    let scopes: Vec<UserScope> = subjects(&found)
        .into_iter()
        .map(|subject| match subject {
            Subject::Extension(extension) => extension.scope,
            Subject::Shortcut(shortcut) => shortcut.scope,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        scopes,
        [user(1001), user(1002), user(1001), UserScope::Machine]
    );
}

#[test]
fn what_one_user_ignores_says_nothing_of_another() {
    let ignored = [
        (
            RuleId::UnsignedProxy,
            IgnoreScope::Proxy(proxy(user(1001), "127.0.0.1:8080", ONE)),
        ),
        (
            RuleId::BrowserShortcut,
            IgnoreScope::Shortcut(shortcut(user(1001), "--no-sandbox")),
        ),
    ];
    let mut bench = Bench::with(Config {
        ignored: ignored
            .map(|(rule, scope)| IgnoreEntry { rule, scope })
            .into(),
        ..Config::default()
    });
    let same = proxy(user(1001), "127.0.0.1:8080", ONE);
    assert!(bench.send(set(same, Change::Added)).is_empty());
    let other = proxy(user(1002), "127.0.0.1:8080", ONE);
    assert!(!bench.send(set(other, Change::Added)).is_empty());
    let same = shortcut(user(1001), "--no-sandbox");
    assert!(bench.send(opened(same)).is_empty());
    let other = shortcut(user(1002), "--no-sandbox");
    assert!(!bench.send(opened(other)).is_empty());
}

#[test]
fn one_user_cannot_push_out_the_proxy_of_another() {
    let mut bench = Bench::with(Config::default());
    let program = r"C:\Users\one\late.exe";
    let first = proxy(user(1001), "127.0.0.1:1", program);
    assert!(bench.send(set(first, Change::Added)).is_empty());
    for port in 0..100 {
        let value = format!("127.0.0.1:{}", 9000 + port);
        bench.send(set(proxy(user(1002), &value, r"C:\x\a.exe"), Change::Added));
    }
    assert!(!bench.send(unsigned(program, 9)).is_empty());
}

#[test]
fn the_identifier_of_a_user_is_bounded() {
    let mut bench = Bench::with(Config::default());
    let long = UserScope::User("S".repeat(100_000));
    let found = bench.send(set(proxy(long, "127.0.0.1:8080", ONE), Change::Added));
    let Subject::Proxy(kept) = &found[0].clues[0].subject else {
        panic!("{found:?}");
    };
    let UserScope::User(id) = &kept.scope else {
        panic!("{kept:?}");
    };
    assert!(id.len() < 300, "{}", id.len());
}
