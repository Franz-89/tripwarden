//! What is shortened to be kept is still told apart by what was cut off.

use tripwarden_core::{
    AutostartEntry, AutostartKind, Browser, BrowserExtension, BrowserShortcut, Change, Engine,
    Event, EventKind, ExtensionSource, FileFacts, Finding, IgnoreEntry, IgnoreScope, ProxyKind,
    ProxySetting, Sha256, Signature, Subject, Timestamp, UserScope, WinPath,
};
use tripwarden_rules::{Config, RulesEngine};

const PROGRAM: &str = r"C:\Users\u\AppData\Roaming\net\proxy.exe";

fn send(engine: &mut RulesEngine, at: i64, kind: EventKind) -> Vec<Finding> {
    engine.observe(&Event {
        at: Timestamp(1_700_000_000_000 + at * 1_000),
        kind,
    })
}

fn shortcut(arguments: String) -> EventKind {
    EventKind::Shortcut {
        change: Change::Added,
        shortcut: BrowserShortcut {
            scope: UserScope::Machine,
            path: WinPath::new(r"C:\Links\Chrome.lnk"),
            target: WinPath::new(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            arguments,
        },
        suspects: Vec::new(),
    }
}

fn proxy(value: String, scope: UserScope) -> EventKind {
    EventKind::Proxy {
        change: Change::Added,
        proxy: ProxySetting {
            scope,
            kind: ProxyKind::Server,
            value,
            local_program: Some(WinPath::new(PROGRAM)),
        },
        suspects: Vec::new(),
    }
}

fn extension(id: String, url: String) -> EventKind {
    EventKind::BrowserExtension {
        change: Change::Added,
        extension: BrowserExtension {
            scope: UserScope::Machine,
            browser: Browser::Chrome,
            id,
            source: ExtensionSource::Registry,
            update_url: Some(url),
        },
        managed: None,
        suspects: Vec::new(),
    }
}

fn autostart(command: String) -> EventKind {
    EventKind::Autostart {
        change: Change::Added,
        entry: AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKCU\Run".into(),
            name: "Updater".into(),
            command,
            target: Some(WinPath::new(PROGRAM)),
        },
        suspects: Vec::new(),
    }
}

fn ready(config: Config) -> RulesEngine {
    let mut engine = RulesEngine::new(config);
    let facts = FileFacts {
        real_path: None,
        path: WinPath::new(PROGRAM),
        sha256: Some(Sha256([1; 32])),
        signature: Some(Signature::Unsigned),
        from_internet: None,
        hidden: None,
        unexamined: None,
    };
    send(&mut engine, 0, EventKind::FileFacts { facts });
    engine
}

#[test]
fn an_addition_past_the_cut_is_something_new() {
    let long = "a".repeat(3_000);
    let url = "https://ext.invalid/";
    let pairs = [
        (
            shortcut(format!("--no-sandbox {long}")),
            shortcut(format!("--no-sandbox {long} --load-extension=x")),
        ),
        (
            proxy(format!("{long}1"), UserScope::Machine),
            proxy(format!("{long}2"), UserScope::Machine),
        ),
        (
            proxy("h:1".into(), UserScope::User(format!("{long}1"))),
            proxy("h:1".into(), UserScope::User(format!("{long}2"))),
        ),
        (
            extension("a".into(), format!("{url}{long}1")),
            extension("a".into(), format!("{url}{long}2")),
        ),
        (
            extension(format!("{long}1"), url.into()),
            extension(format!("{long}2"), url.into()),
        ),
        // Autostart commands are kept whole.
        (autostart(format!("{long}1")), autostart(format!("{long}2"))),
    ];
    for (first, second) in pairs {
        let found = send(&mut ready(Config::default()), 1, first.clone());
        let clue = &found[0].clues[0];
        let scope = match &clue.subject {
            Subject::Shortcut(kept) => IgnoreScope::Shortcut(kept.clone()),
            Subject::Proxy(kept) => IgnoreScope::Proxy(kept.clone()),
            Subject::Extension(kept) => IgnoreScope::Extension(kept.clone()),
            Subject::Autostart(kept) => IgnoreScope::Autostart(kept.clone()),
            other => panic!("{other:?}"),
        };
        let mut engine = ready(Config {
            ignored: vec![IgnoreEntry {
                rule: clue.rule,
                scope,
            }],
            ..Config::default()
        });
        let what = format!("{:.60?}", clue.subject);
        assert!(send(&mut engine, 1, first).is_empty(), "{what}");
        assert!(!send(&mut engine, 2, second).is_empty(), "{what}");
    }
}
