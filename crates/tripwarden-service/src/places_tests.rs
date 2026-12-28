//! What was set up in the places of each user while the service was stopped.

use std::path::Path;

use tripwarden_core::{
    AutostartEntry, AutostartKind, Browser, BrowserExtension, BrowserShortcut, Change, EventKind,
    ExtensionSource, HostsEntry, ProxyKind, ProxySetting, Unexamined, UserScope, WinPath,
};
use tripwarden_store::Store;

use crate::tests::{at, open, see};
use crate::{Core, Place};

fn user(number: u32) -> UserScope {
    UserScope::User(format!("S-1-5-21-1111-2222-3333-{number}"))
}

fn shortcut(change: Change, scope: UserScope, name: &str, arguments: &str) -> EventKind {
    EventKind::Shortcut {
        change,
        shortcut: BrowserShortcut {
            path: WinPath::new(format!(r"C:\Users\user\Desktop\{name}.lnk")),
            target: WinPath::new(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            arguments: arguments.into(),
            scope,
        },
        suspects: Vec::new(),
    }
}

fn extension(change: Change, url: &str) -> EventKind {
    EventKind::BrowserExtension {
        change,
        extension: BrowserExtension {
            browser: Browser::Chrome,
            id: "abcdefghijklmnop".into(),
            source: ExtensionSource::Registry,
            update_url: Some(url.into()),
            scope: user(1),
        },
        managed: Some(false),
        suspects: Vec::new(),
    }
}

fn proxy(change: Change, value: &str) -> EventKind {
    EventKind::Proxy {
        change,
        proxy: ProxySetting {
            kind: ProxyKind::Server,
            value: value.into(),
            local_program: Some(WinPath::new(r"C:\Users\user\AppData\Local\Temp\p.exe")),
            scope: user(1),
        },
        suspects: Vec::new(),
    }
}

fn hosts(change: Change, host: &str) -> EventKind {
    EventKind::Hosts {
        change,
        entry: HostsEntry {
            address: "192.0.2.1".into(),
            host: host.into(),
        },
        suspects: Vec::new(),
    }
}

/// How the core takes something found at start: with which change its findings tell it.
fn told(core: &mut Core, kind: EventKind) -> Option<Change> {
    core.inventory.observe(&tripwarden_core::Event {
        at: at(0),
        kind: kind.clone(),
    })?;
    Some(Change::Added)
}

/// One of each, all present.
fn settings() -> Vec<(Place, UserScope, EventKind)> {
    let present = Change::Present;
    vec![
        (
            Place::Extensions,
            user(1),
            extension(present, "https://one.invalid/u"),
        ),
        (Place::Proxies, user(1), proxy(present, "127.0.0.1:8080")),
        (
            Place::Hosts,
            UserScope::Machine,
            hosts(present, "www.paypal.com"),
        ),
        (
            Place::Shortcuts,
            user(1),
            shortcut(present, user(1), "a", "http://one.invalid"),
        ),
    ]
}

/// A run that lists these and everything of the given places.
fn run(dir: &Path, listed: &[(Place, UserScope)], events: Vec<EventKind>) -> Vec<bool> {
    let mut core = open(dir, at(0));
    core.inventory_read();
    let added = events
        .into_iter()
        .map(|kind| told(&mut core, kind).is_some())
        .collect();
    for (place, scope) in listed {
        core.places_listed(*place, scope);
    }
    assert!(core.close(at(1)));
    added
}

fn everything() -> (Vec<(Place, UserScope)>, Vec<EventKind>) {
    let settings = settings();
    let listed = settings
        .iter()
        .map(|(place, scope, _)| (*place, scope.clone()));
    (
        listed.collect(),
        settings.into_iter().map(|(.., kind)| kind).collect(),
    )
}

#[test]
fn what_appeared_while_stopped_was_added_and_what_was_never_listed_was_not() {
    let dir = tempfile::tempdir().unwrap();
    // A store that never listed these places: as after the update.
    run(dir.path(), &[], Vec::new());
    let (listed, events) = everything();
    assert_eq!(run(dir.path(), &listed, events.clone()), [false; 4]);
    // The same again, however it is spelled.
    let again = shortcut(Change::Present, user(1), "A", "http://one.invalid");
    assert_eq!(run(dir.path(), &listed, events), [false; 4]);
    assert_eq!(run(dir.path(), &listed, vec![again]), [false]);
    // Changed or new.
    let changed = vec![
        extension(Change::Present, "https://two.invalid/u"),
        proxy(Change::Present, "127.0.0.1:9090"),
        hosts(Change::Present, "www.kaspersky.com"),
        shortcut(Change::Present, user(1), "a", "http://two.invalid"),
    ];
    assert_eq!(run(dir.path(), &listed, changed.clone()), [true; 4]);
    assert_eq!(run(dir.path(), &listed, changed), [false; 4]);
}

#[test]
fn a_finding_tells_as_added_what_appeared_while_stopped() {
    let dir = tempfile::tempdir().unwrap();
    let listed = [(Place::Shortcuts, user(1))];
    run(dir.path(), &listed, Vec::new());
    let mut core = open(dir.path(), at(0));
    core.inventory_read();
    let found = shortcut(Change::Present, user(1), "a", "http://one.invalid");
    see(&mut core, at(1), found);
    assert!(core.close(at(2)));
    let changes: Vec<_> = crate::tests::stored(dir.path())
        .iter()
        .flat_map(|(_, finding)| &finding.clues)
        .map(|clue| clue.change)
        .collect();
    assert_eq!(changes, [Some(Change::Added)]);
}

#[test]
fn what_is_gone_is_forgotten_only_when_its_place_was_listed_again() {
    let dir = tempfile::tempdir().unwrap();
    let (listed, events) = everything();
    run(dir.path(), &listed, events.clone());
    // Nothing could be read: the user is signed out and the hosts file is held by a program.
    let unread = EventKind::HostsUnread {
        change: Change::Present,
        reason: Unexamined::Held,
        suspects: Vec::new(),
    };
    run(
        dir.path(),
        &[(Place::Hosts, UserScope::Machine)],
        vec![unread],
    );
    assert_eq!(run(dir.path(), &listed, events.clone()), [false; 4]);
    // Listed again and empty.
    run(dir.path(), &listed, Vec::new());
    assert_eq!(run(dir.path(), &listed, events), [true; 4]);
}

#[test]
fn a_removal_is_forgotten_at_once_and_a_change_replaces_what_was_there() {
    let dir = tempfile::tempdir().unwrap();
    let listed = [(Place::Shortcuts, user(1))];
    let one = shortcut(Change::Present, user(1), "a", "http://one.invalid");
    let two = |change| shortcut(change, user(1), "a", "http://two.invalid");
    run(dir.path(), &listed, vec![one.clone()]);
    // Changed while running, then changed back while stopped.
    run(dir.path(), &[], vec![one.clone(), two(Change::Added)]);
    assert_eq!(run(dir.path(), &listed, vec![one.clone()]), [true]);
    // Removed while running, then put back while stopped.
    run(
        dir.path(),
        &[],
        vec![shortcut(
            Change::Removed,
            user(1),
            "a",
            "http://one.invalid",
        )],
    );
    assert_eq!(run(dir.path(), &listed, vec![one]), [true]);
}

#[test]
fn a_flood_of_one_user_does_not_push_out_another() {
    let dir = tempfile::tempdir().unwrap();
    let listed = [(Place::Shortcuts, user(1)), (Place::Shortcuts, user(2))];
    let other = shortcut(Change::Present, user(2), "b", "http://two.invalid");
    let flood = (0..5_000).map(|number| {
        shortcut(
            Change::Present,
            user(1),
            &number.to_string(),
            "http://one.invalid",
        )
    });
    let events = flood.chain([other.clone()]).collect::<Vec<_>>();
    run(dir.path(), &listed, events);

    let store = Store::open(dir.path(), at(2)).unwrap().0;
    let inventory = store.inventory().unwrap().expect("an inventory");
    let mut sizes: Vec<_> = inventory
        .places
        .iter()
        .map(|list| list.items.len())
        .collect();
    sizes.sort_unstable();
    assert_eq!(sizes, [1, 1_000]);
    drop(store);
    assert_eq!(run(dir.path(), &listed, vec![other]), [false]);
    // What the other user has is still compared.
    let changed = shortcut(Change::Present, user(2), "b", "http://three.invalid");
    assert_eq!(run(dir.path(), &listed, vec![changed]), [true]);
}

#[test]
fn the_places_never_keep_the_autostart_entries_from_being_saved() {
    let dir = tempfile::tempdir().unwrap();
    let listed = [(Place::Shortcuts, user(1))];
    // Autostart entries that fill almost all that the inventory may take on disk.
    let autostarts = (0..1_000).map(|number| EventKind::Autostart {
        change: Change::Present,
        entry: AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKU\S-1-5-21-1\Run".into(),
            name: number.to_string(),
            command: "x".repeat(8_280),
            target: None,
        },
        suspects: Vec::new(),
    });
    let flood = (0..1_000).map(|number| {
        shortcut(
            Change::Present,
            user(1),
            &number.to_string(),
            "http://one.invalid",
        )
    });
    run(dir.path(), &listed, autostarts.chain(flood).collect());

    let store = Store::open(dir.path(), at(2)).unwrap().0;
    let inventory = store.inventory().unwrap().expect("an inventory");
    assert_eq!(inventory.autostarts.len(), 1_000);
    assert_eq!(inventory.places, []);
}
