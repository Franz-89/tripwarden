//! What was set up in the places of each user while the service was stopped.

use std::path::Path;

use tripwarden_core::{
    AutostartEntry, AutostartKind, Browser, BrowserExtension, BrowserShortcut, Change, Event,
    EventKind, ExtensionSource, HostsEntry, ProxyKind, ProxySetting, Timestamp, Unexamined,
    UserScope, WinPath,
};
use tripwarden_store::{State, Store};

use crate::inventory::Inventory;
use crate::tests::{at, notified, open, see, unsigned};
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

/// When something found was added, if the core takes it as added since the last run.
fn told(core: &mut Core, now: Timestamp, kind: EventKind) -> Option<Timestamp> {
    Some(core.inventory.observe(&Event { at: now, kind })?.at)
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
        .map(|kind| told(&mut core, at(0), kind).is_some())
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

const HOSTS: &[(Place, UserScope)] = &[(Place::Hosts, UserScope::Machine)];

#[test]
fn a_flood_of_lines_does_not_hide_another_one() {
    let present = |host: &str| hosts(Change::Present, host);
    let flood = || (0..5_000).map(|number| present(&format!("{number}.paypal.com")));
    // The real one is about another site, or about the same one.
    for real in ["www.kaspersky.com", "www.paypal.com"] {
        let dir = tempfile::tempdir().unwrap();
        run(dir.path(), HOSTS, flood().collect());
        let events = flood().chain([present(real)]).collect();
        assert_eq!(run(dir.path(), HOSTS, events).last(), Some(&true), "{real}");
    }
}

#[test]
fn a_flood_of_lines_about_a_site_takes_nothing_from_the_others() {
    let dir = tempfile::tempdir().unwrap();
    let present = |host: &str| hosts(Change::Present, host);
    let flood = (0..5_000).map(|number| present(&format!("{number}.paypal.com")));
    let events = [present("www.kaspersky.com")].into_iter().chain(flood);
    run(dir.path(), HOSTS, events.collect());

    let store = Store::open(dir.path(), at(2)).unwrap().0;
    let inventory = store.inventory().unwrap().expect("an inventory");
    assert_eq!(inventory.places[0].items.len(), 257);
    drop(store);
    let known = vec![present("www.kaspersky.com")];
    assert_eq!(run(dir.path(), HOSTS, known), [false]);
}

#[test]
fn what_is_no_longer_there_leaves_its_place() {
    let dir = tempfile::tempdir().unwrap();
    let shortcuts = [(Place::Shortcuts, user(1))];
    let line = |number: u32| hosts(Change::Present, &format!("{number}.paypal.com"));
    let link = |number: u32| {
        let name = number.to_string();
        shortcut(Change::Present, user(1), &name, "http://one.invalid")
    };
    run(dir.path(), HOSTS, (0..5_000).map(line).collect());
    run(dir.path(), &shortcuts, (0..5_000).map(link).collect());
    for (listed, new) in [(HOSTS, line(9_999)), (&shortcuts[..], link(9_999))] {
        assert_eq!(run(dir.path(), listed, vec![new.clone()]), [true]);
        assert_eq!(run(dir.path(), listed, vec![new]), [false]);
    }
}

#[test]
fn a_second_listing_of_the_same_run_forgets_what_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let (listed, events) = everything();
    let mut core = open(dir.path(), at(0));
    core.inventory_read();
    let list = |core: &mut Core, events: &[EventKind]| {
        for kind in events {
            assert_eq!(told(core, at(1), kind.clone()), None);
        }
        for (place, scope) in &listed {
            core.places_listed(*place, scope);
        }
    };
    list(&mut core, &events);
    list(&mut core, &events);
    // Still there after a third one, which holds only the first of them.
    list(&mut core, &events[..1]);
    assert!(core.close(at(2)));
    assert_eq!(run(dir.path(), &listed, events), [false, true, true, true]);
}

#[test]
fn what_was_added_stays_so_for_the_whole_run() {
    let dir = tempfile::tempdir().unwrap();
    let (listed, events) = everything();
    run(dir.path(), &listed, Vec::new());
    let mut core = open(dir.path(), at(0));
    core.inventory_read();
    for kind in &events {
        // Whenever it is seen again, it was added when it was found.
        for seconds in [1, 5_000, 100_000] {
            assert_eq!(told(&mut core, at(seconds), kind.clone()), Some(at(1)));
        }
    }
    // Also what the collector itself has seen being added.
    let live = shortcut(Change::Added, user(1), "live", "http://one.invalid");
    assert_eq!(told(&mut core, at(7), live), None);
    let again = shortcut(Change::Present, user(1), "live", "http://one.invalid");
    assert_eq!(told(&mut core, at(9), again), Some(at(7)));
    for (place, scope) in &listed {
        core.places_listed(*place, scope);
    }
    assert!(core.close(at(100_001)));
    assert_eq!(run(dir.path(), &listed, events), [false; 4]);

    // One that was known, taken away unseen and put back.
    let known = |change| shortcut(change, user(1), "a", "http://one.invalid");
    let mut core = open(dir.path(), at(0));
    assert_eq!(told(&mut core, at(1), known(Change::Present)), None);
    assert_eq!(told(&mut core, at(2), known(Change::Added)), None);
    let again = told(&mut core, at(3), known(Change::Present));
    assert_eq!(again, Some(at(2)));
}

#[test]
fn a_proxy_back_while_stopped_is_told_when_its_program_starts_later() {
    let dir = tempfile::tempdir().unwrap();
    let listed = [(Place::Proxies, user(1))];
    let present = proxy(Change::Present, "127.0.0.1:8080");
    let [_, facts] = unsigned(1, "p.exe", 7);
    let mut core = open(dir.path(), at(0));
    core.inventory_read();
    for kind in [facts.clone(), present.clone()] {
        see(&mut core, at(1), kind);
    }
    let known = core.findings.in_state(State::Open);
    assert_eq!(known.len(), 1);
    core.set_state(known[0], State::Dismissed, at(2), &mut Vec::new())
        .unwrap();
    core.places_listed(Place::Proxies, &user(1));
    assert!(core.close(at(3)));
    // It is taken away, then it is back; nobody listens there at first.
    run(dir.path(), &listed, Vec::new());
    let mut core = open(dir.path(), at(100));
    core.inventory_read();
    let mut unserved = present.clone();
    if let EventKind::Proxy { proxy, .. } = &mut unserved {
        proxy.local_program = None;
    }
    see(&mut core, at(101), unserved);
    core.places_listed(Place::Proxies, &user(1));
    let mut outputs = Vec::new();
    for kind in [facts, present] {
        outputs.extend(see(&mut core, at(4_000), kind));
    }
    outputs.extend(core.tick(at(4_100)));
    assert_eq!(notified(&outputs).len(), 1);
}

#[test]
fn the_user_seen_least_recently_makes_room_for_another() {
    let dir = tempfile::tempdir().unwrap();
    let link = |number| {
        shortcut(
            Change::Present,
            user(number),
            "a",
            &format!("http://{number}.invalid"),
        )
    };
    let whole_pc = hosts(Change::Present, "www.paypal.com");
    run(dir.path(), HOSTS, vec![whole_pc.clone()]);
    let knows = |users: &[u32]| {
        let listed: Vec<_> = users
            .iter()
            .map(|&number| (Place::Shortcuts, user(number)))
            .collect();
        run(
            dir.path(),
            &listed,
            users.iter().map(|&n| link(n)).collect(),
        )
    };
    // Sixty-three fit besides the whole PC; the first is seen again before the others come.
    let first: Vec<u32> = (0..63).collect();
    assert!(!knows(&first).contains(&true));
    assert_eq!(knows(&[0]), [false]);
    assert_eq!(knows(&[100, 101]), [false, false]);
    let changed = |number| {
        let listed = [(Place::Shortcuts, user(number))];
        let other = shortcut(Change::Present, user(number), "b", "http://b.invalid");
        run(dir.path(), &listed, vec![other]) == [true]
    };
    // Known users: what appears was added. The two seen least recently are as if new.
    for (number, known) in [(100, true), (101, true), (0, true), (62, true)] {
        assert_eq!(changed(number), known, "{number}");
    }
    for number in [1, 2] {
        assert!(!changed(number), "{number}");
    }
    // What is of the whole PC stays, although it was seen before all of them.
    let events = vec![whole_pc, hosts(Change::Present, "www.kaspersky.com")];
    assert_eq!(run(dir.path(), HOSTS, events), [false, true]);
}

#[test]
fn an_extension_in_two_profiles_is_not_added_at_every_start() {
    let dir = tempfile::tempdir().unwrap();
    let listed = [(Place::Extensions, user(1))];
    let one = |change| extension(change, "https://one.invalid/u");
    let two = |change| extension(change, "https://two.invalid/u");
    let present = Change::Present;
    run(dir.path(), &listed, vec![one(present), two(present)]);
    for events in [[one(present), two(present)], [two(present), one(present)]] {
        assert_eq!(run(dir.path(), &listed, events.to_vec()), [false; 2]);
    }
    // One of them goes away, and is back later.
    assert_eq!(run(dir.path(), &listed, vec![one(present)]), [false]);
    let both = vec![one(present), two(present)];
    assert_eq!(run(dir.path(), &listed, both), [false, true]);
    // Seen being changed, the address of before is not kept.
    run(dir.path(), &listed, vec![one(present)]);
    run(dir.path(), &[], vec![one(present), two(Change::Added)]);
    assert_eq!(run(dir.path(), &listed, vec![one(present)]), [true]);
}

#[test]
fn what_was_added_and_dismissed_is_not_told_again_days_later() {
    let dir = tempfile::tempdir().unwrap();
    run(dir.path(), &[(Place::Shortcuts, user(1))], Vec::new());
    let mut core = open(dir.path(), at(0));
    core.inventory_read();
    let found = shortcut(Change::Present, user(1), "a", "--load-extension=C:\\x");
    see(&mut core, at(1), found.clone());
    let known = core.findings.in_state(State::Open);
    assert_eq!(known.len(), 1);
    core.set_state(known[0], State::Dismissed, at(2), &mut Vec::new())
        .unwrap();
    // The rules have closed their finding by then, and start another.
    let later = 3 * 86_400;
    for seconds in (1..100).map(|n| later + 60 * n) {
        let other = shortcut(Change::Present, user(1), &seconds.to_string(), "");
        see(&mut core, at(seconds), other);
    }
    let mut outputs = see(&mut core, at(later + 6_000), found);
    outputs.extend(core.tick(at(later + 6_100)));
    assert_eq!(notified(&outputs), []);
    assert!(core.findings.in_state(State::Open).is_empty());
    // The first one, and the one that follows it.
    assert_eq!(core.findings.in_state(State::Dismissed).len(), 2);
}

#[test]
fn a_store_that_comes_back_does_not_bring_back_what_was_replaced() {
    let event = |change, arguments| Event {
        at: at(1),
        kind: shortcut(change, user(1), "a", arguments),
    };
    let mut earlier = Inventory::default();
    earlier.is_whole();
    earlier.observe(&event(Change::Present, "http://one.invalid"));
    earlier.places_listed(Place::Shortcuts, &user(1));
    let mut inventory = Inventory::default();
    inventory.observe(&event(Change::Added, "http://two.invalid"));
    inventory.load(earlier.content());
    let back = event(Change::Present, "http://one.invalid");
    assert!(inventory.observe(&back).is_some());
}

#[test]
fn a_folder_that_stays_full_is_told_once() {
    let dir = tempfile::tempdir().unwrap();
    let full = |change| EventKind::FolderUnread {
        change,
        location: WinPath::new(r"C:\Users\user\Desktop"),
        reason: Unexamined::TooLarge,
        suspects: Vec::new(),
    };
    let told = |core: &mut Core, seconds, change| {
        let mut outputs = see(core, at(seconds), full(change));
        outputs.extend(core.tick(at(seconds + 100)));
        notified(&outputs).len()
    };
    let mut core = open(dir.path(), at(0));
    assert_eq!(told(&mut core, 1, Change::Added), 1);
    assert_eq!(told(&mut core, 200, Change::Added), 0);
    let id = core.findings.in_state(State::Open)[0];
    core.set_state(id, State::Dismissed, at(400), &mut Vec::new())
        .unwrap();
    assert!(core.close(at(401)));
    // Still so at the next start, where the user left it.
    let mut core = open(dir.path(), at(500));
    assert_eq!(told(&mut core, 501, Change::Present), 0);
    assert!(core.findings.in_state(State::Open).is_empty());
    // Read whole and filled again: somebody did it now.
    told(&mut core, 700, Change::Removed);
    assert_eq!(told(&mut core, 900, Change::Added), 1);
}
