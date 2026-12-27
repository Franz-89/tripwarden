//! Every point where a write or a rewrite can be cut short, by a power cut or a full disk.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use tripwarden_core::{
    Action, ExclusionKind, Finding, IgnoreEntry, IgnoreScope, Level, RuleId, Timestamp, WinPath,
};

use crate::file::{SPACE, SYNCS};
use crate::{
    ActionEntry, Error, Inventory, MAX_FINDINGS, Outcome, Problem, State, StepEvent, Store,
};

const NOW: Timestamp = Timestamp(1_800_000_000_000);

fn finding(id: u64) -> Finding {
    Finding {
        id,
        level: Level::High,
        clues: Vec::new(),
        programs: Vec::new(),
        files: Vec::new(),
        actions: vec![Action::EnableDefender],
        supersedes: Vec::new(),
    }
}

fn action(step: u32, event: StepEvent) -> ActionEntry {
    ActionEntry {
        run: 1,
        step,
        finding: 1,
        action: Action::EnableDefender,
        at: NOW,
        event,
    }
}

fn started(undo: Option<Vec<u8>>) -> StepEvent {
    StepEvent::Started { undo }
}

fn ignore(folder: &str) -> IgnoreEntry {
    IgnoreEntry {
        rule: RuleId::UnsignedUnusualFolder,
        scope: IgnoreScope::Folder(WinPath::new(folder)),
    }
}

fn inventory(extension: &str) -> Inventory {
    Inventory {
        autostarts: Vec::new(),
        exclusions: vec![(ExclusionKind::Extension, extension.to_owned())],
    }
}

/// One of everything.
fn prepare(store: &mut Store) {
    for id in 1..=3 {
        store.save_finding(&finding(id), NOW).unwrap();
    }
    store.set_state(2, State::Resolved, NOW).unwrap();
    store.add_ignored(ignore(r"C:\demo"), NOW).unwrap();
    store
        .record_action(action(0, started(Some(vec![7; 40]))))
        .unwrap();
    store
        .record_action(action(0, StepEvent::Finished(Outcome::Done)))
        .unwrap();
    store.save_inventory(inventory(".one")).unwrap();
}

type Operation = fn(&mut Store) -> Result<(), Error>;

/// Every operation that writes, the last one being a rewrite of the whole file.
fn operations() -> Vec<(&'static str, Operation)> {
    vec![
        ("new finding", |s| {
            let mut merged = finding(9);
            merged.supersedes = vec![1];
            s.save_finding(&merged, NOW).map(drop)
        }),
        ("updated finding", |s| {
            s.save_finding(&finding(3), NOW).map(drop)
        }),
        ("state", |s| s.set_state(3, State::Ignored, NOW).map(drop)),
        ("ignore", |s| {
            s.add_ignored(ignore(r"C:\two"), NOW).map(drop)
        }),
        ("stop ignoring", |s| {
            let number = s.ignored()[0].number;
            s.remove_ignored(number).map(drop)
        }),
        ("run", |s| s.start_run().map(drop)),
        ("action", |s| s.record_action(action(1, started(None)))),
        ("inventory", |s| s.save_inventory(inventory(".two"))),
        ("last id", |s| s.raise_last_id(50)),
        ("rewrite", Store::rewrite),
    ]
}

/// Everything a caller can see, except the two numbers.
fn view(store: &Store) -> String {
    let findings: Vec<_> = store
        .findings(None, usize::MAX)
        .iter()
        .map(|entry| store.finding(entry.id).unwrap().unwrap())
        .collect();
    let steps: Vec<_> = store
        .steps(None, usize::MAX)
        .iter()
        .map(|step| (*step, store.step(step.run, step.step).unwrap()))
        .collect();
    format!(
        "{findings:?}\n{:?}\n{steps:?}\n{:?}",
        store.ignored(),
        store.inventory().unwrap()
    )
}

fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            (name, fs::read(entry.path()).unwrap())
        })
        .collect()
}

fn folder(contents: &[(&str, &[u8])]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (name, bytes) in contents {
        fs::write(dir.path().join(name), bytes).unwrap();
    }
    dir
}

/// Opens what an interruption left and checks that no number can come back.
fn check(dir: &Path, expected: &[&str], revision: u64, last_id: u64, at: &str) {
    let (mut store, _) = Store::open(dir, NOW).unwrap();
    let seen = view(&store);
    assert!(expected.contains(&seen.as_str()), "{at}: {seen}");
    assert!(store.last_id() >= last_id, "{at}");
    assert!(store.start_run().unwrap() > revision, "{at}");
    let numbers = (store.last_id(), store.start_run().unwrap());
    drop(store);
    let (mut again, problems) = Store::open(dir, NOW).unwrap();
    assert_eq!(problems, [], "{at}");
    assert_eq!(view(&again), seen, "{at}");
    assert!(again.last_id() >= numbers.0 && again.start_run().unwrap() > numbers.1);
}

#[test]
fn an_interruption_at_any_byte_leaves_the_state_before_or_after() {
    for (name, operation) in operations() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, _) = Store::open(dir.path(), NOW).unwrap();
        prepare(&mut store);
        let before = view(&store);
        let numbers = (store.index.revision, store.last_id());
        let old = files(dir.path());
        operation(&mut store).unwrap();
        let after = view(&store);
        let new = files(dir.path());
        drop(store);
        let expected = [before.as_str(), after.as_str()];

        let old = &old["store-1.log"];
        if name == "rewrite" {
            // The new file grows next to the old one, which is deleted only at the end.
            let new = &new["store-2.log"];
            assert_eq!(before, after);
            for cut in 0..=new.len() {
                let dir = folder(&[("store-1.log", old), ("store-2.log", &new[..cut])]);
                let at = format!("{name} {cut}");
                check(dir.path(), &expected, numbers.0, numbers.1, &at);
            }
        } else {
            let new = &new["store-1.log"];
            assert!(new.starts_with(old) && new.len() > old.len(), "{name}");
            for cut in old.len()..=new.len() {
                let dir = folder(&[("store-1.log", &new[..cut])]);
                let at = format!("{name} {cut}");
                check(dir.path(), &expected, numbers.0, numbers.1, &at);
            }
        }
    }
}

#[test]
fn a_full_disk_at_any_byte_changes_nothing() {
    for (name, operation) in operations() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, _) = Store::open(dir.path(), NOW).unwrap();
        prepare(&mut store);
        let before = view(&store);
        let old = files(dir.path());
        for space in 0.. {
            SPACE.set(space);
            let result = operation(&mut store);
            SPACE.set(usize::MAX);
            match result {
                Ok(()) => break,
                Err(Error::Io(error)) => {
                    assert_eq!(error.kind(), std::io::ErrorKind::StorageFull);
                }
                Err(error) => panic!("{name}: {error}"),
            }
            assert_eq!(view(&store), before, "{name} {space}");
            assert_eq!(files(dir.path()), old, "{name} {space}");
        }
        let after = view(&store);
        drop(store);
        assert_eq!(view(&Store::open(dir.path(), NOW).unwrap().0), after);
    }
}

#[test]
fn a_long_journal_is_rewritten_into_a_new_file() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, _) = Store::open(dir.path(), NOW).unwrap();
    prepare(&mut store);
    let before = view(&store);
    let large = inventory(&"x".repeat(3 << 20));
    for _ in 0..2 {
        store.save_inventory(large.clone()).unwrap();
    }
    assert!(dir.path().join("store-1.log").exists());
    store.save_inventory(large.clone()).unwrap();
    let names: Vec<_> = files(dir.path()).into_keys().collect();
    assert_eq!(names, ["store-2.log"]);
    assert!(files(dir.path())["store-2.log"].len() < 4 << 20);
    assert_eq!(store.take_problems(), []);
    store.save_inventory(inventory(".one")).unwrap();
    assert_eq!(view(&store), before);
    drop(store);
    assert_eq!(view(&Store::open(dir.path(), NOW).unwrap().0), before);
}

#[test]
fn a_rewrite_that_fails_keeps_the_old_file_and_is_tried_again_later() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, _) = Store::open(dir.path(), NOW).unwrap();
    let large = inventory(&"x".repeat(3 << 20));
    for _ in 0..2 {
        store.save_inventory(large.clone()).unwrap();
    }
    // Room for the operation itself and nothing more.
    SPACE.set(4 << 20);
    store.save_inventory(large.clone()).unwrap();
    SPACE.set(usize::MAX);
    assert_eq!(
        store.take_problems(),
        [Problem::NotRewritten {
            kind: std::io::ErrorKind::StorageFull
        }]
    );
    assert_eq!(files(dir.path()).len(), 1);
    store.start_run().unwrap();
    assert!(dir.path().join("store-1.log").exists());
    store.save_inventory(large).unwrap();
    assert!(dir.path().join("store-2.log").exists());
}

#[test]
fn a_rewrite_sets_a_damaged_file_aside() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, _) = Store::open(dir.path(), NOW).unwrap();
    store.save_finding(&finding(1), NOW).unwrap();
    store.save_finding(&finding(2), NOW).unwrap();
    // Damaged after the opening, so it is found only when the content is copied.
    let path = dir.path().join("store-1.log");
    let mut bytes = fs::read(&path).unwrap();
    let at = bytes.len() - 3;
    bytes[at] ^= 1;
    fs::write(&path, &bytes).unwrap();
    store.rewrite().unwrap();
    let file = "store-1.damaged".to_owned();
    let problems = store.take_problems();
    assert!(matches!(problems[0], Problem::DamagedLine { .. }));
    assert_eq!(problems[1], Problem::Preserved { file: file.clone() });
    assert_eq!(fs::read(dir.path().join(file)).unwrap(), bytes);
    assert_eq!(store.finding(2).unwrap(), None);
    assert!(store.finding(1).unwrap().is_some());
}

#[test]
fn a_full_store_keeps_its_limit_across_a_rewrite() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, _) = Store::open(dir.path(), NOW).unwrap();
    let count = u64::try_from(MAX_FINDINGS).unwrap();
    for id in 1..=count {
        store.save_finding(&finding(id), NOW).unwrap();
    }
    store.rewrite().unwrap();
    assert_eq!(store.findings(None, usize::MAX).len(), MAX_FINDINGS);
}

#[test]
fn a_full_disk_while_repairing_does_not_give_numbers_back() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, _) = Store::open(dir.path(), NOW).unwrap();
    store.raise_last_id(20).unwrap();
    store.save_inventory(inventory(&"x".repeat(500))).unwrap();
    drop(store);
    let path = dir.path().join("store-1.log");
    let mut bytes = fs::read(&path).unwrap();
    bytes.truncate(bytes.len() - 100);
    for space in 0..50 {
        fs::write(&path, &bytes).unwrap();
        SPACE.set(space);
        let result = Store::open(dir.path(), NOW);
        SPACE.set(usize::MAX);
        assert!(matches!(result, Err(Error::Io(_))), "{space}");
        let (store, _) = Store::open(dir.path(), NOW).unwrap();
        assert!(store.last_id() > 20, "{space}");
    }
}

#[test]
fn a_rewrite_with_a_failed_sync_leaves_the_old_file_valid() {
    // The snapshot is synced first, then its last line.
    for works in [0, 1] {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, _) = Store::open(dir.path(), NOW).unwrap();
        prepare(&mut store);
        let before = view(&store);
        let old = files(dir.path());
        SYNCS.set(works);
        assert!(matches!(store.rewrite(), Err(Error::Io(_))), "{works}");
        assert_eq!(SYNCS.get(), usize::MAX);
        assert_eq!(files(dir.path()), old, "{works}");
        assert_eq!(view(&store), before);
        // Only the new file was in doubt.
        store.raise_last_id(50).unwrap();
        store.flush().unwrap();
        drop(store);
        assert_eq!(view(&Store::open(dir.path(), NOW).unwrap().0), before);
    }
}

#[test]
fn a_failed_sync_while_repairing_fails_the_opening() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, _) = Store::open(dir.path(), NOW).unwrap();
    store.raise_last_id(20).unwrap();
    drop(store);
    let path = dir.path().join("store-1.log");
    let mut bytes = fs::read(&path).unwrap();
    bytes.extend_from_slice(&[b'x'; 200]);
    fs::write(&path, &bytes).unwrap();
    SYNCS.set(0);
    assert!(matches!(Store::open(dir.path(), NOW), Err(Error::Io(_))));
    assert!(Store::open(dir.path(), NOW).unwrap().0.last_id() > 20);
}
