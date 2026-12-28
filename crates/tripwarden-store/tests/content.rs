//! What the store keeps and gives back.

use std::fs;
use std::path::Path;

use tripwarden_core::{
    Action, AutostartEntry, AutostartKind, ExclusionKind, Finding, IgnoreEntry, IgnoreScope, Level,
    RuleId, Timestamp, WinPath,
};
use tripwarden_store::{
    ActionEntry, Error, Failure, Inventory, Limit, MAX_FINDINGS, MAX_IGNORED, MAX_STEPS,
    MAX_UNDO_BYTES, Outcome, Settings, State, StepEvent, Store,
};

const NOW: Timestamp = Timestamp(1_800_000_000_000);
const DAY: i64 = 86_400_000;

fn later(days: i64) -> Timestamp {
    Timestamp(NOW.0 + days * DAY)
}

fn open(dir: &Path, now: Timestamp) -> Store {
    let (store, problems) = Store::open(dir, now).unwrap();
    assert_eq!(problems, []);
    store
}

fn finding(id: u64) -> Finding {
    Finding {
        id,
        level: Level::High,
        clues: Vec::new(),
        programs: Vec::new(),
        files: Vec::new(),
        actions: vec![Action::EnableDefender],
        proxy_programs: Vec::new(),
        supersedes: Vec::new(),
    }
}

fn entry(run: u64, step: u32, event: StepEvent) -> ActionEntry {
    ActionEntry {
        run,
        step,
        finding: 1,
        action: Action::EnableDefender,
        at: NOW,
        event,
    }
}

fn started(undo: &[u8]) -> StepEvent {
    StepEvent::Started {
        undo: Some(undo.to_vec()),
    }
}

/// A start of an action that cannot be undone.
fn irreversible() -> StepEvent {
    StepEvent::Started { undo: None }
}

fn done() -> StepEvent {
    StepEvent::Finished(Outcome::Done)
}

fn state_of(store: &Store, id: u64) -> Option<State> {
    store.finding(id).unwrap().map(|stored| stored.entry.state)
}

#[test]
fn findings_come_back_with_revisions_and_states() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path(), NOW);
    let first = store.save_finding(&finding(1), NOW).unwrap();
    let second = store.save_finding(&finding(2), later(1)).unwrap();
    let updated = store.save_finding(&finding(1), later(2)).unwrap();
    assert!(first < second && second < updated);
    let resolved = store.set_state(2, State::Resolved, later(3)).unwrap();
    assert!(resolved > updated);
    // Nothing changes: the revision the user has seen stays good.
    assert_eq!(
        store.set_state(2, State::Resolved, later(4)).unwrap(),
        resolved
    );
    assert!(matches!(
        store.set_state(9, State::Resolved, NOW),
        Err(Error::UnknownFinding(9))
    ));
    drop(store);

    let store = open(dir.path(), later(4));
    let stored = store.finding(1).unwrap().unwrap();
    assert_eq!(stored.finding, finding(1));
    assert_eq!(
        (stored.entry.revision, stored.entry.state),
        (updated, State::Open)
    );
    assert_eq!(stored.entry.changed, later(2));
    assert_eq!(state_of(&store, 2), Some(State::Resolved));
    assert_eq!(store.finding(9).unwrap(), None);
    assert_eq!(store.last_id(), 2);

    let ids: Vec<u64> = store.findings(None, 10).iter().map(|e| e.id).collect();
    assert_eq!(ids, [2, 1]);
    let page = store.findings(None, 1);
    let next = store.findings(Some(page[0].revision), 1);
    assert_eq!((page[0].id, next[0].id), (2, 1));
}

#[test]
fn superseded_reopened_and_ignored_findings() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path(), NOW);
    let old = store.save_finding(&finding(1), NOW).unwrap();
    for id in [2, 3] {
        store.save_finding(&finding(id), NOW).unwrap();
    }
    let mut merged = finding(4);
    merged.supersedes = vec![1, 4, 77, 1];
    let revision = store.save_finding(&merged, NOW).unwrap();
    let superseded = store.finding(1).unwrap().unwrap().entry;
    assert_eq!(superseded.state, State::Superseded);
    assert!(superseded.revision > old && superseded.revision < revision);
    assert_eq!(state_of(&store, 4), Some(State::Open));

    store.set_state(2, State::Resolved, NOW).unwrap();
    store.save_finding(&finding(2), NOW).unwrap();
    assert_eq!(state_of(&store, 2), Some(State::Open));

    store.set_state(3, State::Ignored, NOW).unwrap();
    let mut silent = finding(3);
    silent.actions.clear();
    store.save_finding(&silent, NOW).unwrap();
    assert_eq!(state_of(&store, 3), Some(State::Ignored));
    store.save_finding(&finding(3), NOW).unwrap();
    assert_eq!(state_of(&store, 3), Some(State::Open));
    // What was closed stays as it was closed; what lost its place for lack of room does not.
    let closed = [State::Resolved, State::Ignored, State::Dismissed];
    for (id, state) in (10..).zip(closed.into_iter().chain([State::SetAside])) {
        store.save_finding(&finding(id), NOW).unwrap();
        store.set_state(id, state, NOW).unwrap();
    }
    let mut merged = finding(20);
    merged.supersedes = vec![10, 11, 12, 13];
    store.save_finding(&merged, NOW).unwrap();
    drop(store);
    let store = open(dir.path(), NOW);
    assert_eq!(state_of(&store, 1), Some(State::Superseded));
    let states = [10, 11, 12, 13].map(|id| state_of(&store, id).unwrap());
    assert_eq!(states[..3], closed);
    assert_eq!(states[3], State::Superseded);
}

#[test]
fn ids_and_numbers_are_not_given_again_after_removals() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path(), NOW);
    store.save_finding(&finding(8), NOW).unwrap();
    store.set_state(8, State::Resolved, NOW).unwrap();
    let run = store.start_run().unwrap();
    drop(store);
    let mut store = open(dir.path(), later(91));
    assert_eq!(store.finding(8).unwrap(), None);
    assert_eq!(store.last_id(), 8);
    assert!(store.start_run().unwrap() > run);
}

#[test]
fn closed_findings_expire_and_open_ones_do_not() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path(), NOW);
    for id in 1..=3 {
        store.save_finding(&finding(id), NOW).unwrap();
    }
    store.set_state(2, State::Resolved, NOW).unwrap();
    store.set_state(3, State::Ignored, later(10)).unwrap();
    drop(store);
    assert!(open(dir.path(), later(90)).finding(2).unwrap().is_some());
    let store = open(dir.path(), later(91));
    assert_eq!(state_of(&store, 1), Some(State::Open));
    assert_eq!(state_of(&store, 2), None);
    assert_eq!(state_of(&store, 3), Some(State::Ignored));
}

#[test]
fn a_full_store_removes_the_oldest_closed_finding_or_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path(), NOW);
    let count = u64::try_from(MAX_FINDINGS).unwrap();
    for id in 1..=count {
        store.save_finding(&finding(id), NOW).unwrap();
    }
    assert!(matches!(
        store.save_finding(&finding(count + 1), NOW),
        Err(Error::Full(Limit::Findings))
    ));
    // An update of a known one needs no room.
    store.save_finding(&finding(1), NOW).unwrap();
    store.set_state(7, State::Resolved, later(2)).unwrap();
    store.set_state(9, State::Resolved, later(1)).unwrap();
    let run = store.start_run().unwrap();
    store
        .record_action(entry(run, 0, started(b"keep")))
        .unwrap();
    store.save_finding(&finding(count + 1), later(3)).unwrap();
    assert_eq!(state_of(&store, 9), None);
    assert_eq!(state_of(&store, 7), Some(State::Resolved));
    // The one that makes room may be one the new finding replaces.
    let mut merged = finding(count + 2);
    merged.supersedes = vec![7];
    store.save_finding(&merged, later(3)).unwrap();
    assert_eq!(state_of(&store, 7), None);
    drop(store);
    let store = open(dir.path(), later(3));
    assert_eq!(store.findings(None, usize::MAX).len(), MAX_FINDINGS);
    assert_eq!(state_of(&store, 9), None);
    assert_eq!(store.step(run, 0).unwrap().len(), 1);
}

#[test]
fn what_was_set_aside_makes_room_and_stays_counted() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path(), NOW);
    let count = u64::try_from(MAX_FINDINGS).unwrap();
    for id in 1..=count {
        store.save_finding(&finding(id), NOW).unwrap();
    }
    // A store of a version that set nothing aside has no such line.
    assert_eq!(store.set_aside(), 0);
    for id in [1, 2] {
        store.set_state(id, State::SetAside, NOW).unwrap();
        store.count_set_aside(1).unwrap();
    }
    // Something new about one of them opens it again.
    store.save_finding(&finding(2), NOW).unwrap();
    assert_eq!(state_of(&store, 2), Some(State::Open));
    store.save_finding(&finding(count + 1), NOW).unwrap();
    assert_eq!(state_of(&store, 1), None);
    assert_eq!(store.set_aside(), 2);
    drop(store);
    let store = open(dir.path(), NOW);
    assert_eq!(state_of(&store, 1), None);
    assert_eq!(store.set_aside(), 2);
}

#[test]
fn what_was_set_aside_is_removed_after_what_the_user_decided() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path(), NOW);
    let count = u64::try_from(MAX_FINDINGS).unwrap();
    for id in 1..=count {
        store.save_finding(&finding(id), NOW).unwrap();
    }
    let closed = [
        (1, State::SetAside),
        (2, State::SetAside),
        (3, State::Resolved),
        (4, State::Superseded),
        (5, State::Ignored),
        (6, State::Dismissed),
    ];
    for (days, (id, state)) in (1..).zip(closed) {
        store.set_state(id, state, later(days)).unwrap();
    }
    for (new, removed) in (count + 1..).zip([3, 4, 5, 6, 1, 2]) {
        assert!(state_of(&store, removed).is_some(), "{removed}");
        store.save_finding(&finding(new), later(9)).unwrap();
        assert_eq!(state_of(&store, removed), None, "{removed}");
    }
}

#[test]
fn the_reserved_finding_has_a_place_that_no_other_can_take() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path(), NOW);
    let count = u64::try_from(MAX_FINDINGS).unwrap();
    for id in 1..=count {
        store.save_finding(&finding(id), NOW).unwrap();
    }
    // A full store of open findings has a place for it, and only for it.
    store.save_finding(&finding(0), NOW).unwrap();
    let full = store.save_finding(&finding(count + 1), NOW);
    assert!(matches!(full, Err(Error::Full(Limit::Findings))));
    // Closed before every other, it still makes room for none.
    store.set_state(0, State::Resolved, NOW).unwrap();
    store.set_state(1, State::SetAside, later(1)).unwrap();
    store.save_finding(&finding(count + 1), later(2)).unwrap();
    assert_eq!(state_of(&store, 1), None);
    assert_eq!(state_of(&store, 0), Some(State::Resolved));
    assert_eq!(store.last_id(), count + 1);
}

#[test]
fn what_the_user_was_not_told_of_yet_is_remembered() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path(), NOW);
    let review = Finding {
        level: Level::Review,
        ..finding(1)
    };
    store.save_untold(&review, NOW).unwrap();
    for id in 2..=5 {
        store.save_untold(&finding(id), NOW).unwrap();
    }
    store.save_finding(&finding(6), NOW).unwrap();
    // A later version changes nothing about it, nor does making room; the user does.
    store.save_finding(&finding(2), NOW).unwrap();
    store.set_state(3, State::SetAside, NOW).unwrap();
    store.set_state(4, State::Dismissed, NOW).unwrap();
    let high = |id| (id, Level::High);
    let waiting = [(1, Level::Review), high(2), high(3), high(5)];
    assert_eq!(store.untold(), waiting);
    drop(store);
    let mut store = open(dir.path(), NOW);
    assert_eq!(store.untold(), waiting);
    store.told(Level::High).unwrap();
    assert_eq!(store.untold(), waiting[..1]);
    drop(store);
    assert_eq!(open(dir.path(), NOW).untold(), waiting[..1]);
}

#[test]
fn ignored_items_are_kept_until_removed() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path(), NOW);
    let scope = |n: usize| IgnoreEntry {
        rule: RuleId::UnsignedUnusualFolder,
        scope: IgnoreScope::Folder(WinPath::new(format!(r"C:\demo\{n}"))),
    };
    let first = store.add_ignored(scope(1), NOW).unwrap();
    let second = store.add_ignored(scope(2), later(1)).unwrap();
    assert_eq!(store.add_ignored(scope(1), later(2)).unwrap(), first);
    assert!(store.remove_ignored(first).unwrap());
    assert!(!store.remove_ignored(first).unwrap());
    assert!(store.add_ignored(scope(1), NOW).unwrap() > second);
    drop(store);
    let mut store = open(dir.path(), later(500));
    let kept: Vec<_> = store
        .ignored()
        .iter()
        .map(|i| (i.added, &i.entry))
        .collect();
    assert_eq!(kept, [(later(1), &scope(2)), (NOW, &scope(1))]);
    for n in 3..=MAX_IGNORED {
        store.add_ignored(scope(n), NOW).unwrap();
    }
    assert!(matches!(
        store.add_ignored(scope(0), NOW),
        Err(Error::Full(Limit::Ignored))
    ));
}

#[test]
fn the_history_keeps_every_entry_and_the_undo_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path(), NOW);
    let run = store.start_run().unwrap();
    let undo: Vec<u8> = (0..=255).cycle().take(MAX_UNDO_BYTES).collect();
    let entries = [
        entry(run, 0, started(&undo)),
        entry(run, 0, done()),
        entry(run, 1, irreversible()),
        entry(
            run,
            1,
            StepEvent::Finished(Outcome::Failed(Failure::Other(-5))),
        ),
    ];
    for item in &entries {
        store.record_action(item.clone()).unwrap();
    }
    // Refused at the start, so that nothing is changed without the means to undo it.
    assert!(matches!(
        store.record_action(entry(run, 2, started(&vec![0; MAX_UNDO_BYTES + 1]))),
        Err(Error::TooLarge)
    ));
    drop(store);
    let mut store = open(dir.path(), NOW);
    assert_eq!(store.step(run, 0).unwrap(), entries[..2]);
    assert_eq!(store.step(run, 1).unwrap(), entries[2..]);
    assert_eq!(store.step(run, 2).unwrap(), []);
    let steps = store.steps(None, 10);
    let listed: Vec<_> = steps.iter().map(|s| (s.step, s.undoable)).collect();
    assert_eq!(listed, [(1, false), (0, true)]);
    assert_eq!(store.steps(Some((run, 1)), 10).len(), 1);
    assert_eq!(store.last_id(), 1);

    store
        .record_action(entry(run, 0, StepEvent::UndoStarted))
        .unwrap();
    let failed = StepEvent::UndoFinished(Err(Failure::Changed));
    store.record_action(entry(run, 0, failed)).unwrap();
    assert!(store.steps(None, 10)[1].undoable);
    store
        .record_action(entry(run, 0, StepEvent::UndoFinished(Ok(()))))
        .unwrap();
    assert!(!store.steps(None, 10)[1].undoable);
}

#[test]
fn only_history_without_unused_undo_data_expires() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path(), NOW);
    let run = store.start_run().unwrap();
    store
        .record_action(entry(run, 0, started(b"unused")))
        .unwrap();
    store
        .record_action(entry(run, 1, started(b"used")))
        .unwrap();
    store
        .record_action(entry(run, 1, StepEvent::UndoFinished(Ok(()))))
        .unwrap();
    store.record_action(entry(run, 2, irreversible())).unwrap();
    drop(store);
    let store = open(dir.path(), later(91));
    let steps: Vec<_> = store.steps(None, 10).iter().map(|s| s.step).collect();
    assert_eq!(steps, [0]);
}

#[test]
fn a_step_is_undoable_from_its_start_until_nothing_is_left_to_undo() {
    let ends = [
        (done(), true),
        (StepEvent::Finished(Outcome::AlreadyGone), false),
        (
            StepEvent::Finished(Outcome::Failed(Failure::Refused)),
            false,
        ),
        (StepEvent::UndoStarted, true),
        (StepEvent::UndoFinished(Err(Failure::Changed)), true),
        (StepEvent::UndoFinished(Ok(())), false),
    ];
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path(), NOW);
    let run = store.start_run().unwrap();
    for (step, (event, undoable)) in (0..).zip(ends) {
        store
            .record_action(entry(run, step, started(b"before")))
            .unwrap();
        assert!(store.steps(None, 1)[0].undoable, "half done {step}");
        store.record_action(entry(run, step, event)).unwrap();
        assert_eq!(store.steps(None, 1)[0].undoable, undoable, "{step}");
    }
    // A second start without data does not take away the first one.
    store
        .record_action(entry(run, 6, started(b"before")))
        .unwrap();
    store.record_action(entry(run, 6, irreversible())).unwrap();
    assert!(store.steps(None, 1)[0].undoable);
}

#[test]
fn a_half_done_step_survives_pruning_and_rewrite() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path(), NOW);
    let run = store.start_run().unwrap();
    let half_done = entry(run, 0, started(b"before"));
    store.record_action(half_done.clone()).unwrap();
    drop(store);
    let mut store = open(dir.path(), later(91));
    // Enough operations for the file to be rewritten.
    let large = Inventory {
        defender_on: false,
        places: Vec::new(),
        autostarts: Vec::new(),
        exclusions: vec![(ExclusionKind::Extension, "x".repeat(3 << 20))],
    };
    for _ in 0..3 {
        store.save_inventory(large.clone()).unwrap();
    }
    assert!(!dir.path().join("store-1.log").exists());
    drop(store);
    let store = open(dir.path(), later(200));
    assert!(store.steps(None, 1)[0].undoable);
    assert_eq!(store.step(run, 0).unwrap(), [half_done]);
}

#[test]
fn a_full_history_refuses_new_steps_but_not_their_outcome() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path(), NOW);
    // Written by hand: each recorded step is synced, too slow ten thousand times.
    drop(store);
    let count = u32::try_from(MAX_STEPS).unwrap();
    let mut bytes = fs::read(dir.path().join("store-1.log")).unwrap();
    for step in 0..count {
        let json = serde_json::to_string(&entry(1, step, irreversible())).unwrap();
        let line = format!(r#"{{"revision":1,"id":1,"record":{{"action":{json}}}}}"#);
        bytes.extend(framed(&line));
    }
    fs::write(dir.path().join("store-1.log"), bytes).unwrap();
    store = open(dir.path(), NOW);
    assert!(matches!(
        store.record_action(entry(2, 0, irreversible())),
        Err(Error::Full(Limit::Steps))
    ));
    store.record_action(entry(1, 0, done())).unwrap();
    // Old steps make room.
    let mut late = entry(2, 0, irreversible());
    late.at = later(91);
    store.record_action(late).unwrap();
}

#[test]
fn the_last_inventory_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path(), NOW);
    assert_eq!(store.inventory().unwrap(), None);
    store.save_inventory(Inventory::default()).unwrap();
    let inventory = Inventory {
        defender_on: true,
        places: Vec::new(),
        autostarts: vec![AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKCU\Run".into(),
            name: "Demo".into(),
            command: "demo.exe".into(),
            target: None,
        }],
        exclusions: vec![(ExclusionKind::Extension, ".demo".into())],
    };
    store.save_inventory(inventory.clone()).unwrap();
    drop(store);
    let store = open(dir.path(), later(1000));
    assert_eq!(store.inventory().unwrap(), Some(inventory));
}

#[test]
fn the_last_settings_are_kept() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path(), later(0));
    // As in a store of before settings existed.
    assert_eq!(store.settings(), None);
    let mut settings = Settings {
        observe_only: true,
        full_script_logging: false,
        hash_lists: false,
        yara_rules: true,
    };
    store.save_settings(settings).unwrap();
    settings.observe_only = false;
    store.save_settings(settings).unwrap();
    assert_eq!(store.settings(), Some(settings));
    store.flush().unwrap();
    drop(store);
    assert_eq!(open(dir.path(), later(0)).settings(), Some(settings));
}

#[test]
fn content_damaged_after_the_opening_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path(), NOW);
    store.save_finding(&finding(1), NOW).unwrap();
    let path = dir.path().join("store-1.log");
    let mut bytes = fs::read(&path).unwrap();
    let at = bytes.len() - 3;
    bytes[at] ^= 1;
    fs::write(&path, bytes).unwrap();
    assert!(matches!(store.finding(1), Err(Error::Damaged)));
}

fn framed(json: &str) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let sum: String = Sha256::digest(json)
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("{} {sum} {json}\n", json.len()).into_bytes()
}

#[test]
fn a_dismissed_finding_is_kept_as_such_and_makes_room() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path(), NOW);
    let count = u64::try_from(MAX_FINDINGS).unwrap();
    for id in 1..=count {
        store.save_finding(&finding(id), NOW).unwrap();
    }
    store.set_state(2, State::Dismissed, later(1)).unwrap();
    drop(store);
    let mut store = open(dir.path(), later(1));
    assert_eq!(state_of(&store, 2), Some(State::Dismissed));
    store.save_finding(&finding(count + 1), later(2)).unwrap();
    assert_eq!(state_of(&store, 2), None);
}

#[test]
fn an_inventory_saved_without_the_state_of_defender_is_still_read() {
    let dir = tempfile::tempdir().unwrap();
    drop(open(dir.path(), NOW));
    let mut bytes = fs::read(dir.path().join("store-1.log")).unwrap();
    let line = r#"{"revision":1,"id":0,"record":{"inventory":{"autostarts":[],"exclusions":[]}}}"#;
    bytes.extend(framed(line));
    fs::write(dir.path().join("store-1.log"), bytes).unwrap();
    let store = open(dir.path(), NOW);
    let expected = Inventory {
        defender_on: false,
        ..Inventory::default()
    };
    assert_eq!(store.inventory().unwrap(), Some(expected));
}
