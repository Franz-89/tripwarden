//! What the store finds after interruptions and damage.

use std::fs;
use std::path::{Path, PathBuf};

use tripwarden_core::{Action, Timestamp};
use tripwarden_store::{ActionEntry, Error, Problem, StepEvent, Store};

const NOW: Timestamp = Timestamp(1_800_000_000_000);

fn open(dir: &Path) -> (Store, Vec<Problem>) {
    Store::open(dir, NOW).unwrap()
}

fn log(dir: &Path, generation: u64) -> PathBuf {
    dir.join(format!("store-{generation}.log"))
}

/// A store whose last id went 10, 20, 30, one line each, after the header and the end of the
/// snapshot.
fn three_lines() -> (tempfile::TempDir, Vec<Vec<u8>>) {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, _) = open(dir.path());
    for id in [10, 20, 30] {
        store.raise_last_id(id).unwrap();
    }
    drop(store);
    let bytes = fs::read(log(dir.path(), 1)).unwrap();
    let lines = bytes
        .split_inclusive(|&b| b == b'\n')
        .map(<[u8]>::to_vec)
        .collect();
    (dir, lines)
}

#[test]
fn a_new_folder_and_an_empty_file_give_an_empty_store() {
    let dir = tempfile::tempdir().unwrap();
    for _ in 0..2 {
        let (store, problems) = open(dir.path());
        assert_eq!((store.last_id(), problems), (0, vec![]));
    }
    fs::write(log(dir.path(), 1), b"").unwrap();
    let (mut store, problems) = open(dir.path());
    assert_eq!((store.last_id(), problems), (0, vec![]));
    store.raise_last_id(3).unwrap();
    drop(store);
    assert_eq!(open(dir.path()).0.last_id(), 3);
}

#[test]
fn a_missing_folder_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing");
    assert!(matches!(Store::open(&missing, NOW), Err(Error::Io(_))));
}

#[test]
fn a_cut_at_any_byte_of_the_last_line_never_gives_an_id_back() {
    let (_, lines) = three_lines();
    assert_eq!(lines.len(), 5);
    let before: Vec<u8> = lines[..4].concat();
    let last = &lines[4];
    for cut in 0..=last.len() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(log(dir.path(), 1), [&before[..], &last[..cut]].concat()).unwrap();
        let (store, problems) = open(dir.path());
        if cut == 0 {
            assert_eq!((store.last_id(), problems), (20, vec![]));
        } else if cut == last.len() {
            assert_eq!((store.last_id(), problems), (30, vec![]));
        } else {
            let expected = Problem::IncompleteLine { bytes: cut as u64 };
            assert_eq!(problems, [expected], "cut {cut}");
            assert_eq!(store.last_id(), 20 + cut as u64);
            drop(store);
            // The removal and the skipped numbers are both on disk.
            let (again, problems) = open(dir.path());
            assert_eq!((again.last_id(), problems), (20 + cut as u64, vec![]));
        }
    }
}

#[test]
fn a_damaged_line_costs_that_line_only() {
    let (dir, lines) = three_lines();
    for damaged in [3, 4] {
        let mut changed = lines.clone();
        let at = changed[damaged].len() - 3;
        changed[damaged][at] ^= 1;
        fs::write(log(dir.path(), 1), changed.concat()).unwrap();
        let offset = lines[..damaged].concat().len() as u64;
        let skipped = lines[damaged].len() as u64;
        let (mut store, problems) = open(dir.path());
        assert_eq!(problems, [Problem::DamagedLine { offset }]);
        let last = store.last_id();
        // The lost line may have held a higher id than any other.
        let expected = if damaged == 3 {
            30.max(10 + skipped)
        } else {
            20 + skipped
        };
        assert_eq!(last, expected);
        store.raise_last_id(last + 1).unwrap();
        drop(store);
        assert_eq!(open(dir.path()).0.last_id(), last + 1);
    }
}

#[test]
fn a_line_without_end_is_not_loaded() {
    let (dir, lines) = three_lines();
    let mut bytes = lines.concat();
    bytes.extend(std::iter::repeat_n(b'x', 20 << 20));
    bytes.push(b'\n');
    bytes.extend_from_slice(&lines[4]);
    fs::write(log(dir.path(), 1), bytes).unwrap();
    let (store, problems) = open(dir.path());
    let offset = lines.concat().len() as u64;
    assert_eq!(problems, [Problem::DamagedLine { offset }]);
    assert!(store.last_id() > 20 << 20);
}

#[test]
fn a_newer_version_stops_the_opening_and_nothing_changes() {
    let (dir, _) = three_lines();
    let json = r#"{"revision":0,"id":0,"record":{"header":{"version":2,"more":true}}}"#;
    let newer = framed(json);
    for generation in [1, 2] {
        // The older file ends with an interrupted write, which must be left alone.
        let mut old = fs::read(log(dir.path(), 1)).unwrap();
        old.extend_from_slice(b"12 ab");
        fs::write(log(dir.path(), 1), &old).unwrap();
        fs::write(log(dir.path(), generation), &newer).unwrap();
        let result = Store::open(dir.path(), NOW);
        assert!(matches!(result, Err(Error::NewerVersion { version: 2 })));
        assert_eq!(fs::read(log(dir.path(), generation)).unwrap(), newer);
        if generation == 2 {
            assert_eq!(fs::read(log(dir.path(), 1)).unwrap(), old);
        }
    }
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
fn the_highest_complete_generation_wins_and_the_others_go() {
    let (dir, lines) = three_lines();
    let older = lines[..3].concat();
    fs::write(log(dir.path(), 2), lines.concat()).unwrap();
    fs::write(log(dir.path(), 1), &older).unwrap();
    fs::write(dir.path().join("notes.txt"), b"not ours").unwrap();
    fs::write(dir.path().join("store-x.log"), b"not ours").unwrap();
    let (store, problems) = open(dir.path());
    assert_eq!((store.last_id(), problems), (30, vec![]));
    assert!(!log(dir.path(), 1).exists() && log(dir.path(), 2).exists());
    assert!(dir.path().join("notes.txt").exists() && dir.path().join("store-x.log").exists());
}

#[test]
fn a_generation_still_being_written_is_ignored_at_every_length() {
    let (_, lines) = three_lines();
    // Header and end of snapshot: the new file is complete only with the whole of the second.
    let newer = lines[..2].concat();
    for cut in 0..newer.len() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(log(dir.path(), 1), lines.concat()).unwrap();
        fs::write(log(dir.path(), 2), &newer[..cut]).unwrap();
        let (store, problems) = open(dir.path());
        assert_eq!((store.last_id(), problems), (30, vec![]), "cut {cut}");
        assert!(!log(dir.path(), 2).exists());
    }
}

#[test]
fn an_unusable_generation_is_set_aside_and_never_overwrites_one_set_aside_before() {
    let (dir, lines) = three_lines();
    fs::write(dir.path().join("store-1.damaged"), b"earlier").unwrap();
    let junk = vec![b'?'; 500];
    fs::write(log(dir.path(), 2), lines.concat()).unwrap();
    fs::write(log(dir.path(), 1), &junk).unwrap();
    let (store, problems) = open(dir.path());
    // The unreadable file may have held higher ids.
    assert!(store.last_id() >= 30);
    let file = "store-1.1.damaged".to_owned();
    assert_eq!(problems, [Problem::Preserved { file: file.clone() }]);
    assert_eq!(fs::read(dir.path().join(file)).unwrap(), junk);
    assert_eq!(
        fs::read(dir.path().join("store-1.damaged")).unwrap(),
        b"earlier"
    );
    assert!(
        fs::read(log(dir.path(), 2))
            .unwrap()
            .starts_with(&lines.concat())
    );
}

#[test]
fn a_stale_generation_does_not_give_numbers_back() {
    // The newest file lost the end of its snapshot, so the stale one is chosen.
    let (dir, lines) = three_lines();
    let mut newest = lines.clone();
    let at = newest[1].len() - 3;
    newest[1][at] ^= 1;
    fs::write(log(dir.path(), 2), newest.concat()).unwrap();
    fs::write(log(dir.path(), 1), lines[..3].concat()).unwrap();
    let (store, _) = open(dir.path());
    assert!(store.last_id() >= 30);
    drop(store);
    assert!(open(dir.path()).0.last_id() >= 30);
}

#[test]
fn a_file_with_nothing_readable_is_set_aside_not_emptied() {
    for junk in [vec![b'?'; 500], [vec![b'?'; 500], b"\n".to_vec()].concat()] {
        let dir = tempfile::tempdir().unwrap();
        fs::write(log(dir.path(), 1), &junk).unwrap();
        let (mut store, problems) = open(dir.path());
        let file = "store-1.damaged".to_owned();
        assert_eq!(problems, [Problem::Preserved { file: file.clone() }]);
        assert_eq!(fs::read(dir.path().join(file)).unwrap(), junk);
        let last = store.last_id();
        assert!(last >= junk.len() as u64);
        store.raise_last_id(last + 1).unwrap();
        drop(store);
        let (again, problems) = open(dir.path());
        assert_eq!((again.last_id(), problems), (last + 1, vec![]));
    }
}

#[test]
fn a_copy_is_not_deleted_while_the_chosen_file_has_damaged_lines() {
    let (dir, lines) = three_lines();
    let mut newest = lines.clone();
    let at = newest[3].len() - 3;
    newest[3][at] ^= 1;
    fs::write(log(dir.path(), 2), newest.concat()).unwrap();
    let (_, problems) = open(dir.path());
    let file = "store-1.damaged".to_owned();
    assert!(problems.contains(&Problem::Preserved { file: file.clone() }));
    assert_eq!(fs::read(dir.path().join(file)).unwrap(), lines.concat());
}

#[test]
fn an_unfinished_rewrite_is_deleted_even_when_damaged() {
    let (dir, lines) = three_lines();
    let action = action_line(dir.path());
    let older = fs::read(log(dir.path(), 1)).unwrap();
    let zeros = vec![0_u8; 500];
    // What a power cut may leave of a snapshot: every good line repeats the same numbers, and
    // its history is a copy of what the older file holds.
    let newer = [
        zeros.clone(),
        [zeros.as_slice(), b"\n"].concat(),
        [lines[0].as_slice(), &zeros, b"\n"].concat(),
        [&zeros, b"\n".as_slice(), &lines[0], &lines[0]].concat(),
        [action.as_slice(), &zeros, b"\n"].concat(),
    ];
    for (case, newer) in newer.iter().enumerate() {
        fs::write(log(dir.path(), 1), &older).unwrap();
        fs::write(log(dir.path(), 2), newer).unwrap();
        let (mut store, problems) = open(dir.path());
        assert_eq!(problems, [], "{case}");
        assert!(!log(dir.path(), 2).exists(), "{case}");
        assert!(!dir.path().join("store-2.damaged").exists(), "{case}");
        // Numbers that the unreadable text may have held are still skipped, and stay so.
        let last = store.last_id();
        assert!(last > 30, "{case}");
        let run = store.start_run().unwrap();
        drop(store);
        let (mut again, problems) = open(dir.path());
        assert_eq!((again.last_id(), problems), (last, vec![]), "{case}");
        assert!(again.start_run().unwrap() > run, "{case}");
    }
}

#[test]
fn a_later_file_that_was_in_use_is_set_aside() {
    // Its end of snapshot was damaged afterwards, and the older file could not be deleted.
    // What was appended shows in a number that moved, or in history the older file lacks.
    let (dir, lines) = three_lines();
    let action = action_line(dir.path());
    let older = fs::read(log(dir.path(), 1)).unwrap();
    let id_moved = lines.concat();
    let revision_moved = [lines[..2].concat(), {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, _) = open(dir.path());
        store.start_run().unwrap();
        drop(store);
        let bytes = fs::read(log(dir.path(), 1)).unwrap();
        bytes[lines[..2].concat().len()..].to_vec()
    }]
    .concat();
    // The action entry changes neither number.
    let header = framed(r#"{"revision":0,"id":30,"record":{"header":{"version":1}}}"#);
    let history_only = [header, lines[1].clone(), action].concat();
    for (case, mut newer) in [id_moved, revision_moved, history_only]
        .into_iter()
        .enumerate()
    {
        let complete = newer.split_inclusive(|&b| b == b'\n').take(2);
        let at = complete.map(<[u8]>::len).sum::<usize>() - 3;
        newer[at] ^= 1;
        // The third case does not know the action in the older file.
        let older = if case == 2 {
            lines.concat()
        } else {
            older.clone()
        };
        fs::write(log(dir.path(), 1), older).unwrap();
        fs::write(log(dir.path(), 2), &newer).unwrap();
        let (mut store, problems) = open(dir.path());
        let kept = problems.iter().find_map(|problem| match problem {
            Problem::Preserved { file } => Some(file.clone()),
            _ => None,
        });
        let kept = kept.unwrap_or_else(|| panic!("{case}: {problems:?}"));
        assert_eq!(fs::read(dir.path().join(kept)).unwrap(), newer, "{case}");
        assert!(store.last_id() >= 30, "{case}");
        assert!(store.start_run().unwrap() > 1, "{case}");
    }
}

/// Records one action in the store of `three_lines`, which moves neither number, and returns
/// its line.
fn action_line(dir: &Path) -> Vec<u8> {
    let before = fs::read(log(dir, 1)).unwrap().len();
    let (mut store, _) = open(dir);
    store
        .record_action(ActionEntry {
            run: 0,
            step: 0,
            finding: 1,
            action: Action::EnableDefender,
            at: NOW,
            event: StepEvent::Started { undo: None },
        })
        .unwrap();
    drop(store);
    fs::read(log(dir, 1)).unwrap().split_off(before)
}
