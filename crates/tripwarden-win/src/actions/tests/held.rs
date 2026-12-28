//! What is kept in quarantine for a step: how large it is, and deleting it for good.

use std::fs;
use std::path::{Path, PathBuf};

use tripwarden_actions::{Failure, System};
use tripwarden_core::Action;

use super::super::Stage;
use super::attacks::make_junction;
use super::autostart::{RUN, run_entry};
use super::quarantine::{CONTENT, elevated, quarantine, set_permissions, sha256};
use super::{Fault, Sandbox, act, win_path};

/// The container, or the leftover of one, that the undo data names.
pub(super) fn kept_at(sandbox: &Sandbox, undo: &[u8], extension: &str) -> PathBuf {
    let value: serde_json::Value = serde_json::from_slice(undo).expect("undo data");
    let item = value["item"].as_u64().expect("an item");
    sandbox
        .quarantine()
        .join(format!("{item:016x}.{extension}"))
}

/// A file of the test moved into quarantine: where it was and the data to undo it.
fn taken(sandbox: &Sandbox) -> (PathBuf, Vec<u8>) {
    let path = sandbox.file("taken.bin", CONTENT);
    let undo = act(&mut sandbox.system(), &quarantine(&path, CONTENT)).expect("quarantine");
    (path, undo)
}

/// Nothing is kept: both questions say so.
fn nothing_kept(sandbox: &Sandbox, undo: &[u8]) {
    let mut system = sandbox.system();
    assert_eq!(system.held_size(undo), Err(Failure::AlreadyGone));
    assert_eq!(system.discard(undo), Err(Failure::AlreadyGone));
}

#[test]
fn a_kept_file_is_measured_and_deleted_for_good() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let (path, undo) = taken(&sandbox);
    let other = sandbox.file("other.bin", CONTENT);
    let second = act(&mut sandbox.system(), &quarantine(&other, CONTENT)).expect("quarantine");
    let container = kept_at(&sandbox, &undo, "twq");
    let size = fs::metadata(&container).expect("container").len();
    let mut system = sandbox.system();
    assert_eq!(system.held_size(&undo), Ok(size));
    assert!(container.exists(), "measuring changes nothing");

    system.discard(&undo).expect("discard");
    assert!(!container.exists());
    assert!(!path.exists(), "nothing was restored");
    assert!(kept_at(&sandbox, &second, "twq").exists(), "another stays");
    nothing_kept(&sandbox, &undo);
    assert_eq!(system.undo(&undo), Err(Failure::AlreadyGone));
}

#[test]
fn deleting_never_touches_the_original_place() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    for content in [CONTENT, b"someone else's"] {
        let (path, undo) = taken(&sandbox);
        fs::write(&path, content).expect("take the place");
        sandbox.system().discard(&undo).expect("discard");
        assert_eq!(fs::read(&path).expect("read"), content);
    }
}

#[test]
fn a_damaged_container_can_be_measured_and_deleted() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    for bytes in [&b""[..], b"not a container"] {
        let (_, undo) = taken(&sandbox);
        let container = kept_at(&sandbox, &undo, "twq");
        fs::write(&container, bytes).expect("damage");
        let mut system = sandbox.system();
        assert_eq!(system.held_size(&undo), Ok(bytes.len() as u64));
        system.discard(&undo).expect("discard");
        assert!(!container.exists());
    }
}

#[test]
fn what_is_not_there_is_already_gone() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    // Before there is a quarantine folder at all.
    let fresh = Sandbox::new();
    let path = fresh.file("never.bin", CONTENT);
    let undo = fresh
        .system()
        .prepare(&quarantine(&path, CONTENT))
        .expect("prepare")
        .expect("data");
    nothing_kept(&fresh, &undo);
    assert!(!fresh.quarantine().exists(), "asking makes nothing");

    let (_, undo) = taken(&sandbox);
    fs::remove_file(kept_at(&sandbox, &undo, "twq")).expect("remove");
    nothing_kept(&sandbox, &undo);
}

#[test]
fn a_leftover_of_an_interrupted_quarantine_is_deleted() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    for stage in [Stage::Writing, Stage::Verified] {
        let path = sandbox.file("half.bin", CONTENT);
        let mut system = sandbox.system();
        let undo = system
            .prepare(&quarantine(&path, CONTENT))
            .expect("prepare")
            .expect("data");
        system.hook.at = Some((stage, Fault::Crash));
        let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            system.quarantine(&win_path(&path), &sha256(CONTENT))
        }));
        assert!(done.is_err(), "{stage:?} not reached");
        let partial = kept_at(&sandbox, &undo, "part");
        assert!(partial.exists(), "{stage:?}");
        let mut system = sandbox.system();
        assert_eq!(system.held_size(&undo), Err(Failure::AlreadyGone));
        assert!(partial.exists(), "measuring changes nothing");
        assert_eq!(system.discard(&undo), Err(Failure::AlreadyGone));
        assert!(!partial.exists(), "{stage:?}");
        assert_eq!(fs::read(&path).expect("the original"), CONTENT);
    }
}

#[test]
fn an_original_still_there_stays_when_its_container_is_deleted() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let path = sandbox.file("sealed.bin", CONTENT);
    let mut system = sandbox.system();
    let undo = system
        .prepare(&quarantine(&path, CONTENT))
        .expect("prepare")
        .expect("data");
    system.hook.at = Some((Stage::Sealed, Fault::Crash));
    let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        system.quarantine(&win_path(&path), &sha256(CONTENT))
    }));
    assert!(done.is_err());
    sandbox.system().discard(&undo).expect("discard");
    assert_eq!(fs::read(&path).expect("the original"), CONTENT);
}

/// `put` puts something that is not a container where the container was; it gives what nothing
/// may reach, or `None` when it could not be put there.
fn replaced(put: impl Fn(&Sandbox, &Path) -> Option<PathBuf>) {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    for extension in ["twq", "part"] {
        let (_, undo) = taken(&sandbox);
        let container = kept_at(&sandbox, &undo, "twq");
        let place = kept_at(&sandbox, &undo, extension);
        if extension == "twq" {
            fs::remove_file(&container).expect("remove");
        }
        let Some(victim) = put(&sandbox, &place) else {
            println!("no right to create links: not tested");
            return;
        };
        let mut system = sandbox.system();
        if extension == "twq" {
            assert_eq!(system.held_size(&undo), Err(Failure::Changed));
            assert_eq!(system.discard(&undo), Err(Failure::Changed));
            assert_eq!(system.undo(&undo), Err(Failure::Changed));
        } else {
            // Something odd in the place of a leftover does not keep the container from going.
            system.discard(&undo).expect("discard");
            assert!(!container.exists());
        }
        assert!(fs::symlink_metadata(&place).is_ok(), "left as it is");
        assert_eq!(fs::read(victim.join("precious")).expect("victim"), CONTENT);
    }
}

fn victim(sandbox: &Sandbox) -> PathBuf {
    let victim = sandbox.folder.join("files").join("victim");
    fs::create_dir_all(&victim).expect("folder");
    fs::write(victim.join("precious"), CONTENT).expect("write");
    victim
}

#[test]
fn a_folder_in_the_place_of_a_container_is_left() {
    replaced(|sandbox, place| {
        fs::create_dir(place).expect("folder");
        Some(victim(sandbox))
    });
}

#[test]
fn a_junction_in_the_place_of_a_container_is_not_followed() {
    replaced(|sandbox, place| {
        fs::create_dir(place).expect("folder");
        let victim = victim(sandbox);
        assert!(make_junction(place, &victim), "not made");
        Some(victim)
    });
}

#[test]
fn a_link_in_the_place_of_a_container_is_not_followed() {
    replaced(|sandbox, place| {
        let victim = victim(sandbox);
        std::os::windows::fs::symlink_file(victim.join("precious"), place).ok()?;
        Some(victim)
    });
}

#[test]
fn a_quarantine_folder_that_others_can_enter_is_not_deleted_from() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let (_, undo) = taken(&sandbox);
    set_permissions(
        &sandbox.quarantine(),
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)",
    );
    let mut system = sandbox.system();
    assert_eq!(system.held_size(&undo), Err(Failure::Refused));
    assert_eq!(system.discard(&undo), Err(Failure::Refused));
    assert!(kept_at(&sandbox, &undo, "twq").exists());
}

#[test]
fn undo_data_that_keeps_nothing_has_nothing_to_delete() {
    let sandbox = Sandbox::new();
    let (seen, command) = run_entry(&sandbox, "kept");
    sandbox.set_text(RUN, "kept", &command);
    let undo = act(&mut sandbox.system(), &Action::RemoveAutostart(seen)).expect("remove");
    nothing_kept(&sandbox, &undo);
    assert_eq!(sandbox.value(RUN, "kept"), None, "nothing was restored");

    // Data that cannot be read is not taken for data that keeps nothing.
    let mut system = sandbox.system();
    for bytes in [&b"not undo data"[..], br#"{"v":2,"kind":"quarantine"}"#] {
        // `ERROR_UNKNOWN_REVISION`.
        assert_eq!(system.held_size(bytes), Err(Failure::Other(1305)));
        assert_eq!(system.discard(bytes), Err(Failure::Other(1305)));
    }
}

#[test]
fn a_file_with_other_permissions_does_not_stand_for_the_kept_one() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let (path, undo) = taken(&sandbox);
    fs::write(&path, CONTENT).expect("the same content");
    set_permissions(&path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)");
    let mut system = sandbox.system();
    assert_eq!(system.undo(&undo), Err(Failure::Changed));
    assert!(kept_at(&sandbox, &undo, "twq").exists());
}
