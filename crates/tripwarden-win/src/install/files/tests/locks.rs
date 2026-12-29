//! Files and folders that a user holds with a lock that is never answered.

use std::time::Duration;

use super::*;
use crate::winpath::oplock::{Oplock, held};

/// Far longer than the requests of one step may wait, far shorter than for ever.
const LIMIT: Duration = Duration::from_secs(25);

#[test]
fn a_held_program_to_install_or_folder_stops_before_anything_is_made() {
    let root = Root::new();
    let window = root.source().with_file_name("tripwarden-ui.exe");
    let error = held(Oplock::file(&window), LIMIT, || root.install()).unwrap_err();
    assert!(error.contains("tripwarden-ui.exe"), "{error}");
    assert!(!root.program().exists() && !root.data().exists());

    planted(&root.data(), &format!("{DATA_FOLDER_SDDL}(A;OICI;FA;;;BU)"));
    let error = held(Oplock::folder(&root.data()), LIMIT, || root.install()).unwrap_err();
    assert!(error.contains("cannot be used"), "{error}");
    assert_eq!(root.installed(), []);
}

#[test]
fn an_installed_program_that_is_held_stays_until_the_next_run() {
    let root = Root::new();
    root.offer("old");
    root.install().unwrap();
    root.offer("new");
    let path = root.program().join("tripwarden.exe");
    // Users may read the installed programs, which is enough for such a lock.
    for lock in [Oplock::shared_file, Oplock::attributes_only] {
        held(lock(&path), LIMIT, || root.install()).unwrap_err();
        assert_eq!(root.installed(), version("old"));
        let error = held(lock(&path), LIMIT, || root.uninstall(false, false)).unwrap_err();
        assert!(error.contains("cannot be removed"), "{error}");
    }
    root.uninstall(false, false).unwrap();
    assert!(!root.program().exists());
}

#[test]
fn the_mark_of_a_running_installation_does_not_hold_up_its_end() {
    let root = Root::new();
    let mark = root.program().with_file_name(LOCK);
    let mut files = root.files();
    files.lock().unwrap();
    held(Oplock::attributes_only(&mark), LIMIT, move || drop(files));
    // What stays keeps nobody out, is of no use to a user, and goes with the next run.
    let file = File::open(&mark).unwrap();
    assert!(access::trusted(&file, u32::MAX).unwrap());
    drop(file);
    root.install().unwrap();
    assert!(!mark.exists());
}
