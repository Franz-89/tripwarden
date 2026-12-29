//! What only a virtual machine can check: the installation itself, on the real folders and the
//! real service control manager. These tests run only when asked for by name with `--ignored`,
//! and do nothing unless `TRIPWARDEN_VIRTUAL_MACHINE` is `1`, which is set only there.

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};

use super::flow::{Desktop, Outcome, Part, Step};
use super::*;

/// There is one installation, so one test at a time.
fn alone() -> MutexGuard<'static, ()> {
    static ALONE: Mutex<()> = Mutex::new(());
    ALONE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The `tripwarden.exe` to install, in a folder with the other programs.
fn source() -> PathBuf {
    let machine = std::env::var("TRIPWARDEN_VIRTUAL_MACHINE");
    assert_eq!(
        machine.as_deref(),
        Ok("1"),
        "this test installs a service: virtual machine only"
    );
    PathBuf::from(std::env::var_os("TRIPWARDEN_VM_PROGRAMS").expect("TRIPWARDEN_VM_PROGRAMS"))
        .join("tripwarden.exe")
}

/// Removes each part: `Changed` for those that were there and ours.
fn taken_away() -> [Step<Outcome>; 3] {
    let mut parts = this_pc(Path::new("")).expect("this PC").2;
    [Part::EventSource, Part::Shortcut, Part::Autostart].map(|part| parts.remove(part))
}

/// The icon as Windows starts it, but with the rights of this test.
fn icon() -> std::process::Child {
    let window = this_pc(Path::new("")).expect("this PC").2.window;
    let icon = std::process::Command::new(window).arg("--tray").spawn();
    icon.expect("the icon")
}

#[test]
#[ignore = "installs a service: virtual machine only"]
fn adds_and_removes_what_windows_shows() {
    let _alone = alone();
    let source = source();
    install(&source, true, false).expect("install");
    assert_eq!(taken_away(), [const { Ok(Outcome::Changed) }; 3]);
    install(&source, true, false).expect("install again");
    let mut before = icon();
    install(&source, true, false).expect("install over a running icon");
    assert!(before.try_wait().expect("the icon").is_some());
    let mut before = icon();
    uninstall(true, Remove::default()).expect("uninstall");
    assert!(before.try_wait().expect("the icon").is_some());
    assert_eq!(taken_away(), [const { Ok(Outcome::Unchanged) }; 3]);
}

#[test]
#[ignore = "installs a service: virtual machine only"]
fn installs_starts_upgrades_stops_and_uninstalls() {
    let _alone = alone();
    let source = source();
    let everything = Remove {
        data: true,
        quarantine: true,
    };
    install(&source, true, false).expect("install");
    start(true).expect("start");
    // Over itself while it runs: it runs again.
    install(&source, true, false).expect("install again");
    stop(true).expect("stop");
    start(true).expect("start again");
    uninstall(true, Remove::default()).expect("uninstall");
    assert!(data_folder().expect("data folder").is_dir());
    install(&source, true, true).expect("install and start");
    uninstall(true, everything).expect("uninstall everything");
    assert!(!data_folder().expect("data folder").exists());
}
