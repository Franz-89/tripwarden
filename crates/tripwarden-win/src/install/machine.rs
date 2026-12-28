//! What only a virtual machine can check: the installation itself, on the real folders and the
//! real service control manager. These tests run only when asked for by name with `--ignored`,
//! and do nothing unless `TRIPWARDEN_VIRTUAL_MACHINE` is `1`, which is set only there.

use std::path::PathBuf;

use super::*;

/// The `tripwarden.exe` to install, in a folder with `tripwarden-scan.exe`.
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

#[test]
#[ignore = "installs a service: virtual machine only"]
fn installs_starts_upgrades_stops_and_uninstalls() {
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
