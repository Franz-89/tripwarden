//! What only a virtual machine can check: the real interfaces, on objects prepared there.
//! None of these runs unless asked for by name with `--ignored`.

use tripwarden_actions::System;
use tripwarden_core::{Action, AutostartKind, ExclusionKind};

use super::super::manager::{Manager, Windows};
use super::super::{Places, WindowsSystem};

/// The system of this machine, with its quarantine in the folder of the program data.
fn system() -> WindowsSystem {
    let data = std::env::var_os("ProgramData").expect("ProgramData");
    let places = Places::of_this_pc(std::path::Path::new(&data).join("Tripwarden-test"));
    WindowsSystem::new(places.expect("places"))
}

fn round_trip(action: &Action) {
    let mut system = system();
    let undo = system.prepare(action).expect("prepare").expect("data");
    match action {
        Action::RemoveAutostart(entry) => system.remove_autostart(entry),
        Action::RemoveExclusion { kind, value } => system.remove_exclusion(*kind, value),
        _ => panic!("no round trip"),
    }
    .expect("action");
    system.undo(&undo).expect("undo");
    system.undo(&undo).expect("undo again");
}

/// The entry of `kind` named by the variable `variable`, made in the virtual machine before.
fn prepared(kind: AutostartKind, variable: &str) -> Action {
    let name = std::env::var(variable).expect("the name of the object made for this test");
    let entry = crate::autostart::inventory()
        .entries
        .into_iter()
        .find(|entry| entry.kind == kind && entry.name == name)
        .expect("the object is there");
    Action::RemoveAutostart(entry)
}

#[test]
#[ignore = "changes the system: only in the virtual machine"]
fn a_real_service_is_disabled_and_enabled() {
    round_trip(&prepared(AutostartKind::Service, "TRIPWARDEN_VM_SERVICE"));
}

#[test]
#[ignore = "changes the system: only in the virtual machine"]
fn a_real_task_is_disabled_and_enabled() {
    round_trip(&prepared(
        AutostartKind::ScheduledTask,
        "TRIPWARDEN_VM_TASK",
    ));
}

#[test]
#[ignore = "changes the system: only in the virtual machine"]
fn a_real_wmi_binding_is_removed_and_made_again() {
    round_trip(&prepared(
        AutostartKind::WmiSubscription,
        "TRIPWARDEN_VM_CONSUMER",
    ));
}

#[test]
#[ignore = "changes the system: only in the virtual machine"]
fn a_real_exclusion_is_removed_and_added_again() {
    let (kind, value) = (ExclusionKind::Path, r"C:\Tripwarden-test-exclusion");
    Windows.add_exclusion(kind, value).expect("add");
    round_trip(&Action::RemoveExclusion {
        kind,
        value: value.to_owned(),
    });
    Windows.remove_exclusion(kind, value).expect("clean up");
}

#[test]
#[ignore = "changes the system: only in the virtual machine"]
fn real_time_protection_is_turned_on() {
    Windows.enable_real_time().expect("enable");
}
