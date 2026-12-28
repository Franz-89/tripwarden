//! Files and folders that another holds with a lock that is never answered.

use std::fs;
use std::time::{Duration, Instant};

use tripwarden_actions::{Failure, System};
use tripwarden_core::{Action, AutostartKind};

use super::super::Stage;
use super::autostart::entry;
use super::quarantine::{CONTENT, elevated, quarantine, sha256};
use super::{Sandbox, act, win_path};
use crate::winpath::oplock::{Oplock, held, polite};

/// Longer than the patience of the actions, far shorter than for ever.
const LIMIT: Duration = Duration::from_secs(9);

fn containers(sandbox: &Sandbox) -> usize {
    fs::read_dir(sandbox.quarantine()).map_or(0, |found| found.count())
}

#[test]
fn a_held_file_is_refused_and_stays() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let path = sandbox.file("held.bin", CONTENT);
    let kept = containers(&sandbox);
    let mut system = sandbox.system();
    let done = held(Oplock::file(&path), LIMIT, || {
        act(&mut system, &quarantine(&path, CONTENT))
    });
    assert_eq!(done, Err(Failure::Refused));
    assert_eq!(fs::read(&path).expect("untouched"), CONTENT);
    assert_eq!(containers(&sandbox), kept);
    act(&mut system, &quarantine(&path, CONTENT)).expect("free again");
}

#[test]
fn a_holder_that_answers_in_a_moment_does_not_stop_an_action() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let path = sandbox.file("indexed.bin", CONTENT);
    let holder = polite(&path);
    act(&mut sandbox.system(), &quarantine(&path, CONTENT)).expect("quarantine");
    assert!(
        holder.join().expect("holder"),
        "the lock was not in the way"
    );
    assert!(!path.exists());
}

#[test]
fn a_held_folder_stops_neither_a_quarantine_nor_a_restore_for_ever() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let folder = sandbox.folder.join("files").join("held");
    fs::create_dir(&folder).expect("folder");
    let path = folder.join("inside.bin");
    fs::write(&path, CONTENT).expect("write");
    let mut system = sandbox.system();
    let done = held(Oplock::folder(&folder), LIMIT, || {
        act(&mut system, &quarantine(&path, CONTENT))
    });
    assert_eq!(done, Err(Failure::Refused));
    assert_eq!(fs::read(&path).expect("untouched"), CONTENT);

    let undo = act(&mut system, &quarantine(&path, CONTENT)).expect("quarantine");
    let done = held(Oplock::folder(&folder), LIMIT, || system.undo(&undo));
    assert_eq!(done, Err(Failure::Refused));
    assert!(!path.exists());
    system.undo(&undo).expect("restore");
    assert_eq!(fs::read(&path).expect("read"), CONTENT);
}

#[test]
fn a_file_held_once_it_is_open_is_not_deleted_and_nothing_waits_for_ever() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let path = sandbox.file("late.bin", CONTENT);
    let mut system = sandbox.system();
    let action = quarantine(&path, CONTENT);
    system.prepare(&action).expect("prepare").expect("data");
    let kept = containers(&sandbox);
    // Taken while the container is written: others may read, deleting waits.
    let (held_by_hook, place) = (
        std::sync::Arc::new(std::sync::Mutex::new(None)),
        path.clone(),
    );
    let taken = std::sync::Arc::clone(&held_by_hook);
    system.hook.run = Some((
        Stage::Sealed,
        Box::new(move || *taken.lock().expect("lock") = Some(Oplock::shared_file(&place))),
    ));
    let begun = Instant::now();
    let (sender, answer) = std::sync::mpsc::channel();
    let done = std::thread::scope(|scope| {
        scope.spawn(|| sender.send(system.quarantine(&win_path(&path), &sha256(CONTENT))));
        let answer = answer.recv_timeout(LIMIT);
        held_by_hook.lock().expect("lock").take();
        answer.expect("still waiting")
    });
    assert!(begun.elapsed() < LIMIT);
    // Either the lock does not stand in the way of deleting, or the file stays.
    match done {
        Ok(()) => assert!(!path.exists()),
        Err(failure) => {
            assert_eq!(failure, Failure::Refused);
            assert_eq!(fs::read(&path).expect("untouched"), CONTENT);
            assert_eq!(containers(&sandbox), kept);
        }
    }
}

#[test]
fn a_held_entry_or_program_of_an_entry_is_refused() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let mut system = sandbox.system();
    let folder = sandbox.text("startup");
    let startup = AutostartKind::StartupFolder;
    // A script, which only the action opens, and a shortcut, which reading the folder opens.
    for name in ["held.bat", "held.lnk"] {
        let file = sandbox.folder.join("startup").join(name);
        fs::write(&file, b"rem harmless").expect("write");
        let command = format!("\"{}\"", file.display());
        let target = (name == "held.bat").then_some(file.as_path());
        let seen = entry(startup, &folder, name, &command, target);
        let action = Action::RemoveAutostart(seen);
        let done = held(Oplock::file(&file), LIMIT, || system.prepare(&action));
        assert_eq!(done, Err(Failure::Refused), "{name}");
        assert_eq!(fs::read(&file).expect("untouched"), b"rem harmless");
        fs::remove_file(&file).expect("remove");
    }

    // The program a `Run` entry starts is looked at to know whose it is.
    let program = sandbox.file("held.exe", b"not a program");
    let command = format!("\"{}\" -start", program.display());
    let run = super::autostart::RUN;
    let seen = entry(AutostartKind::RunKey, run, "held", &command, Some(&program));
    sandbox.set_text(run, "held", &command);
    let action = Action::RemoveAutostart(seen);
    let done = held(Oplock::file(&program), LIMIT, || system.prepare(&action));
    assert_eq!(done, Err(Failure::Refused));
}
