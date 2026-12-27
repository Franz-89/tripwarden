//! Only processes that these tests start are ever asked to be ended: a child, and the test
//! itself seen from its child.

use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

use tripwarden_actions::Failure;
use tripwarden_core::{ProcessKey, Timestamp};

use super::super::process::{is_ancestor, terminate};
use crate::collector::Running;
use crate::process_table::snapshot_processes;

const HELPER: &str = "TRIPWARDEN_TEST_HELPER";

fn key_of(pid: u32) -> ProcessKey {
    snapshot_processes()
        .into_iter()
        .find(|key| key.pid == pid)
        .expect("the process is running")
}

fn helper_command(what: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().expect("this program"));
    command
        .args(["--exact", "actions::tests::process::helper"])
        .env(HELPER, what)
        .stdout(Stdio::null());
    command
}

fn sleeper() -> Child {
    helper_command("sleep").spawn().expect("start a child")
}

/// What the children of the tests run; on its own it does nothing.
#[test]
fn helper() {
    let Ok(what) = std::env::var(HELPER) else {
        return;
    };
    if what == "sleep" {
        thread::sleep(Duration::from_secs(60));
        return;
    }
    // "<pid> <started> <generations>": try to end an ancestor, directly or from a child.
    let mut parts = what
        .split(' ')
        .map(|part| part.parse::<i64>().expect("a number"));
    let mut next = || parts.next().expect("three numbers");
    let (pid, started, generations) = (next(), next(), next());
    if generations > 0 {
        let what = format!("{pid} {started} {}", generations - 1);
        let done = helper_command(&what).status().expect("start a child");
        std::process::exit(done.code().unwrap_or(1));
    }
    let key = ProcessKey {
        pid: pid as u32,
        started: Timestamp(started),
    };
    let refused = terminate(key) == Err(Failure::Refused);
    std::process::exit(if refused { 0 } else { 2 });
}

#[test]
fn only_the_process_that_was_seen_is_ended() {
    let mut child = sleeper();
    let key = key_of(child.id());
    let earlier = ProcessKey {
        started: Timestamp(key.started.0 - 1_000),
        ..key
    };
    assert_eq!(terminate(earlier), Err(Failure::Changed));
    assert_eq!(child.try_wait().expect("wait"), None);
    assert_eq!(terminate(key), Ok(()));
    assert!(child.try_wait().expect("wait").is_some());
    assert_eq!(terminate(key), Err(Failure::AlreadyGone));
}

#[test]
fn this_program_and_those_that_started_it_are_refused() {
    let own = key_of(std::process::id());
    assert_eq!(terminate(own), Err(Failure::Refused));
    // A parent, then a grandparent: in both cases this test, which the children try to end.
    for generations in [0, 1] {
        let what = format!("{} {} {generations}", own.pid, own.started.0);
        let done = helper_command(&what).status().expect("start a child");
        assert!(done.success(), "{generations}: {done:?}");
    }
    for pid in [0, 4] {
        let key = ProcessKey {
            pid,
            started: Timestamp(0),
        };
        assert_eq!(terminate(key), Err(Failure::Refused));
    }
}

#[test]
fn a_later_holder_of_a_pid_is_not_a_parent() {
    let running = |pid, started, parent| Running {
        key: ProcessKey {
            pid,
            started: Timestamp(started),
        },
        parent_pid: Some(parent),
        image: None,
        command_line: None,
    };
    let list = [
        running(10, 100, 9),
        running(11, 200, 10),
        running(12, 300, 11),
        // Took the pid of the parent of 10 after 10 had started.
        running(9, 150, 12),
    ];
    assert!(is_ancestor(&list, 12, 11));
    assert!(is_ancestor(&list, 12, 10));
    assert!(!is_ancestor(&list, 12, 9));
    assert!(!is_ancestor(&list, 10, 12));
}
