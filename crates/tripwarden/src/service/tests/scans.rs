//! Files asked for, through the service with tools of its own: nothing of this PC is read.

use std::fs::{File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use tripwarden_core::{Action, Sha256, WinPath};
use tripwarden_protocol::{
    Call, Caller, ErrorCode, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, Request, Response, ScanReport,
    ServerMessage, Setting, read_frame, read_hello, write_frame, write_hello,
};
use tripwarden_win::pipe::Server;

use super::{
    Behaviour, LIMITS, Limits, Listener, Running, SOON, start, start_limited, suspect, wait_for,
};
use crate::service::analysis::{Tools, WindowsTools};
use crate::service::log::Log;
use crate::service::longest_answer;
use crate::service::paths::final_path;
use crate::service::pipe::limits;
use crate::service::queue::Message;

fn scan(path: &str) -> Request {
    Request::ScanFile {
        path: path.to_owned(),
    }
}

fn report(response: Response) -> ScanReport {
    match response {
        Response::Scanned(report) => *report,
        other => panic!("{other:?}"),
    }
}

fn demo(number: u8) -> String {
    format!(r"C:\Users\user\AppData\Roaming\demo{number}.exe")
}

#[test]
fn a_second_request_does_not_take_the_place_of_the_first() {
    let dir = tempfile::tempdir().unwrap();
    let limits = Limits {
        analysis: Duration::from_secs(60),
        ..LIMITS
    };
    let mut service = start_limited(dir.path(), Default::default(), None, None, limits);
    wait_for("collector", || service.status().protecting);
    let (release, hang) = mpsc::channel::<()>();
    *service.analysis.next.lock().unwrap() = Behaviour::Hang(hang);
    thread::scope(|scope| {
        let service = &service;
        let first = scope.spawn(move || service.ask(scan(&demo(1))));
        wait_for("analysis", || {
            service.analysis.started.load(Ordering::SeqCst) == 1
        });
        let second = scope.spawn(move || service.ask(scan(&demo(2))));
        thread::sleep(Duration::from_millis(100));
        release.send(()).unwrap();
        assert_eq!(report(first.join().unwrap()).sha256, Some(Sha256([1; 32])));
        assert_eq!(report(second.join().unwrap()).sha256, Some(Sha256([2; 32])));
    });
    service.stop();
}

#[test]
fn every_request_that_waits_is_answered_at_a_stop() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    let (_release, hang) = mpsc::channel::<()>();
    *service.analysis.next.lock().unwrap() = Behaviour::Hang(hang);
    thread::scope(|scope| {
        let service = &service;
        let waiting: Vec<_> = (1..=3)
            .map(|number| scope.spawn(move || service.ask(scan(&demo(number)))))
            .collect();
        thread::sleep(Duration::from_millis(200));
        service.queue.stop();
        for request in waiting {
            let why = report(request.join().unwrap()).not_examined;
            assert!(why.is_some(), "{why:?}");
        }
    });
    service.ended();
}

#[test]
fn a_file_is_waited_for_longer_than_the_core_lets_it_queue_and_be_read() {
    let longest = longest_answer(&scan(&demo(1))).unwrap_or_default();
    assert!(longest > Duration::from_secs(35 * 60), "{longest:?}");
}

fn lists(service: &Running) {
    let change = Request::ChangeSetting(Setting::HashLists(true));
    assert_eq!(service.ask(change), Response::Done);
}

#[test]
fn the_lists_are_told_as_used_only_when_the_digest_read_was_looked_up() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    lists(&service);
    assert!(report(service.ask(scan(&demo(1)))).hash_lists);
    // No digest, nothing to look up.
    assert!(!report(service.ask(scan(r"C:\Users\user\other.exe"))).hash_lists);
    service.stop();
}

#[test]
fn a_file_that_changed_keeps_its_digest_and_what_the_list_said() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    service.analysis.listed.store(true, Ordering::SeqCst);
    *service.analysis.analyzed.lock().unwrap() = Some(Sha256([9; 32]));
    let found = report(service.ask(scan(&demo(1))));
    assert_eq!(found.sha256, Some(Sha256([1; 32])));
    assert!(found.known.is_some() && found.hash_lists, "{found:?}");
    assert!(found.not_examined.is_some(), "{found:?}");
    service.stop();
}

/// The rules are compared, and the file is found to be the one with digest 1.
fn rules_on(service: &Running) {
    service.analysis.rules.store(true, Ordering::SeqCst);
    for wanted in [false, true] {
        let change = Request::ChangeSetting(Setting::YaraRules(wanted));
        assert_eq!(service.ask(change), Response::Done);
    }
    *service.analysis.analyzed.lock().unwrap() = Some(Sha256([1; 32]));
}

fn rules_on_and_paused(service: &Running) {
    rules_on(service);
    service.analysis.paused.store(true, Ordering::SeqCst);
}

#[test]
fn paths_that_differ_only_in_capital_letters_are_both_retried() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    rules_on_and_paused(&service);
    suspect(&service, 1);
    // The same file for `WinPath`, another for a folder that tells letters apart.
    let other = WinPath::new(demo(1).replace("demo", "DEMO"));
    service.send(tripwarden_core::EventKind::FileFacts {
        facts: tripwarden_core::FileFacts {
            path: other.clone(),
            sha256: Some(Sha256([2; 32])),
            signature: Some(tripwarden_core::Signature::Unsigned),
            from_internet: Some(true),
            hidden: Some(true),
            unexamined: None,
        },
    });
    service.send(tripwarden_core::EventKind::Autostart {
        change: tripwarden_core::Change::Added,
        entry: tripwarden_core::AutostartEntry {
            kind: tripwarden_core::AutostartKind::RunKey,
            location: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
            name: "other".into(),
            command: other.text.clone(),
            target: Some(other),
        },
        suspects: Vec::new(),
    });
    wait_for("both files", || {
        service.analysis.defender.load(Ordering::SeqCst) == 2
    });
    // Asked of Defender before they are kept for later.
    thread::sleep(Duration::from_millis(200));
    service.analysis.paused.store(false, Ordering::SeqCst);
    wait_for("both comparisons", || {
        service.analysis.compared.load(Ordering::SeqCst) == 2
    });
    service.stop();
}

#[test]
fn a_file_that_was_asked_for_is_not_read_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    rules_on_and_paused(&service);
    assert!(report(service.ask(scan(&demo(1)))).not_examined.is_some());
    service.analysis.paused.store(false, Ordering::SeqCst);
    thread::sleep(Duration::from_millis(300));
    assert_eq!(service.analysis.compared.load(Ordering::SeqCst), 0);
    service.stop();
}

#[test]
fn a_file_with_something_in_it_can_be_moved_to_the_quarantine() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    service.analysis.threat.store(true, Ordering::SeqCst);
    let found = report(service.ask(scan(&demo(1))));
    let id = found.finding.expect("a finding");
    let Response::Finding(view) = service.ask(Request::Finding { id }) else {
        panic!("no finding {id}");
    };
    let actions = &view.finding.actions;
    assert!(
        actions
            .iter()
            .any(|action| matches!(action, Action::Quarantine { .. })),
        "{actions:?}"
    );
    service.stop();
}

#[test]
fn a_file_without_a_digest_is_not_examined_for_facts() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    service.analysis.threat.store(true, Ordering::SeqCst);
    assert!(
        report(service.ask(scan(r"C:\Users\user\other.exe")))
            .known
            .is_some()
    );
    assert_eq!(service.analysis.examined.load(Ordering::SeqCst), 0);
    service.stop();
}

#[test]
fn as_many_subscribers_as_connections_are_not_looked_over() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    wait_for("collector", || service.status().protecting);
    thread::sleep(Duration::from_millis(300));
    let heard = Arc::new(Mutex::new(Vec::new()));
    for _ in 0..limits().connections {
        let listener = Box::new(Listener(Arc::clone(&heard)));
        assert!(service.queue.push(Message::Subscribe(listener), SOON));
    }
    // Answered after them.
    service.status();
    let heard = heard.lock().unwrap();
    assert!(heard.is_empty(), "{}", heard.len());
    drop(heard);
    service.stop();
}

#[test]
fn a_verdict_on_a_file_that_changed_meanwhile_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    service.analysis.threat.store(true, Ordering::SeqCst);
    service.analysis.swapped.store(true, Ordering::SeqCst);
    let found = report(service.ask(scan(&demo(1))));
    assert!(
        found.known.is_none() && found.finding.is_none(),
        "{found:?}"
    );
    let why = format!("{:?}", found.not_examined);
    assert!(why.contains("changed"), "{why}");
    service.stop();
}

#[test]
fn a_file_nobody_asked_for_that_changed_meanwhile_is_looked_at_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    service.analysis.swaps.store(1, Ordering::SeqCst);
    suspect(&service, 1);
    wait_for("a second look", || {
        service.analysis.started.load(Ordering::SeqCst) == 2
    });
    service.stop();
}

#[test]
fn a_file_that_defender_cannot_be_given_is_not_told_as_clean() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    rules_on(&service);
    service.analysis.unseen.store(true, Ordering::SeqCst);
    let why = format!("{:?}", report(service.ask(scan(&demo(1)))).not_examined);
    assert!(why.contains("Defender did not look"), "{why}");
    service.stop();
}

/// The tools of this PC, on files of a folder of the test.
#[test]
fn a_file_asked_for_is_held_until_it_is_done_with_and_a_write_is_told() {
    let dir = tempfile::tempdir().unwrap();
    let root = real(dir.path());
    let log = Arc::new(Log::open(dir.path()).unwrap());
    let mut tools = WindowsTools::new(dir.path().join("none.exe"), dir.path(), log);
    let (folder, moved) = (format!(r"{root}\folder"), format!(r"{root}\moved"));
    std::fs::create_dir(&folder).unwrap();
    let path = WinPath::new(format!(r"{folder}\a.txt"));
    std::fs::write(&path.text, "harmless").unwrap();

    assert!(tools.hash(&path, true).unwrap().is_some());
    assert!(std::fs::rename(&folder, &moved).is_err(), "it must be held");
    assert!(std::fs::remove_file(&path.text).is_err(), "it must be held");
    // Looking is not writing: Defender and the facts are no change.
    tools.defender(&path);
    tools.facts(&path);
    assert!(!tools.changed());
    std::fs::write(&path.text, "something else").unwrap();
    assert!(tools.changed());
    tools.done();
    std::fs::rename(&folder, &moved).unwrap();

    // One that nobody asked for is not held, and a write is told all the same.
    let path = WinPath::new(format!(r"{moved}\a.txt"));
    tools.hash(&path, false).unwrap();
    std::fs::write(&path.text, "again another").unwrap();
    assert!(tools.changed());
    tools.done();
    std::fs::remove_file(&path.text).unwrap();
}

#[test]
fn a_file_nobody_asked_for_is_followed_through_a_junction_and_held_where_it_is() {
    let dir = tempfile::tempdir().unwrap();
    let root = real(dir.path());
    let log = Arc::new(Log::open(dir.path()).unwrap());
    let mut tools = WindowsTools::new(dir.path().join("none.exe"), dir.path(), log);
    let (folder, link) = (format!(r"{root}\folder"), format!(r"{root}\link"));
    std::fs::create_dir(&folder).unwrap();
    std::fs::write(format!(r"{folder}\a.txt"), "x").unwrap();
    junction(&link, &folder);

    let through = WinPath::new(format!(r"{link}\a.txt"));
    assert!(tools.hash(&through, false).unwrap().is_some());
    let moved = format!(r"{root}\moved");
    assert!(std::fs::rename(&folder, &moved).is_err(), "it must be held");
    // Everything is read where the file really is: where the junction leads now is nothing to it.
    let other = format!(r"{root}\other");
    std::fs::create_dir(&other).unwrap();
    std::fs::write(format!(r"{other}\a.txt"), "another").unwrap();
    std::fs::remove_dir(&link).unwrap();
    junction(&link, &other);
    assert!(!tools.changed());
    tools.done();
    std::fs::rename(&folder, &moved).unwrap();
}

fn junction(from: &str, to: &str) {
    let made = Command::new("cmd")
        .args(["/c", "mklink", "/J", from, to])
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
}

#[test]
fn a_file_behind_a_junction_is_not_read_and_the_report_says_why() {
    let dir = tempfile::tempdir().unwrap();
    let root = real(dir.path());
    let log = Arc::new(Log::open(dir.path()).unwrap());
    let mut tools = WindowsTools::new(dir.path().join("none.exe"), dir.path(), log);
    let (folder, link) = (format!(r"{root}\folder"), format!(r"{root}\link"));
    std::fs::create_dir(&folder).unwrap();
    std::fs::write(format!(r"{folder}\a.txt"), "x").unwrap();
    junction(&link, &folder);

    let through = WinPath::new(format!(r"{link}\a.txt"));
    let why = tools.hash(&through, true).unwrap_err();
    assert!(why.contains("junction"), "{why}");
}

fn real(folder: &Path) -> String {
    let held = OpenOptions::new()
        .access_mode(0)
        .custom_flags(0x0200_0000) // FILE_FLAG_BACKUP_SEMANTICS
        .open(folder)
        .unwrap();
    final_path(&held).unwrap()
}

/// A connection that has exchanged the greetings, as the client of the pipe does, without
/// looking at who owns the pipe: that of a test is owned by whoever runs it.
fn connected(name: &str) -> File {
    // The rights a client of the pipe asks for.
    let mut pipe = OpenOptions::new()
        .access_mode(0x0012_019B)
        .open(name)
        .unwrap();
    write_hello(&mut pipe).unwrap();
    read_hello(&mut pipe).unwrap();
    pipe
}

fn answered(pipe: &mut File) -> Response {
    let call = Call {
        id: 1,
        request: Request::Status,
    };
    write_frame(pipe, &call, MAX_REQUEST_BYTES).unwrap();
    match read_frame(pipe, MAX_RESPONSE_BYTES).unwrap() {
        Some(ServerMessage::Reply { response, .. }) => response,
        other => panic!("{other:?}"),
    }
}

/// The limits of the pipe leave a way in while the most scans that can wait do, to an
/// administrator: an ordinary user keeps the usual few.
#[test]
fn scans_that_wait_leave_a_connection_to_an_administrator() {
    assert_eq!(limits().per_user, 4);
    assert_eq!(limits().more_for_administrators, 8);
    let name = format!(r"\\.\pipe\tripwarden-test-{}-scans", std::process::id());
    // Says which of the two the test itself is.
    let handler = |_: &Request, caller: Caller| match caller {
        Caller::Administrator => Response::Done,
        Caller::User => Response::Error(ErrorCode::Internal),
    };
    let mut server = Server::start(&name, handler, limits()).unwrap();
    let mut first = connected(&name);
    let scans = if answered(&mut first) == Response::Done {
        8
    } else {
        1
    };
    let mut held: Vec<File> = (1..scans).map(|_| connected(&name)).collect();
    held.push(first);
    for _ in 0..3 {
        let mut pipe = connected(&name);
        answered(&mut pipe);
        held.push(pipe);
    }
    drop(held);
    server.stop();
}
