//! Files asked for, through the service with tools of its own: nothing of this PC is read.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use tripwarden_core::{Action, Sha256, WinPath};
use tripwarden_protocol::{
    Call, Caller, ErrorCode, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, Request, Response, ScanReport,
    ServerMessage, Setting, read_frame, read_hello, write_frame, write_hello,
};
use tripwarden_win::pipe::Server;
use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;

use super::{
    Behaviour, LIMITS, Limits, Listener, Running, SOON, start, start_limited, suspect, wait_for,
};
use crate::service::analysis::{Tools, WindowsTools};
use crate::service::log::Log;
use crate::service::longest_answer;
use crate::service::paths::final_path;
use crate::service::pipe::limits;
use crate::service::queue::{Asked, Message};
use crate::service::requests::Requests;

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
    // Straight into the queue, to know when the core has them: one that comes after the stop is
    // told "busy".
    let waiting: Vec<_> = (1..=3)
        .map(|number| {
            let (reply, answer) = mpsc::sync_channel(1);
            let claimed = Arc::new(AtomicBool::new(false));
            let asked = Asked {
                request: scan(&demo(number)),
                caller: Caller::Administrator,
                user: None,
                reply,
                claimed: Arc::clone(&claimed),
            };
            assert!(service.queue.push(Message::Request(asked), SOON));
            (claimed, answer)
        })
        .collect();
    wait_for("request taken by the core", || {
        let mut claims = waiting.iter().map(|(claimed, _)| claimed);
        claims.all(|claimed| claimed.load(Ordering::SeqCst))
    });
    service.queue.stop();
    for (_, answer) in waiting {
        let why = report(answer.recv_timeout(SOON).unwrap()).not_examined;
        assert!(why.is_some(), "{why:?}");
    }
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
            real_path: None,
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

#[test]
fn a_file_read_for_a_finding_is_not_taken_as_asked_for() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    let (release, hang) = mpsc::channel::<()>();
    *service.analysis.next.lock().unwrap() = Behaviour::Hang(hang);
    thread::scope(|scope| {
        let service = &service;
        let first = scope.spawn(move || service.ask(scan(&demo(1))));
        wait_for("analysis", || {
            service.analysis.started.load(Ordering::SeqCst) == 1
        });
        suspect(service, 2);
        thread::sleep(Duration::from_millis(200));
        let second = scope.spawn(move || service.ask(scan(&demo(2))));
        thread::sleep(Duration::from_millis(200));
        release.send(()).unwrap();
        report(first.join().unwrap());
        report(second.join().unwrap());
    });
    let hashed = service.analysis.hashed.lock().unwrap().clone();
    let expected = [(demo(1), true), (demo(2), false), (demo(2), true)];
    assert_eq!(hashed, expected);
    service.stop();
}

fn short(path: &str) -> Option<String> {
    let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
    let mut buffer = [0u16; 1024];
    // SAFETY: `wide` is NUL-terminated and `buffer` is as long as stated.
    let length = unsafe { GetShortPathNameW(wide.as_ptr(), buffer.as_mut_ptr(), 1024) };
    String::from_utf16(buffer.get(..length as usize)?).ok()
}

#[test]
fn the_report_tells_the_path_read_when_it_is_not_the_one_asked() {
    let dir = tempfile::tempdir().unwrap();
    let long = format!(r"{}\a long name of a program.exe", real(dir.path()));
    std::fs::write(&long, "x").unwrap();
    // Not every disk makes short names.
    let Some(short) = short(&long).filter(|short| !short.eq_ignore_ascii_case(&long)) else {
        println!("no short names on this disk: not tested");
        return;
    };
    let mut service = start(dir.path());
    assert_eq!(
        report(service.ask(scan(&short))).read_path,
        Some(long.clone())
    );
    assert_eq!(report(service.ask(scan(&long))).read_path, None);
    service.stop();
}

/// A pipe in front of the service, with room for every connection of the test.
fn served(service: &Running, what: &str) -> (Server, String) {
    let name = format!(r"\\.\pipe\tripwarden-test-{}-{what}", std::process::id());
    let requests = Requests {
        queue: Arc::clone(&service.queue),
        wait: SOON,
    };
    let limits = tripwarden_win::pipe::Limits {
        connections: 24,
        per_user: 24,
        reserved: 0,
        ..Default::default()
    };
    (Server::start(&name, requests, limits).unwrap(), name)
}

fn sent(pipe: &mut File, id: u64, request: Request) {
    write_frame(pipe, &Call { id, request }, MAX_REQUEST_BYTES).unwrap();
}

fn received(pipe: &mut File) -> (u64, Response) {
    match read_frame(pipe, MAX_RESPONSE_BYTES).unwrap() {
        Some(ServerMessage::Reply { id, response }) => (id, response),
        other => panic!("{other:?}"),
    }
}

/// A connection that waits for the answer about `demo(number)`.
fn asking(name: &str, number: u8) -> File {
    let mut pipe = connected(name);
    sent(&mut pipe, 1, scan(&demo(number)));
    pipe
}

/// Runs `test` while the analysis of the first file does not end until it says so.
fn while_analysis_hangs(what: &str, test: impl FnOnce(&Running, &str, &dyn Fn())) {
    let dir = tempfile::tempdir().unwrap();
    let limits = Limits {
        analysis: Duration::from_secs(60),
        ..LIMITS
    };
    let mut service = start_limited(dir.path(), Default::default(), None, None, limits);
    wait_for("collector", || service.status().protecting);
    let (release, hang) = mpsc::channel::<()>();
    *service.analysis.next.lock().unwrap() = Behaviour::Hang(hang);
    let (mut server, name) = served(&service, what);
    test(&service, &name, &|| release.send(()).unwrap());
    server.stop();
    service.stop();
}

/// The answer to one more request, made while all eight places would be taken by those who left.
fn one_more(service: &Running, release: &dyn Fn()) -> Response {
    thread::sleep(Duration::from_millis(500));
    thread::scope(|scope| {
        let more = scope.spawn(|| service.ask(scan(&demo(20))));
        thread::sleep(Duration::from_millis(200));
        release();
        more.join().unwrap()
    })
}

#[test]
fn a_client_that_leaves_frees_its_place_and_no_other() {
    while_analysis_hangs("leaves", |service, name, release| {
        let mut waiting = asking(name, 1);
        wait_for("analysis", || {
            service.analysis.started.load(Ordering::SeqCst) == 1
        });
        let leaving: Vec<File> = (2..=8).map(|number| asking(name, number)).collect();
        thread::sleep(Duration::from_millis(300));
        let full = service.ask(scan(&demo(20)));
        assert_eq!(full, Response::Error(ErrorCode::Busy));
        drop(leaving);
        report(one_more(service, release));
        // The one who stayed has its answer.
        assert_eq!(
            report(received(&mut waiting).1).sha256,
            Some(Sha256([1; 32]))
        );
        // Of those who left nothing was read.
        assert_eq!(service.analysis.started.load(Ordering::SeqCst), 2);
    });
}

#[test]
fn a_client_that_sends_more_has_not_left_and_is_still_seen_to_leave() {
    while_analysis_hangs("more", |service, name, release| {
        let mut staying = asking(name, 1);
        wait_for("analysis", || {
            service.analysis.started.load(Ordering::SeqCst) == 1
        });
        let mut leaving: Vec<File> = (2..=8).map(|number| asking(name, number)).collect();
        thread::sleep(Duration::from_millis(300));
        sent(&mut staying, 2, Request::Status);
        for pipe in &mut leaving {
            sent(pipe, 2, Request::Status);
        }
        thread::sleep(Duration::from_millis(300));
        drop(leaving);
        report(one_more(service, release));
        assert!(matches!(received(&mut staying), (1, Response::Scanned(_))));
        assert!(matches!(received(&mut staying), (2, Response::Status(_))));
    });
}

#[test]
fn a_client_that_floods_while_it_waits_is_cut_off() {
    while_analysis_hangs("flood", |service, name, release| {
        let _first = asking(name, 1);
        wait_for("analysis", || {
            service.analysis.started.load(Ordering::SeqCst) == 1
        });
        let mut floods: Vec<File> = (2..=8).map(|number| asking(name, number)).collect();
        thread::sleep(Duration::from_millis(300));
        let start = Instant::now();
        for pipe in &mut floods {
            // Fails once the other side has closed.
            let _ = pipe.write_all(&[0; 64 * 1024]);
        }
        report(one_more(service, release));
        let held = start.elapsed();
        assert!(
            held < Duration::from_secs(30),
            "held until the core gave up: {held:?}"
        );
        for pipe in &mut floods {
            assert!(!matches!(
                read_frame::<ServerMessage>(pipe, MAX_RESPONSE_BYTES),
                Ok(Some(_))
            ));
        }
    });
}

#[test]
fn leaving_as_the_answer_comes_or_after_it_does_no_harm() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    let (mut server, name) = served(&service, "race");
    for number in 0..60 {
        let mut pipe = asking(&name, number);
        if number % 3 == 0 {
            received(&mut pipe);
        }
    }
    thread::sleep(Duration::from_millis(300));
    report(service.ask(scan(&demo(70))));
    server.stop();
    service.stop();
}

#[test]
fn clients_that_leave_while_the_service_stops_do_not_hold_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    let (_release, hang) = mpsc::channel::<()>();
    *service.analysis.next.lock().unwrap() = Behaviour::Hang(hang);
    let (mut server, name) = served(&service, "stop");
    let leaving: Vec<File> = (1..=6).map(|number| asking(&name, number)).collect();
    thread::sleep(Duration::from_millis(300));
    service.queue.stop();
    drop(leaving);
    service.ended();
    server.stop();
}

#[test]
fn a_file_whose_only_client_left_is_still_read_and_what_it_finds_told() {
    while_analysis_hangs("own", |service, name, release| {
        service.analysis.threat.store(true, Ordering::SeqCst);
        let gone = asking(name, 1);
        wait_for("analysis", || {
            service.analysis.started.load(Ordering::SeqCst) == 1
        });
        drop(gone);
        thread::sleep(Duration::from_millis(500));
        // All the places there are, the one of who left too.
        let mut others: Vec<File> = (2..=9).map(|number| asking(name, number)).collect();
        thread::sleep(Duration::from_millis(300));
        release();
        for pipe in &mut others {
            assert!(matches!(received(pipe), (1, Response::Scanned(_))));
        }
        wait_for("every finding", || service.status().open_high == 9);
    });
}

#[test]
fn what_is_found_behind_a_junction_is_told_with_where_it_is() {
    let dir = tempfile::tempdir().unwrap();
    let root = real(dir.path());
    let log = Arc::new(Log::open(dir.path()).unwrap());
    let mut tools = WindowsTools::new(dir.path().join("none.exe"), dir.path(), log);
    let (folder, link) = (format!(r"{root}\folder"), format!(r"{root}\link"));
    std::fs::create_dir(&folder).unwrap();
    let file = format!(r"{folder}\a.txt");
    std::fs::write(&file, "x").unwrap();
    junction(&link, &folder);

    let through = WinPath::new(format!(r"{link}\a.txt"));
    tools.hash(&through, false).unwrap();
    let facts = tools.facts(&through).unwrap();
    assert_eq!(facts.path, through);
    let at = facts.real_path.map(|real| real.text.to_lowercase());
    assert_eq!(at, Some(file.to_lowercase()));

    let asked = WinPath::new(file);
    tools.hash(&asked, true).unwrap();
    assert_eq!(tools.facts(&asked).unwrap().real_path, None);
    tools.done();
    // With nothing held it cannot be told where the file is: no facts, so that no digest goes
    // out as of a file that is where the event says.
    assert_eq!(tools.facts(&through), None);
    std::fs::remove_dir(&link).unwrap();
}

#[test]
fn a_stream_is_told_to_be_where_its_file_is() {
    let dir = tempfile::tempdir().unwrap();
    let root = real(dir.path());
    let log = Arc::new(Log::open(dir.path()).unwrap());
    let mut tools = WindowsTools::new(dir.path().join("none.exe"), dir.path(), log);
    let (folder, link) = (format!(r"{root}\folder"), format!(r"{root}\link"));
    std::fs::create_dir(&folder).unwrap();
    std::fs::write(format!(r"{folder}\data.txt"), "host").unwrap();
    let file = format!(r"{folder}\data.txt:evil.exe");
    std::fs::write(&file, "of the stream").unwrap();
    junction(&link, &folder);

    let through = WinPath::new(format!(r"{link}\data.txt:evil.exe"));
    tools.hash(&through, false).unwrap();
    let at = tools.facts(&through).unwrap().real_path;
    assert_eq!(
        at.map(|real| real.text.to_lowercase()),
        Some(file.to_lowercase())
    );

    let direct = WinPath::new(file);
    tools.hash(&direct, false).unwrap();
    assert_eq!(tools.facts(&direct).unwrap().real_path, None);
    tools.done();
    std::fs::remove_dir(&link).unwrap();
}
