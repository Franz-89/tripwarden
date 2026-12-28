//! A finding about a program that serves a proxy of Windows, while the proxy goes on and off.

use tripwarden_core::{
    Action, AnalysisOutcome, Change, EventKind, FileAnalysis, FileFacts, Finding, KnownMalware,
    Level, MalwareSource, ProxyKind, ProxySetting, RuleId, Sha256, Signature, UserScope, WinPath,
};
use tripwarden_protocol::{Caller, ErrorCode, IgnoreTarget, Request, Response};
use tripwarden_store::State;

use crate::action_tests::{Pc, allow, ask, finding, infect};
use crate::findings::{CROWD, MAX_OPEN_REVIEW};
use crate::news_tests::all;
use crate::room_tests::{accept, count, finding as to_review};
use crate::tests::{answer, at, exclusion, news, open, process, see};
use crate::{Core, Output};

const PROGRAM: &str = r"C:\Users\user\AppData\Local\Temp\a.exe";

fn proxy(change: Change) -> EventKind {
    EventKind::Proxy {
        change,
        proxy: ProxySetting {
            kind: ProxyKind::Server,
            value: "127.0.0.1:8080".into(),
            local_program: Some(WinPath::new(PROGRAM)),
            scope: UserScope::User("S-1-5-21-1".into()),
        },
        suspects: Vec::new(),
    }
}

/// On at even seconds, off at the others.
fn flap(core: &mut Core, seconds: std::ops::Range<i64>) -> Vec<Output> {
    let mut outputs = Vec::new();
    for second in seconds {
        let on = second % 2 == 0;
        let change = if on { Change::Added } else { Change::Removed };
        outputs.extend(see(core, at(second), proxy(change)));
        outputs.extend(core.tick(at(second)));
    }
    outputs
}

/// Known malware with a valid signature: its proxy is no clue.
fn signed(core: &mut Core) {
    let path = WinPath::new(PROGRAM);
    let sha256 = Some(Sha256([1; 32]));
    let events = [
        EventKind::ProcessStarted {
            process: process(10),
            parent: None,
            image: Some(path.clone()),
            command_line: None,
        },
        EventKind::FileFacts {
            facts: FileFacts {
                real_path: None,
                path: path.clone(),
                sha256,
                signature: Some(Signature::Trusted {
                    signer: "Demo".into(),
                }),
                from_internet: None,
                hidden: None,
                unexamined: None,
            },
        },
        EventKind::FileAnalysis {
            analysis: FileAnalysis {
                path,
                sha256,
                outcome: AnalysisOutcome::Completed { yara: Vec::new() },
                known: Some(KnownMalware {
                    name: None,
                    source: MalwareSource::HashList,
                }),
            },
        },
    ];
    all(core, 1, events);
}

/// An unsigned program, whose proxy is one more clue.
fn unsigned(core: &mut Core) {
    infect(core, at(1));
}

fn warns(core: &Core) -> bool {
    let (_, found) = finding(core, 1);
    found.actions.iter().any(|a| found.breaks_proxy(a))
}

fn place(finding: &Finding, wanted: impl Fn(&Action) -> bool) -> u32 {
    let place = finding.actions.iter().position(wanted).unwrap();
    u32::try_from(place).unwrap()
}

fn terminate(finding: &Finding) -> u32 {
    place(finding, |action| {
        matches!(action, Action::TerminateProcess(_))
    })
}

fn run(core: &mut Core, second: i64, revision: u64, action: u32) -> Response {
    let request = Request::RunActions {
        finding: 1,
        revision,
        actions: vec![action],
    };
    ask(core, &mut Pc::default(), at(second), request).0
}

fn ran(response: &Response) -> bool {
    matches!(response, Response::Ran(_))
}

const CHANGED: Response = Response::Error(ErrorCode::Changed);

#[test]
fn a_proxy_set_or_taken_away_later_reaches_the_saved_finding() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    signed(&mut core);
    assert!(!warns(&core));
    see(&mut core, at(10), proxy(Change::Added));
    assert!(warns(&core));
    // It may be back at once: the warning stays for a minute.
    see(&mut core, at(20), proxy(Change::Removed));
    core.tick(at(79));
    assert!(warns(&core));
    core.tick(at(80));
    assert!(!warns(&core));
    // It is on the disk, and is not a change of what was found.
    assert!(core.close(at(81)));
    let stored = crate::tests::stored(dir.path());
    assert_eq!(stored[0].1.proxy_programs, []);
}

#[test]
fn a_proxy_that_goes_on_and_off_does_not_keep_the_user_from_acting() {
    for infect in [signed, unsigned] {
        for (looked_at, acted_at) in [(10, 11), (10, 14), (11, 12), (11, 15), (75, 135)] {
            let act = |request: fn(&Finding, u64) -> Request| {
                let dir = tempfile::tempdir().unwrap();
                let mut core = open(dir.path(), at(0));
                allow(&mut core);
                infect(&mut core);
                flap(&mut core, 2..looked_at);
                let (revision, seen) = finding(&core, 1);
                flap(&mut core, looked_at..acted_at);
                let request = request(&seen, revision);
                ask(&mut core, &mut Pc::default(), at(acted_at), request).0
            };
            let when = (looked_at, acted_at);
            let response = act(|finding, revision| Request::RunActions {
                finding: 1,
                revision,
                actions: vec![terminate(finding)],
            });
            assert!(ran(&response), "{when:?} {response:?}");
            let response = act(|_, revision| Request::Dismiss {
                finding: 1,
                revision,
            });
            assert_eq!(response, Response::Done, "{when:?}");
            let response = act(|_, revision| Request::AddIgnored {
                finding: 1,
                revision,
                clue: 0,
                target: IgnoreTarget::Item,
            });
            assert_eq!(response, Response::Done, "{when:?}");
        }
    }
}

#[test]
fn a_proxy_that_goes_on_and_off_writes_the_finding_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    signed(&mut core);
    flap(&mut core, 2..3);
    let revision = finding(&core, 1).0;
    flap(&mut core, 3..200);
    assert_eq!(finding(&core, 1).0, revision);
    assert!(warns(&core));
}

#[test]
fn an_action_that_now_breaks_a_proxy_is_not_run_for_who_was_not_told() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    allow(&mut core);
    signed(&mut core);
    let (before, seen) = finding(&core, 1);
    see(&mut core, at(10), proxy(Change::Added));
    assert_eq!(run(&mut core, 11, before, terminate(&seen)), CHANGED);
    // Told, whatever the proxy does then.
    let told = finding(&core, 1).0;
    assert_ne!(before, told);
    see(&mut core, at(12), proxy(Change::Removed));
    core.tick(at(100));
    assert!(!warns(&core));
    assert!(ran(&run(&mut core, 101, told, terminate(&seen))));
}

#[test]
fn an_action_a_proxy_does_not_depend_on_is_run_for_who_was_not_told() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    allow(&mut core);
    unsigned(&mut core);
    see(&mut core, at(2), proxy(Change::Added));
    see(&mut core, at(3), proxy(Change::Removed));
    core.tick(at(70));
    assert!(!warns(&core));
    let (before, seen) = finding(&core, 1);
    see(&mut core, at(80), proxy(Change::Added));
    assert_ne!(finding(&core, 1).0, before);
    let exclusion = place(&seen, |a| matches!(a, Action::RemoveExclusion { .. }));
    assert_eq!(run(&mut core, 81, before, terminate(&seen)), CHANGED);
    assert!(ran(&run(&mut core, 81, before, exclusion)));
}

#[test]
fn anything_else_that_changed_is_still_said() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    allow(&mut core);
    signed(&mut core);
    see(&mut core, at(10), proxy(Change::Added));
    let dismiss = |core: &mut Core, revision| {
        let request = Request::Dismiss {
            finding: 1,
            revision,
        };
        answer(core, at(50), &request, Caller::Administrator).0
    };
    let (told, seen) = finding(&core, 1);
    // A new clue, and a version nobody was given.
    let mut other = exclusion(Change::Added, r"D:\");
    if let EventKind::DefenderExclusion { suspects, .. } = &mut other {
        suspects.push(process(10));
    }
    see(&mut core, at(20), other);
    let (now, _) = finding(&core, 1);
    assert_ne!(now, told);
    for revision in [told, now + 1, 0] {
        assert_eq!(run(&mut core, 30, revision, terminate(&seen)), CHANGED);
        assert_eq!(dismiss(&mut core, revision), CHANGED);
    }
    // Closed and opened again, and then only a proxy.
    core.set_state(1, State::Resolved, at(31), &mut Vec::new())
        .unwrap();
    core.set_state(1, State::Open, at(32), &mut Vec::new())
        .unwrap();
    assert_eq!(dismiss(&mut core, now), CHANGED);
    see(&mut core, at(33), proxy(Change::Removed));
    core.tick(at(100));
    assert!(!warns(&core));
    assert_eq!(dismiss(&mut core, now), CHANGED);
    let latest = finding(&core, 1).0;
    assert_eq!(dismiss(&mut core, latest), Response::Done);
}

#[test]
fn a_proxy_alone_does_not_make_a_finding_recent_nor_open_it_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    signed(&mut core);
    core.set_state(1, State::Dismissed, at(5), &mut Vec::new())
        .unwrap();
    see(&mut core, at(10), proxy(Change::Added));
    assert!(warns(&core));
    see(&mut core, at(20), proxy(Change::Removed));
    core.tick(at(100));
    assert!(!warns(&core));
    let stored = core.archive.finding(1).unwrap().unwrap().entry;
    assert_eq!((stored.state, stored.changed), (State::Dismissed, at(5)));
}

#[test]
fn a_finding_that_became_part_of_another_is_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    signed(&mut core);
    see(&mut core, at(10), proxy(Change::Added));
    see(&mut core, at(20), proxy(Change::Removed));
    let mut other = finding(&core, 1).1;
    other.id = 2;
    other.supersedes = vec![1];
    other.proxy_programs.clear();
    core.accept(other, at(30), &mut Vec::new());
    core.tick(at(100));
    assert_eq!(core.findings.state(1), Some(State::Superseded));
    assert_eq!(core.findings.state(2), Some(State::Open));
}

// --- Many programs that serve a proxy in turn ---------------------------------------------------

fn served(scope: UserScope, number: usize) -> [EventKind; 2] {
    let path = WinPath::new(format!(r"C:\Users\user\AppData\Roaming\{number}\p.exe"));
    let facts = FileFacts {
        real_path: None,
        path: path.clone(),
        sha256: Some(Sha256([7; 32])),
        signature: Some(Signature::Unsigned),
        from_internet: None,
        hidden: None,
        unexamined: None,
    };
    let proxy = ProxySetting {
        kind: ProxyKind::Server,
        // A port is as easy to change as a program.
        value: format!("127.0.0.1:{}", number % 60_000),
        local_program: Some(path),
        scope,
    };
    [
        EventKind::FileFacts { facts },
        EventKind::Proxy {
            change: Change::Added,
            proxy,
            suspects: Vec::new(),
        },
    ]
}

/// A program serves the proxy of a user; returns the finding about it.
fn serve(core: &mut Core, scope: &UserScope, number: usize) -> u64 {
    let [facts, proxy] = served(scope.clone(), number);
    let second = i64::try_from(number).unwrap();
    see(core, at(second), facts);
    let outputs = see(core, at(second), proxy);
    let ids: Vec<u64> = news(&outputs)
        .iter()
        .filter(|summary| summary.rules == [RuleId::UnsignedProxy])
        .map(|summary| summary.id)
        .collect();
    ids[0]
}

#[test]
fn programs_that_take_turns_at_a_proxy_do_not_push_out_the_first() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    allow(&mut core);
    let user = |n: u32| UserScope::User(format!("S-1-5-21-{n}"));
    // Older than all of them, and of another user, whose proxy is no longer in force.
    accept(&mut core, to_review(100_000, Level::Review), 0);
    let other = serve(&mut core, &user(2), 1);
    serve(&mut core, &user(2), 2);
    let ids: Vec<u64> = (3..MAX_OPEN_REVIEW + 103)
        .map(|number| serve(&mut core, &user(1), number))
        .collect();
    let state = |core: &Core, id| core.findings.state(id).unwrap();
    for id in [100_000, other] {
        assert_eq!(state(&core, id), State::Open);
    }
    // The first stay, and so does the one in force; the others leave from the latest.
    let (last, past) = ids.split_last().unwrap();
    assert_eq!(state(&core, *last), State::Open);
    let left: Vec<u64> = past
        .iter()
        .copied()
        .filter(|&id| state(&core, id) != State::Open)
        .collect();
    assert_eq!(left, past[past.len() - left.len()..]);
    assert_eq!(left.len(), ids.len() + 3 - MAX_OPEN_REVIEW);
    let open = usize::try_from(core.status().open_review).unwrap();
    assert_eq!(open, MAX_OPEN_REVIEW);

    // Set aside is not hidden: it is listed, shown and counted, and a flood is said.
    let id = *left.last().unwrap();
    assert_eq!(state(&core, id), State::SetAside);
    let request = Request::Findings {
        cursor: None,
        limit: tripwarden_protocol::PageLimit::new(100).unwrap(),
    };
    let (response, _) = answer(&mut core, at(5_000), &request, Caller::User);
    let Response::Findings(page) = response else {
        panic!("{response:?}");
    };
    let listed = page.items.iter().find(|summary| summary.id == id).unwrap();
    assert_eq!(listed.state, tripwarden_protocol::State::SetAside);
    assert_eq!(core.status().open_high, 1);
}

#[test]
fn a_program_that_serves_two_users_is_of_no_crowd() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let user = |id: &str| UserScope::User(id.into());
    // The latest of both users, so the first to leave if it were of the crowd.
    let crowd = (1..=CROWD + 1).map(|number| serve(&mut core, &user("S-1-5-21-a"), number));
    let before = crowd.last().unwrap();
    let program = CROWD + 2;
    let both = serve(&mut core, &user("S-1-5-21-a"), program);
    let [_, second] = served(user("S-1-5-21-b"), program);
    see(&mut core, at(30), second);
    assert_eq!(finding(&core, both).1.clues.len(), 2);
    // The same user, whatever the case of the identifier.
    let latest = serve(&mut core, &user("S-1-5-21-A"), CROWD + 3);
    serve(&mut core, &user("S-1-5-21-a"), CROWD + 4);
    serve(&mut core, &user("S-1-5-21-b"), CROWD + 5);
    let open = count(CROWD + 5);
    // Two too many.
    for id in 100_000..100_002 + count(MAX_OPEN_REVIEW) - open {
        accept(&mut core, to_review(id, Level::Review), 1_000);
    }
    assert_eq!(core.findings.state(both), Some(State::Open));
    assert_eq!(core.findings.state(latest), Some(State::SetAside));
    assert_eq!(core.findings.state(before), Some(State::SetAside));
}

#[test]
fn a_few_proxies_leave_like_any_other_finding() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let scope = UserScope::User("S-1-5-21-1".into());
    let ids: Vec<u64> = (1..=CROWD).map(|n| serve(&mut core, &scope, n)).collect();
    // Many of another kind, made later: what has not changed for longest leaves.
    for id in 100_000..100_000 + count(MAX_OPEN_REVIEW - CROWD + 1) {
        accept(&mut core, to_review(id, Level::Review), 1_000);
    }
    assert_eq!(core.findings.state(ids[0]), Some(State::SetAside));
    assert_eq!(core.findings.state(ids[1]), Some(State::Open));
}

#[test]
fn the_actions_of_a_finding_set_aside_still_work() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    allow(&mut core);
    signed(&mut core);
    see(&mut core, at(3), proxy(Change::Added));
    core.set_state(1, State::SetAside, at(4), &mut Vec::new())
        .unwrap();
    let (revision, found) = finding(&core, 1);
    let place = place(&found, |action| matches!(action, Action::Quarantine { .. }));
    let response = run(&mut core, 5, revision, place);
    assert!(ran(&response), "{response:?}");
}
