//! Versions of a finding that add only details wait for a minute; the others do not.

use tripwarden_core::{
    Action, AutostartEntry, AutostartKind, Change, Clue, Event, EventKind, FileFacts, Finding,
    Level, ProcessKey, Program, ProxyKind, ProxySetting, RuleId, Sha256, Signature, Subject,
    Timestamp, Unexamined, UserScope, Weight, WinPath,
};
use tripwarden_protocol::{Caller, ErrorCode, Outcome, Request, Response};
use tripwarden_store::State;

use crate::action_tests::{Pc, allow, ask, finding, infected, run_some};
use crate::room_tests::accept;
use crate::tests::{
    answer, asked, at, exclusion, ids_in, news, notified, open, process, see, unsigned,
};
use crate::{Core, Output};

const TOOL: &str = r"C:\Users\user\AppData\Local\Temp\tool.exe";

fn facts(path: &str) -> FileFacts {
    FileFacts {
        path: WinPath::new(path),
        real_path: None,
        sha256: Some(Sha256([1; 32])),
        signature: Some(Signature::Unsigned),
        from_internet: None,
        hidden: None,
        unexamined: None,
    }
}

fn program(key: ProcessKey, path: &str) -> Program {
    Program {
        process: key,
        parent: None,
        image: Some(WinPath::new(path)),
        command_line: Some("run".into()),
        command_omitted: 0,
        facts: Some(facts(path)),
        suspected: false,
    }
}

fn clue(rule: RuleId, weight: Weight, subject: Subject, seconds: i64) -> Clue {
    Clue {
        rule,
        weight,
        at: at(seconds),
        subject,
        detail: None,
        change: None,
    }
}

/// A finding to review about one program, started once for each of `pids`.
fn started(id: u64, pids: &[u32]) -> Finding {
    let of = |&pid| {
        let subject = Subject::Process(process(pid));
        clue(
            RuleId::SuspiciousPowershell,
            Weight::Medium,
            subject,
            pid.into(),
        )
    };
    let end = pids
        .iter()
        .map(|&pid| Action::TerminateProcess(process(pid)));
    let file = Action::Quarantine {
        path: WinPath::new(TOOL),
        sha256: Sha256([1; 32]),
    };
    Finding {
        id,
        level: Level::Review,
        clues: pids.iter().map(of).collect(),
        programs: pids
            .iter()
            .map(|&pid| program(process(pid), TOOL))
            .collect(),
        files: Vec::new(),
        actions: end.chain([file]).collect(),
        proxy_programs: Vec::new(),
        supersedes: Vec::new(),
    }
}

/// The processes of a finding as everybody sees it.
fn seen(core: &Core, id: u64) -> Vec<u32> {
    let (_, finding) = finding(core, id);
    finding.programs.iter().map(|p| p.process.pid).collect()
}

fn ids(outputs: &[Output]) -> Vec<u64> {
    news(outputs).iter().map(|summary| summary.id).collect()
}

#[test]
fn details_wait_for_a_minute_and_the_latest_are_told_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    assert_eq!(ids(&accept(&mut core, started(1, &[1]), 1)), [1]);
    let revision = finding(&core, 1).0;
    for second in 2..60 {
        let pids: Vec<u32> = (1..second).collect();
        let outputs = accept(&mut core, started(1, &pids), second.into());
        assert_eq!(outputs, []);
        assert!(ids(&core.tick(at(second.into()))).is_empty());
    }
    assert_eq!((finding(&core, 1).0, seen(&core, 1)), (revision, vec![1]));
    let outputs = core.tick(at(61));
    assert_eq!(ids(&outputs), [1]);
    assert_eq!(seen(&core, 1).len(), 58);
    assert!(ids(&core.tick(at(200))).is_empty());
    // After a quiet minute the next one is accepted at once, also before a tick says so.
    assert_eq!(ids(&accept(&mut core, started(1, &[1, 99]), 201)), [1]);
    assert_eq!(ids(&accept(&mut core, started(1, &[1, 98]), 260)), [0; 0]);
    assert_eq!(ids(&accept(&mut core, started(1, &[1, 97]), 261)), [1]);
}

#[test]
fn what_matters_never_waits() {
    let path = |name: &str| format!(r"C:\Users\user\AppData\Local\Temp\{name}.exe");
    let entry = AutostartEntry {
        kind: AutostartKind::RunKey,
        location: "Run".into(),
        name: "n".into(),
        command: TOOL.into(),
        target: Some(WinPath::new(TOOL)),
    };
    type Edit = Box<dyn Fn(&mut Finding)>;
    let changes: [(&str, Edit); 16] = [
        ("a higher level", Box::new(|new| new.level = Level::High)),
        ("a lower level", Box::new(|new| new.level = Level::Info)),
        (
            "something set and not only found",
            Box::new(|new| new.clues[1].change = Some(Change::Added)),
        ),
        (
            "a program that may have nothing to do with it",
            Box::new(|new| new.programs[1].suspected = true),
        ),
        (
            "a rule",
            Box::new(|new| new.clues[1].rule = RuleId::YaraMatch),
        ),
        (
            "a weight",
            Box::new(|new| new.clues[1].weight = Weight::Strong),
        ),
        (
            "a name given by a source",
            Box::new(|new| new.clues[1].detail = Some("Demo".into())),
        ),
        (
            "an autostart entry",
            Box::new({
                let entry = entry.clone();
                move |new| new.clues[1].subject = Subject::Autostart(entry.clone())
            }),
        ),
        (
            "a clue about another program",
            Box::new(move |new| new.programs[1] = program(process(2), &path("other"))),
        ),
        (
            "a program of which only the name is known",
            Box::new(|new| {
                let mut other = program(process(3), r"C:\x\third.exe");
                other.facts = None;
                new.programs.push(other);
            }),
        ),
        (
            "a file that did not run",
            Box::new(|new| new.files.push(facts(r"C:\x\idle.exe"))),
        ),
        (
            "another content of the same file",
            Box::new(|new| {
                let file = new.programs[1].facts.as_mut().unwrap();
                file.sha256 = Some(Sha256([2; 32]));
            }),
        ),
        (
            "a file that is no longer examined",
            Box::new(|new| {
                let file = new.programs[1].facts.as_mut().unwrap();
                file.unexamined = Some(Unexamined::Held);
            }),
        ),
        (
            "an action",
            Box::new(move |new| {
                new.actions.push(Action::RemoveAutostart(entry.clone()));
            }),
        ),
        (
            "a proxy that an action leaves alone",
            Box::new(|new| new.proxy_programs = vec![WinPath::new(TOOL)]),
        ),
        (
            "a finding whose place it takes",
            Box::new(|new| new.supersedes = vec![7]),
        ),
    ];
    for (what, change) in changes {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        accept(&mut core, started(7, &[7]), 1);
        accept(&mut core, started(1, &[1]), 1);
        assert_eq!(accept(&mut core, started(1, &[1, 2]), 2), [], "{what}");
        let mut new = started(1, &[1, 2]);
        change(&mut new);
        assert!(ids(&accept(&mut core, new, 3)).contains(&1), "{what}");
        assert!(seen(&core, 1).len() >= 2, "{what}");
        // It took the place of the one that waited.
        assert!(!ids(&core.tick(at(100))).contains(&1), "{what}");
    }
}

#[test]
fn a_new_file_is_analysed_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    accept(&mut core, started(1, &[1]), 1);
    assert_eq!(asked(&core.tick(at(1))), [TOOL]);
    accept(&mut core, started(1, &[1, 2]), 2);
    let mut new = started(1, &[1, 2]);
    let other = r"C:\Users\user\AppData\Local\Temp\other.exe";
    new.files.push(FileFacts {
        sha256: Some(Sha256([3; 32])),
        ..facts(other)
    });
    accept(&mut core, new, 3);
    let read = tripwarden_core::FileAnalysis {
        path: WinPath::new(TOOL),
        sha256: Some(Sha256([1; 32])),
        outcome: tripwarden_core::AnalysisOutcome::Completed { yara: Vec::new() },
        known: None,
    };
    assert_eq!(asked(&core.result(read, at(4))), [other]);
}

#[test]
fn a_program_that_ends_and_starts_again_says_nothing_new() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    accept(&mut core, started(1, &[1]), 1);
    // Nothing runs when the next one is accepted, so it offers to end nothing.
    let mut ended = started(1, &[1]);
    ended.actions.remove(0);
    assert_eq!(ids(&accept(&mut core, ended, 61)), [1]);
    assert_eq!(ids(&accept(&mut core, started(1, &[1, 2]), 62)), [0; 0]);
}

#[test]
fn a_warning_that_is_dropped_does_not_drop_the_details_that_wait() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let mut warning = started(1, &[1]);
    warning.proxy_programs = vec![WinPath::new(TOOL)];
    accept(&mut core, warning, 1);
    accept(&mut core, started(1, &[1, 3]), 5);
    assert_eq!(ids(&core.tick(at(61))), [1]);
    assert_eq!(accept(&mut core, started(1, &[1, 2]), 62), []);
    // The minute of the proxy ends before that of the version.
    core.tick(at(65));
    assert!(finding(&core, 1).1.proxy_programs.is_empty());
    assert_eq!(seen(&core, 1), [1, 2]);
}

#[test]
fn a_proxy_that_is_back_is_warned_of_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let warning = |pids: &[u32], warns: bool| {
        let mut finding = started(1, pids);
        finding
            .proxy_programs
            .extend(warns.then(|| WinPath::new(TOOL)));
        finding
    };
    let warns = |core: &Core| !finding(core, 1).1.proxy_programs.is_empty();
    accept(&mut core, warning(&[1], true), 1);
    // Off: the warning stays for a minute since then, also while other details wait.
    assert_eq!(accept(&mut core, warning(&[1], false), 10), []);
    accept(&mut core, warning(&[1, 2], false), 40);
    core.tick(at(65));
    assert!(warns(&core));
    core.tick(at(70));
    assert!(!warns(&core));
    assert_eq!(seen(&core, 1), [1, 2]);
    accept(&mut core, warning(&[1, 2], true), 75);
    assert!(warns(&core), "an action would leave the user offline");
}

#[test]
fn a_state_that_changes_does_not_wait() {
    // What the user has closed is opened again by something new, whatever it is.
    let states = [State::Resolved, State::Dismissed, State::SetAside];
    let cases = states.map(|state| [Level::Info, Level::Review].map(|level| (state, level)));
    for (state, level) in cases.into_iter().flatten() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        let started = |id, pids: &[u32]| Finding {
            level,
            ..started(id, pids)
        };
        accept(&mut core, started(1, &[1]), 1);
        core.set_state(1, state, at(2), &mut Vec::new()).unwrap();
        let mut fewer = started(1, &[1]);
        fewer.actions.pop();
        fewer.programs[0].command_line = None;
        if state != State::SetAside {
            assert_eq!(accept(&mut core, fewer, 3), [], "{state:?}");
            assert_eq!(core.findings.state(1), Some(state));
        }
        accept(&mut core, started(1, &[1, 2]), 4);
        assert_eq!(core.findings.state(1), Some(State::Open), "{state:?}");
        assert_eq!(seen(&core, 1), [1, 2]);
    }
}

#[test]
fn a_finding_the_user_must_hear_of_does_not_wait() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let weakened = |pids: &[u32]| {
        let mut finding = started(1, pids);
        let clue = clue(
            RuleId::DefenderWeakened,
            Weight::Strong,
            Subject::Defender,
            1,
        );
        finding.clues.push(clue);
        finding
    };
    assert_eq!(notified(&accept(&mut core, weakened(&[1]), 1)).len(), 1);
    // On and off again: it is told once more, although it says the same.
    core.findings.defender_turned_off();
    let mut outputs = accept(&mut core, weakened(&[1, 2]), 2);
    assert_eq!(ids(&outputs), [1]);
    outputs.extend(core.tick(at(100)));
    assert_eq!(notified(&outputs), [(1, Level::Review)]);
}

#[test]
fn a_finding_of_an_earlier_run_gives_its_place_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    accept(&mut core, started(1, &[1, 2]), 1);
    assert!(core.close(at(2)));
    let mut core = open(dir.path(), at(10));
    // The rules find again one process after the other.
    accept(&mut core, started(2, &[1]), 11);
    assert_eq!(core.findings.state(1), Some(State::Open));
    accept(&mut core, started(2, &[1, 2]), 12);
    assert_eq!(core.findings.state(1), Some(State::Superseded));
    assert_eq!(seen(&core, 2), [1, 2]);
}

#[test]
fn a_version_that_waits_does_not_bring_back_what_was_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    accept(&mut core, started(1, &[1]), 1);
    accept(&mut core, started(1, &[1, 2]), 2);
    let mut joined = started(3, &[1, 2, 3]);
    joined.supersedes = vec![1];
    accept(&mut core, joined, 3);
    assert_eq!(ids(&core.tick(at(100))), [0; 0]);
    assert_eq!(core.findings.state(1), Some(State::Superseded));
    assert_eq!(seen(&core, 1), [1]);
}

#[test]
fn a_sudden_stop_loses_the_last_minute_of_details_and_a_normal_one_nothing() {
    for sudden in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        accept(&mut core, started(1, &[1]), 1);
        accept(&mut core, started(1, &[1, 2]), 30);
        core.tick(at(61));
        accept(&mut core, started(1, &[1, 2, 3]), 90);
        core.tick(at(91));
        if sudden {
            drop(core);
        } else {
            assert!(core.close(at(92)));
        }
        let core = open(dir.path(), at(200));
        let kept: &[u32] = if sudden { &[1, 2] } else { &[1, 2, 3] };
        assert_eq!(seen(&core, 1), kept, "sudden {sudden}");
        assert_eq!(ids_in(dir.path(), State::Open), [1]);
    }
}

#[test]
fn a_service_that_is_stopped_tells_what_waits() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    accept(&mut core, started(1, &[1]), 1);
    accept(&mut core, started(1, &[1, 2]), 2);
    assert_eq!(ids(&core.stop(at(3))), [1]);
    assert_eq!(seen(&core, 1), [1, 2]);
}

#[test]
fn a_clock_that_goes_back_does_not_make_a_version_wait_for_long() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    accept(&mut core, started(1, &[1]), 100_000);
    accept(&mut core, started(1, &[1, 2]), 100_001);
    core.tick(at(10));
    assert_eq!(seen(&core, 1), [1]);
    core.tick(at(69));
    assert_eq!(seen(&core, 1), [1]);
    core.tick(at(70));
    assert_eq!(seen(&core, 1), [1, 2]);
}

/// The same program started again by the first one.
fn again(pid: u32) -> EventKind {
    let [start, _] = unsigned(pid, "a.exe", 1);
    let EventKind::ProcessStarted { image, .. } = start else {
        unreachable!()
    };
    EventKind::ProcessStarted {
        process: process(pid),
        parent: Some(process(10)),
        image,
        command_line: None,
    }
}

#[test]
fn actions_asked_while_a_version_waits_are_those_the_user_saw() {
    for still_runs in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let (mut core, mut pc) = infected(dir.path());
        let (revision, before) = finding(&core, 1);
        assert_eq!(ids(&see(&mut core, at(4), again(11))), [0; 0]);
        if !still_runs {
            let process = process(11);
            see(&mut core, at(5), EventKind::ProcessEnded { process });
        }
        assert_eq!(finding(&core, 1), (revision, before.clone()));
        let count = u32::try_from(before.actions.len()).unwrap();
        let request = Request::RunActions {
            finding: 1,
            revision,
            actions: (0..count).collect(),
        };
        let (response, _) = ask(&mut core, &mut pc, at(10), request);
        let Response::Ran(run) = response else {
            panic!("{response:?}");
        };
        let done: Vec<Action> = run.steps.iter().map(|step| step.action.clone()).collect();
        assert_eq!(done.len(), before.actions.len());
        assert!(before.actions.iter().all(|action| done.contains(action)));
        assert!(run.steps.iter().all(|s| s.outcome == Some(Outcome::Done)));
        // The other process is still there to be ended.
        let expected = if still_runs {
            State::Open
        } else {
            State::Resolved
        };
        assert_eq!(core.findings.state(1), Some(expected), "{still_runs}");
        let ends = Action::TerminateProcess(process(11));
        assert_eq!(finding(&core, 1).1.actions.contains(&ends), still_runs);
    }
}

/// The finding as it is answered to a program that asks for it.
fn shown(core: &mut Core, seconds: i64) -> (tripwarden_protocol::FindingView, Vec<Output>) {
    let request = Request::Finding { id: 1 };
    match answer(core, at(seconds), &request, Caller::User) {
        (Response::Finding(view), outputs) => (*view, outputs),
        other => panic!("{other:?}"),
    }
}

#[test]
fn who_looks_at_a_finding_sees_the_process_that_runs_now() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, mut pc) = infected(dir.path());
    see(&mut core, at(4), again(11));
    let process = process(10);
    see(&mut core, at(5), EventKind::ProcessEnded { process });
    let (view, outputs) = shown(&mut core, 6);
    let ends: Vec<_> = view
        .finding
        .actions
        .iter()
        .filter(|action| matches!(action, Action::TerminateProcess(_)))
        .collect();
    assert_eq!(ends, [&Action::TerminateProcess(crate::tests::process(11))]);
    // Who listens is told too, and an action asked now is about what was shown.
    assert_eq!(ids(&outputs), [1]);
    assert_eq!(finding(&core, 1), (view.revision, view.finding.clone()));
    let request = Request::RunActions {
        finding: 1,
        revision: view.revision,
        actions: vec![0],
    };
    let (response, _) = ask(&mut core, &mut pc, at(7), request);
    assert!(matches!(response, Response::Ran(_)), "{response:?}");
}

#[test]
fn asking_without_pause_writes_no_more_than_the_rules_have_to_say() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    accept(&mut core, started(1, &[1]), 1);
    let mut told = 0;
    for second in 2..12 {
        accept(&mut core, started(1, &[1, second]), second.into());
        let (first, outputs) = shown(&mut core, second.into());
        told += ids(&outputs).len();
        for _ in 0..100 {
            let (view, outputs) = shown(&mut core, second.into());
            assert_eq!((view.revision, ids(&outputs)), (first.revision, vec![]));
        }
    }
    // One for each version, as when none waited.
    assert_eq!(told, 10);
    // A list of findings accepts nothing: it says little of each.
    accept(&mut core, started(1, &[1, 99]), 12);
    let request = Request::Findings {
        cursor: None,
        limit: tripwarden_protocol::PageLimit::new(100).unwrap(),
    };
    let (_, outputs) = answer(&mut core, at(12), &request, Caller::User);
    assert_eq!(outputs, []);
}

#[test]
fn what_happens_to_a_finding_while_it_is_dealt_with_does_not_wait() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, _) = infected(dir.path());
    let (revision, found) = finding(&core, 1);
    let request = Request::RunActions {
        finding: 1,
        revision,
        actions: (0..u32::try_from(found.actions.len()).unwrap()).collect(),
    };
    core.handle(&request, Caller::Administrator, at(10));
    assert_eq!(ids(&see(&mut core, at(11), again(11))), [1]);
}

/// Like [`started`], with the command line of each process.
fn with_lines(processes: &[(u32, &str)]) -> Finding {
    let pids: Vec<u32> = processes.iter().map(|&(pid, _)| pid).collect();
    let mut finding = started(1, &pids);
    for (program, (_, line)) in finding.programs.iter_mut().zip(processes) {
        program.command_line = Some((*line).to_owned());
    }
    finding
}

/// The lines of a finding as everybody sees it.
fn lines(core: &Core) -> Vec<String> {
    let programs = finding(core, 1).1.programs.into_iter();
    programs
        .filter_map(|program| program.command_line)
        .collect()
}

#[test]
fn a_command_line_never_seen_goes_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    accept(&mut core, with_lines(&[(1, "p -File a.ps1")]), 1);
    let same = [(1, "p -File a.ps1"), (2, "p -File a.ps1")];
    assert_eq!(accept(&mut core, with_lines(&same), 2), []);
    let attack = [same[0], same[1], (3, "p -enc AAAA")];
    assert_eq!(ids(&accept(&mut core, with_lines(&attack), 3)), [1]);
    // It is on the disk: a sudden stop does not lose it.
    drop(core);
    let core = open(dir.path(), at(4));
    assert!(lines(&core).contains(&"p -enc AAAA".to_owned()));
}

#[test]
fn a_program_that_no_clue_names_can_have_any_line() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    accept(&mut core, with_lines(&[(1, "a"), (2, "b")]), 1);
    let mut other = with_lines(&[(1, "a"), (2, "b"), (3, "c")]);
    other.clues.pop();
    assert_eq!(accept(&mut core, other, 2), []);
}

#[test]
fn a_line_cut_for_lack_of_memory_is_not_a_new_one() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let whole = format!("powershell {} -c iex", "a".repeat(1_000));
    let short = format!("powershell {} … {} -c iex", "a".repeat(149), "a".repeat(57));
    accept(&mut core, with_lines(&[(1, &whole)]), 1);
    // Of one that was saved, and of one that waits.
    assert_eq!(
        accept(&mut core, with_lines(&[(1, &whole), (2, &whole)]), 2),
        []
    );
    assert_eq!(
        accept(&mut core, with_lines(&[(1, &short), (2, &whole)]), 3),
        []
    );
    assert_eq!(
        accept(&mut core, with_lines(&[(1, &short), (2, &short)]), 4),
        []
    );
    core.tick(at(61));
    assert_eq!(lines(&core)[0], whole);
}

/// Findings with one more process each time, whose line is another each time.
fn different(core: &mut Core, seconds: std::ops::Range<i64>) -> usize {
    let mut told = 0;
    for second in seconds {
        let pid = u32::try_from(second).unwrap();
        let finding = with_lines(&[(1, "a"), (pid, &format!("job {second}"))]);
        told += ids(&accept(core, finding, second)).len();
        told += ids(&core.tick(at(second))).len();
    }
    told
}

#[test]
fn lines_that_are_always_new_go_at_once_only_a_few_times() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    accept(&mut core, with_lines(&[(1, "a")]), 1);
    assert_eq!(different(&mut core, 2..40), 16);
    // Then at the pace of the other details, for as long as they go on.
    assert_eq!(different(&mut core, 40..637), 10);
    // Each minute without a new line gives one back: three here.
    for second in 637..830 {
        core.tick(at(second));
    }
    accept(&mut core, with_lines(&[(1, "a")]), 830);
    assert_eq!(different(&mut core, 831..850), 3);
    // After a long rest all of them.
    for second in 850..2_000 {
        core.tick(at(second));
    }
    accept(&mut core, with_lines(&[(1, "a")]), 2_000);
    assert_eq!(different(&mut core, 2_001..2_040), 16);
}

#[test]
fn a_process_the_user_has_not_seen_keeps_the_finding_open() {
    for (line, closes) in [("p -File a.ps1", true), ("p -enc AAAA", false)] {
        for dismissed in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut core = open(dir.path(), at(0));
            allow(&mut core);
            let first = |other: Option<(u32, &str)>| {
                let mut processes = vec![(1, "p -File a.ps1")];
                processes.extend(other);
                let mut finding = with_lines(&processes);
                // The second one has ended already: there is nothing to do about it.
                finding.actions = vec![Action::TerminateProcess(process(1))];
                finding
            };
            accept(&mut core, first(None), 1);
            // No room is left for lines never seen.
            core.pace.spend_lines(1, at(1));
            assert_eq!(accept(&mut core, first(Some((2, line))), 2), []);
            let revision = finding(&core, 1).0;
            let request = if dismissed {
                Request::Dismiss {
                    finding: 1,
                    revision,
                }
            } else {
                Request::RunActions {
                    finding: 1,
                    revision,
                    actions: vec![0],
                }
            };
            let mut pc = crate::action_tests::Pc::running(process(1));
            let (response, _) = ask(&mut core, &mut pc, at(3), request);
            assert!(
                matches!(response, Response::Ran(_) | Response::Done),
                "{response:?}"
            );
            let expected = match (closes, dismissed) {
                (false, _) => State::Open,
                (true, false) => State::Resolved,
                (true, true) => State::Dismissed,
            };
            assert_eq!(core.findings.state(1), Some(expected), "{line} {dismissed}");
            // And it is there to be read, also after a sudden stop.
            drop(core);
            let core = open(dir.path(), at(4));
            assert!(lines(&core).contains(&line.to_owned()));
            assert_eq!(seen(&core, 1).contains(&2), !(closes && dismissed));
        }
    }
}

#[test]
fn a_finding_closed_while_a_version_waits_is_open_again_with_what_was_not_seen() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    accept(&mut core, started(1, &[1]), 1);
    accept(&mut core, started(1, &[1, 2]), 2);
    let request = Request::Dismiss {
        finding: 1,
        revision: finding(&core, 1).0,
    };
    let (response, _) = answer(&mut core, at(3), &request, Caller::Administrator);
    assert_eq!(response, Response::Done);
    assert_eq!(core.findings.state(1), Some(State::Dismissed));
    core.tick(at(61));
    assert_eq!(core.findings.state(1), Some(State::Open));
    assert_eq!(seen(&core, 1), [1, 2]);
}

#[test]
fn versions_that_wait_have_a_limit_of_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let large = |id: u64, pids: &[u32]| {
        let mut finding = started(id, pids);
        finding.programs[0].command_line = Some("x".repeat(3 << 20));
        finding
    };
    for id in 1..=3 {
        accept(&mut core, started(id, &[1]), 1);
    }
    for id in [2, 1] {
        assert_eq!(ids(&accept(&mut core, large(id, &[1, 2]), 2)), [0; 0]);
    }
    // A newer version of one that waits takes its place, and is not the latest to wait.
    assert_eq!(ids(&accept(&mut core, large(2, &[1, 2, 3]), 3)), [0; 0]);
    assert_eq!(ids(&accept(&mut core, large(3, &[1, 2]), 4)), [2]);
    assert_eq!(seen(&core, 2), [1, 2, 3]);
    assert_eq!(seen(&core, 1), [1]);
    assert_eq!(ids(&core.tick(at(61))), [1, 3]);
}

#[test]
fn a_setting_that_comes_back_opens_its_finding_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let (mut core, mut pc) = infected(dir.path());
    let count = u32::try_from(finding(&core, 1).1.actions.len()).unwrap();
    run_some(&mut core, &mut pc, at(10), 1, (0..count).collect());
    assert_eq!(core.findings.state(1), Some(State::Resolved));
    assert_eq!(
        ids(&see(&mut core, at(11), exclusion(Change::Removed, r"C:\"))),
        [0; 0]
    );
    see(&mut core, at(12), exclusion(Change::Added, r"C:\"));
    assert_eq!(core.findings.state(1), Some(State::Open));
}

#[test]
fn a_version_that_waits_never_has_a_warning_that_is_not_shown() {
    // A fixed sequence of numbers that look like chance.
    let mut random = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = |below: u64| {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        random % below
    };
    let mut warned = 0;
    for _ in 0..30 {
        let dir = tempfile::tempdir().unwrap();
        let (mut core, _) = infected(dir.path());
        let image = finding(&core, 1).1.programs[0].image.clone();
        let (mut now, mut pid, mut running) = (10_000, 20, vec![10]);
        for _ in 0..40 {
            now += [10, 500, 5_000, 30_000, 61_000][usize::try_from(next(5)).unwrap()];
            let time = Timestamp(at(0).0 + now);
            let kind = match next(6) {
                0 | 1 => {
                    pid += 1;
                    running.push(pid);
                    again(pid)
                }
                2 if !running.is_empty() => {
                    let at = usize::try_from(next(running.len() as u64)).unwrap();
                    EventKind::ProcessEnded {
                        process: process(running.remove(at)),
                    }
                }
                3 | 4 => EventKind::Proxy {
                    change: [Change::Added, Change::Present, Change::Removed]
                        [usize::try_from(next(3)).unwrap()],
                    proxy: ProxySetting {
                        kind: [ProxyKind::Server, ProxyKind::Script]
                            [usize::try_from(next(2)).unwrap()],
                        value: format!("127.0.0.1:{}", next(2)),
                        local_program: image.clone().filter(|_| next(4) > 0),
                        scope: UserScope::Machine,
                    },
                    suspects: Vec::new(),
                },
                _ => {
                    core.tick(time);
                    continue;
                }
            };
            core.observe(&Event { at: time, kind }, time);
            let ids: Vec<u64> = core.findings.known.keys().copied().collect();
            for id in ids {
                let Some(waiting) = core.pace.waiting(id) else {
                    continue;
                };
                let saved = finding(&core, id).1;
                warned += usize::from(!waiting.proxy_programs.is_empty());
                for program in &waiting.proxy_programs {
                    assert!(saved.proxy_programs.contains(program), "{program:?}");
                }
            }
        }
    }
    assert!(warned > 100, "{warned} versions that warn have waited");
}

#[test]
fn an_action_does_not_start_when_what_waits_warns_of_a_proxy_it_would_leave() {
    // The same program, and one that says something else too.
    for others in [&[1][..], &[1, 2]] {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        allow(&mut core);
        accept(&mut core, started(1, &[1]), 1);
        let revision = finding(&core, 1).0;
        let mut waiting = started(1, others);
        waiting.proxy_programs = vec![WinPath::new(TOOL)];
        // It never waits by itself.
        core.pace.hold(waiting);

        let mut pc = Pc::running(process(1));
        let run = |core: &mut Core, pc: &mut Pc, revision| {
            let request = Request::RunActions {
                finding: 1,
                revision,
                actions: vec![0],
            };
            ask(core, pc, at(2), request).0
        };
        let refused = run(&mut core, &mut pc, revision);
        assert_eq!(refused, Response::Error(ErrorCode::Changed));
        assert!(pc.is_running(process(1)), "nothing was run");
        assert!(core.jobs.work.is_none());
        // It is what is shown next, and then it can be decided about.
        let (view, _) = shown(&mut core, 3);
        assert_eq!(view.finding.proxy_programs, [WinPath::new(TOOL)]);
        assert!(view.revision > revision);
        let ran = run(&mut core, &mut pc, view.revision);
        assert!(matches!(ran, Response::Ran(_)), "{ran:?}");
        assert!(!pc.is_running(process(1)));
    }
}

#[test]
fn a_warning_that_was_read_or_is_about_another_program_stops_nothing() {
    let other = r"C:\x\other.exe";
    for (last, next) in [(None, other), (Some(TOOL), TOOL)] {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        allow(&mut core);
        let warning = |program: Option<&str>| {
            let mut finding = started(1, &[1]);
            finding.proxy_programs = program.map(WinPath::new).into_iter().collect();
            finding
        };
        accept(&mut core, warning(last), 1);
        // The last revision, which was only listed.
        let revision = finding(&core, 1).0;
        core.pace.hold(warning(Some(next)));
        let mut pc = Pc::running(process(1));
        let request = Request::RunActions {
            finding: 1,
            revision,
            actions: vec![0],
        };
        let (response, _) = ask(&mut core, &mut pc, at(2), request);
        assert!(matches!(response, Response::Ran(_)), "{response:?}");
        assert!(!pc.is_running(process(1)));
    }
}

#[test]
fn a_file_put_away_and_back_over_and_over_is_not_written_each_time() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    for kind in unsigned(1, "tool.exe", 1) {
        see(&mut core, at(1), kind);
    }
    let analysis = tripwarden_core::FileAnalysis {
        path: WinPath::new(TOOL),
        sha256: Some(Sha256([1; 32])),
        outcome: tripwarden_core::AnalysisOutcome::Completed { yara: Vec::new() },
        known: Some(tripwarden_core::KnownMalware {
            name: None,
            source: tripwarden_core::MalwareSource::HashList,
        }),
    };
    see(&mut core, at(3), EventKind::FileAnalysis { analysis });
    let quarantine = |core: &Core| {
        let (_, finding) = finding(core, 1);
        let actions = finding.actions.iter();
        let quarantine = actions.filter(|action| matches!(action, Action::Quarantine { .. }));
        quarantine.count()
    };
    assert_eq!(quarantine(&core), 1);
    let (mut written, mut last) = (0, finding(&core, 1).0);
    for second in 10..610 {
        let mut facts = facts(TOOL);
        if second % 2 == 0 {
            facts.sha256 = None;
            facts.signature = None;
        }
        see(&mut core, at(second), EventKind::FileFacts { facts });
        core.tick(at(second));
        let now = finding(&core, 1).0;
        written += u32::from(now != last);
        last = now;
        assert_eq!(quarantine(&core), 1, "{second}");
    }
    // Two a minute at most: the one that waited, and the next when that was as the saved one.
    assert!((2..=21).contains(&written), "{written}");
}
