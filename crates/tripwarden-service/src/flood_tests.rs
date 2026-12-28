//! Whoever fills the places of the findings on purpose is told of, and hides nothing.

use std::path::Path;

use tripwarden_core::{Action, Level, Subject, WinPath};
use tripwarden_protocol::{Caller, ErrorCode, IgnoreTarget, Request, Response};
use tripwarden_store::{MAX_FINDINGS, State};

use crate::archive::MAX_UNSAVED;
use crate::findings::MAX_OPEN_REVIEW;
use crate::room_tests::{accept, count, finding, grown};
use crate::tests::{DAY, SECOND, at, ids_in, news, notified, open, stored};
use crate::{Core, Output};

/// The finding that says so.
const FLOOD: u64 = 0;
const DAYS: i64 = DAY / SECOND;

/// How many findings the notifications are about.
fn told(outputs: &[Output]) -> u64 {
    outputs
        .iter()
        .map(|output| match output {
            Output::Notify { more, .. } => 1 + u64::from(*more),
            _ => 0,
        })
        .sum()
}

/// Findings to review from `first`, all at the same time.
fn flood(core: &mut Core, first: u64, how_many: u64, seconds: i64) -> Vec<Output> {
    (first..first + how_many)
        .flat_map(|id| accept(core, finding(id, Level::Review), seconds))
        .collect()
}

/// Enough to set aside whatever was open before.
fn enough() -> u64 {
    count(MAX_OPEN_REVIEW) + 1
}

fn state_in(dir: &Path, id: u64) -> Option<State> {
    let stored = stored(dir);
    let found = stored.iter().find(|(_, finding)| finding.id == id);
    found.map(|(state, _)| *state)
}

fn close(core: &mut Core, id: u64, seconds: i64) -> Response {
    let revision = core.archive.finding(id).unwrap().unwrap().entry.revision;
    let request = Request::Dismiss {
        finding: id,
        revision,
    };
    let system = &mut crate::action_tests::Pc::default();
    core.handle(&request, Caller::Administrator, system, at(seconds))
        .0
}

#[test]
fn a_flood_is_a_finding_of_its_own_and_every_finding_is_told() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let mut out = flood(&mut core, 1, 1, 1);
    // The real one: its notification waits.
    out.extend(flood(&mut core, 2, 1, 2));
    out.extend(flood(&mut core, 3, enough(), 3));
    assert_eq!(core.findings.state(2), Some(State::SetAside));
    assert_eq!(core.findings.state(FLOOD), Some(State::Open));
    let high = notified(&out);
    let high: Vec<_> = high.iter().filter(|(_, l)| *l == Level::High).collect();
    assert_eq!(high, [&(FLOOD, Level::High)]);
    out.extend(core.tick(at(61)));
    // Nobody was set aside without being told of.
    assert_eq!(told(&out), 2 + enough() + 1);
    // Going on says the same thing again, at most once a minute.
    let more = flood(&mut core, 2_000, 800, 64);
    assert_eq!(news(&more).iter().filter(|n| n.id == FLOOD).count(), 1);
    assert!(!notified(&more).contains(&(FLOOD, Level::High)));
    assert_eq!(core.status().failed_parts, []);
    assert!(core.close(at(65)));
    assert_eq!(state_in(dir.path(), FLOOD), Some(State::Open));
    assert_eq!(stored(dir.path()).len(), MAX_FINDINGS + 1);
}

#[test]
fn a_restart_in_the_middle_of_a_flood_loses_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let first = flood(&mut core, 1, 1, 1);
    assert_eq!(told(&first), 1);
    flood(&mut core, 2, enough(), 2);
    let high = accept(&mut core, finding(2_000, Level::High), 2);
    // The flood was told of just before.
    assert_eq!(notified(&high), []);
    assert_eq!(core.findings.state(2), Some(State::SetAside));
    assert!(core.archive.flush());
    drop(core);

    let mut core = open(dir.path(), at(10));
    let out = core.tick(at(10));
    assert_eq!(told(&out), enough() + 1);
    assert!(notified(&out).contains(&(2_000, Level::High)));
    // It is still the same flood, and what it is made of has other numbers now.
    let out = flood(&mut core, 2_001, 300, 11);
    assert_eq!(core.findings.state(FLOOD), Some(State::Open));
    assert!(!notified(&out).contains(&(FLOOD, Level::High)));
    assert!(core.close(at(12)));
    assert_eq!(state_in(dir.path(), FLOOD), Some(State::Open));
    // Told once: the next run has nothing to say.
    let mut core = open(dir.path(), at(100));
    core.tick(at(100));
    drop(core);
    assert_eq!(told(&open(dir.path(), at(200)).tick(at(200))), 0);
}

#[test]
fn when_the_places_of_high_risk_are_over_the_user_knows() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let last = count(MAX_FINDINGS) + 1;
    for id in 1..last {
        accept(&mut core, finding(id, Level::High), 1);
    }
    assert_eq!(core.findings.state(FLOOD), None);
    accept(&mut core, finding(last, Level::High), 2);
    assert!(core.archive.is_unsaved(last));
    assert!(!core.archive.is_unsaved(FLOOD));
    let out = core.tick(at(62));
    assert_eq!(told(&out), last);
    // More than memory holds.
    for id in last + 1..last + 2 * count(MAX_UNSAVED) {
        accept(&mut core, finding(id, Level::High), 63);
    }
    drop(core);
    assert_eq!(state_in(dir.path(), FLOOD), Some(State::Open));
}

#[test]
fn the_flood_is_the_one_named_when_findings_of_high_risk_wait() {
    // Told by the tick, or by the next finding, also after a restart.
    for (restarted, by_a_finding) in [(false, false), (false, true), (true, false), (true, true)] {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        let last = count(MAX_FINDINGS) + 1;
        let mut out = Vec::new();
        for id in 1..=last {
            out.extend(accept(&mut core, finding(id, Level::High), 1));
        }
        // The first was told of at once: the others wait, and so does the flood.
        assert_eq!(notified(&out), [(1, Level::High)]);
        assert_eq!(core.findings.state(FLOOD), Some(State::Open));
        // The one beyond the places of the store is lost with the run.
        let mut waiting = last - 1 + 1;
        if restarted {
            assert!(!core.close(at(2)));
            core = open(dir.path(), at(3));
            waiting -= 1;
        }
        let out = if by_a_finding {
            waiting += 1;
            accept(&mut core, finding(last + 1, Level::High), 62)
        } else {
            core.tick(at(62))
        };
        assert_eq!(
            notified(&out),
            [(FLOOD, Level::High)],
            "{restarted} {by_a_finding}"
        );
        assert_eq!(told(&out), waiting, "{restarted} {by_a_finding}");
    }
}

#[test]
fn slow_use_over_months_is_not_a_flood() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let a_day = 90;
    for id in 1..=3_000 {
        let seconds = i64::try_from(id).unwrap() * (DAYS / a_day);
        accept(&mut core, finding(id, Level::Review), seconds);
    }
    assert!(core.archive.set_aside() > 1_000);
    assert_eq!(core.findings.state(FLOOD), None);
}

#[test]
fn old_findings_pushed_out_all_at_once_are_a_flood() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    flood(&mut core, 1, enough() - 1, 1);
    let long_after = 60 * DAYS;
    flood(&mut core, 2_000, 99, long_after);
    assert_eq!(core.findings.state(FLOOD), None);
    // Those of before a restart count as well.
    assert!(core.close(at(long_after)));
    let mut core = open(dir.path(), at(long_after + 1));
    let out = flood(&mut core, 2_099, 1, long_after + 1);
    assert_eq!(core.findings.state(FLOOD), Some(State::Open));
    assert!(notified(&out).contains(&(FLOOD, Level::High)));
}

#[test]
fn a_flood_that_goes_on_after_being_closed_is_told_again() {
    for restarted in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        flood(&mut core, 1, enough(), 1);
        core.tick(at(70));
        assert_eq!(close(&mut core, FLOOD, 71), Response::Done);
        if restarted {
            assert!(core.close(at(72)));
            core = open(dir.path(), at(73));
        }
        // One more finding of the usual kind is not a flood.
        flood(&mut core, 3_000, 1, 200);
        core.tick(at(201));
        assert_eq!(core.findings.state(FLOOD), Some(State::Dismissed));
        let mut out = flood(&mut core, 3_001, 100, 300);
        out.extend(core.tick(at(400)));
        assert_eq!(core.findings.state(FLOOD), Some(State::Open));
        assert!(told(&out) > 0);
        assert!(notified(&out).contains(&(FLOOD, Level::High)));
    }
}

#[test]
fn a_flood_cannot_be_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    flood(&mut core, 1, enough(), 1);
    let flood = core.archive.finding(FLOOD).unwrap().unwrap();
    for target in [IgnoreTarget::Item, IgnoreTarget::Folder] {
        let request = Request::AddIgnored {
            finding: FLOOD,
            revision: flood.entry.revision,
            clue: 0,
            target,
        };
        let system = &mut crate::action_tests::Pc::default();
        let (response, _) = core.handle(&request, Caller::Administrator, system, at(2));
        assert_eq!(response, Response::Error(ErrorCode::InvalidRequest));
    }
}

#[test]
fn a_flood_is_told_of_with_a_full_disk_and_saved_as_soon_as_there_is_room() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    core.archive.fault.room = Some(0);
    let mut out = flood(&mut core, 1, count(MAX_UNSAVED) + 1, 1);
    assert_eq!(core.findings.state(FLOOD), Some(State::Open));
    assert!(notified(&out).contains(&(FLOOD, Level::High)));
    // Many of high risk take the place of every other one in memory, but not of this.
    for id in 1_000..1_000 + 2 * count(MAX_UNSAVED) {
        out.extend(accept(&mut core, finding(id, Level::High), 2));
    }
    assert!(core.archive.is_unsaved(FLOOD));
    core.archive.fault.room = None;
    out.extend(core.tick(at(100)));
    let accepted = 3 * count(MAX_UNSAVED) + 1;
    assert_eq!(told(&out), accepted + 1);
    // Whoever is told of a finding can ask for it.
    for (id, _) in notified(&core.tick(at(200))) {
        assert!(core.archive.finding(id).unwrap().is_some(), "{id}");
    }
    assert!(core.close(at(201)));
    assert_eq!(state_in(dir.path(), FLOOD), Some(State::Open));
}

#[test]
fn a_flood_names_the_programs_that_come_back_most() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let culprit = WinPath::new(r"C:\Users\user\AppData\Local\Temp\writer.exe");
    for id in 1..=enough() {
        let mut one = finding(id, Level::Review);
        let Subject::Process(process) = one.clues[0].subject else {
            unreachable!()
        };
        let program = |image: WinPath, suspected| tripwarden_core::Program {
            process,
            parent: None,
            image: Some(image),
            command_line: Some("x".repeat(1_000)),
            facts: None,
            suspected,
        };
        one.programs = vec![
            program(one.files[0].path.clone(), false),
            program(culprit.clone(), true),
        ];
        accept(&mut core, one, 1);
    }
    let flood = core.archive.finding(FLOOD).unwrap().unwrap().finding;
    assert!(flood.programs.len() <= 10);
    assert_eq!(flood.programs[0].image, Some(culprit));
    assert_eq!(flood.level, Level::High);
    assert_eq!(flood.actions, Vec::<Action>::new());
}

#[test]
fn what_the_user_decided_is_written_also_when_memory_has_no_room() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let decided = [State::Resolved, State::Ignored, State::Dismissed];
    for id in 1..=4 {
        accept(&mut core, finding(id, Level::High), 1);
    }
    core.archive.fault.room = Some(0);
    for (id, state) in (1..).zip(decided) {
        accept(&mut core, grown(finding(id, Level::High)), 2);
        core.set_state(id, state, at(3), &mut Vec::new()).unwrap();
    }
    accept(&mut core, grown(finding(4, Level::Review)), 2);
    for id in 10..10 + count(MAX_UNSAVED) {
        accept(&mut core, finding(id, Level::High), 4);
    }
    for id in 1..=4 {
        assert!(!core.archive.is_unsaved(id), "{id}");
    }
    core.archive.fault.room = None;
    core.tick(at(100));
    assert!(core.close(at(101)));
    for (id, state) in (1..).zip(decided) {
        assert_eq!(state_in(dir.path(), id), Some(state), "{id}");
    }
    assert_eq!(ids_in(dir.path(), State::SetAside), [4]);
}
