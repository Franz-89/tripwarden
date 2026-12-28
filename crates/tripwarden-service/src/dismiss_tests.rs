//! Closing a finding without running its actions: who may, when it holds, and what is still news
//! afterwards.

use tripwarden_core::{Action, Change, EventKind, Finding, Level, RuleId, WinPath};
use tripwarden_core::{Signature, Subject};
use tripwarden_protocol::{Caller, ErrorCode, Outcome, Request, Response};
use tripwarden_store::State;

use crate::action_tests::{Pc, allow, finding, infect, run_some};
use crate::news_tests::{FILE, about_a_file, accept, all, detections, malware};
use crate::tests::{
    answer, at, autostart, exclusion, hidden_powershell, ids_in, news, notified, open, see,
    statuses, unsigned,
};
use crate::{Core, Output};

/// Asks to dismiss a finding as it is now.
fn dismiss(core: &mut Core, seconds: i64, id: u64) -> (Response, Vec<Output>) {
    let revision = finding(core, id).0;
    ask(core, seconds, id, revision)
}

fn ask(core: &mut Core, seconds: i64, id: u64, revision: u64) -> (Response, Vec<Output>) {
    let request = Request::Dismiss {
        finding: id,
        revision,
    };
    answer(core, at(seconds), &request, Caller::Administrator)
}

fn dismissed(core: &mut Core, seconds: i64, id: u64) {
    assert_eq!(dismiss(core, seconds, id).0, Response::Done, "{id}");
}

fn state_of(core: &Core, id: u64) -> State {
    core.findings.state(id).unwrap()
}

fn weakened(enabled: bool) -> EventKind {
    EventKind::DefenderState {
        enabled,
        replaced_by_other: Some(false),
        suspects: Vec::new(),
    }
}

/// Everything the service is told of when `kind` is seen, notifications held back included.
fn told_of(core: &mut Core, seconds: i64, kind: EventKind) -> Vec<(u64, Level)> {
    let mut outputs = see(core, at(seconds), kind);
    outputs.extend(core.tick(at(seconds + 100)));
    notified(&outputs)
}

#[test]
fn closing_runs_nothing_and_is_on_the_disk_when_answered() {
    for observe_only in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        if !observe_only {
            allow(&mut core);
        }
        let pc = infect(&mut core, at(1));
        core.tick(at(2));
        assert_eq!(finding(&core, 1).1.actions.len(), 4);
        assert_eq!(core.status().open_high, 1);

        let (response, outputs) = dismiss(&mut core, 3, 1);
        assert_eq!(response, Response::Done, "{observe_only}");
        let told = news(&outputs);
        assert_eq!(told[0].state, tripwarden_protocol::State::Dismissed);
        assert_eq!(told[0].revision, finding(&core, 1).0);
        assert_eq!(statuses(&outputs)[0].open_high, 0);
        assert_eq!(notified(&outputs), []);
        drop((core, pc));
        // Without a clean closing: the answer promised it was there.
        assert_eq!(ids_in(dir.path(), State::Dismissed), [1]);
    }
}

#[test]
fn only_what_the_user_saw_and_has_not_closed_can_be_closed() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    accept(&mut core, about_a_file(1, 1, Some(1)), 1);
    let revision = finding(&core, 1).0;
    for (id, revision, expected) in [
        (2, revision, ErrorCode::NotFound),
        (u64::MAX, revision, ErrorCode::NotFound),
        (1, revision - 1, ErrorCode::Changed),
        (1, u64::MAX, ErrorCode::Changed),
    ] {
        let (response, outputs) = ask(&mut core, 2, id, revision);
        assert_eq!(response, Response::Error(expected), "{id} {revision}");
        assert_eq!(news(&outputs).len(), 0);
    }
    for state in [
        State::Resolved,
        State::Ignored,
        State::Superseded,
        State::Dismissed,
    ] {
        core.set_state(1, state, at(3), &mut Vec::new()).unwrap();
        let (response, outputs) = dismiss(&mut core, 4, 1);
        let invalid = Response::Error(ErrorCode::InvalidRequest);
        assert_eq!(response, invalid, "{state:?}");
        assert_eq!(news(&outputs).len(), 0);
        assert_eq!(state_of(&core, 1), state);
    }
    core.set_state(1, State::SetAside, at(5), &mut Vec::new())
        .unwrap();
    dismissed(&mut core, 6, 1);
    assert_eq!(state_of(&core, 1), State::Dismissed);
}

#[test]
fn a_finding_that_cannot_be_written_stays_open() {
    for failing_sync in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        accept(&mut core, about_a_file(1, 1, Some(1)), 1);
        if failing_sync {
            core.archive.fault.sync = true;
        } else {
            core.archive.fault.room = Some(0);
        }
        let (response, outputs) = dismiss(&mut core, 2, 1);
        let expected = if failing_sync {
            ErrorCode::Internal
        } else {
            ErrorCode::StorageFull
        };
        assert_eq!(response, Response::Error(expected));
        assert_eq!(news(&outputs).len(), 0);
        assert_eq!(state_of(&core, 1), State::Open);
        assert_eq!(core.status().open_high, 1);

        core.archive.fault.sync = false;
        core.archive.fault.room = None;
        core.tick(at(60));
        assert!(core.close(at(61)));
        assert_eq!(ids_in(dir.path(), State::Open), [1], "sync {failing_sync}");
    }
}

#[test]
fn a_finding_that_is_not_saved_cannot_be_closed() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    core.archive.fault.room = Some(0);
    accept(&mut core, about_a_file(1, 1, Some(1)), 1);
    core.archive.fault.room = None;
    let (response, _) = dismiss(&mut core, 2, 1);
    assert_eq!(response, Response::Error(ErrorCode::StorageFull));
    assert_eq!(state_of(&core, 1), State::Open);
}

#[test]
fn a_notification_waiting_for_a_closed_finding_is_never_sent() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    for (id, name) in [(1, "One"), (2, "Two")] {
        let outputs = see(&mut core, at(1), autostart(Change::Added, name));
        assert_eq!(notified(&outputs).len(), usize::from(id == 1));
    }
    dismissed(&mut core, 2, 2);
    assert_eq!(notified(&core.tick(at(1_000))), []);
}

#[test]
fn what_was_left_there_is_not_told_again_in_later_runs() {
    let dir = tempfile::tempdir().unwrap();
    for run in 0..4 {
        let start = run * 1_000;
        let mut core = open(dir.path(), at(start));
        let mut outputs = all(&mut core, start + 1, malware(1));
        outputs.extend(all(
            &mut core,
            start + 1,
            [
                weakened(false),
                exclusion(Change::Present, r"C:\"),
                autostart(Change::Present, "Demo"),
                hidden_powershell(10),
            ],
        ));
        outputs.extend(detections(&mut core, -100, start + 2));
        core.inventory_read();
        outputs.extend(core.tick(at(start + 70)));
        outputs.extend(core.tick(at(start + 140)));
        if run == 0 {
            for id in core.findings.in_state(State::Open) {
                dismissed(&mut core, start + 150, id);
            }
        } else {
            assert_eq!(notified(&outputs), [], "run {run}");
            assert_eq!(core.findings.in_state(State::Open), [] as [u64; 0]);
        }
        assert!(core.close(at(start + 200)));
    }
}

/// The events of `infect`, as a later run reads them.
fn still_infected(core: &mut Core, seconds: i64) -> Vec<Output> {
    let mut outputs = Vec::new();
    for kind in unsigned(10, "a.exe", 1) {
        outputs.extend(see(core, at(seconds), kind));
    }
    for mut kind in [
        exclusion(Change::Present, r"C:\"),
        autostart(Change::Present, "Demo"),
    ] {
        if let EventKind::DefenderExclusion { suspects, .. }
        | EventKind::Autostart { suspects, .. } = &mut kind
        {
            suspects.push(crate::tests::process(10));
        }
        outputs.extend(see(core, at(seconds), kind));
    }
    outputs.extend(core.tick(at(seconds + 100)));
    outputs
}

#[test]
fn a_dismissed_finding_still_proposing_its_actions_stays_closed_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    infect(&mut core, at(1));
    core.inventory_read();
    core.tick(at(2));
    dismissed(&mut core, 3, 1);
    assert!(core.close(at(4)));
    for run in 1..3 {
        let start = run * 1_000;
        let mut core = open(dir.path(), at(start));
        let outputs = still_infected(&mut core, start + 1);
        assert_eq!(notified(&outputs), [], "run {run}");
        assert_eq!(core.findings.in_state(State::Open), [] as [u64; 0]);
        let latest = core.findings.in_state(State::Dismissed);
        let latest = *latest.last().unwrap();
        assert!(!finding(&core, latest).1.actions.is_empty());
        assert!(core.close(at(start + 200)));
    }
}

/// A finding with a clue about a file, which proposes to move it away.
fn with_action(id: u64, seconds: i64) -> Finding {
    let mut finding = about_a_file(id, seconds, Some(1));
    finding.actions = vec![Action::Quarantine {
        path: WinPath::new(FILE),
        sha256: finding.files[0].sha256.unwrap(),
    }];
    finding
}

#[test]
fn what_is_new_about_a_dismissed_finding_is_told() {
    let other_clue = |mut finding: Finding| {
        finding.clues[0].rule = RuleId::YaraMatch;
        finding
    };
    let other_action = |mut finding: Finding| {
        finding.actions.push(Action::EnableDefender);
        finding
    };
    let higher = |mut finding: Finding| {
        finding.level = Level::High;
        finding
    };
    let lower = |mut finding: Finding| {
        finding.level = Level::Review;
        finding
    };
    type Make<'a> = &'a dyn Fn(u64) -> Finding;
    let cases: [(&str, Make, Make, bool); 7] = [
        (
            "same",
            &|id| with_action(id, 1),
            &|id| with_action(id, 101),
            false,
        ),
        (
            "other content",
            &|id| with_action(id, 1),
            &|id| about_a_file(id, 101, Some(2)),
            true,
        ),
        (
            "content unknown",
            &|id| with_action(id, 1),
            &|id| about_a_file(id, 101, None),
            true,
        ),
        (
            "other clue",
            &|id| with_action(id, 1),
            &|id| other_clue(with_action(id, 101)),
            true,
        ),
        (
            "other action",
            &|id| with_action(id, 1),
            &|id| other_action(with_action(id, 101)),
            true,
        ),
        (
            "higher level",
            &|id| lower(with_action(id, 1)),
            &|id| higher(with_action(id, 101)),
            true,
        ),
        (
            "no action left",
            &|id| with_action(id, 1),
            &|id| about_a_file(id, 101, Some(1)),
            false,
        ),
    ];
    for (name, before, after, news) in cases {
        for restarted in [false, true] {
            // In the same run a new version may keep the number or take a new one.
            for same_id in [false, true] {
                if restarted && same_id {
                    continue;
                }
                let dir = tempfile::tempdir().unwrap();
                let mut core = open(dir.path(), at(0));
                accept(&mut core, before(1), 1);
                dismissed(&mut core, 2, 1);
                if restarted {
                    assert!(core.close(at(3)));
                    core = open(dir.path(), at(50));
                }
                let id = if same_id { 1 } else { 2 };
                let seen = accept(&mut core, after(id), 101);
                let state = if news { State::Open } else { State::Dismissed };
                let case = format!("{name}, restarted {restarted}, same id {same_id}");
                assert_eq!(seen, (state, news), "{case}");
            }
        }
    }
}

#[test]
fn what_was_proposed_when_dismissed_is_known_when_it_comes_back_one_piece_at_a_time() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    accept(&mut core, with_action(1, 1), 1);
    dismissed(&mut core, 2, 1);
    assert!(core.close(at(3)));
    let mut core = open(dir.path(), at(50));
    // First without the action, then with it, then without it again, and with it.
    for (seconds, proposes) in [(101, false), (102, true), (103, false), (104, true)] {
        let next = if proposes {
            with_action(2, seconds)
        } else {
            about_a_file(2, seconds, Some(1))
        };
        let seen = accept(&mut core, next, seconds);
        assert_eq!(seen, (State::Dismissed, false), "{seconds}");
    }
}

#[test]
fn a_new_detection_of_a_dismissed_threat_is_told() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    detections(&mut core, 0, 3);
    dismissed(&mut core, 4, 1);
    assert!(core.close(at(5)));
    let mut core = open(dir.path(), at(100));
    assert_eq!(notified(&detections(&mut core, 0, 100)), []);
    assert_eq!(notified(&detections(&mut core, 90, 100)).len(), 1);
}

#[test]
fn an_entry_added_again_after_being_dismissed_is_told() {
    for restarted in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        see(&mut core, at(1), autostart(Change::Added, "Demo"));
        core.inventory_read();
        dismissed(&mut core, 2, 1);
        see(&mut core, at(3), autostart(Change::Removed, "Demo"));
        if restarted {
            assert!(core.close(at(4)));
            core = open(dir.path(), at(50));
        }
        let told = told_of(&mut core, 101, autostart(Change::Added, "Demo"));
        assert_eq!(told.len(), 1, "restarted {restarted}");
        assert_eq!(core.status().open_high, 1);
    }
}

#[test]
fn defender_turned_off_again_is_told_and_still_off_is_not() {
    // Turned on and off: in one run, or with the service restarted at either moment.
    for restarts in [[false, false], [true, false], [false, true], [true, true]] {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        core.inventory_read();
        see(&mut core, at(1), weakened(false));
        dismissed(&mut core, 2, 1);
        assert_eq!(told_of(&mut core, 3, weakened(false)), []);
        for (moment, restart) in [(200, restarts[0]), (400, restarts[1])] {
            if restart {
                assert!(core.close(at(moment)));
                core = open(dir.path(), at(moment + 1));
            }
            let enabled = moment == 200;
            let told = told_of(&mut core, moment + 2, weakened(enabled));
            assert_eq!(told.len(), usize::from(!enabled), "{restarts:?} {enabled}");
        }
        assert_eq!(core.status().open_high, 1, "{restarts:?}");
    }
}

#[test]
fn defender_turned_off_again_is_told_after_a_restart_also_when_the_first_time_is_open() {
    // On and off again, with the service restarted before, between or after the two.
    for restart in 0..=3 {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        core.inventory_read();
        let mut told = told_of(&mut core, 1, weakened(false));
        assert_eq!(told.len(), 1);
        told.clear();
        let moments = [(1_000, true), (2_000, false), (3_000, false)];
        for (step, (seconds, enabled)) in moments.into_iter().enumerate() {
            if step + 1 == restart {
                assert!(core.close(at(seconds - 100)));
                core = open(dir.path(), at(seconds - 50));
            }
            told.extend(told_of(&mut core, seconds, weakened(enabled)));
        }
        assert_eq!(told.len(), 1, "restart {restart}: {told:?}");
    }
}

#[test]
fn a_new_action_is_told_also_when_an_open_finding_shares_a_clue() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    accept(&mut core, about_a_file(1, 1, Some(1)), 1);
    dismissed(&mut core, 2, 1);
    // Another one about the same file, and about something else.
    let mut other = about_a_file(2, 1, Some(1));
    other.clues[0].at = at(3);
    let mut clue = other.clues[0].clone();
    clue.rule = RuleId::YaraMatch;
    other.clues.push(clue);
    accept(&mut core, other, 3);
    core.tick(at(70));
    assert!(core.close(at(71)));
    let mut core = open(dir.path(), at(200));
    assert_eq!(state_of(&core, 2), State::Open);
    let seen = accept(&mut core, with_action(3, 1), 201);
    assert_eq!(seen, (State::Open, true));
}

#[test]
fn findings_closed_one_by_one_stay_closed_when_they_come_back_as_one() {
    let one = |id| about_a_file(id, 1, Some(1));
    let two = |id| {
        let mut finding = with_action(id, 1);
        finding.clues[0].rule = RuleId::YaraMatch;
        finding
    };
    let both = |id| {
        let mut finding = two(id);
        finding.clues.extend(one(id).clues);
        finding
    };
    for (first, second) in [
        (State::Dismissed, State::Dismissed),
        (State::Resolved, State::Dismissed),
        (State::Ignored, State::Dismissed),
    ] {
        // Found again one clue after the other, or both at the same time.
        for together in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut core = open(dir.path(), at(0));
            accept(&mut core, one(1), 1);
            accept(&mut core, two(2), 1);
            for (id, state) in [(1, first), (2, second)] {
                core.set_state(id, state, at(2), &mut Vec::new()).unwrap();
            }
            assert!(core.close(at(3)));
            let mut core = open(dir.path(), at(100));
            let case = format!("{first:?} {second:?} {together}");
            if !together {
                let seen = accept(&mut core, one(3), 101);
                assert_eq!(seen, (first, false), "{case}");
            }
            let (state, told) = accept(&mut core, both(3), 102);
            assert!(!matches!(state, State::Open), "{case}: {state:?}");
            assert!(!told, "{case}");
            // Something that neither knew is news.
            let mut more = both(3);
            more.clues.extend(about_a_file(3, 103, Some(2)).clues);
            more.clues[2].rule = RuleId::SystemNameImitation;
            assert_eq!(accept(&mut core, more, 200), (State::Open, true), "{case}");
        }
    }
}

#[test]
fn one_of_two_still_open_keeps_open_what_they_become() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    accept(&mut core, about_a_file(1, 1, Some(1)), 1);
    let mut other = about_a_file(2, 1, Some(1));
    other.clues[0].rule = RuleId::YaraMatch;
    accept(&mut core, other.clone(), 1);
    dismissed(&mut core, 2, 1);
    core.tick(at(70));
    assert!(core.close(at(71)));
    let mut core = open(dir.path(), at(100));
    let mut both = about_a_file(3, 1, Some(1));
    assert_eq!(accept(&mut core, both.clone(), 101).0, State::Dismissed);
    both.clues.extend(other.clues);
    assert_eq!(accept(&mut core, both, 102).0, State::Open);
}

#[test]
fn a_dismissal_refused_because_of_the_disk_is_not_found_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    accept(&mut core, about_a_file(1, 1, Some(1)), 1);
    core.archive.flush();
    core.archive.fault.sync = true;
    let (response, _) = dismiss(&mut core, 2, 1);
    assert_eq!(response, Response::Error(ErrorCode::Internal));
    drop(core);
    assert_eq!(ids_in(dir.path(), State::Open), [1]);
}

#[test]
fn what_the_disk_kept_of_a_refused_dismissal_does_not_outlive_the_next_opening() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    accept(&mut core, about_a_file(1, 1, Some(1)), 1);
    assert!(core.archive.flush());
    // The line could be neither confirmed nor taken back.
    let (mut other, _) = tripwarden_store::Store::open(dir.path(), at(2)).unwrap();
    other.set_state(1, State::Dismissed, at(2)).unwrap();
    drop(other);
    core.archive.fault.sync = true;
    let (response, _) = dismiss(&mut core, 2, 1);
    assert_eq!(response, Response::Error(ErrorCode::Internal));
    core.archive.fault.sync = false;
    core.tick(at(60));
    assert_eq!(state_of(&core, 1), State::Open);
    assert!(core.archive.flush());
    drop(core);
    assert_eq!(ids_in(dir.path(), State::Open), [1]);
}

#[test]
fn a_file_quarantined_before_dismissing_is_news_when_it_is_back() {
    // Not named like a part of Windows, which no action may touch.
    const DEMO: &str = r"C:\Users\user\Downloads\demo.exe";
    let demo = |id, seconds| {
        let mut finding = with_action(id, seconds);
        finding.clues[0].subject = Subject::File(WinPath::new(DEMO));
        finding.files[0].path = WinPath::new(DEMO);
        finding.files[0].signature = Some(Signature::Unsigned);
        finding.actions = vec![
            Action::Quarantine {
                path: WinPath::new(DEMO),
                sha256: finding.files[0].sha256.unwrap(),
            },
            Action::EnableDefender,
        ];
        finding
    };
    for restarted in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        allow(&mut core);
        accept(&mut core, demo(1, 1), 1);
        let mut pc = Pc::holding(DEMO, demo(1, 1).files[0].sha256.unwrap());
        let (response, _) = run_some(&mut core, &mut pc, at(3), 1, vec![0]);
        let Response::Ran(run) = response else {
            panic!("{response:?}");
        };
        assert_eq!(run.steps[0].outcome, Some(Outcome::Done));
        dismissed(&mut core, 4, 1);
        if restarted {
            assert!(core.close(at(5)));
            core = open(dir.path(), at(50));
        }
        let seen = accept(&mut core, demo(2, 101), 101);
        assert_eq!(seen, (State::Open, true), "restarted {restarted}");
    }
}

/// Findings about one file of the user, by two rules: whatever one of them says, the other does
/// not know it.
fn by_rule(id: u64, rule: RuleId, seconds: i64) -> Finding {
    const DEMO: &str = r"C:\Users\user\Downloads\demo.exe";
    let mut finding = with_action(id, seconds);
    finding.clues[0].rule = rule;
    finding.clues[0].subject = Subject::File(WinPath::new(DEMO));
    finding.files[0].path = WinPath::new(DEMO);
    finding.files[0].signature = Some(Signature::Unsigned);
    finding.actions = vec![Action::Quarantine {
        path: WinPath::new(DEMO),
        sha256: finding.files[0].sha256.unwrap(),
    }];
    finding
}

/// Moves the file of a finding to quarantine.
fn quarantine(core: &mut Core, seconds: i64, id: u64) {
    let file = finding(core, id).1.files[0].clone();
    let mut pc = Pc::holding(&file.on_disk().text, file.sha256.unwrap());
    let (response, _) = run_some(core, &mut pc, at(seconds), id, vec![0]);
    let Response::Ran(run) = response else {
        panic!("{response:?}");
    };
    assert_eq!(run.steps[0].outcome, Some(Outcome::Done));
}

#[test]
fn a_file_quarantined_by_another_finding_is_news_when_it_is_back() {
    use RuleId::{KnownMalware, YaraMatch};
    for restarted in [false, true] {
        for updated in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut core = open(dir.path(), at(0));
            allow(&mut core);
            accept(&mut core, by_rule(1, KnownMalware, 1), 1);
            dismissed(&mut core, 2, 1);
            accept(&mut core, by_rule(2, YaraMatch, 3), 3);
            quarantine(&mut core, 4, 2);
            if updated {
                // The same old clue, with less to do about it.
                let mut update = by_rule(1, KnownMalware, 1);
                update.actions.clear();
                let seen = accept(&mut core, update, 5);
                assert_eq!(seen, (State::Dismissed, false));
            }
            core.tick(at(70));
            if restarted {
                assert!(core.close(at(71)));
                core = open(dir.path(), at(80));
            }
            let seen = accept(&mut core, by_rule(3, KnownMalware, 150), 150);
            let case = format!("restarted {restarted}, updated {updated}");
            assert_eq!(seen, (State::Open, true), "{case}");
            // Left there once more, it is known once more.
            dismissed(&mut core, 151, 3);
            assert!(core.close(at(152)));
            let mut core = open(dir.path(), at(300));
            let seen = accept(&mut core, by_rule(4, KnownMalware, 301), 301);
            assert_eq!(seen, (State::Dismissed, false), "{case}");
        }
    }
}

#[test]
fn a_quarantine_interrupted_after_a_dismissal_may_have_moved_the_file() {
    use tripwarden_store::{ActionEntry, Outcome::Done, StepEvent};
    // Interrupted, failed, or undone: only what may have been moved is no longer known.
    let undo = Some(vec![1]);
    let failed = tripwarden_store::Outcome::Failed(tripwarden_store::Failure::Changed);
    let cases = [
        (vec![], true),
        (vec![StepEvent::Finished(failed)], false),
        (vec![StepEvent::Finished(Done)], true),
        (
            vec![StepEvent::Finished(Done), StepEvent::UndoStarted],
            true,
        ),
        (
            vec![
                StepEvent::Finished(Done),
                StepEvent::UndoStarted,
                StepEvent::UndoFinished(Ok(())),
            ],
            false,
        ),
    ];
    for (events, moved) in cases {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        accept(&mut core, by_rule(1, RuleId::KnownMalware, 1), 1);
        dismissed(&mut core, 2, 1);
        let other = by_rule(2, RuleId::YaraMatch, 3);
        accept(&mut core, other.clone(), 3);
        let run = core.archive.start_run().unwrap();
        let first = StepEvent::Started { undo: undo.clone() };
        let case = format!("{events:?}");
        for event in std::iter::once(first).chain(events) {
            let entry = ActionEntry {
                run,
                step: 0,
                finding: 2,
                action: other.actions[0].clone(),
                at: at(4),
                event,
            };
            core.archive.record_action(entry).unwrap();
        }
        core.tick(at(70));
        assert!(core.close(at(71)));
        let mut core = open(dir.path(), at(200));
        let seen = accept(&mut core, by_rule(3, RuleId::KnownMalware, 201), 201);
        let expected = if moved {
            (State::Open, true)
        } else {
            (State::Dismissed, false)
        };
        assert_eq!(seen, expected, "{case}");
    }
}

#[test]
fn a_file_that_came_back_before_the_dismissal_stays_known() {
    for restarted in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        allow(&mut core);
        accept(&mut core, by_rule(1, RuleId::YaraMatch, 1), 1);
        quarantine(&mut core, 2, 1);
        // Back, found by the other rule, and left there by the user.
        accept(&mut core, by_rule(2, RuleId::KnownMalware, 10), 10);
        dismissed(&mut core, 11, 2);
        if restarted {
            assert!(core.close(at(12)));
            core = open(dir.path(), at(200));
        }
        let seen = accept(&mut core, by_rule(3, RuleId::KnownMalware, 201), 201);
        assert_eq!(seen, (State::Dismissed, false), "restarted {restarted}");
    }
}

#[test]
fn a_later_resolution_counts_more_than_an_earlier_dismissal() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    accept(&mut core, with_action(1, 1), 1);
    dismissed(&mut core, 2, 1);
    accept(&mut core, about_a_file(2, 3, Some(2)), 3);
    core.set_state(2, State::Resolved, at(4), &mut Vec::new())
        .unwrap();
    assert!(core.close(at(5)));
    let mut core = open(dir.path(), at(100));
    // The content dismissed once was replaced, and what replaced it was removed: finding a file
    // there now is news.
    let seen = accept(&mut core, about_a_file(3, 101, Some(1)), 101);
    assert_eq!(seen, (State::Open, true));
}

#[test]
fn a_file_quarantined_behind_a_link_is_news_when_it_is_back() {
    use RuleId::{KnownMalware, YaraMatch};
    const REAL: &str = r"D:\Store\demo.exe";
    let behind = |id, rule, seconds| {
        let mut finding = by_rule(id, rule, seconds);
        let sha256 = finding.files[0].sha256.unwrap();
        finding.files[0].real_path = Some(Box::new(WinPath::new(REAL)));
        finding.actions = vec![Action::Quarantine {
            path: WinPath::new(REAL),
            sha256,
        }];
        finding
    };
    for restarted in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        allow(&mut core);
        accept(&mut core, behind(1, KnownMalware, 1), 1);
        dismissed(&mut core, 2, 1);
        accept(&mut core, behind(2, YaraMatch, 3), 3);
        quarantine(&mut core, 4, 2);
        core.tick(at(70));
        if restarted {
            assert!(core.close(at(71)));
            core = open(dir.path(), at(80));
        }
        let seen = accept(&mut core, behind(3, KnownMalware, 150), 150);
        assert_eq!(seen, (State::Open, true), "restarted {restarted}");
    }
}

#[test]
fn a_finding_that_was_closed_is_not_said_to_be_replaced() {
    for (state, stays) in [
        (State::Open, false),
        (State::SetAside, false),
        (State::Resolved, true),
        (State::Ignored, true),
        (State::Dismissed, true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        accept(&mut core, about_a_file(1, 1, Some(1)), 1);
        core.set_state(1, state, at(2), &mut Vec::new()).unwrap();
        let mut second = about_a_file(2, 3, Some(2));
        second.supersedes = vec![1];
        let mut outputs = Vec::new();
        core.accept(second.clone(), at(3), &mut outputs);
        let expected = if stays { state } else { State::Superseded };
        assert_eq!(state_of(&core, 1), expected);
        // Nobody is told that it changed when it did not.
        let told = news(&outputs)
            .iter()
            .filter(|summary| summary.id == 1)
            .count();
        assert_eq!(told, usize::from(!stays), "{state:?}");
        // The new one is news of its own, and says which it follows.
        assert_eq!(state_of(&core, 2), State::Open);
        assert_eq!(finding(&core, 2).1.supersedes, [1]);
        // Said again later, and read from the disk.
        second.level = Level::Review;
        core.accept(second, at(4), &mut Vec::new());
        assert_eq!(state_of(&core, 1), expected, "{state:?}");
        drop(core);
        assert!(ids_in(dir.path(), expected).contains(&1), "{state:?}");
    }
}
