//! A store with no room left, and findings that cannot be saved.

use tripwarden_core::{
    Action, AutostartEntry, AutostartKind, Change, Clue, EventKind, FileFacts, Finding, Level,
    ProcessKey, RuleId, Sha256, Signature, Subject, Weight, WinPath,
};
use tripwarden_protocol::{Part, Request, Response};
use tripwarden_store::{MAX_FINDINGS, State};

use crate::archive::MAX_UNSAVED;
use crate::findings::MAX_OPEN_REVIEW;
use crate::tests::{at, ids_in, news, notified, open, see, stored, unsigned};
use crate::{Core, Output};

/// A finding about a process of its own, with an action.
pub(crate) fn finding(id: u64, level: Level) -> Finding {
    let process = ProcessKey {
        pid: u32::try_from(id).unwrap(),
        started: at(0),
    };
    let path = WinPath::new(format!(r"C:\Users\user\AppData\Local\Temp\{id}.exe"));
    let sha256 = Sha256([1; 32]);
    let actions = match level {
        Level::Info => Vec::new(),
        Level::Review | Level::High => vec![Action::Quarantine {
            path: path.clone(),
            sha256,
        }],
    };
    Finding {
        id,
        level,
        clues: vec![Clue {
            rule: RuleId::UnsignedUnusualFolder,
            weight: Weight::Weak,
            at: at(0),
            subject: Subject::Process(process),
            detail: None,
            change: None,
        }],
        programs: Vec::new(),
        files: vec![FileFacts {
            path,
            sha256: Some(sha256),
            signature: Some(Signature::Unsigned),
            from_internet: None,
            hidden: None,
            unexamined: None,
        }],
        actions,
        supersedes: Vec::new(),
    }
}

/// The same finding with one more clue.
pub(crate) fn grown(mut finding: Finding) -> Finding {
    let mut clue = finding.clues[0].clone();
    clue.rule = RuleId::SuspiciousPowershell;
    finding.clues.push(clue);
    finding
}

pub(crate) fn accept(core: &mut Core, finding: Finding, seconds: i64) -> Vec<Output> {
    let mut out = Vec::new();
    core.accept(finding, at(seconds), &mut out);
    out
}

pub(crate) fn count(findings: usize) -> u64 {
    u64::try_from(findings).unwrap()
}

/// The state of a finding as a program that asks for it sees it.
fn shown(core: &mut Core, id: u64) -> tripwarden_protocol::State {
    let system = &mut crate::action_tests::Pc::default();
    let caller = tripwarden_protocol::Caller::User;
    match core
        .handle(&Request::Finding { id }, caller, system, at(0))
        .0
    {
        Response::Finding(view) => view.state,
        other => panic!("{other:?}"),
    }
}

#[test]
fn there_is_always_a_place_for_high_risk() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let reviews = count(MAX_FINDINGS) + 300;
    for id in 1..=reviews {
        accept(&mut core, finding(id, Level::Review), 1);
    }
    // More than the places that the others leave.
    let highs = 700;
    for id in reviews + 1..=reviews + highs {
        accept(&mut core, finding(id, Level::High), 2);
        assert!(!core.archive.is_unsaved(id), "{id}");
    }
    // The last one says that it was a flood.
    assert_eq!(core.status().open_high, u32::try_from(highs + 1).unwrap());
    assert_eq!(core.status().failed_parts, []);
    let still_open = u64::from(core.status().open_review);
    // Nobody vanished without being counted.
    assert_eq!(core.archive.set_aside(), reviews - still_open);
    assert!(core.close(at(3)));

    // The latest are those that stay, and the number is not forgotten.
    let open_ids = ids_in(dir.path(), State::Open);
    let mut expected = vec![crate::flood::FLOOD];
    expected.extend(reviews - still_open + 1..=reviews + highs);
    assert_eq!(open_ids, expected);
    assert_eq!(stored(dir.path()).len(), MAX_FINDINGS + 1);
    let mut core = open(dir.path(), at(10));
    let caller = tripwarden_protocol::Caller::User;
    let system = &mut crate::action_tests::Pc::default();
    let (response, _) = core.handle(&Request::SetAside, caller, system, at(10));
    assert_eq!(response, Response::SetAside(reviews - still_open));
}

#[test]
fn a_finding_set_aside_is_told_and_opened_again_by_something_new() {
    for restarted in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        let mut out = Vec::new();
        let mut last = 0;
        while core.archive.set_aside() == 0 {
            last += 1;
            assert!(last <= count(MAX_FINDINGS), "nothing is set aside");
            out = accept(&mut core, finding(last, Level::Review), 1);
        }
        // The oldest one, and whoever follows the news knows why it is closed.
        let set_aside = tripwarden_protocol::State::SetAside;
        let told: Vec<_> = news(&out).iter().map(|n| (n.id, n.state)).collect();
        assert!(told.contains(&(1, set_aside)), "{told:?}");
        assert_eq!(shown(&mut core, 1), set_aside);
        // Less about it is not something new.
        let mut ended = finding(1, Level::Review);
        ended.actions.clear();
        accept(&mut core, ended.clone(), 2);
        assert_eq!(core.findings.state(1), Some(State::SetAside));

        let mut id = 1;
        if restarted {
            assert!(core.close(at(3)));
            core = open(dir.path(), at(100));
            id = last + 1;
            // Found again as it was: not closed by the user, who was told already.
            let same = Finding { id, ..ended };
            let out = accept(&mut core, same, 101);
            assert_eq!(core.findings.state(id), Some(State::Open));
            assert_eq!(core.findings.state(1), Some(State::Superseded));
            assert_eq!(notified(&out), []);
            continue;
        }
        let out = accept(&mut core, grown(finding(id, Level::High)), 101);
        assert_eq!(core.findings.state(id), Some(State::Open));
        assert_eq!(notified(&out), [(id, Level::High)]);
    }
}

#[test]
fn information_never_saved_does_not_keep_the_place_of_others() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    // With the disk full, more findings than memory holds: the first is dropped.
    core.archive.fault.room = Some(0);
    accept(&mut core, finding(1, Level::Info), 1);
    let last = 1 + count(MAX_UNSAVED);
    for id in 2..=last {
        accept(&mut core, finding(id, Level::High), 1);
    }
    core.archive.fault.room = None;
    core.tick(at(20));
    assert_eq!(core.status().failed_parts, []);
    // This one is saved, and its place is needed in the end.
    accept(&mut core, finding(last + 1, Level::Info), 21);
    for id in last + 2..=last + 1 + count(MAX_FINDINGS - MAX_UNSAVED) {
        accept(&mut core, finding(id, Level::High), 21);
        assert!(!core.archive.is_unsaved(id), "{id}");
    }
}

#[test]
fn an_old_version_of_a_finding_does_not_pass_for_the_last_one() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    accept(&mut core, finding(1, Level::Review), 1);
    core.set_state(1, State::Resolved, at(2), &mut Vec::new())
        .unwrap();
    // Something new opens it again, and is lost: more findings than memory holds.
    core.archive.fault.room = Some(0);
    accept(&mut core, grown(finding(1, Level::Review)), 3);
    assert_eq!(core.findings.state(1), Some(State::Open));
    let last = 1 + count(MAX_UNSAVED);
    let mut out = Vec::new();
    for id in 2..=last {
        out = accept(&mut core, finding(id, Level::High), 3);
    }
    let set_aside = tripwarden_protocol::State::SetAside;
    let told = news(&out).iter().any(|n| (n.id, n.state) == (1, set_aside));
    assert!(told, "{out:?}");
    assert_eq!(shown(&mut core, 1), set_aside);
    assert_eq!(core.archive.set_aside(), 1);
    assert_eq!(core.status().failed_parts, [Part::Store]);

    core.archive.fault.room = None;
    core.tick(at(20));
    assert_eq!(core.status().failed_parts, []);
    assert_eq!(shown(&mut core, 1), set_aside);
    // It is not lost for good: the next time it changes it is news.
    accept(&mut core, grown(finding(1, Level::Review)), 200);
    assert_eq!(core.findings.state(1), Some(State::Open));
    assert!(core.close(at(201)));
    assert!(ids_in(dir.path(), State::Resolved).is_empty());
    assert_eq!(open(dir.path(), at(300)).archive.set_aside(), 1);
}

#[test]
fn an_old_version_is_set_aside_also_when_the_service_ends() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    accept(&mut core, finding(1, Level::Review), 1);
    core.set_state(1, State::Resolved, at(2), &mut Vec::new())
        .unwrap();
    core.archive.fault.room = Some(0);
    accept(&mut core, grown(finding(1, Level::Review)), 3);
    for id in 2..=1 + count(MAX_UNSAVED) {
        accept(&mut core, finding(id, Level::High), 3);
    }
    core.archive.fault.room = None;
    assert!(core.close(at(20)));
    assert_eq!(ids_in(dir.path(), State::SetAside), [1]);
    // Besides the one that says that others were lost.
    assert_eq!(ids_in(dir.path(), State::Open).len(), MAX_UNSAVED + 1);
}

#[test]
fn the_user_can_still_decide_about_a_finding_set_aside() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    core.settings.observe_only = false;
    let mut nothing_to_do = finding(1, Level::Review);
    nothing_to_do.actions.clear();
    accept(&mut core, nothing_to_do, 1);
    core.set_state(1, State::SetAside, at(2), &mut Vec::new())
        .unwrap();
    let request = Request::RunActions {
        finding: 1,
        revision: core.archive.finding(1).unwrap().unwrap().entry.revision,
        actions: Vec::new(),
    };
    let caller = tripwarden_protocol::Caller::Administrator;
    let system = &mut crate::action_tests::Pc::default();
    let (response, _) = core.handle(&request, caller, system, at(3));
    assert_eq!(response, Response::Done);
    assert_eq!(core.findings.state(1), Some(State::Resolved));
}

#[test]
fn a_finding_with_very_long_text_is_saved_and_can_be_read() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let path = WinPath::new(r"C:\Users\user\AppData\Local\Temp\a.exe");
    let [_, facts] = unsigned(1, "a.exe", 1);
    see(&mut core, at(1), facts);
    for number in 0..40 {
        // Written in JSON, each of these characters is six times as long.
        let command = format!("{} {}", path.text, "\u{1}".repeat(32_000));
        let entry = AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKU\S-1-5-21-1\Run".into(),
            name: format!("Demo{number}"),
            command,
            target: Some(path.clone()),
        };
        let kind = EventKind::Autostart {
            change: Change::Added,
            entry,
            suspects: Vec::new(),
        };
        see(&mut core, at(1), kind);
        assert!(!core.archive.is_unsaved(1), "{number}");
    }
    assert_eq!(shown(&mut core, 1), tripwarden_protocol::State::Open);
    let request = Request::Finding { id: 1 };
    let caller = tripwarden_protocol::Caller::User;
    let system = &mut crate::action_tests::Pc::default();
    let (response, _) = core.handle(&request, caller, system, at(2));
    let message = tripwarden_protocol::ServerMessage::Reply { id: 1, response };
    let limit = tripwarden_protocol::MAX_RESPONSE_BYTES;
    tripwarden_protocol::write_frame(&mut Vec::new(), &message, limit).unwrap();
    assert!(core.close(at(3)));
}

#[test]
fn only_what_is_in_the_store_gives_up_its_place() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    core.archive.fault.room = Some(0);
    accept(&mut core, finding(1, Level::Info), 1);
    accept(&mut core, finding(2, Level::Review), 1);
    core.archive.fault.room = None;
    accept(&mut core, finding(3, Level::Info), 2);
    accept(&mut core, finding(4, Level::Review), 2);
    let full = count(MAX_FINDINGS) + 2;
    for id in 5..=full {
        accept(&mut core, finding(id, Level::High), 2);
    }
    // One that the user has closed already takes the place of nobody that is open.
    accept(&mut core, finding(full + 1, Level::High), 3);
    let closed = finding(full + 2, Level::High);
    core.save(&closed, State::Resolved, false, at(3), &mut Vec::new());
    assert!(core.archive.is_unsaved(full + 2));
    assert_eq!(core.findings.state(4), Some(State::Open));
    accept(&mut core, finding(full + 3, Level::High), 3);
    let states = [1, 2, 3, 4].map(|id| core.findings.state(id).unwrap());
    let expected = [State::Open, State::Open, State::Resolved, State::SetAside];
    assert_eq!(states, expected);
    assert_eq!(core.archive.set_aside(), 1);
}

#[test]
fn memory_gives_up_closed_findings_before_open_ones() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    core.archive.fault.room = Some(0);
    let last = count(MAX_UNSAVED);
    for id in 1..=last {
        accept(&mut core, finding(id, Level::Review), 1);
    }
    accept(&mut core, grown(finding(last, Level::High)), 1);
    core.set_state(last, State::Resolved, at(2), &mut Vec::new())
        .unwrap();
    accept(&mut core, finding(last + 1, Level::Review), 3);
    assert!(!core.archive.is_unsaved(last));
    assert!(core.archive.is_unsaved(1));
    assert_eq!(core.archive.set_aside(), 0);
}

#[test]
fn a_count_that_could_not_be_written_is_written_later() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let full = count(MAX_OPEN_REVIEW);
    for id in 1..=full {
        accept(&mut core, finding(id, Level::Review), 1);
    }
    // Room to save the new one and to close the first, and not to count it.
    core.archive.fault.room = Some(3);
    accept(&mut core, finding(full + 1, Level::Review), 2);
    core.archive.fault.room = None;
    assert_eq!(core.findings.state(1), Some(State::SetAside));
    assert_eq!(core.archive.set_aside(), 1);
    // A write that succeeds does not make the other one forgotten.
    accept(&mut core, grown(finding(full, Level::High)), 3);
    core.tick(at(20));
    drop(core);
    assert_eq!(open(dir.path(), at(30)).archive.set_aside(), 1);
}
