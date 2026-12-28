//! What is news and what the user knows already, after a closing and after a restart.

use std::path::Path;

use tripwarden_core::{
    AnalysisOutcome, Change, Clue, Event, EventKind, FileAnalysis, FileFacts, Finding,
    KnownMalware, Level, MalwareSource, RuleId, Sha256, Signature, Subject, Timestamp, Weight,
    WinPath,
};
use tripwarden_store::State;

use crate::tests::{
    DAY, SECOND, at, autostart, exclusion, hidden_powershell, ids_in, notified, open, see,
};
use crate::{Core, Output};

pub(crate) const FILE: &str = r"C:\Users\user\Downloads\svchost.exe";

/// What the collector says of a file that nobody runs, then the result of its analysis.
pub(crate) fn malware(content: u8) -> [EventKind; 2] {
    let path = WinPath::new(FILE);
    let sha256 = Some(Sha256([content; 32]));
    [
        EventKind::FileFacts {
            facts: FileFacts {
                real_path: None,
                path: path.clone(),
                sha256,
                signature: Some(Signature::Unsigned),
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
    ]
}

/// Three detections of a threat, one second apart.
pub(crate) fn detections(core: &mut Core, first: i64, now: i64) -> Vec<Output> {
    let mut out = Vec::new();
    for seconds in first..first + 3 {
        let kind = EventKind::DefenderDetection {
            threat: "Demo".into(),
            target: None,
        };
        out.extend(core.observe(
            &Event {
                at: at(seconds),
                kind,
            },
            at(now),
        ));
    }
    out
}

pub(crate) fn all(
    core: &mut Core,
    seconds: i64,
    kinds: impl IntoIterator<Item = EventKind>,
) -> Vec<Output> {
    let seen = kinds
        .into_iter()
        .flat_map(|kind| see(core, at(seconds), kind));
    seen.collect()
}

fn resolve(core: &mut Core, id: u64, seconds: i64) {
    core.set_state(id, State::Resolved, at(seconds), &mut Vec::new())
        .unwrap();
}

/// A finding with one clue about a file, which proposes nothing.
pub(crate) fn about_a_file(id: u64, seconds: i64, content: Option<u8>) -> Finding {
    let path = WinPath::new(FILE);
    Finding {
        id,
        level: Level::High,
        clues: vec![Clue {
            rule: RuleId::KnownMalware,
            weight: Weight::Strong,
            at: at(seconds),
            subject: Subject::File(path.clone()),
            detail: None,
            change: None,
        }],
        programs: Vec::new(),
        files: vec![FileFacts {
            real_path: None,
            path,
            sha256: content.map(|content| Sha256([content; 32])),
            signature: None,
            from_internet: None,
            hidden: None,
            unexamined: None,
        }],
        actions: Vec::new(),
        proxy_programs: Vec::new(),
        supersedes: Vec::new(),
    }
}

/// Gives a finding to the core; returns its state and whether the user is told.
pub(crate) fn accept(core: &mut Core, finding: Finding, seconds: i64) -> (State, bool) {
    let id = finding.id;
    let mut out = Vec::new();
    core.accept(finding, at(seconds), &mut out);
    (core.findings.state(id).unwrap(), !notified(&out).is_empty())
}

/// Leaves findings about one file in a store, each in a state.
fn leave(dir: &Path, findings: &[(Finding, State)]) {
    let mut core = open(dir, at(0));
    for (finding, state) in findings {
        core.accept(finding.clone(), at(1), &mut Vec::new());
        core.set_state(finding.id, *state, at(2), &mut Vec::new())
            .unwrap();
    }
    assert!(core.close(at(3)));
}

#[test]
fn a_new_file_where_one_was_resolved_is_open_and_told_after_a_restart() {
    // Other content, the same content put back, and one that cannot be read.
    for content in [Some(2), Some(1), None] {
        let dir = tempfile::tempdir().unwrap();
        leave(
            dir.path(),
            &[(about_a_file(1, 1, Some(1)), State::Resolved)],
        );
        let mut core = open(dir.path(), at(100));
        let seen = accept(&mut core, about_a_file(2, 101, content), 101);
        assert_eq!(seen, (State::Open, true), "content {content:?}");
    }
}

#[test]
fn other_malware_in_the_place_of_one_still_open_is_told() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    assert_eq!(notified(&all(&mut core, 1, malware(1))).len(), 1);
    assert!(core.close(at(2)));
    let mut core = open(dir.path(), at(100));
    let outputs = all(&mut core, 101, malware(2));
    assert_eq!(notified(&outputs).len(), 1);
    assert!(core.close(at(102)));
    assert_eq!(ids_in(dir.path(), State::Open).len(), 1);
}

#[test]
fn a_threat_resolved_long_ago_is_told_when_defender_finds_it_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    assert_eq!(notified(&detections(&mut core, 0, 3)).len(), 1);
    resolve(&mut core, 1, 4);
    assert!(core.close(at(5)));

    let later = 40 * DAY / SECOND;
    let mut core = open(dir.path(), at(later + 100));
    let outputs = detections(&mut core, later, later + 100);
    assert_eq!(notified(&outputs), [(2, Level::High)]);
    assert_eq!(core.status().open_high, 1);
}

#[test]
fn a_threat_found_again_is_told_even_if_the_clock_went_back() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(1_000));
    detections(&mut core, 1_000, 1_003);
    resolve(&mut core, 1, 1_004);
    assert!(core.close(at(1_005)));
    let mut core = open(dir.path(), at(500));
    let outputs = detections(&mut core, 500, 503);
    assert_eq!(notified(&outputs), [(2, Level::High)]);
}

#[test]
fn a_file_still_there_is_told_again_when_its_content_cannot_be_compared() {
    for (content, told) in [(Some(1), false), (None, true)] {
        let dir = tempfile::tempdir().unwrap();
        leave(dir.path(), &[(about_a_file(1, 1, content), State::Open)]);
        let mut core = open(dir.path(), at(100));
        let seen = accept(&mut core, about_a_file(2, 101, content), 101);
        assert_eq!(seen, (State::Open, told), "content {content:?}");
    }
}

#[test]
fn one_open_finding_keeps_open_the_one_that_takes_its_place() {
    for states in [
        [State::Open, State::Resolved],
        [State::Resolved, State::Open],
        [State::Open, State::Ignored],
        [State::Ignored, State::Open],
    ] {
        let dir = tempfile::tempdir().unwrap();
        let findings = [about_a_file(1, 1, Some(1)), about_a_file(2, 1, Some(1))];
        let mut core = open(dir.path(), at(0));
        for (finding, state) in findings.into_iter().zip(states) {
            let id = finding.id;
            core.accept(finding, at(1), &mut Vec::new());
            core.set_state(id, state, at(2), &mut Vec::new()).unwrap();
        }
        // Whoever waited to be told of is told now.
        core.tick(at(62));
        assert!(core.close(at(63)));
        let mut core = open(dir.path(), at(100));
        // Read again from a log: the same fact, which the user knows.
        let seen = accept(&mut core, about_a_file(3, 1, Some(1)), 101);
        assert_eq!(seen, (State::Open, false), "{states:?}");
    }
}

#[test]
fn an_open_finding_is_never_replaced_by_a_closed_one() {
    // The closed one says the same fact, the open one a later fact about the same file.
    for (closed, still_open) in [(1, 2), (2, 1)] {
        let dir = tempfile::tempdir().unwrap();
        let mut findings = [
            (about_a_file(closed, 1, Some(1)), State::Resolved),
            (about_a_file(still_open, 50, Some(2)), State::Open),
        ];
        findings.sort_by_key(|(finding, _)| finding.id);
        leave(dir.path(), &findings);
        let mut core = open(dir.path(), at(100));
        let (state, _) = accept(&mut core, about_a_file(3, 1, Some(1)), 101);
        assert_eq!(state, State::Open, "closed {closed}");
    }
}

#[test]
fn what_has_not_changed_is_not_told_at_every_restart() {
    let dir = tempfile::tempdir().unwrap();
    let weakened = || EventKind::DefenderState {
        enabled: false,
        replaced_by_other: Some(false),
        suspects: Vec::new(),
    };
    let mut told = Vec::new();
    for run in 0..5 {
        let start = run * 1_000;
        let mut core = open(dir.path(), at(start));
        let mut outputs = all(&mut core, start + 1, malware(1));
        outputs.extend(all(
            &mut core,
            start + 1,
            [
                weakened(),
                exclusion(Change::Present, r"C:\"),
                autostart(Change::Present, "Demo"),
                // The process was running already, or runs on.
                hidden_powershell(10),
            ],
        ));
        // The history of Defender is read again, and has grown while the service ran.
        outputs.extend(detections(&mut core, -100, start + 2));
        if run > 0 {
            outputs.extend(detections(&mut core, -50, start + 2));
        }
        core.inventory_read();
        outputs.extend(core.tick(at(start + 70)));
        outputs.extend(core.tick(at(start + 140)));
        told.push(notified(&outputs).len());
        assert!(core.close(at(start + 200)));
    }
    assert!(told[0] > 0);
    assert_eq!(told[1..], [0; 4]);
    assert_eq!(ids_in(dir.path(), State::Open).len(), 6);
}

#[test]
fn a_closed_finding_with_many_clues_stays_closed_when_they_come_back_one_by_one() {
    let both = |id: u64, clues: usize| {
        let mut finding = about_a_file(id, 1, Some(1));
        let mut other = finding.clues[0].clone();
        other.rule = RuleId::YaraMatch;
        finding.clues.push(other);
        finding.clues.truncate(clues);
        if clues == 1 {
            finding.level = Level::Review;
        }
        finding
    };
    let dir = tempfile::tempdir().unwrap();
    leave(dir.path(), &[(both(1, 2), State::Resolved)]);
    let mut core = open(dir.path(), at(100));
    for clues in [1, 2, 1, 2] {
        let seen = accept(&mut core, both(2, clues), 101);
        assert_eq!(seen, (State::Resolved, false), "{clues} clues");
    }
}

#[test]
fn an_autostart_entry_added_again_is_told_even_if_the_clock_went_back() {
    for restarted in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        let added = see(&mut core, at(1_000), autostart(Change::Added, "Demo"));
        assert_eq!(notified(&added), [(1, Level::High)]);
        core.inventory_read();
        resolve(&mut core, 1, 1_001);
        let removed = see(&mut core, at(1_002), autostart(Change::Removed, "Demo"));
        assert_eq!(notified(&removed), []);
        if restarted {
            assert!(core.close(at(1_003)));
            core = open(dir.path(), at(500));
        }
        // An hour later by the PC, and earlier by its corrected clock.
        let mut told = notified(&see(&mut core, at(501), autostart(Change::Added, "Demo")));
        told.extend(notified(&core.tick(Timestamp(at(501).0 + 60_000))));
        assert_eq!(told.len(), 1, "restarted {restarted}");
        assert_eq!(core.status().open_high, 1);
    }
}
