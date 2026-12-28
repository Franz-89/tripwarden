//! Many more files than the queue holds, with the findings they belong to.

use std::collections::BTreeSet;

use tripwarden_core::{
    AnalysisOutcome, FileAnalysis, Finding, KnownMalware, Level, MalwareSource, RuleId, Sha256,
    Weight, WinPath,
};
use tripwarden_store::State;

use crate::room_tests::{accept, finding};
use crate::tests::{asked, at, open, see, unsigned};
use crate::{Core, Output};

fn not_analysed(path: &str) -> FileAnalysis {
    FileAnalysis {
        path: WinPath::new(path),
        sha256: None,
        outcome: AnalysisOutcome::NotAnalyzed {
            reason: "gone".into(),
        },
        known: None,
    }
}

/// Answers whatever is asked, a hundred files a second, until nothing is asked for a while.
fn analyse_all(core: &mut Core, mut outputs: Vec<Output>, seconds: i64) -> Vec<String> {
    let mut all = Vec::new();
    let mut quiet = 0;
    for second in seconds.. {
        outputs.extend(core.tick(at(second)));
        quiet += 1;
        for _ in 0..100 {
            let Some(path) = asked(&outputs).first().map(|path| (*path).to_owned()) else {
                break;
            };
            quiet = 0;
            outputs = core.analyzed(not_analysed(&path), at(second));
            all.push(path);
        }
        // Longer than it takes to read every finding again.
        if quiet > 30 {
            break;
        }
    }
    all
}

#[test]
fn every_file_of_an_open_finding_is_asked_for_sooner_or_later() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let mut outputs = Vec::new();
    let mut expected = BTreeSet::new();
    let findings = 1_200;
    for id in 1..=findings {
        let mut one = finding(id, Level::Review);
        one.clues[0].weight = Weight::Medium;
        let file = one.files.remove(0);
        for number in 0..4 {
            let mut file = file.clone();
            file.path = WinPath::new(format!(r"C:\Demo\{id}\{number}.exe"));
            file.sha256 = None;
            expected.insert(file.path.text.clone());
            one.files.push(file);
        }
        outputs.extend(accept(&mut core, one, 1));
    }
    // One that the user has closed needs no more care.
    core.set_state(findings, State::Resolved, at(1), &mut Vec::new())
        .unwrap();
    let all = analyse_all(&mut core, outputs, 2);
    let found: BTreeSet<String> = all.iter().cloned().collect();
    let closed = format!(r"C:\Demo\{findings}\");
    let missing = expected
        .difference(&found)
        .filter(|path| !path.starts_with(&closed));
    assert_eq!(missing.count(), 0, "of {}", expected.len());
    assert_eq!(all.len(), found.len(), "asked for twice");
}

#[test]
fn every_copy_of_a_file_gets_the_result() {
    // Seen before the result is known, or after.
    for (before, after) in [(150, 0), (1, 150)] {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        let first = r"C:\Users\user\AppData\Local\Temp\1\svchost.exe";
        let copies = |core: &mut Core, pids: std::ops::RangeInclusive<u32>, seconds| {
            let mut outputs = Vec::new();
            for pid in pids {
                for kind in unsigned(pid, &format!(r"{pid}\svchost.exe"), 7) {
                    outputs.extend(see(core, at(seconds), kind));
                }
            }
            outputs
        };
        let outputs = copies(&mut core, 1..=before, 1);
        assert_eq!(asked(&outputs), [first]);
        let mut analysis = not_analysed(first);
        analysis.sha256 = Some(Sha256([7; 32]));
        analysis.known = Some(KnownMalware {
            name: None,
            source: MalwareSource::HashList,
        });
        core.analyzed(analysis, at(2));
        copies(&mut core, before + 1..=before + after, 3);
        for second in 4..10 {
            core.tick(at(second));
        }
        let mut known = 0;
        for entry in core.archive.findings() {
            let found = core.archive.finding(entry.id).unwrap().unwrap().finding;
            let mut clues = found.clues.iter();
            known += u32::from(clues.any(|clue| clue.rule == RuleId::KnownMalware));
        }
        assert_eq!(known, before + after);
    }
}

/// A finding to review with a file that is worth analysing.
fn wanting(id: u64, path: &str) -> Finding {
    let mut one = finding(id, Level::Review);
    one.clues[0].weight = Weight::Medium;
    one.files[0].path = WinPath::new(path);
    one.files[0].sha256 = None;
    one
}

#[test]
fn a_file_that_left_the_queue_is_asked_again_while_any_open_finding_wants_it() {
    let shared = r"C:\Demo\shared.exe";
    // The last one that asked for it is closed, or the other one; the one that stays may have
    // been set aside; the last one may no longer be about that file.
    for case in ["2 closed", "1 closed", "1 set aside", "2 changed"] {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        // The first file is asked for at once: the others wait.
        let mut outputs = accept(&mut core, wanting(9, r"C:\Demo\first.exe"), 1);
        outputs.extend(core.tick(at(1)));
        accept(&mut core, wanting(1, shared), 1);
        accept(&mut core, wanting(2, shared), 1);
        // Just enough of higher importance to push it out of the queue.
        for id in 10..1_010 {
            let mut more = wanting(id, &format!(r"C:\Demo\{id}.exe"));
            more.level = Level::High;
            accept(&mut core, more, 1);
        }
        let mut close = |id, state| core.set_state(id, state, at(1), &mut Vec::new()).unwrap();
        match case {
            "1 closed" => close(1, State::Resolved),
            "2 closed" => close(2, State::Resolved),
            "1 set aside" => {
                close(1, State::SetAside);
                close(2, State::Resolved);
            }
            // Its new version has no file at all: nothing of it is left out any more.
            _ => {
                let mut changed = wanting(2, shared);
                changed.files.clear();
                accept(&mut core, changed, 1);
            }
        }
        let all = analyse_all(&mut core, outputs, 2);
        let times = all.iter().filter(|path| *path == shared).count();
        assert_eq!(times, 1, "{case}");
    }
}
