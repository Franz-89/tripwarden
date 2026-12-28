//! A finding takes the place of a closed one only when nothing that can be done is lost.

use tripwarden_core::{
    AutostartEntry, AutostartKind, EventKind, Finding, RuleId, Signature, Unexamined,
};

use super::super::memory::tests::{Bench, TOOL, facts, key, known_malware};
use super::*;
use crate::Limits;

const MINUTE: i64 = 60_000;
const DAY: i64 = 24 * 60 * MINUTE;
const FIRST: &str = r"C:\Users\u\AppData\Roaming\Net\first.exe";
const SECOND: &str = r"C:\Users\u\AppData\Roaming\Net\second.exe";
/// The program that writes the values, which nothing is known against.
const WRITER: u32 = 1;

fn value(name: &str, target: &str, chars: usize, writer: bool) -> EventKind {
    EventKind::Autostart {
        change: Change::Added,
        entry: AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKCU\Run".into(),
            name: name.into(),
            command: format!("{target} {}", "a".repeat(chars)),
            target: Some(WinPath::new(target)),
        },
        suspects: writer.then(|| key(WRITER)).into_iter().collect(),
    }
}

fn content(path: &str, content: u8) -> EventKind {
    let mut read = facts(path);
    if let EventKind::FileFacts { facts } = &mut read {
        facts.sha256 = Some(Sha256([content; 32]));
    }
    read
}

/// Two values of files of their own in one finding, because the same program wrote both.
fn two_values(bench: &mut Bench, chars: usize) -> Finding {
    bench.start(WRITER, None, TOOL, "");
    bench.send(content(FIRST, 1));
    bench.send(content(SECOND, 2));
    bench.send(value("first", FIRST, chars, true));
    let both = bench.send(value("second", SECOND, 0, true)).remove(0);
    assert_eq!((both.clues.len(), both.actions.len()), (2, 4));
    both
}

fn rest(bench: &mut Bench, time: i64) {
    bench.at += time;
    // Two events: a pause is believed when the second confirms it.
    bench.start(900, None, TOOL, "");
    bench.start(901, None, TOOL, "");
}

/// A program gets a clue of its own.
fn runs(bench: &mut Bench, pid: u32, image: &str) -> Finding {
    bench.start(pid, None, image, "");
    let mut known = known_malware(image);
    if let EventKind::FileAnalysis { analysis } = &mut known {
        analysis.sha256 = None;
    }
    bench.send(known).pop().expect("a finding")
}

#[test]
fn a_finding_about_a_part_leaves_the_first_where_it_is() {
    let mut bench = Bench::new();
    let both = two_values(&mut bench, 0);
    bench.end(WRITER);
    rest(&mut bench, DAY + MINUTE);
    let part = runs(&mut bench, 10, FIRST);
    assert!(part.supersedes.is_empty(), "the second value would be lost");
    // The same program started both: now all is offered here.
    bench.start(11, Some(10), SECOND, "");
    let all = bench.send(known_malware(SECOND)).pop().expect("a finding");
    assert_eq!((all.id, all.supersedes), (part.id, vec![both.id]));
    assert!(bench.engine.closed.is_empty());
}

#[test]
fn a_finding_takes_the_place_when_the_rest_cannot_be_done_any_more() {
    // The second value is removed, and its file is another by now.
    let mut bench = Bench::new();
    let both = two_values(&mut bench, 0);
    bench.end(WRITER);
    rest(&mut bench, DAY + MINUTE);
    let part = runs(&mut bench, 10, FIRST);
    bench.send(content(SECOND, 3));
    let EventKind::Autostart { entry, .. } = value("second", SECOND, 0, false) else {
        unreachable!()
    };
    let removed = EventKind::Autostart {
        change: Change::Removed,
        entry,
        suspects: Vec::new(),
    };
    assert!(bench.send(removed).is_empty());
    bench.at += 31_000;
    let found = bench.send(EventKind::ProcessEnded { process: key(900) });
    assert_eq!(found.len(), 1);
    assert_eq!(
        (found[0].id, &found[0].supersedes),
        (part.id, &vec![both.id])
    );
}

#[test]
fn a_program_that_still_runs_keeps_the_finding_that_can_end_it() {
    let mut bench = Bench::new();
    bench.start(WRITER, None, TOOL, "");
    bench.send(content(FIRST, 1));
    let shell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    bench.start(5, Some(WRITER), shell, "powershell -w hidden -c x");
    let first = bench.send(value("first", FIRST, 0, true)).remove(0);
    assert_eq!((first.clues.len(), first.actions.len()), (2, 3));
    bench.end(WRITER);
    rest(&mut bench, DAY + MINUTE);
    let second = runs(&mut bench, 10, FIRST);
    assert!(second.supersedes.is_empty());
    bench.end(5);
    bench.at += 31_000;
    let found = bench.send(EventKind::ProcessEnded { process: key(900) });
    let found: Vec<_> = found
        .iter()
        .map(|found| (found.id, found.supersedes.clone()))
        .collect();
    assert_eq!(found, [(second.id, vec![first.id])]);
}

#[test]
fn one_value_cut_and_one_whole_are_both_needed() {
    let mut bench = Bench::new();
    // Both start the same file.
    bench.send(content(FIRST, 1));
    bench.send(value("first", FIRST, 7_000, false));
    let both = bench.send(value("second", FIRST, 0, false)).remove(0);
    assert_eq!(both.clues.len(), 2);
    rest(&mut bench, DAY + MINUTE);
    let keys: Vec<AutostartKey> = bench.engine.autostarts.keys().copied().collect();
    for key in keys {
        bench.engine.shorten_waiting(key);
    }
    let part = runs(&mut bench, 10, FIRST);
    assert_eq!(part.clues.len(), 3);
    assert!(part.supersedes.is_empty());
    let mut again = value("first", FIRST, 7_000, false);
    if let EventKind::Autostart { change, .. } = &mut again {
        *change = Change::Present;
    }
    let all = bench.send(again).remove(0);
    assert_eq!((all.id, all.supersedes), (part.id, vec![both.id]));
}

#[test]
fn a_finding_that_follows_one_that_followed_takes_the_place_of_both() {
    let mut bench = Bench::new();
    let both = two_values(&mut bench, 0);
    bench.end(WRITER);
    rest(&mut bench, DAY + MINUTE);
    let second = runs(&mut bench, 10, FIRST);
    bench.end(10);
    rest(&mut bench, DAY + MINUTE);
    let third = runs(&mut bench, 20, FIRST);
    // The one in the middle offered no more than this one.
    assert_eq!(third.supersedes, [second.id]);
    bench.start(21, Some(20), SECOND, "");
    let all = bench.send(known_malware(SECOND)).pop().expect("a finding");
    assert_eq!(
        (all.id, all.supersedes),
        (third.id, vec![both.id, second.id])
    );
}

#[test]
fn a_clue_that_does_not_hold_any_more_keeps_nothing_open() {
    let mut bench = Bench::new();
    let mut held = content(FIRST, 1);
    if let EventKind::FileFacts { facts } = &mut held {
        facts.signature = None;
        facts.sha256 = None;
        facts.unexamined = Some(Unexamined::Held);
    }
    bench.send(held);
    let mut hidden = value("first", FIRST, 0, false);
    if let EventKind::Autostart { entry, .. } = &mut hidden {
        entry.command = format!("powershell -w hidden -c {FIRST}");
    }
    // Two clues, so that it is worth an action.
    bench
        .engine
        .config
        .ignored
        .push(tripwarden_core::IgnoreEntry {
            rule: RuleId::AutostartHiddenInterpreter,
            scope: tripwarden_core::IgnoreScope::Folder(WinPath::new(r"C:\None")),
        });
    let first = bench.send(hidden).remove(0);
    assert!(!first.actions.is_empty());
    // The strong clue is dropped by hand: only the one that will be disproved waits.
    let group = bench.engine.groups.get_mut(&first.id).expect("open");
    group
        .entries
        .retain(|entry| entry.clue.rule == RuleId::UnexaminedProgram);
    group.level = Some(tripwarden_core::Level::High);
    rest(&mut bench, DAY + MINUTE);
    assert!(bench.engine.closed.contains_key(&first.id));
    let mut signed = content(FIRST, 1);
    if let EventKind::FileFacts { facts } = &mut signed {
        facts.signature = Some(Signature::Trusted {
            signer: "Example".into(),
        });
    }
    bench.send(signed);
    let found = runs(&mut bench, 10, FIRST);
    assert!(
        !found
            .actions
            .iter()
            .any(|action| matches!(action, Action::RemoveAutostart(_)))
    );
    assert_eq!(found.supersedes, [first.id]);
}

#[test]
fn a_finding_that_offers_more_than_is_remembered_stays() {
    let mut bench = Bench::new();
    let long = format!(r"C:\Users\u\AppData\Roaming\{}\l.exe", "l".repeat(MAX_PATH));
    bench.send(content(&long, 1));
    bench.send(value("first", &long, 0, false));
    rest(&mut bench, DAY + MINUTE);
    assert!(runs(&mut bench, 10, &long).supersedes.is_empty());
}

#[test]
fn closed_findings_are_forgotten_with_what_leads_to_them() {
    let mut bench = Bench::new();
    bench.send(content(FIRST, 1));
    bench.send(value("first", FIRST, 0, false));
    rest(&mut bench, DAY + MINUTE);
    assert_eq!(bench.engine.closed.len(), 1);
    let EventKind::Autostart { entry, .. } = value("first", FIRST, 0, false) else {
        unreachable!()
    };
    bench.send(EventKind::Autostart {
        change: Change::Removed,
        entry,
        suspects: Vec::new(),
    });
    bench.at += 31_000;
    bench.end(900);
    assert!(bench.engine.closed.is_empty());
}

fn removed(value: EventKind) -> EventKind {
    let EventKind::Autostart { entry, .. } = value else {
        unreachable!()
    };
    EventKind::Autostart {
        change: Change::Removed,
        entry,
        suspects: Vec::new(),
    }
}

#[test]
fn a_value_removed_meanwhile_is_not_waited_for() {
    // Two values of one writer; the second starts a program of Windows, that nothing leads to.
    let mut bench = Bench::new();
    bench.start(WRITER, None, TOOL, "");
    bench.send(content(FIRST, 1));
    bench.send(value("first", FIRST, 0, true));
    let shell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    let mut second = value("second", shell, 0, true);
    if let EventKind::Autostart { entry, .. } = &mut second {
        entry.command = "powershell -w hidden -c x".into();
    }
    let both = bench.send(second.clone()).remove(0);
    assert_eq!(both.clues.len(), 2);
    bench.end(WRITER);
    rest(&mut bench, DAY + MINUTE);
    let part = runs(&mut bench, 10, FIRST);
    assert!(part.supersedes.is_empty());
    bench.send(removed(second));
    bench.at += 31_000;
    let found = bench.send(EventKind::ProcessEnded { process: key(900) });
    assert_eq!(found.len(), 1);
    assert_eq!(
        (found[0].id, &found[0].supersedes),
        (part.id, &vec![both.id])
    );
}

/// The value waits as an excerpt, and its program runs.
fn runs_from_an_excerpt(bench: &mut Bench, pid: u32) -> Finding {
    let keys: Vec<AutostartKey> = bench.engine.autostarts.keys().copied().collect();
    for key in keys {
        bench.engine.shorten_waiting(key);
    }
    let finding = runs(bench, pid, FIRST);
    assert!(finding.supersedes.is_empty());
    finding
}

fn listed_again(bench: &mut Bench) -> Finding {
    let mut again = value("first", FIRST, 7_000, false);
    if let EventKind::Autostart { change, .. } = &mut again {
        *change = Change::Present;
    }
    bench.send(again).pop().expect("whole again")
}

#[test]
fn findings_made_from_an_excerpt_day_after_day_all_give_place_in_the_end() {
    let mut bench = Bench::new();
    bench.send(content(FIRST, 1));
    let first = bench.send(value("first", FIRST, 7_000, false)).remove(0).id;
    rest(&mut bench, DAY + MINUTE);
    let second = runs_from_an_excerpt(&mut bench, 10).id;
    bench.end(10);
    rest(&mut bench, DAY + MINUTE);
    bench.start(20, None, FIRST, "");
    let third = bench.send(known_malware(FIRST)).pop().expect("a finding");
    assert_eq!(third.supersedes, [second]);
    let whole = listed_again(&mut bench);
    assert_eq!(
        (whole.id, whole.supersedes),
        (third.id, vec![first, second])
    );
}

#[test]
fn a_finding_that_joins_another_still_gives_place_to_nothing_too_early() {
    let mut bench = Bench::new();
    bench.send(content(FIRST, 1));
    let first = bench.send(value("first", FIRST, 7_000, false)).remove(0).id;
    rest(&mut bench, DAY + MINUTE);
    // Another program, that turns out to be of the same family.
    let other = r"C:\Users\u\AppData\Local\Temp\o\o.exe";
    bench.send(content(other, 9));
    bench.start(50, Some(60), other, "");
    let older = bench
        .send(known_malware(other))
        .pop()
        .expect("a finding")
        .id;
    let keys: Vec<AutostartKey> = bench.engine.autostarts.keys().copied().collect();
    for key in keys {
        bench.engine.shorten_waiting(key);
    }
    bench.start(10, Some(60), FIRST, "");
    let part = bench.send(known_malware(FIRST)).pop().expect("a finding");
    assert!(part.id > older && part.supersedes.is_empty());
    let joined = {
        bench.start(60, None, TOOL, "");
        bench.engine.finding(older).expect("one finding")
    };
    assert_eq!(joined.supersedes, [part.id]);
    assert_eq!(listed_again(&mut bench).supersedes, [first, part.id]);
}

#[test]
fn an_exclusion_listed_again_takes_the_place_of_its_first_finding() {
    let mut bench = Bench::new();
    let listed = |change| EventKind::DefenderExclusion {
        change,
        kind: tripwarden_core::ExclusionKind::Path,
        value: r"C:\".into(),
        suspects: Vec::new(),
    };
    let first = bench.send(listed(Change::Added)).remove(0);
    assert_eq!(first.actions.len(), 1);
    rest(&mut bench, DAY + MINUTE);
    bench.at += 31_000;
    bench.end(900);
    let again = bench.send(listed(Change::Present)).remove(0);
    assert_eq!(
        (again.supersedes, again.actions),
        (vec![first.id], first.actions)
    );
}

#[test]
fn what_closed_findings_offered_has_a_limit_of_bytes() {
    // Programs deep in the folders, some in a finding with a value of its own.
    let mut limits = Limits::default();
    limits.findings.bytes = 200 * 1_024;
    let most = limits.findings.bytes / 4;
    let mut bench = Bench::with(limits);
    let held = |bench: &Bench| -> usize { bench.engine.closed.values().map(Closed::size).sum() };
    let deep = r"\d".repeat(400);
    let mut last = 0;
    for n in 0..30_u32 {
        let writer = 1_000 + n * 100;
        let program = |index: u32| format!(r"C:\Users\u\AppData\Local\Temp{deep}\{n}\{index}.exe");
        bench.start(writer, None, TOOL, "");
        for index in 0..5 {
            bench.send(content(&program(index), 1));
            bench.start(writer + 1 + index, Some(writer), &program(index), "");
        }
        let mut written = value(&format!("v{n}"), &program(0), 0, false);
        if let EventKind::Autostart { suspects, .. } = &mut written {
            suspects.push(key(writer));
        }
        let found = bench.send(written).pop().expect("a finding");
        assert!(found.actions.len() > 5);
        if bench.engine.groups.contains_key(&found.id) {
            bench.engine.close_group(found.id);
        }
        last = found.id;
        assert!(held(&bench) <= most);
    }
    assert!(held(&bench) > most / 2);
    // Of the last it is not known what it offered: it stays with that, whatever follows it.
    assert!(bench.engine.closed[&last].offers.is_none());
    let image = format!(r"C:\Users\u\AppData\Local\Temp{deep}\29\0.exe");
    let next = runs(&mut bench, 9_001, &image);
    assert_ne!(next.id, last);
    assert!(next.supersedes.is_empty());
    // When nothing leads to them any more, there is room again.
    bench.engine.autostarts.clear();
    bench.engine.groups.clear();
    bench.engine.review_closed();
    assert_eq!(
        (bench.engine.closed.len(), bench.engine.closed_bytes),
        (0, 0)
    );
}

/// Known malware, found in this content.
fn bad(path: &str, digest: u8) -> EventKind {
    let mut known = known_malware(path);
    if let EventKind::FileAnalysis { analysis } = &mut known {
        analysis.sha256 = Some(Sha256([digest; 32]));
    }
    known
}

/// The two values, of files behind a link, in a finding that is closed.
fn closed_behind_a_link(bench: &mut Bench) -> (Finding, Finding) {
    bench.start(WRITER, None, TOOL, "");
    bench.send(behind(FIRST, 1, r"D:\Store\first.exe"));
    bench.send(behind(SECOND, 2, r"D:\Store\second.exe"));
    bench.send(value("first", FIRST, 0, true));
    bench.send(value("second", SECOND, 0, true));
    // Behind a link only what is in a file has it put in quarantine.
    bench.send(bad(FIRST, 1));
    let both = bench.send(bad(SECOND, 2)).remove(0);
    assert_eq!((both.clues.len(), both.actions.len()), (4, 4));
    bench.end(WRITER);
    rest(bench, DAY + MINUTE);
    // What its file is, is known since then.
    let started = EventKind::ProcessStarted {
        process: key(10),
        parent: None,
        image: Some(WinPath::new(FIRST)),
        command_line: None,
    };
    let part = bench.send(started).pop().expect("a finding");
    assert!(part.supersedes.is_empty());
    let EventKind::Autostart { entry, .. } = value("second", SECOND, 0, false) else {
        unreachable!()
    };
    let removed = EventKind::Autostart {
        change: Change::Removed,
        entry,
        suspects: Vec::new(),
    };
    bench.send(removed);
    (both, part)
}

fn behind(path: &str, digest: u8, real: &str) -> EventKind {
    let mut read = content(path, digest);
    if let EventKind::FileFacts { facts } = &mut read {
        facts.real_path = Some(Box::new(WinPath::new(real)));
    }
    read
}

#[test]
fn what_is_behind_a_link_is_followed_by_the_path_of_its_events() {
    let moved = r"D:\Elsewhere\second.exe";
    let cases = [
        // Another content where the action would look for it: nothing is left to do.
        (behind(SECOND, 3, r"D:\Store\second.exe"), true),
        (content(r"D:\Store\second.exe", 3), true),
        // The link leads elsewhere, but the file is where it was.
        (behind(SECOND, 3, moved), false),
        (content(SECOND, 3), false),
    ];
    for (number, (event, superseded)) in cases.into_iter().enumerate() {
        let mut bench = Bench::new();
        let (both, part) = closed_behind_a_link(&mut bench);
        bench.send(event);
        bench.at += 31_000;
        let found = bench.send(EventKind::ProcessEnded { process: key(900) });
        let expected = if superseded {
            vec![(part.id, vec![both.id])]
        } else {
            Vec::new()
        };
        let found: Vec<_> = found
            .iter()
            .map(|found| (found.id, found.supersedes.clone()))
            .collect();
        assert_eq!(found, expected, "case {number}");
    }
}

#[test]
fn a_clue_is_about_the_file_behind_the_link_it_names() {
    let real = r"D:\Store\first.exe";
    let mut bench = Bench::new();
    bench.send(behind(FIRST, 1, real));
    let finding = bench.send(value("first", FIRST, 0, false)).remove(0);
    let engine = &bench.engine;
    let clue = &engine.groups[&finding.id].entries[0];
    let quarantine = |link: &str| {
        let mut finding = finding.clone();
        finding.files[0].path = WinPath::new(link);
        Offer::of(
            &Action::Quarantine {
                path: WinPath::new(real),
                sha256: Sha256([1; 32]),
            },
            &links(&finding),
        )
    };
    assert!(engine.is_about(clue, &quarantine(FIRST)));
    assert!(!engine.is_about(clue, &quarantine(SECOND)));
    // A path longer than is remembered is not kept.
    let long = format!(r"C:\{}.exe", "a".repeat(MAX_PATH));
    let (short, long) = (quarantine(SECOND), quarantine(&long));
    assert_eq!(short.size() - long.size(), SECOND.len());
}

#[test]
fn a_value_removed_after_its_last_finding_closed_is_not_waited_for_by_the_first() {
    // A finding of two values; a second one, of the first value alone, which closes too; or a
    // third after it.
    for days in [1, 2] {
        let mut bench = Bench::new();
        let both = two_values(&mut bench, 0);
        bench.end(WRITER);
        for day in 0..days {
            rest(&mut bench, DAY + MINUTE);
            let part = runs(&mut bench, 10 + day, FIRST);
            assert!(!part.supersedes.contains(&both.id));
            bench.end(10 + day);
        }
        rest(&mut bench, DAY + MINUTE);
        assert!(bench.engine.groups.is_empty());
        // Its file is another by now, and then the value goes and is forgotten.
        bench.send(content(FIRST, 3));
        bench.send(removed(value("first", FIRST, 0, false)));
        bench.at += 31_000;
        bench.end(900);
        assert_eq!(bench.engine.autostarts.len(), 1);
        // The finding of the other value offers all that is left.
        let last = runs(&mut bench, 30, SECOND);
        assert_eq!(last.supersedes, [both.id], "{days}");
    }
}
