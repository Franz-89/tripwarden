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
    bench
        .send(EventKind::ProcessStarted {
            process: super::tests::key(100),
            parent: Some(super::tests::key(2)),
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
        bench.at += 5 * MINUTE;
        for index in 0..between {
            bench.send(hidden_value(before + index, 7_000));
        }
        bench.at += 4 * MINUTE;
        let finding = second_stage(&mut bench);
        assert_eq!(finding.level, Level::High, "{before} {between}");
        assert_eq!(finding.id, found, "{before} {between}");
        let rules: Vec<RuleId> = finding.clues.iter().map(|clue| clue.rule).collect();
        assert!(rules.contains(&RuleId::UnsignedUnusualFolder));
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
            seen: index as i64,
        });
        let holds = Limit {
            records: others + awaited,
            bytes: (others + awaited) * bytes,
        };
        leaving(records.collect(), holds, limit)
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
            seen: index as i64,
        });
        let holds = Limit {
            records: loose + 500,
            bytes: loose * 10 + 50_000,
        };
        leaving(records.collect(), holds, limit)
    };
    assert!(leave(25).is_empty());
    assert_eq!(leave(26), (0..5).collect::<Vec<_>>());
}
