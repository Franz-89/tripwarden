//! A finding stays small enough to be saved and sent, whatever text its events carry.

use std::collections::BTreeSet;

use tripwarden_core::{
    Action, AnalysisOutcome, AutostartEntry, AutostartKind, Change, Engine, Event, EventKind,
    FileAnalysis, FileFacts, Finding, KnownMalware, Level, MalwareSource, ProcessKey, RuleId,
    Sha256, Signature, Subject, Timestamp, WinPath,
};
use tripwarden_rules::{Config, RulesEngine};

const T0: i64 = 1_700_000_000_000;
const SAMPLE: &str = r"C:\Users\u\AppData\Local\Temp\a.exe";
const POWERSHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
/// The longest line of the store and the longest message, less some room for what surrounds a
/// finding.
const LIMIT: usize = (8 << 20) - (64 << 10);

fn json(finding: &Finding) -> usize {
    serde_json::to_vec(finding).unwrap().len()
}

fn send(engine: &mut RulesEngine, at: i64, kind: EventKind) -> Vec<Finding> {
    let at = Timestamp(T0 + at);
    engine.observe(&Event { at, kind })
}

fn facts() -> EventKind {
    EventKind::FileFacts {
        facts: FileFacts {
            real_path: None,
            path: WinPath::new(SAMPLE),
            sha256: Some(Sha256([1; 32])),
            signature: Some(Signature::Unsigned),
            from_internet: None,
            hidden: None,
            unexamined: None,
        },
    }
}

fn known_malware() -> EventKind {
    EventKind::FileAnalysis {
        analysis: FileAnalysis {
            path: WinPath::new(SAMPLE),
            sha256: Some(Sha256([1; 32])),
            outcome: AnalysisOutcome::Completed { yara: Vec::new() },
            known: Some(KnownMalware {
                name: None,
                source: MalwareSource::HashList,
            }),
        },
    }
}

/// An entry that starts the sample, with a command that JSON writes six times as long.
fn autostart(name: String, chars: usize, suspects: Vec<ProcessKey>) -> EventKind {
    EventKind::Autostart {
        change: Change::Added,
        entry: AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKU\S-1-5-21-1\Run".into(),
            name,
            command: format!("{SAMPLE} {}", "\u{1}".repeat(chars)),
            target: Some(WinPath::new(SAMPLE)),
        },
        suspects,
    }
}

fn start(process: ProcessKey, parent: Option<ProcessKey>, image: &str, command: &str) -> EventKind {
    EventKind::ProcessStarted {
        process,
        parent,
        image: Some(WinPath::new(image)),
        command_line: Some(command.into()),
    }
}

fn process(pid: u32) -> ProcessKey {
    ProcessKey {
        pid,
        started: Timestamp(T0),
    }
}

/// Everything a finding names follows from the clues it still has.
fn check(finding: &Finding) {
    let clues = || finding.clues.iter().map(|clue| &clue.subject);
    for action in &finding.actions {
        if let Action::RemoveAutostart(entry) = action {
            assert!(clues().any(|subject| *subject == Subject::Autostart(entry.clone())));
        }
    }
    let files: BTreeSet<&str> = clues()
        .filter_map(|subject| match subject {
            Subject::File(path) => Some(path.text.as_str()),
            Subject::Autostart(entry) => Some(entry.target.as_ref()?.text.as_str()),
            _ => None,
        })
        .collect();
    let named = |facts: &FileFacts| files.contains(facts.path.text.as_str());
    assert!(finding.files.iter().all(named));
}

#[test]
fn autostart_entries_with_long_commands_do_not_make_a_finding_too_large() {
    let mut engine = RulesEngine::new(Config::default());
    send(&mut engine, 0, facts());
    send(&mut engine, 0, known_malware());
    let mut seen = 0;
    for number in 0..150_i64 {
        let entry = autostart(format!("Demo{number}"), 32_000, Vec::new());
        for finding in send(&mut engine, number, entry) {
            let size = json(&finding);
            assert!(size < LIMIT, "{size} bytes after {number} entries");
            assert_eq!(finding.level, Level::High);
            check(&finding);
            // The heaviest clue and the latest one.
            let rules: Vec<_> = finding.clues.iter().map(|clue| clue.rule).collect();
            assert!(rules.contains(&RuleId::KnownMalware));
            let latest = finding.clues.iter().map(|clue| clue.at).max().unwrap();
            assert_eq!(latest, Timestamp(T0 + number));
            assert!(finding.clues.len() > 5 || number < 5);
            seen += 1;
        }
    }
    assert!(seen >= 150);
}

#[test]
fn many_programs_with_long_commands_do_not_make_a_finding_too_large() {
    let mut engine = RulesEngine::new(Config::default());
    send(&mut engine, 0, facts());
    let command = "\u{1}".repeat(3_000);
    for pid in 1..=1_000 {
        let tool = r"C:\Tools\tool.exe";
        send(&mut engine, 0, start(process(pid), None, tool, &command));
    }
    let mut largest = 0;
    for number in 0..100_u32 {
        let first = number * 10 + 1;
        let suspects = (first..first + 10).map(process).collect();
        let entry = autostart(format!("Demo{number}"), 10, suspects);
        for finding in send(&mut engine, i64::from(number), entry) {
            largest = largest.max(json(&finding));
            check(&finding);
            let named = finding.clues.len() * 10;
            assert_eq!(finding.programs.len(), named);
        }
    }
    assert!(largest < LIMIT, "{largest} bytes");
    // Not cut much shorter than needed.
    assert!(largest > LIMIT / 4, "{largest} bytes");
}

#[test]
fn the_level_does_not_fall_when_clues_are_given_up() {
    let mut engine = RulesEngine::new(Config::default());
    send(&mut engine, 0, facts());
    // Two rules on one entry, each clue with its text, and an action that repeats it.
    let mut entry = autostart("Demo".into(), 500_000, Vec::new());
    if let EventKind::Autostart { entry, .. } = &mut entry {
        entry.command = format!("powershell -w hidden -File {}", entry.command);
    }
    let finding = send(&mut engine, 1, entry).pop().unwrap();
    let size = json(&finding);
    assert!(size < LIMIT, "{size} bytes");
    assert_eq!(finding.level, Level::High);
    assert_eq!(finding.actions.len(), 2);
}

#[test]
fn an_ordinary_crowded_finding_keeps_all_its_clues() {
    let mut engine = RulesEngine::new(Config::default());
    let root = process(1);
    send(&mut engine, 0, facts());
    send(&mut engine, 0, start(root, None, SAMPLE, "a.exe"));
    let command = format!("powershell -w hidden -c \"{}\"", "ok; ".repeat(400));
    let mut last = Vec::new();
    for pid in 2..=100 {
        last = send(
            &mut engine,
            1,
            start(process(pid), Some(root), POWERSHELL, &command),
        );
    }
    assert_eq!(last[0].clues.len(), 100);
}
