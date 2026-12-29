//! Integration tests for proposed actions and the ignore list, derived from the rule definitions.

use std::collections::{HashMap, HashSet};

use tripwarden_core::Level::{High, Info, Review};
use tripwarden_core::RuleId::*;
use tripwarden_core::Signature::{Invalid, Microsoft, Unsigned};
use tripwarden_core::{
    Action, AnalysisOutcome, AutostartEntry, AutostartKind, Change, Engine, Event, EventKind,
    ExclusionKind, FileAnalysis, FileFacts, Finding, IgnoreEntry, IgnoreScope, KnownMalware,
    MalwareSource, ProcessKey, RuleId, Sha256, Signature, Timestamp, Weight, WinPath, YaraMatch,
};
use tripwarden_rules::{Config, RulesEngine};

const T0: i64 = 1_700_000_000_000;
const EXPLORER: &str = r"C:\Windows\explorer.exe";
const PS: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
const CMD: &str = r"C:\Windows\System32\cmd.exe";
const REGASM: &str = r"C:\Windows\Microsoft.NET\RegAsm.exe";
const WORD: &str = r"C:\Program Files\Microsoft Office\winword.exe";
const TEMP: &str = r"C:\Users\u\AppData\Local\Temp\a.exe";
const ROOT: &str = r"C:\Tools\root.exe";
const HIDDEN: &str = "powershell -w hidden -c ok";

fn trusted() -> Signature {
    Signature::Trusted {
        signer: "Example".into(),
    }
}

fn path(text: &str) -> WinPath {
    WinPath::new(text)
}

/// One fixed digest per path, whatever its case.
fn sha(text: &str) -> Sha256 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in text.to_lowercase().bytes() {
        hash = (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3);
    }
    let mut out = [0; 32];
    out[..8].copy_from_slice(&hash.to_le_bytes());
    Sha256(out)
}

fn quarantine(text: &str) -> Action {
    Action::Quarantine {
        path: path(text),
        sha256: sha(text),
    }
}

fn kill(process: ProcessKey) -> Action {
    Action::TerminateProcess(process)
}

fn remove_exclusion(value: &str) -> Action {
    Action::RemoveExclusion {
        kind: ExclusionKind::Path,
        value: value.into(),
    }
}

fn entry(name: &str, command: &str, target: &str) -> AutostartEntry {
    AutostartEntry {
        kind: AutostartKind::RunKey,
        location: r"HKCU\Run".into(),
        name: name.into(),
        command: command.into(),
        target: Some(path(target)),
    }
}

fn facts(file: WinPath, sha256: Option<Sha256>, signature: Option<Signature>) -> EventKind {
    EventKind::FileFacts {
        facts: FileFacts {
            real_path: None,
            path: file,
            sha256,
            signature,
            from_internet: None,
            hidden: None,
            unexamined: None,
        },
    }
}

fn analysis(file: WinPath, sha256: Option<Sha256>, yara: Option<Weight>, known: bool) -> EventKind {
    EventKind::FileAnalysis {
        analysis: FileAnalysis {
            path: file,
            sha256,
            outcome: AnalysisOutcome::Completed {
                yara: yara
                    .map(|weight| YaraMatch {
                        rule: format!("{weight:?}"),
                        weight,
                        author: None,
                    })
                    .into_iter()
                    .collect(),
            },
            known: known.then(|| KnownMalware {
                name: Some("family".into()),
                source: MalwareSource::HashList,
            }),
        },
    }
}

fn started(
    process: ProcessKey,
    parent: Option<ProcessKey>,
    image: WinPath,
    command: &str,
) -> EventKind {
    EventKind::ProcessStarted {
        process,
        parent,
        image: Some(image),
        command_line: (!command.is_empty()).then(|| command.into()),
    }
}

/// An engine, a clock that advances one second per event, and the current findings.
struct Bench {
    engine: RulesEngine,
    now: i64,
    pid: u32,
    live: HashMap<u64, Finding>,
}

impl Bench {
    fn new() -> Self {
        Self::with(Config::default())
    }

    fn with(config: Config) -> Self {
        Self {
            engine: RulesEngine::new(config),
            now: T0,
            pid: 100,
            live: HashMap::new(),
        }
    }

    fn ignoring(rule: RuleId, scope: IgnoreScope) -> Self {
        Self::with(Config {
            ignored: vec![IgnoreEntry { rule, scope }],
            ..Config::default()
        })
    }

    fn send(&mut self, kind: EventKind) -> Vec<Finding> {
        self.now += 1_000;
        let out = self.engine.observe(&Event {
            at: Timestamp(self.now),
            kind,
        });
        for finding in &out {
            for old in &finding.supersedes {
                self.live.remove(old);
            }
            self.live.insert(finding.id, finding.clone());
        }
        out
    }

    fn facts(&mut self, file: &str, signature: Signature) {
        self.send(facts(path(file), Some(sha(file)), Some(signature)));
    }

    fn start(&mut self, parent: Option<ProcessKey>, image: &str, command: &str) -> ProcessKey {
        self.pid += 1;
        let process = ProcessKey {
            pid: self.pid,
            started: Timestamp(self.now + 1_000),
        };
        self.send(started(process, parent, path(image), command));
        process
    }

    fn run(&mut self, parent: Option<ProcessKey>, image: &str, signature: Signature) -> ProcessKey {
        self.facts(image, signature);
        self.start(parent, image, "")
    }

    fn yara(&mut self, file: &str, weight: Weight) {
        self.send(analysis(path(file), Some(sha(file)), Some(weight), false));
    }

    fn known(&mut self, file: &str) {
        self.send(analysis(path(file), Some(sha(file)), None, true));
    }

    fn exclusion(&mut self, change: Change, value: &str, suspects: &[ProcessKey]) {
        self.send(EventKind::DefenderExclusion {
            change,
            kind: ExclusionKind::Path,
            value: value.into(),
            suspects: suspects.to_vec(),
        });
    }

    fn autostart(&mut self, change: Change, entry: &AutostartEntry) {
        self.send(EventKind::Autostart {
            change,
            entry: entry.clone(),
            suspects: vec![],
        });
    }

    fn defender(&mut self, enabled: bool, replaced: bool) {
        self.send(EventKind::DefenderState {
            enabled,
            replaced_by_other: Some(replaced),
            suspects: vec![],
        });
    }

    fn only(&self) -> &Finding {
        assert_eq!(self.live.len(), 1, "expected one finding: {:#?}", self.live);
        self.live.values().next().unwrap()
    }

    fn actions(&self) -> Vec<Action> {
        self.live.values().flat_map(|f| f.actions.clone()).collect()
    }

    fn rules(&self) -> Vec<RuleId> {
        let mut rules: Vec<RuleId> = self
            .live
            .values()
            .flat_map(|f| f.clues.iter().map(|c| c.rule))
            .collect();
        rules.sort();
        rules
    }
}

/// The only finding has this level and exactly these actions, each once.
#[track_caller]
fn expect(case: &str, bench: &Bench, level: tripwarden_core::Level, actions: &[Action]) {
    let finding = bench.only();
    assert_eq!(finding.level, level, "{case}: {finding:#?}");
    assert_eq!(
        finding.actions.len(),
        actions.len(),
        "{case}: expected {actions:#?}, got {:#?}",
        finding.actions
    );
    assert_eq!(
        finding.actions.iter().collect::<HashSet<_>>(),
        actions.iter().collect::<HashSet<_>>(),
        "{case}"
    );
}

// ------------------------------------------------------------------------------- actions table

#[test]
fn defender_disabled_proposes_enabling_it() {
    let mut b = Bench::new();
    b.defender(false, false);
    expect("off", &b, High, &[Action::EnableDefender]);
    for (enabled, replaced) in [(false, true), (true, false)] {
        let mut b = Bench::new();
        b.defender(enabled, replaced);
        assert!(b.actions().is_empty(), "{enabled} {replaced}");
    }
}

#[test]
fn broad_exclusions_are_removable_and_narrow_ones_only_when_high() {
    let mut b = Bench::new();
    b.exclusion(Change::Added, r"C:\", &[]);
    expect("broad", &b, High, &[remove_exclusion(r"C:\")]);

    let narrow = r"C:\Tools\dir";
    let mut b = Bench::new();
    b.exclusion(Change::Added, narrow, &[]);
    expect("narrow alone", &b, Info, &[]);

    let mut b = Bench::new();
    let root = b.run(None, ROOT, Unsigned);
    b.exclusion(Change::Added, narrow, &[root]);
    b.yara(ROOT, Weight::Weak);
    expect(
        "narrow in review",
        &b,
        Review,
        &[quarantine(ROOT), kill(root)],
    );

    let mut b = Bench::new();
    let root = b.run(None, ROOT, Unsigned);
    let shell = b.start(Some(root), PS, HIDDEN);
    b.exclusion(Change::Added, narrow, &[root]);
    expect(
        "narrow in high",
        &b,
        High,
        &[remove_exclusion(narrow), kill(shell)],
    );
}

#[test]
fn autostarts_are_removable_and_their_unsigned_file_quarantined() {
    for signature in [Unsigned, Invalid] {
        let item = entry("n", TEMP, TEMP);
        let mut b = Bench::new();
        b.facts(TEMP, signature);
        b.autostart(Change::Added, &item);
        expect(
            "unsigned",
            &b,
            Review,
            &[Action::RemoveAutostart(item), quarantine(TEMP)],
        );
    }
    let item = entry("n", HIDDEN, PS);
    let mut b = Bench::new();
    b.facts(PS, Microsoft);
    b.autostart(Change::Added, &item);
    expect("hidden", &b, High, &[Action::RemoveAutostart(item)]);

    let mut b = Bench::new();
    b.facts(TEMP, trusted());
    b.autostart(Change::Added, &entry("n", TEMP, TEMP));
    assert!(b.actions().is_empty());
}

#[test]
fn unsigned_programs_cited_by_a_clue_are_quarantined_and_terminated() {
    let mut b = Bench::new();
    b.run(None, TEMP, Unsigned);
    expect("info", &b, Info, &[]);

    let mut b = Bench::new();
    let p = b.run(None, TEMP, Unsigned);
    b.yara(TEMP, Weight::Medium);
    expect("running", &b, High, &[quarantine(TEMP), kill(p)]);

    let mut b = Bench::new();
    b.facts(ROOT, Unsigned);
    b.yara(ROOT, Weight::Medium);
    expect("not running", &b, Review, &[quarantine(ROOT)]);

    let mut b = Bench::new();
    b.run(None, ROOT, trusted());
    b.yara(ROOT, Weight::Medium);
    expect("trusted", &b, Review, &[]);
}

#[test]
fn known_malware_is_quarantined_even_if_trusted() {
    for signature in [Unsigned, trusted()] {
        let mut b = Bench::new();
        let p = b.run(None, ROOT, signature.clone());
        b.known(ROOT);
        expect("running", &b, High, &[quarantine(ROOT), kill(p)]);

        let mut b = Bench::new();
        b.facts(ROOT, signature);
        b.known(ROOT);
        expect("not running", &b, High, &[quarantine(ROOT)]);
    }
    let mut b = Bench::new();
    b.run(None, ROOT, Microsoft);
    b.known(ROOT);
    assert!(!b.actions().contains(&quarantine(ROOT)), "microsoft");
}

#[test]
fn running_interpreters_and_abused_tools_of_the_group_are_terminated() {
    let mut b = Bench::new();
    let root = b.run(None, ROOT, Unsigned);
    let tool = b.run(Some(root), REGASM, Microsoft);
    expect(
        "abused tool",
        &b,
        Review,
        &[quarantine(ROOT), kill(root), kill(tool)],
    );

    let mut b = Bench::new();
    let shell = b.start(None, PS, HIDDEN);
    expect("powershell", &b, Review, &[kill(shell)]);

    let mut b = Bench::new();
    let word = b.run(None, WORD, Microsoft);
    let shell = b.run(Some(word), CMD, Microsoft);
    expect("document", &b, High, &[kill(shell)]);
}

#[test]
fn only_processes_listed_in_the_finding_are_terminated() {
    let mut b = Bench::new();
    let root = b.run(None, ROOT, Unsigned);
    b.run(Some(root), CMD, Microsoft);
    b.yara(ROOT, Weight::Medium);
    expect(
        "cmd is not named by any clue",
        &b,
        Review,
        &[quarantine(ROOT), kill(root)],
    );
}

#[test]
fn recurring_detections_have_no_action() {
    let mut b = Bench::new();
    for _ in 0..3 {
        b.send(EventKind::DefenderDetection {
            threat: "t".into(),
            target: None,
        });
    }
    expect("recurring", &b, High, &[]);
}

// ----------------------------------------------------------------------------- never proposed

#[test]
fn quarantine_is_never_proposed_for_protected_or_unidentified_files() {
    let lossy = WinPath {
        text: "C:\\Tools\\x\u{fffd}.exe".into(),
        lossy: true,
    };
    let plain = path(r"C:\Tools\x.exe");
    let hash = Some(sha("x"));
    let cases = [
        ("microsoft", plain.clone(), hash, Some(Microsoft)),
        ("unknown signature", plain.clone(), hash, None),
        ("unknown hash", plain, None, Some(Unsigned)),
        ("windows", path(r"C:\Windows\x.exe"), hash, Some(Unsigned)),
        (
            "windows temp",
            path(r"c:\windows\TEMP\x.exe"),
            hash,
            Some(Unsigned),
        ),
        ("lossy", lossy, hash, Some(Unsigned)),
    ];
    for (case, file, sha256, signature) in cases {
        let mut b = Bench::new();
        b.send(facts(file.clone(), sha256, signature));
        let p = ProcessKey {
            pid: 1,
            started: Timestamp(T0),
        };
        b.send(started(p, None, file.clone(), ""));
        b.send(analysis(file.clone(), sha256, Some(Weight::Medium), true));
        b.autostart(
            Change::Added,
            &AutostartEntry {
                target: Some(file),
                ..entry("n", "x", ROOT)
            },
        );
        assert!(!b.live.is_empty(), "{case}");
        assert!(
            !b.actions()
                .iter()
                .any(|a| matches!(a, Action::Quarantine { .. })),
            "{case}: {:#?}",
            b.actions()
        );
    }
}

#[test]
fn suspects_get_no_action() {
    for count in [1, 2] {
        let mut b = Bench::new();
        let suspects: Vec<ProcessKey> = [ROOT, r"C:\Tools\other.exe"][..count]
            .iter()
            .map(|image| b.run(None, image, Unsigned))
            .collect();
        b.exclusion(Change::Added, r"C:\", &suspects);
        let finding = b
            .live
            .values()
            .find(|f| f.clues.iter().any(|c| c.rule == DefenderWeakened))
            .unwrap();
        assert_eq!(finding.actions, [remove_exclusion(r"C:\")], "{count}");
    }
}

#[test]
fn separators_get_no_action() {
    let own = r"C:\Users\u\Downloads\launcher.exe";
    let terminal = r"C:\Program Files\WindowsApps\WindowsTerminal.exe";
    for (image, signature) in [
        (EXPLORER, Microsoft),
        (terminal, trusted()),
        (own, Unsigned),
    ] {
        let mut b = Bench::with(Config {
            separators: vec![path(own)],
            ..Config::default()
        });
        let p = b.run(None, image, signature);
        b.yara(image, Weight::Medium);
        b.known(image);
        let actions = b.actions();
        assert!(!b.live.is_empty(), "{image}");
        assert!(!actions.contains(&kill(p)), "{image}: {actions:#?}");
        assert!(
            !actions.contains(&quarantine(image)),
            "{image}: {actions:#?}"
        );
    }

    // The user's terminal starts a program with clues.
    for shell_image in [CMD, r"C:\msys64\usr\bin\bash.exe"] {
        let mut b = Bench::new();
        let explorer = b.run(None, EXPLORER, Microsoft);
        let shell = b.run(Some(explorer), shell_image, Unsigned);
        let child = b.run(Some(shell), ROOT, Unsigned);
        b.yara(ROOT, Weight::Medium);
        expect(shell_image, &b, Review, &[quarantine(ROOT), kill(child)]);
    }
}

#[test]
fn critical_windows_processes_are_never_terminated() {
    let names = [
        "System", "smss", "csrss", "wininit", "services", "lsass", "winlogon", "svchost",
    ];
    for name in names {
        for signature in [Microsoft, Unsigned] {
            let image = if name == "System" {
                r"C:\Windows\System32\System".to_string()
            } else {
                format!(r"C:\Windows\System32\{name}.exe")
            };
            let mut b = Bench::new();
            let p = b.run(None, &image, signature);
            b.known(&image);
            assert!(!b.live.is_empty(), "{name}");
            assert!(!b.actions().contains(&kill(p)), "{name}");
            assert!(!b.actions().contains(&quarantine(&image)), "{name}");
        }
        let fake = format!(r"C:\Users\u\x\{name}.exe");
        let mut b = Bench::new();
        let p = b.run(None, &fake, Unsigned);
        b.known(&fake);
        assert!(b.actions().contains(&kill(p)), "fake {name}: {:#?}", b.live);
    }
}

// -------------------------------------------------------------------------- actions over time

#[test]
fn a_process_that_ends_is_no_longer_terminated() {
    let mut b = Bench::new();
    let p = b.run(None, ROOT, Unsigned);
    b.known(ROOT);
    let id = b.only().id;
    b.send(EventKind::ProcessEnded { process: p });
    expect("ended", &b, High, &[quarantine(ROOT)]);
    assert_eq!(b.only().id, id);
}

#[test]
fn actions_disappear_and_come_back_with_the_change() {
    let item = entry("n", HIDDEN, PS);
    type Step<'a> = &'a dyn Fn(&mut Bench, bool);
    let cases: [(&str, Action, Step); 3] = [
        ("exclusion", remove_exclusion(r"C:\"), &|b, on| {
            let change = if on { Change::Added } else { Change::Removed };
            b.exclusion(change, r"C:\", &[]);
        }),
        (
            "autostart",
            Action::RemoveAutostart(item.clone()),
            &|b, on| {
                let change = if on { Change::Added } else { Change::Removed };
                b.autostart(change, &item);
            },
        ),
        ("defender", Action::EnableDefender, &|b, on| {
            b.defender(!on, false);
        }),
    ];
    for (case, action, set) in cases {
        let mut b = Bench::new();
        set(&mut b, true);
        let id = b.only().id;
        for on in [false, true, false, true] {
            set(&mut b, on);
            let expected: &[Action] = if on {
                std::slice::from_ref(&action)
            } else {
                &[]
            };
            expect(&format!("{case} {on}"), &b, High, expected);
            assert_eq!(b.only().id, id, "{case}");
        }
    }
}

/// What the installation adds is not suspicious, though it is not signed, because only an
/// administrator can write where it is. Nothing is granted to the name or to the program.
#[test]
fn our_own_installation_is_quiet_and_its_name_grants_nothing() {
    const WINDOW: &str = r"C:\Program Files\Tripwarden\tripwarden-ui.exe";
    const SERVICE: &str = r"C:\Program Files\Tripwarden\tripwarden.exe";
    let run = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run";
    let icon = AutostartEntry {
        location: run.into(),
        ..entry("Tripwarden", &format!("\"{WINDOW}\" --tray"), WINDOW)
    };
    let service = AutostartEntry {
        kind: AutostartKind::Service,
        location: "Services".into(),
        ..entry("Tripwarden", &format!("\"{SERVICE}\" service"), SERVICE)
    };
    let installed = || {
        let mut b = Bench::new();
        let explorer = b.run(None, EXPLORER, Microsoft);
        for (program, item) in [(SERVICE, &service), (WINDOW, &icon)] {
            b.facts(program, Unsigned);
            b.autostart(Change::Added, item);
            b.start(Some(explorer), program, &item.command);
        }
        b
    };
    assert!(installed().live.is_empty(), "{:#?}", installed().live);

    let impostor = r"C:\Users\u\AppData\Local\Tripwarden\tripwarden-ui.exe";
    for (location, command, target) in [
        // Changed, and added for one user under the same name.
        (run, format!("\"{impostor}\" --tray"), impostor),
        (r"HKCU\Run", format!("\"{impostor}\" --tray"), impostor),
        (run, HIDDEN.to_owned(), PS),
    ] {
        let mut b = installed();
        b.facts(impostor, Unsigned);
        b.facts(PS, Microsoft);
        let item = AutostartEntry {
            location: location.into(),
            ..entry("Tripwarden", &command, target)
        };
        b.autostart(Change::Added, &item);
        let actions = b.actions();
        assert!(
            actions.contains(&Action::RemoveAutostart(item)),
            "{location} {command}: {:#?}",
            b.live
        );
    }
}

#[test]
fn a_changed_autostart_command_does_not_remove_the_old_entry() {
    let old = entry("n", HIDDEN, PS);
    let new = entry("n", "powershell -enc AAAA", PS);
    let mut b = Bench::new();
    b.autostart(Change::Added, &old);
    b.autostart(Change::Added, &new);
    let actions = b.actions();
    assert!(!actions.contains(&Action::RemoveAutostart(old)));
    assert!(actions.contains(&Action::RemoveAutostart(new)));

    // Changed into something harmless.
    let old = entry("n", HIDDEN, PS);
    let mut b = Bench::new();
    b.autostart(Change::Added, &old);
    b.autostart(Change::Added, &entry("n", "powershell -c ok", PS));
    assert!(
        !b.actions().contains(&Action::RemoveAutostart(old)),
        "{:#?}",
        b.live
    );
}

#[test]
fn late_facts_add_the_quarantine_to_the_same_finding() {
    for first in [None, Some(Unsigned)] {
        let mut b = Bench::new();
        let p = b.start(None, ROOT, "");
        b.send(facts(path(ROOT), None, first.clone()));
        b.send(analysis(path(ROOT), None, None, true));
        let id = b.only().id;
        expect("before", &b, High, &[kill(p)]);
        b.facts(ROOT, Unsigned);
        expect("after", &b, High, &[quarantine(ROOT), kill(p)]);
        assert_eq!(b.only().id, id);
    }
}

#[test]
fn several_clues_on_one_file_give_one_action_each() {
    let upper = TEMP.to_uppercase();
    let item = entry("n", TEMP, &upper);
    let mut b = Bench::new();
    let p = b.run(None, TEMP, Unsigned);
    b.yara(&upper, Weight::Weak);
    b.known(TEMP);
    b.autostart(Change::Added, &item);
    b.autostart(Change::Present, &item);
    expect(
        "many clues",
        &b,
        High,
        &[quarantine(TEMP), kill(p), Action::RemoveAutostart(item)],
    );
}

// ------------------------------------------------------------------------------- safety stream

struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

#[test]
fn no_random_stream_leads_to_a_forbidden_action() {
    let own = r"C:\Users\u\Downloads\launcher.exe";
    let lossy = WinPath {
        text: "C:\\Users\\u\\Downloads\\l\u{fffd}.exe".into(),
        lossy: true,
    };
    let universe: Vec<(WinPath, bool, Option<Signature>)> = [
        (TEMP, true, Some(Unsigned)),
        (ROOT, true, Some(trusted())),
        (r"C:\Users\u\Downloads\nohash.exe", false, Some(Unsigned)),
        (r"C:\Users\u\Downloads\nosig.exe", true, None),
        (r"C:\Users\u\Downloads\ms.exe", true, Some(Microsoft)),
        (r"C:\Windows\Temp\w.exe", true, Some(Unsigned)),
        (r"C:\Windows\System32\lsass.exe", true, Some(Unsigned)),
        (r"C:\Windows\System32\csrss.exe", true, Some(Microsoft)),
        (r"C:\Users\u\x\lsass.exe", true, Some(Unsigned)),
        (EXPLORER, true, Some(Microsoft)),
        (own, true, Some(Unsigned)),
        (PS, true, Some(Microsoft)),
        (CMD, true, Some(Microsoft)),
        (REGASM, true, Some(Microsoft)),
        (WORD, true, Some(Microsoft)),
    ]
    .into_iter()
    .map(|(text, hashed, signature)| (path(text), hashed, signature))
    .chain([(lossy, true, Some(Unsigned))])
    .collect();

    let mut r = Random(0x9e37_79b9_7f4a_7c15);
    let mut b = Bench::with(Config {
        separators: vec![path(own)],
        ..Config::default()
    });
    let mut processes: Vec<(ProcessKey, WinPath)> = Vec::new();
    let mut images: HashMap<ProcessKey, WinPath> = HashMap::new();
    let mut seen = [0_usize; 3];
    for step in 0..20_000_u32 {
        if r.below(500) == 0 {
            b.now += 11 * 60 * 1_000;
        }
        let (file, hashed, signature) = r.pick(&universe).clone();
        let sha256 = hashed.then(|| sha(&file.text));
        let suspects: Vec<ProcessKey> = (0..r.below(3))
            .filter(|_| !processes.is_empty())
            .map(|_| processes[r.below(processes.len())].0)
            .collect();
        let change = *r.pick(&[Change::Added, Change::Present, Change::Removed]);
        let kind = match r.below(10) {
            0..=2 => {
                let parent = (!processes.is_empty() && r.below(4) > 0)
                    .then(|| processes[processes.len() - 1 - r.below(processes.len().min(6))].0);
                let process = ProcessKey {
                    pid: step,
                    started: Timestamp(b.now + 1_000),
                };
                processes.push((process, file.clone()));
                if processes.len() > 30 {
                    processes.remove(0);
                }
                images.insert(process, file.clone());
                let command = *r.pick(&["", HIDDEN]);
                started(process, parent, file, command)
            }
            3 => facts(file, sha256, signature),
            4 => analysis(
                file,
                sha256,
                *r.pick(&[None, Some(Weight::Weak), Some(Weight::Medium)]),
                r.below(3) == 0,
            ),
            5 => EventKind::DefenderExclusion {
                change,
                kind: ExclusionKind::Path,
                value: r.pick(&[r"C:\", r"C:\Tools\a", r"C:\Tools\b"]).to_string(),
                suspects,
            },
            6 => EventKind::Autostart {
                change,
                entry: AutostartEntry {
                    target: Some(file),
                    ..entry(r.pick(&["a", "b", "c"]), r.pick(&["x", HIDDEN]), ROOT)
                },
                suspects,
            },
            7 => EventKind::DefenderState {
                enabled: r.below(2) == 0,
                replaced_by_other: Some(false),
                suspects,
            },
            _ if processes.is_empty() => continue,
            _ => EventKind::ProcessEnded {
                process: processes.remove(r.below(processes.len())).0,
            },
        };
        for finding in b.send(kind) {
            assert!(
                finding.level != Info || finding.actions.is_empty(),
                "step {step}: action at Info: {finding:#?}"
            );
            let unique: HashSet<&Action> = finding.actions.iter().collect();
            assert_eq!(unique.len(), finding.actions.len(), "step {step}");
            for action in &finding.actions {
                match action {
                    Action::Quarantine { path: file, sha256 } => {
                        seen[0] += 1;
                        let known = universe.iter().find(|u| u.0 == *file);
                        let ok = known.is_some_and(|(file, hashed, signature)| {
                            *hashed
                                && *sha256 == sha(&file.text)
                                && !matches!(signature, None | Some(Microsoft))
                                && !file.lossy
                                && !file.starts_with_folder(r"C:\Windows")
                                && file.text != own
                        });
                        assert!(ok, "step {step}: forbidden {action:?}: {finding:#?}");
                    }
                    Action::TerminateProcess(process) => {
                        seen[1] += 1;
                        let image = &images[process];
                        let separator = image.text == EXPLORER || image.text == own;
                        let critical = image.starts_with_folder(r"C:\Windows")
                            && ["lsass.exe", "csrss.exe"]
                                .contains(&image.file_name().unwrap_or_default());
                        let suspected = finding
                            .programs
                            .iter()
                            .any(|p| p.process == *process && p.suspected);
                        assert!(
                            !separator && !critical && !suspected,
                            "step {step}: forbidden {action:?}: {finding:#?}"
                        );
                    }
                    _ => seen[2] += 1,
                }
            }
        }
    }
    assert!(seen.iter().all(|n| *n > 50), "stream too weak: {seen:?}");
}

// --------------------------------------------------------------------------------- ignore list

fn file_scope(text: &str) -> IgnoreScope {
    IgnoreScope::File {
        path: path(text),
        sha256: sha(text),
    }
}

fn folder(text: &str) -> IgnoreScope {
    IgnoreScope::Folder(path(text))
}

/// Makes `rule` fire about the program at `file`, which is the one the user would ignore;
/// `hashed` tells whether its digest is known.
fn trigger(b: &mut Bench, rule: RuleId, file: &str, hashed: bool) {
    let signature = match rule {
        DocumentSpawnsInterpreter | SuspiciousPowershell => Microsoft,
        _ => Unsigned,
    };
    let sha256 = hashed.then(|| sha(file));
    b.send(facts(path(file), sha256, Some(signature)));
    match rule {
        YaraMatch => {
            b.send(analysis(path(file), sha256, Some(Weight::Medium), false));
        }
        KnownMalware => {
            b.send(analysis(path(file), sha256, None, true));
        }
        _ => {
            let p = b.start(None, file, "");
            match rule {
                AbusedWindowsTool => {
                    b.run(Some(p), REGASM, Microsoft);
                }
                SuspiciousPowershell => {
                    b.facts(PS, Microsoft);
                    b.start(Some(p), PS, HIDDEN);
                }
                DocumentSpawnsInterpreter => {
                    b.run(Some(p), CMD, Microsoft);
                }
                _ => {}
            }
        }
    }
}

/// Rule, ignored file, weak or medium.
const FILE_ROWS: [(RuleId, &str, bool); 7] = [
    (
        UnsignedUnusualFolder,
        r"C:\Users\u\Downloads\dev\a.exe",
        true,
    ),
    (YaraMatch, r"C:\Tools\dev\a.exe", true),
    (SystemNameImitation, r"C:\Tools\dev\svchost.exe", false),
    (KnownMalware, r"C:\Tools\dev\a.exe", false),
    (AbusedWindowsTool, r"C:\Tools\dev\a.exe", true),
    (SuspiciousPowershell, r"C:\Tools\dev\host.exe", true),
    (
        DocumentSpawnsInterpreter,
        r"C:\Tools\dev\winword.exe",
        false,
    ),
];

#[test]
fn a_file_is_ignored_only_with_the_same_rule_path_and_hash() {
    for (rule, file, _) in FILE_ROWS {
        let other_hash = IgnoreScope::File {
            path: path(file),
            sha256: sha("other"),
        };
        let other_path = IgnoreScope::File {
            path: path(r"C:\Tools\other.exe"),
            sha256: sha(file),
        };
        let cases = [
            ("same", rule, file_scope(file), true, false),
            ("case", rule, file_scope(&file.to_uppercase()), true, false),
            ("hash", rule, other_hash, true, true),
            ("path", rule, other_path, true, true),
            ("rule", RecurringDetection, file_scope(file), true, true),
            ("unknown hash", rule, file_scope(file), false, true),
        ];
        for (case, ignored_rule, scope, hashed, fires) in cases {
            let mut b = Bench::ignoring(ignored_rule, scope);
            // `sha` ignores case, so the upper-case entry carries the same digest.
            trigger(&mut b, rule, file, hashed);
            assert_eq!(
                b.rules().contains(&rule),
                fires,
                "{rule:?} {case}: {:#?}",
                b.live
            );
        }
    }
}

#[test]
fn powershell_without_a_known_parent_cannot_be_ignored() {
    for scope in [file_scope(PS), folder(r"C:\Windows")] {
        let mut b = Bench::ignoring(SuspiciousPowershell, scope);
        b.facts(PS, Microsoft);
        b.start(None, PS, HIDDEN);
        assert_eq!(b.rules(), [SuspiciousPowershell]);
    }
    // Ignoring PowerShell's own file says nothing about who started it.
    let mut b = Bench::ignoring(SuspiciousPowershell, file_scope(PS));
    trigger(&mut b, SuspiciousPowershell, ROOT, true);
    assert_eq!(b.rules(), [SuspiciousPowershell]);
}

#[test]
fn an_ignored_folder_covers_only_weak_and_medium_rules() {
    for (rule, file, soft) in FILE_ROWS {
        let parent = file.rsplit_once('\\').unwrap().0;
        let above = parent.rsplit_once('\\').unwrap().0;
        for scope in [
            parent.to_string(),
            parent.to_uppercase(),
            format!(r"{parent}\"),
            above.to_string(),
        ] {
            let mut b = Bench::ignoring(rule, folder(&scope));
            trigger(&mut b, rule, file, true);
            assert_eq!(b.rules().contains(&rule), !soft, "{rule:?} {scope}");
        }
        // A sibling whose name starts the same way is another folder.
        for scope in [format!("{parent}2"), parent[..parent.len() - 1].to_string()] {
            let mut b = Bench::ignoring(rule, folder(&scope));
            trigger(&mut b, rule, file, true);
            assert!(b.rules().contains(&rule), "{rule:?} {scope}");
        }
    }
}

#[test]
fn an_autostart_is_ignored_only_as_that_entry_with_that_command() {
    for (rule, item) in [
        (AutostartUnsigned, entry("n", TEMP, TEMP)),
        (AutostartHiddenInterpreter, entry("n", HIDDEN, PS)),
    ] {
        let renamed = AutostartEntry {
            name: "m".into(),
            ..item.clone()
        };
        let moved = AutostartEntry {
            location: r"HKLM\Run".into(),
            ..item.clone()
        };
        let changed = AutostartEntry {
            command: format!("{} x", item.command),
            ..item.clone()
        };
        let recased = AutostartEntry {
            command: item.command.to_uppercase(),
            ..item.clone()
        };
        let exact = IgnoreScope::Autostart(item.clone());
        let cases = [
            ("same", rule, exact.clone(), &item, false),
            ("case", rule, exact.clone(), &recased, false),
            ("name", rule, exact.clone(), &renamed, true),
            ("location", rule, exact.clone(), &moved, true),
            ("command", rule, exact.clone(), &changed, true),
            ("rule", UnsignedUnusualFolder, exact, &item, true),
            ("folder", rule, folder(r"C:\"), &item, true),
        ];
        for (case, ignored_rule, scope, seen, fires) in cases {
            let mut b = Bench::ignoring(ignored_rule, scope);
            b.facts(TEMP, Unsigned);
            b.autostart(Change::Added, seen);
            assert_eq!(b.rules().contains(&rule), fires, "{rule:?} {case}");
        }
    }
}

#[test]
fn an_exclusion_is_ignored_only_as_that_exclusion() {
    for (rule, value) in [
        (DefenderNarrowExclusion, r"C:\Tools\dir"),
        (DefenderWeakened, r"C:\Users"),
    ] {
        let scope = |kind, value: &str| IgnoreScope::Exclusion {
            kind,
            value: value.into(),
        };
        let path_kind = ExclusionKind::Path;
        let cases = [
            ("same", rule, scope(path_kind, value), false),
            ("case", rule, scope(path_kind, &value.to_uppercase()), false),
            ("value", rule, scope(path_kind, r"C:\Tools\other"), true),
            ("kind", rule, scope(ExclusionKind::Process, value), true),
            ("rule", RecurringDetection, scope(path_kind, value), true),
            ("folder", rule, folder(r"C:\"), true),
        ];
        for (case, ignored_rule, scope, fires) in cases {
            let mut b = Bench::ignoring(ignored_rule, scope);
            b.exclusion(Change::Added, value, &[]);
            assert_eq!(b.rules().contains(&rule), fires, "{rule:?} {case}");
        }
    }
}

#[test]
fn disabled_defender_and_recurring_detections_cannot_be_ignored() {
    for scope in [file_scope(ROOT), folder(r"C:\")] {
        let mut b = Bench::ignoring(DefenderWeakened, scope.clone());
        b.defender(false, false);
        assert_eq!(b.rules(), [DefenderWeakened]);

        let mut b = Bench::ignoring(RecurringDetection, scope);
        for _ in 0..3 {
            b.send(EventKind::DefenderDetection {
                threat: "t".into(),
                target: Some(ROOT.into()),
            });
        }
        assert_eq!(b.rules(), [RecurringDetection]);
    }
}

#[test]
fn an_ignored_clue_does_not_raise_the_level() {
    for (ignored, left) in [
        (UnsignedUnusualFolder, YaraMatch),
        (YaraMatch, UnsignedUnusualFolder),
    ] {
        let mut b = Bench::ignoring(ignored, file_scope(TEMP));
        b.run(None, TEMP, Unsigned);
        b.yara(TEMP, Weight::Medium);
        assert_eq!(b.rules(), [left]);
        let level = if left == YaraMatch { Review } else { Info };
        assert_eq!(b.only().level, level);
    }
}

#[test]
fn an_ignored_shell_clue_does_not_make_the_shell_join_what_it_starts() {
    for (ignore, findings) in [(false, 1), (true, 2)] {
        let mut b = if ignore {
            Bench::ignoring(SuspiciousPowershell, file_scope(EXPLORER))
        } else {
            Bench::new()
        };
        let explorer = b.run(None, EXPLORER, Microsoft);
        b.facts(PS, Microsoft);
        let shell = b.start(Some(explorer), PS, HIDDEN);
        b.run(Some(shell), TEMP, Unsigned);
        b.run(Some(shell), r"C:\Users\u\Downloads\b.exe", Unsigned);
        assert_eq!(b.live.len(), findings, "ignored {ignore}: {:#?}", b.live);
    }
}

#[test]
fn a_new_ignore_list_applies_to_later_clues_only() {
    let other = r"C:\Users\u\Downloads\b.exe";
    let mut b = Bench::new();
    b.run(None, TEMP, Unsigned);
    b.engine.set_ignored(vec![IgnoreEntry {
        rule: UnsignedUnusualFolder,
        scope: folder(r"C:\Users\u"),
    }]);
    b.run(None, other, Unsigned);
    assert_eq!(b.rules(), [UnsignedUnusualFolder]);
    b.yara(TEMP, Weight::Medium);
    assert_eq!(b.rules(), [YaraMatch, UnsignedUnusualFolder]);
    b.engine.set_ignored(vec![]);
    b.run(None, other, Unsigned);
    assert_eq!(
        b.rules(),
        [YaraMatch, UnsignedUnusualFolder, UnsignedUnusualFolder]
    );
}

// ------------------------------------------------------------------------------- unresolved paths

#[test]
fn a_path_with_dot_dot_is_never_inside_windows_or_program_files() {
    // Could name anything, so it is neither trusted as a Windows file...
    let mut b = Bench::new();
    let fake = r"C:\Windows\..\Tools\svchost.exe";
    b.run(None, fake, Unsigned);
    assert_eq!(b.rules(), [SystemNameImitation]);

    let mut b = Bench::new();
    let tool = r"C:\Program Files\..\Tools\a.exe";
    b.facts(tool, Unsigned);
    b.autostart(Change::Added, &entry("n", tool, tool));
    assert_eq!(b.rules(), [AutostartUnsigned]);

    // ...nor moved away, since it could just as well be one.
    for file in [
        r"C:\Windows\..\Tools\a.exe",
        r"C:\Tools\..\Windows\a.exe",
        "c:/tools/../windows/a.exe",
    ] {
        let mut b = Bench::new();
        let process = b.run(None, file, Unsigned);
        b.known(file);
        expect(file, &b, High, &[kill(process)]);
    }

    let mut b = Bench::new();
    let critical = r"C:\Users\..\Windows\System32\lsass.exe";
    b.run(None, critical, Unsigned);
    assert!(!b.rules().is_empty());
    assert!(b.actions().is_empty(), "{:#?}", b.actions());

    // An ignored folder does not cover a path that may lead out of it.
    let mut b = Bench::ignoring(YaraMatch, folder(r"C:\Tools"));
    let escaping = r"C:\Tools\..\Other\a.exe";
    b.run(None, escaping, trusted());
    b.yara(escaping, Weight::Medium);
    assert_eq!(b.rules(), [YaraMatch]);
}

// ------------------------------------------------------------------------- another antivirus

#[test]
fn another_antivirus_taking_over_withdraws_enabling_defender() {
    let mut b = Bench::new();
    b.defender(false, false);
    let id = b.only().id;
    b.defender(false, true);
    assert_eq!(b.only().id, id);
    assert!(b.actions().is_empty(), "{:#?}", b.actions());
    // Should it leave again, Defender off is news once more.
    b.defender(false, false);
    assert_eq!(b.only().id, id);
    assert_eq!(b.actions(), [Action::EnableDefender]);
}

// ------------------------------------------------------------------------ facts after the clue

#[test]
fn an_ignored_program_is_recognised_when_its_facts_arrive_late() {
    for (rule, parent, child, command) in [
        (SuspiciousPowershell, ROOT, PS, HIDDEN),
        (DocumentSpawnsInterpreter, WORD, CMD, ""),
    ] {
        let mut b = Bench::ignoring(rule, file_scope(parent));
        let starter = b.start(None, parent, "");
        b.start(Some(starter), child, command);
        let id = b.only().id;
        assert!(!b.actions().is_empty(), "{rule:?}");
        b.facts(parent, trusted());
        assert_eq!(b.only().id, id);
        assert!(b.actions().is_empty(), "{rule:?}: {:#?}", b.actions());
    }

    // The same for a clue about the program's own file.
    let mut b = Bench::ignoring(YaraMatch, file_scope(ROOT));
    b.start(None, ROOT, "");
    b.yara(ROOT, Weight::Medium);
    b.facts(ROOT, Unsigned);
    assert!(b.actions().is_empty(), "{:#?}", b.actions());

    // And for a parent whose start is only reported after its child's.
    let mut b = Bench::ignoring(SuspiciousPowershell, folder(r"C:\Tools"));
    let starter = ProcessKey {
        pid: 9,
        started: Timestamp(T0),
    };
    b.start(Some(starter), PS, HIDDEN);
    b.send(started(starter, None, path(ROOT), ""));
    assert!(b.actions().is_empty(), "{:#?}", b.actions());
}

#[test]
fn a_clue_found_to_be_ignored_leaves_a_finding_that_has_others() {
    let mut b = Bench::ignoring(SuspiciousPowershell, file_scope(ROOT));
    let starter = b.start(None, ROOT, "");
    let shell = b.start(Some(starter), PS, HIDDEN);
    b.exclusion(Change::Added, r"C:\", &[shell]);
    b.facts(ROOT, trusted());
    assert_eq!(b.rules(), [DefenderWeakened]);
    expect("rest", &b, High, &[remove_exclusion(r"C:\")]);
}

#[test]
fn a_list_replaced_later_does_not_reach_back_when_facts_arrive() {
    let mut b = Bench::new();
    let starter = b.run(None, ROOT, trusted());
    b.start(Some(starter), PS, HIDDEN);
    b.engine.set_ignored(vec![IgnoreEntry {
        rule: SuspiciousPowershell,
        scope: file_scope(ROOT),
    }]);
    b.facts(ROOT, Unsigned);
    assert!(!b.actions().is_empty());
}

// ------------------------------------------------------------------------------ group limits

#[test]
fn many_harmless_copies_do_not_hide_the_real_program() {
    let mut b = Bench::new();
    let root = b.run(None, ROOT, trusted());
    let shell = b.start(Some(root), PS, HIDDEN);
    let copy = r"C:\Users\u\Downloads\copy.exe";
    b.facts(copy, Unsigned);
    for _ in 0..150 {
        b.start(Some(shell), copy, "");
    }
    let real = r"C:\Users\u\Downloads\real.exe";
    let process = b.run(Some(shell), real, Unsigned);
    let finding = b.only();
    assert_eq!(finding.clues.len(), 100);
    assert!(finding.programs.iter().any(|p| p.process == process));
    assert!(finding.actions.contains(&quarantine(real)));
    assert!(finding.actions.contains(&kill(process)));
}

#[test]
fn a_new_exclusion_enters_a_full_group() {
    let mut b = Bench::new();
    let root = b.run(None, ROOT, Unsigned);
    for index in 0..=100 {
        b.exclusion(Change::Added, &format!(r"C:\Tools\d{index}"), &[root]);
    }
    let finding = b.only();
    assert_eq!(finding.clues.len(), 100);
    let holds = |value: &str| {
        finding.clues.iter().any(|clue| {
            matches!(&clue.subject, tripwarden_core::Subject::Exclusion { value: v, .. } if v == value)
        })
    };
    assert!(holds(r"C:\Tools\d100"));
    assert!(!holds(r"C:\Tools\d0"), "the oldest of the weakest goes");
}

#[test]
fn a_group_keeps_the_only_clue_of_each_rule() {
    let mut b = Bench::new();
    let root = b.run(None, ROOT, trusted());
    let shell = b.start(Some(root), PS, HIDDEN);
    for index in 0..150 {
        b.run(
            Some(root),
            &format!(r"C:\Users\u\Downloads\{index}.exe"),
            Unsigned,
        );
    }
    // The medium clue is older than every weak one and outlives them.
    assert_eq!(b.only().level, High);
    assert!(b.only().programs.iter().any(|p| p.process == shell));
}

#[test]
fn a_family_of_two_thousand_processes_keeps_all_its_clues() {
    let mut b = Bench::new();
    let root = b.run(None, ROOT, trusted());
    let mut latest = None;
    // A hundred clues, each at the end of its own line of twenty processes: all one family.
    for _ in 0..100 {
        let mut parent = root;
        for _ in 0..19 {
            parent = b.start(Some(parent), r"C:\Tools\step.exe", "");
        }
        latest = Some(b.start(Some(parent), PS, HIDDEN));
    }
    let finding = b.only();
    // A group holds a thousand processes: it gives up those that no clue is about.
    assert_eq!(finding.clues.len(), 100);
    assert!(finding.programs.iter().any(|p| Some(p.process) == latest));
}

#[test]
fn the_file_of_a_configured_separator_is_not_quarantined() {
    let mut b = Bench::with(Config {
        separators: vec![path(TEMP)],
        ..Config::default()
    });
    let item = entry("n", TEMP, TEMP);
    b.facts(TEMP, Unsigned);
    b.autostart(Change::Added, &item);
    assert_eq!(b.actions(), [Action::RemoveAutostart(item)]);
}

#[test]
fn listing_the_program_that_started_powershell_proposes_nothing_about_it() {
    for (parent, signature) in [(ROOT, Unsigned), (ROOT, Invalid), (CMD, Microsoft)] {
        let mut b = Bench::new();
        let starter = b.run(None, parent, signature);
        b.facts(PS, Microsoft);
        let shell = b.start(Some(starter), PS, HIDDEN);
        let finding = b.only();
        let listed: Vec<_> = finding
            .programs
            .iter()
            .map(|program| (program.process, program.suspected))
            .collect();
        assert_eq!(listed, [(starter, false), (shell, false)], "{parent}");
        assert_eq!(finding.actions, [kill(shell)], "{parent}");
    }
}

// --- A file behind a link between folders -------------------------------------------------------

const LINKED: &str = r"C:\Users\u\Links\a.exe";

fn behind(link: WinPath, real: WinPath, content: Sha256) -> EventKind {
    let mut read = facts(link, Some(content), Some(Unsigned));
    if let EventKind::FileFacts { facts } = &mut read {
        facts.real_path = Some(Box::new(real));
    }
    read
}

#[test]
fn a_file_behind_a_link_is_quarantined_where_it_is() {
    let real = r"D:\Store\a.exe";
    let mut b = Bench::new();
    b.send(behind(path(LINKED), path(real), sha(real)));
    let item = entry("n", LINKED, LINKED);
    b.autostart(Change::Added, &item);
    b.send(analysis(path(LINKED), Some(sha(real)), None, true));
    let found = b.live.values().next().unwrap();
    assert_eq!(
        found.actions,
        [quarantine(real), Action::RemoveAutostart(item)]
    );
    // Both are said before the user confirms.
    assert_eq!(found.files[0].path, path(LINKED));
    assert_eq!(found.files[0].real_path, Some(Box::new(path(real))));
}

fn quarantines(b: &Bench) -> Vec<Action> {
    let actions = b.actions().into_iter();
    actions
        .filter(|action| matches!(action, Action::Quarantine { .. }))
        .collect()
}

#[test]
fn a_link_does_not_offer_the_file_of_somebody_else() {
    // Anybody can link a folder of theirs to one of another user, and start what is there: where
    // the link is, and that nobody signed the file, says nothing against the file.
    let real = r"D:\Other\tool.exe";
    let mut b = Bench::new();
    b.send(behind(path(LINKED), path(real), sha(real)));
    let item = entry("n", LINKED, LINKED);
    b.autostart(Change::Added, &item);
    assert_eq!(b.actions(), [Action::RemoveAutostart(item)]);
    let program = b.start(None, LINKED, "");
    b.start(Some(program), PS, HIDDEN);
    assert_eq!(quarantines(&b), []);
    // What is in it does, also when it is one rule of weight only.
    for (yara, known) in [(None, true), (Some(Weight::Weak), false)] {
        let mut b = Bench::new();
        b.send(behind(path(LINKED), path(real), sha(real)));
        b.autostart(Change::Added, &entry("n", LINKED, LINKED));
        b.send(analysis(path(LINKED), Some(sha(real)), yara, known));
        assert_eq!(quarantines(&b), [quarantine(real)], "{yara:?}");
    }
}

#[test]
fn what_was_behind_a_link_says_nothing_of_what_is_there_now() {
    // Malware behind the link first, then the file of somebody else.
    let (bad, other) = (r"D:\Mine\tool.exe", r"D:\Other\tool.exe");
    for runs in [false, true] {
        let mut b = Bench::new();
        b.send(behind(path(LINKED), path(bad), sha(bad)));
        b.autostart(Change::Added, &entry("n", LINKED, LINKED));
        let program = runs.then(|| b.start(None, LINKED, ""));
        b.send(analysis(path(LINKED), Some(sha(bad)), None, true));
        assert_eq!(quarantines(&b), [quarantine(bad)], "{runs}");
        b.now += 600_000;
        b.send(behind(path(LINKED), path(other), sha(other)));
        assert!(!quarantines(&b).contains(&quarantine(other)), "{runs}");
        // Read, and nothing found in it. Something else has the finding told again.
        b.send(analysis(path(LINKED), Some(sha(other)), None, false));
        b.start(program, PS, HIDDEN);
        assert!(!quarantines(&b).contains(&quarantine(other)), "{runs}");
    }
}

#[test]
fn a_program_started_before_the_link_moved_is_not_the_bad_one() {
    // The file of somebody else is started through the link, which then leads to malware.
    let (other, bad) = (r"D:\Other\tool.exe", r"D:\Mine\tool.exe");
    let mut b = Bench::new();
    b.send(behind(path(LINKED), path(other), sha(other)));
    b.start(None, LINKED, "");
    b.now += 600_000;
    b.send(behind(path(LINKED), path(bad), sha(bad)));
    b.send(analysis(path(LINKED), Some(sha(bad)), None, true));
    assert_eq!(b.live.len(), 1);
    assert!(!quarantines(&b).contains(&quarantine(other)));
}

#[test]
fn a_bad_file_behind_a_link_that_cannot_be_read_any_more_is_still_bad() {
    let real = r"D:\Store\a.exe";
    let mut b = Bench::new();
    b.send(behind(path(LINKED), path(real), sha(real)));
    b.autostart(Change::Added, &entry("n", LINKED, LINKED));
    b.send(analysis(path(LINKED), Some(sha(real)), None, true));
    // Held by whoever does not want it read, with no content and then with nothing found.
    for (content, known) in [(None, false), (None, true), (Some(sha(real)), false)] {
        b.send(analysis(path(LINKED), content, None, known));
        b.start(None, LINKED, "");
        assert_eq!(quarantines(&b), [quarantine(real)], "{content:?} {known}");
    }
}

#[test]
fn behind_links_each_file_answers_for_what_is_in_it() {
    // Both found by a rule, which the user ignores for the first.
    let (first, second) = (r"C:\Users\u\Links\a.exe", r"C:\Users\u\Links\b.exe");
    let (real_first, real_second) = (r"D:\Store\a.exe", r"D:\Store\b.exe");
    let scope = IgnoreScope::File {
        path: path(first),
        sha256: sha(real_first),
    };
    for run in [false, true] {
        let mut b = Bench::ignoring(YaraMatch, scope.clone());
        b.send(behind(path(first), path(real_first), sha(real_first)));
        b.send(behind(path(second), path(real_second), sha(real_second)));
        // In one finding, because one program wrote both entries or started one from the other.
        let writer = b.start(None, if run { first } else { ROOT }, "");
        if run {
            b.start(Some(writer), second, "");
        }
        for (name, file) in [("n", first), ("m", second)] {
            b.send(EventKind::Autostart {
                change: Change::Added,
                entry: entry(name, file, file),
                suspects: vec![writer],
            });
        }
        let medium = Some(Weight::Medium);
        b.send(analysis(path(first), Some(sha(real_first)), medium, false));
        b.send(analysis(
            path(second),
            Some(sha(real_second)),
            medium,
            false,
        ));
        b.only();
        assert_eq!(quarantines(&b), [quarantine(real_second)], "{run}");
    }
}

#[test]
fn a_clue_about_the_place_behind_a_link_offers_no_quarantine() {
    let link = r"C:\Users\u\AppData\Local\Temp\j\tool.exe";
    let real = r"D:\Other\tool.exe";
    // A rule finds something in it, which the user ignores: the place alone is left.
    let scope = IgnoreScope::File {
        path: path(link),
        sha256: sha(real),
    };
    let mut b = Bench::ignoring(YaraMatch, scope);
    b.send(behind(path(link), path(real), sha(real)));
    let program = b.start(None, link, "");
    b.send(analysis(
        path(link),
        Some(sha(real)),
        Some(Weight::Medium),
        false,
    ));
    b.start(Some(program), PS, HIDDEN);
    let rules: Vec<RuleId> = b.only().clues.iter().map(|clue| clue.rule).collect();
    assert_eq!(rules, [UnsignedUnusualFolder, SuspiciousPowershell]);
    assert_eq!(quarantines(&b), []);
}

#[test]
fn neither_path_of_a_file_behind_a_link_may_be_a_protected_one() {
    let lossy = WinPath {
        text: "D:\\Store\\x\u{fffd}.exe".into(),
        lossy: true,
    };
    let volume = r"\\?\Volume{0a1b2c3d-0000-0000-0000-100000000000}\a.exe";
    let free = || path(r"D:\Store\a.exe");
    let cases = [
        (path(LINKED), path(r"C:\Windows\System32\a.exe")),
        (path(LINKED), path(r"D:\Store\..\a.exe")),
        (path(LINKED), path(TEMP)),
        (path(LINKED), lossy),
        // A name that a disk has only while it is mounted there, and one on another PC.
        (path(LINKED), path(volume)),
        (path(LINKED), path(r"\\server\share\a.exe")),
        (path(LINKED), path(r"\\?\D:\Store\a.exe")),
        (path(r"C:\Windows\Temp\x\a.exe"), free()),
        (path(TEMP), free()),
    ];
    for (link, real) in cases {
        let case = format!("{} {}", link.text, real.text);
        let mut b = Bench::with(Config {
            separators: vec![path(TEMP)],
            ..Config::default()
        });
        b.send(behind(link.clone(), real, sha(LINKED)));
        let item = entry("n", &link.text, &link.text);
        b.autostart(Change::Added, &item);
        b.send(analysis(link.clone(), Some(sha(LINKED)), None, true));
        assert_eq!(b.actions(), [Action::RemoveAutostart(item)], "{case}");
    }
}

#[test]
fn a_critical_process_run_through_a_link_is_not_terminated() {
    for (real, stopped) in [
        (r"C:\Windows\System32\lsass.exe", false),
        (r"D:\Store\lsass.exe", true),
    ] {
        let link = r"C:\Users\u\Links\lsass.exe";
        let mut b = Bench::new();
        b.send(behind(path(link), path(real), sha(real)));
        b.start(None, link, "");
        b.send(analysis(path(link), Some(sha(real)), None, true));
        let ends = |action: &Action| matches!(action, Action::TerminateProcess(_));
        assert_eq!(b.actions().iter().any(ends), stopped, "{real}");
    }
}

#[test]
fn a_link_that_leads_elsewhere_changes_where_the_same_content_is_taken() {
    let (first, second) = (r"D:\First\a.exe", r"D:\Second\a.exe");
    // Read again at once, or when it no longer tells which file was started.
    for (clue_first, wait) in [(true, 0), (false, 0), (true, 600_000), (false, 600_000)] {
        let mut b = Bench::new();
        let content = sha(LINKED);
        b.send(behind(path(LINKED), path(first), content));
        b.start(None, LINKED, "");
        let known = analysis(path(LINKED), Some(content), None, true);
        if clue_first {
            b.send(known.clone());
        }
        b.now += wait;
        b.send(behind(path(LINKED), path(second), content));
        b.send(known);
        let taken: Vec<Action> = b
            .actions()
            .into_iter()
            .filter(|action| matches!(action, Action::Quarantine { .. }))
            .collect();
        let expected = Action::Quarantine {
            path: path(second),
            sha256: content,
        };
        assert_eq!(taken, [expected], "{clue_first} {wait}");
    }
}

#[test]
fn a_separator_run_through_a_link_is_left_alone() {
    let real = r"D:\Store\a.exe";
    for separator in [LINKED, real] {
        let mut b = Bench::with(Config {
            separators: vec![path(separator)],
            ..Config::default()
        });
        b.send(behind(path(LINKED), path(real), sha(real)));
        b.start(None, LINKED, "");
        b.send(analysis(path(LINKED), Some(sha(real)), None, true));
        assert_eq!(b.live.len(), 1, "{separator}");
        assert_eq!(b.actions(), [], "{separator}");
    }
}
