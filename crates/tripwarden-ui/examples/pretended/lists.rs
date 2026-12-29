//! What is on the invented PC.
use super::now;
use tripwarden_core::{
    Action, AutostartEntry, AutostartKind, Change, Clue, ExclusionKind, FileFacts, Finding,
    IgnoreEntry, IgnoreScope, Level, ProcessKey, Program, RuleId, Sha256, Signature, Subject,
    Timestamp, Weight, WinPath,
};
use tripwarden_protocol::{Failure, IgnoredItem, Outcome, QuarantinedItem, Run, State, Step};

/// Findings with something of their own: two actions, a file behind a link, a path of 400
/// characters, a name made to deceive, a name in many scripts.
pub const HIGH: u64 = 9;
pub const LINKED: u64 = 8;
pub const LONG: u64 = 7;
pub const SPACES: u64 = 6;
pub const SCRIPTS: u64 = 10;

fn ago(minutes: i64) -> Timestamp {
    Timestamp(now().0 - minutes * 60_000)
}

fn facts(path: &str, real: Option<&str>, id: u64) -> FileFacts {
    FileFacts {
        path: WinPath::new(path),
        real_path: real.map(|path| Box::new(WinPath::new(path))),
        sha256: Some(Sha256([id as u8; 32])),
        signature: Some(Signature::Unsigned),
        from_internet: Some(true),
        hidden: None,
        unexamined: None,
    }
}

fn clue(rule: RuleId, weight: Weight, at: Timestamp, subject: Subject) -> Clue {
    Clue {
        rule,
        weight,
        at,
        subject,
        detail: None,
        change: None,
    }
}

fn blank(id: u64, level: Level, clues: Vec<Clue>) -> Finding {
    Finding {
        id,
        level,
        clues,
        programs: Vec::new(),
        files: Vec::new(),
        actions: Vec::new(),
        proxy_programs: Vec::new(),
        supersedes: Vec::new(),
    }
}

/// An unsigned program that ran from an unusual folder.
fn ran(id: u64, path: &str, real: Option<&str>, minutes: i64) -> Finding {
    let at = ago(minutes);
    let process = ProcessKey {
        pid: 4000 + id as u32,
        started: at,
    };
    let rule = RuleId::UnsignedUnusualFolder;
    let clues = vec![clue(rule, Weight::Weak, at, Subject::Process(process))];
    let facts = facts(path, real, id);
    let quarantine = Action::Quarantine {
        path: facts.on_disk().clone(),
        sha256: Sha256([id as u8; 32]),
    };
    Finding {
        programs: vec![Program {
            process,
            parent: None,
            image: Some(WinPath::new(path)),
            command_line: Some(format!("\"{path}\" --quiet")),
            command_omitted: 0,
            facts: Some(facts),
            suspected: false,
        }],
        actions: vec![Action::TerminateProcess(process), quarantine],
        ..blank(id, Level::Review, clues)
    }
}

fn exclusion(id: u64, level: Level, kind: ExclusionKind, value: &str, minutes: i64) -> Finding {
    let value = value.to_owned();
    let rule = match level {
        Level::High => RuleId::DefenderWeakened,
        _ => RuleId::DefenderNarrowExclusion,
    };
    let subject = Subject::Exclusion {
        kind,
        value: value.clone(),
    };
    let clue = Clue {
        change: Some(Change::Added),
        ..clue(rule, Weight::Strong, ago(minutes), subject)
    };
    Finding {
        actions: vec![Action::RemoveExclusion { kind, value }],
        ..blank(id, level, vec![clue])
    }
}

fn autostart(name: &str, target: &str) -> AutostartEntry {
    AutostartEntry {
        kind: AutostartKind::RunKey,
        location: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
        name: name.into(),
        command: format!("\"{target}\" /background"),
        target: Some(WinPath::new(target)),
    }
}

/// Known malware that starts with Windows.
fn known(id: u64, minutes: i64) -> Finding {
    let path = r"C:\Users\user\AppData\Roaming\Updater\winupd.exe";
    let entry = autostart("Windows Updater", path);
    let mut finding = ran(id, path, None, minutes);
    finding.level = Level::High;
    finding.clues.push(Clue {
        detail: Some("Trojan:Win32/Example.A".into()),
        ..clue(
            RuleId::KnownMalware,
            Weight::Strong,
            ago(minutes - 1),
            Subject::File(WinPath::new(path)),
        )
    });
    finding.clues.push(Clue {
        change: Some(Change::Added),
        ..clue(
            RuleId::AutostartUnsigned,
            Weight::Medium,
            ago(minutes - 2),
            Subject::Autostart(entry.clone()),
        )
    });
    finding.actions.insert(1, Action::RemoveAutostart(entry));
    finding
}

fn long_path() -> String {
    let mut path = String::from(r"C:\Users\user\Downloads");
    for n in 1.. {
        let next = format!(r"\cartella numero {n} di un archivio molto profondo");
        if path.len() + next.len() > 380 {
            break;
        }
        path += &next;
    }
    let rest = 400 - path.len() - r"\.exe".len();
    format!(r"{path}\{}.exe", "x".repeat(rest))
}

pub fn findings() -> Vec<(State, Finding)> {
    let demo = r"C:\Users\user\Desktop\demo.exe";
    vec![
        (
            State::Open,
            exclusion(
                1,
                Level::Info,
                ExclusionKind::Path,
                r"C:\Users\user\Projects",
                9000,
            ),
        ),
        (State::Dismissed, ran(3, demo, None, 8000)),
        (
            State::Resolved,
            exclusion(4, Level::High, ExclusionKind::Extension, ".dll", 4000),
        ),
        (
            State::Open,
            exclusion(5, Level::High, ExclusionKind::Extension, ".exe", 1500),
        ),
        (
            State::Open,
            ran(
                SPACES,
                "C:\\Users\\user\\Downloads\\Fattura  2026 .pdf          \u{a0}\u{202e}fdp.exe",
                None,
                900,
            ),
        ),
        (
            State::Open,
            ran(
                SCRIPTS,
                r"C:\Users\user\Downloads\发票 資料 請求書 청구서 счёт Τιμολόγιο فاتورة 😀🧾.exe",
                None,
                600,
            ),
        ),
        (State::Open, ran(LONG, &long_path(), None, 300)),
        (
            State::Open,
            ran(
                LINKED,
                r"C:\Users\user\Desktop\Strumenti\setup.exe",
                Some(r"D:\Archivio\Vecchio PC\Strumenti\setup.exe"),
                90,
            ),
        ),
        (State::Open, known(HIGH, 12)),
    ]
}

/// As the service does: a program that was ended, or Defender turned on, stays so.
pub fn can_undo(action: &Action) -> bool {
    !matches!(action, Action::TerminateProcess(_) | Action::EnableDefender)
}

fn step(action: Action, outcome: Outcome) -> Step {
    Step {
        can_undo: outcome == Outcome::Done && can_undo(&action),
        action,
        outcome: Some(outcome),
        undone: false,
    }
}

pub fn runs() -> Vec<Run> {
    let old = ran(3, r"C:\Users\user\Downloads\toolbar.exe", None, 8000);
    let [end, quarantine] = [0, 1].map(|at| old.actions[at].clone());
    let exclusion = Action::RemoveExclusion {
        kind: ExclusionKind::Extension,
        value: ".dll".into(),
    };
    let entry = autostart("Toolbar", r"C:\Users\user\Downloads\toolbar.exe");
    vec![
        Run {
            run: 1,
            finding: 2,
            at: ago(7900),
            steps: vec![
                step(end, Outcome::AlreadyGone),
                step(quarantine, Outcome::Done),
                step(
                    Action::RemoveAutostart(entry),
                    Outcome::Failed(Failure::Changed),
                ),
            ],
        },
        Run {
            run: 2,
            finding: 4,
            at: ago(3900),
            steps: vec![step(exclusion, Outcome::Done)],
        },
    ]
}

pub fn quarantine() -> Vec<QuarantinedItem> {
    let item = |item, path, minutes, size| QuarantinedItem {
        item,
        at: ago(minutes),
        finding: 2,
        path: WinPath::new(path),
        sha256: Sha256([item as u8; 32]),
        size,
    };
    vec![
        item(1, r"C:\Users\user\Downloads\toolbar.exe", 7900, 1_843_200),
        item(
            2,
            r"C:\Users\user\AppData\Local\Temp\7zS4C\setup helper.exe",
            7000,
            48_640,
        ),
    ]
}

pub fn ignored() -> Vec<IgnoredItem> {
    vec![IgnoredItem {
        item: 1,
        added: ago(20_000),
        entry: IgnoreEntry {
            rule: RuleId::UnsignedUnusualFolder,
            scope: IgnoreScope::Folder(WinPath::new(r"C:\Users\user\Projects")),
        },
    }]
}
