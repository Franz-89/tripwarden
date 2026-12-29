//! What the terminal prints of actions and of ignored things, word for word: `terminal.txt` was
//! written by the terminal itself, before the window came to share its lines.

use std::fmt::Write;

use tripwarden_cli::{COMMAND_CHARS, NAME_CHARS, shown};
use tripwarden_core::{
    Action, AutostartEntry, AutostartKind, Browser, BrowserExtension, BrowserShortcut, Clue,
    ExclusionKind, ExtensionSource, FileFacts, Finding, HostsEntry, IgnoreScope, Level, ProcessKey,
    Program, ProxyKind, ProxySetting, RuleId, Sha256, Signature, Subject, Timestamp, Unexamined,
    UserScope, Weight, WinPath,
};
use tripwarden_view::lines::{Style, scope};

/// The lines as `tripwarden` asks for them.
fn action_lines(action: &Action, finding: Option<&Finding>) -> Vec<String> {
    style().action(action, finding).into_text()
}

fn scope_lines(scope: &IgnoreScope) -> Vec<String> {
    style().scope(scope).into_text()
}

fn style() -> Style<'static> {
    Style::terminal(&|text| shown(text, NAME_CHARS), &|text| {
        shown(text, COMMAND_CHARS)
    })
}

const HOSTILE: &str = "C:\\Users\\user\\a\u{202e}fdp.exe\nfile: b\u{1b}[2J";

fn key(pid: u32) -> ProcessKey {
    ProcessKey {
        pid,
        started: Timestamp(1_700_000_000_000 + i64::from(pid) * 1_000),
    }
}

fn facts(path: &str, real: Option<&str>, content: Option<u8>) -> FileFacts {
    FileFacts {
        path: WinPath::new(path),
        real_path: real.map(|real| Box::new(WinPath::new(real))),
        sha256: content.map(|byte| Sha256([byte; 32])),
        signature: None,
        from_internet: None,
        hidden: None,
        unexamined: None,
    }
}

fn lossy(text: &str) -> WinPath {
    WinPath {
        text: text.into(),
        lossy: true,
    }
}

fn program(pid: u32, image: Option<WinPath>, command: Option<&str>, omitted: u32) -> Program {
    Program {
        process: key(pid),
        parent: Some(key(pid + 1)),
        facts: image
            .as_ref()
            .map(|image| facts(&image.text, None, Some(7))),
        image,
        command_line: command.map(Into::into),
        command_omitted: omitted,
        suspected: false,
    }
}

fn entry(kind: AutostartKind, target: Option<WinPath>) -> AutostartEntry {
    AutostartEntry {
        kind,
        location: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
        name: "Demo".into(),
        command: r#""C:\Users\user\net\proxy.exe" -x"#.into(),
        target,
    }
}

fn shortcut() -> BrowserShortcut {
    BrowserShortcut {
        path: WinPath::new(r"C:\Users\Public\Desktop\Chrome.lnk"),
        target: WinPath::new(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        arguments: "--no-sandbox".into(),
        scope: UserScope::Machine,
    }
}

fn proxy(kind: ProxyKind, local_program: Option<WinPath>, scope: UserScope) -> ProxySetting {
    ProxySetting {
        kind,
        value: "127.0.0.1:8080".into(),
        local_program,
        scope,
    }
}

fn hosts_line() -> HostsEntry {
    HostsEntry {
        address: "192.0.2.7".into(),
        host: "update.invalid".into(),
    }
}

/// A program for each way of knowing one, some files behind links, and a proxy served by two.
fn finding() -> Finding {
    let long = format!("a.exe {}", "x".repeat(3_000));
    let image = |text: &str| Some(WinPath::new(text));
    Finding {
        id: 3,
        level: Level::Review,
        clues: Vec::new(),
        programs: vec![
            program(1, image(r"C:\Users\user\a.exe"), Some("a.exe -x"), 0),
            program(2, image(HOSTILE), Some(HOSTILE), 1),
            program(3, Some(lossy("C:\\b\u{fffd}.exe")), Some(&long), 3_208),
            program(4, image(r"C:\Users\user\net\proxy.exe"), None, 0),
            program(5, None, Some("only a command"), 0),
            program(6, None, None, 0),
        ],
        files: vec![
            facts(r"C:\link\c.exe", Some(r"D:\real\c.exe"), Some(8)),
            facts(r"C:\LINK\C.exe", Some(r"D:\real\c.exe"), Some(8)),
            facts(r"C:\other\c.exe", Some(r"D:\real\c.exe"), Some(8)),
            facts(r"C:\Users\user\plain.exe", None, None),
            facts(r"D:\root.exe", None, Some(9)),
            FileFacts {
                signature: Some(Signature::Unsigned),
                unexamined: Some(Unexamined::Held),
                ..facts(r"C:\link\held.exe", Some(r"D:\held.exe"), Some(0xab))
            },
        ],
        actions: Vec::new(),
        proxy_programs: vec![WinPath::new(r"C:\Users\user\net\proxy.exe")],
        supersedes: Vec::new(),
    }
}

fn actions() -> Vec<Action> {
    let mut actions: Vec<Action> = (1..=7)
        .map(|pid| Action::TerminateProcess(key(pid)))
        .collect();
    let quarantine = |path| Action::Quarantine {
        path,
        sha256: Sha256([0xab; 32]),
    };
    actions.push(Action::TerminateProcess(ProcessKey {
        pid: 8,
        started: Timestamp(i64::MAX),
    }));
    actions.push(quarantine(WinPath::new(r"D:\real\c.exe")));
    actions.push(quarantine(WinPath::new(r"C:\Users\user\net\proxy.exe")));
    actions.push(quarantine(lossy(HOSTILE)));
    actions.push(quarantine(WinPath::new(format!(
        r"C:\{}\{}.exe",
        "a".repeat(700),
        " ".repeat(90)
    ))));
    for kind in [
        AutostartKind::RunKey,
        AutostartKind::StartupFolder,
        AutostartKind::ScheduledTask,
        AutostartKind::Service,
        AutostartKind::WmiSubscription,
        AutostartKind::Winlogon,
    ] {
        actions.push(Action::RemoveAutostart(entry(kind, None)));
    }
    actions.push(Action::RemoveAutostart(entry(
        AutostartKind::RunKey,
        Some(WinPath::new(r"C:\Users\user\net\proxy.exe")),
    )));
    actions.push(Action::RemoveAutostart(AutostartEntry {
        kind: AutostartKind::Service,
        location: HOSTILE.into(),
        name: HOSTILE.into(),
        command: "y ".repeat(2_000),
        target: Some(lossy(HOSTILE)),
    }));
    for kind in [
        ExclusionKind::Path,
        ExclusionKind::Extension,
        ExclusionKind::Process,
    ] {
        actions.push(Action::RemoveExclusion {
            kind,
            value: HOSTILE.into(),
        });
    }
    actions.push(Action::EnableDefender);
    actions.push(quarantine(WinPath::new(r"D:\held.exe")));
    actions
}

fn subjects() -> Vec<Subject> {
    let user = UserScope::User("S-1-5-21-1-2-3-1001".into());
    let mut subjects: Vec<Subject> = (1..=7).map(|pid| Subject::Process(key(pid))).collect();
    let mut file = |path: &str| subjects.push(Subject::File(WinPath::new(path)));
    file(r"C:\link\c.exe");
    file(r"C:\Users\user\plain.exe");
    file(r"C:\Users\user\not told.exe");
    file(r"D:\root.exe");
    file(r"\\server\share\a.exe");
    file(r"C:\Users\user\..\..\Windows\a.exe");
    file("C:/Users/user/a.exe");
    file("a.exe");
    subjects.push(Subject::File(lossy("C:\\Users\\b\u{fffd}.exe")));
    subjects.push(Subject::Exclusion {
        kind: ExclusionKind::Path,
        value: r"C:\Users\user".into(),
    });
    subjects.push(Subject::Autostart(entry(AutostartKind::Service, None)));
    subjects.push(Subject::Defender);
    for (browser, source) in [
        (Browser::Chrome, ExtensionSource::Policy),
        (Browser::Edge, ExtensionSource::Registry),
        (Browser::Firefox, ExtensionSource::File),
    ] {
        subjects.push(Subject::Extension(BrowserExtension {
            browser,
            id: HOSTILE.into(),
            source,
            update_url: Some("https://update.invalid".into()),
            scope: user.clone(),
        }));
    }
    let served = Some(WinPath::new(r"C:\Users\user\net\proxy.exe"));
    subjects.push(Subject::Proxy(proxy(
        ProxyKind::Server,
        served,
        UserScope::Machine,
    )));
    subjects.push(Subject::Proxy(proxy(ProxyKind::Script, None, user)));
    subjects.push(Subject::Hosts(hosts_line()));
    subjects.push(Subject::Shortcut(shortcut()));
    subjects.push(Subject::Tripwarden);
    subjects
}

fn scopes() -> Vec<IgnoreScope> {
    let path = WinPath::new(r"C:\Users\user\a.exe");
    let mut scopes = vec![
        IgnoreScope::File {
            path: path.clone(),
            sha256: Sha256([0xcd; 32]),
        },
        IgnoreScope::Folder(lossy(r"C:\Users\user")),
    ];
    let clue = |subject| Clue {
        rule: RuleId::AutostartUnsigned,
        weight: Weight::Medium,
        at: Timestamp(0),
        subject,
        detail: None,
        change: None,
    };
    let subjects = subjects().into_iter();
    scopes.extend(subjects.filter_map(|subject| scope(&finding(), &clue(subject), false)));
    scopes
}

fn write(out: &mut String, title: &str, lines: &[String]) {
    writeln!(out, "# {title}").unwrap();
    for line in lines {
        assert!(!line.contains(['\n', '\r']), "{line:?}");
        writeln!(out, "{line}").unwrap();
    }
}

#[test]
fn the_terminal_prints_what_it_always_did() {
    let finding = finding();
    let mut out = String::new();
    for (number, action) in actions().iter().enumerate() {
        let alone = action_lines(action, None);
        write(&mut out, &format!("action {number} alone"), &alone);
        let known = action_lines(action, Some(&finding));
        write(&mut out, &format!("action {number} of a finding"), &known);
    }
    for (number, scope) in scopes().iter().enumerate() {
        write(&mut out, &format!("scope {number}"), &scope_lines(scope));
    }
    for (number, subject) in subjects().into_iter().enumerate() {
        for rule in [
            RuleId::DefenderWeakened,
            RuleId::DefenderNarrowExclusion,
            RuleId::KnownMalware,
            RuleId::SystemNameImitation,
            RuleId::DocumentSpawnsInterpreter,
            RuleId::AutostartHiddenInterpreter,
            RuleId::AbusedWindowsTool,
            RuleId::AutostartUnsigned,
            RuleId::SuspiciousPowershell,
            RuleId::YaraMatch,
            RuleId::UnsignedUnusualFolder,
            RuleId::RecurringDetection,
            RuleId::FindingsFlood,
            RuleId::UnexaminedProgram,
            RuleId::OutsideExtension,
            RuleId::UnsignedProxy,
            RuleId::HostsRedirect,
            RuleId::BrowserShortcut,
            RuleId::UnreadHosts,
            RuleId::UnreadFolder,
        ] {
            let mut can = Vec::new();
            for weight in [Weight::Weak, Weight::Medium, Weight::Strong] {
                let clue = Clue {
                    rule,
                    weight,
                    at: Timestamp(0),
                    subject: subject.clone(),
                    detail: None,
                    change: None,
                };
                for folder in [false, true] {
                    let Some(found) = scope(&finding, &clue, folder) else {
                        continue;
                    };
                    let kind = match found {
                        IgnoreScope::File { path, sha256 } => {
                            format!("file {:?} {sha256}", path.text)
                        }
                        IgnoreScope::Folder(path) => format!("folder {:?}", path.text),
                        _ => "itself".to_owned(),
                    };
                    can.push(format!("{weight:?}: {kind}"));
                }
            }
            if !can.is_empty() {
                write(&mut out, &format!("subject {number}, {rule:?}"), &can);
            }
        }
    }

    let expected = include_str!("terminal.txt");
    for (number, (line, expected)) in out.lines().zip(expected.lines()).enumerate() {
        assert_eq!(line, expected, "line {}", number + 1);
    }
    assert_eq!(out.lines().count(), expected.lines().count());
}
