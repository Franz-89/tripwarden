//! What is asked before a decision, what is sent and what is told of it afterwards.

use serde_json::Value;
use tripwarden_core::{
    Action, AutostartEntry, AutostartKind, Browser, BrowserExtension, BrowserShortcut, Clue,
    ExclusionKind, ExtensionSource, FileFacts, Finding, HostsEntry, IgnoreEntry, IgnoreScope,
    Level, ProcessKey, Program, ProxyKind, ProxySetting, RuleId, Sha256, Signature, Subject,
    Timestamp, Unexamined, UserScope, Weight, WinPath,
};
use tripwarden_explain::Language;
use tripwarden_protocol::{
    ErrorCode, Failure, FindingView, IgnoreTarget, IgnoredItem, Outcome as Ending, Page,
    QuarantinedItem, Request, Response, Run, Setting, Settings, State, Status, Step, UndoResult,
};

use crate::tests::words::shown as window;
use crate::{
    Alert, Confirmation, Decision, Failed, Fresh, Outcome, Tone, confirmation, not_shown, outcome,
    read_fresh, request,
};

const LANGUAGES: [Language; 2] = [Language::Italian, Language::English];
const PROGRAM: &str = r"C:\Users\giulia\net\proxy.exe";

const SETTINGS: Settings = Settings {
    observe_only: false,
    full_script_logging: false,
    hash_lists: true,
    yara_rules: true,
};

fn key(pid: u32) -> ProcessKey {
    ProcessKey {
        pid,
        started: Timestamp(1_700_000_000_000),
    }
}

fn facts(path: &str, real: Option<&str>, unexamined: Option<Unexamined>) -> FileFacts {
    FileFacts {
        path: WinPath::new(path),
        real_path: real.map(|real| Box::new(WinPath::new(real))),
        sha256: Some(Sha256([7; 32])),
        signature: Some(Signature::Trusted {
            signer: "Demo".into(),
        }),
        from_internet: Some(true),
        hidden: Some(false),
        unexamined,
    }
}

fn entry() -> AutostartEntry {
    AutostartEntry {
        kind: AutostartKind::RunKey,
        location: r"HKCU\Run".into(),
        name: "Demo".into(),
        command: format!("{PROGRAM} -x"),
        target: Some(WinPath::new(PROGRAM)),
    }
}

/// One of each action, in the order they are defined in.
fn actions() -> Vec<Action> {
    vec![
        Action::TerminateProcess(key(12)),
        Action::Quarantine {
            path: WinPath::new(PROGRAM),
            sha256: Sha256([7; 32]),
        },
        Action::RemoveAutostart(entry()),
        Action::RemoveExclusion {
            kind: ExclusionKind::Path,
            value: r"C:\Users\giulia".into(),
        },
        Action::EnableDefender,
    ]
}

/// A clue about each kind of thing.
fn clues() -> Vec<Clue> {
    let user = || UserScope::User("S-1-5-21-1-2-3-1001".into());
    [
        (RuleId::UnsignedUnusualFolder, Subject::Process(key(12))),
        (
            RuleId::YaraMatch,
            Subject::File(WinPath::new(r"C:\link\c.exe")),
        ),
        (RuleId::AutostartUnsigned, Subject::Autostart(entry())),
        (
            RuleId::DefenderNarrowExclusion,
            Subject::Exclusion {
                kind: ExclusionKind::Process,
                value: PROGRAM.into(),
            },
        ),
        (RuleId::DefenderWeakened, Subject::Defender),
        (
            RuleId::OutsideExtension,
            Subject::Extension(BrowserExtension {
                browser: Browser::Edge,
                id: "abcdefghijklmnop".into(),
                source: ExtensionSource::Registry,
                update_url: Some("https://update.invalid".into()),
                scope: user(),
            }),
        ),
        (
            RuleId::UnsignedProxy,
            Subject::Proxy(ProxySetting {
                kind: ProxyKind::Script,
                value: "http://127.0.0.1/a.pac".into(),
                local_program: Some(WinPath::new(PROGRAM)),
                scope: user(),
            }),
        ),
        (
            RuleId::HostsRedirect,
            Subject::Hosts(HostsEntry {
                address: "192.0.2.7".into(),
                host: "bank.invalid".into(),
            }),
        ),
        (
            RuleId::BrowserShortcut,
            Subject::Shortcut(BrowserShortcut {
                path: WinPath::new(r"C:\Users\giulia\Desktop\Chrome.lnk"),
                target: WinPath::new(r"C:\chrome.exe"),
                arguments: "--no-sandbox".into(),
                scope: user(),
            }),
        ),
        (
            RuleId::UnreadHosts,
            Subject::HostsUnread(Unexamined::TooLarge),
        ),
        (
            RuleId::UnreadFolder,
            Subject::FolderUnread {
                location: WinPath::new(r"C:\Users\giulia\Start"),
                reason: Unexamined::Held,
            },
        ),
        (RuleId::FindingsFlood, Subject::Tripwarden),
    ]
    .map(|(rule, subject)| Clue {
        rule,
        weight: Weight::Medium,
        at: Timestamp(1_700_000_000_000),
        subject,
        detail: Some("Demo.Threat".into()),
        change: None,
    })
    .to_vec()
}

pub(crate) fn finding() -> Finding {
    Finding {
        id: 12,
        level: Level::High,
        clues: clues(),
        programs: vec![Program {
            process: key(12),
            parent: Some(key(4)),
            image: Some(WinPath::new(PROGRAM)),
            command_line: Some(format!("{PROGRAM} -run")),
            command_omitted: 3,
            facts: Some(facts(PROGRAM, None, None)),
            suspected: false,
        }],
        files: vec![facts(r"C:\link\c.exe", Some(r"D:\real\c.exe"), None)],
        actions: actions(),
        proxy_programs: vec![WinPath::new(PROGRAM)],
        supersedes: Vec::new(),
    }
}

fn fresh_finding(finding: Finding) -> Fresh {
    Fresh::Finding {
        view: Box::new(FindingView {
            revision: 7,
            state: State::Open,
            finding,
        }),
        settings: SETTINGS,
    }
}

pub(crate) fn run() -> Run {
    let steps = actions().into_iter().map(|action| Step {
        can_undo: !matches!(action, Action::TerminateProcess(_) | Action::EnableDefender),
        action,
        outcome: Some(Ending::Done),
        undone: false,
    });
    Run {
        run: 9,
        finding: 12,
        at: Timestamp(1_700_000_000_000),
        steps: steps.collect(),
    }
}

pub(crate) fn held() -> QuarantinedItem {
    QuarantinedItem {
        item: 5,
        at: Timestamp(1_700_000_000_000),
        finding: 12,
        path: WinPath::new(PROGRAM),
        sha256: Sha256([7; 32]),
        size: 1_234,
    }
}

fn ignored() -> IgnoredItem {
    IgnoredItem {
        item: 4,
        added: Timestamp(1_700_000_000_000),
        entry: IgnoreEntry {
            rule: RuleId::UnsignedUnusualFolder,
            scope: IgnoreScope::Folder(WinPath::new(r"C:\Users\giulia\net")),
        },
    }
}

fn act(actions: &[u32]) -> Decision {
    Decision::Act {
        finding: 12,
        revision: 7,
        actions: actions.to_vec(),
    }
}

fn undo(steps: &[u32]) -> Decision {
    Decision::Undo {
        run: 9,
        steps: steps.to_vec(),
    }
}

fn ignore(clue: u32, target: IgnoreTarget) -> Decision {
    Decision::Ignore {
        finding: 12,
        revision: 7,
        clue,
        target,
    }
}

const DISMISS: Decision = Decision::Dismiss {
    finding: 12,
    revision: 7,
};

/// Decisions of every kind, some of which cannot be carried out.
fn decisions() -> Vec<Decision> {
    let mut decisions = vec![
        act(&[0]),
        act(&[0, 1, 2, 3, 4]),
        act(&[4, 9]),
        act(&[]),
        DISMISS,
        Decision::Unignore { item: 4 },
        undo(&[0]),
        undo(&[1]),
        undo(&[0, 1, 2, 3, 4]),
        undo(&[9]),
        undo(&[]),
        Decision::Restore { item: 5 },
        Decision::Delete { item: 5 },
    ];
    for clue in 0..=12 {
        decisions.push(ignore(clue, IgnoreTarget::Item));
        decisions.push(ignore(clue, IgnoreTarget::Folder));
    }
    for on in [true, false] {
        decisions.extend([
            Decision::Set(Setting::ObserveOnly(on)),
            Decision::Set(Setting::FullScriptLogging(on)),
            Decision::Set(Setting::HashLists(on)),
            Decision::Set(Setting::YaraRules(on)),
        ]);
    }
    decisions
}

/// Everything that may have been read, also for another decision than the one made.
fn all_fresh() -> Vec<Fresh> {
    let mut all = vec![
        Fresh::Run(run()),
        Fresh::Run(Run { run: 8, ..run() }),
        Fresh::Quarantined(held()),
        Fresh::Quarantined(QuarantinedItem { item: 6, ..held() }),
        Fresh::Ignored(ignored()),
        Fresh::Ignored(IgnoredItem {
            item: 3,
            ..ignored()
        }),
        Fresh::Settings(SETTINGS),
        Fresh::Settings(Settings {
            observe_only: true,
            ..SETTINGS
        }),
        Fresh::Missing,
        Fresh::Refused(ErrorCode::Busy),
        fresh_finding(Finding {
            id: 13,
            ..finding()
        }),
    ];
    for state in [
        State::Open,
        State::Resolved,
        State::Ignored,
        State::Superseded,
        State::SetAside,
        State::Dismissed,
    ] {
        for observe_only in [false, true] {
            all.push(Fresh::Finding {
                view: Box::new(FindingView {
                    revision: 8,
                    state,
                    finding: finding(),
                }),
                settings: Settings {
                    observe_only,
                    ..SETTINGS
                },
            });
        }
    }
    all
}

fn answers() -> Vec<Result<Response, Failed>> {
    let mut mixed = run();
    let endings = [
        None,
        Some(Ending::AlreadyGone),
        Some(Ending::Failed(Failure::Changed)),
        Some(Ending::Failed(Failure::Other(5))),
        Some(Ending::Done),
    ];
    for (step, outcome) in mixed.steps.iter_mut().zip(endings) {
        step.outcome = outcome;
    }
    let results = |failed| Response::Undone(vec![UndoResult { step: 1, failed }]);
    let mut answers = vec![
        Err(Failed::NoAnswer),
        Err(Failed::Unreadable),
        Ok(Response::Done),
        Ok(Response::Ran(run())),
        Ok(Response::Ran(mixed)),
        Ok(results(None)),
        Ok(results(Some(Failure::Redirected))),
        Ok(results(Some(Failure::Other(258)))),
        Ok(Response::Undone(Vec::new())),
        Ok(Response::SetAside(3)),
    ];
    answers.extend(CODES.map(|code| Ok(Response::Error(code))));
    answers
}

const CODES: [ErrorCode; 11] = [
    ErrorCode::Changed,
    ErrorCode::NotFound,
    ErrorCode::NotAuthorized,
    ErrorCode::InvalidRequest,
    ErrorCode::ObserveOnly,
    ErrorCode::Busy,
    ErrorCode::ActionRunning,
    ErrorCode::OthersCheck,
    ErrorCode::StorageFull,
    ErrorCode::TooLarge,
    ErrorCode::Internal,
];

/// Every text in something shown.
pub(crate) fn texts(shown: &impl serde::Serialize) -> Vec<String> {
    fn walk(value: &Value, out: &mut Vec<String>) {
        match value {
            Value::String(text) => out.push(text.clone()),
            Value::Array(items) => items.iter().for_each(|item| walk(item, out)),
            Value::Object(fields) => fields.values().for_each(|field| walk(field, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(&serde_json::to_value(shown).unwrap(), &mut out);
    out
}

fn asked(decision: &Decision, fresh: &Fresh) -> Confirmation {
    confirmation(decision, fresh, Language::English)
}

fn told(decision: &Decision, answer: Result<Response, Failed>) -> Outcome {
    outcome(decision, &answer, Language::English)
}

/// The values with this label, of all the items.
fn values<'a>(shown: &'a Confirmation, label: &str) -> Vec<&'a str> {
    let lines = shown.items.iter().flat_map(|item| &item.lines);
    lines
        .filter(|line| line.label == label)
        .map(|line| line.value.as_str())
        .collect()
}

#[test]
fn something_is_sent_exactly_when_a_yes_is_possible() {
    let mut possible = 0;
    for decision in decisions() {
        for fresh in all_fresh() {
            let sent = request(&decision, &fresh);
            for language in LANGUAGES {
                let shown = confirmation(&decision, &fresh, language);
                let case = format!("{decision:?} {fresh:?}");
                assert_eq!(shown.confirm.is_some(), sent.is_some(), "{case}");
                assert_eq!(shown.refused.is_none(), sent.is_some(), "{case}");
                assert_eq!(shown.items.is_empty(), sent.is_none(), "{case}");
            }
            possible += usize::from(sent.is_some());
        }
    }
    assert!(possible > 50, "{possible}");
}

#[test]
fn no_text_is_left_unfinished() {
    for language in LANGUAGES {
        let mut all = texts(&not_shown(language));
        for decision in decisions() {
            for fresh in all_fresh() {
                all.extend(texts(&confirmation(&decision, &fresh, language)));
            }
            for answer in answers() {
                all.extend(texts(&outcome(&decision, &answer, language)));
            }
        }
        for text in all {
            assert!(!text.trim().is_empty());
            assert!(!text.contains(['{', '}']), "{text}");
        }
    }
}

/// Puts hostile characters in every text of `sample`: in each string that can hold them and still
/// be read back, which is every one that is not a fixed word or a digest.
fn hostile<T: serde::Serialize + serde::de::DeserializeOwned>(sample: &T) -> T {
    fn strings(value: &Value, at: String, out: &mut Vec<String>) {
        match value {
            Value::String(_) => out.push(at),
            Value::Array(items) => {
                for (number, item) in items.iter().enumerate() {
                    strings(item, format!("{at}/{number}"), out);
                }
            }
            Value::Object(fields) => {
                for (name, field) in fields {
                    strings(field, format!("{at}/{name}"), out);
                }
            }
            _ => {}
        }
    }
    let mut value = serde_json::to_value(sample).unwrap();
    let mut places = Vec::new();
    strings(&value, String::new(), &mut places);
    let mut changed = 0;
    for place in places {
        let text = value.pointer_mut(&place).unwrap();
        let before = text.clone();
        *text = Value::String(format!("EVIL{}{HOSTILE}", before.as_str().unwrap()));
        if serde_json::from_value::<T>(value.clone()).is_ok() {
            changed += 1;
        } else {
            *value.pointer_mut(&place).unwrap() = before;
        }
    }
    assert!(changed > 0);
    serde_json::from_value(value).unwrap()
}

const HOSTILE: &str = "\0\n\r\t\u{1b}[2J\u{7f}\u{85}\u{9b}\u{ad}\u{61c}\u{200b}\u{200d}\u{200e}\
    \u{200f}\u{2028}\u{2029}\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}\u{2060}\u{2066}\u{2067}\
    \u{2068}\u{2069}\u{2800}\u{3164}\u{fe0f}\u{feff}\u{ffa0}\u{e0001}\u{e0041}\u{e007f}\u{e0100}";

#[test]
fn no_text_from_the_pc_can_mislead() {
    let finding = hostile(&finding());
    let run = hostile(&run());
    let all = [
        fresh_finding(finding.clone()),
        Fresh::Run(run.clone()),
        Fresh::Quarantined(hostile(&held())),
        Fresh::Ignored(hostile(&ignored())),
        Fresh::Settings(SETTINGS),
    ];
    let plain = |text: &String| {
        let plain = |c: char| !HOSTILE.contains(c) || "[2J".contains(c);
        assert!(text.chars().all(plain), "{text:?}");
        text.contains("EVIL")
    };
    for language in LANGUAGES {
        for decision in decisions() {
            for fresh in &all {
                let asked = confirmation(&decision, fresh, language);
                let named = texts(&asked).iter().filter(|text| plain(text)).count();
                let is_set = matches!(decision, Decision::Set(_));
                assert_eq!(named > 0, asked.confirm.is_some() && !is_set);
            }
        }
        let told = outcome(&act(&[0]), &Ok(Response::Ran(run.clone())), language);
        // The program that was closed has no name there, and Defender has none.
        assert!(texts(&told).iter().filter(|text| plain(text)).count() >= 5);

        let (screens, alerts) = window(language, &finding, &run, &hostile(&held()));
        let count = |all: Vec<String>| all.iter().filter(|text| plain(text)).count();
        let named: Vec<usize> = screens.iter().map(|one| count(texts(one))).collect();
        assert!(named.iter().max() > Some(&40), "{named:?}");
        for alert in &alerts {
            plain(&alert.title);
            plain(&alert.text);
        }
        let named = |alert: &Alert| alert.text.contains("proxy.exe\u{fffd}");
        assert!(alerts.iter().any(named), "{alerts:?}");
    }
}

#[test]
fn the_version_sent_is_the_one_shown_and_a_change_is_said_first() {
    let mut fresh = fresh_finding(finding());
    assert_eq!(asked(&act(&[1]), &fresh).changed, None);
    let Fresh::Finding { view, .. } = &mut fresh else {
        unreachable!()
    };
    view.revision = 8;
    // What was second is something else now.
    view.finding.actions.swap(1, 2);
    let shown = asked(&act(&[1]), &fresh);
    assert!(shown.changed.unwrap().contains("changed since you looked"));
    assert_eq!(shown.items[0].what, "Stop this from starting by itself");
    assert_eq!(
        request(&act(&[1]), &fresh),
        Some(Request::RunActions {
            finding: 12,
            revision: 8,
            actions: vec![1]
        })
    );
    for (decision, sent) in [
        (
            DISMISS,
            Request::Dismiss {
                finding: 12,
                revision: 8,
            },
        ),
        (
            ignore(0, IgnoreTarget::Folder),
            Request::AddIgnored {
                finding: 12,
                revision: 8,
                clue: 0,
                target: IgnoreTarget::Folder,
            },
        ),
    ] {
        assert!(asked(&decision, &fresh).changed.is_some());
        assert_eq!(request(&decision, &fresh), Some(sent));
    }
}

#[test]
fn a_change_is_said_also_when_it_cannot_be_done_any_more() {
    let fresh = Fresh::Finding {
        view: Box::new(FindingView {
            revision: 8,
            state: State::Resolved,
            finding: finding(),
        }),
        settings: SETTINGS,
    };
    let shown = asked(&act(&[0]), &fresh);
    assert!(shown.changed.is_some());
    assert_eq!(shown.refused.unwrap(), "This finding is already closed.");
    assert_eq!(shown.cancel, "Close");
}

#[test]
fn a_path_is_whole_and_real_however_long() {
    let long = format!(
        r"C:\Users\giulia\{}\{}\end.exe",
        "a".repeat(20_000),
        "b".repeat(12_000)
    );
    let fresh = |lossy| {
        let path = WinPath {
            text: long.clone(),
            lossy,
        };
        let mut finding = finding();
        finding.programs[0].image = Some(path.clone());
        finding.actions[1] = Action::Quarantine {
            path: path.clone(),
            sha256: Sha256([7; 32]),
        };
        finding.actions[2] = Action::RemoveAutostart(AutostartEntry {
            target: Some(path),
            ..entry()
        });
        finding.actions[3] = Action::RemoveExclusion {
            kind: ExclusionKind::Path,
            value: long.clone(),
        };
        fresh_finding(finding)
    };
    let labels = [
        "Program",
        "File",
        "Program that starts",
        "File or folder that Defender does not check",
    ];
    for (action, label) in (0..).zip(labels) {
        assert_eq!(
            values(&asked(&act(&[action]), &fresh(false)), label),
            [&long]
        );
    }
    let altered = format!("{long} (the name could not be read exactly)");
    for (action, label) in (0..).zip(&labels[..3]) {
        assert_eq!(
            values(&asked(&act(&[action]), &fresh(true)), label),
            [&altered]
        );
    }

    let item = QuarantinedItem {
        path: WinPath::new(long.clone()),
        ..held()
    };
    let fresh = Fresh::Quarantined(item);
    for decision in [Decision::Restore { item: 5 }, Decision::Delete { item: 5 }] {
        assert_eq!(values(&asked(&decision, &fresh), "File"), [&long]);
    }
}

#[test]
fn a_file_behind_a_link_is_shown_with_both_its_places() {
    let mut finding = finding();
    let real = r"D:\real\c.exe";
    finding.actions = vec![Action::Quarantine {
        path: WinPath::new(real),
        sha256: Sha256([7; 32]),
    }];
    let fresh = fresh_finding(finding.clone());
    let shown = asked(&act(&[0]), &fresh);
    assert_eq!(values(&shown, "File"), [real]);
    assert_eq!(values(&shown, "Seen as"), [r"C:\link\c.exe"]);
    assert!(values(&shown, "Really at").is_empty());

    // The other actions name the place the file was seen at.
    let shown = asked(&ignore(1, IgnoreTarget::Item), &fresh);
    assert_eq!(values(&shown, "File"), [r"C:\link\c.exe"]);
    assert_eq!(values(&shown, "Really at"), [real]);
    finding.programs[0].facts = Some(facts(PROGRAM, Some(real), None));
    finding.actions = actions();
    let fresh = fresh_finding(finding);
    for action in [0, 2] {
        let shown = asked(&act(&[action]), &fresh);
        assert_eq!(values(&shown, "Really at"), [real], "{action}");
    }
}

#[test]
fn a_file_that_cannot_be_read_now_is_said_to_be_known_from_before() {
    for (why, words) in [
        (Unexamined::TooLarge, "too large"),
        (Unexamined::Held, "keeps the file open"),
        (Unexamined::Unreadable, "cannot be read now"),
    ] {
        let mut finding = finding();
        finding.programs[0].facts = Some(facts(PROGRAM, None, Some(why)));
        let shown = asked(&act(&[0, 1, 2]), &fresh_finding(finding.clone()));
        let careful = values(&shown, "Careful");
        assert_eq!(careful.len(), 3);
        assert!(careful.iter().all(|said| said.contains(words)), "{why:?}");
        assert_eq!(values(&shown, "When it is moved").len(), 1);

        // Never read, so nothing is known from before.
        let known = finding.programs[0].facts.as_mut().unwrap();
        known.sha256 = None;
        known.signature = None;
        let shown = asked(&act(&[0, 1, 2]), &fresh_finding(finding));
        assert!(values(&shown, "Careful").is_empty());
    }
}

#[test]
fn each_action_says_whether_it_can_be_undone() {
    let shown = asked(&act(&[0, 1, 2, 3, 4]), &fresh_finding(finding()));
    let undo = values(&shown, "Can it be undone");
    let yes: Vec<bool> = undo.iter().map(|said| said.starts_with("Yes")).collect();
    assert_eq!(yes, [false, true, true, true, false]);
    assert_eq!(shown.title, "Do these 5 things on this PC?");
    assert_eq!(shown.confirm.unwrap(), "Do all 5");
    // Once each, although two actions break the proxy at once.
    let warnings = shown.warnings;
    assert_eq!(warnings.len(), 3, "{warnings:?}");
    let count = |words| warnings.iter().filter(|said| said.contains(words)).count();
    assert_eq!(count("Settings > Network & internet > Proxy"), 2);
    assert_eq!(count("next start of Windows"), 1);
    assert_eq!(count("not saved"), 1);
}

#[test]
fn a_long_command_is_cut_and_says_how_much_is_missing() {
    let mut finding = finding();
    finding.programs[0].command_line = Some("x".repeat(5_000));
    let shown = asked(&act(&[0]), &fresh_finding(finding));
    let command = values(&shown, "Command")[0];
    assert!(command.contains("[... 3000 characters left out ...]"));
    assert_eq!(
        values(&shown, "Missing from this command"),
        ["3 characters"]
    );
}

#[test]
fn why_it_cannot_be_done_is_said() {
    let finding = |state, observe_only| Fresh::Finding {
        view: Box::new(FindingView {
            revision: 7,
            state,
            finding: finding(),
        }),
        settings: Settings {
            observe_only,
            ..SETTINGS
        },
    };
    let mut all_undone = run();
    for step in &mut all_undone.steps {
        step.undone = true;
    }
    for (decision, fresh, words) in [
        (act(&[0]), Fresh::Missing, "no longer knows"),
        (act(&[0]), Fresh::Refused(ErrorCode::Busy), "busy"),
        (act(&[0]), Fresh::Run(run()), "something else"),
        (act(&[0]), finding(State::Resolved, false), "already closed"),
        (DISMISS, finding(State::Superseded, false), "already closed"),
        (act(&[0]), finding(State::Open, true), "only watch"),
        (act(&[0, 5]), finding(State::Open, false), "no longer there"),
        (act(&[]), finding(State::Open, false), "no longer there"),
        (
            ignore(12, IgnoreTarget::Item),
            finding(State::Open, false),
            "no longer there",
        ),
        (
            ignore(4, IgnoreTarget::Item),
            finding(State::Open, false),
            "nothing here that can be ignored",
        ),
        (
            ignore(2, IgnoreTarget::Folder),
            finding(State::Open, false),
            "folder cannot be ignored",
        ),
        (undo(&[0, 4]), Fresh::Run(run()), "can be undone any more"),
        (undo(&[1]), Fresh::Run(all_undone), "can be undone any more"),
        (undo(&[7]), Fresh::Run(run()), "no longer there"),
        (
            Decision::Set(Setting::HashLists(true)),
            Fresh::Settings(SETTINGS),
            "already on",
        ),
    ] {
        let refused = asked(&decision, &fresh).refused;
        let refused = refused.unwrap_or_else(|| panic!("{decision:?}"));
        assert!(refused.contains(words), "{decision:?}: {refused}");
    }
    // The number of something else.
    for (decision, fresh) in [
        (undo(&[1]), Fresh::Run(Run { run: 8, ..run() })),
        (Decision::Restore { item: 6 }, Fresh::Quarantined(held())),
        (Decision::Delete { item: 6 }, Fresh::Quarantined(held())),
        (Decision::Unignore { item: 5 }, Fresh::Ignored(ignored())),
        (
            Decision::Dismiss {
                finding: 13,
                revision: 7,
            },
            finding(State::Open, false),
        ),
    ] {
        let refused = asked(&decision, &fresh).refused.unwrap();
        assert!(refused.contains("something else"), "{decision:?}");
    }
    // Only actions are off while the service just observes, and what was set aside is open.
    for (decision, fresh) in [
        (DISMISS, finding(State::Open, true)),
        (ignore(0, IgnoreTarget::Item), finding(State::Open, true)),
        (act(&[0]), finding(State::SetAside, false)),
    ] {
        assert!(request(&decision, &fresh).is_some(), "{decision:?}");
    }
}

#[test]
fn dismissing_shows_every_name_in_the_finding() {
    let shown = asked(&DISMISS, &fresh_finding(finding()));
    let all = texts(&shown).join("\n");
    for name in [
        PROGRAM,
        r"C:\link\c.exe",
        r"D:\real\c.exe",
        r"HKCU\Run",
        "abcdefghijklmnop",
        "a.pac",
        "bank.invalid",
        r"C:\Users\giulia\Desktop\Chrome.lnk",
        r"C:\Users\giulia\Start",
    ] {
        assert!(all.contains(name), "{name}");
    }
    assert!(shown.warnings[0].contains("may still be there"));
}

#[test]
fn undoing_tells_what_comes_back_and_what_does_not() {
    let mut run = run();
    run.steps[2].undone = true;
    let fresh = Fresh::Run(run);
    let shown = asked(&undo(&[3, 0, 1, 2]), &fresh);
    let what: Vec<&str> = shown.items.iter().map(|item| item.what.as_str()).collect();
    assert_eq!(
        what,
        [
            "The program was closed",
            "Put this file back where it was",
            "Let this start by itself again",
            "Stop Microsoft Defender from checking this again",
        ]
    );
    assert_eq!(
        values(&shown, "Can it be undone"),
        ["No. It stays as it is.", "It was already undone."]
    );
    assert!(shown.warnings[0].contains("comes back"));
    assert!(shown.warnings[1].starts_with("2 of these"));
    assert_eq!(asked(&undo(&[1]), &fresh).warnings.len(), 1);
    assert_eq!(
        request(&undo(&[3, 0, 1, 2]), &fresh),
        Some(Request::Undo {
            run: 9,
            steps: vec![0, 1, 2, 3]
        })
    );
}

#[test]
fn what_is_for_good_and_what_is_opened_up_is_warned_of() {
    let held = Fresh::Quarantined(held());
    let shown = asked(&Decision::Delete { item: 5 }, &held);
    assert!(shown.warnings[0].contains("for good"));
    assert_eq!(values(&shown, "Size"), ["1234 bytes"]);
    let shown = asked(&Decision::Restore { item: 5 }, &held);
    assert!(shown.warnings[0].contains("can start again"));

    let watching = Fresh::Settings(Settings {
        observe_only: true,
        ..SETTINGS
    });
    let shown = asked(&Decision::Set(Setting::ObserveOnly(false)), &watching);
    assert_eq!(shown.title, "Turn off “Only watch”?");
    assert!(shown.warnings[0].contains("close programs"));
}

#[test]
fn a_disguised_name_is_seen_and_said_first() {
    let trick = r"C:\Mail\fattura.pdf      .exe";
    let seen = r"C:\Mail\fattura.pdf[6 spaces].exe";
    let said = "It has 6 spaces in a row. It looks like a “.pdf” file. It ends with “.exe”";
    let mut finding = finding();
    finding.clues = finding.clues[..1].to_vec();
    finding.programs[0].image = Some(WinPath::new(trick));
    finding.programs[0].command_line = Some(format!("{trick} -x"));
    finding.actions = vec![
        Action::TerminateProcess(key(12)),
        Action::Quarantine {
            path: WinPath::new(trick),
            sha256: Sha256([7; 32]),
        },
        Action::RemoveExclusion {
            kind: ExclusionKind::Process,
            value: trick.into(),
        },
        Action::RemoveAutostart(AutostartEntry {
            target: Some(WinPath::new(trick)),
            ..entry()
        }),
    ];
    let fresh = fresh_finding(finding);
    let quarantined = Fresh::Quarantined(QuarantinedItem {
        path: WinPath::new(trick),
        ..held()
    });
    for (decision, fresh) in [
        (act(&[0]), &fresh),
        (act(&[1]), &fresh),
        (act(&[2]), &fresh),
        (act(&[3]), &fresh),
        (act(&[0, 1, 2, 3]), &fresh),
        (DISMISS, &fresh),
        (ignore(0, IgnoreTarget::Item), &fresh),
        (Decision::Restore { item: 5 }, &quarantined),
        (Decision::Delete { item: 5 }, &quarantined),
    ] {
        let shown = asked(&decision, fresh);
        assert!(shown.warnings[0].contains(said), "{decision:?}");
        let times = shown.warnings.iter().filter(|text| text.contains(said));
        assert_eq!(times.count(), 1, "{decision:?}");
        assert!(texts(&shown).iter().any(|text| text == seen));
    }
    // A command may well have some spaces in a row.
    let shown = asked(&act(&[0]), &fresh);
    assert_eq!(values(&shown, "Command"), [format!("{trick} -x")]);
    // An ordinary path says nothing.
    let shown = asked(&Decision::Delete { item: 5 }, &Fresh::Quarantined(held()));
    assert_eq!(shown.warnings.len(), 1);
}

#[test]
fn undoing_is_never_called_as_the_button_that_does_nothing() {
    let shown = confirmation(&undo(&[1]), &Fresh::Run(run()), Language::Italian);
    assert_eq!(shown.confirm.as_deref(), Some("Riporta com'era"));
    assert_eq!(shown.cancel, "Annulla");
    let mut all = Vec::new();
    for steps in [&[0][..], &[1], &[0, 1, 2, 3, 4]] {
        let asked = confirmation(&undo(steps), &Fresh::Run(run()), Language::Italian);
        all.extend(texts(&asked).into_iter().filter(|text| text != "Annulla"));
        for answer in answers() {
            all.extend(texts(&outcome(&undo(steps), &answer, Language::Italian)));
        }
    }
    all.extend(texts(&confirmation(
        &act(&[0, 1, 2, 3, 4]),
        &fresh_finding(finding()),
        Language::Italian,
    )));
    let calls = all
        .iter()
        .filter(|text| text.to_lowercase().contains("annulla"));
    assert_eq!(calls.filter(|text| *text != "Annulla").count(), 0);
}

// Reading again.

/// A service that answers from a list, and counts the requests.
fn from<'a>(
    answers: &'a mut Vec<Result<Response, Failed>>,
    asked: &'a mut Vec<Request>,
) -> impl FnMut(Request) -> Result<Response, Failed> + 'a {
    move |request| {
        asked.push(request);
        answers.remove(0)
    }
}

fn status() -> Response {
    Response::Status(Status {
        protecting: true,
        check_running: false,
        open_review: 0,
        open_high: 1,
        lost_events: 0,
        failed_parts: Vec::new(),
        settings: SETTINGS,
    })
}

fn runs(numbers: &[u64], next: Option<u64>) -> Result<Response, Failed> {
    let items = numbers.iter().map(|&number| Run {
        run: number,
        ..run()
    });
    Ok(Response::History(Page {
        items: items.collect(),
        next,
    }))
}

fn read(
    decision: &Decision,
    mut answers: Vec<Result<Response, Failed>>,
) -> (Result<Fresh, Failed>, Vec<Request>) {
    let mut asked = Vec::new();
    let fresh = read_fresh(decision, from(&mut answers, &mut asked));
    assert!(answers.is_empty(), "{} answers left", answers.len());
    (fresh, asked)
}

#[test]
fn a_finding_is_read_with_the_settings() {
    let view = FindingView {
        revision: 7,
        state: State::Open,
        finding: finding(),
    };
    let found = Response::Finding(Box::new(view));
    for decision in [act(&[0]), DISMISS, ignore(0, IgnoreTarget::Item)] {
        let (fresh, asked) = read(&decision, vec![Ok(found.clone()), Ok(status())]);
        assert_eq!(fresh, Ok(fresh_finding(finding())));
        assert_eq!(asked, [Request::Finding { id: 12 }, Request::Status]);
    }
}

#[test]
fn a_list_is_followed_until_the_number_and_no_further() {
    let (fresh, asked) = read(
        &undo(&[1]),
        vec![runs(&[30, 20], Some(20)), runs(&[10, 9, 8], Some(8))],
    );
    assert_eq!(fresh, Ok(Fresh::Run(run())));
    let cursors = asked.iter().map(|request| match request {
        Request::History { cursor, .. } => *cursor,
        other => panic!("{other:?}"),
    });
    assert_eq!(cursors.collect::<Vec<_>>(), [None, Some(20)]);

    // Past the number, or at the end: it is not there.
    let (fresh, _) = read(&undo(&[1]), vec![runs(&[10, 8], Some(8))]);
    assert_eq!(fresh, Ok(Fresh::Missing));
    let (fresh, _) = read(&undo(&[1]), vec![runs(&[10], None)]);
    assert_eq!(fresh, Ok(Fresh::Missing));
}

#[test]
fn the_other_lists_are_read_the_same_way() {
    let quarantine = Response::QuarantineList(Page {
        items: vec![QuarantinedItem { item: 6, ..held() }, held()],
        next: None,
    });
    for decision in [Decision::Restore { item: 5 }, Decision::Delete { item: 5 }] {
        let (fresh, _) = read(&decision, vec![Ok(quarantine.clone())]);
        assert_eq!(fresh, Ok(Fresh::Quarantined(held())));
    }
    let list = Response::IgnoredItems(Page {
        items: vec![ignored()],
        next: None,
    });
    let (fresh, _) = read(&Decision::Unignore { item: 4 }, vec![Ok(list)]);
    assert_eq!(fresh, Ok(Fresh::Ignored(ignored())));
    let set = Decision::Set(Setting::YaraRules(false));
    let (fresh, _) = read(&set, vec![Ok(status())]);
    assert_eq!(fresh, Ok(Fresh::Settings(SETTINGS)));
}

#[test]
fn a_list_without_end_is_left_and_not_told_as_missing() {
    let mut asked = 0;
    let endless = read_fresh(&undo(&[1]), |_| {
        asked += 1;
        runs(&[1_000 - asked], Some(1_000 - asked))
    });
    assert_eq!(endless, Err(Failed::Unreadable));
    assert_eq!(asked, 100);
    let (still, _) = read(
        &undo(&[1]),
        vec![runs(&[30], Some(30)), runs(&[30], Some(30))],
    );
    assert_eq!(still, Err(Failed::Unreadable));
}

#[test]
fn what_cannot_be_read_is_told_apart_from_what_is_not_there() {
    for decision in decisions() {
        for (answer, expected) in [
            (Ok(Response::Error(ErrorCode::NotFound)), Ok(Fresh::Missing)),
            (
                Ok(Response::Error(ErrorCode::Busy)),
                Ok(Fresh::Refused(ErrorCode::Busy)),
            ),
            (Ok(Response::Done), Err(Failed::Unreadable)),
            (Err(Failed::NoAnswer), Err(Failed::NoAnswer)),
        ] {
            assert_eq!(read(&decision, vec![answer]).0, expected, "{decision:?}");
        }
    }
}

// Afterwards.

fn ran(outcomes: &[Option<Ending>]) -> Result<Response, Failed> {
    let mut run = run();
    run.steps.truncate(outcomes.len());
    for (step, outcome) in run.steps.iter_mut().zip(outcomes) {
        step.outcome = *outcome;
        step.can_undo &= matches!(outcome, None | Some(Ending::Done));
    }
    Ok(Response::Ran(run))
}

#[test]
fn without_a_clear_answer_it_is_not_known() {
    for decision in decisions() {
        for answer in [
            Err(Failed::NoAnswer),
            Err(Failed::Unreadable),
            Ok(Response::SetAside(1)),
            Ok(status()),
            Ok(Response::Error(ErrorCode::TooLarge)),
            Ok(Response::Error(ErrorCode::Internal)),
        ] {
            let told = told(&decision, answer.clone());
            assert_eq!(told.tone, Tone::Attention, "{decision:?} {answer:?}");
            assert_eq!(told.title, "It is not known whether this was done");
            assert!(told.notes.last().unwrap().contains("may have been done"));
        }
    }
    // An answer to another kind of decision says nothing about this one.
    for (decision, answer) in [
        (act(&[0]), Response::Done),
        (DISMISS, Response::Undone(Vec::new())),
        (Decision::Delete { item: 5 }, Response::Ran(run())),
        (Decision::Restore { item: 5 }, Response::Done),
        (Decision::Restore { item: 5 }, Response::Undone(Vec::new())),
        (undo(&[1]), Response::Undone(Vec::new())),
    ] {
        assert_eq!(told(&decision, Ok(answer)).tone, Tone::Attention);
    }
}

#[test]
fn a_refusal_did_nothing_but_for_what_is_written_in_two_places() {
    for decision in decisions() {
        for code in CODES {
            if matches!(code, ErrorCode::TooLarge | ErrorCode::Internal) {
                continue;
            }
            let told = told(&decision, Ok(Response::Error(code)));
            let two_places = matches!(
                decision,
                Decision::Ignore { .. } | Decision::Unignore { .. }
            );
            if code == ErrorCode::StorageFull && two_places {
                assert_eq!(told.title, "It is not known whether this was done");
            } else {
                assert_eq!(told.title, "Nothing was done", "{decision:?} {code:?}");
                assert_eq!(told.tone, Tone::Bad);
            }
        }
    }
}

#[test]
fn the_title_sums_up_the_steps() {
    let failed = Some(Ending::Failed(Failure::NotAllowed));
    let done = Some(Ending::Done);
    let gone = Some(Ending::AlreadyGone);
    for (outcomes, tone, title) in [
        (vec![done, gone], Tone::Good, "Done"),
        (vec![failed, failed], Tone::Bad, "Nothing was done"),
        (
            vec![done, failed],
            Tone::Attention,
            "Not everything was done",
        ),
        (vec![done, None], Tone::Attention, "Not everything was done"),
        (
            vec![failed, None],
            Tone::Attention,
            "Not everything was done",
        ),
        (
            vec![None, None],
            Tone::Attention,
            "It is not known whether this was done",
        ),
        // One is not in the answer.
        (vec![done], Tone::Attention, "Not everything was done"),
        (
            Vec::new(),
            Tone::Attention,
            "It is not known whether this was done",
        ),
    ] {
        let told = told(&act(&[0, 1]), ran(&outcomes));
        assert_eq!(
            (told.tone, told.title.as_str()),
            (tone, title),
            "{outcomes:?}"
        );
        assert_eq!(told.steps.len(), outcomes.len());
        let missing = told
            .notes
            .iter()
            .any(|note| note.contains("not in the answer"));
        assert_eq!(missing, outcomes.len() < 2, "{outcomes:?}");
        let look = told.notes.iter().any(|note| note.contains("Look at how"));
        assert_eq!(look, outcomes.is_empty() || outcomes.contains(&None));
    }
}

#[test]
fn each_step_says_how_it_ended_and_whether_it_can_be_undone() {
    let told = told(
        &act(&[0, 1, 2, 3, 4]),
        ran(&[
            Some(Ending::Done),
            Some(Ending::Done),
            Some(Ending::Failed(Failure::Managed)),
            None,
            Some(Ending::AlreadyGone),
        ]),
    );
    let ended: Vec<&str> = told.steps.iter().map(|step| step.ended.as_str()).collect();
    assert_eq!(
        ended,
        [
            "Done.",
            "Done.",
            "Not done: it is managed by the organisation of this PC.",
            "It is not known how it ended.",
            "It was already gone: there was nothing to do.",
        ]
    );
    let undo = told.steps.iter().map(|step| {
        let mut lines = step.lines.iter();
        let line = lines.find(|line| line.label == "Can it be undone");
        line.map(|line| line.value.starts_with("Yes"))
    });
    assert_eq!(
        undo.collect::<Vec<_>>(),
        [Some(false), Some(true), None, Some(true), None]
    );
    let closed = &told.steps[0].lines.last().unwrap().value;
    assert!(closed.contains("can be started again"), "{closed}");

    // Done, but nothing was kept to undo it with.
    let mut run = run();
    run.steps[1].can_undo = false;
    let told = self::told(&act(&[0, 1, 2, 3, 4]), Ok(Response::Ran(run)));
    let last = told.steps[1].lines.last().unwrap();
    assert_eq!(last.value, "No. It stays as it is.");
}

#[test]
fn undoing_is_told_step_by_step() {
    let results = |failed: &[Option<Failure>]| {
        let results = (1..).zip(failed);
        let results = results.map(|(step, &failed)| UndoResult { step, failed });
        Ok(Response::Undone(results.collect()))
    };
    let changed = Some(Failure::Changed);
    let given_up = Some(Failure::Other(258));
    let broken = Some(Failure::Other(1359));
    for (failed, tone, title) in [
        (vec![None, None], Tone::Good, "Done"),
        (vec![changed, changed], Tone::Bad, "Nothing was done"),
        (vec![None], Tone::Attention, "Not everything was done"),
        (
            vec![given_up, broken],
            Tone::Attention,
            "It is not known whether this was done",
        ),
    ] {
        let told = told(&undo(&[1, 2]), results(&failed));
        assert_eq!(
            (told.tone, told.title.as_str()),
            (tone, title),
            "{failed:?}"
        );
        let what: Vec<&str> = told.steps.iter().map(|step| step.what.as_str()).collect();
        assert_eq!(what, ["Change number 2", "Change number 3"]);
    }

    let restore = Decision::Restore { item: 5 };
    assert_eq!(told(&restore, results(&[None])).tone, Tone::Good);
    let refused = told(&restore, results(&[changed]));
    assert_eq!(refused.title, "The file was not put back");
    assert_eq!(told(&restore, results(&[given_up])).tone, Tone::Attention);
}

#[test]
fn what_could_not_be_shown_was_not_done() {
    let told = not_shown(Language::English);
    assert_eq!(told.tone, Tone::Bad);
    assert!(told.notes[0].contains("Nothing was done"));
}
