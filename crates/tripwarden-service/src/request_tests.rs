//! What is asked of the core, with a real store, and with a store that fails.

use std::path::Path;

use tripwarden_actions::System;
use tripwarden_core::{
    Action, AnalysisOutcome, AutostartEntry, AutostartKind, Browser, BrowserExtension,
    BrowserShortcut, Change, EventKind, ExclusionKind, ExtensionSource, FileAnalysis, FileFacts,
    HostsEntry, KnownMalware, Level, MalwareSource, ProcessKey, ProxyKind, ProxySetting, RuleId,
    Sha256, Signature, Timestamp, UserScope, Weight, WinPath, YaraMatch,
};
use tripwarden_protocol::{
    Caller, ErrorCode, FindingView, IgnoreTarget, IgnoredItem, News, PageLimit, Part, Request,
    Response, Setting, State,
};
use tripwarden_store::Store;

use crate::tests::{
    DAY, at, autostart, config, exclusion, hidden_powershell, ids_in, news, notified, open,
    process, see, statuses, unsigned,
};
use crate::{CheckProgress, Core, Output};

/// No request of these tests may reach the system.
struct Untouched;

impl System for Untouched {
    fn prepare(&mut self, _: &Action) -> Result<Option<Vec<u8>>, tripwarden_actions::Failure> {
        unreachable!()
    }
    fn terminate(&mut self, _: &ProcessKey) -> Result<(), tripwarden_actions::Failure> {
        unreachable!()
    }
    fn quarantine(&mut self, _: &WinPath, _: &Sha256) -> Result<(), tripwarden_actions::Failure> {
        unreachable!()
    }
    fn remove_autostart(&mut self, _: &AutostartEntry) -> Result<(), tripwarden_actions::Failure> {
        unreachable!()
    }
    fn remove_exclusion(
        &mut self,
        _: ExclusionKind,
        _: &str,
    ) -> Result<(), tripwarden_actions::Failure> {
        unreachable!()
    }
    fn enable_defender(&mut self) -> Result<(), tripwarden_actions::Failure> {
        unreachable!()
    }
    fn undo(&mut self, _: &[u8]) -> Result<(), tripwarden_actions::Failure> {
        unreachable!()
    }
}

fn ask(core: &mut Core, now: Timestamp, request: Request) -> (Response, Vec<Output>) {
    core.handle(&request, Caller::Administrator, &mut Untouched, now)
}

fn limit(items: u32) -> PageLimit {
    PageLimit::new(items).unwrap()
}

fn view(core: &mut Core, id: u64) -> FindingView {
    match ask(core, at(0), Request::Finding { id }).0 {
        Response::Finding(view) => *view,
        other => panic!("{other:?}"),
    }
}

fn ignored(core: &mut Core) -> Vec<IgnoredItem> {
    let request = Request::IgnoredItems {
        cursor: None,
        limit: limit(100),
    };
    match ask(core, at(0), request).0 {
        Response::IgnoredItems(page) => page.items,
        other => panic!("{other:?}"),
    }
}

/// Asks to ignore the clue of `rule` in a finding as it is now.
fn ignore(
    core: &mut Core,
    now: Timestamp,
    id: u64,
    rule: RuleId,
    target: IgnoreTarget,
) -> (Response, Vec<Output>) {
    let FindingView {
        revision, finding, ..
    } = view(core, id);
    let clue = finding.clues.iter().position(|clue| clue.rule == rule);
    let request = Request::AddIgnored {
        finding: id,
        revision,
        clue: u32::try_from(clue.unwrap()).unwrap(),
        target,
    };
    ask(core, now, request)
}

fn every_request() -> Vec<Request> {
    let limit = limit(10);
    let cursor = None;
    vec![
        Request::Status,
        Request::SetAside,
        Request::Findings { cursor, limit },
        Request::Finding { id: 1 },
        Request::History { cursor, limit },
        Request::IgnoredItems { cursor, limit },
        Request::QuarantineList { cursor, limit },
        Request::Subscribe,
        Request::StartCheck,
        Request::StopCheck,
        Request::RunActions {
            finding: 1,
            revision: 1,
            actions: vec![0],
        },
        Request::Dismiss {
            finding: 1,
            revision: 1,
        },
        Request::Undo {
            run: 1,
            steps: vec![0],
        },
        Request::RestoreQuarantined { item: 1 },
        Request::DeleteQuarantined { item: 1 },
        Request::AddIgnored {
            finding: 1,
            revision: 1,
            clue: 0,
            target: IgnoreTarget::Item,
        },
        Request::RemoveIgnored { item: 1 },
        Request::ChangeSetting(Setting::ObserveOnly(false)),
        Request::StopProtection,
    ]
}

#[test]
fn a_user_gets_no_answer_and_no_effect_from_what_needs_an_administrator() {
    for request in every_request() {
        for caller in [Caller::User, Caller::Administrator] {
            let dir = tempfile::tempdir().unwrap();
            let mut core = open(dir.path(), at(0));
            see(&mut core, at(1), autostart(Change::Added, "Demo"));
            core.tick(at(2));
            let before = core.status();
            let (response, outputs) = core.handle(&request, caller, &mut Untouched, at(3));
            let refused = response == Response::Error(ErrorCode::NotAuthorized);
            let expected = caller == Caller::User && request.needs_administrator();
            assert_eq!(refused, expected, "{request:?} {caller:?}");
            if refused {
                assert_eq!(outputs, [], "{request:?}");
                assert_eq!(core.status(), before, "{request:?}");
                assert_eq!(ignored(&mut core), [], "{request:?}");
            }
        }
    }
}

#[test]
fn pages_hold_every_finding_once_saved_or_not() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    for number in 1..=5 {
        let kind = autostart(Change::Added, &number.to_string());
        see(&mut core, at(number), kind);
    }
    core.archive.fault.room = Some(0);
    for number in 6..=8 {
        let kind = autostart(Change::Added, &number.to_string());
        see(&mut core, at(number), kind);
    }
    // A saved finding with a new version that is not saved: only the new one is shown.
    let kind = EventKind::Autostart {
        change: Change::Added,
        entry: AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKU\S-1-5-21-1\Run".into(),
            name: "2".into(),
            command: "powershell -w hidden -File other.ps1".into(),
            target: None,
        },
        suspects: Vec::new(),
    };
    see(&mut core, at(9), kind);

    for size in 1..=9 {
        let mut seen = Vec::new();
        let mut cursor = None;
        loop {
            let request = Request::Findings {
                cursor,
                limit: limit(size),
            };
            let Response::Findings(page) = ask(&mut core, at(10), request).0 else {
                panic!("not a page");
            };
            assert!(page.items.len() <= size as usize);
            seen.extend(page.items);
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        let ids: Vec<u64> = seen.iter().map(|summary| summary.id).collect();
        assert!(seen.is_sorted_by(|a, b| a.revision > b.revision), "{size}");
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), ids.len(), "{size}");
        assert!(ids.ends_with(&[5, 4, 3, 1]), "{size}: {ids:?}");
        for summary in seen {
            let view = view(&mut core, summary.id);
            assert_eq!(view.revision, summary.revision);
            assert_eq!(view.state, summary.state);
            assert_eq!(view.finding.level, summary.level);
        }
    }
    let missing = ask(&mut core, at(10), Request::Finding { id: 99 }).0;
    assert_eq!(missing, Response::Error(ErrorCode::NotFound));
}

const PROGRAMS: &str = r"C:\Program Files\Demo";

fn content_of(path: &str) -> Sha256 {
    let mut bytes = [0; 32];
    for (at, byte) in path.bytes().enumerate() {
        bytes[at % 32] ^= byte;
    }
    Sha256(bytes)
}

fn facts(path: &str, signature: Signature) -> EventKind {
    EventKind::FileFacts {
        facts: FileFacts {
            path: WinPath::new(path),
            sha256: Some(content_of(path)),
            signature: Some(signature),
            from_internet: None,
            hidden: None,
            unexamined: None,
        },
    }
}

fn start(pid: u32, parent: Option<u32>, path: &str, command: &str) -> EventKind {
    EventKind::ProcessStarted {
        process: process(pid),
        parent: parent.map(process),
        image: Some(WinPath::new(path)),
        command_line: Some(command.into()),
    }
}

fn analysis(path: &str, yara: Vec<YaraMatch>, known: Option<KnownMalware>) -> EventKind {
    EventKind::FileAnalysis {
        analysis: FileAnalysis {
            path: WinPath::new(path),
            sha256: Some(content_of(path)),
            outcome: AnalysisOutcome::Completed { yara },
            known,
        },
    }
}

fn trusted() -> Signature {
    Signature::Trusted {
        signer: "Demo".into(),
    }
}

fn a_user() -> UserScope {
    UserScope::User("S-1-5-21-1111-2222-3333-1001".into())
}

fn hosts_line(host: &str) -> EventKind {
    EventKind::Hosts {
        change: Change::Added,
        entry: HostsEntry {
            address: "192.0.2.1".into(),
            host: host.into(),
        },
        suspects: Vec::new(),
    }
}

/// Events that raise one rule and no other, about a file or a thing named after `place`. The
/// facts come first, so that what is ignored is never raised.
fn events_of(rule: RuleId, place: &str) -> Vec<EventKind> {
    // A process is another one when its number is.
    let [first, second] = if place == "two" { [30, 40] } else { [10, 20] };
    let tool = format!(r"C:\Projects\{place}\tool.exe");
    let powershell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    match rule {
        RuleId::UnsignedUnusualFolder => {
            let path = format!(r"C:\Users\user\Downloads\{place}\tool.exe");
            vec![
                facts(&path, Signature::Unsigned),
                start(first, None, &path, "tool"),
            ]
        }
        RuleId::YaraMatch => vec![
            facts(&tool, trusted()),
            start(first, None, &tool, "tool"),
            analysis(
                &tool,
                vec![YaraMatch {
                    rule: "demo".into(),
                    weight: Weight::Medium,
                    author: None,
                }],
                None,
            ),
        ],
        RuleId::KnownMalware => vec![
            facts(&tool, trusted()),
            // Known by its file only: no process runs it.
            analysis(
                &tool,
                Vec::new(),
                Some(KnownMalware {
                    name: None,
                    source: MalwareSource::HashList,
                }),
            ),
        ],
        RuleId::SystemNameImitation => {
            let path = format!(r"C:\Projects\{place}\svchost.exe");
            vec![
                facts(&path, trusted()),
                start(first, None, &path, "svchost"),
            ]
        }
        RuleId::AbusedWindowsTool => vec![
            facts(&tool, Signature::Unsigned),
            start(first, None, &tool, "tool"),
            start(
                second,
                Some(first),
                r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\RegAsm.exe",
                "regasm",
            ),
        ],
        RuleId::SuspiciousPowershell => vec![
            facts(&tool, trusted()),
            start(first, None, &tool, "tool"),
            start(
                second,
                Some(first),
                powershell,
                "powershell -w hidden -File a.ps1",
            ),
        ],
        RuleId::DocumentSpawnsInterpreter => {
            let path = format!(r"{PROGRAMS}\{place}\winword.exe");
            vec![
                facts(&path, trusted()),
                start(first, None, &path, "winword"),
                start(second, Some(first), r"C:\Windows\System32\cmd.exe", "cmd"),
            ]
        }
        RuleId::AutostartUnsigned => vec![
            facts(&tool, Signature::Unsigned),
            EventKind::Autostart {
                change: Change::Present,
                entry: AutostartEntry {
                    kind: AutostartKind::RunKey,
                    location: r"HKU\S-1-5-21-1\Run".into(),
                    name: place.into(),
                    command: tool.clone(),
                    target: Some(WinPath::new(&tool)),
                },
                suspects: Vec::new(),
            },
        ],
        RuleId::AutostartHiddenInterpreter => vec![autostart(Change::Present, place)],
        RuleId::DefenderNarrowExclusion => {
            vec![exclusion(Change::Present, &format!(r"C:\Projects\{place}"))]
        }
        RuleId::DefenderWeakened => {
            vec![exclusion(
                Change::Present,
                &format!(r"C:\Users\{place}\Downloads\"),
            )]
        }
        RuleId::RecurringDetection
        | RuleId::FindingsFlood
        | RuleId::UnexaminedProgram
        | RuleId::UnreadHosts => Vec::new(),
        RuleId::OutsideExtension => vec![EventKind::BrowserExtension {
            change: Change::Added,
            extension: BrowserExtension {
                scope: a_user(),
                browser: Browser::Chrome,
                id: format!("abcdefgh{place}"),
                source: ExtensionSource::Policy,
                update_url: Some("https://ext.invalid/u".into()),
            },
            managed: Some(false),
            suspects: Vec::new(),
        }],
        RuleId::UnsignedProxy => vec![
            facts(&tool, Signature::Unsigned),
            EventKind::Proxy {
                change: Change::Added,
                proxy: ProxySetting {
                    scope: a_user(),
                    kind: ProxyKind::Server,
                    value: "127.0.0.1:8080".into(),
                    local_program: Some(WinPath::new(&tool)),
                },
                suspects: Vec::new(),
            },
        ],
        RuleId::HostsRedirect => {
            vec![hosts_line(if place == "two" {
                "poste.it"
            } else {
                "paypal.com"
            })]
        }
        RuleId::BrowserShortcut => vec![EventKind::Shortcut {
            change: Change::Added,
            shortcut: BrowserShortcut {
                scope: a_user(),
                path: WinPath::new(format!(r"C:\Links\{place}.lnk")),
                target: WinPath::new(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
                arguments: "--no-sandbox".into(),
            },
            suspects: Vec::new(),
        }],
    }
}

fn play(core: &mut Core, now: Timestamp, events: &[EventKind]) -> Vec<Output> {
    events
        .iter()
        .flat_map(|kind| see(core, now, kind.clone()))
        .collect()
}

#[test]
fn what_is_ignored_means_the_same_to_the_rules() {
    use IgnoreTarget::{Folder, Item};
    // The table of `docs/rules.md`, with a folder where the clue is not a strong one.
    let table = [
        (RuleId::UnsignedUnusualFolder, vec![Item, Folder]),
        (RuleId::YaraMatch, vec![Item, Folder]),
        (RuleId::SystemNameImitation, vec![Item]),
        (RuleId::KnownMalware, vec![Item]),
        (RuleId::AbusedWindowsTool, vec![Item, Folder]),
        (RuleId::SuspiciousPowershell, vec![Item, Folder]),
        (RuleId::DocumentSpawnsInterpreter, vec![Item]),
        (RuleId::AutostartUnsigned, vec![Item]),
        (RuleId::AutostartHiddenInterpreter, vec![Item]),
        (RuleId::DefenderNarrowExclusion, vec![Item]),
        (RuleId::DefenderWeakened, vec![Item]),
        (RuleId::OutsideExtension, vec![Item]),
        (RuleId::UnsignedProxy, vec![Item]),
        (RuleId::HostsRedirect, vec![Item]),
        (RuleId::BrowserShortcut, vec![Item]),
    ];
    for (rule, targets) in table {
        for target in [Item, Folder] {
            let case = format!("{rule:?} {target:?}");
            let dir = tempfile::tempdir().unwrap();
            let mut core = open(dir.path(), at(0));
            play(&mut core, at(1), &events_of(rule, "one"));
            let found = view(&mut core, 1);
            assert!(found.finding.clues.iter().all(|c| c.rule == rule), "{case}");

            let (response, outputs) = ignore(&mut core, at(2), 1, rule, target);
            if !targets.contains(&target) {
                assert_eq!(
                    response,
                    Response::Error(ErrorCode::InvalidRequest),
                    "{case}"
                );
                assert_eq!(ignored(&mut core), [], "{case}");
                continue;
            }
            assert_eq!(response, Response::Done, "{case}");
            assert_eq!(news(&outputs)[0].state, State::Ignored, "{case}");
            assert_eq!(view(&mut core, 1).state, State::Ignored, "{case}");
            assert_eq!(ignored(&mut core).len(), 1, "{case}");
            // It is on the disk already: this is a power cut.
            drop(core);

            let mut core = open(dir.path(), at(100));
            let outputs = play(&mut core, at(101), &events_of(rule, "one"));
            // The rules themselves say nothing.
            assert_eq!(news(&outputs).len(), 0, "{case}: {outputs:?}");
            let outputs = play(&mut core, at(2000), &events_of(rule, "two"));
            assert!(!news(&outputs).is_empty(), "{case}");

            // And they speak again once it is not ignored any more.
            let item = ignored(&mut core)[0].item;
            let (response, outputs) = ask(&mut core, at(2001), Request::RemoveIgnored { item });
            assert_eq!(response, Response::Done, "{case}");
            assert_eq!(news(&outputs)[0].id, 1, "{case}");
            assert_eq!(view(&mut core, 1).state, State::Open, "{case}");
            drop(core);
            let mut core = open(dir.path(), at(3000));
            assert_eq!(ignored(&mut core), [], "{case}");
            let outputs = play(&mut core, at(3001), &events_of(rule, "one"));
            assert!(!news(&outputs).is_empty(), "{case}");
        }
    }
}

#[test]
fn some_things_cannot_be_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let mut refused = Vec::new();
    // Defender turned off, and a threat that keeps coming back.
    see(
        &mut core,
        at(1),
        EventKind::DefenderState {
            enabled: false,
            replaced_by_other: Some(false),
            suspects: Vec::new(),
        },
    );
    refused.push((RuleId::DefenderWeakened, IgnoreTarget::Item));
    for seconds in 2..5 {
        see(
            &mut core,
            at(seconds),
            EventKind::DefenderDetection {
                threat: "Demo".into(),
                target: None,
            },
        );
    }
    refused.push((RuleId::RecurringDetection, IgnoreTarget::Item));
    // A program in the root of a disk: its folder is the whole disk.
    let path = r"C:\tool.exe";
    let events = [
        facts(path, trusted()),
        start(10, None, path, "tool"),
        start(
            20,
            Some(10),
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "powershell -w hidden -File a.ps1",
        ),
    ];
    play(&mut core, at(2000), &events);
    refused.push((RuleId::SuspiciousPowershell, IgnoreTarget::Folder));
    // A PowerShell that nobody knows who started.
    see(&mut core, at(4000), hidden_powershell(30));
    refused.push((RuleId::SuspiciousPowershell, IgnoreTarget::Item));

    for (id, (rule, target)) in (1..).zip(refused) {
        let (response, _) = ignore(&mut core, at(5000), id, rule, target);
        let expected = Response::Error(ErrorCode::InvalidRequest);
        assert_eq!(response, expected, "{id} {rule:?} {target:?}");
        assert_eq!(view(&mut core, id).state, State::Open);
    }
    assert_eq!(ignored(&mut core), []);
}

#[test]
fn ignoring_asks_for_the_finding_the_user_saw() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    play(&mut core, at(1), &events_of(RuleId::YaraMatch, "one"));
    let seen = view(&mut core, 1).revision;
    let request = |finding, revision, clue| Request::AddIgnored {
        finding,
        revision,
        clue,
        target: IgnoreTarget::Item,
    };
    let error = |code| Response::Error(code);
    let another = YaraMatch {
        rule: "other".into(),
        weight: Weight::Medium,
        author: None,
    };
    let path = r"C:\Projects\one\tool.exe";
    see(&mut core, at(2), analysis(path, vec![another], None));
    let now = view(&mut core, 1).revision;
    assert_ne!(now, seen, "the finding should have changed");
    let mut answer = |request| ask(&mut core, at(5), request).0;
    assert_eq!(answer(request(9, now, 0)), error(ErrorCode::NotFound));
    assert_eq!(answer(request(1, seen, 0)), error(ErrorCode::Changed));
    assert_eq!(answer(request(1, now, 9)), error(ErrorCode::InvalidRequest));
    assert_eq!(
        answer(request(1, now, u32::MAX)),
        error(ErrorCode::InvalidRequest)
    );
    assert_eq!(
        answer(Request::RemoveIgnored { item: 9 }),
        error(ErrorCode::NotFound)
    );
    assert_eq!(answer(request(1, now, 0)), Response::Done);
}

#[test]
fn an_ignored_finding_is_open_again_only_with_something_else() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let events = events_of(RuleId::UnsignedUnusualFolder, "one");
    let mut outputs = play(&mut core, at(1), &events);
    // A child of it, so that the finding has something to propose.
    outputs.extend(see(
        &mut core,
        at(2),
        start(
            20,
            Some(10),
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "powershell -w hidden -File a.ps1",
        ),
    ));
    assert_eq!(notified(&outputs), [(1, Level::High)]);
    let item = IgnoreTarget::Item;
    ignore(&mut core, at(3), 1, RuleId::UnsignedUnusualFolder, item);
    // One of its two clues is not ignored.
    assert_eq!(view(&mut core, 1).state, State::Open);
    ignore(&mut core, at(4), 1, RuleId::SuspiciousPowershell, item);
    assert_eq!(view(&mut core, 1).state, State::Ignored);
    assert_eq!(core.status().open_high, 0);

    // The rules still propose to act on what runs: the user has already decided.
    let ended = EventKind::ProcessEnded {
        process: process(20),
    };
    let outputs = see(&mut core, at(5), ended);
    assert_eq!(news(&outputs)[0].state, State::Ignored);
    assert!(!view(&mut core, 1).finding.actions.is_empty());
    assert_eq!(notified(&outputs), []);

    let known = analysis(
        r"C:\Users\user\Downloads\one\tool.exe",
        Vec::new(),
        Some(KnownMalware {
            name: None,
            source: MalwareSource::HashList,
        }),
    );
    let outputs = see(&mut core, at(100), known);
    assert_eq!(notified(&outputs), [(1, Level::High)]);
    assert_eq!(view(&mut core, 1).state, State::Open);
}

#[test]
fn a_finding_recognised_late_as_ignored_is_closed() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let rule = RuleId::SuspiciousPowershell;
    play(&mut core, at(1), &events_of(rule, "one"));
    ignore(&mut core, at(2), 1, rule, IgnoreTarget::Item);
    drop(core);

    // The program that starts it is known, its content not yet.
    let mut core = open(dir.path(), at(DAY / 1000));
    let mut events = events_of(rule, "one");
    let facts = events.remove(0);
    for event in &mut events {
        if let EventKind::ProcessStarted {
            process, parent, ..
        } = event
        {
            process.started = at(DAY / 1000);
            if let Some(parent) = parent {
                parent.started = at(DAY / 1000);
            }
        }
    }
    let outputs = play(&mut core, at(DAY / 1000), &events);
    let id = news(&outputs)[0].id;
    assert_eq!(view(&mut core, id).state, State::Open);
    see(&mut core, at(DAY / 1000 + 1), facts);
    assert_eq!(view(&mut core, id).state, State::Ignored);
    assert_eq!(core.status().open_review, 0);
}

#[test]
fn ignored_items_are_listed_latest_first_in_pages() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    for number in 0..5 {
        let place = format!("p{number}");
        let rule = RuleId::DefenderNarrowExclusion;
        play(&mut core, at(1), &events_of(rule, &place));
        ignore(&mut core, at(2), number + 1, rule, IgnoreTarget::Item);
    }
    let all: Vec<u64> = ignored(&mut core).iter().map(|item| item.item).collect();
    assert!(all.len() == 5 && all.is_sorted_by(|a, b| a > b));
    let mut paged = Vec::new();
    let mut cursor = None;
    loop {
        let request = Request::IgnoredItems {
            cursor,
            limit: limit(2),
        };
        let Response::IgnoredItems(page) = ask(&mut core, at(3), request).0 else {
            panic!("not a page");
        };
        paged.extend(page.items.iter().map(|item| item.item));
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(paged, all);
}

#[test]
fn settings_are_applied_told_and_kept() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let first = core.status().settings;
    assert!(first.observe_only && first.yara_rules);
    assert!(!first.full_script_logging && !first.hash_lists);
    let mut expected = first;
    for (setting, change) in [
        (Setting::ObserveOnly(false), 0),
        (Setting::FullScriptLogging(true), 1),
        (Setting::HashLists(true), 2),
        (Setting::YaraRules(false), 3),
    ] {
        match change {
            0 => expected.observe_only = false,
            1 => expected.full_script_logging = true,
            2 => expected.hash_lists = true,
            _ => expected.yara_rules = false,
        }
        let (response, outputs) = ask(&mut core, at(1), Request::ChangeSetting(setting));
        assert_eq!(response, Response::Done);
        assert!(outputs.contains(&Output::SettingsChanged(expected)));
        assert_eq!(statuses(&outputs)[0].settings, expected);
        // The same again changes nothing.
        let (response, outputs) = ask(&mut core, at(1), Request::ChangeSetting(setting));
        assert_eq!((response, outputs), (Response::Done, Vec::new()));
    }
    // A power cut.
    drop(core);
    let (core, outputs) = Core::open(config(dir.path()), at(2)).unwrap();
    assert_eq!(core.status().settings, expected);
    assert_eq!(outputs, [Output::SettingsChanged(expected)]);
}

#[test]
fn the_settings_of_a_store_that_comes_back_are_applied() {
    let parent = tempfile::tempdir().unwrap();
    let dir = parent.path().join("data");
    let mut core = open(&dir, at(0));
    let request = Request::ChangeSetting(Setting::ObserveOnly(false));
    let (response, outputs) = ask(&mut core, at(1), request.clone());
    assert_eq!(response, Response::Error(ErrorCode::Internal));
    assert_eq!(outputs, []);
    assert!(core.status().settings.observe_only);
    let list = Request::IgnoredItems {
        cursor: None,
        limit: limit(1),
    };
    assert_eq!(
        ask(&mut core, at(1), list).0,
        Response::Error(ErrorCode::Internal)
    );

    std::fs::create_dir(&dir).unwrap();
    let mut earlier = open(&dir, at(-DAY / 1000));
    ask(&mut earlier, at(-DAY / 1000), request);
    drop(earlier);
    let outputs = core.tick(at(20));
    let settings = core.status().settings;
    assert!(!settings.observe_only);
    assert!(outputs.contains(&Output::SettingsChanged(settings)));
}

#[test]
fn a_check_is_started_followed_and_stopped() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    // Nothing to stop.
    assert_eq!(
        ask(&mut core, at(1), Request::StopCheck),
        (Response::Done, Vec::new())
    );
    core.lost(5);
    core.tick(at(1));
    let (response, outputs) = ask(&mut core, at(2), Request::StartCheck);
    assert_eq!(response, Response::Done);
    assert_eq!(outputs[0], Output::StartCheck);
    assert!(statuses(&outputs)[0].check_running);
    assert_eq!(
        ask(&mut core, at(3), Request::StartCheck),
        (Response::Error(ErrorCode::Busy), Vec::new())
    );
    // Lost after it began: what the check has read already may lack it.
    core.lost(2);
    let outputs = core.check(CheckProgress::Running { done: 1, total: 9 });
    assert_eq!(
        outputs[0],
        Output::News(News::CheckProgress { done: 1, total: 9 })
    );
    core.check(CheckProgress::Complete);
    assert_eq!(core.status().lost_events, 2);
    assert!(!core.status().check_running);

    ask(&mut core, at(4), Request::StartCheck);
    let (response, outputs) = ask(&mut core, at(5), Request::StopCheck);
    assert_eq!(
        (response, outputs),
        (Response::Done, vec![Output::StopCheck])
    );
    // It runs until the caller says that it stopped.
    assert!(core.status().check_running);
    core.check(CheckProgress::Stopped);
    assert!(!core.status().check_running);
    assert_eq!(core.status().lost_events, 2);
}

#[test]
fn stopping_the_protection_is_told() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let (response, outputs) = ask(&mut core, at(1), Request::StopProtection);
    assert_eq!(response, Response::Done);
    assert_eq!(outputs[0], Output::StopProtection);
    assert!(!statuses(&outputs)[0].protecting);
    assert_eq!(ask(&mut core, at(1), Request::Subscribe).0, Response::Done);
}

/// Ignores two things, stops ignoring one, and changes a setting; each until it succeeds.
/// Returns how many requests failed.
fn requests_until_done(core: &mut Core, dir: &Path, case: &str, repair: fn(&mut Core)) -> u32 {
    let mut failures = 0;
    let mut now = 10;
    for step in 0..4 {
        loop {
            now += 20;
            let before = (core.status().settings, ignored(core));
            let open_before = core.status();
            let (response, outputs) = match step {
                0 => ignore(core, at(now), 1, RuleId::YaraMatch, IgnoreTarget::Item),
                1 => ignore(
                    core,
                    at(now),
                    2,
                    RuleId::DefenderWeakened,
                    IgnoreTarget::Item,
                ),
                2 => {
                    let Some(first) = ignored(core).last().map(|item| item.item) else {
                        panic!("{case}: nothing is ignored");
                    };
                    ask(core, at(now), Request::RemoveIgnored { item: first })
                }
                _ => {
                    let request = Request::ChangeSetting(Setting::ObserveOnly(false));
                    ask(core, at(now), request)
                }
            };
            if response == Response::Done {
                break;
            }
            failures += 1;
            assert!(failures < 10, "{case}: {step} never succeeds");
            assert!(matches!(
                response,
                Response::Error(ErrorCode::StorageFull | ErrorCode::Internal)
            ));
            assert_eq!(core.status().settings, before.0, "{case} {step}");
            assert!(
                !outputs
                    .iter()
                    .any(|output| matches!(output, Output::SettingsChanged(_))),
                "{case} {step}"
            );
            assert_eq!(core.status().failed_parts, [Part::Store], "{case} {step}");
            // What is told agrees with what is shown.
            let still_open = (open_before.open_review, open_before.open_high);
            let shown = (core.status().open_review, core.status().open_high);
            assert!(
                news(&outputs).is_empty() == (still_open == shown),
                "{case} {step}"
            );
            repair(core);
            core.tick(at(now + 15));
            assert_eq!(core.status().failed_parts, [], "{case} {step}");
        }
    }
    drop(Store::open(dir, at(now)));
    failures
}

fn ready_to_ignore(dir: &Path) -> Core {
    let mut core = open(dir, at(0));
    play(&mut core, at(1), &events_of(RuleId::YaraMatch, "one"));
    play(
        &mut core,
        at(1),
        &events_of(RuleId::DefenderWeakened, "one"),
    );
    core.tick(at(2));
    core
}

#[test]
fn a_request_that_cannot_be_saved_fails_and_succeeds_once_repeated() {
    let mut failed = 0;
    for room in 0..12 {
        let dir = tempfile::tempdir().unwrap();
        let mut core = ready_to_ignore(dir.path());
        core.archive.fault.room = Some(room);
        let case = format!("room {room}");
        failed += requests_until_done(&mut core, dir.path(), &case, |core| {
            core.archive.fault.room = None;
        });
        end(core, dir.path(), &case);
    }
    // Two writes to ignore or to stop ignoring, one for the setting.
    assert_eq!(failed, 7);

    let dir = tempfile::tempdir().unwrap();
    let mut core = ready_to_ignore(dir.path());
    core.archive.fault.sync = true;
    let failed = requests_until_done(&mut core, dir.path(), "sync", |core| {
        core.archive.fault.sync = false;
    });
    assert_eq!(failed, 1);
    end(core, dir.path(), "sync");
}

fn end(mut core: Core, dir: &Path, case: &str) {
    let left = ignored(&mut core);
    assert_eq!(left.len(), 1, "{case}");
    assert!(core.close(at(1000)), "{case}");
    assert_eq!(ids_in(dir, tripwarden_store::State::Open), [1], "{case}");
    assert_eq!(ids_in(dir, tripwarden_store::State::Ignored), [2], "{case}");
    let mut core = open(dir, at(1001));
    assert_eq!(ignored(&mut core), left, "{case}");
    assert!(!core.status().settings.observe_only, "{case}");
}

#[test]
fn nothing_is_done_before_it_is_on_the_disk() {
    let item = |core: &mut Core| ignored(core)[0].item;
    for step in 0..3 {
        let dir = tempfile::tempdir().unwrap();
        let mut core = ready_to_ignore(dir.path());
        let rule = RuleId::DefenderWeakened;
        ignore(&mut core, at(3), 2, rule, IgnoreTarget::Item);
        core.archive.fault.sync = true;
        let (response, outputs) = match step {
            0 => ignore(&mut core, at(4), 1, RuleId::YaraMatch, IgnoreTarget::Item),
            1 => {
                let item = item(&mut core);
                ask(&mut core, at(4), Request::RemoveIgnored { item })
            }
            _ => {
                let request = Request::ChangeSetting(Setting::HashLists(true));
                ask(&mut core, at(4), request)
            }
        };
        assert_eq!(response, Response::Error(ErrorCode::Internal), "{step}");
        assert_eq!(statuses(&outputs)[0].failed_parts, [Part::Store]);
        assert!(!core.status().settings.hash_lists);
    }
}

#[test]
fn a_finding_ignored_twice_needs_both_to_go() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let rule = RuleId::YaraMatch;
    play(&mut core, at(1), &events_of(rule, "one"));
    ignore(&mut core, at(2), 1, rule, IgnoreTarget::Item);
    ignore(&mut core, at(3), 1, rule, IgnoreTarget::Folder);
    let items = ignored(&mut core);
    assert_eq!(items.len(), 2);
    for (item, state) in items.iter().zip([State::Ignored, State::Open]) {
        let request = Request::RemoveIgnored { item: item.item };
        assert_eq!(ask(&mut core, at(4), request).0, Response::Done);
        assert_eq!(view(&mut core, 1).state, state);
    }
}

#[test]
fn a_finding_that_is_not_saved_can_be_ignored_once_the_store_works() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    core.archive.fault.room = Some(0);
    for kind in unsigned(10, "a.exe", 1) {
        see(&mut core, at(1), kind);
    }
    let rule = RuleId::UnsignedUnusualFolder;
    let (response, _) = ignore(&mut core, at(2), 1, rule, IgnoreTarget::Item);
    assert_eq!(response, Response::Error(ErrorCode::StorageFull));
    assert_eq!(view(&mut core, 1).state, State::Open);
    core.archive.fault.room = None;
    let (response, _) = ignore(&mut core, at(3), 1, rule, IgnoreTarget::Item);
    assert_eq!(response, Response::Done);
    assert!(core.archive.is_unsaved(1));
    core.tick(at(20));
    assert!(core.close(at(21)));
    assert_eq!(ids_in(dir.path(), tripwarden_store::State::Ignored), [1]);
}

#[test]
fn a_hosts_finding_is_closed_once_every_site_in_it_is_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    let lines = [hosts_line("paypal.com"), hosts_line("poste.it")];
    play(&mut core, at(1), &lines);
    assert_eq!(view(&mut core, 1).finding.clues.len(), 2);

    let ignore_clue = |core: &mut Core, clue| {
        let request = Request::AddIgnored {
            finding: 1,
            revision: view(core, 1).revision,
            clue,
            target: IgnoreTarget::Item,
        };
        assert_eq!(ask(core, at(2), request).0, Response::Done);
    };
    ignore_clue(&mut core, 0);
    assert_eq!(view(&mut core, 1).state, State::Open);
    ignore_clue(&mut core, 1);
    assert_eq!(view(&mut core, 1).state, State::Ignored);

    drop(core);
    let mut core = open(dir.path(), at(100));
    assert!(news(&play(&mut core, at(101), &lines)).is_empty());
}

#[test]
fn a_dismissed_hosts_finding_speaks_again_for_another_site() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = open(dir.path(), at(0));
    play(&mut core, at(1), &[hosts_line("paypal.com")]);
    let request = Request::Dismiss {
        finding: 1,
        revision: view(&mut core, 1).revision,
    };
    assert_eq!(ask(&mut core, at(2), request).0, Response::Done);

    let outputs = play(&mut core, at(3), &[hosts_line("poste.it")]);
    assert_eq!(view(&mut core, 1).state, State::Open);
    assert!(!news(&outputs).is_empty());
    // Told at once, or once enough has passed since the last notification.
    let later = core.tick(at(DAY));
    assert!(!notified(&outputs).is_empty() || !notified(&later).is_empty());
}
