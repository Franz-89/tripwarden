//! Answers: they are read back as written and always fit in one message, or say that they do not.

use tripwarden_core::{
    Action, Finding, IgnoreEntry, IgnoreScope, KnownMalware, Level, MalwareSource, ProcessKey,
    Program, RuleId, Sha256, Signature, Timestamp, Weight, WinPath, YaraMatch,
};
use tripwarden_protocol::{
    CheckOutcome, CheckResult, ClosingReason, ErrorCode, Failure, FindingSummary, FindingView,
    FrameError, IgnoredItem, MAX_RESPONSE_BYTES, News, NotExamined, Outcome, Page, PageLimit, Part,
    QuarantinedItem, Response, Run, ScanReport, ServerMessage, Settings, Starter, State, Status,
    Step, StoppedBy, UndoResult, read_frame, write_frame,
};

fn send(message: &ServerMessage) -> Result<Vec<u8>, FrameError> {
    let mut sent = Vec::new();
    match write_frame(&mut sent, message, MAX_RESPONSE_BYTES) {
        Ok(()) => Ok(sent),
        Err(error) => {
            assert!(sent.is_empty());
            Err(error)
        }
    }
}

fn reply(response: Response) -> ServerMessage {
    ServerMessage::Reply {
        id: u64::MAX,
        response,
    }
}

fn ignored(item: u64, path_bytes: usize) -> IgnoredItem {
    IgnoredItem {
        item,
        added: Timestamp(1),
        entry: IgnoreEntry {
            rule: RuleId::UnsignedUnusualFolder,
            scope: IgnoreScope::Folder(WinPath::new("x".repeat(path_bytes))),
        },
    }
}

fn page(
    items: impl IntoIterator<Item = IgnoredItem>,
    limit: u32,
) -> Result<Page<IgnoredItem>, FrameError> {
    Page::fill(items, PageLimit::new(limit).unwrap(), |item| item.item)
}

#[test]
fn every_message_of_the_service_is_read_back() {
    let summary = FindingSummary {
        id: 1,
        revision: 2,
        state: State::Open,
        level: Level::High,
        first_at: Timestamp(1),
        last_at: Timestamp(2),
        rules: vec![RuleId::YaraMatch],
    };
    let status = Status {
        protecting: true,
        check_running: false,
        open_review: 1,
        open_high: 2,
        lost_events: 3,
        failed_parts: vec![Part::Analyzer],
        settings: Settings {
            observe_only: true,
            full_script_logging: false,
            hash_lists: false,
            yara_rules: true,
        },
    };
    let run = Run {
        run: 1,
        finding: 1,
        at: Timestamp(5),
        steps: vec![
            Step {
                action: Action::EnableDefender,
                outcome: Some(Outcome::Failed(Failure::Other(-5))),
                can_undo: false,
                undone: false,
            },
            Step {
                action: Action::EnableDefender,
                outcome: None,
                can_undo: true,
                undone: true,
            },
        ],
    };
    let finding = FindingView {
        revision: 2,
        state: State::SetAside,
        finding: Finding {
            id: 1,
            level: Level::Review,
            clues: Vec::new(),
            programs: Vec::new(),
            files: Vec::new(),
            actions: vec![Action::EnableDefender],
            proxy_programs: Vec::new(),
            supersedes: vec![7],
        },
    };
    let quarantined = QuarantinedItem {
        item: 1,
        at: Timestamp(1),
        finding: 1,
        path: WinPath::new(r"C:\Users\user\a.exe"),
        sha256: Sha256([1; 32]),
        size: 10,
    };
    let check = CheckResult {
        number: 3,
        by: Starter::Administrator,
        outcome: CheckOutcome::Stopped(StoppedBy::Author),
        items_read: 4,
        items_not_read: 5,
        analyses_waiting: 6,
    };
    let limit = PageLimit::new(5).unwrap();
    let messages = [
        ServerMessage::News(News::Finding(summary.clone())),
        ServerMessage::News(News::Status(status.clone())),
        ServerMessage::News(News::CheckProgress { done: 1, total: 2 }),
        ServerMessage::News(News::Closing(ClosingReason::TooMuchNews)),
        ServerMessage::News(News::CheckEnded(check)),
        reply(Response::CheckStarted { number: 1 }),
        reply(Response::CheckRunning {
            number: 2,
            by: Starter::Service,
            yours: false,
        }),
        reply(Response::CheckTooSoon { seconds: 299 }),
        reply(Response::LastCheck {
            check: Some(check),
            yours: true,
        }),
        reply(Response::LastCheck {
            check: None,
            yours: false,
        }),
        reply(Response::Error(ErrorCode::OthersCheck)),
        reply(Response::Status(status)),
        reply(Response::Findings(
            Page::fill([summary], limit, |s| s.id).unwrap(),
        )),
        reply(Response::Finding(Box::new(finding))),
        reply(Response::History(
            Page::fill([run.clone()], limit, |r| r.run).unwrap(),
        )),
        reply(Response::IgnoredItems(page([ignored(1, 3)], 5).unwrap())),
        reply(Response::QuarantineList(
            Page::fill([quarantined], limit, |q| q.item).unwrap(),
        )),
        reply(Response::Ran(run)),
        reply(Response::Undone(vec![UndoResult {
            step: 0,
            failed: Some(Failure::Redirected),
        }])),
        reply(Response::Done),
        reply(Response::SetAside(9)),
        reply(Response::Error(ErrorCode::Changed)),
        reply(Response::Scanned(Box::new(ScanReport {
            read_path: Some(r"C:\Program Files\a.exe".into()),
            sha256: Some(Sha256([7; 32])),
            signature: Some(Signature::Unsigned),
            known: Some(KnownMalware {
                name: Some("Demo".into()),
                source: MalwareSource::HashList,
            }),
            yara: vec![YaraMatch {
                rule: "demo".into(),
                weight: Weight::Medium,
                author: Some("someone".into()),
            }],
            not_examined: None,
            hash_lists: true,
            yara_rules: true,
            finding: Some(3),
        }))),
        reply(Response::Scanned(Box::new(ScanReport {
            read_path: None,
            sha256: None,
            signature: None,
            known: None,
            yara: Vec::new(),
            not_examined: Some(NotExamined::Failed {
                reason: "The file cannot be opened.".into(),
            }),
            hash_lists: false,
            yara_rules: true,
            finding: None,
        }))),
    ];
    for message in messages {
        let sent = send(&message).unwrap();
        let back = read_frame(&mut sent.as_slice(), MAX_RESPONSE_BYTES).unwrap();
        assert_eq!(back, Some(message));
    }
}

#[test]
fn a_report_names_the_file_really_read_only_when_it_is_another() {
    let report = |read_path: Option<&str>| {
        Response::Scanned(Box::new(ScanReport {
            read_path: read_path.map(str::to_owned),
            sha256: None,
            signature: None,
            known: None,
            yara: Vec::new(),
            not_examined: None,
            hash_lists: true,
            yara_rules: true,
            finding: None,
        }))
    };
    let real = r"C:\Program Files\a.exe";
    let said = |asked: &str| report(None).read_from(asked, real);
    assert_eq!(said(r"C:\PROGRA~1\a.exe"), report(Some(real)));
    assert_eq!(said(real), report(None));
    // The same file however its name is written, except letters that Windows tells apart.
    assert_eq!(said(r"c:\program files\A.EXE"), report(None));
    let long_s = "C:\\\u{17f}etup.exe";
    let answer = report(None).read_from(long_s, r"C:\setup.exe");
    assert_eq!(answer, report(Some(r"C:\setup.exe")));
    // Nothing else says which file was read.
    let busy = Response::Error(ErrorCode::Busy);
    assert_eq!(busy.clone().read_from(r"C:\a", r"C:\b"), busy);
}

#[test]
fn a_page_stops_at_its_limit_and_says_where_to_go_on() {
    let items = || (1..=5).map(|item| ignored(item, 3));
    let first = page(items(), 2).unwrap();
    assert_eq!((first.items.len(), first.next), (2, Some(2)));
    let all = page(items(), 5).unwrap();
    assert_eq!((all.items.len(), all.next), (5, None));
    let none = page([], 5).unwrap();
    assert_eq!((none.items.len(), none.next), (0, None));
}

#[test]
fn a_page_stops_where_one_more_item_would_not_fit_in_a_message() {
    // Nine items of just under 1 MiB: eight fit in an answer of 8 MiB.
    let size = 1024 * 1024 - 1024;
    let got = page((1..=9).map(|item| ignored(item, size)), 100).unwrap();
    assert_eq!((got.items.len(), got.next), (8, Some(8)));
    send(&reply(Response::IgnoredItems(got))).unwrap();
}

#[test]
fn a_page_is_sendable_at_every_size_close_to_the_limit() {
    let around = MAX_RESPONSE_BYTES / 2;
    for size in (around - 1200..around).step_by(97) {
        let got = page((1..=2).map(|item| ignored(item, size)), 100).unwrap();
        send(&reply(Response::IgnoredItems(got))).unwrap();
    }
}

#[test]
fn an_item_that_fits_in_no_message_is_a_distinct_error() {
    let huge = || ignored(1, MAX_RESPONSE_BYTES);
    assert!(matches!(page([huge()], 5), Err(FrameError::TooLarge)));
    // After items that fit, it only ends the page.
    let got = page([ignored(1, 3), huge()], 5).unwrap();
    assert_eq!((got.items.len(), got.next), (1, Some(1)));
}

#[test]
fn a_finding_that_does_not_fit_is_refused_whole_and_can_be_said_so() {
    let view = FindingView {
        revision: 1,
        state: State::Open,
        finding: Finding {
            id: 1,
            level: Level::High,
            clues: Vec::new(),
            programs: vec![Program {
                command_omitted: 0,
                process: ProcessKey {
                    pid: 1,
                    started: Timestamp(1),
                },
                parent: None,
                image: None,
                command_line: Some("x".repeat(MAX_RESPONSE_BYTES)),
                facts: None,
                suspected: false,
            }],
            files: Vec::new(),
            actions: Vec::new(),
            proxy_programs: Vec::new(),
            supersedes: Vec::new(),
        },
    };
    let message = reply(Response::Finding(Box::new(view)));
    assert!(matches!(send(&message), Err(FrameError::TooLarge)));
    send(&reply(Response::Error(ErrorCode::TooLarge))).unwrap();
}

#[test]
fn each_reason_of_a_closing_has_a_fixed_form() {
    for (reason, name) in [
        (ClosingReason::TooManyConnections, "too_many_connections"),
        (ClosingReason::TooMuchNews, "too_much_news"),
        (ClosingReason::ServiceStopping, "service_stopping"),
    ] {
        let message = ServerMessage::News(News::Closing(reason));
        let sent = send(&message).unwrap();
        let json = format!(r#"{{"news":{{"closing":"{name}"}}}}"#);
        assert_eq!(&sent[4..], json.as_bytes());

        let mut reader = sent.as_slice();
        let back = read_frame(&mut reader, MAX_RESPONSE_BYTES).unwrap();
        assert_eq!(back, Some(message));
        let after: Option<ServerMessage> = read_frame(&mut reader, MAX_RESPONSE_BYTES).unwrap();
        assert_eq!(after, None);
    }
}
