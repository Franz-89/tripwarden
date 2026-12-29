mod common;

use common::*;
use serde_json::{Value, json};
use tripwarden_cli::{Exit, LinkError, failure_words};
use tripwarden_core::{
    Action, Clue, Level, ProxyKind, ProxySetting, RuleId, Subject, Timestamp, UserScope, Weight,
};
use tripwarden_protocol::{
    CheckOutcome, ErrorCode, Failure as Why, IgnoredItem, News, Outcome, Page, QuarantinedItem,
    Request, Response, Run, Setting, State, Step, StoppedBy, UndoResult,
};

/// Compares with the file under `golden/`; run with `UPDATE_GOLDEN=1` to write it again.
fn golden(name: &str, out: &str) {
    let file = format!("{}/tests/golden/{name}.json", env!("CARGO_MANIFEST_DIR"));
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(&file, out).unwrap();
    }
    let wanted = std::fs::read_to_string(&file).unwrap_or_else(|error| panic!("{file}: {error}"));
    assert_eq!(out, wanted.replace("\r\n", "\n"), "{name}");
}

#[test]
fn status_is_one_line_in_an_envelope() {
    let fake = Fake::default();
    let (out, exit) = ran("status --json", &fake);
    assert_eq!(exit, Exit::Done);
    assert_eq!(
        out,
        concat!(
            r#"{"format":1,"command":"status","data":{"protecting":true,"check_running":false,"#,
            r#""open_review":1,"open_high":2,"set_aside":0,"lost_events":3,"failed_parts":[],"#,
            r#""settings":{"observe_only":false,"full_script_logging":false,"#,
            r#""hash_lists":true,"yara_rules":true}}}"#,
            "\n"
        )
    );
}

#[test]
fn every_failure_has_a_word_and_an_exit_code() {
    let lost = || LinkError::Lost("gone".to_owned());
    let version = LinkError::VersionMismatch { ours: 8, theirs: 9 };
    for (error, word, exit) in [
        (LinkError::NotRunning, "service_not_running", 4),
        (LinkError::Denied, "connection_refused", 4),
        (version, "version_mismatch", 4),
        (lost(), "connection_lost", 4),
        (LinkError::NotTheService, "not_the_service", 4),
    ] {
        let fake = Fake::default();
        fake.0.borrow_mut().connections.push_back(Err(error));
        let (out, ended) = ran("status --json", &fake);
        let said = document(&out);
        assert_eq!(said["error"]["code"], word);
        assert!(said["error"]["message"].as_str().unwrap().len() > 5);
        assert!(said.get("data").is_none());
        assert_eq!(ended.code(), exit, "{word}");
    }
    for (code, word, exit) in [
        (ErrorCode::Changed, "changed", 5),
        (ErrorCode::NotFound, "not_found", 5),
        (ErrorCode::NotAuthorized, "needs_administrator", 2),
        (ErrorCode::InvalidRequest, "invalid_request", 5),
        (ErrorCode::ObserveOnly, "observe_only", 5),
        (ErrorCode::Busy, "busy", 5),
        (ErrorCode::ActionRunning, "action_running", 5),
        (ErrorCode::OthersCheck, "others_check", 5),
        (ErrorCode::StorageFull, "storage_full", 5),
        (ErrorCode::TooLarge, "too_large", 1),
        (ErrorCode::Internal, "internal", 1),
    ] {
        let fake = Fake::answering([Response::Error(code)]);
        let (out, ended) = ran("history --json", &fake);
        assert_eq!(document(&out)["error"]["code"], word);
        assert_eq!(ended.code(), exit, "{word}");
    }
    let fake = Fake::answering([Response::Done]);
    let (out, ended) = ran("history --json", &fake);
    assert_eq!(document(&out)["error"]["code"], "unexpected_answer");
    assert_eq!(ended, Exit::Failed);
}

#[test]
fn a_pipe_of_another_program_is_told_with_what_to_do() {
    let said = |line: &str, error| {
        let fake = Fake::default();
        fake.0.borrow_mut().connections.push_back(Err(error));
        let (out, _) = ran(line, &fake);
        document(&out)["error"]["message"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    for line in ["status --json", "watch --json", r"scan C:\a.exe --json"] {
        let message = said(line, LinkError::NotTheService);
        for words in [
            "does not belong",
            "may be hostile",
            "Process Explorer",
            "Remove",
        ] {
            assert!(message.contains(words), "{line}: {message}");
        }
        assert!(!said(line, LinkError::NotRunning).contains("hostile"));
    }
}

#[test]
fn wrong_use_is_told_as_json_when_json_was_asked() {
    let fake = Fake::default();
    let (out, exit) = ran("dismiss 7 --json", &fake);
    let said = document(&out);
    assert_eq!(said["command"], "dismiss");
    assert_eq!(said["error"]["code"], "usage");
    assert_eq!(exit, Exit::WrongUse);
    let (out, exit) = ran("frobnicate --json", &fake);
    assert_eq!(document(&out)["command"], Value::Null);
    assert_eq!(exit, Exit::WrongUse);
    assert!(fake.asked().is_empty());
}

#[test]
fn the_characters_missing_from_a_command_line_are_told() {
    let said = |line: Option<&str>, omitted| {
        let mut view = view();
        view.finding.programs[0].command_line = line.map(Into::into);
        view.finding.programs[0].command_omitted = omitted;
        let fake = Fake::answering([Response::Finding(Box::new(view))]);
        document(&ran("show 7 --json", &fake).0)["data"]["programs"][0]["command_omitted"].clone()
    };
    assert_eq!(said(Some("a … b"), 3_208), 3_208);
    assert_eq!(said(Some("a … b"), 0), 0);
    // Nothing is known of a line that is not known.
    assert_eq!(said(None, 0), Value::Null);
}

#[test]
fn a_folder_that_was_not_read_whole_is_named() {
    let mut view = view();
    view.finding.clues[0].rule = RuleId::UnreadFolder;
    view.finding.clues[0].subject = Subject::FolderUnread {
        location: path(r"C:\Users\user\Desktop"),
        reason: tripwarden_core::Unexamined::TooLarge,
    };
    let fake = Fake::answering([Response::Finding(Box::new(view))]);
    let clue = &document(&ran("show 7 --json", &fake).0)["data"]["clues"][0];
    assert_eq!(clue["rule"], "unread-folder");
    assert_eq!(
        clue["subject"],
        json!({
            "type": "folder_unread",
            "path": {"text": r"C:\Users\user\Desktop", "lossy": false},
            "why": "too_large",
        })
    );
}

#[test]
fn a_finding_is_shown_in_full() {
    let fake = Fake::answering([Response::Finding(Box::new(view()))]);
    let (out, exit) = ran("show 7 --json", &fake);
    assert_eq!(exit, Exit::Done);
    golden("show", &out);
    // The user is named by identifier only in the technical part, once.
    assert_eq!(out.matches(SID).count(), 1);
}

#[test]
fn lists_are_the_same_shape() {
    let fake = Fake::default();
    fake.0.borrow_mut().findings = vec![
        summary(3, Level::High, State::Open),
        summary(2, Level::Info, State::Superseded),
        summary(1, Level::Review, State::Resolved),
    ];
    golden("findings", &ran("findings --json", &fake).0);

    let run = Run {
        run: 4,
        finding: 7,
        at: Timestamp(1_700_000_000_000),
        steps: steps(),
    };
    let fake = Fake::answering([Response::History(page(vec![run]))]);
    golden("history", &ran("history --json", &fake).0);

    let fake = Fake::answering([Response::QuarantineList(page(vec![held()]))]);
    golden("quarantine", &ran("quarantine --json", &fake).0);

    let item = IgnoredItem {
        item: 9,
        added: Timestamp(1_700_000_000_000),
        entry: ignored_extension(),
    };
    let fake = Fake::answering([Response::IgnoredItems(page(vec![item]))]);
    let (out, _) = ran("ignored --json", &fake);
    golden("ignored", &out);
    assert!(!out.contains(SID));
}

fn steps() -> Vec<Step> {
    let step = |outcome, can_undo, undone| Step {
        action: Action::EnableDefender,
        outcome,
        can_undo,
        undone,
    };
    vec![
        step(Some(Outcome::Done), true, false),
        step(Some(Outcome::Failed(Why::Other(5))), false, false),
        step(None, true, true),
    ]
}

fn held() -> QuarantinedItem {
    QuarantinedItem {
        item: 2,
        at: Timestamp(1_700_000_000_000),
        finding: 7,
        path: path(r"C:\Users\user\a.exe"),
        sha256: tripwarden_core::Sha256([0xab; 32]),
        size: 1234,
    }
}

#[test]
fn what_comes_from_the_pc_is_written_in_ascii_on_one_line_and_in_full() {
    let hostile = format!(
        "C:\\a\u{202e}txt.exe\r\n\u{1b}[2J\u{7f}\u{9b}\u{2028} caff\u{e8} \u{1f600}{}",
        " ".repeat(5_000)
    );
    let mut view = view();
    view.finding.programs[0].command_line = Some(hostile.clone());
    view.finding.programs[0].image = Some(tripwarden_core::WinPath {
        text: hostile.clone(),
        lossy: true,
    });
    let fake = Fake::answering([Response::Finding(Box::new(view))]);
    let (out, _) = ran("show 7 --json", &fake);
    assert!(out.is_ascii());
    assert!(
        out.trim_end_matches('\n').chars().all(|c| !c.is_control()),
        "a control character"
    );
    let said = document(&out);
    let program = &said["data"]["programs"][0];
    assert_eq!(program["command_line"], hostile.as_str());
    assert_eq!(program["path"]["text"], hostile.as_str());
    assert_eq!(program["path"]["lossy"], true);
}

#[test]
fn a_time_that_has_no_date_keeps_its_milliseconds() {
    for (ms, utc) in [
        (0, json!("1970-01-01T00:00:00.000Z")),
        (-1, json!("1969-12-31T23:59:59.999Z")),
        (951_827_696_007, json!("2000-02-29T12:34:56.007Z")),
        (253_402_300_799_999, json!("9999-12-31T23:59:59.999Z")),
        (253_402_300_800_000, Value::Null),
        (i64::MAX, Value::Null),
        (i64::MIN, Value::Null),
    ] {
        let mut finding = summary(1, Level::High, State::Open);
        finding.last_at = Timestamp(ms);
        let fake = Fake::default();
        fake.0.borrow_mut().findings = vec![finding];
        let (out, _) = ran("findings --json", &fake);
        let at = &document(&out)["data"]["items"][0]["last_at"];
        assert_eq!((&at["utc"], at["ms"].as_i64()), (&utc, Some(ms)));
    }
}

#[test]
fn a_list_that_cannot_be_followed_to_its_end_says_so() {
    let stuck = Response::Findings(Page {
        items: vec![summary(5, Level::Info, State::Open)],
        next: Some(5),
    });
    let fake = Fake::answering([stuck.clone(), stuck.clone()]);
    let (out, exit) = ran("findings --json", &fake);
    assert_eq!(document(&out)["data"]["truncated"], true);
    assert_eq!(exit, Exit::CheckIncomplete);
    // Nothing found in what was listed is not all clear.
    let fake = Fake::answering([stuck.clone(), stuck]);
    let (_, exit) = ran("findings --json --fail-on high", &fake);
    assert_eq!(exit, Exit::CheckIncomplete);
    assert_eq!(fake.asked().len(), 2);
}

#[test]
fn fail_on_counts_what_is_still_open_at_that_level() {
    for (level, state, review, high) in [
        (Level::High, State::Open, 6, 6),
        (Level::Review, State::Open, 6, 0),
        (Level::Info, State::Open, 0, 0),
        (Level::High, State::SetAside, 6, 6),
        (Level::High, State::Resolved, 0, 0),
        (Level::High, State::Ignored, 0, 0),
        (Level::High, State::Dismissed, 0, 0),
        (Level::High, State::Superseded, 0, 0),
    ] {
        for (line, code) in [
            ("findings --json --fail-on review", review),
            ("findings --json --fail-on high", high),
            ("findings --json", 0),
        ] {
            let fake = Fake::default();
            fake.0.borrow_mut().findings = vec![summary(1, level, state)];
            assert_eq!(
                ran(line, &fake).1.code(),
                code,
                "{line} {level:?} {state:?}"
            );
        }
    }
}

#[test]
fn a_change_without_elevation_asks_the_service_nothing() {
    for line in [
        "dismiss 7 --yes --revision 3",
        "act 7 --all --yes --revision 3",
        "undo 4 --all --yes",
        "restore 2 --yes",
        "delete 2 --yes",
        "ignore 7 1 --yes --revision 3",
        "unignore 2",
        "set observe-only off",
    ] {
        let fake = Fake::default();
        let (out, exit) = ran_as(&format!("{line} --json"), &fake, false, &|| false);
        assert_eq!(document(&out)["error"]["code"], "needs_administrator");
        assert_eq!(exit, Exit::NeedsAdministrator, "{line}");
        assert!(fake.0.borrow().connected == 0, "{line}");
    }
}

fn shown() -> Response {
    Response::Finding(Box::new(view()))
}

#[test]
fn another_revision_or_a_closed_finding_changes_nothing() {
    for line in [
        "dismiss 7 --yes --revision 2",
        "act 7 --all --yes --revision 2",
        "ignore 7 1 --yes --revision 2",
    ] {
        // The service knows whether that revision said the same, and is asked with it.
        let fake = Fake::answering([shown(), Response::Error(ErrorCode::Changed)]);
        let (out, exit) = ran(&format!("{line} --json"), &fake);
        assert_eq!(document(&out)["error"]["code"], "changed", "{line}");
        assert_eq!(exit, Exit::Refused);
        let asked = fake.asked();
        assert_eq!(asked[0], Request::Finding { id: 7 });
        let named = match asked[1] {
            Request::Dismiss { revision, .. }
            | Request::RunActions { revision, .. }
            | Request::AddIgnored { revision, .. } => revision,
            ref other => panic!("{other:?}"),
        };
        assert_eq!((named, asked.len()), (2, 2), "{line}");
    }
    // What is not there any more was there then.
    for line in [
        "act 7 9 --yes --revision 2",
        "ignore 7 9 --yes --revision 2",
    ] {
        let fake = Fake::answering([shown()]);
        let (out, _) = ran(&format!("{line} --json"), &fake);
        assert_eq!(document(&out)["error"]["code"], "changed", "{line}");
        assert_eq!(fake.asked(), [Request::Finding { id: 7 }]);
    }
    let mut closed = view();
    closed.state = State::Resolved;
    for line in ["dismiss 7", "act 7 --all"] {
        let fake = Fake::answering([Response::Finding(Box::new(closed.clone()))]);
        let (out, exit) = ran(&format!("{line} --yes --revision 3 --json"), &fake);
        assert_eq!(document(&out)["error"]["code"], "not_open", "{line}");
        assert_eq!(exit, Exit::Refused);
        assert_eq!(fake.asked().len(), 1);
    }
    let fake = Fake::answering([shown()]);
    let (out, _) = ran("act 7 4 --yes --revision 3 --json", &fake);
    assert_eq!(document(&out)["error"]["code"], "not_found");
    assert_eq!(fake.asked().len(), 1);
}

#[test]
fn what_was_run_is_told_step_by_step() {
    let run = |outcomes: &[Outcome]| {
        Response::Ran(Run {
            run: 4,
            finding: 7,
            at: Timestamp(1_700_000_000_000),
            steps: outcomes
                .iter()
                .map(|&outcome| Step {
                    action: Action::EnableDefender,
                    outcome: Some(outcome),
                    can_undo: false,
                    undone: false,
                })
                .collect(),
        })
    };
    let done = [Outcome::Done, Outcome::AlreadyGone];
    let fake = Fake::answering([shown(), run(&done)]);
    let (out, exit) = ran("act 7 3 1 3 --yes --revision 3 --json", &fake);
    assert_eq!(exit, Exit::Done);
    golden("act", &out);
    assert_eq!(
        fake.asked()[1],
        Request::RunActions {
            finding: 7,
            revision: 3,
            actions: vec![0, 2]
        }
    );
    for outcomes in [
        &[Outcome::Done, Outcome::Failed(Why::Refused)][..],
        &done[..1],
    ] {
        let fake = Fake::answering([shown(), run(outcomes)]);
        let (out, exit) = ran("act 7 1 3 --yes --revision 3 --json", &fake);
        assert_eq!(document(&out)["data"]["all_done"], false);
        assert_eq!(exit, Exit::Failed);
    }
}

#[test]
fn a_change_with_no_answer_may_have_happened() {
    for answer in [
        Err(LinkError::Lost("gone".to_owned())),
        Ok(Response::Error(ErrorCode::Internal)),
    ] {
        let fake = Fake::default();
        fake.0.borrow_mut().answers = [Ok(shown()), answer].into();
        let (out, exit) = ran("dismiss 7 --yes --revision 3 --json", &fake);
        let said = document(&out);
        assert_eq!(said["error"]["code"], "outcome_unknown", "{out}");
        assert!(
            said["error"]["message"]
                .as_str()
                .unwrap()
                .contains("history")
        );
        assert_eq!(exit, Exit::Failed);
    }
}

#[test]
fn the_other_changes_send_what_was_asked_and_say_it_is_done() {
    let cases: [(&str, Vec<Response>, Request, Value); 6] = [
        (
            "dismiss 7 --yes --revision 3",
            vec![shown(), Response::Done],
            Request::Dismiss {
                finding: 7,
                revision: 3,
            },
            json!({"finding": 7, "dismissed": true}),
        ),
        (
            "ignore 7 2 --folder --yes --revision 3",
            vec![shown(), Response::Done],
            Request::AddIgnored {
                finding: 7,
                revision: 3,
                clue: 1,
                target: tripwarden_protocol::IgnoreTarget::Folder,
            },
            json!({"finding": 7, "clue": 2, "folder": true, "ignored": true}),
        ),
        (
            "restore 2 --yes",
            vec![Response::Undone(vec![UndoResult {
                step: 0,
                failed: None,
            }])],
            Request::RestoreQuarantined { item: 2 },
            json!({"item": 2, "restored": true, "failure": null}),
        ),
        (
            "delete 2 --yes",
            vec![Response::Done],
            Request::DeleteQuarantined { item: 2 },
            json!({"item": 2, "deleted": true}),
        ),
        (
            "unignore 9",
            vec![Response::Done],
            Request::RemoveIgnored { item: 9 },
            json!({"item": 9, "removed": true}),
        ),
        (
            "set observe-only off",
            vec![Response::Done],
            Request::ChangeSetting(Setting::ObserveOnly(false)),
            json!({"setting": "observe-only", "on": false}),
        ),
    ];
    for (line, answers, request, data) in cases {
        let fake = Fake::answering(answers);
        let (out, exit) = ran(&format!("{line} --json"), &fake);
        assert_eq!(document(&out)["data"], data, "{line}");
        assert_eq!(exit, Exit::Done, "{line}");
        assert_eq!(fake.asked().last(), Some(&request), "{line}");
    }
    let failed = Response::Undone(vec![UndoResult {
        step: 0,
        failed: Some(Why::Changed),
    }]);
    let (out, exit) = ran("restore 2 --yes --json", &Fake::answering([failed]));
    assert_eq!(
        document(&out)["data"],
        json!({"item": 2, "restored": false, "failure": {"reason": "changed"}})
    );
    assert_eq!(exit, Exit::Failed);
}

#[test]
fn every_reason_for_a_failure_has_a_word_and_a_sentence() {
    let mut seen = std::collections::HashSet::new();
    for (failure, word) in [
        (Why::AlreadyGone, "already_gone"),
        (Why::Changed, "changed"),
        (Why::Refused, "refused"),
        (Why::Redirected, "redirected"),
        (Why::Managed, "managed"),
        (Why::NotAllowed, "not_allowed"),
        (Why::Other(5), "windows_error"),
    ] {
        let failed = Response::Undone(vec![UndoResult {
            step: 0,
            failed: Some(failure),
        }]);
        let (out, _) = ran("restore 2 --yes --json", &Fake::answering([failed]));
        assert_eq!(document(&out)["data"]["failure"]["reason"], word);
        assert!(seen.insert(failure_words(failure)), "{word}");
    }
}

#[test]
fn undo_all_takes_what_can_be_undone() {
    let history = Response::History(page(vec![Run {
        run: 4,
        finding: 7,
        at: Timestamp(1_700_000_000_000),
        steps: steps(),
    }]));
    let undone = Response::Undone(vec![UndoResult {
        step: 0,
        failed: None,
    }]);
    let fake = Fake::answering([history.clone(), undone]);
    let (out, exit) = ran("undo 4 --all --yes --json", &fake);
    assert_eq!(exit, Exit::Done);
    golden("undo", &out);
    assert_eq!(
        fake.asked()[1],
        Request::Undo {
            run: 4,
            steps: vec![0]
        }
    );
    // A step the service says nothing about is not taken as undone.
    let fake = Fake::answering([history.clone(), Response::Undone(Vec::new())]);
    let (out, exit) = ran("undo 4 1 --yes --json", &fake);
    assert_eq!(document(&out)["data"]["all_done"], false);
    assert_eq!(exit, Exit::Failed);

    for (line, word) in [("undo 3 --all", "not_found"), ("undo 4 9", "not_found")] {
        let fake = Fake::answering([history.clone()]);
        let (out, exit) = ran(&format!("{line} --yes --json"), &fake);
        assert_eq!(document(&out)["error"]["code"], word, "{line}");
        assert_eq!(exit, Exit::Refused);
        assert_eq!(fake.asked().len(), 1);
    }
}

fn progress(done: u32) -> Result<Option<News>, LinkError> {
    Ok(Some(News::CheckProgress { done, total: 1000 }))
}

#[test]
fn a_check_is_followed_one_line_at_a_time() {
    let fake = Fake::default();
    let mut ended = check(CheckOutcome::Complete, 1000, 0, 0);
    ended.number = 1;
    {
        let mut script = fake.0.borrow_mut();
        script.news = (1..=400).map(progress).collect();
        script.news.push_back(Ok(Some(News::CheckEnded(ended))));
        script.findings = vec![
            summary(2, Level::High, State::Open),
            summary(1, Level::High, State::Resolved),
        ];
    }
    let (out, exit) = ran("check --json", &fake);
    assert_eq!(exit, Exit::Done);
    let said = lines(&out);
    assert_eq!(
        said[0]["data"],
        json!({"event": "started", "number": 1, "yours": true})
    );
    // One line for each hundredth, not one for each item.
    assert!(said.len() <= 43, "{}", said.len());
    let last = &said[said.len() - 1]["data"];
    assert_eq!(last["event"], "ended");
    assert_eq!(last["check"]["outcome"], "complete");
    assert_eq!(last["findings"].as_array().unwrap().len(), 1);
    assert_eq!(last["truncated"], false);
}

#[test]
fn a_check_that_left_something_out_is_never_all_clear() {
    use CheckOutcome::{Complete, Incomplete, Stopped};
    for (ended, plain, asked) in [
        (check(Complete, 5, 0, 0), 0, 0),
        (check(Complete, 5, 1, 0), 0, 7),
        (check(Complete, 5, 0, 1), 0, 7),
        (check(Incomplete, 0, 0, 0), 7, 7),
        (check(Stopped(StoppedBy::Administrator), 5, 0, 0), 7, 7),
    ] {
        for (line, code) in [
            ("check --json", plain),
            ("check --json --fail-on high", asked),
        ] {
            let fake = Fake::default();
            fake.0.borrow_mut().news = [Ok(Some(News::CheckEnded(ended)))].into();
            assert_eq!(ran(line, &fake).1.code(), code, "{line} {ended:?}");
        }
    }
    // Something found weighs more than something left out.
    let fake = Fake::default();
    fake.0.borrow_mut().findings = vec![summary(2, Level::High, State::Open)];
    fake.0.borrow_mut().news = [Ok(Some(News::CheckEnded(check(Incomplete, 0, 0, 0))))].into();
    assert_eq!(ran("check --json --fail-on high", &fake).1, Exit::Found);
}

#[test]
fn a_check_ends_even_when_news_never_stop() {
    // The end is learnt by asking, and not from the news.
    let fake = Fake::default();
    fake.0.borrow_mut().news = (0..100_000).map(|_| progress(1)).collect();
    let (out, exit) = ran("check --json", &fake);
    assert_eq!(exit, Exit::Done);
    assert_eq!(lines(&out).last().unwrap()["data"]["event"], "ended");
    assert!(!fake.0.borrow().news.is_empty());
}

#[test]
fn ctrl_c_stops_the_check_of_this_command_and_only_that() {
    let fake = Fake::default();
    let stopped = check(CheckOutcome::Stopped(StoppedBy::Author), 1, 4, 0);
    fake.0.borrow_mut().news = [Ok(None), Ok(Some(News::CheckEnded(stopped)))].into();
    let (_, exit) = ran_as("check --json", &fake, true, &|| true);
    // By number: one that began since must not be stopped in its place.
    let stop = Request::StopCheckNumber { number: 1 };
    assert!(fake.asked().contains(&stop));
    assert!(!fake.asked().contains(&Request::StopCheck));
    assert_eq!(exit, Exit::Failed);

    // It had just ended by itself.
    let fake = Fake::default();
    fake.0.borrow_mut().answers = [
        Ok(Response::Done),
        Ok(Response::CheckStarted { number: 1 }),
        Ok(Response::Error(ErrorCode::NotFound)),
    ]
    .into();
    let (out, exit) = ran_as("check --json", &fake, true, &|| true);
    assert!(fake.asked().contains(&stop));
    assert_eq!(lines(&out).last().unwrap()["data"]["event"], "ended");
    assert_eq!(exit, Exit::Failed);

    let fake = Fake::default();
    fake.0.borrow_mut().answers = [
        Ok(Response::Done),
        Ok(Response::CheckRunning {
            number: 1,
            by: tripwarden_protocol::Starter::Service,
            yours: false,
        }),
    ]
    .into();
    let (out, exit) = ran_as("check --json", &fake, true, &|| true);
    assert!(!fake.asked().contains(&stop) && !fake.asked().contains(&Request::StopCheck));
    assert_eq!(lines(&out).last().unwrap()["data"]["event"], "left_running");
    assert_eq!(exit, Exit::Failed);
}

#[test]
fn a_check_that_cannot_start_or_be_finished_says_why() {
    let fake = Fake::answering([Response::Done, Response::CheckTooSoon { seconds: 30 }]);
    let (out, exit) = ran("check --json", &fake);
    assert_eq!(document(&out)["error"]["code"], "check_too_soon");
    assert_eq!(exit, Exit::Refused);

    let fake = Fake::default();
    let cut = check(CheckOutcome::ServiceStopping, 1, 4, 0);
    fake.0.borrow_mut().news = [Ok(Some(News::CheckEnded(cut)))].into();
    let (out, exit) = ran("check --json", &fake);
    let said = lines(&out);
    assert_eq!(said[1]["data"]["check"]["outcome"], "service_stopping");
    assert_eq!(said[1]["data"]["findings"], Value::Null);
    assert_eq!(said[2]["error"]["code"], "service_stopping");
    assert_eq!(exit, Exit::Failed);
    assert!(!fake.asked().contains(&Request::LastCheck));
}

#[test]
fn check_stop_says_whether_there_was_a_check() {
    let mut running = status();
    running.check_running = true;
    let fake = Fake::answering([Response::Status(running)]);
    let (out, _) = ran("check --stop --json", &fake);
    assert_eq!(document(&out)["data"], json!({"asked_to_stop": true}));
    let fake = Fake::default();
    let (out, _) = ran("check --stop --json", &fake);
    assert_eq!(document(&out)["data"], json!({"asked_to_stop": false}));
    assert!(!fake.asked().contains(&Request::StopCheck));
}

struct Closed(std::io::ErrorKind);

impl std::io::Write for Closed {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(self.0.into())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_reader_that_went_away_is_not_a_failure() {
    use std::io::ErrorKind;
    use tripwarden_cli::{Around, Parsed, parse, run};
    for (kind, wanted) in [
        (ErrorKind::BrokenPipe, Exit::Done),
        (ErrorKind::Other, Exit::Failed),
    ] {
        let fake = Fake::default();
        let Ok(Parsed::Run(invocation)) = parse(&args("status --json")) else {
            panic!("a command");
        };
        let around = Around {
            elevated: false,
            clock: &*fake.1,
            interrupted: &|| false,
            tree: &*fake.2,
        };
        let exit = run(&invocation, || fake.connect(), &around, &mut Closed(kind));
        assert_eq!(exit, Some(Ok(wanted)));
    }
}

#[test]
fn text_output_is_left_to_the_caller() {
    use tripwarden_cli::{Around, Parsed, parse, run};
    let fake = Fake::default();
    let Ok(Parsed::Run(invocation)) = parse(&args("status")) else {
        panic!("a command");
    };
    let around = Around {
        elevated: false,
        clock: &*fake.1,
        interrupted: &|| false,
        tree: &*fake.2,
    };
    let mut out = Vec::new();
    assert_eq!(run(&invocation, || fake.connect(), &around, &mut out), None);
    assert!(out.is_empty() && fake.0.borrow().connected == 0);
}

#[test]
fn an_action_on_a_proxy_program_says_that_the_browser_stops() {
    let mut view = view();
    view.finding.clues.push(Clue {
        rule: RuleId::UnsignedProxy,
        weight: Weight::Medium,
        at: Timestamp(0),
        subject: Subject::Proxy(ProxySetting {
            kind: ProxyKind::Server,
            value: "127.0.0.1:8080".into(),
            local_program: view.finding.programs[0].image.clone(),
            scope: UserScope::Machine,
        }),
        detail: None,
        change: None,
    });
    let shown = || Response::Finding(Box::new(view.clone()));
    let said = document(&ran("show 7 --json", &Fake::answering([shown()])).0);
    let actions = &said["data"]["actions"];
    assert_eq!(actions[0]["breaks_proxy"], true);
    assert_eq!(actions[1]["breaks_proxy"], true);
    // Removing its autostart entry does so from the next start of Windows.
    assert_eq!(actions[2]["breaks_proxy"], true);

    let run = Response::Ran(Run {
        run: 4,
        finding: 7,
        at: Timestamp(0),
        steps: vec![Step {
            action: view.finding.actions[1].clone(),
            outcome: Some(Outcome::Done),
            can_undo: true,
            undone: false,
        }],
    });
    let fake = Fake::answering([shown(), run]);
    let said = document(&ran("act 7 2 --yes --revision 3 --json", &fake).0);
    assert_eq!(said["data"]["steps"][0]["breaks_proxy"], true);

    view.finding.proxy_programs.clear();
    let shown = Response::Finding(Box::new(view.clone()));
    let said = document(&ran("show 7 --json", &Fake::answering([shown])).0);
    assert_eq!(said["data"]["actions"][0].get("breaks_proxy"), None);
}

#[test]
fn what_was_read_before_says_that_the_file_cannot_be_read_now() {
    use tripwarden_core::{Sha256, Signature, Unexamined};
    let said = |unexamined| {
        let mut view = view();
        let facts = view.finding.programs[0].facts.as_mut().expect("known");
        facts.sha256 = Some(Sha256([7; 32]));
        facts.signature = Some(Signature::Unsigned);
        facts.unexamined = unexamined;
        let path = facts.on_disk().clone();
        view.finding.actions = vec![Action::Quarantine {
            path,
            sha256: Sha256([7; 32]),
        }];
        let shown = Response::Finding(Box::new(view));
        document(&ran("show 7 --json", &Fake::answering([shown])).0)["data"].clone()
    };
    let data = said(Some(Unexamined::Held));
    assert_eq!(data["actions"][0]["not_examined"], "held");
    let text = data.to_string();
    // Of the file and of the action, each next to the content.
    assert_eq!(
        text.matches(r#""not_examined":"held""#).count(),
        2,
        "{text}"
    );
    assert_eq!(
        text.matches(&Sha256([7; 32]).to_string()).count(),
        2,
        "{text}"
    );
    assert_eq!(said(None)["actions"][0].get("not_examined"), None);
}

#[test]
fn every_list_that_is_cut_ends_saying_so() {
    let run = Run {
        run: 4,
        finding: 7,
        at: Timestamp(0),
        steps: steps(),
    };
    let ignored = IgnoredItem {
        item: 4,
        added: Timestamp(0),
        entry: ignored_extension(),
    };
    for (line, stuck) in [
        (
            "history --json",
            Response::History(Page {
                items: vec![run],
                next: Some(4),
            }),
        ),
        (
            "quarantine --json",
            Response::QuarantineList(Page {
                items: vec![held()],
                next: Some(4),
            }),
        ),
        (
            "ignored --json",
            Response::IgnoredItems(Page {
                items: vec![ignored],
                next: Some(4),
            }),
        ),
    ] {
        let fake = Fake::answering([stuck.clone(), stuck]);
        let (out, exit) = ran(line, &fake);
        assert_eq!(document(&out)["data"]["truncated"], true, "{line}");
        assert_eq!(exit, Exit::CheckIncomplete, "{line}");
    }
    // `check` too, also when no verdict was asked for.
    let fake = Fake::answering([
        Response::Done,
        Response::CheckStarted { number: 1 },
        Response::Findings(Page {
            items: Vec::new(),
            next: Some(5),
        }),
        Response::Findings(Page {
            items: Vec::new(),
            next: Some(5),
        }),
    ]);
    fake.0.borrow_mut().news = [Ok(Some(News::CheckEnded(check(
        CheckOutcome::Complete,
        5,
        0,
        0,
    ))))]
    .into();
    assert_eq!(ran("check --json", &fake).1, Exit::CheckIncomplete);
}

#[test]
fn what_was_found_weighs_more_than_an_error_that_comes_after() {
    let first = || {
        Ok(Response::Findings(Page {
            items: vec![summary(5, Level::High, State::Open)],
            next: Some(5),
        }))
    };
    let lost = || Err(LinkError::Lost("gone".to_owned()));
    let checking = [Ok(Response::Done), Ok(Response::CheckStarted { number: 1 })];
    let ended = News::CheckEnded(check(CheckOutcome::Complete, 5, 0, 0));
    for (line, before) in [("findings", Vec::new()), ("check", checking.to_vec())] {
        for (asked, wanted) in [(" --fail-on high", Exit::Found), ("", Exit::Unreachable)] {
            let fake = Fake::default();
            let answers = before.clone().into_iter().chain([first(), lost()]);
            fake.0.borrow_mut().answers = answers.collect();
            fake.0.borrow_mut().news = [Ok(Some(ended.clone()))].into();
            let (out, exit) = ran(&format!("{line}{asked} --json"), &fake);
            assert_eq!(exit, wanted, "{line}{asked}: {out}");
            let said = lines(&out);
            assert_eq!(
                said.last().unwrap()["error"]["code"],
                "connection_lost",
                "{out}"
            );
        }
    }
}

#[test]
fn undo_does_not_deny_a_run_it_could_not_look_for() {
    let stuck = Response::History(Page {
        items: vec![Run {
            run: 9,
            finding: 7,
            at: Timestamp(0),
            steps: steps(),
        }],
        next: Some(9),
    });
    let fake = Fake::answering([stuck.clone(), stuck]);
    let (out, exit) = ran("undo 4 --all --yes --json", &fake);
    assert_eq!(document(&out)["error"]["code"], "history_cut", "{out}");
    assert_eq!(exit, Exit::CheckIncomplete);
    assert_eq!(fake.asked().len(), 2);
}

#[test]
fn a_program_that_writes_text_follows_a_check_the_same_way() {
    use tripwarden_cli::{Followed, follow};
    let ended = check(CheckOutcome::Complete, 5, 0, 0);
    let mut fake = Fake::default();
    fake.0.borrow_mut().news = [progress(1), progress(2), Ok(Some(News::CheckEnded(ended)))].into();
    let clock = fake.1.clone();
    let mut seen = Vec::new();
    let followed = follow(&mut fake, true, 1, &*clock, &|| false, |done, total| {
        seen.push((done, total));
        Ok(())
    });
    assert_eq!(followed, Ok(Followed::Over(Some(ended))));
    assert_eq!(seen.iter().map(|seen| seen.0).collect::<Vec<_>>(), [1, 2]);

    // Interrupted while following the check of someone else.
    let followed = follow(&mut fake, false, 1, &*clock, &|| true, |_, _| Ok(()));
    assert_eq!(followed, Ok(Followed::Left));
}

#[test]
fn every_error_code_has_a_sentence_of_its_own() {
    use ErrorCode::*;
    use tripwarden_cli::sentence;
    let mut seen = std::collections::HashSet::new();
    for code in [
        Changed,
        NotFound,
        NotAuthorized,
        InvalidRequest,
        ObserveOnly,
        Busy,
        ActionRunning,
        OthersCheck,
        StorageFull,
        TooLarge,
        Internal,
    ] {
        let said = sentence(code);
        assert!(said.split(' ').count() > 3, "{said}");
        assert!(seen.insert(said), "{said}");
        // The same words in the JSON.
        let fake = Fake::answering([Response::Error(code)]);
        let (out, _) = ran("status --json", &fake);
        assert_eq!(document(&out)["error"]["message"], said);
    }
}
