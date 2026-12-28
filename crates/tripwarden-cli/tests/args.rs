mod common;

use std::ffi::OsString;

use common::args;
use tripwarden_cli::{Approval, Choice, FailOn, Parsed, Task, handles, parse};
use tripwarden_protocol::Setting;

fn task(line: &str) -> Task {
    match parse(&args(line)) {
        Ok(Parsed::Run(invocation)) => invocation.task,
        other => panic!("{line}: {other:?}"),
    }
}

fn refused(line: &str) -> String {
    parse(&args(line)).unwrap_err().message
}

#[test]
fn reads_the_commands_and_their_options() {
    let seen = Approval {
        yes: true,
        revision: Some(3),
    };
    assert_eq!(task("status"), Task::Status);
    assert_eq!(
        task("findings --fail-on high"),
        Task::Findings {
            fail_on: Some(FailOn::High)
        }
    );
    assert_eq!(
        task("check --stop"),
        Task::Check {
            stop: true,
            fail_on: None
        }
    );
    assert_eq!(
        task("act 7 2 1 --yes --revision 3"),
        Task::Act {
            finding: 7,
            which: Choice::Numbers(vec![2, 1]),
            approval: seen
        }
    );
    assert_eq!(
        task("undo 4 --all"),
        Task::Undo {
            run: 4,
            which: Choice::All,
            approval: Approval::default()
        }
    );
    assert_eq!(
        task("ignore 7 1 --folder"),
        Task::Ignore {
            finding: 7,
            clue: 1,
            folder: true,
            approval: Approval::default()
        }
    );
    assert_eq!(
        task("set observe-only off"),
        Task::Set(Setting::ObserveOnly(false))
    );
    let Ok(Parsed::Run(invocation)) = parse(&args("history --pipe other --json")) else {
        panic!("a command");
    };
    assert_eq!(invocation.pipe.as_deref(), Some("other"));
    assert!(invocation.json);
    assert_eq!(parse(&args("act --help")), Ok(Parsed::Help(Some("act"))));
}

#[test]
fn refuses_what_makes_no_sense() {
    for (line, why) in [
        ("frobnicate", "unknown subcommand"),
        ("status 1", "wrong number"),
        ("status --fail-on high", "unknown argument"),
        ("findings --fail-on info", "neither review nor high"),
        ("check --stop --fail-on high", "--stop takes no"),
        ("dismiss 7 --yes", "needs --revision"),
        ("dismiss 7 --revision", "missing or invalid value"),
        ("act 7", "which numbers"),
        ("act 7 0", "from 1"),
        ("show seven", "not a number"),
        ("show 7 --yes", "unknown argument"),
    ] {
        let message = refused(line);
        assert!(message.contains(why), "{line}: {message}");
    }
    assert!(handles("findings") && !handles("record"));
}

#[test]
fn with_json_a_change_must_be_approved_on_the_line() {
    for line in [
        "dismiss 7",
        "act 7 --all",
        "undo 1 --all",
        "restore 2",
        "delete 2",
        "ignore 7 1",
    ] {
        let error = parse(&args(&format!("{line} --json"))).unwrap_err();
        assert!(error.message.contains("add --yes"), "{line}: {error:?}");
        assert!(error.json, "{line}");
    }
    // These never ask, with or without --json.
    for line in [
        "unignore 2 --json",
        "set yara-rules off --json",
        "check --json",
    ] {
        assert!(parse(&args(line)).is_ok(), "{line}");
    }
}

#[test]
fn an_argument_in_a_message_cannot_fake_lines() {
    let args = [OsString::from("show"), "1\nfinding 9\u{202e}".into()];
    let message = parse(&args).unwrap_err().message;
    assert!(!message.contains(['\n', '\u{202e}']), "{message:?}");
}

#[test]
fn after_two_dashes_everything_is_a_name() {
    let Ok(Parsed::Run(invocation)) = parse(&args("scan --all -- --json -x --")) else {
        panic!("a command");
    };
    assert!(!invocation.json);
    let Task::Scan(scan) = invocation.task else {
        panic!("a scan");
    };
    assert_eq!(scan.paths, ["--json", "-x", "--"]);
    assert!(scan.all);
    assert_eq!(task("show -- 5"), Task::Show { finding: 5 });
    assert!(!parse(&args("show -- x --json")).unwrap_err().json);
}
