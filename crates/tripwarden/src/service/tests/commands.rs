//! `show` and `dismiss` against the service, with a finding of its own and nothing of this PC.

use std::ffi::OsString;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use tripwarden_cli::{Exit, Failure, Link, LinkError, Parsed, parse};
use tripwarden_core::Change;
use tripwarden_protocol::{News, Request, Response};

use super::{Running, exclusion, open_findings, start, wait_for};
use crate::commands::{Session, perform};

impl Link for &Running {
    fn ask(&mut self, request: Request) -> Result<Response, LinkError> {
        Ok(Running::ask(self, request))
    }

    fn news(&mut self, _: Duration) -> Result<Option<News>, LinkError> {
        Ok(None)
    }
}

fn run(service: &Running, args: &[&str]) -> (Result<Exit, Failure>, String) {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let Ok(Parsed::Run(invocation)) = parse(&args) else {
        panic!("{args:?}");
    };
    let mut input = "".as_bytes();
    let mut session = Session {
        input: &mut input,
        console: false,
        elevated: true,
        interrupted: &AtomicBool::new(false),
    };
    let mut out = Vec::new();
    let result = perform(|| Ok(service), &invocation.task, &mut session, &mut out);
    (result, String::from_utf8(out).unwrap())
}

#[test]
fn a_finding_is_shown_and_then_dismissed() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = start(dir.path());
    service.send(exclusion(Change::Added));
    wait_for("finding", || open_findings(&service.status()) == 1);

    let (result, shown) = run(&service, &["show", "1"]);
    assert_eq!(result, Ok(Exit::Done));
    assert!(shown.contains("excluded path: C:\\"), "{shown}");
    assert!(
        shown.contains("1. remove the Defender exclusion"),
        "{shown}"
    );
    let revision = shown
        .lines()
        .find_map(|line| line.strip_prefix("revision: "))
        .unwrap();

    let command = ["dismiss", "1", "--yes", "--revision", revision];
    let (result, out) = run(&service, &command);
    assert_eq!(result, Ok(Exit::Done), "{out}");
    assert_eq!(open_findings(&service.status()), 0);
    let (_, shown) = run(&service, &["show", "1"]);
    assert!(shown.contains("state: dismissed"), "{shown}");
    assert!(service.calls.lock().unwrap().is_empty(), "nothing was run");
    service.stop();
}
