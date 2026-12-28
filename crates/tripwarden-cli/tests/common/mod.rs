//! A service that is scripted, a clock that moves only when waited on, and what is in them.

#![allow(dead_code)]

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::ffi::OsString;
use std::rc::Rc;
use std::time::{Duration, Instant};

use serde_json::Value;
use tripwarden_cli::{Around, Clock, Exit, Link, LinkError, Parsed, parse, run, write_usage_error};
use tripwarden_core::{
    Action, AutostartEntry, AutostartKind, Browser, BrowserExtension, Change, Clue,
    ExtensionSource, FileFacts, Finding, IgnoreEntry, IgnoreScope, Level, ProcessKey, Program,
    RuleId, Sha256, Signature, Subject, Timestamp, UserScope, Weight, WinPath,
};
use tripwarden_protocol::{
    CheckOutcome, CheckResult, FindingSummary, FindingView, News, Page, Request, Response,
    Settings, Starter, State, Status,
};

/// Longer, on the fake clock, than any test lets a command run.
const LONGEST_RUN: Duration = Duration::from_secs(3600);

pub const SID: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";

pub type Answer = Result<Response, LinkError>;
pub type Told = Result<Option<News>, LinkError>;

#[derive(Default)]
pub struct Script {
    /// Answers given first, in order, whatever is asked.
    pub answers: VecDeque<Answer>,
    /// What waiting for news gives; once empty, silence.
    pub news: VecDeque<Told>,
    /// How connecting ends, attempt after attempt; once empty, it succeeds.
    pub connections: VecDeque<Result<(), LinkError>>,
    /// The findings that are listed, latest first.
    pub findings: Vec<FindingSummary>,
    pub asked: Vec<Request>,
    pub connected: u32,
}

#[derive(Clone, Default)]
pub struct Fake(pub Rc<RefCell<Script>>, pub Rc<FakeClock>);

pub struct FakeClock {
    base: Instant,
    pub passed: Cell<Duration>,
}

impl Default for FakeClock {
    fn default() -> Self {
        Self {
            base: Instant::now(),
            passed: Cell::default(),
        }
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Instant {
        self.base + self.passed.get()
    }

    /// Every wait goes through here, silence included: a command that does not end when it
    /// should fails its test instead of running for ever.
    fn sleep(&self, time: Duration) {
        self.passed.set(self.passed.get() + time);
        assert!(self.passed.get() < LONGEST_RUN, "the command does not end");
    }
}

impl Link for Fake {
    fn ask(&mut self, request: Request) -> Answer {
        let mut script = self.0.borrow_mut();
        script.asked.push(request.clone());
        if let Some(answer) = script.answers.pop_front() {
            return answer;
        }
        Ok(match request {
            Request::Status => Response::Status(status()),
            Request::SetAside => Response::SetAside(0),
            Request::Findings { .. } => Response::Findings(page(script.findings.clone())),
            Request::Subscribe | Request::StopCheck => Response::Done,
            Request::StartCheck => Response::CheckStarted { number: 1 },
            Request::LastCheck => Response::LastCheck {
                check: Some(check(CheckOutcome::Complete, 5, 0, 0)),
                yours: true,
            },
            _ => Response::Done,
        })
    }

    fn news(&mut self, limit: Duration) -> Told {
        let next = self.0.borrow_mut().news.pop_front();
        // News that is waiting takes a moment to read; silence takes the whole wait.
        self.1.sleep(match next {
            Some(_) => Duration::from_millis(1),
            None => limit,
        });
        next.unwrap_or(Ok(None))
    }
}

impl Fake {
    pub fn answering(answers: impl IntoIterator<Item = Response>) -> Self {
        let fake = Self::default();
        fake.0.borrow_mut().answers = answers.into_iter().map(Ok).collect();
        fake
    }

    pub fn asked(&self) -> Vec<Request> {
        self.0.borrow().asked.clone()
    }

    pub fn connect(&self) -> Result<Self, LinkError> {
        let next = self.0.borrow_mut().connections.pop_front();
        next.unwrap_or(Ok(()))?;
        self.0.borrow_mut().connected += 1;
        Ok(self.clone())
    }
}

pub fn args(line: &str) -> Vec<OsString> {
    line.split_whitespace().map(OsString::from).collect()
}

/// Runs a command line as `tripwarden` would, on an elevated terminal.
pub fn ran(line: &str, fake: &Fake) -> (String, Exit) {
    ran_as(line, fake, true, &|| false)
}

pub fn ran_as(
    line: &str,
    fake: &Fake,
    elevated: bool,
    interrupted: &dyn Fn() -> bool,
) -> (String, Exit) {
    let mut out = Vec::new();
    let exit = match parse(&args(line)) {
        Ok(Parsed::Run(invocation)) => {
            let around = Around {
                elevated,
                clock: &*fake.1,
                interrupted,
            };
            run(&invocation, || fake.connect(), &around, &mut out)
                .unwrap_or_else(|| panic!("'{line}' is not run by the library"))
                .unwrap_or_else(|failure| {
                    // What the caller prints for a person.
                    out.extend(format!("error: {}\n", failure.message).bytes());
                    failure.exit
                })
        }
        Ok(Parsed::Help(_)) => panic!("'{line}' asks for help"),
        Err(error) => write_usage_error(&error, &mut out),
    };
    (String::from_utf8(out).unwrap(), exit)
}

/// The one document a command writes.
pub fn document(out: &str) -> Value {
    assert_eq!(out.lines().count(), 1, "{out}");
    serde_json::from_str(out).unwrap()
}

pub fn lines(out: &str) -> Vec<Value> {
    out.lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

pub fn status() -> Status {
    Status {
        protecting: true,
        check_running: false,
        open_review: 1,
        open_high: 2,
        lost_events: 3,
        failed_parts: Vec::new(),
        settings: Settings {
            observe_only: false,
            full_script_logging: false,
            hash_lists: true,
            yara_rules: true,
        },
    }
}

pub fn check(outcome: CheckOutcome, read: u32, not_read: u32, waiting: u32) -> CheckResult {
    CheckResult {
        number: 1,
        by: Starter::User,
        outcome,
        items_read: read,
        items_not_read: not_read,
        analyses_waiting: waiting,
    }
}

pub fn summary(id: u64, level: Level, state: State) -> FindingSummary {
    FindingSummary {
        id,
        revision: 1,
        state,
        level,
        first_at: Timestamp(1_700_000_000_000),
        last_at: Timestamp(1_700_000_060_123),
        rules: vec![RuleId::UnsignedUnusualFolder],
    }
}

pub fn page<T>(items: Vec<T>) -> Page<T> {
    Page { items, next: None }
}

pub fn path(text: &str) -> WinPath {
    WinPath::new(text)
}

pub fn autostart() -> AutostartEntry {
    AutostartEntry {
        kind: AutostartKind::RunKey,
        location: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
        name: "Updater".into(),
        command: r#""C:\Users\user\a.exe" /quiet"#.into(),
        target: Some(path(r"C:\Users\user\a.exe")),
    }
}

/// A finding with a little of everything.
pub fn view() -> FindingView {
    let process = ProcessKey {
        pid: 40,
        started: Timestamp(1_700_000_000_000),
    };
    let file = path(r"C:\Users\user\a.exe");
    let facts = FileFacts {
        path: file.clone(),
        sha256: Some(Sha256([0xab; 32])),
        signature: Some(Signature::Unsigned),
        from_internet: Some(true),
        hidden: None,
        unexamined: None,
    };
    let clue = |rule, weight, subject, change| Clue {
        rule,
        weight,
        at: Timestamp(1_700_000_000_000),
        subject,
        detail: None,
        change,
    };
    let extension = BrowserExtension {
        browser: Browser::Chrome,
        id: "abcdefgh".into(),
        source: ExtensionSource::Registry,
        update_url: Some("https://updates.invalid/x".into()),
        scope: UserScope::User(SID.into()),
    };
    FindingView {
        revision: 3,
        state: State::Open,
        finding: Finding {
            id: 7,
            level: Level::High,
            clues: vec![
                clue(
                    RuleId::UnsignedUnusualFolder,
                    Weight::Medium,
                    Subject::Process(process),
                    None,
                ),
                clue(
                    RuleId::OutsideExtension,
                    Weight::Weak,
                    Subject::Extension(extension),
                    Some(Change::Present),
                ),
            ],
            programs: vec![Program {
                process,
                parent: None,
                image: Some(file.clone()),
                command_line: Some("a.exe /quiet".into()),
                facts: Some(facts),
                suspected: false,
            }],
            files: Vec::new(),
            actions: vec![
                Action::TerminateProcess(process),
                Action::Quarantine {
                    path: file,
                    sha256: Sha256([0xab; 32]),
                },
                Action::RemoveAutostart(autostart()),
            ],
            supersedes: vec![5],
        },
    }
}

pub fn ignored_extension() -> IgnoreEntry {
    let Subject::Extension(extension) = view().finding.clues[1].subject.clone() else {
        panic!("an extension");
    };
    IgnoreEntry {
        rule: RuleId::OutsideExtension,
        scope: IgnoreScope::Extension(extension),
    }
}
