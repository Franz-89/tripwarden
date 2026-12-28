//! The connection to the service, and the text of `status`, `findings` and `check`.

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use tripwarden_cli::{
    Exit, FailOn, Failure, Followed, Link, LinkError, SystemClock, check_exit, finding_line,
    follow, sentence,
};
use tripwarden_protocol::{
    CheckOutcome, CheckResult, ErrorCode, FindingSummary, FrameError, News, PageLimit, Request,
    Response, State, Status, StoppedBy,
};
use tripwarden_win::pipe::{Client, ClientError};

use crate::commands::{PAGES, service_error, unexpected, written};
use crate::service::{longest_answer, one_line};

const WAIT: Duration = Duration::from_secs(120);
/// How often a wait for a file looks for Ctrl+C.
const LOOK_FOR_CTRL_C: Duration = Duration::from_millis(100);

/// The connection to the service, as the commands use it.
pub(crate) struct Connection(Client);

impl Link for Connection {
    fn ask(&mut self, request: Request) -> Result<Response, LinkError> {
        let wait = wait_for(&request);
        self.0.call(request, wait).map_err(link_error)
    }

    fn news(&mut self, limit: Duration) -> Result<Option<News>, LinkError> {
        self.0.news(limit).map_err(link_error)
    }
}

/// A connection whose wait for a file gives way to Ctrl+C: the request can wait half an hour.
pub(crate) struct GivesWay<L> {
    /// `None` once a request was left behind with it.
    link: Option<L>,
    interrupted: &'static AtomicBool,
}

impl<L> GivesWay<L> {
    pub(crate) fn new(link: L, interrupted: &'static AtomicBool) -> Self {
        Self {
            link: Some(link),
            interrupted,
        }
    }
}

fn left_behind() -> LinkError {
    LinkError::Lost("a request was left behind on it".to_owned())
}

impl<L: Link + Send + 'static> Link for GivesWay<L> {
    fn ask(&mut self, request: Request) -> Result<Response, LinkError> {
        if !matches!(request, Request::ScanFile { .. }) {
            return self.link.as_mut().ok_or_else(left_behind)?.ask(request);
        }
        let mut link = self.link.take().ok_or_else(left_behind)?;
        let (answered, answer) = mpsc::sync_channel(1);
        // Left to end with the program, which closes the connection.
        thread::Builder::new()
            .spawn(move || {
                let response = link.ask(request);
                let _ = answered.send((link, response));
            })
            .map_err(|error| LinkError::Lost(error.to_string()))?;
        loop {
            match answer.recv_timeout(LOOK_FOR_CTRL_C) {
                Ok((link, response)) => {
                    self.link = Some(link);
                    return response;
                }
                // `scan` looks for Ctrl+C before it asks a busy service again, and ends.
                Err(RecvTimeoutError::Timeout) if self.interrupted.load(Ordering::SeqCst) => {
                    return Ok(Response::Error(ErrorCode::Busy));
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Err(left_behind()),
            }
        }
    }

    fn news(&mut self, limit: Duration) -> Result<Option<News>, LinkError> {
        self.link.as_mut().ok_or_else(left_behind)?.news(limit)
    }
}

/// Connects, once the owner of the pipe shows that it is the service.
pub(crate) fn connect(pipe: &str) -> Result<Connection, LinkError> {
    Client::connect(pipe).map(Connection).map_err(connect_error)
}

/// [`connect`] for the commands that write text.
pub(crate) fn connect_for_text(pipe: &str) -> Result<Connection, Failure> {
    connect(pipe).map_err(text_failure)
}

/// The failure to connect as a person reads it, with what can be done about it.
fn text_failure(error: LinkError) -> Failure {
    let squatted = error == LinkError::NotTheService;
    let mut failure = Failure::from(error);
    if squatted {
        failure.message.push_str(
            "\nAnother program answers under the name of Tripwarden's service, and it may be \
             hostile: trust nothing it says. To find which it is, search for the handle named \
             Tripwarden as administrator, with Process Explorer (Find, Find Handle or DLL) or \
             Handle, both from Microsoft Sysinternals. Remove that program: the service takes \
             the name as soon as it is free. The Windows event log (source Tripwarden) says \
             when the name was found taken.",
        );
    }
    failure
}

fn connect_error(error: ClientError) -> LinkError {
    match error {
        ClientError::Io(error) if error.kind() == std::io::ErrorKind::NotFound => {
            LinkError::NotRunning
        }
        error => link_error(error),
    }
}

fn link_error(error: ClientError) -> LinkError {
    match error {
        ClientError::NotTheService => LinkError::NotTheService,
        ClientError::Io(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            LinkError::Denied
        }
        ClientError::Frame(FrameError::Version { ours, theirs }) => {
            LinkError::VersionMismatch { ours, theirs }
        }
        error => LinkError::Lost(one_line(&error.to_string())),
    }
}

pub(crate) fn status(client: &mut impl Link, out: &mut impl Write) -> Result<(), Failure> {
    match client.ask(Request::Status)? {
        Response::Status(status) => write_status(&status, out).map_err(written),
        other => Err(refused(&other)),
    }
}

/// Runs a full check and follows it to its end, then lists the open findings. Once
/// `interrupted` is set it asks the service to stop the check, unless another command started
/// it: that one is only left.
pub(crate) fn check(
    client: &mut impl Link,
    interrupted: &AtomicBool,
    fail_on: Option<FailOn>,
    out: &mut impl Write,
) -> Result<Exit, Failure> {
    accepted(client.ask(Request::Subscribe)?)?;
    // Only the command that started a check stops it on Ctrl+C.
    let (own, number) = match client.ask(Request::StartCheck)? {
        Response::CheckStarted { number } => (true, number),
        // One is under way already: it is followed instead.
        Response::CheckRunning { number, .. } => {
            writeln!(out, "a check is running already").map_err(written)?;
            (false, number)
        }
        Response::CheckTooSoon { seconds } => {
            return Err(Failure {
                code: "check_too_soon",
                exit: Exit::Refused,
                message: format!(
                    "a check was asked for too recently: try again in {seconds} seconds"
                ),
            });
        }
        other => return Err(refused(&other)),
    };

    let mut total = 0;
    let progress = |done, all| {
        total = all;
        write!(out, "\rchecking: {done} of {all}")
            .and_then(|()| out.flush())
            .map_err(written)
    };
    let left = || interrupted.load(Ordering::SeqCst);
    let followed = follow(client, own, number, &SystemClock, &left, progress)?;
    if total > 0 {
        writeln!(out).map_err(written)?;
    }
    let told = match followed {
        Followed::Over(told) => told,
        Followed::Left => {
            writeln!(
                out,
                "another command started this check: it goes on; \
                 `tripwarden check --stop` ends it"
            )
            .map_err(written)?;
            return Ok(Exit::Failed);
        }
    };
    write_outcome(told, out).map_err(written)?;
    if told.is_some_and(|check| check.outcome == CheckOutcome::ServiceStopping) {
        return Err(Failure {
            code: "service_stopping",
            exit: Exit::Failed,
            message: "the findings cannot be listed: the service is stopping".to_owned(),
        });
    }
    // A Ctrl+C from here on cuts the list short.
    let before = interrupted.load(Ordering::SeqCst);
    let left = || !before && interrupted.load(Ordering::SeqCst);
    let listed = list(client, out, true, fail_on, left)?;
    Ok(if interrupted.load(Ordering::SeqCst) {
        Exit::Failed
    } else {
        match check_exit(fail_on, told.as_ref(), listed.found, listed.cut) {
            // What was not listed could be anything, asked about or not.
            Exit::Done if listed.cut => Exit::CheckIncomplete,
            exit => exit,
        }
    })
}

/// Asks the service to stop the check that is running.
pub(crate) fn stop_check(client: &mut impl Link, out: &mut impl Write) -> Result<(), Failure> {
    let said = if running(client)? {
        accepted(client.ask(Request::StopCheck)?)?;
        "the check was asked to stop"
    } else {
        "no check is running"
    };
    writeln!(out, "{said}").map_err(written)
}

fn running(client: &mut impl Link) -> Result<bool, Failure> {
    match client.ask(Request::Status)? {
        Response::Status(status) => Ok(status.check_running),
        other => Err(refused(&other)),
    }
}

fn accepted(response: Response) -> Result<(), Failure> {
    match response {
        Response::Done => Ok(()),
        other => Err(refused(&other)),
    }
}

/// The service tells how many of the items it examined, not why the others were not: what is
/// left is never called clean.
fn write_outcome(check: Option<CheckResult>, out: &mut impl Write) -> std::io::Result<()> {
    let Some(check) = check else {
        return writeln!(
            out,
            "the check ended without telling how: see the log of the service"
        );
    };
    let how = match check.outcome {
        CheckOutcome::Complete => "check ended",
        CheckOutcome::Stopped(StoppedBy::Author) => "check stopped",
        CheckOutcome::Stopped(StoppedBy::Administrator) => "check stopped by an administrator",
        CheckOutcome::Incomplete => "check ended early",
        CheckOutcome::ServiceStopping => "check cut off because the service stopped",
    };
    let (read, left) = (check.items_read, check.items_not_read);
    let total = read.saturating_add(left);
    if total == 0 {
        writeln!(out, "{how} before anything was examined")?;
    } else {
        writeln!(
            out,
            "{how}: {read} of {total} items examined, \
             {left} could not be examined or were not reached"
        )?;
    }
    writeln!(
        out,
        "files still to be analyzed: at least {}; a finding can still appear or rise",
        check.analyses_waiting
    )
}

pub(crate) fn findings(
    client: &mut impl Link,
    fail_on: Option<FailOn>,
    out: &mut impl Write,
) -> Result<Exit, Failure> {
    let listed = list(client, out, false, fail_on, || false)?;
    Ok(if listed.found {
        Exit::Found
    } else if listed.cut {
        // What was not listed could be what was looked for.
        Exit::CheckIncomplete
    } else {
        Exit::Done
    })
}

struct Listed {
    /// Something open at the level of `--fail-on`.
    found: bool,
    /// The service did not give the list to its end.
    cut: bool,
}

/// Writes the findings, or only the open ones and those set aside for lack of room, which nobody
/// has decided about either, and how many they are. It ends early, without saying how many, once
/// `left` says so.
fn list(
    client: &mut impl Link,
    out: &mut impl Write,
    open_only: bool,
    fail_on: Option<FailOn>,
    left: impl Fn() -> bool,
) -> Result<Listed, Failure> {
    let mut listed = Listed {
        found: false,
        cut: true,
    };
    let written = write_list(client, out, open_only, fail_on, left, &mut listed);
    match written {
        Ok(()) => Ok(listed),
        Err(mut failure) => {
            // Something found weighs more than what failed afterwards.
            if listed.found {
                failure.exit = Exit::Found;
            }
            Err(failure)
        }
    }
}

fn write_list(
    client: &mut impl Link,
    out: &mut impl Write,
    open_only: bool,
    fail_on: Option<FailOn>,
    left: impl Fn() -> bool,
    listed: &mut Listed,
) -> Result<(), Failure> {
    let limit = PageLimit::new(PageLimit::MAX).ok_or_else(|| Failure {
        code: "internal",
        exit: Exit::Failed,
        message: "no page limit".to_owned(),
    })?;
    let mut cursor = None;
    let (mut count, mut aside) = (0, 0);
    for _ in 0..PAGES {
        if left() {
            return Ok(());
        }
        let page = match client.ask(Request::Findings { cursor, limit })? {
            Response::Findings(page) => page,
            other => return Err(refused(&other)),
        };
        listed.found |=
            fail_on.is_some_and(|fail_on| page.items.iter().any(|finding| fail_on.counts(finding)));
        // One merged into a later finding is told by that one.
        let wanted = |finding: &&FindingSummary| {
            finding.state != State::Superseded
                && (!open_only || matches!(finding.state, State::Open | State::SetAside))
        };
        for finding in page.items.iter().filter(wanted) {
            writeln!(out, "{}", finding_line(finding)).map_err(written)?;
            count += 1;
            aside += u32::from(finding.state == State::SetAside);
        }
        match page.next {
            None => {
                listed.cut = false;
                break;
            }
            Some(next) if cursor.is_none_or(|cursor| next < cursor) => cursor = Some(next),
            // A cursor that does not go down would list for ever.
            Some(_) => break,
        }
    }
    let what = if open_only {
        "open findings"
    } else {
        "findings"
    };
    write!(out, "{what}: {count}").map_err(written)?;
    if open_only && aside > 0 {
        write!(out, ", of which set aside for lack of room: {aside}").map_err(written)?;
    }
    writeln!(out).map_err(written)?;
    if listed.cut {
        writeln!(out, "the list is cut: there is more").map_err(written)?;
    }
    Ok(())
}

/// How long to wait for the answer: an action goes on for as long as the service lets it.
fn wait_for(request: &Request) -> Duration {
    longest_answer(request).map_or(WAIT, |longest| longest.max(WAIT))
}

fn refused(response: &Response) -> Failure {
    match response {
        Response::Error(code) => Failure {
            message: format!("the service refused: {}", sentence(*code)),
            ..service_error(*code)
        },
        other => unexpected(other),
    }
}

fn write_status(status: &Status, out: &mut impl Write) -> std::io::Result<()> {
    let yes = |on: bool| if on { "yes" } else { "no" };
    writeln!(out, "protecting: {}", yes(status.protecting))?;
    writeln!(out, "observe only: {}", yes(status.settings.observe_only))?;
    writeln!(out, "check running: {}", yes(status.check_running))?;
    writeln!(out, "open, to review: {}", status.open_review)?;
    writeln!(out, "open, high: {}", status.open_high)?;
    writeln!(out, "lost events: {}", status.lost_events)?;
    let failed: Vec<String> = status
        .failed_parts
        .iter()
        .map(|part| format!("{part:?}"))
        .collect();
    let failed = if failed.is_empty() {
        "none".to_owned()
    } else {
        failed.join(", ")
    };
    writeln!(out, "parts not working: {failed}")?;
    writeln!(out, "YARA rules: {}", yes(status.settings.yara_rules))?;
    writeln!(out, "hash lists: {}", yes(status.settings.hash_lists))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::VecDeque;
    use std::sync::Arc;
    use std::time::Instant;

    use tripwarden_core::{Level, Timestamp};
    use tripwarden_protocol::{Page, Settings, Starter};

    use super::*;

    fn ended(outcome: CheckOutcome, items_read: u32, items_not_read: u32) -> CheckResult {
        CheckResult {
            number: 1,
            by: Starter::User,
            outcome,
            items_read,
            items_not_read,
            analyses_waiting: 2,
        }
    }

    fn said(check: Option<CheckResult>) -> String {
        let mut out = Vec::new();
        write_outcome(check, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn what_was_not_examined_is_said_and_nothing_is_called_clean() {
        let complete = said(Some(ended(CheckOutcome::Complete, 7, 3)));
        assert!(complete.starts_with("check ended: 7 of 10 items examined, 3 could not"));
        assert!(complete.contains("analyzed: at least 2"), "{complete}");
        assert!(!complete.contains("clean"));
        let stopped = CheckOutcome::Stopped(StoppedBy::Administrator);
        let stopped = said(Some(ended(stopped, 7, 3)));
        assert!(stopped.starts_with("check stopped by an administrator: 7 of 10"));
        let nothing = said(Some(ended(CheckOutcome::Incomplete, 0, 0)));
        assert!(nothing.starts_with("check ended early before anything"));
        assert!(said(None).contains("without telling how"));
    }

    /// A service that is scripted. Its news never stop, as when findings keep changing.
    #[derive(Default)]
    pub(crate) struct Fake {
        /// Answers given first, in order, whatever is asked.
        pub(crate) script: VecDeque<Result<Response, LinkError>>,
        /// Another command has started a check.
        pub(crate) busy: bool,
        /// How many times it says that the check runs, before it says it does not.
        pub(crate) running_for: u32,
        /// Set when it first says that the check does not run.
        pub(crate) interrupt_at_end: Option<Arc<AtomicBool>>,
        pub(crate) asked: Vec<Request>,
        pub(crate) news: u32,
        /// News given before those that never stop.
        pub(crate) first: VecDeque<News>,
    }

    impl Link for Fake {
        fn ask(&mut self, request: Request) -> Result<Response, LinkError> {
            if let Some(scripted) = self.script.pop_front() {
                self.asked.push(request);
                return scripted;
            }
            let response = match &request {
                Request::StartCheck if self.busy => Response::CheckRunning {
                    number: 1,
                    by: Starter::User,
                    yours: false,
                },
                Request::StartCheck => Response::CheckStarted { number: 1 },
                Request::LastCheck => Response::LastCheck {
                    check: Some(ended(CheckOutcome::Complete, 1, 0)),
                    yours: true,
                },
                Request::Status => {
                    let running = self.running_for > 0;
                    self.running_for = self.running_for.saturating_sub(1);
                    if !running && let Some(interrupt) = &self.interrupt_at_end {
                        interrupt.store(true, Ordering::SeqCst);
                    }
                    Response::Status(Status {
                        protecting: true,
                        check_running: running,
                        open_review: 0,
                        open_high: 0,
                        lost_events: 0,
                        failed_parts: Vec::new(),
                        settings: Settings {
                            observe_only: true,
                            full_script_logging: false,
                            hash_lists: false,
                            yara_rules: false,
                        },
                    })
                }
                Request::Findings { .. } => Response::Findings(Page {
                    items: Vec::new(),
                    next: None,
                }),
                _ => Response::Done,
            };
            self.asked.push(request);
            Ok(response)
        }

        fn news(&mut self, _: Duration) -> Result<Option<News>, LinkError> {
            std::thread::sleep(Duration::from_millis(5));
            self.news += 1;
            if let Some(news) = self.first.pop_front() {
                return Ok(Some(news));
            }
            // Silence at last, so that a loop with no bound fails instead of hanging.
            Ok((self.news < 600).then_some(News::CheckProgress { done: 1, total: 1 }))
        }
    }

    /// Follows the check of `fake`; returns what was written and how long it took.
    fn followed(fake: &mut Fake, interrupted: &AtomicBool) -> (String, Duration) {
        let mut out = Vec::new();
        let started = Instant::now();
        check(fake, interrupted, None, &mut out).unwrap();
        (String::from_utf8(out).unwrap(), started.elapsed())
    }

    #[test]
    fn an_action_is_waited_for_as_long_as_the_service_lets_it_run() {
        let run = Request::RunActions {
            finding: 1,
            revision: 1,
            actions: vec![0, 1],
        };
        // Preparing and moving a large file takes eleven minutes each.
        assert!(wait_for(&run) > Duration::from_secs(4 * 11 * 60));
        for request in [
            Request::Undo {
                run: 1,
                steps: vec![0, 1, 2],
            },
            Request::RestoreQuarantined { item: 1 },
            Request::DeleteQuarantined { item: 1 },
        ] {
            assert!(wait_for(&request) > WAIT, "{request:?}");
        }
        assert_eq!(wait_for(&Request::Status), WAIT);
    }

    #[test]
    fn news_that_never_stop_do_not_keep_check_from_ending() {
        let mut fake = Fake::default();
        let (out, took) = followed(&mut fake, &AtomicBool::new(false));
        assert!(took < Duration::from_secs(2), "{took:?}");
        assert!(out.contains("check ended: 1 of 1"));
    }

    #[test]
    fn a_service_that_stops_still_tells_how_its_check_ended() {
        let another = CheckResult {
            number: 2,
            ..ended(CheckOutcome::Complete, 9, 0)
        };
        let cut = ended(CheckOutcome::ServiceStopping, 3, 4);
        let mut fake = Fake {
            running_for: 100,
            first: [another, cut].map(News::CheckEnded).into(),
            ..Fake::default()
        };
        let mut out = Vec::new();
        let error = check(&mut fake, &AtomicBool::new(false), None, &mut out).unwrap_err();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("because the service stopped: 3 of 7"), "{out}");
        assert!(error.message.contains("stopping"), "{error:?}");
        assert_eq!(error.exit, Exit::Failed);
        // A service that stops answers nothing more.
        assert!(!fake.asked.contains(&Request::LastCheck));
    }

    #[test]
    fn ctrl_c_after_the_end_leaves_at_once() {
        let interrupted = Arc::new(AtomicBool::new(false));
        let mut fake = Fake {
            interrupt_at_end: Some(Arc::clone(&interrupted)),
            ..Fake::default()
        };
        let (_, took) = followed(&mut fake, &interrupted);
        assert!(took < Duration::from_millis(300), "{took:?}");
        assert!(!fake.asked.contains(&Request::StopCheck));
    }

    #[test]
    fn ctrl_c_stops_the_check_that_this_command_started() {
        let mut fake = Fake {
            running_for: 1,
            ..Fake::default()
        };
        followed(&mut fake, &AtomicBool::new(true));
        // By number: a late Ctrl+C never stops a newer check.
        assert!(fake.asked.contains(&Request::StopCheckNumber { number: 1 }));
        assert!(!fake.asked.contains(&Request::StopCheck));
    }

    #[test]
    fn a_follower_leaves_the_check_of_another_running() {
        let mut fake = Fake {
            busy: true,
            running_for: 3,
            ..Fake::default()
        };
        let (out, took) = followed(&mut fake, &AtomicBool::new(true));
        assert!(!fake.asked.contains(&Request::StopCheck));
        assert!(out.contains("it goes on"), "{out}");
        assert!(took < Duration::from_millis(300), "{took:?}");
    }

    fn ended_with(
        fake: &mut Fake,
        interrupted: bool,
        fail_on: Option<FailOn>,
    ) -> Result<Exit, Failure> {
        let interrupted = AtomicBool::new(interrupted);
        check(fake, &interrupted, fail_on, &mut Vec::new())
    }

    fn open(id: u64, state: State, level: Level) -> FindingSummary {
        FindingSummary {
            id,
            revision: 1,
            state,
            level,
            first_at: Timestamp(0),
            last_at: Timestamp(0),
            rules: Vec::new(),
        }
    }

    fn page(items: Vec<FindingSummary>, next: Option<u64>) -> Result<Response, LinkError> {
        Ok(Response::Findings(Page { items, next }))
    }

    #[test]
    fn findings_ends_with_what_was_asked_about() {
        let aside = || open(2, State::SetAside, Level::High);
        // A cursor that does not go down cuts the list.
        for (script, fail_on, expected) in [
            (vec![page(vec![aside()], None)], None, Exit::Done),
            (
                vec![page(vec![aside()], None)],
                Some(FailOn::High),
                Exit::Found,
            ),
            (
                vec![page(Vec::new(), Some(5)), page(Vec::new(), Some(5))],
                None,
                Exit::CheckIncomplete,
            ),
        ] {
            let mut fake = Fake {
                script: script.into(),
                ..Fake::default()
            };
            let exit = findings(&mut fake, fail_on, &mut Vec::new()).unwrap();
            assert_eq!(exit, expected, "{fail_on:?}");
        }
    }

    #[test]
    fn check_ends_with_the_code_of_what_it_found_and_of_what_it_left() {
        assert_eq!(
            ended_with(&mut Fake::default(), false, None),
            Ok(Exit::Done)
        );
        // The fake check leaves two files to be analyzed.
        assert_eq!(
            ended_with(&mut Fake::default(), false, Some(FailOn::High)),
            Ok(Exit::CheckIncomplete)
        );
        // Set aside: not listed among the open ones, counted all the same.
        let script = [Ok(Response::Done), Ok(Response::CheckStarted { number: 1 })];
        let stopped = CheckOutcome::Stopped(StoppedBy::Administrator);
        let mut fake = Fake {
            script: script.into(),
            first: [News::CheckEnded(ended(stopped, 1, 0))].into(),
            ..Fake::default()
        };
        assert_eq!(
            ended_with(&mut fake, false, None),
            Ok(Exit::CheckIncomplete)
        );
        let mut fake = Fake {
            script: [
                Ok(Response::Done),
                Ok(Response::CheckStarted { number: 1 }),
                page(vec![open(2, State::SetAside, Level::High)], None),
            ]
            .into(),
            first: [News::CheckEnded(ended(CheckOutcome::Complete, 1, 0))].into(),
            ..Fake::default()
        };
        assert_eq!(
            ended_with(&mut fake, false, Some(FailOn::Review)),
            Ok(Exit::Found)
        );
        assert_eq!(
            ended_with(&mut Fake::default(), true, None),
            Ok(Exit::Failed)
        );
    }

    #[test]
    fn a_check_asked_too_soon_or_of_a_service_that_is_gone_says_which() {
        for (answer, expected) in [
            (Ok(Response::CheckTooSoon { seconds: 9 }), Exit::Refused),
            (Err(LinkError::Lost("gone".into())), Exit::Unreachable),
        ] {
            let mut fake = Fake {
                script: [Ok(Response::Done), answer].into(),
                ..Fake::default()
            };
            let error = ended_with(&mut fake, false, None).unwrap_err();
            assert_eq!(error.exit, expected, "{error:?}");
        }
    }

    #[test]
    fn a_check_whose_list_is_cut_is_never_all_clear() {
        let mut fake = Fake {
            script: [
                Ok(Response::Done),
                Ok(Response::CheckStarted { number: 1 }),
                page(Vec::new(), Some(5)),
                page(Vec::new(), Some(5)),
            ]
            .into(),
            first: [News::CheckEnded(ended(CheckOutcome::Complete, 1, 0))].into(),
            ..Fake::default()
        };
        assert_eq!(
            ended_with(&mut fake, false, None),
            Ok(Exit::CheckIncomplete)
        );
    }

    #[test]
    fn check_lists_also_the_findings_set_aside() {
        let mut fake = Fake {
            script: [
                Ok(Response::Done),
                Ok(Response::CheckStarted { number: 1 }),
                page(
                    vec![
                        open(3, State::Open, Level::Review),
                        open(2, State::SetAside, Level::High),
                        open(1, State::Dismissed, Level::High),
                    ],
                    None,
                ),
            ]
            .into(),
            first: [News::CheckEnded(ended(CheckOutcome::Complete, 1, 0))].into(),
            ..Fake::default()
        };
        let mut out = Vec::new();
        check(&mut fake, &AtomicBool::new(false), None, &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("2\tHigh\tSetAside"), "{out}");
        assert!(!out.contains("Dismissed"), "{out}");
        assert!(
            out.contains("open findings: 2, of which set aside for lack of room: 1"),
            "{out}"
        );
    }

    #[test]
    fn a_finding_that_counts_weighs_more_than_an_error_that_follows_it() {
        let lost = || Err(LinkError::Lost("gone".into()));
        let high = || page(vec![open(2, State::Open, Level::High)], Some(2));
        for (first, fail_on, expected) in [
            (high(), Some(FailOn::High), Exit::Found),
            (high(), None, Exit::Unreachable),
        ] {
            let mut fake = Fake {
                script: [first, lost()].into(),
                ..Fake::default()
            };
            let error = findings(&mut fake, fail_on, &mut Vec::new()).unwrap_err();
            assert_eq!(error.exit, expected, "{fail_on:?}");
        }
        let script = [Ok(Response::Done), Ok(Response::CheckStarted { number: 1 })];
        let mut fake = Fake {
            script: script.into_iter().chain([high(), lost()]).collect(),
            first: [News::CheckEnded(ended(CheckOutcome::Complete, 1, 0))].into(),
            ..Fake::default()
        };
        let error = ended_with(&mut fake, false, Some(FailOn::High)).unwrap_err();
        assert_eq!(error.exit, Exit::Found);
    }

    /// A service that answers only when told to.
    struct Slow(mpsc::Receiver<()>);

    impl Link for Slow {
        fn ask(&mut self, _: Request) -> Result<Response, LinkError> {
            let _ = self.0.recv();
            Ok(Response::Done)
        }

        fn news(&mut self, _: Duration) -> Result<Option<News>, LinkError> {
            Ok(None)
        }
    }

    #[test]
    fn ctrl_c_does_not_wait_for_the_file_that_is_being_read() {
        static INTERRUPTED: AtomicBool = AtomicBool::new(false);
        let (answer, waits) = mpsc::channel();
        let mut link = GivesWay::new(Slow(waits), &INTERRUPTED);
        let scan = || Request::ScanFile {
            path: r"C:\a".to_owned(),
        };
        answer.send(()).unwrap();
        assert_eq!(link.ask(scan()), Ok(Response::Done));
        INTERRUPTED.store(true, Ordering::SeqCst);
        let started = Instant::now();
        assert_eq!(link.ask(scan()), Ok(Response::Error(ErrorCode::Busy)));
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(matches!(link.ask(scan()), Err(LinkError::Lost(_))));
    }

    #[test]
    fn a_file_is_waited_for_longer_than_it_can_wait_and_be_read() {
        let scan = Request::ScanFile {
            path: r"C:\a".to_owned(),
        };
        assert!(wait_for(&scan) > Duration::from_secs(35 * 60));
    }

    #[test]
    fn a_list_of_findings_has_as_many_pages_as_the_other_lists() {
        let endless = (0..1_000u64).map(|sent| page(Vec::new(), Some(10_000 - sent)));
        let mut fake = Fake {
            script: endless.collect(),
            ..Fake::default()
        };
        let mut out = Vec::new();
        assert_eq!(
            findings(&mut fake, None, &mut out),
            Ok(Exit::CheckIncomplete)
        );
        assert_eq!(fake.asked.len(), PAGES);
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("the list is cut"), "{out}");
    }

    #[test]
    fn a_pipe_that_is_not_the_services_is_told_with_what_to_do() {
        let message = text_failure(LinkError::NotTheService).message;
        assert!(message.contains("Another program"), "{message}");
        assert!(message.contains("may be hostile"), "{message}");
        assert!(message.contains("Process Explorer"), "{message}");
        assert!(!message.contains("restart"), "{message}");
        let message = text_failure(LinkError::NotRunning).message;
        assert!(!message.contains("Another program"), "{message}");
    }

    #[test]
    fn errors_of_the_connection_are_told_apart() {
        let io = |kind| ClientError::Io(std::io::Error::from(kind));
        let missing = || io(std::io::ErrorKind::NotFound);
        assert_eq!(connect_error(missing()), LinkError::NotRunning);
        assert_eq!(
            connect_error(ClientError::NotTheService),
            LinkError::NotTheService
        );
        // Only when connecting: later it is a connection that was lost.
        assert!(matches!(link_error(missing()), LinkError::Lost(_)));
        let denied = io(std::io::ErrorKind::PermissionDenied);
        assert_eq!(connect_error(denied), LinkError::Denied);
        let version = FrameError::Version { ours: 2, theirs: 3 };
        assert_eq!(
            connect_error(ClientError::Frame(version)),
            LinkError::VersionMismatch { ours: 2, theirs: 3 }
        );
        for lost in [ClientError::Closed, ClientError::TimedOut] {
            assert!(matches!(connect_error(lost), LinkError::Lost(_)));
        }
    }
}
