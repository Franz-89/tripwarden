//! `status`, `findings` and `check`: asks the running service and writes text for people.

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tripwarden_protocol::{
    CheckOutcome, CheckResult, FindingSummary, News, PageLimit, Request, Response, State, Status,
    StoppedBy,
};
use tripwarden_win::pipe::{Client, ClientError};

use crate::commands::sentence;
use crate::service::{date, longest_answer, one_line};

const WAIT: Duration = Duration::from_secs(120);
/// How long `check` waits for news before it looks around.
const NEWS_WAIT: Duration = Duration::from_millis(100);
/// How often `check` asks whether the check still runs.
const LOOK_EVERY: Duration = Duration::from_millis(500);
/// How long `check` still listens after the end, for the news sent before it.
const AFTER_END: Duration = Duration::from_millis(500);

/// What the commands need of a connection to the service.
pub(crate) trait Link {
    fn ask(&mut self, request: Request) -> Result<Response, String>;
    /// The next news sent to a subscriber, waiting at most `limit`.
    fn news(&mut self, limit: Duration) -> Result<Option<News>, String>;
}

#[cfg(test)]
impl<L: Link> Link for &mut L {
    fn ask(&mut self, request: Request) -> Result<Response, String> {
        (**self).ask(request)
    }

    fn news(&mut self, limit: Duration) -> Result<Option<News>, String> {
        (**self).news(limit)
    }
}

impl Link for Client {
    fn ask(&mut self, request: Request) -> Result<Response, String> {
        ask(self, request)
    }

    fn news(&mut self, limit: Duration) -> Result<Option<News>, String> {
        Client::news(self, limit).map_err(|error| one_line(&error.to_string()))
    }
}

pub(crate) fn status(pipe: &str, out: &mut impl Write) -> Result<(), String> {
    let mut client = connect(pipe)?;
    match ask(&mut client, Request::Status)? {
        Response::Status(status) => write_status(&status, out).map_err(|error| error.to_string()),
        other => Err(refused(&other)),
    }
}

/// Runs a full check and follows it to its end, then lists the open findings. Once
/// `interrupted` is set it asks the service to stop the check, unless another command started
/// it: that one is only left.
pub(crate) fn check(
    pipe: &str,
    interrupted: &AtomicBool,
    out: &mut impl Write,
) -> Result<(), String> {
    follow(&mut connect(pipe)?, interrupted, out)
}

/// [`check`], over `client`.
fn follow(
    client: &mut impl Link,
    interrupted: &AtomicBool,
    out: &mut impl Write,
) -> Result<(), String> {
    let written = |error: std::io::Error| error.to_string();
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
            return Err(format!(
                "a check was asked for too recently: try again in {seconds} seconds"
            ));
        }
        other => return Err(refused(&other)),
    };

    let mut total = 0;
    let mut asked_to_stop = false;
    let mut look = Instant::now();
    // Set once the check is over: until when to listen.
    let mut ended: Option<Instant> = None;
    // How it ended, when the service tells it by itself.
    let mut told = None;
    loop {
        let news = client.news(NEWS_WAIT)?;
        let quiet = news.is_none();
        if let Some(News::CheckProgress { done, total: t }) = news {
            total = t;
            if total > 0 {
                write!(out, "\rchecking: {done} of {total}")
                    .and_then(|()| out.flush())
                    .map_err(written)?;
            }
        }
        // A service that stops says no more after this.
        if let Some(News::CheckEnded(check)) = news
            && check.number == number
        {
            told = Some(check);
            break;
        }
        if interrupted.load(Ordering::SeqCst) && !asked_to_stop {
            if ended.is_some() {
                break;
            }
            if !own {
                if total > 0 {
                    writeln!(out).map_err(written)?;
                }
                return writeln!(
                    out,
                    "another command started this check: it goes on; \
                     `tripwarden check --stop` ends it"
                )
                .map_err(written);
            }
            asked_to_stop = true;
            accepted(client.ask(Request::StopCheck)?)?;
        }
        match ended {
            // Findings that keep changing would never leave it quiet.
            Some(until) if quiet || Instant::now() >= until => break,
            Some(_) => {}
            None if Instant::now() >= look => {
                look = Instant::now() + LOOK_EVERY;
                if !running(client)? {
                    ended = Some(Instant::now() + AFTER_END);
                }
            }
            None => {}
        }
    }
    if total > 0 {
        writeln!(out).map_err(written)?;
    }
    if told.is_none() {
        told = match client.ask(Request::LastCheck)? {
            // Another may have ended meanwhile.
            Response::LastCheck { check, .. } => check.filter(|check| check.number == number),
            other => return Err(refused(&other)),
        };
    }
    write_outcome(told, out).map_err(written)?;
    if told.is_some_and(|check| check.outcome == CheckOutcome::ServiceStopping) {
        return Err("the findings cannot be listed: the service is stopping".to_owned());
    }
    // A Ctrl+C from here on cuts the list short.
    let before = interrupted.load(Ordering::SeqCst);
    let left = || !before && interrupted.load(Ordering::SeqCst);
    list(client, out, Some(State::Open), left)
}

/// Asks the service to stop the check that is running.
pub(crate) fn stop_check(pipe: &str, out: &mut impl Write) -> Result<(), String> {
    let mut client = connect(pipe)?;
    let said = if running(&mut client)? {
        accepted(client.ask(Request::StopCheck)?)?;
        "the check was asked to stop"
    } else {
        "no check is running"
    };
    writeln!(out, "{said}").map_err(|error| error.to_string())
}

fn running(client: &mut impl Link) -> Result<bool, String> {
    match client.ask(Request::Status)? {
        Response::Status(status) => Ok(status.check_running),
        other => Err(refused(&other)),
    }
}

fn accepted(response: Response) -> Result<(), String> {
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
        "files still to be analyzed: {}; a finding can still appear or rise",
        check.analyses_waiting
    )
}

pub(crate) fn findings(pipe: &str, out: &mut impl Write) -> Result<(), String> {
    list(&mut connect(pipe)?, out, None, || false)
}

/// Writes the findings, or those in the state `only`, and how many they are. It ends early,
/// without saying how many, once `left` says so.
fn list(
    client: &mut impl Link,
    out: &mut impl Write,
    only: Option<State>,
    left: impl Fn() -> bool,
) -> Result<(), String> {
    let limit = PageLimit::new(PageLimit::MAX).ok_or("no page limit")?;
    let mut cursor = None;
    let mut count = 0;
    loop {
        if left() {
            return Ok(());
        }
        let page = match client.ask(Request::Findings { cursor, limit })? {
            Response::Findings(page) => page,
            other => return Err(refused(&other)),
        };
        // One merged into a later finding is told by that one.
        let wanted = |finding: &&FindingSummary| {
            finding.state != State::Superseded && only.is_none_or(|only| finding.state == only)
        };
        for finding in page.items.iter().filter(wanted) {
            write_finding(finding, out).map_err(|error| error.to_string())?;
            count += 1;
        }
        // A cursor that does not go down would list for ever.
        match page.next {
            Some(next) if cursor.is_none_or(|cursor| next < cursor) => cursor = Some(next),
            _ => break,
        }
    }
    let what = if only == Some(State::Open) {
        "open findings"
    } else {
        "findings"
    };
    writeln!(out, "{what}: {count}").map_err(|error| error.to_string())
}

pub(crate) fn connect(pipe: &str) -> Result<Client, String> {
    Client::connect(pipe).map_err(|error| match error {
        ClientError::Io(error) if error.kind() == std::io::ErrorKind::NotFound => {
            "the service is not running".to_owned()
        }
        error => one_line(&error.to_string()),
    })
}

/// How long to wait for the answer: an action goes on for as long as the service lets it.
fn wait_for(request: &Request) -> Duration {
    longest_answer(request).map_or(WAIT, |longest| longest.max(WAIT))
}

fn ask(client: &mut Client, request: Request) -> Result<Response, String> {
    let wait = wait_for(&request);
    client
        .call(request, wait)
        .map_err(|error| one_line(&error.to_string()))
}

fn refused(response: &Response) -> String {
    match response {
        Response::Error(code) => format!("the service refused: {}", sentence(*code)),
        _ => "the service gave an unexpected answer".to_owned(),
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

fn write_finding(finding: &FindingSummary, out: &mut impl Write) -> std::io::Result<()> {
    let rules: Vec<String> = finding
        .rules
        .iter()
        .map(|rule| format!("{rule:?}"))
        .collect();
    writeln!(
        out,
        "{}\t{:?}\t{:?}\t{}\t{}",
        finding.id,
        finding.level,
        finding.state,
        date(finding.last_at),
        rules.join(", ")
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::VecDeque;
    use std::sync::Arc;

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
        assert!(complete.contains("analyzed: 2"), "{complete}");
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
        pub(crate) script: VecDeque<Result<Response, String>>,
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
        fn ask(&mut self, request: Request) -> Result<Response, String> {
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

        fn news(&mut self, _: Duration) -> Result<Option<News>, String> {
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
        follow(fake, interrupted, &mut out).unwrap();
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
        let error = follow(&mut fake, &AtomicBool::new(false), &mut out).unwrap_err();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("because the service stopped: 3 of 7"), "{out}");
        assert!(error.contains("stopping"), "{error}");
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
        assert!(fake.asked.contains(&Request::StopCheck));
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
}
