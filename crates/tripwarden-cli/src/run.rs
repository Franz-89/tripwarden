//! The commands run for a script: nothing is asked, and each writes its JSON.

use std::io::{self, Write};
use std::time::Duration;

use serde::Serialize;
use tripwarden_protocol::{
    CheckOutcome, CheckResult, ErrorCode, FindingSummary, FindingView, IgnoreTarget, News, Page,
    PageLimit, Request, Response, Run, Setting, State, Step, UndoResult,
};

use crate::args::{Approval, Choice, FailOn, Invocation, Task, UsageError};
use crate::ascii;
use crate::exit::{Exit, Failure, check_exit};
use crate::link::{Clock, Link, LinkError};
use crate::output;
use crate::scan;
use crate::tree::Tree;
use crate::watch;

/// The version of the JSON.
pub const FORMAT: u32 = 1;

/// The most pages a list is followed for: more than the service keeps.
const PAGES: usize = 1_000;
/// How long `check` waits for news before it looks around.
const NEWS_WAIT: Duration = Duration::from_millis(100);
/// How often `check` asks whether the check still runs.
const LOOK_EVERY: Duration = Duration::from_millis(500);
/// How long `check` still listens after the end, for the news sent before it.
const AFTER_END: Duration = Duration::from_millis(500);

/// What surrounds a command being run.
pub struct Around<'a> {
    /// Whether the terminal was started as administrator.
    pub elevated: bool,
    pub clock: &'a dyn Clock,
    /// Whether the person has asked to stop, as with Ctrl+C.
    pub interrupted: &'a dyn Fn() -> bool,
    /// The files and folders that `scan` walks.
    pub tree: &'a dyn Tree,
}

/// Carries out a command; `None` when what it writes is text that the caller writes itself.
/// `watch` and `scan` write their text themselves. An error is then for the caller to tell a
/// person: without `--json` only those two give one.
pub fn run<L: Link>(
    invocation: &Invocation,
    mut connect: impl FnMut() -> Result<L, LinkError>,
    around: &Around,
    out: &mut dyn Write,
) -> Option<Result<Exit, Failure>> {
    let watched = match invocation.task {
        Task::Watch(options) => Some(options),
        _ => None,
    };
    let writes_text = watched.is_some() || matches!(invocation.task, Task::Scan(_));
    if !writes_text && !invocation.json {
        return None;
    }
    let mut writer = Writer::new(out, Some(invocation.task.name()));
    let ended = match watched {
        Some(options) => watch::watch(options, invocation.json, &mut connect, around, &mut writer),
        None => match &invocation.task {
            Task::Scan(options) => {
                scan::scan(options, invocation.json, &mut connect, around, &mut writer)
            }
            task => script(task, &mut connect, around, &mut writer),
        },
    };
    let exit = match ended {
        Ok(exit) => exit,
        Err(failure) if invocation.json => writer.error(&failure),
        Err(failure) => return Some(Err(failure)),
    };
    Some(Ok(writer.ended(exit)))
}

/// Tells a script that the arguments make no sense. It writes nothing when `--json` was not
/// given: the words for a person are the caller's.
pub fn write_usage_error(error: &UsageError, out: &mut dyn Write) -> Exit {
    let failure = Failure::new("usage", Exit::WrongUse, error.message.clone());
    if !error.json {
        return failure.exit;
    }
    let mut writer = Writer::new(out, error.command);
    let exit = writer.error(&failure);
    writer.ended(exit)
}

/// Writes one document on each line. A reader that goes away is not a failure: what follows is
/// not written, and the code the command ends with stays true.
pub(crate) struct Writer<'a> {
    out: &'a mut dyn Write,
    command: Option<&'static str>,
    closed: bool,
    failed: bool,
}

#[derive(Serialize)]
struct Envelope<'a, T> {
    format: u32,
    command: Option<&'a str>,
    #[serde(flatten)]
    body: Body<'a, T>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Body<'a, T> {
    Data(&'a T),
    Error { code: &'a str, message: &'a str },
}

impl<'a> Writer<'a> {
    pub(crate) fn new(out: &'a mut dyn Write, command: Option<&'static str>) -> Self {
        Self {
            out,
            command,
            closed: false,
            failed: false,
        }
    }

    pub(crate) fn data(&mut self, data: &impl Serialize) {
        self.envelope(Body::Data(data));
    }

    pub(crate) fn error(&mut self, failure: &Failure) -> Exit {
        let advised = failure
            .advice()
            .map(|advice| format!("{}. {advice}", failure.message));
        self.envelope(Body::<()>::Error {
            code: failure.code,
            message: advised.as_deref().unwrap_or(&failure.message),
        });
        failure.exit
    }

    fn envelope<T: Serialize>(&mut self, body: Body<T>) {
        let envelope = Envelope {
            format: FORMAT,
            command: self.command,
            body,
        };
        let line = ascii::line(&envelope).map_err(io::Error::from);
        self.bytes(line);
    }

    /// Whether nothing more can be written.
    pub(crate) fn stopped(&self) -> bool {
        self.closed || self.failed
    }

    pub(crate) fn bytes(&mut self, line: io::Result<Vec<u8>>) {
        if self.stopped() {
            return;
        }
        let written = line.and_then(|line| {
            self.out.write_all(&line)?;
            self.out.flush()
        });
        match written {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => self.closed = true,
            Err(_) => self.failed = true,
        }
    }

    pub(crate) fn ended(&self, exit: Exit) -> Exit {
        // That something was found weighs more than what could not be written of it.
        if self.failed && exit != Exit::Found {
            Exit::Failed
        } else {
            exit
        }
    }
}

fn script<L: Link>(
    task: &Task,
    connect: &mut impl FnMut() -> Result<L, LinkError>,
    around: &Around,
    out: &mut Writer,
) -> Result<Exit, Failure> {
    // The service refuses it anyway: this says why before anything else.
    if task.needs_administrator() && !around.elevated {
        return Err(Failure::new(
            "needs_administrator",
            Exit::NeedsAdministrator,
            "this changes something: run it in a terminal started as administrator",
        ));
    }
    let mut link = connect()?;
    let link = &mut link;
    match *task {
        Task::Status => status(link, out),
        Task::Watch(_) | Task::Scan(_) => unreachable!("`run` has its own way for them"),
        Task::Findings { fail_on } => findings(link, fail_on, around, out),
        Task::Check { stop: true, .. } => stop_check(link, out),
        Task::Check { fail_on, .. } => check(link, fail_on, around, out),
        Task::Show { finding } => {
            let view = fetch(link, finding)?;
            out.data(&output::finding(view));
            Ok(Exit::Done)
        }
        Task::Dismiss { finding, approval } => dismiss(link, finding, approval, out),
        Task::Act {
            finding,
            ref which,
            approval,
        } => act(link, finding, which, approval, out),
        Task::Undo { run, ref which, .. } => undo(link, run, which, around, out),
        Task::History => {
            let mut runs = Vec::new();
            let truncated = history(link, around, |run| {
                runs.push(output::run(run, None));
                false
            })?;
            out.data(&List {
                items: runs,
                truncated,
            });
            Ok(list_exit(truncated))
        }
        Task::Quarantine => {
            let mut items = Vec::new();
            let truncated = pages(
                link,
                around,
                |cursor, limit| Request::QuarantineList { cursor, limit },
                |response| match response {
                    Response::QuarantineList(page) => Ok(page),
                    other => Err(other),
                },
                |item| {
                    items.push(output::held(item));
                    false
                },
            )?;
            out.data(&List { items, truncated });
            Ok(list_exit(truncated))
        }
        Task::Ignored => {
            let mut items = Vec::new();
            let truncated = pages(
                link,
                around,
                |cursor, limit| Request::IgnoredItems { cursor, limit },
                |response| match response {
                    Response::IgnoredItems(page) => Ok(page),
                    other => Err(other),
                },
                |item| {
                    items.push(output::ignored(item));
                    false
                },
            )?;
            out.data(&List { items, truncated });
            Ok(list_exit(truncated))
        }
        Task::Restore { item, .. } => restore(link, item, out),
        Task::Delete { item, .. } => {
            done(change(link, Request::DeleteQuarantined { item })?)?;
            out.data(&Deleted {
                item,
                deleted: true,
            });
            Ok(Exit::Done)
        }
        Task::Ignore {
            finding,
            clue,
            folder,
            approval,
        } => ignore(link, finding, clue, folder, approval, out),
        Task::Unignore { item } => {
            done(change(link, Request::RemoveIgnored { item })?)?;
            out.data(&Removed {
                item,
                removed: true,
            });
            Ok(Exit::Done)
        }
        Task::Set(setting) => {
            let (name, on) = match setting {
                Setting::ObserveOnly(on) => ("observe-only", on),
                Setting::FullScriptLogging(on) => ("full-script-logging", on),
                Setting::HashLists(on) => ("hash-lists", on),
                Setting::YaraRules(on) => ("yara-rules", on),
            };
            done(change(link, Request::ChangeSetting(setting))?)?;
            out.data(&Changed { setting: name, on });
            Ok(Exit::Done)
        }
    }
}

/// The failure of an answer that is not the one the request has.
pub(crate) fn unexpected(response: Response) -> Failure {
    // No catch-all arm: a new answer does not compile until this is decided for it.
    match response {
        Response::Error(code) => code.into(),
        Response::Status(_)
        | Response::SetAside(_)
        | Response::Findings(_)
        | Response::Finding(_)
        | Response::History(_)
        | Response::IgnoredItems(_)
        | Response::QuarantineList(_)
        | Response::Ran(_)
        | Response::Undone(_)
        | Response::Done
        | Response::CheckStarted { .. }
        | Response::CheckRunning { .. }
        | Response::CheckTooSoon { .. }
        | Response::LastCheck { .. }
        | Response::Scanned(_) => Failure::new(
            "unexpected_answer",
            Exit::Failed,
            "the service gave an unexpected answer",
        ),
    }
}

pub(crate) fn done(response: Response) -> Result<(), Failure> {
    match response {
        Response::Done => Ok(()),
        other => Err(unexpected(other)),
    }
}

/// Asks for a change. When no answer comes, it may have happened all the same.
fn change(link: &mut impl Link, request: Request) -> Result<Response, Failure> {
    let unknown = |why: Failure| {
        Failure::new(
            "outcome_unknown",
            Exit::Failed,
            format!(
                "{}; what was done is not known: look with `tripwarden history` \
                 and `tripwarden show`",
                why.message
            ),
        )
    };
    match link.ask(request) {
        Err(error) => Err(unknown(error.into())),
        Ok(Response::Error(ErrorCode::Internal)) => Err(unknown(ErrorCode::Internal.into())),
        Ok(Response::Error(code)) => Err(code.into()),
        Ok(response) => Ok(response),
    }
}

#[derive(Serialize)]
struct List<T> {
    items: Vec<T>,
    /// There is more that could not be listed.
    truncated: bool,
}

// What the changes answer. Declared, and not built with `json!`, whose order of keys depends on
// how the rest of the program builds `serde_json`.

#[derive(Serialize)]
struct Dismissed {
    finding: u64,
    dismissed: bool,
}

#[derive(Serialize)]
struct Ignoring {
    finding: u64,
    clue: u32,
    folder: bool,
    ignored: bool,
}

#[derive(Serialize)]
struct Undoing {
    run: u64,
    steps: Vec<Undone>,
    all_done: bool,
}

#[derive(Serialize)]
struct Restored {
    item: u64,
    restored: bool,
    failure: Option<output::Why>,
}

#[derive(Serialize)]
struct Deleted {
    item: u64,
    deleted: bool,
}

#[derive(Serialize)]
struct Removed {
    item: u64,
    removed: bool,
}

#[derive(Serialize)]
struct Changed {
    setting: &'static str,
    on: bool,
}

#[derive(Serialize)]
struct Stopping {
    asked_to_stop: bool,
}

/// Gives `each` the items of a list, page after page, until it says to stop. Returns whether the
/// list was cut before its end, by the service or by who asks to stop.
pub(crate) fn pages<T>(
    link: &mut impl Link,
    around: &Around,
    request: impl Fn(Option<u64>, PageLimit) -> Request,
    page: impl Fn(Response) -> Result<Page<T>, Response>,
    mut each: impl FnMut(T) -> bool,
) -> Result<bool, Failure> {
    let limit = PageLimit::new(PageLimit::MAX)
        .ok_or_else(|| Failure::new("internal", Exit::Failed, "no page limit"))?;
    let mut cursor = None;
    let before = (around.interrupted)();
    for _ in 0..PAGES {
        if !before && (around.interrupted)() {
            break;
        }
        let found = page(link.ask(request(cursor, limit))?).map_err(unexpected)?;
        for item in found.items {
            if each(item) {
                return Ok(false);
            }
        }
        match found.next {
            None => return Ok(false),
            // A cursor that does not go down would list for ever.
            Some(next) if cursor.is_none_or(|cursor| next < cursor) => cursor = Some(next),
            Some(_) => break,
        }
    }
    Ok(true)
}

/// The code of a list that was written: one cut before its end does not say all there is.
fn list_exit(truncated: bool) -> Exit {
    if truncated {
        Exit::CheckIncomplete
    } else {
        Exit::Done
    }
}

/// Adds to `found` the findings, without those merged into a later one, which tells them.
/// Returns whether the list was cut. What came before an error stays in `found`.
pub(crate) fn listed(
    link: &mut impl Link,
    around: &Around,
    found: &mut Vec<FindingSummary>,
) -> Result<bool, Failure> {
    pages(
        link,
        around,
        |cursor, limit| Request::Findings { cursor, limit },
        |response| match response {
            Response::Findings(page) => Ok(page),
            other => Err(other),
        },
        |finding: FindingSummary| {
            if finding.state != State::Superseded {
                found.push(finding);
            }
            false
        },
    )
}

fn counts(fail_on: Option<FailOn>, findings: &[FindingSummary]) -> bool {
    fail_on.is_some_and(|fail_on| findings.iter().any(|finding| fail_on.counts(finding)))
}

/// The findings for a verdict: when the list fails after something that counts, the code still
/// says that it was found.
fn listed_weighed(
    link: &mut impl Link,
    around: &Around,
    fail_on: Option<FailOn>,
) -> Result<(Vec<FindingSummary>, bool), Failure> {
    let mut found = Vec::new();
    match listed(link, around, &mut found) {
        Ok(truncated) => Ok((found, truncated)),
        Err(mut failure) => {
            if counts(fail_on, &found) {
                failure.exit = Exit::Found;
            }
            Err(failure)
        }
    }
}

fn status(link: &mut impl Link, out: &mut Writer) -> Result<Exit, Failure> {
    let status = match link.ask(Request::Status)? {
        Response::Status(status) => status,
        other => return Err(unexpected(other)),
    };
    let set_aside = match link.ask(Request::SetAside)? {
        Response::SetAside(count) => count,
        other => return Err(unexpected(other)),
    };
    out.data(&output::status(status, Some(set_aside)));
    Ok(Exit::Done)
}

fn findings(
    link: &mut impl Link,
    fail_on: Option<FailOn>,
    around: &Around,
    out: &mut Writer,
) -> Result<Exit, Failure> {
    let (found, truncated) = listed_weighed(link, around, fail_on)?;
    let exit = if counts(fail_on, &found) {
        Exit::Found
    } else {
        list_exit(truncated)
    };
    out.data(&List {
        items: found.into_iter().map(output::summary).collect(),
        truncated,
    });
    Ok(exit)
}

fn running(link: &mut impl Link) -> Result<bool, Failure> {
    match link.ask(Request::Status)? {
        Response::Status(status) => Ok(status.check_running),
        other => Err(unexpected(other)),
    }
}

fn stop_check(link: &mut impl Link, out: &mut Writer) -> Result<Exit, Failure> {
    let asked = running(link)?;
    if asked {
        done(link.ask(Request::StopCheck)?)?;
    }
    out.data(&Stopping {
        asked_to_stop: asked,
    });
    Ok(Exit::Done)
}

#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum CheckEvent {
    Started {
        number: u64,
        yours: bool,
    },
    Progress {
        done: u32,
        total: u32,
    },
    /// The command was interrupted and the check of someone else goes on.
    LeftRunning {
        number: u64,
    },
    Ended {
        check: Option<output::Check>,
        /// The open findings; `null` when the service is stopping and cannot list them.
        findings: Option<Vec<output::Summary>>,
        truncated: bool,
    },
}

/// Runs a full check and follows it to its end, then lists the open findings. Once interrupted it
/// asks the service to stop the check, unless another command started it: that one is only left.
fn check(
    link: &mut impl Link,
    fail_on: Option<FailOn>,
    around: &Around,
    out: &mut Writer,
) -> Result<Exit, Failure> {
    let (own, number) = begin(link)?;
    out.data(&CheckEvent::Started { number, yours: own });
    let mut said = None;
    let progress = |done, total| {
        // A line for each hundredth, not for each item.
        let hundredth = u64::from(done) * 100 / u64::from(total);
        if said != Some((hundredth, total)) {
            said = Some((hundredth, total));
            out.data(&CheckEvent::Progress { done, total });
        }
        Ok(())
    };
    let (clock, interrupted) = (around.clock, around.interrupted);
    let told = match follow(link, own, number, clock, interrupted, progress)? {
        Followed::Left => {
            out.data(&CheckEvent::LeftRunning { number });
            return Ok(Exit::Failed);
        }
        Followed::Over(told) => told,
    };
    if told.is_some_and(|check| check.outcome == CheckOutcome::ServiceStopping) {
        out.data(&CheckEvent::Ended {
            check: told.map(output::check),
            findings: None,
            truncated: false,
        });
        return Err(Failure::new(
            "service_stopping",
            Exit::Failed,
            "the findings cannot be listed: the service is stopping",
        ));
    }
    let (mut found, truncated) = listed_weighed(link, around, fail_on)?;
    let any = counts(fail_on, &found);
    found.retain(|finding| finding.state == State::Open || finding.state == State::SetAside);
    // An interrupted check ends as it always has.
    let exit = if (around.interrupted)() {
        Exit::Failed
    } else {
        check_exit(fail_on, told.as_ref(), any, truncated)
    };
    out.data(&CheckEvent::Ended {
        check: told.map(output::check),
        findings: Some(found.into_iter().map(output::summary).collect()),
        truncated,
    });
    Ok(exit)
}

/// Subscribes and asks for a check: whether it is this command's, and its number.
fn begin(link: &mut impl Link) -> Result<(bool, u64), Failure> {
    done(link.ask(Request::Subscribe)?)?;
    match link.ask(Request::StartCheck)? {
        Response::CheckStarted { number } => Ok((true, number)),
        // One is under way already: it is followed instead.
        Response::CheckRunning { number, .. } => Ok((false, number)),
        Response::CheckTooSoon { seconds } => Err(Failure::new(
            "check_too_soon",
            Exit::Refused,
            format!("a check was asked for too recently: try again in {seconds} seconds"),
        )),
        other => Err(unexpected(other)),
    }
}

/// How following a check ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Followed {
    /// It is over; how it ended, when the service can still tell.
    Over(Option<CheckResult>),
    /// Interrupted, leaving the check of someone else under way.
    Left,
}

/// Follows the check `number`, subscribed to, to its end, giving `progress` what was done and
/// how much there is. Once interrupted it asks the service to stop the check, if it is its `own`.
pub fn follow(
    link: &mut impl Link,
    own: bool,
    number: u64,
    clock: &dyn Clock,
    interrupted: &dyn Fn() -> bool,
    mut progress: impl FnMut(u32, u32) -> Result<(), Failure>,
) -> Result<Followed, Failure> {
    let mut asked_to_stop = false;
    let mut look = clock.now();
    // Set once the check is over: until when to listen.
    let mut ended = None;
    loop {
        let news = link.news(NEWS_WAIT)?;
        let quiet = news.is_none();
        // No catch-all arm: new news does not compile until this is decided for it.
        match news {
            Some(News::CheckProgress { done, total }) if total > 0 => progress(done, total)?,
            // A service that stops says no more after this.
            Some(News::CheckEnded(check)) if check.number == number => {
                return Ok(Followed::Over(Some(check)));
            }
            Some(
                News::CheckProgress { .. }
                | News::CheckEnded(_)
                | News::Finding(_)
                | News::Status(_)
                | News::Closing(_),
            )
            | None => {}
        }
        if interrupted() && !asked_to_stop {
            if ended.is_some() {
                break;
            }
            if !own {
                return Ok(Followed::Left);
            }
            asked_to_stop = true;
            // By number, so as not to stop one that began since.
            match link.ask(Request::StopCheckNumber { number })? {
                // It had just ended: how is told below.
                Response::Error(ErrorCode::NotFound) => {}
                answer => done(answer)?,
            }
        }
        match ended {
            // Findings that keep changing would never leave it quiet.
            Some(until) if quiet || clock.now() >= until => break,
            Some(_) => {}
            None if clock.now() >= look => {
                look = clock.now() + LOOK_EVERY;
                if !running(link)? {
                    ended = Some(clock.now() + AFTER_END);
                }
            }
            None => {}
        }
    }
    match link.ask(Request::LastCheck)? {
        // Another may have ended meanwhile.
        Response::LastCheck { check, .. } => {
            Ok(Followed::Over(check.filter(|check| check.number == number)))
        }
        other => Err(unexpected(other)),
    }
}

fn fetch(link: &mut impl Link, finding: u64) -> Result<FindingView, Failure> {
    match link.ask(Request::Finding { id: finding })? {
        Response::Finding(view) => Ok(*view),
        other => Err(unexpected(other)),
    }
}

/// Checks what the user asks for against the finding as it is, and returns the revision to name
/// to the service: the one they saw, which says whether it still holds. Without one, nothing does.
///
/// When something is wrong with a finding at another revision, that is because it has changed.
fn seen<T>(
    approval: Approval,
    view: &FindingView,
    asked: Result<T, Failure>,
) -> Result<(u64, T), Failure> {
    let changed = || Failure::from(ErrorCode::Changed);
    let revision = approval.revision.ok_or_else(changed)?;
    match asked {
        Ok(asked) => Ok((revision, asked)),
        Err(_) if revision != view.revision => Err(changed()),
        Err(failure) => Err(failure),
    }
}

fn pending(view: &FindingView) -> Result<(), Failure> {
    match view.state {
        State::Open | State::SetAside => Ok(()),
        State::Resolved | State::Ignored | State::Superseded | State::Dismissed => {
            Err(Failure::new(
                "not_open",
                Exit::Refused,
                format!(
                    "finding {} is {}: nothing was done",
                    view.finding.id,
                    output::state(view.state)
                ),
            ))
        }
    }
}

fn no_such(what: &str, number: impl std::fmt::Display) -> Failure {
    Failure::new(
        "not_found",
        Exit::Refused,
        format!("there is no {what} {number}: nothing was done"),
    )
}

/// The chosen numbers among those from 1 to `count`, each once.
fn chosen(numbers: &[u32], count: usize, what: &str) -> Result<Vec<u32>, Failure> {
    let mut chosen = numbers.to_vec();
    chosen.sort_unstable();
    chosen.dedup();
    match chosen
        .iter()
        .find(|&&number| usize::try_from(number).is_ok_and(|number| number > count))
    {
        Some(number) => Err(no_such(what, number)),
        None => Ok(chosen),
    }
}

fn dismiss(
    link: &mut impl Link,
    finding: u64,
    approval: Approval,
    out: &mut Writer,
) -> Result<Exit, Failure> {
    let view = fetch(link, finding)?;
    let (revision, ()) = seen(approval, &view, pending(&view))?;
    let request = Request::Dismiss { finding, revision };
    done(change(link, request)?)?;
    out.data(&Dismissed {
        finding,
        dismissed: true,
    });
    Ok(Exit::Done)
}

#[derive(Serialize)]
struct Ran {
    #[serde(flatten)]
    run: output::Run,
    actions_asked: usize,
    all_done: bool,
}

fn act(
    link: &mut impl Link,
    finding: u64,
    which: &Choice,
    approval: Approval,
    out: &mut Writer,
) -> Result<Exit, Failure> {
    let view = fetch(link, finding)?;
    let count = view.finding.actions.len();
    let asked = pending(&view).and_then(|()| match which {
        _ if count == 0 => Err(Failure::new(
            "no_action",
            Exit::Refused,
            format!("finding {finding} proposes no action"),
        )),
        Choice::Numbers(numbers) => chosen(numbers, count, "action"),
        Choice::All => Ok((1..).take(count).collect()),
    });
    let (revision, numbers) = seen(approval, &view, asked)?;
    let request = Request::RunActions {
        finding,
        revision,
        actions: numbers.iter().map(|number| number - 1).collect(),
    };
    let run: Run = match change(link, request)? {
        Response::Ran(run) => run,
        other => return Err(unexpected(other)),
    };
    let done = |step: &Step| {
        use tripwarden_protocol::Outcome::{AlreadyGone, Done};
        matches!(step.outcome, Some(Done | AlreadyGone))
    };
    let all_done = run.steps.len() >= numbers.len() && run.steps.iter().all(done);
    out.data(&Ran {
        run: output::run(run, Some(&view.finding)),
        actions_asked: numbers.len(),
        all_done,
    });
    Ok(if all_done { Exit::Done } else { Exit::Failed })
}

/// The runs, latest first.
fn history(
    link: &mut impl Link,
    around: &Around,
    each: impl FnMut(Run) -> bool,
) -> Result<bool, Failure> {
    pages(
        link,
        around,
        |cursor, limit| Request::History { cursor, limit },
        |response| match response {
            Response::History(page) => Ok(page),
            other => Err(other),
        },
        each,
    )
}

#[derive(Serialize)]
struct Undone {
    number: u32,
    undone: bool,
    /// `null` also when the service said nothing of this step: then it is not known.
    failure: Option<output::Why>,
}

fn undo(
    link: &mut impl Link,
    run: u64,
    which: &Choice,
    around: &Around,
    out: &mut Writer,
) -> Result<Exit, Failure> {
    let mut found = None;
    let cut = history(link, around, |one| {
        let past = one.run <= run;
        if one.run == run {
            found = Some(one);
        }
        past
    })?;
    let found = match found {
        Some(found) => found,
        // It may well be in what was not listed.
        None if cut => {
            return Err(Failure::new(
                "history_cut",
                Exit::CheckIncomplete,
                format!(
                    "the history could not be read to its end, and run {run} is not in what                      was read: nothing was done"
                ),
            ));
        }
        None => return Err(no_such("run", run)),
    };
    let numbers = match which {
        Choice::Numbers(numbers) => chosen(numbers, found.steps.len(), "step")?,
        Choice::All => (1..)
            .zip(&found.steps)
            .filter(|(_, step)| step.can_undo && !step.undone)
            .map(|(number, _)| number)
            .collect(),
    };
    if numbers.is_empty() {
        return Err(Failure::new(
            "nothing_to_undo",
            Exit::Refused,
            format!("nothing in run {run} can be undone"),
        ));
    }
    let request = Request::Undo {
        run,
        steps: numbers.iter().map(|number| number - 1).collect(),
    };
    let results = undone(change(link, request)?)?;
    let steps: Vec<Undone> = numbers
        .iter()
        .map(|&number| {
            let result = results.iter().find(|result| result.step == number - 1);
            Undone {
                number,
                undone: result.is_some_and(|result| result.failed.is_none()),
                failure: result.and_then(|result| result.failed).map(output::why),
            }
        })
        .collect();
    let all_done = steps.iter().all(|step| step.undone);
    out.data(&Undoing {
        run,
        steps,
        all_done,
    });
    Ok(if all_done { Exit::Done } else { Exit::Failed })
}

fn undone(response: Response) -> Result<Vec<UndoResult>, Failure> {
    match response {
        Response::Undone(results) => Ok(results),
        other => Err(unexpected(other)),
    }
}

fn restore(link: &mut impl Link, item: u64, out: &mut Writer) -> Result<Exit, Failure> {
    let results = undone(change(link, Request::RestoreQuarantined { item })?)?;
    let restored = matches!(results.as_slice(), [UndoResult { failed: None, .. }]);
    let failure = results
        .first()
        .and_then(|result| result.failed)
        .map(output::why);
    out.data(&Restored {
        item,
        restored,
        failure,
    });
    Ok(if restored { Exit::Done } else { Exit::Failed })
}

fn ignore(
    link: &mut impl Link,
    finding: u64,
    number: u32,
    folder: bool,
    approval: Approval,
    out: &mut Writer,
) -> Result<Exit, Failure> {
    let view = fetch(link, finding)?;
    let asked = chosen(&[number], view.finding.clues.len(), "clue");
    let (revision, _) = seen(approval, &view, asked)?;
    let request = Request::AddIgnored {
        finding,
        revision,
        clue: number - 1,
        target: if folder {
            IgnoreTarget::Folder
        } else {
            IgnoreTarget::Item
        },
    };
    done(change(link, request)?)?;
    out.data(&Ignoring {
        finding,
        clue: number,
        folder,
        ignored: true,
    });
    Ok(Exit::Done)
}
