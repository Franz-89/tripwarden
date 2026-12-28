//! The commands that show and change what the service knows. What comes from the PC is hostile:
//! it is written on one line, escaped and bounded, and nothing is changed that was not shown.

use std::io::{BufRead, Write};
use std::sync::atomic::AtomicBool;

use tripwarden_cli::{Approval, Choice, Exit, Failure, Link, Task};
use tripwarden_core::{
    Action, AutostartEntry, AutostartKind, BrowserExtension, BrowserShortcut, Change, Clue,
    ExclusionKind, FileFacts, Finding, HostsEntry, IgnoreScope, Level, ProcessKey, Program,
    ProxySetting, RuleId, Sha256, Signature, Subject, Timestamp, Unexamined, UserScope, Weight,
    WinPath,
};
use tripwarden_explain::{Context, Language, explain};
use tripwarden_protocol::{
    ErrorCode, Failure as StepFailure, FindingView, IgnoreTarget, IgnoredItem, Outcome, Page,
    PageLimit, QuarantinedItem, Request, Response, Run, Setting, State, Step, UndoResult,
};

use crate::client;
use crate::service::date;

/// The most pages a list is followed for.
pub(crate) const PAGES: usize = 100;
/// The most characters shown of a name or a path, and of a command line.
const NAME_CHARS: usize = 400;
const COMMAND_CHARS: usize = 2_000;
/// Longer runs of spaces are counted instead of written: they could fake new lines.
const SPACES: usize = 8;

/// Where a command is run from.
pub(crate) struct Session<'a> {
    pub input: &'a mut dyn BufRead,
    /// Whether `input` is a console, where a person can answer.
    pub console: bool,
    pub elevated: bool,
    /// Set by Ctrl+C while `check` follows a check.
    pub interrupted: &'a AtomicBool,
}

/// Writes one line, or gives the error as the commands tell them.
macro_rules! say {
    ($out:expr, $($text:tt)*) => {
        writeln!($out, $($text)*).map_err(written)?
    };
}

/// A failure that the service had no part in.
fn failed(code: &'static str, exit: Exit, message: impl Into<String>) -> Failure {
    Failure {
        code,
        exit,
        message: message.into(),
    }
}

/// Nothing is done with things as they stand.
fn refusal(code: &'static str, message: impl Into<String>) -> Failure {
    failed(code, Exit::Refused, message)
}

pub(crate) fn written(error: std::io::Error) -> Failure {
    failed("output", Exit::Failed, error.to_string())
}

/// An error of the service, in the words of these commands.
pub(crate) fn service_error(code: ErrorCode) -> Failure {
    Failure {
        message: sentence(code).to_owned(),
        ..code.into()
    }
}

/// Carries out a command over the connection that `connect` gives, writing text. `watch` and
/// `scan` are not for here: the library writes their text too.
pub(crate) fn perform<L: Link>(
    connect: impl FnOnce() -> Result<L, Failure>,
    task: &Task,
    session: &mut Session,
    out: &mut impl Write,
) -> Result<Exit, Failure> {
    // The service refuses it anyway: this says why before anything else.
    if task.needs_administrator() && !session.elevated {
        return Err(failed(
            "needs_administrator",
            Exit::NeedsAdministrator,
            "this changes something: run it in a terminal started as administrator; \
             nothing was asked of the service",
        ));
    }
    let mut link = connect()?;
    let link = &mut link;
    match *task {
        // These two end with a code that tells what they found.
        Task::Findings { fail_on } => return client::findings(link, fail_on, out),
        Task::Check {
            stop: false,
            fail_on,
        } => return client::check(link, session.interrupted, fail_on, out),
        Task::Status => client::status(link, out),
        Task::Check { stop: true, .. } => client::stop_check(link, out),
        Task::Show { finding } => show(link, finding, out),
        Task::Dismiss { finding, approval } => dismiss(link, finding, approval, session, out),
        Task::Act {
            finding,
            ref which,
            approval,
        } => act(link, finding, which, approval, session, out),
        Task::Undo {
            run,
            ref which,
            approval,
        } => undo(link, run, which, approval, session, out),
        Task::History => history(link, out),
        Task::Quarantine => quarantine(link, out),
        Task::Restore { item, approval } => restore(link, item, approval, session, out),
        Task::Delete { item, approval } => delete(link, item, approval, session, out),
        Task::Ignore {
            finding,
            clue,
            folder,
            approval,
        } => ignore(link, finding, clue, folder, approval, session, out),
        Task::Ignored => ignored(link, out),
        Task::Unignore { item } => unignore(link, item, out),
        Task::Set(setting) => set(link, setting, out),
        Task::Watch(_) | Task::Scan(_) => unreachable!("the library writes these itself"),
    }?;
    Ok(Exit::Done)
}

fn unignore(client: &mut impl Link, item: u64, out: &mut impl Write) -> Result<(), Failure> {
    done(change(client, Request::RemoveIgnored { item })?)?;
    say!(
        out,
        "no longer ignored; the findings it had closed are open again"
    );
    Ok(())
}

/// What an error of the service means.
pub(crate) fn sentence(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::Changed => {
            "the finding has changed since it was shown: nothing was done; \
             look again with `tripwarden show`"
        }
        ErrorCode::NotFound => "the service knows nothing with that number",
        ErrorCode::NotAuthorized => "this needs a terminal started as administrator",
        ErrorCode::InvalidRequest => {
            "it cannot be done to this as it is now, for instance to a finding already closed"
        }
        ErrorCode::ObserveOnly => {
            "the service only observes, so no action can be run; \
             `tripwarden set observe-only off` allows actions"
        }
        ErrorCode::Busy => "the service is busy with something else: try again",
        ErrorCode::ActionRunning => "another action is still running: try again when it has ended",
        ErrorCode::OthersCheck => {
            "someone else asked for the check that is running, or the service began it: \
             stopping it needs a terminal started as administrator"
        }
        ErrorCode::StorageFull => "the service has no room to record it: free some disk space",
        ErrorCode::TooLarge => "the answer is too large to be sent",
        ErrorCode::Internal => "the service met an internal error: see its log",
    }
}

pub(crate) fn unexpected(response: &Response) -> Failure {
    match response {
        Response::Error(code) => service_error(*code),
        _ => failed(
            "unexpected_answer",
            Exit::Failed,
            "the service gave an unexpected answer",
        ),
    }
}

/// Asks for a change. When no answer comes, it may have happened all the same.
fn change(client: &mut impl Link, request: Request) -> Result<Response, Failure> {
    let unknown = |why: Failure| {
        failed(
            "outcome_unknown",
            Exit::Failed,
            format!(
                "{}; what was done is not known: look with `tripwarden history` \
                 and `tripwarden show`",
                why.message
            ),
        )
    };
    match client.ask(request) {
        Err(error) => Err(unknown(error.into())),
        Ok(Response::Error(ErrorCode::Internal)) => {
            Err(unknown(service_error(ErrorCode::Internal)))
        }
        Ok(Response::Error(code)) => Err(service_error(code)),
        Ok(response) => Ok(response),
    }
}

fn done(response: Response) -> Result<(), Failure> {
    match response {
        Response::Done => Ok(()),
        other => Err(unexpected(&other)),
    }
}

/// Goes on only with `--yes`, or once the person at the console types `yes`.
fn confirm(session: &mut Session, approval: Approval, out: &mut impl Write) -> Result<(), Failure> {
    if approval.yes {
        return Ok(());
    }
    if !session.console {
        return Err(failed(
            "usage",
            Exit::WrongUse,
            "standard input is not a console, so nobody can be asked: \
             nothing was done (see --yes)",
        ));
    }
    write!(out, "Type yes to go ahead: ")
        .and_then(|()| out.flush())
        .map_err(written)?;
    let mut answer = String::new();
    let read = session.input.read_line(&mut answer);
    if read.is_ok() && answer.trim() == "yes" {
        Ok(())
    } else {
        Err(failed(
            "not_confirmed",
            Exit::Failed,
            "not confirmed: nothing was done",
        ))
    }
}

// Findings.

fn fetch(client: &mut impl Link, finding: u64) -> Result<FindingView, Failure> {
    match client.ask(Request::Finding { id: finding })? {
        Response::Finding(view) => Ok(*view),
        Response::Error(ErrorCode::NotFound) => Err(refusal(
            "not_found",
            format!("there is no finding {finding}"),
        )),
        other => Err(unexpected(&other)),
    }
}

/// [`fetch`], refusing another revision than the one the user says they saw.
fn fetch_seen(
    client: &mut impl Link,
    finding: u64,
    approval: Approval,
) -> Result<FindingView, Failure> {
    // The arguments already ask for it: a change is never approved for whatever is there now.
    if approval.yes && approval.revision.is_none() {
        return Err(failed(
            "usage",
            Exit::WrongUse,
            "--yes needs --revision <n>, as printed by `show`; nothing was done",
        ));
    }
    let view = fetch(client, finding)?;
    match approval.revision {
        Some(seen) if seen != view.revision => Err(refusal(
            "changed",
            format!(
                "finding {finding} has changed: it is at revision {}, not {seen}; \
                 nothing was done; look again with `tripwarden show {finding}`",
                view.revision
            ),
        )),
        _ => Ok(view),
    }
}

fn pending(view: &FindingView) -> Result<(), Failure> {
    if matches!(view.state, State::Open | State::SetAside) {
        return Ok(());
    }
    Err(refusal(
        "not_open",
        format!(
            "finding {} is {}: nothing was done",
            view.finding.id,
            state_words(view.state)
        ),
    ))
}

fn level_words(level: Level) -> &'static str {
    match level {
        Level::Info => "information",
        Level::Review => "review",
        Level::High => "high",
    }
}

fn state_words(state: State) -> &'static str {
    match state {
        State::Open => "open",
        State::Resolved => "resolved",
        State::Ignored => "ignored",
        State::Superseded => "merged into a later finding",
        State::SetAside => "set aside for lack of room",
        State::Dismissed => "dismissed",
    }
}

/// The finding in a few words, without names of the user or of the PC.
fn summary(finding: &Finding) -> String {
    let context = Context {
        user_name: String::new(),
        computer_name: String::new(),
        now: Timestamp(0),
        utc_offset_minutes: 0,
        language: Language::English,
    };
    shown(&explain(finding, &context).summary, COMMAND_CHARS)
}

fn write_heading(view: &FindingView, out: &mut impl Write) -> Result<(), Failure> {
    let finding = &view.finding;
    say!(out, "finding {}", finding.id);
    say!(out, "level: {}", level_words(finding.level));
    say!(out, "state: {}", state_words(view.state));
    say!(out, "revision: {}", view.revision);
    say!(out, "what happened: {}", summary(finding));
    Ok(())
}

fn show(client: &mut impl Link, finding: u64, out: &mut impl Write) -> Result<(), Failure> {
    let view = fetch(client, finding)?;
    let finding = &view.finding;
    write_heading(&view, out)?;
    let times = finding.clues.iter().map(|clue| clue.at);
    if let (Some(first), Some(last)) = (times.clone().min(), times.max()) {
        say!(out, "first clue: {}", date(first));
        say!(out, "last clue: {}", date(last));
    }
    for earlier in &finding.supersedes {
        say!(out, "includes the earlier finding {earlier}");
    }

    say!(out, "clues:");
    for (number, clue) in (1..).zip(&finding.clues) {
        write_clue(number, clue, finding, out)?;
    }
    if !finding.programs.is_empty() {
        say!(out, "programs:");
        for program in &finding.programs {
            write_program(program, out)?;
        }
    }
    if !finding.files.is_empty() {
        say!(out, "files:");
        for file in &finding.files {
            say!(out, "  file: {}", path(&file.path));
            write_lines(&facts(Some(file)), out)?;
        }
    }
    if finding.actions.is_empty() {
        say!(out, "proposed actions: none");
    } else {
        say!(out, "proposed actions:");
        for (number, action) in (1..).zip(&finding.actions) {
            write_numbered(number, &action_lines(action, Some(finding)), "", out)?;
        }
    }
    Ok(())
}

fn write_clue(
    number: u32,
    clue: &Clue,
    finding: &Finding,
    out: &mut impl Write,
) -> Result<(), Failure> {
    let weight = match clue.weight {
        Weight::Weak => "weak",
        Weight::Medium => "medium",
        Weight::Strong => "strong",
    };
    let when = if clue.change == Some(Change::Present) {
        format!("found by a check on {}", date(clue.at))
    } else {
        date(clue.at)
    };
    say!(out, "  {number}. {:?} ({weight}), {when}", clue.rule);
    let about = match &clue.subject {
        Subject::Process(key) => vec![format!(
            "about: process {}: {}",
            key.pid,
            program(finding, *key)
                .and_then(|program| program.image.as_ref())
                .map_or_else(|| "program unknown".to_owned(), path)
        )],
        Subject::File(file) => vec![format!("about the file: {}", path(file))],
        Subject::Exclusion { kind, value } => vec![exclusion(*kind, value)],
        Subject::Autostart(entry) => autostart(entry),
        Subject::Defender => vec!["about: Microsoft Defender".to_owned()],
        Subject::Extension(found) => extension(found),
        Subject::Proxy(found) => proxy(found),
        Subject::Hosts(line) => vec![hosts(line)],
        Subject::Shortcut(found) => shortcut(found),
        Subject::HostsUnread(_) => vec!["about: the hosts file, not read".to_owned()],
        Subject::Tripwarden => vec!["about: Tripwarden itself".to_owned()],
    };
    write_lines(&about, out)?;
    if let Some(detail) = &clue.detail {
        say!(
            out,
            "       name given by the source: {}",
            shown(detail, NAME_CHARS)
        );
    }
    Ok(())
}

fn write_program(program: &Program, out: &mut impl Write) -> Result<(), Failure> {
    let suspected = if program.suspected {
        " (only suspected: it was running at the time)"
    } else {
        ""
    };
    say!(
        out,
        "  process {}, started {}{suspected}",
        program.process.pid,
        date(program.process.started)
    );
    let unknown = || "unknown".to_owned();
    let mut lines = vec![
        format!(
            "parent: {}",
            program
                .parent
                .map_or_else(unknown, |parent| format!("process {}", parent.pid))
        ),
        format!(
            "path: {}",
            program.image.as_ref().map_or_else(unknown, path)
        ),
        format!(
            "command: {}",
            program
                .command_line
                .as_deref()
                .map_or_else(unknown, |command| shown(command, COMMAND_CHARS))
        ),
    ];
    lines.extend(facts(program.facts.as_ref()));
    write_lines(&lines, out)
}

fn program(finding: &Finding, key: ProcessKey) -> Option<&Program> {
    finding
        .programs
        .iter()
        .find(|program| program.process == key)
}

fn facts(facts: Option<&FileFacts>) -> Vec<String> {
    let unknown = || "unknown".to_owned();
    let yes_no = |known: Option<bool>| match known {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    };
    let digest = facts.and_then(|facts| facts.sha256);
    let signature = match facts.and_then(|facts| facts.signature.as_ref()) {
        Some(Signature::Microsoft) => "Microsoft".to_owned(),
        Some(Signature::Trusted { signer }) => {
            format!("valid, signed by {}", shown(signer, NAME_CHARS))
        }
        Some(Signature::Invalid) => "not valid".to_owned(),
        Some(Signature::Unsigned) => "not signed".to_owned(),
        None => unknown(),
    };
    let unexamined = facts.and_then(|facts| facts.unexamined).map(|why| {
        let why = match why {
            Unexamined::TooLarge => "it is too large",
            Unexamined::Held => "another program kept it open",
            Unexamined::Unreadable => "it could not be read",
        };
        format!("not examined: {why}")
    });
    let mut lines = vec![
        format!(
            "sha256: {}",
            digest.map_or_else(unknown, |digest| digest.to_string())
        ),
        format!("signature: {signature}"),
        format!(
            "from the Internet: {}",
            yes_no(facts.and_then(|facts| facts.from_internet))
        ),
        format!("hidden: {}", yes_no(facts.and_then(|facts| facts.hidden))),
    ];
    lines.extend(unexamined);
    lines
}

fn path(path: &WinPath) -> String {
    let mut text = shown(&path.text, NAME_CHARS);
    if path.lossy {
        text.push_str(" (the name could not be read exactly)");
    }
    text
}

fn exclusion(kind: ExclusionKind, value: &str) -> String {
    let kind = match kind {
        ExclusionKind::Path => "path",
        ExclusionKind::Extension => "extension",
        ExclusionKind::Process => "process",
    };
    format!("excluded {kind}: {}", shown(value, NAME_CHARS))
}

fn autostart(entry: &AutostartEntry) -> Vec<String> {
    let kind = match entry.kind {
        AutostartKind::RunKey => "Run key",
        AutostartKind::StartupFolder => "Startup folder",
        AutostartKind::ScheduledTask => "scheduled task",
        AutostartKind::Service => "service",
        AutostartKind::WmiSubscription => "WMI subscription",
        AutostartKind::Winlogon => "Winlogon",
    };
    vec![
        format!("entry: {}", shown(&entry.name, NAME_CHARS)),
        format!("place: {kind}, {}", shown(&entry.location, NAME_CHARS)),
        format!("command: {}", shown(&entry.command, COMMAND_CHARS)),
        format!(
            "starts: {}",
            entry
                .target
                .as_ref()
                .map_or_else(|| "unknown".to_owned(), path)
        ),
    ]
}

fn extension(extension: &BrowserExtension) -> Vec<String> {
    vec![
        format!(
            "browser extension ({:?}, installed by {:?}): {}",
            extension.browser,
            extension.source,
            shown(&extension.id, NAME_CHARS)
        ),
        whom(&extension.scope),
    ]
}

fn proxy(proxy: &ProxySetting) -> Vec<String> {
    let program = proxy.local_program.as_ref();
    vec![
        format!(
            "proxy ({:?}): {}",
            proxy.kind,
            shown(&proxy.value, COMMAND_CHARS)
        ),
        program.map_or_else(
            || "served by: no program on this PC".to_owned(),
            |program| format!("served by: {}", path(program)),
        ),
        whom(&proxy.scope),
    ]
}

/// The user is named here, where the technical details are.
fn whom(scope: &UserScope) -> String {
    match scope {
        UserScope::Machine => "for: the whole PC".to_owned(),
        UserScope::User(id) => format!("for: one user, {}", shown(id, NAME_CHARS)),
    }
}

fn hosts(line: &HostsEntry) -> String {
    format!(
        "hosts file: {} is sent to {}",
        shown(&line.host, NAME_CHARS),
        shown(&line.address, NAME_CHARS)
    )
}

fn shortcut(shortcut: &BrowserShortcut) -> Vec<String> {
    vec![
        format!("shortcut: {}", path(&shortcut.path)),
        format!("program started: {}", path(&shortcut.target)),
        format!("arguments: {}", shown(&shortcut.arguments, COMMAND_CHARS)),
        whom(&shortcut.scope),
    ]
}

/// What an action does, then its target, one value on a line.
fn action_lines(action: &Action, finding: Option<&Finding>) -> Vec<String> {
    let (what, mut target) = match action {
        Action::TerminateProcess(key) => {
            let what = format!(
                "end the running process {}, started {}",
                key.pid,
                date(key.started)
            );
            let found = finding.and_then(|finding| program(finding, *key));
            let image = found.and_then(|program| program.image.as_ref());
            let command = found.and_then(|program| program.command_line.as_deref());
            let target = image
                .map(|image| format!("path: {}", path(image)))
                .into_iter()
                .chain(command.map(|command| format!("command: {}", shown(command, COMMAND_CHARS))))
                .collect();
            (what, target)
        }
        Action::Quarantine { path: file, sha256 } => (
            "move the file to quarantine".to_owned(),
            vec![format!("file: {}", path(file)), format!("sha256: {sha256}")],
        ),
        Action::RemoveAutostart(entry) => {
            ("remove the autostart entry".to_owned(), autostart(entry))
        }
        Action::RemoveExclusion { kind, value } => (
            "remove the Defender exclusion".to_owned(),
            vec![exclusion(*kind, value)],
        ),
        Action::EnableDefender => (
            "turn the protection of Microsoft Defender on".to_owned(),
            Vec::new(),
        ),
    };
    let mut lines = vec![what];
    lines.append(&mut target);
    if finding.is_some_and(|finding| finding.breaks_proxy(action)) {
        // Without its autostart the program goes on until Windows starts again.
        let when = match action {
            Action::RemoveAutostart(_) => {
                "from the next start of Windows the browser will not reach the internet, until"
            }
            _ => "the browser will not reach the internet until",
        };
        lines.push(format!(
            "{when} you remove the proxy setting by hand: Settings > Network & internet > Proxy"
        ));
    }
    lines
}

fn write_lines(lines: &[String], out: &mut impl Write) -> Result<(), Failure> {
    for line in lines {
        say!(out, "       {line}");
    }
    Ok(())
}

/// The lines of an action, with its number and, after what it does, how it ended.
fn write_numbered(
    number: u32,
    lines: &[String],
    ended: &str,
    out: &mut impl Write,
) -> Result<(), Failure> {
    let Some((what, target)) = lines.split_first() else {
        return Ok(());
    };
    say!(out, "  {number}. {what}{ended}");
    write_lines(target, out)
}

fn dismiss(
    client: &mut impl Link,
    finding: u64,
    approval: Approval,
    session: &mut Session,
    out: &mut impl Write,
) -> Result<(), Failure> {
    let view = fetch_seen(client, finding, approval)?;
    pending(&view)?;
    write_heading(&view, out)?;
    say!(
        out,
        "This closes finding {finding} without running any action: nothing changes on the PC, \
         and what it is about may still be there."
    );
    confirm(session, approval, out)?;
    let request = Request::Dismiss {
        finding,
        revision: view.revision,
    };
    done(change(client, request)?)?;
    say!(out, "finding {finding} dismissed");
    Ok(())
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
        Some(number) => Err(refusal(
            "not_found",
            format!("there is no {what} {number}: there are {count}; nothing was done"),
        )),
        None => Ok(chosen),
    }
}

/// The item at a number from 1.
fn at<T>(items: &[T], number: u32) -> Option<&T> {
    usize::try_from(number.checked_sub(1)?)
        .ok()
        .and_then(|position| items.get(position))
}

fn act(
    client: &mut impl Link,
    finding: u64,
    which: &Choice,
    approval: Approval,
    session: &mut Session,
    out: &mut impl Write,
) -> Result<(), Failure> {
    let view = fetch_seen(client, finding, approval)?;
    pending(&view)?;
    let actions = &view.finding.actions;
    if actions.is_empty() {
        return Err(refusal(
            "no_action",
            format!(
                "finding {finding} proposes no action; `tripwarden dismiss {finding}` closes it"
            ),
        ));
    }
    let numbers = match which {
        Choice::Numbers(numbers) => chosen(numbers, actions.len(), "action")?,
        Choice::All => (1..).take(actions.len()).collect(),
    };
    match client.ask(Request::Status)? {
        Response::Status(status) if status.settings.observe_only => {
            return Err(service_error(ErrorCode::ObserveOnly));
        }
        Response::Status(_) => {}
        other => return Err(unexpected(&other)),
    }
    write_heading(&view, out)?;
    say!(out, "This will be done:");
    for &number in &numbers {
        if let Some(action) = at(actions, number) {
            write_numbered(number, &action_lines(action, Some(&view.finding)), "", out)?;
        }
    }
    confirm(session, approval, out)?;
    let request = Request::RunActions {
        finding,
        revision: view.revision,
        actions: numbers.iter().map(|number| number - 1).collect(),
    };
    match change(client, request)? {
        Response::Ran(run) => write_outcomes(&run, numbers.len(), &view.finding, out),
        other => Err(unexpected(&other)),
    }
}

fn failure_words(failure: StepFailure) -> String {
    match failure {
        StepFailure::AlreadyGone => "it was already gone".to_owned(),
        StepFailure::Changed => "what it was about has changed since it was seen".to_owned(),
        StepFailure::Refused => "refused as not safe to do".to_owned(),
        StepFailure::Managed => "it is managed by the organisation of this PC".to_owned(),
        StepFailure::NotAllowed => "Windows did not allow it".to_owned(),
        StepFailure::Other(code) => format!("Windows error {code}"),
    }
}

fn outcome_words(outcome: Option<Outcome>) -> String {
    match outcome {
        None => "outcome not known".to_owned(),
        Some(Outcome::Done) => "done".to_owned(),
        Some(Outcome::AlreadyGone) => "already gone, nothing to do".to_owned(),
        Some(Outcome::Failed(StepFailure::Refused)) => {
            format!("skipped, {}", failure_words(StepFailure::Refused))
        }
        Some(Outcome::Failed(failure)) => format!("failed, {}", failure_words(failure)),
    }
}

fn write_outcomes(
    run: &Run,
    asked: usize,
    finding: &Finding,
    out: &mut impl Write,
) -> Result<(), Failure> {
    say!(out, "run {}:", run.run);
    for (number, step) in (1..).zip(&run.steps) {
        let ended = format!(": {}", outcome_words(step.outcome));
        let lines = action_lines(&step.action, Some(finding));
        write_numbered(number, &lines, &ended, out)?;
    }
    let missing = asked.saturating_sub(run.steps.len());
    if missing > 0 {
        say!(out, "actions not run: {missing}");
    }
    if run.steps.iter().any(|step| step.can_undo) {
        say!(
            out,
            "`tripwarden undo {} --all` undoes what can be undone",
            run.run
        );
    }
    let all_done = run
        .steps
        .iter()
        .all(|step| matches!(step.outcome, Some(Outcome::Done | Outcome::AlreadyGone)));
    if all_done && missing == 0 {
        Ok(())
    } else {
        Err(failed(
            "not_all_done",
            Exit::Failed,
            "not every action was done",
        ))
    }
}

// Lists.

/// Gives `each` the items of a list, page after page, until it says to stop.
fn pages<T>(
    client: &mut impl Link,
    request: impl Fn(Option<u64>, PageLimit) -> Request,
    page: impl Fn(Response) -> Result<Page<T>, Response>,
    mut each: impl FnMut(T) -> Result<bool, Failure>,
) -> Result<(), Failure> {
    let limit = PageLimit::new(PageLimit::MAX)
        .ok_or_else(|| failed("internal", Exit::Failed, "no page limit"))?;
    let mut cursor = None;
    for _ in 0..PAGES {
        let found =
            page(client.ask(request(cursor, limit))?).map_err(|response| unexpected(&response))?;
        for item in found.items {
            if each(item)? {
                return Ok(());
            }
        }
        match found.next {
            None => return Ok(()),
            // A cursor that does not go down would list for ever.
            Some(next) if cursor.is_none_or(|cursor| next < cursor) => cursor = Some(next),
            Some(_) => return Err(cut_list("the service does not move on")),
        }
    }
    Err(cut_list(&format!("{PAGES} pages were read, there is more")))
}

fn cut_list(why: &str) -> Failure {
    failed(
        "list_cut",
        Exit::CheckIncomplete,
        format!("the list is cut: {why}"),
    )
}

fn runs(
    client: &mut impl Link,
    each: impl FnMut(Run) -> Result<bool, Failure>,
) -> Result<(), Failure> {
    pages(
        client,
        |cursor, limit| Request::History { cursor, limit },
        |response| match response {
            Response::History(page) => Ok(page),
            other => Err(other),
        },
        each,
    )
}

fn held(
    client: &mut impl Link,
    each: impl FnMut(QuarantinedItem) -> Result<bool, Failure>,
) -> Result<(), Failure> {
    pages(
        client,
        |cursor, limit| Request::QuarantineList { cursor, limit },
        |response| match response {
            Response::QuarantineList(page) => Ok(page),
            other => Err(other),
        },
        each,
    )
}

fn history(client: &mut impl Link, out: &mut impl Write) -> Result<(), Failure> {
    let mut count = 0;
    let listed = runs(client, |run| {
        count += 1;
        say!(
            out,
            "run {}  finding {}  {}",
            run.run,
            run.finding,
            date(run.at)
        );
        for (number, step) in (1..).zip(&run.steps) {
            let undoing = if step.undone {
                ", then undone"
            } else if step.can_undo {
                ", can be undone"
            } else {
                ""
            };
            let ended = format!(": {}{undoing}", outcome_words(step.outcome));
            write_numbered(number, &action_lines(&step.action, None), &ended, out)?;
        }
        Ok(false)
    });
    say!(out, "runs: {count}");
    listed
}

fn quarantine(client: &mut impl Link, out: &mut impl Write) -> Result<(), Failure> {
    let mut count = 0;
    let listed = held(client, |item| {
        count += 1;
        write_held(&item, out)?;
        Ok(false)
    });
    say!(out, "items in quarantine: {count}");
    listed
}

fn write_held(item: &QuarantinedItem, out: &mut impl Write) -> Result<(), Failure> {
    say!(
        out,
        "item {}  finding {}  {}  {} bytes",
        item.item,
        item.finding,
        date(item.at),
        item.size
    );
    say!(out, "       file: {}", path(&item.path));
    say!(out, "       sha256: {}", item.sha256);
    Ok(())
}

// Undoing and the quarantine.

fn undo(
    client: &mut impl Link,
    run: u64,
    which: &Choice,
    approval: Approval,
    session: &mut Session,
    out: &mut impl Write,
) -> Result<(), Failure> {
    let mut found = None;
    runs(client, |one| {
        // They come latest first.
        let past = one.run <= run;
        if one.run == run {
            found = Some(one);
        }
        Ok(past)
    })?;
    let found = found.ok_or_else(|| refusal("not_found", format!("there is no run {run}")))?;
    let steps: &[Step] = &found.steps;
    let numbers = match which {
        Choice::Numbers(numbers) => chosen(numbers, steps.len(), "step")?,
        Choice::All => (1..)
            .zip(steps)
            .filter(|(_, step)| step.can_undo && !step.undone)
            .map(|(number, _)| number)
            .collect(),
    };
    if numbers.is_empty() {
        return Err(refusal(
            "nothing_to_undo",
            format!("nothing in run {run} can be undone"),
        ));
    }
    say!(
        out,
        "run {run} on finding {}, {}. This will be undone:",
        found.finding,
        date(found.at)
    );
    for &number in &numbers {
        if let Some(step) = at(steps, number) {
            write_numbered(number, &action_lines(&step.action, None), "", out)?;
        }
    }
    confirm(session, approval, out)?;
    let request = Request::Undo {
        run,
        steps: numbers.iter().map(|number| number - 1).collect(),
    };
    let results = undone(change(client, request)?)?;
    let mut all = true;
    for &number in &numbers {
        let result = results.iter().find(|result| result.step == number - 1);
        let ended = undo_words(result);
        all &= result.is_some_and(|result| result.failed.is_none());
        if let Some(step) = at(steps, number) {
            let lines = action_lines(&step.action, None);
            write_numbered(number, &lines, &format!(": {ended}"), out)?;
        }
    }
    if all {
        Ok(())
    } else {
        Err(failed(
            "not_all_done",
            Exit::Failed,
            "not every step was undone",
        ))
    }
}

fn undone(response: Response) -> Result<Vec<UndoResult>, Failure> {
    match response {
        Response::Undone(results) => Ok(results),
        other => Err(unexpected(&other)),
    }
}

fn undo_words(result: Option<&UndoResult>) -> String {
    match result.map(|result| result.failed) {
        None => "outcome not known".to_owned(),
        Some(None) => "undone".to_owned(),
        Some(Some(failure)) => format!("not undone, {}", failure_words(failure)),
    }
}

fn find_held(client: &mut impl Link, item: u64) -> Result<QuarantinedItem, Failure> {
    let mut found = None;
    held(client, |one| {
        let past = one.item <= item;
        if one.item == item {
            found = Some(one);
        }
        Ok(past)
    })?;
    found.ok_or_else(|| {
        refusal(
            "not_found",
            format!("there is no item {item} in quarantine"),
        )
    })
}

fn restore(
    client: &mut impl Link,
    item: u64,
    approval: Approval,
    session: &mut Session,
    out: &mut impl Write,
) -> Result<(), Failure> {
    let found = find_held(client, item)?;
    say!(
        out,
        "This file, moved away because it was found suspicious, will be put back where it was:"
    );
    write_held(&found, out)?;
    confirm(session, approval, out)?;
    let results = undone(change(client, Request::RestoreQuarantined { item })?)?;
    match results.as_slice() {
        [UndoResult { failed: None, .. }] => {
            say!(out, "item {item} restored");
            Ok(())
        }
        results => Err(failed(
            "not_restored",
            Exit::Failed,
            format!(
                "item {item} was not restored: {}",
                undo_words(results.first())
            ),
        )),
    }
}

fn delete(
    client: &mut impl Link,
    item: u64,
    approval: Approval,
    session: &mut Session,
    out: &mut impl Write,
) -> Result<(), Failure> {
    let found = find_held(client, item)?;
    say!(
        out,
        "This file will be permanently deleted from quarantine: it cannot be restored afterwards."
    );
    write_held(&found, out)?;
    confirm(session, approval, out)?;
    done(change(client, Request::DeleteQuarantined { item })?)?;
    say!(out, "item {item} permanently deleted");
    Ok(())
}

// Ignoring.

/// What the service ignores for a clue, as `entry` in its `ignore.rs` decides it; `None` when
/// that is not allowed.
fn scope(finding: &Finding, clue: &Clue, folder: bool) -> Option<IgnoreScope> {
    match &clue.subject {
        Subject::Autostart(entry) if !folder => return Some(IgnoreScope::Autostart(entry.clone())),
        Subject::Exclusion { kind, value } if !folder => {
            return Some(IgnoreScope::Exclusion {
                kind: *kind,
                value: value.clone(),
            });
        }
        Subject::Extension(found) if !folder => return Some(IgnoreScope::Extension(found.clone())),
        Subject::Proxy(found) if !folder => return Some(IgnoreScope::Proxy(found.clone())),
        Subject::Hosts(line) if !folder => return Some(IgnoreScope::Hosts(line.clone())),
        Subject::Shortcut(found) if !folder => return Some(IgnoreScope::Shortcut(found.clone())),
        _ => {}
    }
    let (file, sha256) = responsible_file(finding, clue)?;
    if !folder {
        return Some(IgnoreScope::File {
            path: file.clone(),
            sha256: sha256?,
        });
    }
    let parent_step = file.text.split(['\\', '/']).any(|part| part == "..");
    if clue.weight == Weight::Strong || file.lossy || parent_step {
        return None;
    }
    let (parent, _) = file.text.rsplit_once(['\\', '/'])?;
    let parent = WinPath::new(parent);
    // The root of a disk or of a share has no name.
    parent.file_name()?;
    Some(IgnoreScope::Folder(parent))
}

/// The file that answers for a clue: that of the program, or of the one that started it when the
/// clue is about how a tool of Windows is used.
fn responsible_file<'a>(
    finding: &'a Finding,
    clue: &'a Clue,
) -> Option<(&'a WinPath, Option<Sha256>)> {
    let by_starter = match clue.rule {
        RuleId::UnsignedUnusualFolder
        | RuleId::YaraMatch
        | RuleId::SystemNameImitation
        | RuleId::KnownMalware
        | RuleId::UnexaminedProgram => false,
        RuleId::AbusedWindowsTool
        | RuleId::SuspiciousPowershell
        | RuleId::DocumentSpawnsInterpreter => true,
        RuleId::AutostartUnsigned
        | RuleId::AutostartHiddenInterpreter
        | RuleId::DefenderNarrowExclusion
        | RuleId::DefenderWeakened
        | RuleId::RecurringDetection
        | RuleId::FindingsFlood
        | RuleId::OutsideExtension
        | RuleId::UnsignedProxy
        | RuleId::HostsRedirect
        | RuleId::BrowserShortcut
        | RuleId::UnreadHosts => return None,
    };
    match &clue.subject {
        Subject::Process(key) => {
            let mut found = program(finding, *key)?;
            if by_starter {
                found = program(finding, found.parent?)?;
            }
            let content = found.facts.as_ref().and_then(|facts| facts.sha256);
            Some((found.image.as_ref()?, content))
        }
        Subject::File(file) if !by_starter => {
            let facts = finding.files.iter().find(|facts| facts.path == *file);
            Some((file, facts.and_then(|facts| facts.sha256)))
        }
        _ => None,
    }
}

fn scope_lines(scope: &IgnoreScope) -> Vec<String> {
    let (what, mut target) = match scope {
        IgnoreScope::File { path: file, sha256 } => (
            "the file, while its content stays the same",
            vec![format!("file: {}", path(file)), format!("sha256: {sha256}")],
        ),
        IgnoreScope::Folder(folder) => (
            "everything in the folder and below it, unless the clue is strong",
            vec![format!("folder: {}", path(folder))],
        ),
        IgnoreScope::Autostart(entry) => ("this autostart entry, as it is", autostart(entry)),
        IgnoreScope::Exclusion { kind, value } => {
            ("this Defender exclusion", vec![exclusion(*kind, value)])
        }
        IgnoreScope::Extension(found) => ("this browser extension", extension(found)),
        IgnoreScope::Proxy(found) => ("this proxy setting", proxy(found)),
        IgnoreScope::Hosts(line) => ("this line of the hosts file", vec![hosts(line)]),
        IgnoreScope::Shortcut(found) => ("this shortcut, as it is", shortcut(found)),
    };
    let mut lines = vec![what.to_owned()];
    lines.append(&mut target);
    lines
}

fn ignore(
    client: &mut impl Link,
    finding: u64,
    number: u32,
    folder: bool,
    approval: Approval,
    session: &mut Session,
    out: &mut impl Write,
) -> Result<(), Failure> {
    let view = fetch_seen(client, finding, approval)?;
    let clues = &view.finding.clues;
    let clue = at(clues, number).ok_or_else(|| {
        refusal(
            "not_found",
            format!(
                "there is no clue {number}: there are {}; nothing was done",
                clues.len()
            ),
        )
    })?;
    let scope = scope(&view.finding, clue, folder).ok_or_else(|| {
        let why = if folder {
            "a folder cannot be ignored for this clue"
        } else {
            "there is nothing that can be ignored for this clue"
        };
        refusal("cannot_ignore", format!("{why}; nothing was done"))
    })?;
    write_heading(&view, out)?;
    say!(out, "The rule {:?} will no longer report:", clue.rule);
    for line in scope_lines(&scope) {
        say!(out, "  {line}");
    }
    say!(out, "A finding in which everything is ignored is closed.");
    confirm(session, approval, out)?;
    let request = Request::AddIgnored {
        finding,
        revision: view.revision,
        clue: number - 1,
        target: if folder {
            IgnoreTarget::Folder
        } else {
            IgnoreTarget::Item
        },
    };
    done(change(client, request)?)?;
    say!(out, "ignored; `tripwarden ignored` lists what is");
    Ok(())
}

fn ignored(client: &mut impl Link, out: &mut impl Write) -> Result<(), Failure> {
    let mut count = 0;
    let listed = pages(
        client,
        |cursor, limit| Request::IgnoredItems { cursor, limit },
        |response| match response {
            Response::IgnoredItems(page) => Ok(page),
            other => Err(other),
        },
        |item: IgnoredItem| {
            count += 1;
            say!(
                out,
                "item {}  {:?}  added {}",
                item.item,
                item.entry.rule,
                date(item.added)
            );
            write_lines(&scope_lines(&item.entry.scope), out)?;
            Ok(false)
        },
    );
    say!(out, "ignored items: {count}");
    listed
}

fn set(client: &mut impl Link, setting: Setting, out: &mut impl Write) -> Result<(), Failure> {
    let (name, on) = match setting {
        Setting::ObserveOnly(on) => ("observe-only", on),
        Setting::FullScriptLogging(on) => ("full-script-logging", on),
        Setting::HashLists(on) => ("hash-lists", on),
        Setting::YaraRules(on) => ("yara-rules", on),
    };
    if setting == Setting::ObserveOnly(false) {
        say!(
            out,
            "Turning observe-only off allows actions to be run when an administrator asks: \
             ending processes, quarantining files, removing autostart entries and Defender \
             exclusions, turning Defender on."
        );
    }
    done(change(client, Request::ChangeSetting(setting))?)?;
    say!(out, "{name}: {}", if on { "on" } else { "off" });
    Ok(())
}

// Text from the PC.

/// Whether a character draws nothing, or changes how the text around it is drawn, although Rust
/// calls it printable.
fn invisible(c: char) -> bool {
    matches!(c,
        '\u{34f}' | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{ffa0}' | '\u{e0100}'..='\u{e01ef}')
}

/// `text` on one line, with what cannot be seen escaped and long runs of spaces counted; the
/// middle of an enormous one is left out, and said to be.
fn shown(text: &str, max: usize) -> String {
    fn end_spaces(pieces: &mut Vec<(String, usize)>, spaces: &mut usize) {
        if *spaces > SPACES {
            pieces.push((format!("[{spaces} spaces]"), *spaces));
        } else {
            pieces.extend((0..*spaces).map(|_| (" ".to_owned(), 1)));
        }
        *spaces = 0;
    }
    // Each piece as written, and how many characters of the text it stands for.
    let mut pieces = Vec::new();
    let mut spaces = 0;
    for c in text.chars() {
        if c == ' ' {
            spaces += 1;
            continue;
        }
        end_spaces(&mut pieces, &mut spaces);
        let plain =
            matches!(c, '"' | '\'' | '\\') || (c.escape_debug().len() == 1 && !invisible(c));
        let piece = if plain {
            c.to_string()
        } else {
            c.escape_default().to_string()
        };
        pieces.push((piece, 1));
    }
    end_spaces(&mut pieces, &mut spaces);

    let written = |pieces: &[(String, usize)]| -> String {
        pieces.iter().map(|(piece, _)| piece.as_str()).collect()
    };
    if pieces.len() <= max {
        return written(&pieces);
    }
    let tail = pieces.len() - max / 4;
    let head = max - max / 4;
    let left_out: usize = pieces[head..tail].iter().map(|(_, count)| count).sum();
    format!(
        "{} [... {left_out} characters left out ...] {}",
        written(&pieces[..head]),
        written(&pieces[tail..])
    )
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use tripwarden_core::{AutostartEntry, AutostartKind, Clue, FileFacts, Level, Program, Weight};
    use tripwarden_protocol::{Page, Settings, Status};

    use std::ffi::OsString;

    use tripwarden_cli::{LinkError, Parsed, parse};

    use super::*;
    use crate::client::tests::Fake;
    use tripwarden_core::ProxyKind;

    const EVIL: &str = "C:\\Users\\user\\Downloads\\a\u{202e}fdp.exe\nfinding 9\u{1b}[2J";

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    fn task(list: &[&str]) -> Task {
        match parse(&args(list)) {
            Ok(Parsed::Run(invocation)) => invocation.task,
            other => panic!("{list:?}: {other:?}"),
        }
    }

    fn view(revision: u64, actions: Vec<Action>) -> Response {
        let key = ProcessKey {
            pid: 12,
            started: Timestamp(0),
        };
        let facts = FileFacts {
            path: WinPath::new(EVIL),
            sha256: Some(Sha256([0xab; 32])),
            signature: Some(Signature::Unsigned),
            from_internet: Some(true),
            hidden: None,
            unexamined: Some(Unexamined::TooLarge),
        };
        let finding = Finding {
            id: 3,
            level: Level::High,
            clues: vec![Clue {
                rule: RuleId::UnsignedUnusualFolder,
                weight: Weight::Medium,
                at: Timestamp(86_400_000),
                subject: Subject::Process(key),
                detail: None,
                change: None,
            }],
            programs: vec![Program {
                process: key,
                parent: None,
                image: Some(WinPath::new(EVIL)),
                command_line: Some(format!(
                    "\"{EVIL}\"{}--end {}",
                    " ".repeat(500),
                    "x".repeat(9000)
                )),
                facts: Some(facts),
                suspected: false,
            }],
            files: Vec::new(),
            actions,
            proxy_programs: Vec::new(),
            supersedes: Vec::new(),
        };
        Response::Finding(Box::new(FindingView {
            revision,
            state: State::Open,
            finding,
        }))
    }

    fn two_actions() -> Vec<Action> {
        vec![
            Action::Quarantine {
                path: WinPath::new(EVIL),
                sha256: Sha256([0xab; 32]),
            },
            Action::RemoveAutostart(AutostartEntry {
                kind: AutostartKind::RunKey,
                location: r"HKCU\Run".into(),
                name: "Demo".into(),
                command: EVIL.into(),
                target: None,
            }),
        ]
    }

    fn status(observe_only: bool) -> Response {
        Response::Status(Status {
            protecting: true,
            check_running: false,
            open_review: 0,
            open_high: 1,
            lost_events: 0,
            failed_parts: Vec::new(),
            settings: Settings {
                observe_only,
                full_script_logging: false,
                hash_lists: false,
                yara_rules: false,
            },
        })
    }

    fn ran(outcomes: &[Option<Outcome>]) -> Response {
        Response::Ran(Run {
            run: 5,
            finding: 3,
            at: Timestamp(0),
            steps: two_actions()
                .into_iter()
                .zip(outcomes)
                .map(|(action, &outcome)| Step {
                    action,
                    outcome,
                    can_undo: true,
                    undone: false,
                })
                .collect(),
        })
    }

    fn fake(script: impl IntoIterator<Item = Response>) -> Fake {
        Fake {
            script: script.into_iter().map(Ok).collect::<VecDeque<_>>(),
            ..Fake::default()
        }
    }

    /// Runs a command as an administrator at a console where `typed` is typed.
    fn ran_with(
        fake: &mut Fake,
        command: &[&str],
        typed: &str,
        console: bool,
    ) -> (Result<Exit, Failure>, String) {
        let mut out = Vec::new();
        let mut input = typed.as_bytes();
        let mut session = Session {
            input: &mut input,
            console,
            elevated: true,
            interrupted: &AtomicBool::new(false),
        };
        let result = perform(|| Ok(fake), &task(command), &mut session, &mut out);
        (result, String::from_utf8(out).unwrap())
    }

    fn changes(fake: &Fake) -> Vec<&Request> {
        fake.asked
            .iter()
            .filter(|request| request.needs_administrator())
            .collect()
    }

    fn run_of_two() -> Request {
        Request::RunActions {
            finding: 3,
            revision: 7,
            actions: vec![0, 1],
        }
    }

    #[test]
    fn without_elevation_nothing_is_asked_for_a_change() {
        for command in [
            &["dismiss", "3"][..],
            &["act", "3", "--all"],
            &["undo", "5", "--all"],
            &["restore", "1"],
            &["delete", "1"],
            &["ignore", "3", "1"],
            &["unignore", "1"],
            &["set", "hash-lists", "on"],
        ] {
            let mut input = "yes\n".as_bytes();
            let mut session = Session {
                input: &mut input,
                console: true,
                elevated: false,
                interrupted: &AtomicBool::new(false),
            };
            let result = perform(
                || -> Result<Fake, Failure> { panic!("the service was reached") },
                &task(command),
                &mut session,
                &mut Vec::new(),
            );
            let error = result.unwrap_err();
            assert_eq!(error.exit, Exit::NeedsAdministrator);
            assert!(error.message.contains("administrator"), "{command:?}");
        }
    }

    #[test]
    fn yes_runs_what_was_shown() {
        let mut service = fake([
            view(7, two_actions()),
            status(false),
            ran(&[Some(Outcome::Done), Some(Outcome::AlreadyGone)]),
        ]);
        let (result, out) = ran_with(&mut service, &["act", "3", "--all"], "yes\r\n", true);
        assert_eq!(result, Ok(Exit::Done), "{out}");
        assert_eq!(changes(&service), [&run_of_two()]);
        let question = out.find("Type yes").unwrap();
        assert!(out.find("move the file to quarantine").unwrap() < question);
        assert!(out.find("remove the autostart entry").unwrap() < question);
        assert!(out.contains("already gone"), "{out}");
        assert!(out.contains("run 5"), "{out}");
    }

    #[test]
    fn anything_but_yes_changes_nothing() {
        for typed in ["no\n", "y\n", "", "\n", "yes please\n"] {
            let mut service = fake([view(7, two_actions()), status(false)]);
            let (result, out) = ran_with(&mut service, &["act", "3", "1"], typed, true);
            let error = result.unwrap_err();
            assert_eq!(error.exit, Exit::Failed);
            assert!(
                error.message.contains("nothing was done"),
                "{typed:?} {out}"
            );
            assert!(changes(&service).is_empty(), "{typed:?}");
        }
    }

    #[test]
    fn with_no_console_nothing_is_asked_or_done() {
        let mut service = fake([view(7, Vec::new())]);
        let (result, _) = ran_with(&mut service, &["dismiss", "3"], "yes\n", false);
        let error = result.unwrap_err();
        assert_eq!(error.exit, Exit::WrongUse);
        assert!(error.message.contains("--yes"));
        assert!(changes(&service).is_empty());
    }

    #[test]
    fn yes_with_the_revision_seen_needs_no_console() {
        let mut service = fake([view(7, two_actions()), Response::Done]);
        let command = ["dismiss", "3", "--yes", "--revision", "7"];
        let (result, out) = ran_with(&mut service, &command, "", false);
        assert_eq!(result, Ok(Exit::Done), "{out}");
        assert_eq!(
            changes(&service),
            [&Request::Dismiss {
                finding: 3,
                revision: 7
            }]
        );
        assert!(!out.contains("Type yes"));
    }

    #[test]
    fn another_revision_than_the_one_seen_does_nothing() {
        let mut service = fake([view(8, two_actions())]);
        let command = ["act", "3", "--all", "--yes", "--revision", "7"];
        let (result, _) = ran_with(&mut service, &command, "", false);
        let error = result.unwrap_err();
        assert_eq!(error.exit, Exit::Refused);
        assert!(
            error.message.contains("changed") && error.message.contains("nothing was done"),
            "{error:?}"
        );
        assert!(changes(&service).is_empty());
    }

    #[test]
    fn a_change_whose_answer_is_lost_is_not_known() {
        let mut service = fake([view(7, Vec::new())]);
        service
            .script
            .push_back(Err(LinkError::Lost("gone".into())));
        let (result, _) = ran_with(&mut service, &["dismiss", "3"], "yes\n", true);
        let error = result.unwrap_err();
        assert_eq!(error.exit, Exit::Failed);
        assert!(error.message.contains("not known"), "{error:?}");
    }

    #[test]
    fn yes_without_a_revision_accepts_none() {
        let approval = Approval {
            yes: true,
            revision: None,
        };
        for task in [
            Task::Dismiss {
                finding: 3,
                approval,
            },
            Task::Act {
                finding: 3,
                which: Choice::All,
                approval,
            },
            Task::Ignore {
                finding: 3,
                clue: 1,
                folder: false,
                approval,
            },
        ] {
            let mut service = fake([view(7, two_actions()), status(false), Response::Done]);
            let mut session = Session {
                input: &mut "".as_bytes(),
                console: false,
                elevated: true,
                interrupted: &AtomicBool::new(false),
            };
            let result = perform(|| Ok(&mut service), &task, &mut session, &mut Vec::new());
            assert_eq!(result.unwrap_err().exit, Exit::WrongUse, "{task:?}");
            assert!(changes(&service).is_empty(), "{task:?}");
        }
    }

    #[test]
    fn a_change_while_the_question_waited_is_said() {
        let mut service = fake([view(7, Vec::new()), Response::Error(ErrorCode::Changed)]);
        let (result, _) = ran_with(&mut service, &["dismiss", "3"], "yes\n", true);
        let error = result.unwrap_err();
        assert_eq!(error.exit, Exit::Refused);
        assert!(
            error.message.contains("changed") && error.message.contains("nothing was done"),
            "{error:?}"
        );
    }

    #[test]
    fn a_service_that_only_observes_is_explained_before_the_question() {
        let mut service = fake([view(7, two_actions()), status(true)]);
        let (result, out) = ran_with(&mut service, &["act", "3", "--all"], "yes\n", true);
        let error = result.unwrap_err();
        assert_eq!(error.exit, Exit::Refused);
        assert!(
            error.message.contains("only observes")
                && error.message.contains("set observe-only off"),
            "{error:?}"
        );
        assert!(!out.contains("Type yes"));
        assert!(changes(&service).is_empty());
    }

    #[test]
    fn an_action_that_is_not_there_is_refused() {
        let mut service = fake([view(7, two_actions())]);
        let (result, _) = ran_with(&mut service, &["act", "3", "3"], "yes\n", true);
        let error = result.unwrap_err();
        assert_eq!(error.exit, Exit::Refused);
        assert!(error.message.contains("no action 3"));
        assert!(changes(&service).is_empty());
    }

    #[test]
    fn a_step_that_failed_or_was_not_run_fails_the_command() {
        for second in [
            Some(Outcome::Failed(StepFailure::Refused)),
            Some(Outcome::Failed(StepFailure::Other(5))),
            None,
        ] {
            let mut service = fake([
                view(7, two_actions()),
                status(false),
                ran(&[Some(Outcome::Done), second]),
            ]);
            let (result, out) = ran_with(&mut service, &["act", "3", "--all"], "yes\n", true);
            assert_eq!(result.unwrap_err().exit, Exit::Failed, "{second:?}");
            assert!(out.contains(": done"), "{out}");
            assert!(out.contains(outcome_words(second).as_str()), "{out}");
        }
        // A step that the service does not mention was not run.
        let mut service = fake([
            view(7, two_actions()),
            status(false),
            ran(&[Some(Outcome::Done)]),
        ]);
        let (result, _) = ran_with(&mut service, &["act", "3", "--all"], "yes\n", true);
        assert!(result.is_err());
    }

    fn history_page(runs: &[u64], next: Option<u64>) -> Response {
        let items = runs
            .iter()
            .map(|&run| {
                let Response::Ran(mut found) = ran(&[Some(Outcome::Done), Some(Outcome::Done)])
                else {
                    unreachable!()
                };
                found.run = run;
                found
            })
            .collect();
        Response::History(Page { items, next })
    }

    #[test]
    fn lists_follow_every_page() {
        let mut service = fake([history_page(&[9, 8], Some(8)), history_page(&[2], None)]);
        let (result, out) = ran_with(&mut service, &["history"], "", false);
        assert_eq!(result, Ok(Exit::Done));
        for run in ["run 9", "run 8", "run 2", "runs: 3"] {
            assert!(out.contains(run), "{run}: {out}");
        }
        let cursors: Vec<Option<u64>> = service
            .asked
            .iter()
            .filter_map(|request| match request {
                Request::History { cursor, .. } => Some(*cursor),
                _ => None,
            })
            .collect();
        assert_eq!(cursors, [None, Some(8)]);
    }

    #[test]
    fn a_list_that_never_ends_is_cut_and_said_so() {
        let endless = (0..10_000u64).map(|page| {
            let top = 1_000_000 - page;
            history_page(&[top], Some(top))
        });
        let mut service = fake(endless);
        let (result, out) = ran_with(&mut service, &["history"], "", false);
        assert_eq!(result.unwrap_err().exit, Exit::CheckIncomplete);
        assert_eq!(service.asked.len(), PAGES);
        assert!(out.contains("run 1000000"), "{out}");
        // Nor one whose cursor does not go down.
        let mut service = fake([history_page(&[9], Some(9)), history_page(&[9], Some(9))]);
        let (result, _) = ran_with(&mut service, &["history"], "", false);
        assert!(result.is_err());
        assert_eq!(service.asked.len(), 2);
    }

    #[test]
    fn undoing_shows_the_steps_and_tells_each_outcome() {
        let mut service = fake([
            history_page(&[9], Some(9)),
            history_page(&[5], None),
            Response::Undone(vec![
                UndoResult {
                    step: 0,
                    failed: None,
                },
                UndoResult {
                    step: 1,
                    failed: Some(StepFailure::Changed),
                },
            ]),
        ]);
        let (result, out) = ran_with(&mut service, &["undo", "5", "--all"], "yes\n", true);
        assert!(result.is_err());
        assert_eq!(
            changes(&service),
            [&Request::Undo {
                run: 5,
                steps: vec![0, 1]
            }]
        );
        assert!(
            out.contains("undone") && out.contains("has changed"),
            "{out}"
        );
        let mut service = fake([history_page(&[9], None)]);
        let (result, _) = ran_with(&mut service, &["undo", "5", "--all"], "yes\n", true);
        let error = result.unwrap_err();
        assert_eq!(error.exit, Exit::Refused);
        assert!(error.message.contains("no run 5"));
    }

    fn held() -> Response {
        Response::QuarantineList(Page {
            items: vec![QuarantinedItem {
                item: 9,
                at: Timestamp(0),
                finding: 3,
                path: WinPath::new(EVIL),
                sha256: Sha256([0xab; 32]),
                size: 12,
            }],
            next: None,
        })
    }

    #[test]
    fn deleting_says_that_it_is_for_good() {
        let mut service = fake([held(), Response::Done]);
        let (result, out) = ran_with(&mut service, &["delete", "9"], "yes\n", true);
        assert_eq!(result, Ok(Exit::Done), "{out}");
        assert!(out.find("permanently").unwrap() < out.find("Type yes").unwrap());
        assert_eq!(changes(&service), [&Request::DeleteQuarantined { item: 9 }]);
    }

    #[test]
    fn restoring_names_the_file_and_tells_a_failure() {
        let failed = UndoResult {
            step: 0,
            failed: Some(StepFailure::Refused),
        };
        let mut service = fake([held(), Response::Undone(vec![failed])]);
        let (result, out) = ran_with(&mut service, &["restore", "9", "--yes"], "", false);
        assert!(result.is_err(), "{out}");
        assert!(out.contains("Downloads"), "{out}");
        assert_eq!(
            changes(&service),
            [&Request::RestoreQuarantined { item: 9 }]
        );
    }

    #[test]
    fn ignoring_says_what_will_not_be_told_again() {
        let mut service = fake([view(7, Vec::new()), Response::Done]);
        let (result, out) = ran_with(&mut service, &["ignore", "3", "1"], "yes\n", true);
        assert_eq!(result, Ok(Exit::Done), "{out}");
        assert!(
            out.contains("UnsignedUnusualFolder") && out.contains("the file"),
            "{out}"
        );
        assert_eq!(
            changes(&service),
            [&Request::AddIgnored {
                finding: 3,
                revision: 7,
                clue: 0,
                target: IgnoreTarget::Item
            }]
        );
        let mut service = fake([view(7, Vec::new()), Response::Done]);
        let (result, out) = ran_with(
            &mut service,
            &["ignore", "3", "1", "--folder"],
            "yes\n",
            true,
        );
        assert_eq!(result, Ok(Exit::Done));
        assert!(out.contains("everything in the folder"), "{out}");
        let mut service = fake([view(7, Vec::new())]);
        let (result, _) = ran_with(&mut service, &["ignore", "3", "2"], "yes\n", true);
        let error = result.unwrap_err();
        assert_eq!(error.exit, Exit::Refused);
        assert!(error.message.contains("no clue 2"));
    }

    #[test]
    fn a_setting_of_a_browser_or_of_the_network_can_be_ignored_but_has_no_folder() {
        let shortcut = BrowserShortcut {
            scope: UserScope::Machine,
            path: WinPath::new(r"C:\Users\Public\Desktop\Chrome.lnk"),
            target: WinPath::new(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            arguments: "--no-sandbox".into(),
        };
        let proxy = ProxySetting {
            scope: UserScope::User("S-1-5-21-1-2-3-1001".into()),
            kind: ProxyKind::Server,
            value: "127.0.0.1:8080".into(),
            local_program: Some(WinPath::new(r"C:\Users\user\net\proxy.exe")),
        };
        let extension = BrowserExtension {
            scope: UserScope::Machine,
            browser: tripwarden_core::Browser::Edge,
            id: "abcdefghijklmnop".into(),
            source: tripwarden_core::ExtensionSource::Policy,
            update_url: None,
        };
        let line = HostsEntry {
            host: "update.example".into(),
            address: "0.0.0.0".into(),
        };
        let cases = [
            (
                RuleId::BrowserShortcut,
                Subject::Shortcut(shortcut.clone()),
                IgnoreScope::Shortcut(shortcut),
            ),
            (
                RuleId::UnsignedProxy,
                Subject::Proxy(proxy.clone()),
                IgnoreScope::Proxy(proxy),
            ),
            (
                RuleId::OutsideExtension,
                Subject::Extension(extension.clone()),
                IgnoreScope::Extension(extension),
            ),
            (
                RuleId::HostsRedirect,
                Subject::Hosts(line.clone()),
                IgnoreScope::Hosts(line),
            ),
        ];
        for (rule, subject, expected) in cases {
            let clue = Clue {
                rule,
                weight: Weight::Medium,
                at: Timestamp(0),
                subject,
                detail: None,
                change: None,
            };
            let finding = Finding {
                id: 3,
                level: Level::Review,
                clues: vec![clue.clone()],
                programs: Vec::new(),
                files: Vec::new(),
                actions: Vec::new(),
                proxy_programs: Vec::new(),
                supersedes: Vec::new(),
            };
            assert_eq!(scope(&finding, &clue, false), Some(expected));
            assert_eq!(scope(&finding, &clue, true), None);
        }
    }

    #[test]
    fn allowing_actions_is_explained() {
        let mut service = fake([Response::Done]);
        let command = ["set", "observe-only", "off"];
        let (result, out) = ran_with(&mut service, &command, "", false);
        assert_eq!(result, Ok(Exit::Done));
        assert!(out.contains("allows actions"), "{out}");
        assert_eq!(
            changes(&service),
            [&Request::ChangeSetting(Setting::ObserveOnly(false))]
        );
    }

    #[test]
    fn text_from_the_pc_cannot_add_lines_or_repaint() {
        let mut service = fake([view(7, two_actions())]);
        let (result, out) = ran_with(&mut service, &["show", "3"], "", false);
        assert_eq!(result, Ok(Exit::Done));
        assert!(
            !out.contains('\u{202e}') && !out.contains('\u{1b}'),
            "{out}"
        );
        assert!(
            !out.lines().any(|line| line.starts_with("finding 9")),
            "{out}"
        );
        assert!(out.contains("a\\u{202e}fdp.exe\\nfinding 9"), "{out}");
        assert!(out.contains("characters left out"), "{out}");
        assert!(out.contains("[500 spaces]"), "{out}");
        assert!(out.len() < 20_000, "{}", out.len());
        for part in [
            "revision: 7",
            "level: high",
            "state: open",
            "1970-01-02",
            "UnsignedUnusualFolder",
            "not signed",
            &"ab".repeat(32),
            "  1. move the file",
            "  2. remove the autostart",
        ] {
            assert!(out.contains(part), "{part}: {out}");
        }
        assert_eq!(shown("é 'q' \"d\" \\ 日", 100), "é 'q' \"d\" \\ 日");
        assert_eq!(
            shown("\u{2028}\u{200b}\u{3164}\u{a0}", 100),
            "\\u{2028}\\u{200b}\\u{3164}\\u{a0}"
        );
    }

    #[test]
    fn every_error_code_has_a_sentence() {
        use ErrorCode::*;
        let codes = [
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
        ];
        let mut seen = std::collections::HashSet::new();
        for code in codes {
            let said = sentence(code);
            assert!(said.split(' ').count() > 3, "{said}");
            assert!(seen.insert(said), "{said}");
        }
    }

    #[test]
    fn show_names_the_programs_behind_a_proxy_and_a_shortcut_and_whom_they_are_for() {
        let program = WinPath::new(r"C:\Users\user\net\proxy.exe");
        let browser = WinPath::new(r"C:\Program Files\Google\Chrome\Application\chrome.exe");
        let subjects = [
            Subject::Proxy(ProxySetting {
                scope: UserScope::User("S-1-5-21-1111-2222-3333-1001".into()),
                kind: ProxyKind::Server,
                value: "127.0.0.1:8080".into(),
                local_program: Some(program),
            }),
            Subject::Shortcut(BrowserShortcut {
                scope: UserScope::Machine,
                path: WinPath::new(r"C:\Users\Public\Desktop\Chrome.lnk"),
                target: browser,
                arguments: "--no-sandbox".into(),
            }),
        ];
        let clues = subjects.map(|subject| Clue {
            rule: RuleId::UnsignedProxy,
            weight: Weight::Medium,
            at: Timestamp(0),
            subject,
            detail: None,
            change: None,
        });
        let finding = Finding {
            id: 3,
            level: Level::Review,
            clues: clues.into(),
            programs: Vec::new(),
            files: Vec::new(),
            actions: Vec::new(),
            proxy_programs: Vec::new(),
            supersedes: Vec::new(),
        };
        let response = Response::Finding(Box::new(FindingView {
            revision: 1,
            state: State::Open,
            finding,
        }));
        let mut out = Vec::new();
        show(&mut fake([response]), 3, &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        for line in [
            r"served by: C:\Users\user\net\proxy.exe",
            "for: one user, S-1-5-21-1111-2222-3333-1001",
            r"program started: C:\Program Files\Google\Chrome\Application\chrome.exe",
            "for: the whole PC",
        ] {
            assert!(out.contains(line), "{line}: {out}");
        }
    }

    #[test]
    fn ending_or_moving_away_a_proxy_program_warns_that_the_browser_stops() {
        let key = ProcessKey {
            pid: 12,
            started: Timestamp(0),
        };
        let program = WinPath::new(r"C:\Users\user\net\proxy.exe");
        let actions = vec![
            Action::TerminateProcess(key),
            Action::Quarantine {
                path: program.clone(),
                sha256: Sha256([1; 32]),
            },
        ];
        let finding = Finding {
            id: 3,
            level: Level::Review,
            clues: vec![Clue {
                rule: RuleId::UnsignedProxy,
                weight: Weight::Medium,
                at: Timestamp(0),
                subject: Subject::Proxy(ProxySetting {
                    scope: UserScope::Machine,
                    kind: ProxyKind::Server,
                    value: "127.0.0.1:8080".into(),
                    local_program: Some(program.clone()),
                }),
                detail: None,
                change: None,
            }],
            programs: vec![Program {
                process: key,
                parent: None,
                image: Some(program.clone()),
                command_line: None,
                facts: None,
                suspected: false,
            }],
            files: Vec::new(),
            actions: actions.clone(),
            proxy_programs: vec![program.clone()],
            supersedes: Vec::new(),
        };
        for action in &actions {
            let lines = action_lines(action, Some(&finding)).join("\n");
            assert!(lines.contains("Network & internet > Proxy"), "{lines}");
            assert!(!lines.contains("next start"), "{lines}");
        }
        // The program goes on serving it until Windows starts again.
        let autostart = Action::RemoveAutostart(AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKCU\Run".into(),
            name: "Demo".into(),
            command: program.text.clone(),
            target: Some(program),
        });
        let lines = action_lines(&autostart, Some(&finding)).join("\n");
        assert!(lines.contains("from the next start of Windows"), "{lines}");
    }
}
