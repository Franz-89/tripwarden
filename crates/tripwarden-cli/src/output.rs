//! What scripts read, written by hand apart from the messages of the pipe: every structure of
//! the protocol and of the core is taken apart field by field, and every choice word by word, so
//! that nothing new reaches a script until it is decided here.

use serde::Serialize;
use tripwarden_core as core;
use tripwarden_protocol as protocol;

#[derive(Serialize)]
pub(crate) struct Time {
    /// `null` for a time that has no date.
    utc: Option<String>,
    ms: i64,
}

pub(crate) fn time(at: core::Timestamp) -> Time {
    Time {
        utc: at.rfc3339(),
        ms: at.0,
    }
}

#[derive(Serialize)]
pub(crate) struct Path {
    pub text: String,
    /// The name holds characters that could not be represented.
    lossy: bool,
}

fn path(path: core::WinPath) -> Path {
    let core::WinPath { text, lossy } = path;
    Path { text, lossy }
}

pub(crate) fn level(level: core::Level) -> &'static str {
    match level {
        core::Level::Info => "info",
        core::Level::Review => "review",
        core::Level::High => "high",
    }
}

pub(crate) fn state(state: protocol::State) -> &'static str {
    use protocol::State;
    match state {
        State::Open => "open",
        State::Resolved => "resolved",
        State::Ignored => "ignored",
        State::Superseded => "superseded",
        State::SetAside => "set_aside",
        State::Dismissed => "dismissed",
    }
}

pub(crate) fn rule(rule: core::RuleId) -> &'static str {
    use core::RuleId;
    match rule {
        RuleId::DefenderWeakened => "defender-weakened",
        RuleId::DefenderNarrowExclusion => "defender-narrow-exclusion",
        RuleId::KnownMalware => "known-malware",
        RuleId::SystemNameImitation => "system-name-imitation",
        RuleId::DocumentSpawnsInterpreter => "document-spawns-interpreter",
        RuleId::AutostartHiddenInterpreter => "autostart-hidden-interpreter",
        RuleId::AbusedWindowsTool => "abused-windows-tool",
        RuleId::AutostartUnsigned => "autostart-unsigned",
        RuleId::SuspiciousPowershell => "suspicious-powershell",
        RuleId::YaraMatch => "yara-match",
        RuleId::UnsignedUnusualFolder => "unsigned-unusual-folder",
        RuleId::RecurringDetection => "recurring-detection",
        RuleId::FindingsFlood => "findings-flood",
        RuleId::UnexaminedProgram => "unexamined-program",
        RuleId::OutsideExtension => "outside-extension",
        RuleId::UnsignedProxy => "unsigned-proxy",
        RuleId::HostsRedirect => "hosts-redirect",
        RuleId::BrowserShortcut => "browser-shortcut",
        RuleId::UnreadHosts => "unread-hosts",
        RuleId::UnreadFolder => "unread-folder",
    }
}

#[derive(Serialize)]
pub(crate) struct Summary {
    id: u64,
    revision: u64,
    state: &'static str,
    level: &'static str,
    first_at: Time,
    last_at: Time,
    rules: Vec<&'static str>,
}

pub(crate) fn summary(finding: protocol::FindingSummary) -> Summary {
    let protocol::FindingSummary {
        id,
        revision,
        state: stands,
        level: how_bad,
        first_at,
        last_at,
        rules,
    } = finding;
    Summary {
        id,
        revision,
        state: state(stands),
        level: level(how_bad),
        first_at: time(first_at),
        last_at: time(last_at),
        rules: rules.into_iter().map(rule).collect(),
    }
}

fn part(part: protocol::Part) -> &'static str {
    use protocol::Part;
    match part {
        Part::Collector => "collector",
        Part::Analyzer => "analyzer",
        Part::HashLists => "hash_lists",
        Part::YaraRules => "yara_rules",
        Part::Store => "store",
    }
}

#[derive(Serialize)]
struct Settings {
    observe_only: bool,
    full_script_logging: bool,
    hash_lists: bool,
    yara_rules: bool,
}

#[derive(Serialize)]
pub(crate) struct Status {
    protecting: bool,
    check_running: bool,
    open_review: u32,
    open_high: u32,
    /// Findings closed for lack of room; `None` in the news of `watch`, which does not say.
    #[serde(skip_serializing_if = "Option::is_none")]
    set_aside: Option<u64>,
    lost_events: u64,
    failed_parts: Vec<&'static str>,
    settings: Settings,
}

pub(crate) fn status(status: protocol::Status, set_aside: Option<u64>) -> Status {
    let protocol::Status {
        protecting,
        check_running,
        open_review,
        open_high,
        lost_events,
        failed_parts,
        settings,
    } = status;
    let protocol::Settings {
        observe_only,
        full_script_logging,
        hash_lists,
        yara_rules,
    } = settings;
    Status {
        protecting,
        check_running,
        open_review,
        open_high,
        set_aside,
        lost_events,
        failed_parts: failed_parts.into_iter().map(part).collect(),
        settings: Settings {
            observe_only,
            full_script_logging,
            hash_lists,
            yara_rules,
        },
    }
}

fn starter(by: protocol::Starter) -> &'static str {
    use protocol::Starter;
    match by {
        Starter::User => "user",
        Starter::Administrator => "administrator",
        Starter::Service => "service",
    }
}

#[derive(Serialize)]
pub(crate) struct Check {
    number: u64,
    by: &'static str,
    outcome: &'static str,
    items_read: u32,
    items_not_read: u32,
    analyses_waiting: u32,
}

pub(crate) fn check(check: protocol::CheckResult) -> Check {
    use protocol::{CheckOutcome, StoppedBy};
    let protocol::CheckResult {
        number,
        by,
        outcome,
        items_read,
        items_not_read,
        analyses_waiting,
    } = check;
    let outcome = match outcome {
        CheckOutcome::Complete => "complete",
        CheckOutcome::Stopped(StoppedBy::Author) => "stopped_by_author",
        CheckOutcome::Stopped(StoppedBy::Administrator) => "stopped_by_administrator",
        CheckOutcome::Incomplete => "incomplete",
        CheckOutcome::ServiceStopping => "service_stopping",
    };
    Check {
        number,
        by: starter(by),
        outcome,
        items_read,
        items_not_read,
        analyses_waiting,
    }
}

#[derive(Serialize)]
struct Process {
    pid: u32,
    started: Time,
}

fn process(key: core::ProcessKey) -> Process {
    let core::ProcessKey { pid, started } = key;
    Process {
        pid,
        started: time(started),
    }
}

#[derive(Serialize)]
struct Autostart {
    kind: &'static str,
    location: String,
    name: String,
    command: String,
    target: Option<Path>,
}

fn autostart(entry: core::AutostartEntry) -> Autostart {
    use core::AutostartKind;
    let core::AutostartEntry {
        kind,
        location,
        name,
        command,
        target,
    } = entry;
    Autostart {
        kind: match kind {
            AutostartKind::RunKey => "run_key",
            AutostartKind::StartupFolder => "startup_folder",
            AutostartKind::ScheduledTask => "scheduled_task",
            AutostartKind::Service => "service",
            AutostartKind::WmiSubscription => "wmi_subscription",
            AutostartKind::Winlogon => "winlogon",
        },
        location,
        name,
        command,
        target: target.map(path),
    }
}

fn exclusion_kind(kind: core::ExclusionKind) -> &'static str {
    use core::ExclusionKind;
    match kind {
        ExclusionKind::Path => "path",
        ExclusionKind::Extension => "extension",
        ExclusionKind::Process => "process",
    }
}

/// Whom a setting is for. The identifier of the user is personal data: only the technical part
/// of a finding carries it.
#[derive(Serialize)]
struct Whom {
    whom: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
}

fn whom(scope: core::UserScope, technical: bool) -> Whom {
    match scope {
        core::UserScope::Machine => Whom {
            whom: "machine",
            id: None,
        },
        core::UserScope::User(id) => Whom {
            whom: "one_user",
            id: technical.then_some(id),
        },
    }
}

#[derive(Serialize)]
struct Extension {
    browser: &'static str,
    id: String,
    source: &'static str,
    update_url: Option<String>,
    user: Whom,
}

fn extension(extension: core::BrowserExtension, technical: bool) -> Extension {
    use core::{Browser, ExtensionSource};
    let core::BrowserExtension {
        browser,
        id,
        source,
        update_url,
        scope,
    } = extension;
    Extension {
        browser: match browser {
            Browser::Chrome => "chrome",
            Browser::Edge => "edge",
            Browser::Firefox => "firefox",
        },
        id,
        source: match source {
            ExtensionSource::Policy => "policy",
            ExtensionSource::Registry => "registry",
            ExtensionSource::File => "file",
        },
        update_url,
        user: whom(scope, technical),
    }
}

#[derive(Serialize)]
struct Proxy {
    kind: &'static str,
    value: String,
    local_program: Option<Path>,
    user: Whom,
}

fn proxy(proxy: core::ProxySetting, technical: bool) -> Proxy {
    let core::ProxySetting {
        kind,
        value,
        local_program,
        scope,
    } = proxy;
    Proxy {
        kind: match kind {
            core::ProxyKind::Server => "server",
            core::ProxyKind::Script => "script",
        },
        value,
        local_program: local_program.map(path),
        user: whom(scope, technical),
    }
}

#[derive(Serialize)]
struct Hosts {
    address: String,
    host: String,
}

fn hosts(line: core::HostsEntry) -> Hosts {
    let core::HostsEntry { address, host } = line;
    Hosts { address, host }
}

#[derive(Serialize)]
struct Shortcut {
    path: Path,
    target: Path,
    arguments: String,
    user: Whom,
}

fn shortcut(shortcut: core::BrowserShortcut, technical: bool) -> Shortcut {
    let core::BrowserShortcut {
        path: file,
        target,
        arguments,
        scope,
    } = shortcut;
    Shortcut {
        path: path(file),
        target: path(target),
        arguments,
        user: whom(scope, technical),
    }
}

fn unexamined(why: core::Unexamined) -> &'static str {
    match why {
        core::Unexamined::TooLarge => "too_large",
        core::Unexamined::Held => "held",
        core::Unexamined::Unreadable => "unreadable",
    }
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Subject {
    Process(Process),
    File { path: Path },
    Exclusion { kind: &'static str, value: String },
    Autostart(Autostart),
    Defender,
    Extension(Extension),
    Proxy(Proxy),
    Hosts(Hosts),
    Shortcut(Shortcut),
    HostsUnread { why: &'static str },
    FolderUnread { path: Path, why: &'static str },
    Tripwarden,
}

/// Of a clue, so in the technical part of a finding.
fn subject(subject: core::Subject) -> Subject {
    use core::Subject as From;
    match subject {
        From::Process(key) => Subject::Process(process(key)),
        From::File(file) => Subject::File { path: path(file) },
        From::Exclusion { kind, value } => Subject::Exclusion {
            kind: exclusion_kind(kind),
            value,
        },
        From::Autostart(entry) => Subject::Autostart(autostart(entry)),
        From::Defender => Subject::Defender,
        From::Extension(found) => Subject::Extension(extension(found, true)),
        From::Proxy(found) => Subject::Proxy(proxy(found, true)),
        From::Hosts(line) => Subject::Hosts(hosts(line)),
        From::Shortcut(found) => Subject::Shortcut(shortcut(found, true)),
        From::HostsUnread(why) => Subject::HostsUnread {
            why: unexamined(why),
        },
        From::FolderUnread { location, reason } => Subject::FolderUnread {
            path: path(location),
            why: unexamined(reason),
        },
        From::Tripwarden => Subject::Tripwarden,
    }
}

fn weight_word(weight: core::Weight) -> &'static str {
    match weight {
        core::Weight::Weak => "weak",
        core::Weight::Medium => "medium",
        core::Weight::Strong => "strong",
    }
}

#[derive(Serialize)]
struct Clue {
    /// The number `ignore` takes.
    number: u32,
    rule: &'static str,
    weight: &'static str,
    at: Time,
    change: Option<&'static str>,
    subject: Subject,
    detail: Option<String>,
}

fn clue((number, clue): (u32, core::Clue)) -> Clue {
    let core::Clue {
        rule: broken,
        weight,
        at,
        subject: about,
        detail,
        change,
    } = clue;
    Clue {
        number,
        rule: rule(broken),
        weight: weight_word(weight),
        at: time(at),
        change: change.map(|change| match change {
            core::Change::Added => "added",
            core::Change::Removed => "removed",
            core::Change::Present => "present",
        }),
        subject: subject(about),
        detail,
    }
}

#[derive(Serialize)]
struct Signature {
    status: &'static str,
    signer: Option<String>,
}

fn signature(signature: core::Signature) -> Signature {
    let (status, signer) = match signature {
        core::Signature::Microsoft => ("microsoft", None),
        core::Signature::Trusted { signer } => ("trusted", Some(signer)),
        core::Signature::Invalid => ("invalid", None),
        core::Signature::Unsigned => ("unsigned", None),
    };
    Signature { status, signer }
}

/// `null` is unknown, never "no".
#[derive(Serialize)]
struct Facts {
    path: Path,
    /// Where the file is, when a link leads there from `path`. An action is done there.
    real_path: Option<Path>,
    sha256: Option<String>,
    signature: Option<Signature>,
    from_internet: Option<bool>,
    hidden: Option<bool>,
    /// With both a content and a signature, those were read before and it cannot be read now.
    not_examined: Option<&'static str>,
}

fn facts(facts: core::FileFacts) -> Facts {
    let core::FileFacts {
        path: file,
        real_path,
        sha256,
        signature: signed,
        from_internet,
        hidden,
        unexamined: why,
    } = facts;
    Facts {
        path: path(file),
        real_path: real_path.map(|real| path(*real)),
        sha256: sha256.map(|digest| digest.to_string()),
        signature: signed.map(signature),
        from_internet,
        hidden,
        not_examined: why.map(unexamined),
    }
}

#[derive(Serialize)]
struct Program {
    process: Process,
    parent: Option<Process>,
    path: Option<Path>,
    command_line: Option<String>,
    /// Characters of the whole line that are not in it; unknown when the line is.
    command_omitted: Option<u32>,
    facts: Option<Facts>,
    suspected: bool,
}

fn program(program: core::Program) -> Program {
    let core::Program {
        process: key,
        parent,
        image,
        command_line,
        command_omitted: omitted,
        facts: known,
        suspected,
    } = program;
    Program {
        process: process(key),
        parent: parent.map(process),
        path: image.map(path),
        command_omitted: command_line.is_some().then_some(omitted),
        command_line,
        facts: known.map(facts),
        suspected,
    }
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ActionKind {
    TerminateProcess {
        process: Process,
    },
    Quarantine {
        path: Path,
        sha256: String,
        /// The file cannot be read now: `sha256` is what was read before.
        #[serde(skip_serializing_if = "Option::is_none")]
        not_examined: Option<&'static str>,
    },
    RemoveAutostart {
        entry: Autostart,
    },
    RemoveExclusion {
        kind: &'static str,
        value: String,
    },
    EnableDefender,
}

#[derive(Serialize)]
pub(crate) struct Action {
    /// The number `act` and `undo` take.
    number: u32,
    #[serde(flatten)]
    action: ActionKind,
    /// The program it ends, moves away or stops from starting serves a proxy: the browser will
    /// not reach the internet, at the latest from the next start of Windows, until that setting
    /// is removed by hand.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    breaks_proxy: bool,
}

fn action(number: u32, action: core::Action, finding: Option<&core::Finding>) -> Action {
    use core::Action as From;
    let breaks_proxy = finding.is_some_and(|finding| finding.breaks_proxy(&action));
    let unreadable_now = finding.and_then(|finding| finding.unreadable_now(&action));
    let action = match action {
        From::TerminateProcess(key) => ActionKind::TerminateProcess {
            process: process(key),
        },
        From::Quarantine { path: file, sha256 } => ActionKind::Quarantine {
            path: path(file),
            sha256: sha256.to_string(),
            not_examined: unreadable_now.map(unexamined),
        },
        From::RemoveAutostart(entry) => ActionKind::RemoveAutostart {
            entry: autostart(entry),
        },
        From::RemoveExclusion { kind, value } => ActionKind::RemoveExclusion {
            kind: exclusion_kind(kind),
            value,
        },
        From::EnableDefender => ActionKind::EnableDefender,
    };
    Action {
        number,
        action,
        breaks_proxy,
    }
}

#[derive(Serialize)]
pub(crate) struct Finding {
    id: u64,
    revision: u64,
    state: &'static str,
    level: &'static str,
    clues: Vec<Clue>,
    programs: Vec<Program>,
    files: Vec<Facts>,
    actions: Vec<Action>,
    supersedes: Vec<u64>,
}

pub(crate) fn finding(view: protocol::FindingView) -> Finding {
    let protocol::FindingView {
        revision,
        state: stands,
        finding,
    } = view;
    let actions = (1..)
        .zip(finding.actions.clone())
        .map(|(number, proposed)| action(number, proposed, Some(&finding)))
        .collect();
    let core::Finding {
        id,
        level: how_bad,
        clues,
        programs,
        files,
        actions: _,
        supersedes,
        // Told for each action.
        proxy_programs: _,
    } = finding;
    Finding {
        id,
        revision,
        state: state(stands),
        level: level(how_bad),
        clues: (1..).zip(clues).map(clue).collect(),
        programs: programs.into_iter().map(program).collect(),
        files: files.into_iter().map(facts).collect(),
        actions,
        supersedes,
    }
}

#[derive(Serialize)]
pub(crate) struct Why {
    reason: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    windows_error: Option<i32>,
}

pub(crate) fn why(failure: protocol::Failure) -> Why {
    use protocol::Failure;
    let (reason, windows_error) = match failure {
        Failure::AlreadyGone => ("already_gone", None),
        Failure::Changed => ("changed", None),
        Failure::Refused => ("refused", None),
        Failure::Redirected => ("redirected", None),
        Failure::Managed => ("managed", None),
        Failure::NotAllowed => ("not_allowed", None),
        Failure::Other(code) => ("windows_error", Some(code)),
    };
    Why {
        reason,
        windows_error,
    }
}

#[derive(Serialize)]
struct Outcome {
    result: &'static str,
    #[serde(flatten)]
    why: Option<Why>,
}

fn outcome(outcome: protocol::Outcome) -> Outcome {
    let (result, why) = match outcome {
        protocol::Outcome::Done => ("done", None),
        protocol::Outcome::AlreadyGone => ("already_gone", None),
        protocol::Outcome::Failed(failure) => ("failed", Some(why(failure))),
    };
    Outcome { result, why }
}

#[derive(Serialize)]
pub(crate) struct Step {
    #[serde(flatten)]
    action: Action,
    /// `null` when not known: still running, or interrupted halfway.
    outcome: Option<Outcome>,
    can_undo: bool,
    undone: bool,
}

#[derive(Serialize)]
pub(crate) struct Run {
    pub(crate) run: u64,
    finding: u64,
    at: Time,
    pub(crate) steps: Vec<Step>,
}

/// `finding` is the one the actions were proposed by, when it is at hand.
pub(crate) fn run(run: protocol::Run, finding: Option<&core::Finding>) -> Run {
    let proposed_by = finding;
    let protocol::Run {
        run,
        finding,
        at,
        steps,
    } = run;
    let step = |(number, step): (u32, protocol::Step)| {
        let protocol::Step {
            action: done,
            outcome: ended,
            can_undo,
            undone,
        } = step;
        Step {
            action: action(number, done, proposed_by),
            outcome: ended.map(outcome),
            can_undo,
            undone,
        }
    };
    Run {
        run,
        finding,
        at: time(at),
        steps: (1..).zip(steps).map(step).collect(),
    }
}

#[derive(Serialize)]
pub(crate) struct Held {
    item: u64,
    finding: u64,
    at: Time,
    path: Path,
    sha256: String,
    size: u64,
}

pub(crate) fn held(item: protocol::QuarantinedItem) -> Held {
    let protocol::QuarantinedItem {
        item,
        at,
        finding,
        path: file,
        sha256,
        size,
    } = item;
    Held {
        item,
        finding,
        at: time(at),
        path: path(file),
        sha256: sha256.to_string(),
        size,
    }
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Scope {
    File { path: Path, sha256: String },
    Folder { path: Path },
    Autostart(Autostart),
    Exclusion { kind: &'static str, value: String },
    Extension(Extension),
    Proxy(Proxy),
    Hosts(Hosts),
    Shortcut(Shortcut),
}

#[derive(Serialize)]
pub(crate) struct Ignored {
    item: u64,
    added: Time,
    rule: &'static str,
    scope: Scope,
}

pub(crate) fn ignored(item: protocol::IgnoredItem) -> Ignored {
    use core::IgnoreScope;
    let protocol::IgnoredItem { item, added, entry } = item;
    let core::IgnoreEntry {
        rule: broken,
        scope,
    } = entry;
    let scope = match scope {
        IgnoreScope::File { path: file, sha256 } => Scope::File {
            path: path(file),
            sha256: sha256.to_string(),
        },
        IgnoreScope::Folder(folder) => Scope::Folder { path: path(folder) },
        IgnoreScope::Autostart(entry) => Scope::Autostart(autostart(entry)),
        IgnoreScope::Exclusion { kind, value } => Scope::Exclusion {
            kind: exclusion_kind(kind),
            value,
        },
        IgnoreScope::Extension(found) => Scope::Extension(extension(found, false)),
        IgnoreScope::Proxy(found) => Scope::Proxy(proxy(found, false)),
        IgnoreScope::Hosts(line) => Scope::Hosts(hosts(line)),
        IgnoreScope::Shortcut(found) => Scope::Shortcut(shortcut(found, false)),
    };
    Ignored {
        item,
        added: time(added),
        rule: rule(broken),
        scope,
    }
}

#[derive(Serialize)]
pub(crate) struct Known {
    pub name: Option<String>,
    pub source: &'static str,
}

#[derive(Serialize)]
pub(crate) struct Yara {
    pub rule: String,
    weight: &'static str,
    pub author: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct NotExamined {
    why: &'static str,
    pub reason: String,
}

/// A line of `scan` about a file.
#[derive(Serialize)]
pub(crate) struct Scanned {
    event: &'static str,
    pub path: Path,
    /// Where the service read it, when that is not `path`.
    pub read_path: Option<String>,
    sha256: Option<String>,
    signature: Option<Signature>,
    pub known: Option<Known>,
    pub yara: Vec<Yara>,
    pub not_examined: Option<NotExamined>,
    pub finding: Option<u64>,
}

/// What the service said of a file. Which sources were used is told once, at the end.
pub(crate) fn scanned(file: core::WinPath, report: protocol::ScanReport) -> Scanned {
    use protocol::NotExamined as From;
    let protocol::ScanReport {
        read_path,
        sha256,
        signature: signed,
        known,
        yara,
        not_examined,
        hash_lists: _,
        yara_rules: _,
        finding,
    } = report;
    let known = known.map(|core::KnownMalware { name, source }| Known {
        name,
        source: match source {
            core::MalwareSource::Defender => "defender",
            core::MalwareSource::HashList => "hash_list",
        },
    });
    let yara = yara.into_iter().map(|found| {
        let core::YaraMatch {
            rule,
            weight,
            author,
        } = found;
        Yara {
            rule,
            weight: weight_word(weight),
            author,
        }
    });
    let not_examined = not_examined.map(|why| {
        let (why, reason) = match why {
            From::Failed { reason } => ("failed", reason),
            From::AnalyzerStopped => (
                "analyzer_stopped",
                "the analyzer of the service does not work".to_owned(),
            ),
            From::GaveUp => ("gave_up", "no result came in time".to_owned()),
            From::ServiceStopping => ("service_stopping", "the service is stopping".to_owned()),
        };
        NotExamined { why, reason }
    });
    Scanned {
        event: "file",
        path: path(file),
        read_path,
        sha256: sha256.map(|hash| hash.to_string()),
        signature: signed.map(signature),
        known,
        yara: yara.collect(),
        not_examined,
        finding,
    }
}

/// A file that the service was not asked about, or did not take.
pub(crate) fn not_sent(file: core::WinPath, why: &'static str, reason: String) -> Scanned {
    Scanned {
        event: "file",
        path: path(file),
        read_path: None,
        sha256: None,
        signature: None,
        known: None,
        yara: Vec::new(),
        not_examined: Some(NotExamined { why, reason }),
        finding: None,
    }
}

#[derive(Serialize)]
pub(crate) struct Folder {
    event: &'static str,
    path: Path,
    why: &'static str,
}

/// A folder that was not listed.
pub(crate) fn folder(file: core::WinPath, why: &'static str) -> Folder {
    Folder {
        event: "folder",
        path: path(file),
        why,
    }
}
