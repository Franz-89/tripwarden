//! The arguments of the commands that talk to the service.

use std::ffi::OsString;

use tripwarden_core::Level;
use tripwarden_protocol::{FindingSummary, Setting, State};

use crate::help::topic;
use crate::text::{COMMAND_CHARS, shown};

/// What the command line says about the question before a change.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Approval {
    pub yes: bool,
    /// The revision of the finding that was seen.
    pub revision: Option<u64>,
}

/// Actions or steps, by the numbers shown, from 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Choice {
    Numbers(Vec<u32>),
    All,
}

/// The lowest level for which `--fail-on` ends with [`Exit::Found`](crate::Exit::Found).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOn {
    Review,
    High,
}

impl FailOn {
    /// Whether this finding is something open at that level. One set aside for lack of room
    /// counts: nobody has decided about it, and a crowd of findings must not hide it.
    pub fn counts(self, finding: &FindingSummary) -> bool {
        let lowest = match self {
            Self::Review => Level::Review,
            Self::High => Level::High,
        };
        is_open(finding.state) && finding.level >= lowest
    }
}

pub(crate) fn is_open(state: State) -> bool {
    match state {
        State::Open | State::SetAside => true,
        State::Resolved | State::Ignored | State::Superseded | State::Dismissed => false,
    }
}

/// The options of `watch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Watch {
    /// The lowest level that is told, and that `until_finding` waits for.
    pub level: Level,
    pub for_seconds: Option<u64>,
    pub until_finding: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Task {
    Status,
    Findings {
        fail_on: Option<FailOn>,
    },
    Check {
        stop: bool,
        fail_on: Option<FailOn>,
    },
    Show {
        finding: u64,
    },
    Dismiss {
        finding: u64,
        approval: Approval,
    },
    Act {
        finding: u64,
        which: Choice,
        approval: Approval,
    },
    Undo {
        run: u64,
        which: Choice,
        approval: Approval,
    },
    History,
    Quarantine,
    Restore {
        item: u64,
        approval: Approval,
    },
    Delete {
        item: u64,
        approval: Approval,
    },
    Ignore {
        finding: u64,
        clue: u32,
        folder: bool,
        approval: Approval,
    },
    Ignored,
    Unignore {
        item: u64,
    },
    Set(Setting),
    Watch(Watch),
    Scan(Scan),
}

/// The options of `scan`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scan {
    /// The files and folders, as typed.
    pub paths: Vec<String>,
    pub recursive: bool,
    /// Tell also the files in which nothing is found.
    pub all: bool,
    /// Whether `--fail-on found` was given.
    pub fail_on_found: bool,
    /// The most files that are looked at.
    pub limit: u64,
}

/// The files `scan` looks at when `--limit` is not given.
pub(crate) const DEFAULT_LIMIT: u64 = 10_000;

impl Task {
    /// The name the command is asked with.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Findings { .. } => "findings",
            Self::Check { .. } => "check",
            Self::Show { .. } => "show",
            Self::Dismiss { .. } => "dismiss",
            Self::Act { .. } => "act",
            Self::Undo { .. } => "undo",
            Self::History => "history",
            Self::Quarantine => "quarantine",
            Self::Restore { .. } => "restore",
            Self::Delete { .. } => "delete",
            Self::Ignore { .. } => "ignore",
            Self::Ignored => "ignored",
            Self::Unignore { .. } => "unignore",
            Self::Set(_) => "set",
            Self::Watch(_) => "watch",
            Self::Scan(_) => "scan",
        }
    }

    pub fn needs_administrator(&self) -> bool {
        match self {
            Self::Status
            | Self::Findings { .. }
            | Self::Check { .. }
            | Self::Show { .. }
            | Self::History
            | Self::Quarantine
            | Self::Ignored
            | Self::Watch(_) => false,
            Self::Dismiss { .. }
            | Self::Act { .. }
            | Self::Undo { .. }
            | Self::Restore { .. }
            | Self::Delete { .. }
            | Self::Ignore { .. }
            | Self::Unignore { .. }
            | Self::Set(_)
            | Self::Scan(_) => true,
        }
    }

    /// The approval of a command that asks before it changes something.
    fn approval(&self) -> Option<Approval> {
        match *self {
            Self::Dismiss { approval, .. }
            | Self::Act { approval, .. }
            | Self::Undo { approval, .. }
            | Self::Restore { approval, .. }
            | Self::Delete { approval, .. }
            | Self::Ignore { approval, .. } => Some(approval),
            _ => None,
        }
    }
}

/// A command to carry out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    /// The pipe given with `--pipe`; `None` for the one of the installed service.
    pub pipe: Option<String>,
    pub json: bool,
    pub task: Task,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    /// Help was asked for, about one command or about all of them.
    Help(Option<&'static str>),
    Run(Invocation),
}

/// Arguments that make no sense, to be told as JSON when `--json` is among them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageError {
    pub command: Option<&'static str>,
    pub json: bool,
    pub message: String,
}

/// The commands this crate reads the arguments of.
const NAMES: [&str; 17] = [
    "status",
    "findings",
    "check",
    "show",
    "dismiss",
    "act",
    "undo",
    "history",
    "quarantine",
    "restore",
    "delete",
    "ignore",
    "ignored",
    "unignore",
    "set",
    "watch",
    "scan",
];

/// Whether [`parse`] reads the arguments of this command.
pub fn handles(name: &str) -> bool {
    NAMES.contains(&name)
}

/// Reads the arguments of a command, the first being its name.
pub fn parse(args: &[OsString]) -> Result<Parsed, UsageError> {
    // After `--` it is the name of a file.
    let json = args
        .iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    let first = args.first().and_then(|arg| arg.to_str());
    let command = NAMES.iter().copied().find(|name| first == Some(name));
    // The arguments quoted may come from a script that read them from the PC.
    let usage = |message: String| UsageError {
        command,
        json,
        message: shown(&message, COMMAND_CHARS),
    };
    if matches!(first, Some("help" | "-h" | "--help")) {
        return help(&args[1..]).map_err(usage);
    }
    let Some(name) = command else {
        return Err(usage(match args.first() {
            Some(arg) => format!("unknown subcommand '{}'", arg.display()),
            None => "missing subcommand".to_owned(),
        }));
    };
    read(name, &args[1..]).map_err(usage)
}

/// `help`, followed by the name of a command or by nothing.
fn help(args: &[OsString]) -> Result<Parsed, String> {
    match args {
        [] => Ok(Parsed::Help(None)),
        // `help --help`.
        [name] if name == "--help" || name == "-h" => Ok(Parsed::Help(Some("help"))),
        [name] => match name.to_str().and_then(topic) {
            Some(name) => Ok(Parsed::Help(Some(name))),
            None => Err(format!("there is no help for '{}'", name.display())),
        },
        _ => Err("help is about one command".to_owned()),
    }
}

fn read(name: &'static str, args: &[OsString]) -> Result<Parsed, String> {
    let text = |arg: &OsString| {
        arg.to_str()
            .map(str::to_owned)
            .ok_or_else(|| format!("unknown argument '{}'", arg.display()))
    };
    let asks = matches!(
        name,
        "dismiss" | "act" | "undo" | "restore" | "delete" | "ignore"
    );
    let on_finding = matches!(name, "dismiss" | "act" | "ignore");
    let lists = matches!(name, "findings" | "check");
    let (mut pipe, mut json) = (None, false);
    let mut approval = Approval::default();
    let (mut all, mut folder, mut stop) = (false, false, false);
    let mut fail_on = None;
    let mut watch = Watch {
        level: Level::Info,
        for_seconds: None,
        until_finding: false,
    };
    let (mut recursive, mut fail_on_found, mut limit) = (false, false, DEFAULT_LIMIT);
    let mut given = Vec::new();
    let mut args = args.iter();
    let mut only_names = false;
    while let Some(arg) = args.next() {
        let arg = text(arg)?;
        if only_names {
            given.push(arg);
            continue;
        }
        let mut value = || {
            args.next()
                .and_then(|value| value.to_str())
                .ok_or_else(|| format!("missing or invalid value for {arg}"))
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(Parsed::Help(Some(name))),
            // For the names that begin with `-`.
            "--" => only_names = true,
            "--pipe" => pipe = Some(value()?.to_owned()),
            "--json" => json = true,
            "--yes" if asks => approval.yes = true,
            "--revision" if on_finding => approval.revision = Some(number(value()?)?),
            "--all" if matches!(name, "act" | "undo" | "scan") => all = true,
            "--recursive" if name == "scan" => recursive = true,
            "--limit" if name == "scan" => {
                limit = number(value()?)?;
                if limit == 0 {
                    return Err("--limit must be at least 1 file".to_owned());
                }
            }
            "--fail-on" if name == "scan" => match value()? {
                "found" => fail_on_found = true,
                other => return Err(format!("'{other}' is not found, the one value of scan")),
            },
            "--folder" if name == "ignore" => folder = true,
            "--stop" if name == "check" => stop = true,
            "--fail-on" if lists => {
                fail_on = Some(match value()? {
                    "review" => FailOn::Review,
                    "high" => FailOn::High,
                    other => return Err(format!("'{other}' is neither review nor high")),
                });
            }
            "--until-finding" if name == "watch" => watch.until_finding = true,
            "--for" if name == "watch" => {
                let seconds = number(value()?)?;
                if seconds == 0 {
                    return Err("--for must be at least 1 second".to_owned());
                }
                watch.for_seconds = Some(seconds);
            }
            "--level" if name == "watch" => {
                watch.level = match value()? {
                    "info" => Level::Info,
                    "review" => Level::Review,
                    "high" => Level::High,
                    other => return Err(format!("'{other}' is neither info, review nor high")),
                };
            }
            _ if arg.starts_with('-') => return Err(format!("unknown argument '{arg}'")),
            _ => given.push(arg),
        }
    }
    if on_finding && approval.yes && approval.revision.is_none() {
        return Err("--yes needs --revision <n>, as printed by `show`".to_owned());
    }
    if stop && fail_on.is_some() {
        return Err("--stop takes no --fail-on".to_owned());
    }

    let given: Vec<&str> = given.iter().map(String::as_str).collect();
    let task = match (name, given.as_slice()) {
        ("status", []) => Task::Status,
        ("findings", []) => Task::Findings { fail_on },
        ("check", []) => Task::Check { stop, fail_on },
        ("show", [finding]) => Task::Show {
            finding: number(finding)?,
        },
        ("dismiss", [finding]) => Task::Dismiss {
            finding: number(finding)?,
            approval,
        },
        ("act", [finding, rest @ ..]) => Task::Act {
            finding: number(finding)?,
            which: choice(rest, all)?,
            approval,
        },
        ("undo", [run, rest @ ..]) => Task::Undo {
            run: number(run)?,
            which: choice(rest, all)?,
            approval,
        },
        ("history", []) => Task::History,
        ("quarantine", []) => Task::Quarantine,
        ("restore", [item]) => Task::Restore {
            item: number(item)?,
            approval,
        },
        ("delete", [item]) => Task::Delete {
            item: number(item)?,
            approval,
        },
        ("ignore", [finding, clue]) => Task::Ignore {
            finding: number(finding)?,
            clue: position(clue)?,
            folder,
            approval,
        },
        ("ignored", []) => Task::Ignored,
        ("watch", []) => Task::Watch(watch),
        ("scan", []) => return Err("say which files or folders".to_owned()),
        ("scan", paths) => Task::Scan(Scan {
            paths: paths.iter().map(|&path| path.to_owned()).collect(),
            recursive,
            all,
            fail_on_found,
            limit,
        }),
        ("unignore", [item]) => Task::Unignore {
            item: number(item)?,
        },
        ("set", [setting, value]) => {
            let on = match *value {
                "on" => true,
                "off" => false,
                _ => return Err(format!("'{value}' is neither on nor off")),
            };
            Task::Set(match *setting {
                "observe-only" => Setting::ObserveOnly(on),
                "full-script-logging" => Setting::FullScriptLogging(on),
                "hash-lists" => Setting::HashLists(on),
                "yara-rules" => Setting::YaraRules(on),
                _ => return Err(format!("unknown setting '{setting}'")),
            })
        }
        _ => return Err(format!("wrong number of arguments for '{name}'")),
    };
    // A script cannot answer a question, and none is asked of it.
    if json && task.approval().is_some_and(|approval| !approval.yes) {
        return Err("--json never asks before a change: add --yes".to_owned());
    }
    Ok(Parsed::Run(Invocation { pipe, json, task }))
}

fn number(text: &str) -> Result<u64, String> {
    text.parse()
        .map_err(|_| format!("'{text}' is not a number"))
}

/// A number in a list that is shown from 1.
fn position(text: &str) -> Result<u32, String> {
    text.parse()
        .ok()
        .filter(|&number| number > 0)
        .ok_or_else(|| format!("'{text}' is not a number from 1"))
}

fn choice(numbers: &[&str], all: bool) -> Result<Choice, String> {
    match (numbers, all) {
        ([], true) => Ok(Choice::All),
        ([], false) => Err("say which numbers, or --all".to_owned()),
        (_, true) => Err("give either numbers or --all".to_owned()),
        (numbers, false) => numbers
            .iter()
            .map(|text| position(text))
            .collect::<Result<_, _>>()
            .map(Choice::Numbers),
    }
}
