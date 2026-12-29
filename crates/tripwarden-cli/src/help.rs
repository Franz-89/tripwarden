//! The help of every command, the ones of this crate and the others of `tripwarden`, in one
//! place.

use std::io::{self, Write};

use crate::exit::Exit;

type Options = &'static [(&'static str, &'static str)];

struct Command {
    name: &'static str,
    summary: &'static str,
    /// What follows the name, one way of calling it on each line.
    usage: &'static [&'static str],
    /// Besides `--pipe` and `--json`, which every command of the service takes.
    options: Options,
    examples: &'static [&'static str],
    kind: Kind,
    exits: &'static [Exit],
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Asks the service something.
    Reads,
    /// Asks the service for what needs an administrator: a change, or to read any file.
    Changes,
    /// Works on its own; `administrator` says whether it needs one.
    Alone { administrator: bool },
}

const PIPE: (&str, &str) = ("--pipe", "<name>: talk to a service run by hand");
const JSON: (&str, &str) = ("--json", "write JSON for scripts, and never ask a question");
const YES: (&str, &str) = ("--yes", "do not ask before the change");
const REVISION: (&str, &str) = (
    "--revision",
    "<n>: the revision `show` printed; needed with --yes",
);
const FAIL_ON: (&str, &str) = (
    "--fail-on",
    "review|high: exit 6 when something open is at that level or above",
);

use Exit::{
    CheckIncomplete, Done, Failed, Found, NeedsAdministrator, Refused, Unreachable, WrongUse,
};

const READS: &[Exit] = &[Done, Failed, WrongUse, Unreachable, Refused];
const CHANGES: &[Exit] = &[
    Done,
    Failed,
    NeedsAdministrator,
    WrongUse,
    Unreachable,
    Refused,
];
const LISTS: &[Exit] = &[
    Done,
    Failed,
    WrongUse,
    Unreachable,
    Refused,
    CheckIncomplete,
];
const PLAIN: &[Exit] = &[Done, Failed, WrongUse];
const ELEVATED: &[Exit] = &[Done, Failed, NeedsAdministrator, WrongUse];

const fn alone(administrator: bool) -> Kind {
    Kind::Alone { administrator }
}

const COMMANDS: &[Command] = &[
    Command {
        name: "status",
        summary: "whether the PC is protected, and how many findings are open",
        usage: &[""],
        options: &[],
        examples: &["tripwarden status", "tripwarden status --json"],
        kind: Kind::Reads,
        exits: READS,
    },
    Command {
        name: "findings",
        summary: "list what the service has found",
        usage: &[""],
        options: &[FAIL_ON],
        examples: &[
            "tripwarden findings",
            "tripwarden findings --json --fail-on high",
        ],
        kind: Kind::Reads,
        exits: &[
            Done,
            Failed,
            WrongUse,
            Unreachable,
            Refused,
            Found,
            CheckIncomplete,
        ],
    },
    Command {
        name: "check",
        summary: "examine the whole PC and list the open findings",
        usage: &["[--fail-on review|high]", "--stop"],
        options: &[FAIL_ON, ("--stop", "ask the running check to stop")],
        examples: &[
            "tripwarden check",
            "tripwarden check --json --fail-on review",
        ],
        kind: Kind::Reads,
        exits: &[
            Done,
            Failed,
            WrongUse,
            Unreachable,
            Refused,
            Found,
            CheckIncomplete,
        ],
    },
    Command {
        name: "watch",
        summary: "list the open findings, then tell what changes until Ctrl+C",
        usage: &["[--level info|review|high] [--for <seconds>] [--until-finding]"],
        options: &[
            ("--level", "info|review|high: leave lesser findings out"),
            ("--for", "<seconds>: end after this time"),
            (
                "--until-finding",
                "end with exit 6 at the first open finding",
            ),
        ],
        examples: &[
            "tripwarden watch --level review",
            "tripwarden watch --json --until-finding --for 3600",
        ],
        kind: Kind::Reads,
        exits: &[
            Done,
            Failed,
            WrongUse,
            Unreachable,
            Refused,
            Found,
            CheckIncomplete,
        ],
    },
    Command {
        name: "scan",
        summary: "have the service read files, or folders of files, and say what it knows of them",
        usage: &["<path>... [--recursive] [--all] [--limit <n>] [--fail-on found]"],
        options: &[
            ("--recursive", "read also the folders inside a folder"),
            ("--all", "tell also the files in which nothing was found"),
            (
                "--limit",
                "<n>: stop after this many files; 10000 when not given",
            ),
            (
                "--fail-on",
                "found: exit 6 when something is found, 7 when not all was examined",
            ),
        ],
        examples: &[
            "tripwarden scan C:\\Users\\me\\Downloads --recursive",
            "tripwarden scan setup.exe --fail-on found --json",
        ],
        kind: Kind::Changes,
        exits: &[
            Done,
            Failed,
            NeedsAdministrator,
            WrongUse,
            Unreachable,
            Refused,
            Found,
            CheckIncomplete,
        ],
    },
    Command {
        name: "show",
        summary: "everything about one finding, with the actions it proposes",
        usage: &["<finding>"],
        options: &[],
        examples: &["tripwarden show 12", "tripwarden show 12 --json"],
        kind: Kind::Reads,
        exits: READS,
    },
    Command {
        name: "dismiss",
        summary: "close a finding without doing anything on the PC",
        usage: &["<finding> [--yes --revision <n>]"],
        options: &[YES, REVISION],
        examples: &[
            "tripwarden dismiss 12",
            "tripwarden dismiss 12 --yes --revision 3",
        ],
        kind: Kind::Changes,
        exits: CHANGES,
    },
    Command {
        name: "act",
        summary: "run actions that a finding proposes",
        usage: &["<finding> (<action>...|--all) [--yes --revision <n>]"],
        options: &[("--all", "every proposed action"), YES, REVISION],
        examples: &[
            "tripwarden act 12 1 2",
            "tripwarden act 12 --all --yes --revision 3",
        ],
        kind: Kind::Changes,
        exits: CHANGES,
    },
    Command {
        name: "undo",
        summary: "undo what a run of actions did, as far as it can be",
        usage: &["<run> (<step>...|--all) [--yes]"],
        options: &[("--all", "every step that can be undone"), YES],
        examples: &["tripwarden undo 4 --all", "tripwarden undo 4 1 --yes"],
        kind: Kind::Changes,
        exits: &[
            Done,
            Failed,
            NeedsAdministrator,
            WrongUse,
            Unreachable,
            Refused,
            CheckIncomplete,
        ],
    },
    Command {
        name: "history",
        summary: "the actions run so far",
        usage: &[""],
        options: &[],
        examples: &["tripwarden history", "tripwarden history --json"],
        kind: Kind::Reads,
        exits: LISTS,
    },
    Command {
        name: "quarantine",
        summary: "the files held in quarantine",
        usage: &[""],
        options: &[],
        examples: &["tripwarden quarantine", "tripwarden quarantine --json"],
        kind: Kind::Reads,
        exits: LISTS,
    },
    Command {
        name: "restore",
        summary: "put a quarantined file back where it was",
        usage: &["<item> [--yes]"],
        options: &[YES],
        examples: &["tripwarden restore 2", "tripwarden restore 2 --yes"],
        kind: Kind::Changes,
        exits: CHANGES,
    },
    Command {
        name: "delete",
        summary: "delete a quarantined file for good",
        usage: &["<item> [--yes]"],
        options: &[YES],
        examples: &["tripwarden delete 2", "tripwarden delete 2 --yes --json"],
        kind: Kind::Changes,
        exits: CHANGES,
    },
    Command {
        name: "ignore",
        summary: "stop reporting what a clue of a finding is about",
        usage: &["<finding> <clue> [--folder] [--yes --revision <n>]"],
        options: &[("--folder", "the whole folder of the file"), YES, REVISION],
        examples: &[
            "tripwarden ignore 12 1",
            "tripwarden ignore 12 1 --folder --yes --revision 3",
        ],
        kind: Kind::Changes,
        exits: CHANGES,
    },
    Command {
        name: "ignored",
        summary: "what is ignored",
        usage: &[""],
        options: &[],
        examples: &["tripwarden ignored", "tripwarden ignored --json"],
        kind: Kind::Reads,
        exits: LISTS,
    },
    Command {
        name: "unignore",
        summary: "report an ignored item again",
        usage: &["<item>"],
        options: &[],
        examples: &["tripwarden unignore 9"],
        kind: Kind::Changes,
        exits: CHANGES,
    },
    Command {
        name: "set",
        summary: "change a setting of the service",
        usage: &["<observe-only|full-script-logging|hash-lists|yara-rules> <on|off>"],
        options: &[],
        examples: &[
            "tripwarden set observe-only off",
            "tripwarden set yara-rules on --json",
        ],
        kind: Kind::Changes,
        exits: CHANGES,
    },
    Command {
        name: "install",
        summary: "install the service, the window and the icon on this PC",
        usage: &["[--start]"],
        options: &[("--start", "start the service at once")],
        examples: &["tripwarden install --start"],
        kind: alone(true),
        exits: ELEVATED,
    },
    Command {
        name: "uninstall",
        summary: "remove the service, the window and the icon from this PC",
        usage: &["[--delete-data [--delete-quarantine-too]]"],
        options: &[
            ("--delete-data", "remove also the data, but the quarantine"),
            (
                "--delete-quarantine-too",
                "remove also the quarantined files",
            ),
        ],
        examples: &["tripwarden uninstall", "tripwarden uninstall --delete-data"],
        kind: alone(true),
        exits: ELEVATED,
    },
    Command {
        name: "start",
        summary: "start the installed service",
        usage: &[""],
        options: &[],
        examples: &["tripwarden start"],
        kind: alone(true),
        exits: ELEVATED,
    },
    Command {
        name: "stop",
        summary: "stop the installed service",
        usage: &[""],
        options: &[],
        examples: &["tripwarden stop"],
        kind: alone(true),
        exits: ELEVATED,
    },
    Command {
        name: "service",
        summary: "what Windows runs as the installed service; not for a terminal",
        usage: &[""],
        options: &[],
        examples: &["tripwarden service"],
        kind: alone(true),
        exits: PLAIN,
    },
    Command {
        name: "run",
        summary: "run the service by hand, in this terminal",
        usage: &["--data <folder> [--pipe <name>] [--unsafe-data-folder] [--update-rules]"],
        options: &[
            ("--data", "<folder>: where the service keeps what it knows"),
            ("--pipe", "<name>: the pipe to listen on"),
            (
                "--unsafe-data-folder",
                "accept a folder that others can change",
            ),
            ("--update-rules", "download the YARA rules"),
        ],
        examples: &["tripwarden run --data C:\\TripwardenData --pipe test"],
        kind: alone(true),
        exits: ELEVATED,
    },
    Command {
        name: "record",
        summary: "record the events of the PC to a new file",
        usage: &["--out <file> [--seconds <n>] [--until-stdin-closes] [--facts]"],
        options: &[
            ("--out", "<file>: a file that does not exist yet"),
            (
                "--seconds",
                "<n>: how long; needed without --until-stdin-closes",
            ),
            (
                "--until-stdin-closes",
                "go on until standard input is closed",
            ),
            ("--facts", "add what is known of the files"),
        ],
        examples: &["tripwarden record --out events.jsonl --seconds 60"],
        kind: alone(true),
        exits: ELEVATED,
    },
    Command {
        name: "autostarts",
        summary: "list what starts by itself on this PC",
        usage: &["[--count]"],
        options: &[("--count", "only how many of each kind")],
        examples: &["tripwarden autostarts --count"],
        kind: alone(false),
        exits: PLAIN,
    },
    Command {
        name: "evaluate",
        summary: "say what the rules would find in a recording",
        usage: &["<recording> [--details]"],
        options: &[("--details", "say also why")],
        examples: &["tripwarden evaluate events.jsonl --details"],
        kind: alone(false),
        exits: PLAIN,
    },
    Command {
        name: "help",
        summary: "this help",
        usage: &["[<command>]"],
        options: &[],
        examples: &["tripwarden help", "tripwarden help check"],
        kind: alone(false),
        exits: &[Done, WrongUse],
    },
];

/// The name of the command that has this help.
pub(crate) fn topic(name: &str) -> Option<&'static str> {
    COMMANDS
        .iter()
        .find(|command| command.name == name)
        .map(|command| command.name)
}

fn meaning(exit: Exit) -> &'static str {
    match exit {
        Done => "done",
        Failed => "failed",
        NeedsAdministrator => "needs an administrator",
        WrongUse => "the command line makes no sense",
        Unreachable => "the service is not running or cannot be reached",
        Refused => "refused as things stand (changed, busy, only observing, not found)",
        Found => "something was found (only with --fail-on or --until-finding)",
        CheckIncomplete => "not everything was examined or listed: not all clear",
    }
}

fn write_exits(exits: &[Exit], out: &mut dyn Write) -> io::Result<()> {
    writeln!(out, "Exit codes:")?;
    for &exit in exits {
        writeln!(out, "  {} {}", exit.code(), meaning(exit))?;
    }
    Ok(())
}

/// Writes the help of the command `topic`, or of all of them when there is none.
pub fn write_help(topic: Option<&str>, out: &mut dyn Write) -> io::Result<()> {
    let Some(command) = COMMANDS.iter().find(|command| Some(command.name) == topic) else {
        writeln!(out, "Usage: tripwarden <command> [options]\n\nCommands:")?;
        for command in COMMANDS {
            writeln!(out, "  {:<11} {}", command.name, command.summary)?;
        }
        writeln!(out, "\n`tripwarden help <command>` tells more about one.\n")?;
        return write_exits(
            &[
                Done,
                Failed,
                NeedsAdministrator,
                WrongUse,
                Unreachable,
                Refused,
                Found,
                CheckIncomplete,
            ],
            out,
        );
    };
    writeln!(
        out,
        "tripwarden {}: {}\n\nUsage:",
        command.name, command.summary
    )?;
    for usage in command.usage {
        writeln!(
            out,
            "{}",
            format!("  tripwarden {} {usage}", command.name).trim_end()
        )?;
    }
    let of_the_service = matches!(command.kind, Kind::Reads | Kind::Changes);
    let shared: Options = if of_the_service { &[PIPE, JSON] } else { &[] };
    if !command.options.is_empty() || !shared.is_empty() {
        writeln!(out, "\nOptions:")?;
        for (option, what) in command.options.iter().chain(shared) {
            writeln!(out, "  {option} {what}")?;
        }
    }
    writeln!(out, "\nExamples:")?;
    for example in command.examples {
        writeln!(out, "  {example}")?;
    }
    let administrator = match command.kind {
        Kind::Reads => "not needed",
        Kind::Changes
        | Kind::Alone {
            administrator: true,
        } => "needed",
        Kind::Alone {
            administrator: false,
        } => "not needed",
    };
    writeln!(out, "\nAdministrator: {administrator}\n")?;
    write_exits(command.exits, out)
}
