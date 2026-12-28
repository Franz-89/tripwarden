//! `scan`: files and folders are walked, and the service reads each file.
//!
//! One file is asked at a time. What is held in memory is bounded whatever is on the disk: the
//! names of a folder are read one by one, and only so many folders wait to be entered.

use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use serde::Serialize;
use tripwarden_core::WinPath;
use tripwarden_protocol::{ErrorCode, Request, Response, ScanReport};

use crate::args::Scan;
use crate::exit::{Exit, Failure};
use crate::link::{Link, LinkError};
use crate::output;
use crate::paths;
use crate::run::{Around, Writer, unexpected};
use crate::text::{NAME_CHARS, shown};
use crate::tree::{Entries, NodeKind, Tree};

/// The most bytes of names of folders that wait to be entered.
const WAITING: usize = 2 << 20;
/// The most folders that are entered.
const FOLDERS: usize = 100_000;
/// The most folders one inside the other below a named one. Each is looked at again before what
/// it holds is read, so the depth also bounds that work.
const DEPTH: usize = 256;
/// The most files and folders not examined that are named without `--json`.
const NAMED: u64 = 20;
/// The most reasons for not examining that are counted apart.
const REASONS: usize = 20;
/// The wait after the first `Busy`, doubled up to [`LONGEST_WAIT`].
const FIRST_WAIT: Duration = Duration::from_millis(100);
const LONGEST_WAIT: Duration = Duration::from_secs(2);
/// After this long of `Busy` for one file the scan ends.
const PATIENCE: Duration = Duration::from_secs(60);

/// Why the walk ends before its end.
enum Stop {
    Limit,
    Interrupted,
    Failed(Failure),
}

#[derive(Default)]
struct Counts {
    /// Files examined in full.
    examined: u64,
    found: u64,
    not_examined: u64,
    reasons: BTreeMap<String, u64>,
    folders_not_listed: u64,
    folders_not_entered: u64,
    links_not_followed: u64,
    /// Files looked at, for `--limit`.
    files: u64,
    /// Files and folders not examined that were named to a person.
    named: u64,
    /// Something named on the command line could not be looked at.
    missed_named: bool,
    /// A folder was left out because a limit was reached.
    cut: bool,
    /// The service met an error with a file.
    service_errors: u64,
    /// For the lists of known malware and for the YARA rules: whether they were used for some
    /// examined file, and for every one. `None` before the first such file.
    sources: Option<[(bool, bool); 2]>,
}

struct Scanner<'a, 'b, 'c, L> {
    options: &'a Scan,
    json: bool,
    link: L,
    around: &'a Around<'b>,
    out: &'a mut Writer<'c>,
    counts: Counts,
    /// The folders entered.
    folders: usize,
}

pub(crate) fn scan<L: Link>(
    options: &Scan,
    json: bool,
    connect: &mut impl FnMut() -> Result<L, LinkError>,
    around: &Around,
    out: &mut Writer,
) -> Result<Exit, Failure> {
    // The service refuses it anyway: this says why before anything is walked.
    if !around.elevated {
        return Err(Failure::new(
            "needs_administrator",
            Exit::NeedsAdministrator,
            "the service reads files that you may not be allowed to: run it in a terminal \
             started as administrator",
        ));
    }
    let mut scanner = Scanner {
        options,
        json,
        link: connect()?,
        around,
        out,
        counts: Counts::default(),
        folders: 0,
    };
    let stop = scanner.all().err();
    scanner.end(stop)
}

impl<L: Link> Scanner<'_, '_, '_, L> {
    fn all(&mut self) -> Result<(), Stop> {
        let current = self.around.tree.current_folder();
        let mut named = HashSet::new();
        for given in &self.options.paths {
            self.look_for_ctrl_c()?;
            let path = match paths::full(given, current.as_ref()) {
                Ok(path) => path,
                Err((why, reason)) => {
                    self.missed(WinPath::new(given.as_str()), why, reason.to_owned());
                    continue;
                }
            };
            if !named.insert(path.clone()) {
                continue;
            }
            if self.around.tree.on_network(&path) {
                let (why, reason) = paths::NETWORK;
                self.missed(WinPath::new(path), why, reason.to_owned());
                continue;
            }
            match self.around.tree.kind(&path) {
                Ok(NodeKind::File) => {
                    let before = self.counts.not_examined;
                    self.file(WinPath::new(path))?;
                    self.counts.missed_named |= self.counts.not_examined > before;
                }
                Ok(NodeKind::Folder) => self.folder(path)?,
                Ok(NodeKind::Link) => {
                    let reason = "it is a link, and links are not followed".to_owned();
                    self.missed(WinPath::new(path), "link", reason);
                }
                Ok(NodeKind::Reparse) => {
                    self.counts.missed_named = true;
                    self.not_listed(WinPath::new(path), REPARSE);
                }
                Ok(NodeKind::Other) => {
                    self.missed(WinPath::new(path), NOT_A_FILE.0, NOT_A_FILE.1.to_owned());
                }
                Err(error) => {
                    let reason = format!("it cannot be opened: {}", error.kind());
                    self.missed(WinPath::new(path), "cannot_open", reason);
                }
            }
        }
        Ok(())
    }

    /// A path named on the command line that is not looked at.
    fn missed(&mut self, path: WinPath, why: &'static str, reason: String) {
        self.counts.missed_named = true;
        self.not_examined(path, why, reason);
    }

    /// The files of a folder and, with `--recursive`, of those under it.
    fn folder(&mut self, root: String) -> Result<(), Stop> {
        // With each, how many folders below the named one it is.
        let mut waiting = vec![(root, 0)];
        let mut bytes = 0;
        while let Some((folder, below)) = waiting.pop() {
            if below > 0 {
                bytes -= folder.len();
            }
            self.look_for_ctrl_c()?;
            self.folders += 1;
            if self.folders > FOLDERS {
                return Err(Stop::Limit);
            }
            let tree = self.around.tree;
            let entries = match open(tree, &folder, below) {
                Ok(entries) => entries,
                Err(why) => {
                    self.counts.missed_named |= below == 0;
                    self.not_listed(WinPath::new(folder), why);
                    continue;
                }
            };
            for entry in entries {
                self.look_for_ctrl_c()?;
                let Ok(entry) = entry else {
                    // It may fail for ever.
                    let why = ("cannot_list", "it cannot be listed to its end");
                    self.not_listed(WinPath::new(folder.as_str()), why);
                    break;
                };
                let path = WinPath {
                    text: paths::join(&folder, &entry.name.text),
                    lossy: entry.name.lossy,
                };
                match entry.kind {
                    NodeKind::File => {
                        // Files take time: a link may have been put on the way meanwhile.
                        if let Err(why) = plain(tree, &folder, below) {
                            self.counts.missed_named |= below == 0;
                            self.not_listed(WinPath::new(folder.as_str()), why);
                            break;
                        }
                        self.file(path)?;
                    }
                    NodeKind::Link => self.counts.links_not_followed += 1,
                    NodeKind::Other => {
                        self.count_file()?;
                        self.not_examined(path, NOT_A_FILE.0, NOT_A_FILE.1.to_owned());
                    }
                    NodeKind::Reparse if self.options.recursive => self.not_listed(path, REPARSE),
                    NodeKind::Folder if self.options.recursive => {
                        if let Err(why) = paths::sendable(&path) {
                            self.not_listed(path, why);
                        } else if below == DEPTH {
                            self.counts.cut = true;
                            let why = ("too_deep", "it is too many folders down");
                            self.not_listed(path, why);
                        } else if bytes + path.text.len() > WAITING {
                            self.counts.cut = true;
                            let why = ("too_many_folders", "too many folders wait to be listed");
                            self.not_listed(path, why);
                        } else {
                            bytes += path.text.len();
                            waiting.push((path.text, below + 1));
                        }
                    }
                    NodeKind::Folder | NodeKind::Reparse => self.counts.folders_not_entered += 1,
                }
            }
        }
        Ok(())
    }

    fn look_for_ctrl_c(&self) -> Result<(), Stop> {
        if (self.around.interrupted)() {
            Err(Stop::Interrupted)
        } else {
            Ok(())
        }
    }

    fn count_file(&mut self) -> Result<(), Stop> {
        if self.counts.files >= self.options.limit {
            return Err(Stop::Limit);
        }
        self.counts.files += 1;
        Ok(())
    }

    fn file(&mut self, path: WinPath) -> Result<(), Stop> {
        self.count_file()?;
        if let Err((why, reason)) = paths::sendable(&path) {
            self.not_examined(path, why, reason.to_owned());
            return Ok(());
        }
        match self.ask(&path.text)? {
            Ok(report) => self.report(path, *report),
            Err((why, reason)) => self.not_examined(path, why, reason.to_owned()),
        }
        Ok(())
    }

    /// What the service says of a file, asking again while it is busy, or why it says nothing
    /// of this one. An error about one file does not end the scan: a file made to cause one
    /// would hide all that comes after it.
    fn ask(&mut self, path: &str) -> Result<Result<Box<ScanReport>, paths::Refusal>, Stop> {
        let (mut wait, mut waited) = (FIRST_WAIT, Duration::ZERO);
        loop {
            let request = Request::ScanFile {
                path: path.to_owned(),
            };
            let answer = self
                .link
                .ask(request)
                .map_err(|error| Stop::Failed(error.into()))?;
            match answer {
                Response::Scanned(report) => return Ok(Ok(report)),
                Response::Error(ErrorCode::InvalidRequest) => return Ok(Err(REFUSED_PATH)),
                Response::Error(ErrorCode::Internal) => {
                    self.counts.service_errors += 1;
                    return Ok(Err(INTERNAL));
                }
                Response::Error(ErrorCode::TooLarge) => {
                    self.counts.service_errors += 1;
                    return Ok(Err(TOO_LARGE));
                }
                Response::Error(ErrorCode::Busy) if waited < PATIENCE => {
                    self.look_for_ctrl_c()?;
                    self.around.clock.sleep(wait);
                    waited += wait;
                    wait = (wait * 2).min(LONGEST_WAIT);
                }
                other => return Err(Stop::Failed(unexpected(other))),
            }
        }
    }

    fn report(&mut self, path: WinPath, report: ScanReport) {
        // A file that was not examined used no source: it says nothing of them.
        if report.not_examined.is_none() {
            let used = [report.hash_lists, report.yara_rules];
            let before = self.counts.sources.unwrap_or([(false, true); 2]);
            self.counts.sources = Some([0, 1].map(|source| {
                (
                    before[source].0 | used[source],
                    before[source].1 & used[source],
                )
            }));
        }
        let found = report.known.is_some() || !report.yara.is_empty();
        let report = output::scanned(path, report);
        self.counts.found += u64::from(found);
        match &report.not_examined {
            Some(why) => self.count_reason(&why.reason),
            None => self.counts.examined += 1,
        }
        if !found && report.not_examined.is_none() && !self.options.all {
            return;
        }
        if self.json {
            self.out.data(&report);
            return;
        }
        let mut path = named(&report.path.text);
        // No name of a file holds a colon followed by a space, so none can pass for this.
        if let Some(read) = &report.read_path {
            path = format!("{path}: read as {}", named(read));
        }
        if found {
            let mut what = Vec::new();
            if let Some(known) = &report.known {
                let name = known.name.as_deref().unwrap_or("(no name)");
                let source = match known.source {
                    "defender" => "Microsoft Defender",
                    _ => "list of known malware",
                };
                what.push(format!("known malware {} ({source})", named(name)));
            }
            for rule in &report.yara {
                let by = rule.author.as_ref().map(|by| format!(" by {}", named(by)));
                let name = named(&rule.rule);
                what.push(format!(
                    "matches the YARA rule {name}{}",
                    by.unwrap_or_default()
                ));
            }
            self.line(&format!("{path}: {}", what.join("; ")));
            if let Some(finding) = report.finding {
                self.line(&format!("  finding {finding}: tripwarden show {finding}"));
            }
        }
        match &report.not_examined {
            Some(why) => self.name(&format!("{path}: not examined: {}", named(&why.reason))),
            None if !found => self.line(&format!("{path}: nothing found")),
            None => {}
        }
    }

    fn count_reason(&mut self, reason: &str) {
        self.counts.not_examined += 1;
        let reasons = &mut self.counts.reasons;
        let reason = if reasons.len() < REASONS || reasons.contains_key(reason) {
            reason
        } else {
            "other reasons"
        };
        *reasons.entry(reason.to_owned()).or_default() += 1;
    }

    /// A file that was not sent, or that the service did not take.
    fn not_examined(&mut self, path: WinPath, why: &'static str, reason: String) {
        self.count_reason(&reason);
        if self.json {
            self.out.data(&output::not_sent(path, why, reason));
        } else {
            let line = format!("{}: not examined: {}", named(&path.text), named(&reason));
            self.name(&line);
        }
    }

    fn not_listed(&mut self, path: WinPath, (why, reason): paths::Refusal) {
        self.counts.folders_not_listed += 1;
        if self.json {
            self.out.data(&output::folder(path, why));
        } else {
            self.name(&format!(
                "{}: folder not listed: {reason}",
                named(&path.text)
            ));
        }
    }

    /// Writes the line of one that was not examined, unless there were too many of them.
    fn name(&mut self, line: &str) {
        if self.counts.named < NAMED {
            self.line(line);
        }
        self.counts.named += 1;
    }

    fn line(&mut self, text: &str) {
        self.out.bytes(Ok(format!("{text}\n").into_bytes()));
    }

    /// The counts, and the code to end with.
    fn end(mut self, stop: Option<Stop>) -> Result<Exit, Failure> {
        let exit = self.exit(&stop);
        if self.json {
            self.ended(&stop);
        } else {
            self.summary(&stop);
        }
        match stop {
            Some(Stop::Failed(mut failure)) => {
                // The error is still told: the code says what was found before it.
                if exit == Exit::Found {
                    failure.exit = Exit::Found;
                }
                Err(failure)
            }
            _ => Ok(exit),
        }
    }

    /// The code of a scan that did not fail.
    fn exit(&self, stop: &Option<Stop>) -> Exit {
        let counts = &self.counts;
        let nothing_compared = counts
            .sources
            .is_some_and(|sources| sources.iter().all(|&(some, _)| !some));
        let limit_reached = counts.cut || matches!(stop, Some(Stop::Limit));
        let incomplete = counts.not_examined > 0
            || counts.folders_not_listed > 0
            || limit_reached
            || nothing_compared
            || counts.examined == 0;
        if self.options.fail_on_found && counts.found > 0 {
            Exit::Found
        } else if matches!(stop, Some(Stop::Interrupted)) {
            Exit::Failed
        } else if self.options.fail_on_found && incomplete {
            Exit::CheckIncomplete
        } else if !self.options.fail_on_found && (counts.missed_named || counts.service_errors > 0)
        {
            // Without a verdict, what was named and not looked at is still not done.
            Exit::Failed
        } else if limit_reached {
            // Asked for or not, the rest was not looked at.
            Exit::CheckIncomplete
        } else {
            Exit::Done
        }
    }

    fn ended(&mut self, stop: &Option<Stop>) {
        let counts = &self.counts;
        let reasons = counts.reasons.iter();
        self.out.data(&Ended {
            event: "ended",
            examined: counts.examined,
            found: counts.found,
            not_examined: counts.not_examined,
            reasons: reasons
                .map(|(reason, &count)| Reason { reason, count })
                .collect(),
            folders_not_listed: counts.folders_not_listed,
            folders_not_entered: counts.folders_not_entered,
            links_not_followed: counts.links_not_followed,
            limit: self.options.limit,
            stopped_by: stop.as_ref().map(|stop| match stop {
                Stop::Limit => "limit",
                Stop::Interrupted => "interrupted",
                Stop::Failed(_) => "error",
            }),
            sources: counts
                .sources
                .map(|[(_, hash_lists), (_, yara_rules)]| Sources {
                    hash_lists,
                    yara_rules,
                }),
        });
    }

    fn summary(&mut self, stop: &Option<Stop>) {
        let counts = std::mem::take(&mut self.counts);
        let unnamed = counts.named.saturating_sub(NAMED);
        if unnamed > 0 {
            self.line(&format!(
                "And {unnamed} more not examined: see them with --json."
            ));
        }
        let files = if counts.examined == 1 {
            "file"
        } else {
            "files"
        };
        self.line(&format!(
            "{} {files} examined, {} with something found, {} not examined.",
            counts.examined, counts.found, counts.not_examined
        ));
        if !counts.reasons.is_empty() {
            self.line("Not examined, and why:");
            for (reason, count) in &counts.reasons {
                self.line(&format!("  {count}  {}", named(reason)));
            }
        }
        for (what, count) in [
            ("Folders not listed", counts.folders_not_listed),
            ("Links not followed", counts.links_not_followed),
            (
                "Folders inside not entered, for lack of --recursive",
                counts.folders_not_entered,
            ),
        ] {
            if count > 0 {
                self.line(&format!("{what}: {count}"));
            }
        }
        match stop {
            Some(Stop::Limit) if counts.files >= self.options.limit => self.line(&format!(
                "Stopped at the limit of {} files: the rest was not looked at. Raise it with \
                 --limit.",
                self.options.limit
            )),
            Some(Stop::Limit) => self.line(&format!(
                "Stopped at the limit of {FOLDERS} folders: the rest was not looked at."
            )),
            Some(Stop::Interrupted) => self.line("Interrupted: the rest was not looked at."),
            Some(Stop::Failed(_)) => self.line("Stopped: the rest was not looked at."),
            None => {}
        }
        let Some(sources) = counts.sources else {
            if counts.examined == 0 {
                self.line(if counts.not_examined == 0 {
                    "Nothing was examined."
                } else {
                    "No file was examined in full."
                });
            }
            return;
        };
        if sources.iter().all(|&(some, _)| !some) {
            self.line(
                "Nothing was compared: the lists of known malware and the YARA rules were not used.",
            );
            return;
        }
        let names = ["the lists of known malware", "the YARA rules"];
        let always: Vec<&str> = names
            .into_iter()
            .zip(sources)
            .filter_map(|(name, (_, always))| always.then_some(name))
            .collect();
        let partly = sources.iter().any(|&(some, always)| some && !always);
        let mut with = if always.is_empty() {
            "Compared only for part of the files".to_owned()
        } else {
            format!("Compared with: {}", always.join(", "))
        };
        if partly && !always.is_empty() {
            with.push_str("; the rest only for part of the files");
        }
        self.line(&format!("{with}."));
        if counts.found == 0 {
            self.line(if counts.examined > 0 {
                "Nothing found."
            } else {
                "No file was examined in full."
            });
        }
    }
}

/// The names of a folder, only if it can be found plain both before and after it is opened:
/// anyone may have put a link in its place since it was found. What can still happen is a change
/// undone between the two looks, which only a handle held by the host would see.
fn open<'a>(tree: &'a dyn Tree, folder: &str, below: usize) -> Result<Entries<'a>, paths::Refusal> {
    paths::sendable(&WinPath::new(folder))?;
    plain(tree, folder, below)?;
    let entries = tree.list(folder).map_err(|_| CANNOT_LIST)?;
    plain(tree, folder, below)?;
    Ok(entries)
}

/// Whether a folder, and those that lead to it from the named one, are still folders of this
/// computer: a link in the place of any of them would lead the walk elsewhere.
fn plain(tree: &dyn Tree, folder: &str, below: usize) -> Result<(), paths::Refusal> {
    if tree.on_network(folder) {
        return Err(paths::NETWORK);
    }
    let mut path = folder;
    for _ in 0..=below {
        match tree.kind(path) {
            Ok(NodeKind::Folder) => {}
            Ok(_) => return Err(CHANGED),
            Err(_) => return Err(CANNOT_LIST),
        }
        path = paths::parent(path);
    }
    Ok(())
}

/// Text from the PC as a line of `scan` writes it.
fn named(text: &str) -> String {
    shown(text, NAME_CHARS)
}

const REPARSE: paths::Refusal = (
    "reparse_point",
    "Windows marks it as leading elsewhere or as kept elsewhere",
);
const REFUSED_PATH: paths::Refusal = (
    "refused_path",
    "the service does not read a path written like this",
);
const INTERNAL: paths::Refusal = (
    "internal_error",
    "the service met an internal error with it: see its log",
);
const TOO_LARGE: paths::Refusal = (
    "too_large_answer",
    "what the service has to say of it is too large to be sent",
);
const CANNOT_LIST: paths::Refusal = ("cannot_list", "it cannot be listed");
const CHANGED: paths::Refusal = (
    "changed",
    "it is no longer the folder that was found: not entered",
);
const NOT_A_FILE: paths::Refusal = ("not_a_file", "it is not a file that can be read");

#[derive(Serialize)]
struct Ended<'a> {
    event: &'static str,
    examined: u64,
    found: u64,
    not_examined: u64,
    reasons: Vec<Reason<'a>>,
    folders_not_listed: u64,
    folders_not_entered: u64,
    links_not_followed: u64,
    limit: u64,
    stopped_by: Option<&'static str>,
    sources: Option<Sources>,
}

#[derive(Serialize)]
struct Reason<'a> {
    reason: &'a str,
    count: u64,
}

#[derive(Serialize)]
struct Sources {
    hash_lists: bool,
    yara_rules: bool,
}
