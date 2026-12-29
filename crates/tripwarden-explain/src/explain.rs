//! What a finding means, in the reader's language.

use std::collections::{HashMap, HashSet};

use serde::Serialize;
use tripwarden_core::{
    Action, AutostartEntry, AutostartKind, Browser, BrowserExtension, BrowserShortcut, Change,
    Clue, ExclusionKind, ExtensionSource, FileFacts, Finding, HostsEntry, Level, ProcessKey,
    Program, ProxyKind, ProxySetting, RuleId, Signature, Subject, Timestamp, Unexamined, UserScope,
    Weight, WinPath,
};

use crate::clean::CUT;
use crate::redact::{INPUT_CHARS, Placeholders, Redactor, hands_address_to_script_host};
use crate::texts::{Texts, fill, texts};

const NAME_CHARS: usize = 60;
const PATH_CHARS: usize = 260;
const COMMAND_CHARS: usize = 1_000;
const SUMMARY_CLUES: usize = 3;
const TIMELINE_LINES: usize = 20;
const SECTIONS: usize = 30;
const DAY_MS: i64 = 86_400_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Language {
    Italian,
    English,
}

/// What the caller knows about the reader. The names are removed from the
/// explanation; an empty one means it is not known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Context {
    pub user_name: String,
    pub computer_name: String,
    pub now: Timestamp,
    /// Local time minus UTC.
    pub utc_offset_minutes: i32,
    pub language: Language,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Explanation {
    pub level: Level,
    pub title: String,
    /// When the latest clue with a known time happened.
    pub when: String,
    pub summary: String,
    pub timeline: Vec<Moment>,
    pub details: Vec<Section>,
    pub actions: Vec<ActionText>,
}

/// One line of the timeline; `time` is empty on the line that counts the lines
/// left out.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Moment {
    pub time: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Section {
    pub title: String,
    pub lines: Vec<Line>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Line {
    pub label: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ActionText {
    /// Which action of [`Finding::actions`] this describes. The action itself
    /// is not copied here: it holds real paths, commands and names.
    pub action: usize,
    /// The redacted description, which is what the reader sees.
    pub text: String,
}

/// What each clue of `finding` says, in the order of [`Finding::clues`], without personal data. The
/// timeline of [`explain`] follows time instead, and tells what is repeated once.
pub fn clue_sentences(finding: &Finding, context: &Context) -> Vec<String> {
    let writer = Writer::new(finding, context);
    let clues = finding.clues.iter();
    clues.map(|clue| sentence(&writer.clause(clue))).collect()
}

/// When something happened, in the words that [`explain`] uses.
pub fn when(at: Timestamp, context: &Context) -> String {
    let texts = texts(context.language);
    let offset = context.utc_offset_minutes;
    let (day, ms) = local(at, offset);
    let (today, _) = local(context.now, offset);
    let time = format!("{:02}:{:02}", ms / 3_600_000, ms / 60_000 % 60);
    match today - day {
        0 => fill(&texts.time.today, &[("time", &time)]),
        1 => fill(&texts.time.yesterday, &[("time", &time)]),
        _ => date(texts, day, &time),
    }
}

fn date(texts: &Texts, days: i64, time: &str) -> String {
    let (year, month, day) = civil_date(days);
    fill(
        &texts.time.date,
        &[
            ("day", &format!("{day:02}")),
            ("month", &format!("{month:02}")),
            ("year", &year.to_string()),
            ("time", time),
        ],
    )
}

/// Explains `finding` without personal data.
pub fn explain(finding: &Finding, context: &Context) -> Explanation {
    let writer = Writer::new(finding, context);
    let texts = writer.texts;

    // In the order they happened; what a check found has no time and goes last.
    let mut clues: Vec<(&Clue, String)> = finding
        .clues
        .iter()
        .map(|clue| (clue, writer.clause(clue)))
        .collect();
    clues.sort_by_key(|(clue, _)| (!is_dated(clue), clue.at));
    let latest = clues
        .iter()
        .filter(|(clue, _)| is_dated(clue))
        .map(|(clue, _)| clue.at)
        .max();

    let level = match finding.level {
        Level::Info => &texts.levels.info,
        Level::Review => &texts.levels.review,
        Level::High => &texts.levels.high,
    };
    Explanation {
        level: finding.level,
        title: level.clone(),
        when: latest.map_or_else(|| texts.details.unknown.clone(), |at| when(at, context)),
        summary: writer.summary(&clues),
        timeline: writer.timeline(&clues, latest),
        details: writer.details(),
        actions: finding
            .actions
            .iter()
            .enumerate()
            .map(|(position, action)| ActionText {
                action: position,
                text: writer.action(action),
            })
            .collect(),
    }
}

/// A product name, the same in every language.
fn browser_name(browser: Browser) -> &'static str {
    match browser {
        Browser::Chrome => "Chrome",
        Browser::Edge => "Edge",
        Browser::Firefox => "Firefox",
    }
}

fn is_dated(clue: &Clue) -> bool {
    clue.change != Some(Change::Present)
}

/// A finished sentence: capital first letter and a full stop.
fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    let mut out: String = chars
        .next()
        .map(|c| c.to_uppercase().collect())
        .unwrap_or_default();
    out.push_str(chars.as_str());
    if !out.ends_with('.') {
        out.push('.');
    }
    out
}

/// A value cannot close the quotation around it and add its own sentence.
fn unquote(text: String) -> String {
    text.replace(['“', '”'], "\"")
}

/// Day number since 1970-01-01 and milliseconds into that day, in local time.
fn local(at: Timestamp, offset_minutes: i32) -> (i64, i64) {
    let ms = at.0.saturating_add(i64::from(offset_minutes) * 60_000);
    (ms.div_euclid(DAY_MS), ms.rem_euclid(DAY_MS))
}

/// Year, month and day of a day number, in the Gregorian calendar.
fn civil_date(days: i64) -> (i64, i64, i64) {
    // Counted from 0000-03-01, so that the leap day ends the year.
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = (shifted_month + 2) % 12 + 1;
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

struct Writer<'a> {
    finding: &'a Finding,
    context: &'a Context,
    texts: &'static Texts,
    redactor: Redactor,
}

impl<'a> Writer<'a> {
    fn new(finding: &'a Finding, context: &'a Context) -> Self {
        let texts = texts(context.language);
        let p = &texts.placeholders;
        let redactor = Redactor::new(
            &context.user_name,
            &context.computer_name,
            Placeholders {
                user: p.user.clone(),
                computer: p.computer.clone(),
                email: p.email.clone(),
                address: p.address.clone(),
                secret: p.secret.clone(),
                encoded: p.encoded.clone(),
            },
        );
        Self {
            finding,
            context,
            texts,
            redactor,
        }
    }

    // Text that comes from events.

    fn name(&self, text: &str) -> String {
        unquote(self.redactor.safe_path(text, NAME_CHARS))
    }

    fn path_text(&self, text: &str) -> String {
        unquote(self.redactor.safe_path(text, PATH_CHARS))
    }

    fn path(&self, path: &WinPath) -> String {
        let shown = self.or_unknown(self.path_text(&path.text));
        if path.lossy {
            fill(&self.texts.details.altered_path, &[("path", &shown)])
        } else {
            shown
        }
    }

    fn command(&self, text: &str) -> String {
        self.or_unknown(unquote(self.redactor.safe(text, COMMAND_CHARS)))
    }

    fn exclusion_value(&self, kind: ExclusionKind, value: &str) -> String {
        match kind {
            ExclusionKind::Extension if !value.is_empty() => {
                let shown = self.name(value);
                if shown.starts_with(['.', '*']) {
                    shown
                } else {
                    format!(".{shown}")
                }
            }
            _ => self.path_text(value),
        }
    }

    fn or_unknown(&self, text: String) -> String {
        if text.is_empty() {
            self.texts.details.unknown.clone()
        } else {
            text
        }
    }

    // Programs.

    fn program(&self, process: ProcessKey) -> Option<&Program> {
        self.finding.programs.iter().find(|p| p.process == process)
    }

    /// The file name of a path. The whole path is redacted first, so that a
    /// user folder is still recognised as one.
    fn file_name(&self, path: &WinPath) -> Option<String> {
        // The end of a path that is not read whole is not its file name.
        if path.text.chars().nth(INPUT_CHARS).is_some() {
            return None;
        }
        let redacted = self.redactor.safe_path(&path.text, usize::MAX);
        WinPath::new(redacted).file_name().map(|n| self.name(n))
    }

    fn process_name(&self, process: ProcessKey) -> Option<String> {
        self.file_name(self.program(process)?.image.as_ref()?)
    }

    fn subject_name(&self, subject: &Subject) -> Option<String> {
        match subject {
            Subject::Process(process) => self.process_name(*process),
            Subject::File(path) => self.file_name(path),
            Subject::Autostart(entry) => self.file_name(entry.target.as_ref()?),
            Subject::Exclusion { .. }
            | Subject::Defender
            | Subject::Tripwarden
            | Subject::Extension(_)
            | Subject::Hosts(_)
            | Subject::HostsUnread(_)
            | Subject::FolderUnread { .. }
            | Subject::Shortcut(_) => None,
            Subject::Proxy(proxy) => self.file_name(proxy.local_program.as_ref()?),
        }
    }

    // Sentences.

    /// What a clue says, with no capital and no full stop.
    fn clause(&self, clue: &Clue) -> String {
        let t = &self.texts.clues;
        let present = !is_dated(clue);
        let pick = |added, found| if present { found } else { added };
        let detail = clue.detail.as_deref().map(|d| match clue.rule {
            // An address may carry a key.
            RuleId::BrowserShortcut => unquote(self.redactor.safe(d, NAME_CHARS)),
            _ => self.name(d),
        });
        let detail = detail.filter(|d| !d.is_empty());
        let parent = match clue.subject {
            Subject::Process(process) => self
                .program(process)
                .and_then(|p| p.parent)
                .and_then(|p| self.process_name(p)),
            _ => None,
        };
        let template = match clue.rule {
            RuleId::DefenderWeakened | RuleId::DefenderNarrowExclusion => match &clue.subject {
                Subject::Exclusion { kind, .. } => match kind {
                    ExclusionKind::Path => pick(&t.exclusion_path_added, &t.exclusion_path_present),
                    ExclusionKind::Extension => {
                        pick(&t.exclusion_extension_added, &t.exclusion_extension_present)
                    }
                    ExclusionKind::Process => {
                        pick(&t.exclusion_process_added, &t.exclusion_process_present)
                    }
                },
                _ => &t.defender_off,
            },
            RuleId::KnownMalware if detail.is_some() => &t.known_malware_named,
            RuleId::KnownMalware => &t.known_malware,
            RuleId::SystemNameImitation => &t.system_name_imitation,
            RuleId::DocumentSpawnsInterpreter => &t.document_spawns_interpreter,
            // The one rule covers two cases, told apart by the command.
            RuleId::AutostartHiddenInterpreter => match &clue.subject {
                Subject::Autostart(entry) if hands_address_to_script_host(&entry.command) => {
                    pick(&t.autostart_address_added, &t.autostart_address_present)
                }
                _ => pick(&t.autostart_hidden_added, &t.autostart_hidden_present),
            },
            RuleId::AbusedWindowsTool => &t.abused_windows_tool,
            RuleId::AutostartUnsigned => {
                pick(&t.autostart_unsigned_added, &t.autostart_unsigned_present)
            }
            RuleId::SuspiciousPowershell if parent.is_some() => &t.suspicious_powershell_from,
            RuleId::SuspiciousPowershell => &t.suspicious_powershell,
            RuleId::YaraMatch => &t.yara_match,
            RuleId::UnsignedUnusualFolder => &t.unsigned_unusual_folder,
            RuleId::RecurringDetection => &t.recurring_detection,
            RuleId::OutsideExtension => match &clue.subject {
                Subject::Extension(extension) if extension.source == ExtensionSource::Policy => {
                    pick(&t.extension_policy_added, &t.extension_policy_present)
                }
                _ => pick(&t.extension_outside_added, &t.extension_outside_present),
            },
            RuleId::UnsignedProxy => match &clue.subject {
                Subject::Proxy(proxy) if proxy.kind == ProxyKind::Script => {
                    pick(&t.proxy_script_added, &t.proxy_script_present)
                }
                _ => pick(&t.proxy_server_added, &t.proxy_server_present),
            },
            RuleId::HostsRedirect => match &clue.subject {
                Subject::Hosts(line) if line.blocks() => {
                    pick(&t.hosts_blocked_added, &t.hosts_blocked_present)
                }
                _ => pick(&t.hosts_redirect_added, &t.hosts_redirect_present),
            },
            // The reason is an option or an address, told apart by the dashes of the first.
            RuleId::BrowserShortcut => {
                if clue.detail.as_deref().is_some_and(|d| d.starts_with("--")) {
                    pick(&t.shortcut_option_added, &t.shortcut_option_present)
                } else {
                    pick(&t.shortcut_address_added, &t.shortcut_address_present)
                }
            }
            RuleId::UnreadHosts => match clue.subject {
                Subject::HostsUnread(Unexamined::TooLarge) => &t.hosts_too_large,
                Subject::HostsUnread(Unexamined::Held) => &t.hosts_held,
                _ => &t.hosts_unreadable,
            },
            RuleId::UnreadFolder => match clue.subject {
                Subject::FolderUnread {
                    reason: Unexamined::TooLarge,
                    ..
                } => &t.folder_too_full,
                Subject::FolderUnread {
                    reason: Unexamined::Held,
                    ..
                } => &t.folder_held,
                _ => &t.folder_unreadable,
            },
            RuleId::FindingsFlood => &t.findings_flood,
            RuleId::UnexaminedProgram => match clue.subject {
                Subject::Autostart(_) => pick(
                    &t.unexamined_autostart_added,
                    &t.unexamined_autostart_present,
                ),
                _ => &t.unexamined_program,
            },
        };

        let program = self.subject_name(&clue.subject);
        let value = match &clue.subject {
            Subject::Exclusion { kind, value } => self.exclusion_value(*kind, value),
            Subject::Extension(extension) => self.name(&extension.id),
            Subject::Hosts(line) => self.name(&line.host),
            Subject::FolderUnread { location, .. } => self.path(location),
            _ => String::new(),
        };
        let browser = match &clue.subject {
            Subject::Extension(extension) => browser_name(extension.browser),
            _ => "",
        };
        let name = match &clue.subject {
            Subject::Autostart(entry) => self.name(&entry.name),
            Subject::Shortcut(shortcut) => self.file_name(&shortcut.path).unwrap_or_default(),
            _ => String::new(),
        };

        // What is not known is said in words, without quotation marks.
        let mut template = template.clone();
        for (missing, quoted, instead) in [
            (program.is_none(), "“{program}”", &t.unknown_program),
            (parent.is_none(), "“{parent}”", &t.unknown_program),
            (detail.is_none(), "“{detail}”", &t.unknown_threat),
        ] {
            if missing {
                template = template.replace(quoted, instead);
            }
        }
        fill(
            &template,
            &[
                ("program", &program.unwrap_or_default()),
                ("parent", &parent.unwrap_or_default()),
                ("detail", &detail.unwrap_or_default()),
                ("value", &self.or_unknown(value)),
                ("name", &self.or_unknown(name)),
                ("browser", browser),
            ],
        )
    }

    fn elapsed(&self, ms: i64) -> String {
        let t = &self.texts.time;
        let seconds = ms.unsigned_abs() / 1_000;
        let (unit, count) = match seconds {
            0..120 => (&t.seconds, seconds),
            120..7_200 => (&t.minutes, seconds / 60),
            7_200..172_800 => (&t.hours, seconds / 3_600),
            _ => (&t.days, seconds / 86_400),
        };
        unit.of(count)
    }

    /// The strongest clues, told in the order they happened.
    fn summary(&self, clues: &[(&Clue, String)]) -> String {
        let joining = &self.texts.joining;
        // A repeated clue counts once, with the greatest weight it has.
        let mut at = HashMap::new();
        let mut distinct: Vec<&(&Clue, String)> = Vec::new();
        let mut weights: Vec<Weight> = Vec::new();
        for entry @ (clue, clause) in clues {
            let i = *at
                .entry((clue.rule, clause.as_str()))
                .or_insert(distinct.len());
            if i == distinct.len() {
                distinct.push(entry);
                weights.push(clue.weight);
            } else {
                weights[i] = weights[i].max(clue.weight);
            }
        }
        let mut chosen: Vec<usize> = (0..distinct.len()).collect();
        chosen.sort_by_key(|&i| std::cmp::Reverse(weights[i]));
        chosen.truncate(SUMMARY_CLUES);
        chosen.sort_unstable();

        let mut sentences = Vec::new();
        let mut previous: Option<Timestamp> = None;
        for &i in &chosen {
            let (clue, clause) = distinct[i];
            let text = match previous {
                None => clause.clone(),
                Some(before) => match clue.at.0.checked_sub(before.0) {
                    Some(ms @ 0..) if is_dated(clue) => {
                        let template = if ms < 1_000 {
                            &joining.right_after
                        } else {
                            &joining.later
                        };
                        let elapsed = self.elapsed(ms);
                        fill(template, &[("elapsed", &elapsed), ("clause", clause)])
                    }
                    _ => fill(&joining.also, &[("clause", clause)]),
                },
            };
            sentences.push(sentence(&text));
            previous = Some(clue.at);
        }
        let left_out = distinct.len() - chosen.len();
        if left_out > 0 {
            sentences.push(joining.more_clues.of(left_out as u64));
        }
        let programs = &self.finding.programs;
        let unattributed = !programs.is_empty()
            && programs.iter().all(|p| p.suspected)
            && clues.iter().any(|(clue, _)| {
                matches!(
                    clue.subject,
                    Subject::Exclusion { .. }
                        | Subject::Autostart(_)
                        | Subject::Defender
                        | Subject::Extension(_)
                        | Subject::Proxy(_)
                        | Subject::Hosts(_)
                        | Subject::HostsUnread(_)
                        | Subject::FolderUnread { .. }
                        | Subject::Shortcut(_)
                        | Subject::Tripwarden
                )
            });
        if unattributed {
            sentences.push(joining.suspected.clone());
        }
        sentences.join(" ")
    }

    // Times.

    fn timeline(&self, clues: &[(&Clue, String)], latest: Option<Timestamp>) -> Vec<Moment> {
        let offset = self.context.utc_offset_minutes;
        let latest_day = latest.map(|at| local(at, offset).0);
        let mut seen = HashSet::new();
        let mut lines = Vec::new();
        for (clue, clause) in clues {
            let moment = if is_dated(clue) {
                let (day, ms) = local(clue.at, offset);
                let seconds = ms / 1_000;
                let time = format!(
                    "{:02}:{:02}:{:02}",
                    seconds / 3_600,
                    seconds / 60 % 60,
                    seconds % 60
                );
                Moment {
                    time: if Some(day) == latest_day {
                        time
                    } else {
                        date(self.texts, day, &time)
                    },
                    text: sentence(clause),
                }
            } else {
                let found = &self.texts.joining.found_by_check;
                Moment {
                    time: self.texts.details.unknown.clone(),
                    text: sentence(&format!("{clause} ({found})")),
                }
            };
            if seen.insert((moment.time.clone(), moment.text.clone())) {
                lines.push(moment);
            }
        }
        if lines.len() > TIMELINE_LINES {
            let omitted = (lines.len() - TIMELINE_LINES) as u64;
            lines.truncate(TIMELINE_LINES);
            lines.push(Moment {
                time: String::new(),
                text: self.texts.details.omitted.of(omitted),
            });
        }
        lines
    }

    // Details.

    fn line(label: &str, value: impl Into<String>) -> Line {
        Line {
            label: label.to_string(),
            value: value.into(),
        }
    }

    /// Where a file behind a link is: an action takes it from there.
    fn real_path_line(&self, facts: Option<&FileFacts>) -> Option<Line> {
        let real = facts?.real_path.as_deref()?;
        Some(Self::line(&self.texts.details.real_path, self.path(real)))
    }

    /// That the facts are from the last time the file was read, before those facts.
    fn unreadable_now_line(&self, facts: Option<&FileFacts>) -> Option<Line> {
        let d = &self.texts.details;
        let why = match facts?.unreadable_now()? {
            Unexamined::TooLarge => &d.unreadable_now_too_large,
            Unexamined::Held => &d.unreadable_now_held,
            Unexamined::Unreadable => &d.unreadable_now_failed,
        };
        Some(Self::line(&d.unreadable_now, why))
    }

    fn fact_lines(&self, facts: Option<&FileFacts>) -> [Line; 4] {
        let d = &self.texts.details;
        let yes_no = |known: Option<bool>| match known {
            Some(true) => &d.yes,
            Some(false) => &d.no,
            None => &d.unknown,
        };
        let signature = match facts.and_then(|f| f.signature.as_ref()) {
            Some(Signature::Microsoft) => d.signature_microsoft.clone(),
            Some(Signature::Trusted { signer }) => {
                let signer = self.or_unknown(self.name(signer));
                fill(&d.signature_trusted, &[("signer", &signer)])
            }
            Some(Signature::Invalid) => d.signature_invalid.clone(),
            Some(Signature::Unsigned) => d.signature_unsigned.clone(),
            None => d.unknown.clone(),
        };
        // Our own computation, not text from an event: shown whole.
        let hash = facts.and_then(|f| f.sha256);
        [
            Self::line(&d.signature, signature),
            Self::line(
                &d.hash,
                hash.map_or_else(|| d.unknown.clone(), |h| h.to_string()),
            ),
            Self::line(
                &d.from_internet,
                yes_no(facts.and_then(|f| f.from_internet)),
            ),
            Self::line(&d.hidden, yes_no(facts.and_then(|f| f.hidden))),
        ]
    }

    /// How much of a command line is not shown: what was not kept of it, and what
    /// [`command`](Self::command) leaves out.
    fn omitted_line(&self, program: &Program) -> Option<Line> {
        let line = program.command_line.as_deref()?;
        let chars = |text: &str| text.chars().count();
        let shown = self.redactor.safe(line, COMMAND_CHARS);
        let mut omitted = program.command_omitted as usize;
        // The program can write the sign itself: a whole line is as long without a limit.
        if shown.contains(CUT) {
            let whole = self.redactor.safe(line, usize::MAX);
            if whole != shown {
                omitted += (chars(&whole) + chars(CUT)).saturating_sub(chars(&shown));
            }
        }
        (omitted > 0).then(|| Self::line(&self.texts.details.command_omitted, omitted.to_string()))
    }

    fn program_section(&self, program: &Program) -> Section {
        let d = &self.texts.details;
        let unknown = || d.unknown.clone();
        let parent = program.parent.map_or_else(unknown, |parent| {
            self.process_name(parent)
                .unwrap_or_else(|| format!("{} {}", d.process, parent.pid))
        });
        let mut lines = vec![
            Self::line(
                &d.path,
                program
                    .image
                    .as_ref()
                    .map_or_else(unknown, |p| self.path(p)),
            ),
            Self::line(
                &d.command,
                program
                    .command_line
                    .as_deref()
                    .map_or_else(unknown, |c| self.command(c)),
            ),
            Self::line(&d.process, program.process.pid.to_string()),
            Self::line(&d.parent, parent),
        ];
        // Right after the line it is about.
        if let Some(omitted) = self.omitted_line(program) {
            lines.insert(2, omitted);
        }
        lines.extend(self.unreadable_now_line(program.facts.as_ref()));
        lines.extend(self.real_path_line(program.facts.as_ref()));
        lines.extend(self.fact_lines(program.facts.as_ref()));
        let title = if program.suspected {
            &d.program_suspected
        } else {
            &d.program
        };
        Section {
            title: title.clone(),
            lines,
        }
    }

    fn file_section(&self, path: &WinPath, facts: Option<&FileFacts>) -> Section {
        let d = &self.texts.details;
        let mut lines = vec![Self::line(&d.path, self.path(path))];
        lines.extend(self.unreadable_now_line(facts));
        lines.extend(self.real_path_line(facts));
        lines.extend(self.fact_lines(facts));
        Section {
            title: d.file.clone(),
            lines,
        }
    }

    fn autostart_section(&self, entry: &AutostartEntry) -> Section {
        let d = &self.texts.details;
        let place = match entry.kind {
            AutostartKind::RunKey => &d.place_run_key,
            AutostartKind::StartupFolder => &d.place_startup_folder,
            AutostartKind::ScheduledTask => &d.place_scheduled_task,
            AutostartKind::Service => &d.place_service,
            AutostartKind::WmiSubscription => &d.place_wmi_subscription,
            AutostartKind::Winlogon => &d.place_winlogon,
        };
        let full_name = format!(
            "{}\\{}",
            self.or_unknown(self.path_text(&entry.location)),
            self.or_unknown(self.name(&entry.name))
        );
        let target = entry.target.as_ref();
        Section {
            title: d.autostart.clone(),
            lines: vec![
                Self::line(&d.autostart_place, place.as_str()),
                Self::line(&d.autostart, full_name),
                Self::line(&d.command, self.command(&entry.command)),
                Self::line(
                    &d.autostart_target,
                    target.map_or_else(|| d.unknown.clone(), |p| self.path(p)),
                ),
            ],
        }
    }

    fn exclusion_section(&self, kind: ExclusionKind, value: &str) -> Section {
        let d = &self.texts.details;
        let label = match kind {
            ExclusionKind::Extension => &d.file,
            ExclusionKind::Path | ExclusionKind::Process => &d.path,
        };
        let value = self.or_unknown(self.exclusion_value(kind, value));
        Section {
            title: d.exclusion.clone(),
            lines: vec![Self::line(label, value)],
        }
    }

    /// Whom a setting is for. Which user is personal data, and is not said.
    fn scope_line(&self, scope: &UserScope) -> Line {
        let d = &self.texts.details;
        let whom = match scope {
            UserScope::Machine => &d.whole_pc,
            UserScope::User(_) => &d.one_user,
        };
        Self::line(&d.applies_to, whom.as_str())
    }

    fn extension_section(&self, extension: &BrowserExtension) -> Section {
        let d = &self.texts.details;
        let source = match extension.source {
            ExtensionSource::Policy => &d.source_policy,
            ExtensionSource::Registry => &d.source_registry,
            ExtensionSource::File => &d.source_file,
        };
        let url = extension.update_url.as_deref();
        Section {
            title: d.extension.clone(),
            lines: vec![
                Self::line(&d.browser, browser_name(extension.browser)),
                Self::line(&d.identifier, self.or_unknown(self.name(&extension.id))),
                Self::line(&d.installed_by, source.as_str()),
                Self::line(
                    &d.update_address,
                    url.map_or_else(|| d.unknown.clone(), |url| self.command(url)),
                ),
                self.scope_line(&extension.scope),
            ],
        }
    }

    fn proxy_section(&self, proxy: &ProxySetting) -> Section {
        let d = &self.texts.details;
        let kind = match proxy.kind {
            ProxyKind::Server => &d.proxy_server,
            ProxyKind::Script => &d.proxy_script,
        };
        let program = proxy.local_program.as_ref();
        Section {
            title: d.proxy.clone(),
            lines: vec![
                Self::line(&d.proxy_kind, kind.as_str()),
                Self::line(&d.proxy_value, self.command(&proxy.value)),
                Self::line(
                    &d.served_by,
                    program.map_or_else(|| d.unknown.clone(), |p| self.path(p)),
                ),
                self.scope_line(&proxy.scope),
            ],
        }
    }

    fn hosts_section(&self, line: &HostsEntry) -> Section {
        let d = &self.texts.details;
        Section {
            title: d.hosts_line.clone(),
            lines: vec![
                Self::line(&d.host_name, self.or_unknown(self.name(&line.host))),
                Self::line(&d.sent_to, self.command(&line.address)),
            ],
        }
    }

    fn shortcut_section(&self, shortcut: &BrowserShortcut) -> Section {
        let d = &self.texts.details;
        Section {
            title: d.shortcut.clone(),
            lines: vec![
                Self::line(&d.shortcut_file, self.path(&shortcut.path)),
                Self::line(&d.autostart_target, self.path(&shortcut.target)),
                Self::line(&d.command, self.command(&shortcut.arguments)),
                self.scope_line(&shortcut.scope),
            ],
        }
    }

    /// The names the sources gave to what the clues of `rule` found.
    fn source_section(&self, rule: RuleId, title: &str) -> Option<Section> {
        let mut seen = HashSet::new();
        let lines: Vec<Line> = self
            .finding
            .clues
            .iter()
            .filter(|clue| clue.rule == rule)
            .map(|clue| {
                let name = clue.detail.as_deref().map(|d| self.name(d));
                self.or_unknown(name.unwrap_or_default())
            })
            .filter(|name| seen.insert(name.clone()))
            .map(|name| Self::line(title, name))
            .collect();
        (!lines.is_empty()).then(|| Section {
            title: title.to_string(),
            lines,
        })
    }

    fn details(&self) -> Vec<Section> {
        let d = &self.texts.details;
        let finding = self.finding;
        let (suspects, programs): (Vec<&Program>, Vec<&Program>) =
            finding.programs.iter().partition(|p| p.suspected);
        let mut sections: Vec<Section> = programs.iter().map(|p| self.program_section(p)).collect();
        sections.extend(
            finding
                .files
                .iter()
                .map(|f| self.file_section(&f.path, Some(f))),
        );

        // What the clues name, each once.
        let mut seen = HashSet::new();
        for clue in &finding.clues {
            if !seen.insert(&clue.subject) {
                continue;
            }
            match &clue.subject {
                Subject::File(path) => {
                    let listed = finding.files.iter().any(|f| f.path == *path)
                        || finding
                            .programs
                            .iter()
                            .any(|p| p.image.as_ref() == Some(path));
                    if !listed {
                        sections.push(self.file_section(path, None));
                    }
                }
                Subject::Autostart(entry) => sections.push(self.autostart_section(entry)),
                Subject::Exclusion { kind, value } => {
                    sections.push(self.exclusion_section(*kind, value));
                }
                Subject::Extension(extension) => sections.push(self.extension_section(extension)),
                Subject::Proxy(proxy) => sections.push(self.proxy_section(proxy)),
                Subject::Hosts(line) => sections.push(self.hosts_section(line)),
                Subject::Shortcut(shortcut) => sections.push(self.shortcut_section(shortcut)),
                Subject::FolderUnread { location, .. } => sections.push(Section {
                    title: d.folder.clone(),
                    lines: vec![Self::line(&d.path, self.path(location))],
                }),
                Subject::Process(_)
                | Subject::Defender
                | Subject::HostsUnread(_)
                | Subject::Tripwarden => {}
            }
        }
        sections.extend(self.source_section(RuleId::KnownMalware, &d.source));
        sections.extend(self.source_section(RuleId::YaraMatch, &d.yara_rule));
        sections.extend(self.source_section(RuleId::RecurringDetection, &d.threat));
        sections.extend(suspects.iter().map(|p| self.program_section(p)));

        if sections.len() > SECTIONS {
            let omitted = (sections.len() - SECTIONS) as u64;
            sections.truncate(SECTIONS);
            sections.push(Section {
                title: d.omitted.of(omitted),
                lines: Vec::new(),
            });
        }
        sections
    }

    // Actions.

    /// Adds to the text of an action that stops a program serving a proxy what will happen: the
    /// setting stays, and nothing here can remove it yet.
    fn warn_of_proxy(&self, mut text: String, action: &Action) -> String {
        if self.finding.breaks_proxy(action) {
            let t = &self.texts.actions;
            text.push(' ');
            // Removing the entry leaves the program running until Windows starts again.
            text.push_str(match action {
                Action::RemoveAutostart(_) => &t.proxy_left_at_start,
                _ => &t.proxy_left,
            });
        }
        text
    }

    fn action(&self, action: &Action) -> String {
        let t = &self.texts.actions;
        let text = match action {
            Action::TerminateProcess(process) => {
                let mut template = t.terminate.clone();
                let program = self.process_name(*process);
                if program.is_none() {
                    template = template.replace("“{program}”", &self.texts.clues.unknown_program);
                }
                fill(
                    &template,
                    &[
                        ("program", &program.unwrap_or_default()),
                        ("pid", &process.pid.to_string()),
                    ],
                )
            }
            Action::Quarantine { path, .. } => {
                let mut text = fill(&t.quarantine, &[("path", &self.path(path))]);
                if self.finding.unreadable_now(action).is_some() {
                    text.push(' ');
                    text.push_str(&t.quarantine_unread);
                }
                text
            }
            Action::RemoveAutostart(entry) => {
                let name = self.or_unknown(self.name(&entry.name));
                fill(&t.remove_autostart, &[("name", &name)])
            }
            Action::RemoveExclusion { kind, value } => {
                let value = self.or_unknown(self.exclusion_value(*kind, value));
                fill(&t.remove_exclusion, &[("value", &value)])
            }
            Action::EnableDefender => t.enable_defender.clone(),
        };
        self.warn_of_proxy(text, action)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_follow_the_gregorian_calendar() {
        let cases = [
            (0, (1970, 1, 1)),
            (-1, (1969, 12, 31)),
            (59, (1970, 3, 1)),
            (11_016, (2000, 2, 29)),
            (20_814, (2026, 12, 27)),
            (-719_468, (0, 3, 1)),
        ];
        for (days, date) in cases {
            assert_eq!(civil_date(days), date, "{days}");
        }
    }
}
