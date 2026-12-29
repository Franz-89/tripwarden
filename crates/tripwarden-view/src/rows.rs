//! The rows of the history, of the quarantine and of what is ignored, kept as texts.
//!
//! The names of files are the real ones here: the user looks for one of them.

use tripwarden_core::{Action, ExclusionKind, IgnoreScope, RuleId, Timestamp, WinPath};
use tripwarden_explain::{Context, Language, when};
use tripwarden_protocol::{Failure, IgnoredItem, Outcome, QuarantinedItem, Run, Step};

use crate::decision::Decision;
use crate::detail::left_out;
use crate::rights::Rights;
use crate::show::showable;
use crate::views::{IgnoredView, ItemView, RunView, StepView};
use crate::window_texts::{Rule, Texts, texts};
use crate::words::{Marks, fill, words};

const NAME_CHARS: usize = 100;
/// The longest path of Windows is far longer; the middle of one that is enormous is cut.
const PATH_CHARS: usize = 400;
/// Steps shown of one run, the first ones.
const MAX_STEPS: usize = Decision::MAX_POSITIONS;

#[derive(Debug, Clone)]
pub(crate) struct RunRow {
    run: u64,
    finding: u64,
    at: Timestamp,
    /// Of all the steps, also those left out.
    count: usize,
    steps: Vec<StepRow>,
    /// The positions of the first that can be undone, as many as fit in one decision, and how
    /// many can be in all. They may be steps left out above.
    undoable: Vec<u32>,
    can_undo: usize,
}

#[derive(Debug, Clone)]
struct StepRow {
    position: u32,
    text: String,
    outcome: String,
    can_undo: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ItemRow {
    item: u64,
    name: String,
    path: String,
    at: Timestamp,
    size: String,
    finding: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct IgnoredRow {
    item: u64,
    what: &'static str,
    which: String,
    rule: &'static str,
    at: Timestamp,
}

/// The words that a row is made of.
#[derive(Clone, Copy)]
struct Say {
    t: &'static Texts,
    marks: &'static Marks,
}

impl Say {
    fn new(language: Language) -> Self {
        Self {
            t: texts(language),
            marks: &words(language).marks,
        }
    }

    fn text(self, text: &str, max: usize) -> String {
        showable(text, max, self.marks)
    }
}

fn path(path: &WinPath, say: Say) -> String {
    let t = say.t;
    let shown = say.text(&path.text, PATH_CHARS);
    if path.lossy {
        fill(&t.quarantine.altered, &[("path", &shown)])
    } else {
        shown
    }
}

/// The name of the file, or the whole path when it has none.
fn name(path: &WinPath, say: Say) -> String {
    say.text(path.file_name().unwrap_or(&path.text), NAME_CHARS)
}

fn count(number: usize) -> u64 {
    u64::try_from(number).unwrap_or(u64::MAX)
}

impl RunRow {
    pub fn new(run: &Run, language: Language) -> Self {
        let say = Say::new(language);
        let t = say.t;
        let can_undo = |step: &Step| step.can_undo && !step.undone;
        let steps = run.steps.iter().zip(0..).take(MAX_STEPS);
        let undoable = run.steps.iter().zip(0..).filter(|(step, _)| can_undo(step));
        let undoable = undoable.map(|(_, position)| position);
        Self {
            can_undo: run.steps.iter().filter(|step| can_undo(step)).count(),
            undoable: undoable.take(Decision::MAX_POSITIONS).collect(),
            run: run.run,
            finding: run.finding,
            at: run.at,
            count: run.steps.len(),
            steps: steps
                .map(|(step, position)| StepRow {
                    position,
                    text: action(&step.action, say),
                    outcome: outcome(step, t),
                    can_undo: can_undo(step),
                })
                .collect(),
        }
    }

    pub fn view(&self, rights: Rights, context: &Context) -> RunView {
        let t = &texts(rights.language).history;
        let undo = |steps: Vec<u32>| Decision::Undo {
            run: self.run,
            steps,
        };
        let number = self.undoable.len().to_string();
        let all = if self.can_undo > self.undoable.len() {
            &t.undo_first
        } else {
            &t.undo_all
        };
        // A single one has its button beside it, unless it is among those left out.
        let shown = self.steps.iter().filter(|step| step.can_undo).count();
        let title = t.title.of(count(self.count));
        RunView {
            run: self.run,
            finding: self.finding,
            title: fill(&title, &[("finding", &self.finding.to_string())]),
            when: when(self.at, context),
            steps: self
                .steps
                .iter()
                .map(|step| StepView {
                    text: step.text.clone(),
                    outcome: step.outcome.clone(),
                    undo: step
                        .can_undo
                        .then(|| rights.button(&*t.undo, undo(vec![step.position]))),
                })
                .collect(),
            left_out: left_out(self.count - self.steps.len(), &t.left_out),
            undo: (self.can_undo > 1 || self.can_undo > shown).then(|| {
                let text = fill(all, &[("count", &number)]);
                rights.button(text, undo(self.undoable.clone()))
            }),
        }
    }
}

fn action(action: &Action, say: Say) -> String {
    let h = &say.t.history;
    match action {
        Action::TerminateProcess(process) => {
            fill(&h.terminate, &[("pid", &process.pid.to_string())])
        }
        Action::Quarantine { path: file, .. } => fill(&h.quarantine, &[("path", &path(file, say))]),
        Action::RemoveAutostart(entry) => fill(
            &h.remove_autostart,
            &[("name", &say.text(&entry.name, NAME_CHARS))],
        ),
        Action::RemoveExclusion { value, .. } => fill(
            &h.remove_exclusion,
            &[("value", &say.text(value, PATH_CHARS))],
        ),
        Action::EnableDefender => h.enable_defender.clone(),
    }
}

fn outcome(step: &Step, t: &Texts) -> String {
    let h = &t.history;
    if step.undone {
        return h.undone.clone();
    }
    let text = match step.outcome {
        None => &h.running,
        Some(Outcome::Done) => &h.done,
        Some(Outcome::AlreadyGone | Outcome::Failed(Failure::AlreadyGone)) => &h.already_gone,
        Some(Outcome::Failed(failure)) => match failure {
            Failure::AlreadyGone => &h.already_gone,
            Failure::Changed => &h.changed,
            Failure::Refused => &h.refused,
            Failure::Redirected => &h.redirected,
            Failure::Managed => &h.managed,
            Failure::NotAllowed => &h.not_allowed,
            Failure::Other(number) => return fill(&h.other, &[("number", &number.to_string())]),
        },
    };
    text.clone()
}

impl ItemRow {
    pub fn new(item: &QuarantinedItem, language: Language) -> Self {
        let say = Say::new(language);
        let t = say.t;
        Self {
            item: item.item,
            name: name(&item.path, say),
            path: path(&item.path, say),
            at: item.at,
            size: size(item.size, t),
            finding: item.finding,
        }
    }

    pub fn view(&self, rights: Rights, context: &Context) -> ItemView {
        let t = &texts(rights.language).quarantine;
        let item = self.item;
        ItemView {
            item,
            name: self.name.clone(),
            path: self.path.clone(),
            when: when(self.at, context),
            size: self.size.clone(),
            finding: self.finding,
            finding_text: fill(&t.finding, &[("finding", &self.finding.to_string())]),
            restore: rights.button(&*t.restore, Decision::Restore { item }),
            delete: rights.button(&*t.delete, Decision::Delete { item }),
        }
    }
}

fn size(bytes: u64, t: &Texts) -> String {
    const UNITS: [&str; 6] = ["KB", "MB", "GB", "TB", "PB", "EB"];
    if bytes < 1_024 {
        return t.quarantine.size_bytes.of(bytes);
    }
    // In tenths, so that no fraction is needed: 17 digits are enough.
    let mut tenths = u128::from(bytes) * 10 / 1_024;
    let mut unit = 0;
    while tenths >= 10_240 && unit + 1 < UNITS.len() {
        tenths /= 1_024;
        unit += 1;
    }
    let mark = &t.quarantine.decimal_mark;
    format!("{}{mark}{} {}", tenths / 10, tenths % 10, UNITS[unit])
}

impl IgnoredRow {
    pub fn new(item: &IgnoredItem, language: Language) -> Self {
        let say = Say::new(language);
        let t = say.t;
        let i = &t.ignored;
        let (what, which) = match &item.entry.scope {
            IgnoreScope::File { path: file, .. } => (&i.file, path(file, say)),
            IgnoreScope::Folder(folder) => (&i.folder, path(folder, say)),
            IgnoreScope::Autostart(entry) => (&i.autostart, say.text(&entry.name, PATH_CHARS)),
            IgnoreScope::Exclusion { kind, value } => {
                let what = match kind {
                    ExclusionKind::Path => &i.exclusion_path,
                    ExclusionKind::Extension => &i.exclusion_extension,
                    ExclusionKind::Process => &i.exclusion_process,
                };
                (what, say.text(value, PATH_CHARS))
            }
            IgnoreScope::Extension(extension) => {
                (&i.extension, say.text(&extension.id, PATH_CHARS))
            }
            IgnoreScope::Proxy(proxy) => (&i.proxy, say.text(&proxy.value, PATH_CHARS)),
            IgnoreScope::Hosts(line) => {
                let line = format!("{} {}", line.address, line.host);
                (&i.hosts, say.text(&line, PATH_CHARS))
            }
            IgnoreScope::Shortcut(shortcut) => (&i.shortcut, path(&shortcut.path, say)),
        };
        Self {
            item: item.item,
            what,
            which,
            rule: &rule(item.entry.rule, t).title,
            at: item.added,
        }
    }

    pub fn view(&self, rights: Rights, context: &Context) -> IgnoredView {
        let t = &texts(rights.language).ignored;
        IgnoredView {
            item: self.item,
            what: self.what.to_owned(),
            which: self.which.clone(),
            rule: self.rule.to_owned(),
            when: when(self.at, context),
            remove: rights.button(&*t.remove, Decision::Unignore { item: self.item }),
        }
    }
}

/// The words for a rule when nothing else is known of the finding.
pub(crate) fn rule(rule: RuleId, t: &Texts) -> &Rule {
    let r = &t.rules;
    match rule {
        RuleId::DefenderWeakened => &r.defender_weakened,
        RuleId::DefenderNarrowExclusion => &r.defender_narrow_exclusion,
        RuleId::KnownMalware => &r.known_malware,
        RuleId::SystemNameImitation => &r.system_name_imitation,
        RuleId::DocumentSpawnsInterpreter => &r.document_spawns_interpreter,
        RuleId::AutostartHiddenInterpreter => &r.autostart_hidden_interpreter,
        RuleId::AbusedWindowsTool => &r.abused_windows_tool,
        RuleId::AutostartUnsigned => &r.autostart_unsigned,
        RuleId::SuspiciousPowershell => &r.suspicious_powershell,
        RuleId::YaraMatch => &r.yara_match,
        RuleId::UnsignedUnusualFolder => &r.unsigned_unusual_folder,
        RuleId::RecurringDetection => &r.recurring_detection,
        RuleId::FindingsFlood => &r.findings_flood,
        RuleId::UnexaminedProgram => &r.unexamined_program,
        RuleId::OutsideExtension => &r.outside_extension,
        RuleId::UnsignedProxy => &r.unsigned_proxy,
        RuleId::HostsRedirect => &r.hosts_redirect,
        RuleId::BrowserShortcut => &r.browser_shortcut,
        RuleId::UnreadHosts => &r.unread_hosts,
        RuleId::UnreadFolder => &r.unread_folder,
    }
}

/// The rules from the one that says most to the one that says least.
fn strength(rule: RuleId) -> u8 {
    match rule {
        RuleId::KnownMalware => 0,
        RuleId::DefenderWeakened => 1,
        RuleId::SystemNameImitation => 2,
        RuleId::DocumentSpawnsInterpreter => 3,
        RuleId::AutostartHiddenInterpreter => 4,
        RuleId::AbusedWindowsTool => 5,
        RuleId::FindingsFlood => 6,
        RuleId::YaraMatch => 7,
        RuleId::HostsRedirect => 8,
        RuleId::UnsignedProxy => 9,
        RuleId::OutsideExtension => 10,
        RuleId::BrowserShortcut => 11,
        RuleId::SuspiciousPowershell => 12,
        RuleId::RecurringDetection => 13,
        RuleId::AutostartUnsigned => 14,
        RuleId::UnsignedUnusualFolder => 15,
        RuleId::DefenderNarrowExclusion => 16,
        RuleId::UnreadHosts => 17,
        RuleId::UnreadFolder => 18,
        RuleId::UnexaminedProgram => 19,
    }
}

/// Reasons told of a finding that was not read whole.
const REASONS: usize = 3;

/// A title and a summary from the rules alone.
pub(crate) fn from_rules(rules: &[RuleId], t: &Texts) -> (String, String) {
    let mut rules = rules.to_vec();
    rules.sort_by_key(|&rule| strength(rule));
    rules.dedup();
    let title = rules.first().map_or_else(
        || t.card.unknown_rule.clone(),
        |&strongest| rule(strongest, t).title.clone(),
    );
    let told = rules.iter().take(REASONS);
    let mut sentences: Vec<String> = told.map(|&told| rule(told, t).text.clone()).collect();
    let left = rules.len().saturating_sub(REASONS);
    if left > 0 {
        sentences.push(t.card.more_reasons.of(count(left)));
    }
    (title, sentences.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_size_is_told_in_the_unit_that_reads_best() {
        let english = texts(Language::English);
        let told = |bytes| size(bytes, english);
        assert_eq!(told(1), "1 byte");
        assert_eq!(told(1_023), "1023 bytes");
        assert_eq!(told(1_024), "1.0 KB");
        assert_eq!(told(1_536 * 1_024), "1.5 MB");
        assert_eq!(told(u64::MAX), "15.9 EB");
        assert_eq!(size(1_536, texts(Language::Italian)), "1,5 KB");
    }

    #[test]
    fn at_most_three_reasons_are_told_the_strongest_first() {
        let t = texts(Language::English);
        let rules = [
            RuleId::UnreadFolder,
            RuleId::KnownMalware,
            RuleId::YaraMatch,
            RuleId::DefenderWeakened,
            RuleId::KnownMalware,
        ];
        let (title, summary) = from_rules(&rules, t);
        assert_eq!(title, "Known malware");
        assert!(summary.starts_with(&t.rules.known_malware.text));
        assert!(summary.ends_with("And 1 more reason."));
        assert!(!summary.contains(&t.rules.unread_folder.text));
        assert!(!from_rules(&[], t).0.is_empty());
    }
}
