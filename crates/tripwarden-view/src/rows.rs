//! The cards of the history, of the quarantine and of what is ignored, kept as texts.
//!
//! The names of files are the real ones here: the user looks for one of them.

use tripwarden_core::{Action, IgnoreScope, RuleId, Timestamp, WinPath};
use tripwarden_explain::{Context, Language, when};
use tripwarden_protocol::{Failure, IgnoredItem, Outcome, QuarantinedItem, Run, Step};

use crate::decision::Decision;
use crate::detail::{left_out, row, scope_name, telling};
use crate::lines::Style;
use crate::names::path_text;
use crate::offers::{MOST_ALONE, Offer, Rights, buttons, number};
use crate::outcome::failure_words;
use crate::show;
use crate::views::{CardView, DetailsView, Mark, MomentView, RowView, SectionView, Tone};
use crate::window_texts::{History, Rule, Texts, texts};
use crate::words::{Marks, Words, fill, words};

const NAME_CHARS: usize = 60;
/// Among the details, the middle of a value that is enormous is cut.
const VALUE_CHARS: usize = 400;
/// No path of Windows is longer: that of a card is whole.
const PATH_CHARS: usize = 33_000;
/// Steps told of one run, the first ones.
const TOLD: usize = 50;
/// Files described of one run.
const FILES: usize = 10;

/// A row of one of the lists, drawn as a card.
pub(crate) trait Entry: Clone {
    /// The number that the service knows it by.
    fn id(&self) -> u64;

    fn offers(&self, rights: Rights, open: bool) -> Vec<Offer>;

    fn card(&self, rights: Rights, context: &Context, open: bool) -> CardView;
}

fn marks(language: Language) -> &'static Marks {
    &words(language).marks
}

/// A name from the PC between the quotation marks of a sentence, which it cannot close.
pub(crate) fn quoted(name: &str, language: Language) -> String {
    show::name(name, NAME_CHARS, marks(language)).replace(['“', '”'], "\"")
}

/// The name of a file, or the whole path when it has none.
fn file_name(path: &WinPath) -> &str {
    path.file_name().unwrap_or(&path.text)
}

fn details(
    open: bool,
    timeline: &[MomentView],
    sections: &[SectionView],
    language: Language,
) -> Option<DetailsView> {
    open.then(|| DetailsView {
        timeline_title: texts(language).card.timeline.clone(),
        timeline: timeline.to_vec(),
        sections: sections.to_vec(),
    })
}

fn plural(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

// The history.

/// The actions run together on a finding.
#[derive(Debug, Clone)]
pub(crate) struct RunRow {
    run: u64,
    at: Timestamp,
    tone: Tone,
    title: String,
    summary: String,
    timeline: Vec<MomentView>,
    sections: Vec<SectionView>,
    /// The positions of the first steps that can be undone, as many as fit in one decision.
    undoable: Vec<u32>,
    undo_all: String,
    /// Each step alone, when there are a few.
    alone: Vec<(u32, String)>,
    /// Why nothing can be undone, when nothing can.
    never: Option<&'static str>,
}

/// How a step stands.
#[derive(Clone, Copy, PartialEq)]
enum Stands {
    Done,
    /// There was nothing left to do.
    Gone,
    Failed,
    Open,
}

fn stands(step: &Step) -> Stands {
    match step.outcome {
        None => Stands::Open,
        Some(Outcome::Done) => Stands::Done,
        Some(Outcome::AlreadyGone | Outcome::Failed(Failure::AlreadyGone)) => Stands::Gone,
        Some(Outcome::Failed(_)) => Stands::Failed,
    }
}

impl RunRow {
    pub fn new(run: &Run, language: Language) -> Self {
        let t = &texts(language).history;
        let steps = &run.steps;
        let can_undo = |step: &Step| step.can_undo && !step.undone;
        let undoable = steps.iter().zip(0..).filter(|(step, _)| can_undo(step));
        let undoable: Vec<(&Step, u32)> = undoable.collect();
        let (tone, summary) = sum_up(steps, t, words(language));
        let main = steps.iter().min_by_key(|step| telling(&step.action));
        let mut timeline: Vec<MomentView> = steps
            .iter()
            .take(TOLD)
            .map(|step| MomentView {
                time: String::new(),
                text: told(step, t, language),
            })
            .collect();
        let left = left_out(steps.len() - timeline.len(), &t.left_out);
        timeline.extend(left.map(|text| MomentView {
            time: String::new(),
            text,
        }));
        let most = undoable.len().min(Decision::MAX_POSITIONS);
        let few = (2..=MOST_ALONE).contains(&undoable.len());
        let alone = undoable.iter().filter(|_| few).map(|(step, position)| {
            let name = quoted(&target(&step.action), language);
            (*position, fill(&t.undo_one, &[("name", &name)]))
        });
        Self {
            run: run.run,
            at: run.at,
            tone,
            title: main.map_or_else(|| t.off_nothing.clone(), |step| title(step, t, language)),
            summary,
            timeline,
            sections: described(run, language),
            alone: alone.collect(),
            undo_all: if undoable.len() > most {
                fill(&t.undo_first, &[("count", &most.to_string())])
            } else {
                t.undo.clone()
            },
            never: undoable.is_empty().then(|| never(steps, t)),
            undoable: undoable[..most].iter().map(|&(_, at)| at).collect(),
        }
    }
}

/// How a run went, all together.
fn sum_up(steps: &[Step], t: &History, words: &Words) -> (Tone, String) {
    let count = |wanted: fn(&Step) -> bool| steps.iter().filter(|step| wanted(step)).count();
    let gone = count(|step| stands(step) == Stands::Gone);
    // Whoever wanted it gone has what they wanted.
    let done = count(|step| stands(step) == Stands::Done) + gone;
    let undone = count(|step| step.undone);
    let part = |text: &str, part: usize, whole: usize| {
        let values = [("done", &*part.to_string()), ("count", &whole.to_string())];
        fill(text, &values)
    };
    if steps.is_empty() {
        return (Tone::Off, t.off_nothing.clone());
    }
    if undone > 0 {
        return if undone >= done {
            (Tone::Off, t.all_undone.clone())
        } else {
            (Tone::Attention, part(&t.partly_undone, undone, done))
        };
    }
    if gone == steps.len() {
        return (Tone::Good, words.ended.step_already_gone.clone());
    }
    if done == steps.len() {
        return (Tone::Good, t.all_done.clone());
    }
    if count(|step| stands(step) == Stands::Open) > 0 {
        return (Tone::Attention, t.not_known.clone());
    }
    if done > 0 {
        return (Tone::Attention, part(&t.partly_done, done, steps.len()));
    }
    let why = steps.iter().find_map(|step| match step.outcome {
        Some(Outcome::Failed(failure)) => Some(failure_words(failure, Some(&step.action), words)),
        _ => None,
    });
    let why = why.unwrap_or_default();
    (Tone::Bad, fill(&t.none_done, &[("why", &why)]))
}

/// Why nothing of a run can be put back.
fn never(steps: &[Step], t: &'static History) -> &'static str {
    let changed = steps
        .iter()
        .filter(|step| step.outcome == Some(Outcome::Done));
    let changed: Vec<&Step> = changed.collect();
    if changed.iter().any(|step| step.undone) {
        &t.off_undone
    } else if changed.is_empty() && steps.iter().all(|step| step.outcome.is_some()) {
        &t.off_nothing
    } else if !changed.is_empty()
        && changed
            .iter()
            .all(|step| matches!(step.action, Action::TerminateProcess(_)))
    {
        &t.off_closed
    } else {
        &t.off_never
    }
}

/// What an action was about.
fn target(action: &Action) -> String {
    match action {
        Action::TerminateProcess(process) => process.pid.to_string(),
        Action::Quarantine { path, .. } => file_name(path).to_owned(),
        Action::RemoveAutostart(entry) => entry.name.clone(),
        Action::RemoveExclusion { value, .. } => value.clone(),
        Action::EnableDefender => "Microsoft Defender".to_owned(),
    }
}

/// What a step did, did not do or is doing.
fn title(step: &Step, t: &History, language: Language) -> String {
    let texts = match step.action {
        Action::TerminateProcess(_) => (&t.terminate_done, &t.terminate_failed, &t.terminate_open),
        Action::Quarantine { .. } => (&t.quarantine_done, &t.quarantine_failed, &t.quarantine_open),
        Action::RemoveAutostart(_) => (
            &t.remove_autostart_done,
            &t.remove_autostart_failed,
            &t.remove_autostart_open,
        ),
        Action::RemoveExclusion { .. } => (
            &t.remove_exclusion_done,
            &t.remove_exclusion_failed,
            &t.remove_exclusion_open,
        ),
        Action::EnableDefender => (
            &t.enable_defender_done,
            &t.enable_defender_failed,
            &t.enable_defender_open,
        ),
    };
    let text = match stands(step) {
        Stands::Done => texts.0,
        Stands::Failed => texts.1,
        // Nothing was done, and nothing went wrong.
        Stands::Gone | Stands::Open => texts.2,
    };
    let name = quoted(&target(&step.action), language);
    fill(text, &[("name", &name), ("pid", &name)])
}

/// A step, and how it ended when its title does not say it all: in the words of who asked for it.
fn told(step: &Step, t: &History, language: Language) -> String {
    let words = words(language);
    let what = title(step, t, language);
    let more = match step.outcome {
        _ if step.undone => &words.ended.step_undone,
        None => &words.ended.step_not_known,
        Some(Outcome::Done) => return format!("{what}."),
        Some(Outcome::AlreadyGone) => &words.ended.step_already_gone,
        Some(Outcome::Failed(failure)) => {
            let why = failure_words(failure, Some(&step.action), words);
            return format!("{what}: {why}");
        }
    };
    format!("{what}. {more}")
}

/// The files of a run, and the finding it was for.
fn described(run: &Run, language: Language) -> Vec<SectionView> {
    let t = &texts(language).quarantine;
    let files = run.steps.iter().filter_map(|step| match &step.action {
        Action::Quarantine { path, sha256 } => Some((path, sha256)),
        _ => None,
    });
    let files = files
        .take(FILES)
        .enumerate()
        .map(|(index, (path, sha256))| {
            let mut rows = file_rows(path, language);
            rows.push(row(&t.sha256, sha256.to_string()));
            if index == 0 {
                rows.push(row(&t.finding, run.finding.to_string()));
            }
            SectionView {
                title: t.file.clone(),
                rows,
            }
        });
    files.collect()
}

/// A path among the details, and what is odd in it.
fn file_rows(path: &WinPath, language: Language) -> Vec<RowView> {
    let shown = path_text(path, VALUE_CHARS, language);
    let mut rows = vec![row(&texts(language).quarantine.path, shown.text)];
    rows.extend(shown.warning.map(|warning| row("", warning)));
    rows
}

impl Entry for RunRow {
    fn id(&self) -> u64 {
        self.run
    }

    fn offers(&self, rights: Rights, open: bool) -> Vec<Offer> {
        let undo = |steps: Vec<u32>| Decision::Undo {
            run: self.run,
            steps,
        };
        let mut all = rights.offer(number::UNDO, &*self.undo_all, undo(self.undoable.clone()));
        if let Some(why) = self.never {
            all.button.off = Some(why.to_owned());
        }
        let mut offers = vec![all, Offer::details(open, rights.language)];
        if open {
            let alone = self.alone.iter().map(|(position, label)| {
                // The steps of a run never change place: the position is theirs for good.
                let id = number::FIRST_OWN.saturating_add(*position);
                rights.offer(id, &**label, undo(vec![*position]))
            });
            offers.extend(alone);
        }
        offers
    }

    fn card(&self, rights: Rights, context: &Context, open: bool) -> CardView {
        CardView {
            id: self.run,
            mark: Some(Mark::Tone(self.tone)),
            title: self.title.clone(),
            when: when(self.at, context),
            path: None,
            summary: self.summary.clone(),
            buttons: buttons(self.offers(rights, open)),
            details: details(open, &self.timeline, &self.sections, rights.language),
        }
    }
}

// The quarantine.

#[derive(Debug, Clone)]
pub(crate) struct ItemRow {
    item: u64,
    name: String,
    path: String,
    at: Timestamp,
    summary: String,
    sections: Vec<SectionView>,
}

impl ItemRow {
    pub fn new(item: &QuarantinedItem, language: Language) -> Self {
        let all = texts(language);
        let t = &all.quarantine;
        let path = path_text(&item.path, PATH_CHARS, language);
        let size = size(item.size, all);
        let finding = item.finding.to_string();
        let summary = fill(&t.summary, &[("finding", &finding), ("size", &size)]);
        Self {
            item: item.item,
            name: show::name(file_name(&item.path), NAME_CHARS, marks(language)),
            path: path.text,
            at: item.at,
            // What is odd in the name counts more, where the user reads before pressing.
            summary: path.warning.unwrap_or(summary),
            sections: vec![SectionView {
                title: t.file.clone(),
                rows: vec![
                    row(&t.size, size),
                    row(&t.sha256, item.sha256.to_string()),
                    row(&t.finding, finding),
                ],
            }],
        }
    }
}

impl Entry for ItemRow {
    fn id(&self) -> u64 {
        self.item
    }

    fn offers(&self, rights: Rights, open: bool) -> Vec<Offer> {
        let t = &texts(rights.language).quarantine;
        let item = self.item;
        vec![
            rights.offer(number::RESTORE, &*t.restore, Decision::Restore { item }),
            rights.offer(number::DELETE, &*t.delete, Decision::Delete { item }),
            Offer::details(open, rights.language),
        ]
    }

    fn card(&self, rights: Rights, context: &Context, open: bool) -> CardView {
        CardView {
            id: self.item,
            mark: None,
            title: self.name.clone(),
            when: when(self.at, context),
            path: Some(self.path.clone()),
            summary: self.summary.clone(),
            buttons: buttons(self.offers(rights, open)),
            details: details(open, &[], &self.sections, rights.language),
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

// What is ignored.

#[derive(Debug, Clone)]
pub(crate) struct IgnoredRow {
    item: u64,
    title: String,
    path: Option<String>,
    summary: String,
    at: Timestamp,
    sections: Vec<SectionView>,
}

impl IgnoredRow {
    pub fn new(item: &IgnoredItem, language: Language) -> Self {
        let all = texts(language);
        let t = &all.ignored;
        let scope = &item.entry.scope;
        let (title, more, path) = match scope {
            IgnoreScope::File { path, .. } => (&t.file, &t.file_more, Some(path)),
            IgnoreScope::Folder(path) => (&t.folder, &t.folder_more, Some(path)),
            IgnoreScope::Autostart(_) => (&t.autostart, &t.autostart_more, None),
            IgnoreScope::Exclusion { .. } => (&t.exclusion, &t.exclusion_more, None),
            IgnoreScope::Extension(_) => (&t.extension, &t.extension_more, None),
            IgnoreScope::Proxy(_) => (&t.proxy, &t.proxy_more, None),
            IgnoreScope::Hosts(_) => (&t.hosts, &t.hosts_more, None),
            IgnoreScope::Shortcut(shortcut) => {
                (&t.shortcut, &t.shortcut_more, Some(&shortcut.path))
            }
        };
        let path = path.map(|path| path_text(path, PATH_CHARS, language));
        let (path, warning) = match path {
            Some(path) => (Some(path.text), path.warning),
            None => (None, None),
        };
        let about = fill(&t.about, &[("rule", &rule(item.entry.rule, all).title)]);
        let words = words(language);
        let cut = |text: &str| show::name(text, VALUE_CHARS, &words.marks);
        let told = Style::new(&words.lines, &cut, &cut, &cut).scope(scope);
        let name = quoted(scope_name(scope), language);
        let summary = format!("{more} {about}");
        Self {
            item: item.item,
            title: fill(title, &[("name", &name)]),
            path,
            summary: warning.unwrap_or(summary),
            at: item.added,
            sections: vec![SectionView {
                title: t.what.clone(),
                rows: told
                    .lines
                    .into_iter()
                    .map(|line| row(&line.label, line.value))
                    .collect(),
            }],
        }
    }
}

impl Entry for IgnoredRow {
    fn id(&self) -> u64 {
        self.item
    }

    fn offers(&self, rights: Rights, open: bool) -> Vec<Offer> {
        let remove = &*texts(rights.language).ignored.remove;
        let unignore = Decision::Unignore { item: self.item };
        vec![
            rights.offer(number::UNIGNORE, remove, unignore),
            Offer::details(open, rights.language),
        ]
    }

    fn card(&self, rights: Rights, context: &Context, open: bool) -> CardView {
        CardView {
            id: self.item,
            mark: None,
            title: self.title.clone(),
            when: when(self.at, context),
            path: self.path.clone(),
            summary: self.summary.clone(),
            buttons: buttons(self.offers(rights, open)),
            details: details(open, &[], &self.sections, rights.language),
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
        sentences.push(t.card.more_reasons.of(plural(left)));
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
