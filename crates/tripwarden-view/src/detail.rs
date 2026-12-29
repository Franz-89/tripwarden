//! The open cards of the findings: what was read of each, kept as texts.

use std::collections::HashSet;

use tripwarden_core::{Action, Finding, IgnoreScope, RuleId, Timestamp, WinPath};
use tripwarden_explain::{Context, Language, explain};
use tripwarden_protocol::{FindingSummary, FindingView, IgnoreTarget};

use crate::decision::Decision;
use crate::lines::scope;
use crate::names::path_text;
use crate::offers::{Given, MOST_ALONE, Numbers};
use crate::rows::{quoted, rule};
use crate::views::{MomentView, RowView, SectionView};
use crate::window_texts::{Card as Words, texts};
use crate::words::{Counted, fill};

/// Actions told one by one among the details.
const TOLD: usize = 20;
/// Odd names told of one finding.
const ODD_NAMES: usize = 4;

/// An open card.
#[derive(Debug)]
pub(crate) struct Card {
    pub id: u64,
    pub read: Option<Read>,
    pub trouble: Option<Trouble>,
    /// The revision that what was read is about, or that was known when it was asked for: asking
    /// again tells something new only for a later one.
    covers: u64,
    unread: bool,
    actions: Given,
    ignores: Given,
}

/// Why the details could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Trouble {
    TooLarge,
    Gone,
    Failed,
}

/// The details of a finding, in the language of the reader.
#[derive(Debug)]
pub(crate) struct Read {
    /// The version whose actions and clues are counted here.
    pub revision: u64,
    pub summary: String,
    pub timeline: Vec<MomentView>,
    pub sections: Vec<SectionView>,
    /// The names that mislead: the first thing to read.
    pub careful: Option<SectionView>,
    /// What can be done, told apart from the rest because it is over when the finding is.
    pub possible: Option<SectionView>,
    /// All the actions together, as many as fit in one decision.
    pub together: Option<Together>,
    /// Each action alone, when there are a few.
    pub alone: Vec<Alone>,
    pub ignorable: Vec<Ignorable>,
}

#[derive(Debug)]
pub(crate) struct Together {
    pub label: String,
    pub count: u32,
}

#[derive(Debug)]
pub(crate) struct Alone {
    pub number: u32,
    pub position: u32,
    pub label: String,
}

/// Something that a clue lets the user ignore.
#[derive(Debug)]
pub(crate) struct Ignorable {
    /// `None` when it is the only thing of the card that can be: it has the number of the choice.
    pub number: Option<u32>,
    pub clue: u32,
    pub target: IgnoreTarget,
    pub label: String,
}

impl Card {
    pub fn new(id: u64) -> Self {
        Self {
            id,
            read: None,
            trouble: None,
            covers: 0,
            unread: true,
            actions: Given::default(),
            ignores: Given::default(),
        }
    }

    /// Whether to read it, when the list has this `revision` of the finding.
    pub fn wants(&self, revision: u64) -> bool {
        self.unread || revision > self.covers
    }

    /// Reads it again whatever the version; what is shown stays until then.
    pub fn read_again(&mut self) {
        self.unread = true;
    }

    pub fn try_again(&mut self) {
        if self.trouble.is_some() {
            self.trouble = None;
            self.unread = true;
        }
    }

    pub fn answered(
        &mut self,
        known: u64,
        view: &FindingView,
        context: &Context,
        numbers: &mut Numbers,
    ) {
        self.read = Some(self.read(view, context, numbers));
        self.trouble = None;
        self.covers = known.max(view.revision);
        self.unread = false;
    }

    /// It is not asked for again by itself: only for a later version, or if the user wants.
    pub fn failed(&mut self, known: u64, trouble: Trouble) {
        if trouble != Trouble::Failed {
            self.read = None;
        }
        self.trouble = Some(trouble);
        self.covers = known;
        self.unread = false;
    }

    fn read(&mut self, view: &FindingView, context: &Context, numbers: &mut Numbers) -> Read {
        let finding = &view.finding;
        let explanation = explain(finding, context);
        let words = Naming::new(finding, context.language);
        let ignorable = words.ignorable();
        let sections = explanation.details.into_iter().map(|section| {
            let rows = section.lines.into_iter();
            SectionView {
                title: section.title,
                rows: rows.map(|line| row(&line.label, line.value)).collect(),
            }
        });
        let mut sections: Vec<SectionView> = sections.collect();
        sections.extend(words.not_offered(ignorable.len()));
        let told = explanation.actions.into_iter().map(|action| action.text);
        Read {
            revision: view.revision,
            summary: explanation.summary,
            timeline: explanation
                .timeline
                .into_iter()
                .map(|moment| MomentView {
                    time: moment.time,
                    text: moment.text,
                })
                .collect(),
            sections,
            careful: words.odd_names(),
            possible: words.possible(told),
            together: words.together(),
            alone: self.alone(&words, numbers),
            ignorable: self.numbered(&words, ignorable, numbers),
        }
    }

    fn alone(&mut self, words: &Naming, numbers: &mut Numbers) -> Vec<Alone> {
        let actions = &words.finding.actions;
        // One is on the main button already, and many would fill the card.
        let few: &[Action] = if (2..=MOST_ALONE).contains(&actions.len()) {
            actions
        } else {
            &[]
        };
        let given = numbers.give(&mut self.actions, few);
        let few = few.iter().zip(given).zip(0..);
        few.map(|((action, number), position)| Alone {
            number,
            position,
            label: words.named(action),
        })
        .collect()
    }

    fn numbered(
        &mut self,
        words: &Naming,
        mut found: Vec<Found>,
        numbers: &mut Numbers,
    ) -> Vec<Ignorable> {
        let t = words.t;
        let clue = found.first().map(|one| one.clue);
        if found.iter().all(|one| Some(one.clue) == clue) {
            // A file and its folder, or one thing: there is nothing to tell apart.
            self.ignores = Given::default();
            let found = found.into_iter().map(|one| Ignorable {
                number: None,
                clue: one.clue,
                target: one.target,
                label: match one.target {
                    IgnoreTarget::Item => t.ignore.clone(),
                    IgnoreTarget::Folder => t.ignore_folder.clone(),
                },
            });
            return found.collect();
        }
        found.truncate(MOST_ALONE);
        let parts: Vec<_> = found.iter().map(|one| (one.rule, &one.scope)).collect();
        let given = numbers.give(&mut self.ignores, &parts);
        let labels: Vec<String> = found.iter().map(|one| words.ignore(one)).collect();
        let all = found.iter().zip(given).zip(&labels);
        all.map(|((one, number), label)| {
            // The same file can be ignored for one reason and not for another.
            let twins = labels.iter().filter(|other| *other == label).count();
            let tag = &rule(one.rule, texts(words.language)).tag;
            Ignorable {
                number: Some(number),
                clue: one.clue,
                target: one.target,
                label: if twins > 1 {
                    fill(&t.told_apart, &[("label", label), ("tag", tag)])
                } else {
                    label.clone()
                },
            }
        })
        .collect()
    }
}

/// The line of the list for a finding that was read whole.
pub(crate) fn summary(id: u64, view: &FindingView) -> FindingSummary {
    let times = view.finding.clues.iter().map(|clue| clue.at);
    FindingSummary {
        id,
        revision: view.revision,
        state: view.state,
        level: view.finding.level,
        first_at: times.clone().min().unwrap_or(Timestamp(0)),
        last_at: times.max().unwrap_or(Timestamp(0)),
        rules: view.finding.clues.iter().map(|clue| clue.rule).collect(),
    }
}

pub(crate) fn row(label: &str, value: impl Into<String>) -> RowView {
    RowView {
        label: label.to_owned(),
        value: value.into(),
    }
}

/// How many are not shown, when some are not.
pub(crate) fn left_out(count: usize, text: &Counted) -> Option<String> {
    (count > 0).then(|| text.of(u64::try_from(count).unwrap_or(u64::MAX)))
}

/// Something that can be ignored, and the first clue that lets it be.
struct Found {
    clue: u32,
    rule: RuleId,
    target: IgnoreTarget,
    scope: IgnoreScope,
}

/// Puts what is in a finding into words.
struct Naming<'a> {
    finding: &'a Finding,
    language: Language,
    t: &'static Words,
}

impl<'a> Naming<'a> {
    fn new(finding: &'a Finding, language: Language) -> Self {
        Self {
            finding,
            language,
            t: &texts(language).card,
        }
    }

    /// What an action does, in a few words.
    fn verb(&self, action: &Action) -> &'static str {
        match action {
            Action::TerminateProcess(_) => &self.t.terminate,
            Action::Quarantine { .. } => &self.t.quarantine,
            Action::RemoveAutostart(_) => &self.t.remove_autostart,
            Action::RemoveExclusion { .. } => &self.t.remove_exclusion,
            Action::EnableDefender => &self.t.enable_defender,
        }
    }

    /// What an action does, and to what.
    fn named(&self, action: &Action) -> String {
        let with = |text: &str, name: &str| {
            let name = quoted(name, self.language);
            fill(text, &[("name", &name)])
        };
        let file = |path: &WinPath| path.file_name().unwrap_or(&path.text).to_owned();
        match action {
            Action::TerminateProcess(process) => match self.finding.program_of(action) {
                Some(image) => with(&self.t.terminate_one, &file(image)),
                None => {
                    let pid = process.pid.to_string();
                    fill(&self.t.terminate_unknown, &[("pid", &pid)])
                }
            },
            Action::Quarantine { path, .. } => with(&self.t.quarantine_one, &file(path)),
            Action::RemoveAutostart(entry) => with(&self.t.remove_autostart_one, &entry.name),
            Action::RemoveExclusion { value, .. } => with(&self.t.remove_exclusion_one, value),
            Action::EnableDefender => self.t.enable_defender.clone(),
        }
    }

    /// The button that does everything says what it does, the most telling first.
    fn together(&self) -> Option<Together> {
        let actions = &self.finding.actions;
        let count = actions.len().min(Decision::MAX_POSITIONS);
        let number = count.to_string();
        let mut verbs: Vec<(u8, &str)> = actions
            .iter()
            .map(|action| (telling(action), self.verb(action)))
            .collect();
        verbs.sort_unstable();
        verbs.dedup();
        let label = if actions.len() > count {
            fill(&self.t.act_first, &[("count", &number)])
        } else {
            match *verbs {
                [] => return None,
                [(_, verb)] if count == 1 => verb.to_owned(),
                [_] => fill(&self.t.act_many, &[("count", &number)]),
                [(_, first), (_, second), ref others @ ..] => {
                    let second = decapitalised(second);
                    let text = if others.is_empty() {
                        &self.t.act_two
                    } else {
                        &self.t.act_more
                    };
                    fill(text, &[("first", first), ("second", &second)])
                }
            }
        };
        let count = u32::try_from(count).ok()?;
        Some(Together { label, count })
    }

    /// Each action in full, as `told` by the explanation.
    fn possible(&self, told: impl Iterator<Item = String>) -> Option<SectionView> {
        let actions = &self.finding.actions;
        let rows = actions.iter().zip(told).take(TOLD);
        let mut rows: Vec<RowView> = rows
            .map(|(action, text)| row(self.verb(action), text))
            .collect();
        let left = left_out(actions.len() - rows.len(), &self.t.actions_left_out);
        rows.extend(left.map(|text| row("", text)));
        (!rows.is_empty()).then(|| SectionView {
            title: self.t.possible.clone(),
            rows,
        })
    }

    /// What can be ignored, once each: clues of one rule about the same thing are ignored
    /// together. The things first, then the folders they are in.
    fn ignorable(&self) -> Vec<Found> {
        let mut known = HashSet::new();
        let mut found = Vec::new();
        for (target, folder) in [(IgnoreTarget::Item, false), (IgnoreTarget::Folder, true)] {
            for (clue, position) in self.finding.clues.iter().zip(0..) {
                let Some(scope) = scope(self.finding, clue, folder) else {
                    continue;
                };
                if known.insert((clue.rule, scope.clone())) {
                    found.push(Found {
                        clue: position,
                        rule: clue.rule,
                        target,
                        scope,
                    });
                }
            }
        }
        found
    }

    /// Says how many of the things `found` have no button.
    fn not_offered(&self, found: usize) -> Option<SectionView> {
        let text = left_out(found.saturating_sub(MOST_ALONE), &self.t.clues_left_out)?;
        Some(SectionView {
            title: self.t.others.clone(),
            rows: vec![row("", text)],
        })
    }

    fn ignore(&self, found: &Found) -> String {
        let text = match found.target {
            IgnoreTarget::Item => &self.t.ignore_one,
            IgnoreTarget::Folder => &self.t.ignore_folder_one,
        };
        let name = quoted(scope_name(&found.scope), self.language);
        fill(text, &[("name", &name)])
    }

    /// The names written to be taken for something else.
    fn odd_names(&self) -> Option<SectionView> {
        let run = self.finding.programs.iter();
        let run = run.filter_map(|program| program.image.as_ref());
        let files = self.finding.facts().map(|facts| facts.on_disk());
        let actions = self.finding.actions.iter();
        let actions = actions.filter_map(|action| self.finding.program_of(action));
        let mut seen = HashSet::new();
        let odd = run
            .chain(files)
            .chain(actions)
            .filter(|path| seen.insert(*path));
        let odd = odd.filter_map(|path| path_text(path, 0, self.language).warning);
        let rows: Vec<RowView> = odd.take(ODD_NAMES).map(|text| row("", text)).collect();
        (!rows.is_empty()).then(|| SectionView {
            title: self.t.careful.clone(),
            rows,
        })
    }
}

/// The name of what is ignored.
pub(crate) fn scope_name(scope: &IgnoreScope) -> &str {
    match scope {
        IgnoreScope::File { path, .. } | IgnoreScope::Folder(path) => {
            path.file_name().unwrap_or(&path.text)
        }
        IgnoreScope::Autostart(entry) => &entry.name,
        IgnoreScope::Exclusion { value, .. } => value,
        IgnoreScope::Extension(extension) => &extension.id,
        IgnoreScope::Proxy(proxy) => &proxy.value,
        IgnoreScope::Hosts(line) => &line.host,
        IgnoreScope::Shortcut(shortcut) => shortcut.path.file_name().unwrap_or(&shortcut.path.text),
    }
}

/// The actions from the one that says most of what will happen.
pub(crate) fn telling(action: &Action) -> u8 {
    match action {
        Action::Quarantine { .. } => 0,
        Action::RemoveAutostart(_) => 1,
        Action::EnableDefender => 2,
        Action::RemoveExclusion { .. } => 3,
        Action::TerminateProcess(_) => 4,
    }
}

/// For the middle of a sentence.
pub(crate) fn decapitalised(text: &str) -> String {
    let mut chars = text.chars();
    let first = chars.next().map(|c| c.to_lowercase().to_string());
    first.unwrap_or_default() + chars.as_str()
}
