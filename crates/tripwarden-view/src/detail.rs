//! The open cards: what was read of each finding, kept as texts.

use std::collections::HashSet;

use tripwarden_core::{Action, Finding};
use tripwarden_explain::{Context, Moment, Section, clue_sentences, explain};
use tripwarden_protocol::{FindingSummary, FindingView, IgnoreTarget};

use crate::decision::Decision;
use crate::lines::scope;
use crate::window_texts::texts;
use crate::words::Counted;

/// Actions and clues shown for one finding, the first ones. No more actions fit in one decision.
const MAX_ACTIONS: usize = Decision::MAX_POSITIONS;
const MAX_CLUES: usize = 30;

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
    pub timeline: Vec<Moment>,
    pub technical: Vec<Section>,
    pub actions: Vec<ReadAction>,
    pub actions_left_out: usize,
    pub clues: Vec<ReadClue>,
    pub clues_left_out: usize,
}

#[derive(Debug)]
pub(crate) struct ReadAction {
    pub position: u32,
    pub text: String,
    /// In a word or two, for a button.
    pub verb: &'static str,
}

/// A clue that lets the user ignore something.
#[derive(Debug)]
pub(crate) struct ReadClue {
    pub position: u32,
    pub text: String,
    pub targets: Vec<IgnoreTarget>,
}

impl Card {
    pub fn new(id: u64) -> Self {
        Self {
            id,
            read: None,
            trouble: None,
            covers: 0,
            unread: true,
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

    pub fn answered(&mut self, known: u64, view: &FindingView, context: &Context) {
        self.read = Some(read(view, context));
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
}

/// The line of the list for a finding that was read whole.
pub(crate) fn summary(id: u64, view: &FindingView) -> FindingSummary {
    let times = view.finding.clues.iter().map(|clue| clue.at);
    let none = tripwarden_core::Timestamp(0);
    FindingSummary {
        id,
        revision: view.revision,
        state: view.state,
        level: view.finding.level,
        first_at: times.clone().min().unwrap_or(none),
        last_at: times.max().unwrap_or(none),
        rules: view.finding.clues.iter().map(|clue| clue.rule).collect(),
    }
}

fn read(view: &FindingView, context: &Context) -> Read {
    let finding = &view.finding;
    let explanation = explain(finding, context);
    let shown = explanation.actions.into_iter().zip(&finding.actions);
    let actions: Vec<ReadAction> = shown
        .zip(0..)
        .take(MAX_ACTIONS)
        .map(|((told, action), position)| ReadAction {
            position,
            text: told.text,
            verb: verb(action, context),
        })
        .collect();
    let (clues, clues_left_out) = clues(finding, context);
    Read {
        revision: view.revision,
        summary: explanation.summary,
        timeline: explanation.timeline,
        technical: explanation.details,
        actions_left_out: finding.actions.len() - actions.len(),
        actions,
        clues,
        clues_left_out,
    }
}

fn verb(action: &Action, context: &Context) -> &'static str {
    let t = &texts(context.language).card;
    match action {
        Action::TerminateProcess(_) => &t.terminate,
        Action::Quarantine { .. } => &t.quarantine,
        Action::RemoveAutostart(_) => &t.remove_autostart,
        Action::RemoveExclusion { .. } => &t.remove_exclusion,
        Action::EnableDefender => &t.enable_defender,
    }
}

/// What can be ignored, once each: clues of one rule about the same thing are ignored together.
fn clues(finding: &Finding, context: &Context) -> (Vec<ReadClue>, usize) {
    let mut known = HashSet::new();
    let mut found = Vec::new();
    let mut left_out = 0;
    for (index, clue) in finding.clues.iter().enumerate() {
        let targets = [(IgnoreTarget::Item, false), (IgnoreTarget::Folder, true)];
        let scopes = targets.map(|(target, folder)| Some((target, scope(finding, clue, folder)?)));
        let scopes: Vec<_> = scopes.into_iter().flatten().collect();
        let Ok(position) = u32::try_from(index) else {
            break;
        };
        if scopes.is_empty() {
            continue;
        }
        let targets = scopes.iter().map(|&(target, _)| target).collect();
        if !known.insert((
            clue.rule,
            scopes
                .into_iter()
                .map(|(_, scope)| scope)
                .collect::<Vec<_>>(),
        )) {
            continue;
        }
        if found.len() == MAX_CLUES {
            left_out += 1;
            continue;
        }
        found.push((index, position, targets));
    }
    let mut sentences = clue_sentences(finding, context);
    let clues = found
        .into_iter()
        .map(|(index, position, targets)| ReadClue {
            position,
            text: std::mem::take(&mut sentences[index]),
            targets,
        });
    (clues.collect(), left_out)
}

/// How many are not shown, when some are not.
pub(crate) fn left_out(count: usize, text: &Counted) -> Option<String> {
    (count > 0).then(|| text.of(u64::try_from(count).unwrap_or(u64::MAX)))
}
