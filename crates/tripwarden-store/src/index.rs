//! What is kept in memory: the numbers, and where on disk the rest is. Writing and reading a
//! line change it through the same function, so a reopened store is the one that was closed.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use tripwarden_core::{Action, Level, Timestamp};

use crate::record::{Entry, Record};
use crate::types::{Ignored, Outcome, Settings, State, StepEvent, path_digest};

/// How long closed findings and finished actions are kept.
const KEEP_MS: i64 = 90 * 86_400_000;

/// Where a line is in the file, newline included.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Place {
    pub offset: u64,
    pub len: usize,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct FindingIndex {
    pub revision: u64,
    pub state: State,
    pub changed: Timestamp,
    /// The level at which the user has still to be told of it.
    pub untold: Option<Level>,
    pub place: Place,
}

pub(crate) struct StepIndex {
    pub finding: u64,
    pub at: Timestamp,
    pub undoable: bool,
    /// The last thing recorded is that an undo, or a deletion, began.
    pub half_undone: bool,
    /// The file it moved to quarantine, or may have, and when.
    pub moved: Option<(NonZeroU64, Timestamp)>,
    pub places: Vec<Place>,
}

#[derive(Default)]
pub(crate) struct Index {
    pub revision: u64,
    pub id: u64,
    pub findings: BTreeMap<u64, FindingIndex>,
    pub ignored: Vec<Ignored>,
    pub steps: BTreeMap<(u64, u32), StepIndex>,
    pub inventory: Option<Place>,
    pub settings: Option<Settings>,
    pub set_aside: u64,
    /// Where the operations appended after the snapshot begin.
    pub snapshot_end: u64,
}

impl Index {
    /// A line that changes neither number.
    pub fn entry(&self, record: Record) -> Entry {
        Entry {
            revision: self.revision,
            id: self.id,
            record,
        }
    }

    pub fn advance(&mut self, revision: u64, id: u64) {
        self.revision = self.revision.max(revision);
        self.id = self.id.max(id);
    }

    /// Text was lost. Each lost line was at least one byte long, so skipping one number per byte
    /// keeps a number that only that text held from being given out again.
    pub fn lose(&mut self, bytes: u64) {
        self.revision = self.revision.saturating_add(bytes);
        self.id = self.id.saturating_add(bytes);
    }

    pub fn apply(&mut self, entry: Entry, place: Place) {
        self.advance(entry.revision, entry.id);
        match entry.record {
            Record::Header { .. } | Record::Mark => {}
            Record::Complete => self.snapshot_end = place.offset + place.len as u64,
            Record::Finding {
                revision,
                state,
                changed,
                superseded,
                removed,
                untold,
                finding,
            } => {
                let index = FindingIndex {
                    revision,
                    state,
                    changed,
                    untold,
                    place,
                };
                self.findings.insert(finding.id, index);
                for (id, revision) in superseded {
                    self.set_state(id, revision, State::Superseded, changed);
                }
                for id in removed {
                    self.findings.remove(&id);
                }
            }
            Record::State {
                finding,
                revision,
                state,
                changed,
            } => self.set_state(finding, revision, state, changed),
            Record::Ignored(item) => self.ignored.push(item),
            Record::Unignored(number) => self.ignored.retain(|item| item.number != number),
            Record::Action(action) => {
                let step = self
                    .steps
                    .entry((action.run, action.step))
                    .or_insert_with(|| StepIndex {
                        finding: action.finding,
                        at: action.at,
                        undoable: false,
                        half_undone: false,
                        moved: None,
                        places: Vec::new(),
                    });
                step.at = action.at;
                match (&action.action, &action.event) {
                    // From the start, as below.
                    (Action::Quarantine { path, .. }, StepEvent::Started { .. }) => {
                        step.moved = Some((path_digest(path), action.at));
                    }
                    (
                        _,
                        StepEvent::Finished(Outcome::Failed(_)) | StepEvent::UndoFinished(Ok(())),
                    ) => {
                        step.moved = None;
                    }
                    _ => {}
                }
                match action.event {
                    // From the start: an interrupted action may have changed something.
                    StepEvent::Started { undo: Some(_) } => step.undoable = true,
                    StepEvent::Finished(Outcome::AlreadyGone | Outcome::Failed(_))
                    | StepEvent::UndoFinished(Ok(())) => step.undoable = false,
                    _ => {}
                }
                step.half_undone = matches!(action.event, StepEvent::UndoStarted);
                step.places.push(place);
            }
            Record::Inventory(_) => self.inventory = Some(place),
            Record::Settings(settings) => self.settings = Some(settings),
            Record::SetAside(total) => self.set_aside = total,
            Record::Told(level) => {
                for finding in self.findings.values_mut() {
                    finding.untold = finding.untold.filter(|&untold| untold != level);
                }
            }
        }
    }

    fn set_state(&mut self, id: u64, revision: u64, state: State, changed: Timestamp) {
        if let Some(finding) = self.findings.get_mut(&id) {
            finding.revision = revision;
            finding.state = state;
            finding.changed = changed;
            // Nothing is left to say about what the user has closed. Setting it aside was not
            // the user's choice.
            if !matches!(state, State::Open | State::SetAside) {
                finding.untold = None;
            }
        }
    }

    /// Forgets what is old enough. Open findings and steps that can still be
    /// undone are never old enough.
    pub fn prune(&mut self, now: Timestamp) {
        let recent = |at: Timestamp| now.0.saturating_sub(at.0) <= KEEP_MS;
        self.findings
            .retain(|_, finding| finding.state == State::Open || recent(finding.changed));
        self.steps
            .retain(|_, step| step.undoable || recent(step.at));
    }
}
