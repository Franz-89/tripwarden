//! What the store remembers of the actions that were run.

use tripwarden_actions as actions;
use tripwarden_core::{Action, Timestamp};
use tripwarden_protocol::{Failure, Outcome, Step};
use tripwarden_store::{self as store, ActionEntry, Error, StepEntry, StepEvent, Store};

/// Bits of the number of a quarantined file that hold the step; the others hold the run.
const STEP_BITS: u32 = 20;

/// One step of a run, from everything recorded about it.
pub(crate) struct Past {
    pub step: u32,
    pub finding: u64,
    pub action: Action,
    pub at: Timestamp,
    /// `None` when it was interrupted.
    pub outcome: Option<Outcome>,
    /// When the outcome was recorded.
    pub ended: Timestamp,
    pub undone: bool,
    /// What was kept to undo it was deleted by the user.
    pub deleted: bool,
    undo: Option<Vec<u8>>,
}

impl Past {
    fn new(entries: Vec<ActionEntry>) -> Option<Self> {
        let first = entries.first()?;
        let mut past = Self {
            step: first.step,
            finding: first.finding,
            action: first.action.clone(),
            at: first.at,
            outcome: None,
            ended: first.at,
            undone: false,
            deleted: false,
            undo: None,
        };
        let mut undoing = false;
        for entry in entries {
            match entry.event {
                // The first data describes the system as it was before anything was done.
                StepEvent::Started { undo } => past.undo = past.undo.or(undo),
                // Recorded by a deletion: what could be restored is no longer there.
                StepEvent::Finished(store::Outcome::AlreadyGone) if undoing => past.deleted = true,
                StepEvent::Finished(outcome) => {
                    past.outcome = Some(shown(&outcome));
                    past.ended = entry.at;
                }
                StepEvent::UndoStarted => undoing = true,
                StepEvent::UndoFinished(result) => past.undone |= result.is_ok(),
            }
        }
        Some(past)
    }

    /// The data to undo the step with, if it changed something, or may have, that can be
    /// restored.
    pub fn undo(&self) -> Option<&[u8]> {
        let changed = matches!(self.outcome, None | Some(Outcome::Done));
        self.undo
            .as_deref()
            .filter(|_| changed && !self.undone && !self.deleted)
    }

    pub fn is_done(&self) -> bool {
        matches!(self.outcome, Some(Outcome::Done | Outcome::AlreadyGone)) && !self.undone
    }

    /// The data to undo it with, for a file that may be in quarantine.
    pub fn quarantined(&self) -> Option<&[u8]> {
        self.undo()
            .filter(|_| matches!(self.action, Action::Quarantine { .. }))
    }
}

impl From<Past> for Step {
    fn from(past: Past) -> Self {
        Self {
            can_undo: past.undo().is_some(),
            action: past.action,
            outcome: past.outcome,
            undone: past.undone,
        }
    }
}

/// Reads one step. `None` when it is not there, or can no longer be read: the others still can.
pub(crate) fn step(store: &Store, run: u64, step: u32) -> Result<Option<Past>, Error> {
    match store.step(run, step) {
        Ok(entries) => Ok(Past::new(entries)),
        Err(Error::Damaged) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The steps of a run that can be read, in order: positions in requests count these.
pub(crate) fn steps(store: &Store, run: u64) -> Result<Vec<Past>, Error> {
    let Some(next) = run.checked_add(1) else {
        return Ok(Vec::new());
    };
    let mut entries = store.steps(Some((next, 0)), usize::MAX);
    entries.retain(|entry| entry.run == run);
    read(store, &entries)
}

/// Reads the steps of one run, given latest first.
pub(crate) fn read(store: &Store, entries: &[StepEntry]) -> Result<Vec<Past>, Error> {
    let entries = entries.iter().rev();
    entries
        .filter_map(|entry| step(store, entry.run, entry.step).transpose())
        .collect()
}

/// The number that names a quarantined file.
pub(crate) fn item(run: u64, step: u32) -> Option<u64> {
    let fits = step < 1 << STEP_BITS && run < 1 << (u64::BITS - STEP_BITS);
    fits.then_some(run << STEP_BITS | u64::from(step))
}

/// The run and the step that a number stands for.
pub(crate) fn place(item: u64) -> (u64, u32) {
    let step = u32::try_from(item & ((1 << STEP_BITS) - 1)).unwrap_or(u32::MAX);
    (item >> STEP_BITS, step)
}

pub(crate) fn to_store(event: &actions::StepEvent) -> StepEvent {
    match event {
        actions::StepEvent::Started { undo } => StepEvent::Started { undo: undo.clone() },
        actions::StepEvent::Finished(outcome) => StepEvent::Finished(ended(outcome)),
        actions::StepEvent::UndoStarted => StepEvent::UndoStarted,
        actions::StepEvent::UndoFinished(result) => StepEvent::UndoFinished(result.map_err(stored)),
    }
}

fn ended(outcome: &actions::Outcome) -> store::Outcome {
    match outcome {
        actions::Outcome::Done => store::Outcome::Done,
        actions::Outcome::AlreadyGone => store::Outcome::AlreadyGone,
        actions::Outcome::Failed(failure) => store::Outcome::Failed(stored(*failure)),
    }
}

/// An outcome just reached, in the words of the messages.
pub(crate) fn outcome(outcome: &actions::Outcome) -> Outcome {
    shown(&ended(outcome))
}

/// A failure just met, in the words of the messages.
pub(crate) fn failure(failure: actions::Failure) -> Failure {
    told(stored(failure))
}

fn stored(failure: actions::Failure) -> store::Failure {
    match failure {
        actions::Failure::AlreadyGone => store::Failure::AlreadyGone,
        actions::Failure::Changed => store::Failure::Changed,
        actions::Failure::Refused => store::Failure::Refused,
        actions::Failure::Redirected => store::Failure::Redirected,
        actions::Failure::Managed => store::Failure::Managed,
        actions::Failure::NotAllowed => store::Failure::NotAllowed,
        actions::Failure::Other(code) => store::Failure::Other(code),
    }
}

fn shown(outcome: &store::Outcome) -> Outcome {
    match outcome {
        store::Outcome::Done => Outcome::Done,
        store::Outcome::AlreadyGone => Outcome::AlreadyGone,
        store::Outcome::Failed(failure) => Outcome::Failed(told(*failure)),
    }
}

fn told(failure: store::Failure) -> Failure {
    match failure {
        store::Failure::AlreadyGone => Failure::AlreadyGone,
        store::Failure::Changed => Failure::Changed,
        store::Failure::Refused => Failure::Refused,
        store::Failure::Redirected => Failure::Redirected,
        store::Failure::Managed => Failure::Managed,
        store::Failure::NotAllowed => Failure::NotAllowed,
        store::Failure::Other(code) => Failure::Other(code),
    }
}
