//! Undoing the steps of a history.

use std::collections::BTreeSet;

use tripwarden_core::Action;

use crate::history::{Record, State, StepEvent, states};
use crate::run::{Failure, System};

/// Why a step was not undone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    /// The history has no such step.
    Unknown,
    /// The history gives this step two different actions.
    Damaged,
    AlreadyUndone,
    /// The step closed a process, changed nothing, or left nothing to restore from.
    NothingToRestore,
}

/// What an undo did with one step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UndoResult {
    Finished(Result<(), Failure>),
    /// It could not be recorded first, so it was not tried.
    NotRun,
    Skipped(Skip),
}

/// What happened to one step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoStep {
    pub step: u32,
    /// `None` for a step the history does not have.
    pub action: Option<Action>,
    pub result: UndoResult,
    /// `false` when something was tried, or should have been, and the history does not hold it.
    pub recorded: bool,
}

/// Result of an undo, in the order the steps were taken: last first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoReport {
    pub steps: Vec<UndoStep>,
}

impl UndoReport {
    /// Whether everything that can be restored is restored and recorded.
    pub fn succeeded(&self) -> bool {
        self.steps.iter().all(|step| {
            step.recorded
                && matches!(
                    step.result,
                    UndoResult::Finished(Ok(()))
                        | UndoResult::Skipped(Skip::AlreadyUndone | Skip::NothingToRestore)
                )
        })
    }
}

/// Undoes, last first, all the steps of the history or only those in `steps`, including those
/// left half done. Every undo is recorded before and after; one recorded as successful is never
/// repeated, while one without a recorded end is tried again.
pub fn undo<E>(
    history: &[Record],
    steps: Option<&[u32]>,
    system: &mut impl System,
    mut record: impl FnMut(&Record) -> Result<(), E>,
) -> UndoReport {
    let states = states(history);
    let chosen: BTreeSet<u32> = match steps {
        Some(steps) => steps.iter().copied().collect(),
        None => states.keys().copied().collect(),
    };
    let steps = chosen
        .into_iter()
        .rev()
        .map(|number| {
            let Some(state) = states.get(&number) else {
                return UndoStep {
                    step: number,
                    action: None,
                    result: UndoResult::Skipped(Skip::Unknown),
                    recorded: true,
                };
            };
            let mut save = |event| {
                record(&Record {
                    step: number,
                    action: state.action.clone(),
                    event,
                })
                .is_ok()
            };
            let (result, recorded) = match restorable(state) {
                Err(skip) => (UndoResult::Skipped(skip), true),
                Ok(data) if save(StepEvent::UndoStarted) => {
                    let result = system.undo(data);
                    let recorded = save(StepEvent::UndoFinished(result));
                    (UndoResult::Finished(result), recorded)
                }
                Ok(_) => (UndoResult::NotRun, false),
            };
            UndoStep {
                step: number,
                action: Some(state.action.clone()),
                result,
                recorded,
            }
        })
        .collect();
    UndoReport { steps }
}

/// The data to undo a step with, or why it must be left as it is.
fn restorable<'a>(state: &State<'a>) -> Result<&'a [u8], Skip> {
    if state.damaged {
        Err(Skip::Damaged)
    } else if state.restored {
        Err(Skip::AlreadyUndone)
    } else {
        state
            .undo
            // Half done counts as possibly changed.
            .filter(|_| state.running || state.done)
            // A closed process cannot come back, whatever a record claims.
            .filter(|_| !matches!(state.action, Action::TerminateProcess(_)))
            .ok_or(Skip::NothingToRestore)
    }
}
