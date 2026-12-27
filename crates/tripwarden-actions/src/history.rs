//! What is written down about each step, and what an incomplete history still tells.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tripwarden_core::Action;

use crate::run::Failure;

/// One entry of the history of a run. The history passed back to [`resume`] and [`crate::undo`]
/// must be that of a single run: step numbers start again from zero in every plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub step: u32,
    pub action: Action,
    pub event: StepEvent,
}

/// What happened to a step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepEvent {
    /// Written before anything changes. `undo` is what [`crate::System::prepare`] read.
    Started {
        undo: Option<Vec<u8>>,
    },
    Finished(Outcome),
    UndoStarted,
    UndoFinished(Result<(), Failure>),
}

/// How a step ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Done,
    /// There was nothing left to do; this counts as success.
    AlreadyGone,
    Failed(Failure),
}

/// Which of the two operations on a step was left half done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Execution,
    Undo,
}

/// A step that started and has no recorded end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interrupted {
    pub step: u32,
    pub action: Action,
    pub phase: Phase,
}

/// Lists, by step number, the steps left half done. Nothing is retried on its own: whoever knows
/// the system can record `Finished` or `UndoFinished` after checking what happened, or call
/// [`crate::undo`]. A step already restored is not half done any more.
pub fn resume(history: &[Record]) -> Vec<Interrupted> {
    states(history)
        .into_iter()
        .filter_map(|(step, state)| {
            let phase = if state.restored {
                return None;
            } else if state.undoing {
                Phase::Undo
            } else if state.running {
                Phase::Execution
            } else {
                return None;
            };
            Some(Interrupted {
                step,
                action: state.action.clone(),
                phase,
            })
        })
        .collect()
}

/// Where one step stands after all its records.
pub(crate) struct State<'a> {
    pub action: &'a Action,
    /// Two records give this number different actions.
    pub damaged: bool,
    /// Started without a later end.
    pub running: bool,
    /// Some attempt succeeded. A failed one changed nothing.
    pub done: bool,
    /// Undo started without a later end.
    pub undoing: bool,
    /// An undo succeeded once; nothing takes this back.
    pub restored: bool,
    pub undo: Option<&'a [u8]>,
}

/// Reads records in order. A damaged history must not panic nor lead to undoing twice, so
/// whatever is in doubt counts as not to be touched.
pub(crate) fn states(history: &[Record]) -> BTreeMap<u32, State<'_>> {
    let mut states = BTreeMap::new();
    for record in history {
        let state = states.entry(record.step).or_insert(State {
            action: &record.action,
            damaged: false,
            running: false,
            done: false,
            undoing: false,
            restored: false,
            undo: None,
        });
        state.damaged |= *state.action != record.action;
        match &record.event {
            StepEvent::Started { undo } => {
                state.running = true;
                // The first data describes the system as it was before anything was done.
                if let Some(undo) = undo {
                    state.undo.get_or_insert(undo);
                }
            }
            StepEvent::Finished(outcome) => {
                state.running = false;
                state.done |= *outcome == Outcome::Done;
            }
            StepEvent::UndoStarted => state.undoing = true,
            StepEvent::UndoFinished(result) => {
                state.undoing = false;
                state.restored |= result.is_ok();
            }
        }
    }
    states
}
