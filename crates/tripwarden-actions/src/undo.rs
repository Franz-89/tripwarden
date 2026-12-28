//! Undoing the steps of a history.

use std::collections::BTreeSet;

use tripwarden_core::Action;

use crate::history::{Record, State, StepEvent, states};
use crate::job::{Answer, Job};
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
    /// It could not be recorded first, or was not reached, so it was not tried.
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

/// Steps of a history being undone, last first, one [`Job`] at a time.
///
/// Every undo is recorded before and after; one recorded as successful is never repeated, while
/// one without a recorded end is tried again. The end of one that nobody knows is not recorded.
#[derive(Debug)]
pub struct Undoing {
    /// The next one is at the end.
    left: Vec<Next>,
    /// The one handed out.
    current: Option<(u32, Action)>,
    ended: Vec<UndoStep>,
}

#[derive(Debug)]
enum Next {
    Undo {
        step: u32,
        action: Action,
        data: Vec<u8>,
    },
    Skip(UndoStep),
}

impl Next {
    /// Its report when it is not tried.
    fn not_run(self) -> UndoStep {
        match self {
            Self::Undo { step, action, .. } => UndoStep {
                step,
                action: Some(action),
                result: UndoResult::NotRun,
                recorded: false,
            },
            Self::Skip(report) => report,
        }
    }
}

impl Undoing {
    /// All the steps of the history or only those in `steps`, including those left half done.
    pub fn new(history: &[Record], steps: Option<&[u32]>) -> Self {
        let states = states(history);
        let chosen: BTreeSet<u32> = match steps {
            Some(steps) => steps.iter().copied().collect(),
            None => states.keys().copied().collect(),
        };
        let left = chosen.into_iter().map(|step| {
            let state = states.get(&step);
            let action = state.map(|state| state.action.clone());
            match (state.ok_or(Skip::Unknown).and_then(restorable), action) {
                (Ok(data), Some(action)) => Next::Undo {
                    step,
                    action,
                    data: data.to_vec(),
                },
                (data, action) => Next::Skip(UndoStep {
                    step,
                    action,
                    result: UndoResult::Skipped(data.err().unwrap_or(Skip::Unknown)),
                    recorded: true,
                }),
            }
        });
        Self {
            left: left.collect(),
            current: None,
            ended: Vec::new(),
        }
    }

    /// Begins the next undo, once it is recorded. `None` when there is none.
    pub fn next_job<E>(&mut self, mut record: impl FnMut(&Record) -> Result<(), E>) -> Option<Job> {
        while let Some(next) = self.left.pop() {
            if let Next::Undo { step, action, data } = &next {
                let begun = record(&Record {
                    step: *step,
                    action: action.clone(),
                    event: StepEvent::UndoStarted,
                });
                if begun.is_ok() {
                    self.current = Some((*step, action.clone()));
                    return Some(Job::Undo(data.clone()));
                }
            }
            self.ended.push(next.not_run());
        }
        None
    }

    /// Takes the answer to the last job.
    pub fn take<E>(&mut self, answer: Answer, mut record: impl FnMut(&Record) -> Result<(), E>) {
        let Some((step, action)) = self.current.take() else {
            return;
        };
        let result = match answer {
            Answer::Ended(result) => result,
            // The answer to something else says nothing about this step.
            _ => Err(Failure::UNKNOWN),
        };
        let recorded = !result.is_err_and(Failure::is_unknown)
            && record(&Record {
                step,
                action: action.clone(),
                event: StepEvent::UndoFinished(result),
            })
            .is_ok();
        self.ended.push(UndoStep {
            step,
            action: Some(action),
            result: UndoResult::Finished(result),
            recorded,
        });
    }

    /// The step whose job is out, if there is one.
    pub fn current(&self) -> Option<(u32, &Action)> {
        self.current.as_ref().map(|(step, action)| (*step, action))
    }

    /// What happened to each step. Those that were not begun were not tried.
    pub fn report(self) -> UndoReport {
        let left = self.left.into_iter().rev();
        UndoReport {
            steps: self
                .ended
                .into_iter()
                .chain(left.map(Next::not_run))
                .collect(),
        }
    }
}

/// Undoes at once all the steps of the history or only those in `steps`, in the way described
/// for [`Undoing`].
pub fn undo<E>(
    history: &[Record],
    steps: Option<&[u32]>,
    system: &mut impl System,
    mut record: impl FnMut(&Record) -> Result<(), E>,
) -> UndoReport {
    let mut undoing = Undoing::new(history, steps);
    while let Some(job) = undoing.next_job(&mut record) {
        undoing.take(job.run(system), &mut record);
    }
    undoing.report()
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
