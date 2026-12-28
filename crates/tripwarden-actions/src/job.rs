//! What is asked of the [`System`], as data that can be sent to another thread.

use tripwarden_core::Action;

use crate::run::{Failure, System};

/// One thing to do on the system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Job {
    /// Read what is needed to undo the action, changing nothing.
    Prepare(Action),
    /// Carry out the action just prepared, on the same [`System`].
    Execute(Action),
    /// Restore what these bytes describe.
    Undo(Vec<u8>),
    /// Delete for good what is kept to restore what these bytes describe.
    Discard(Vec<u8>),
    /// Tell how much is kept to restore each of these, changing nothing.
    Measure(Vec<Vec<u8>>),
}

/// What came of a [`Job`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Prepared(Result<Option<Vec<u8>>, Failure>),
    /// Of an action, an undo or a deletion.
    Ended(Result<(), Failure>),
    Measured(Vec<Result<u64, Failure>>),
}

impl Job {
    pub fn run(&self, system: &mut impl System) -> Answer {
        match self {
            Self::Prepare(action) => Answer::Prepared(system.prepare(action)),
            Self::Execute(action) => Answer::Ended(match action {
                Action::TerminateProcess(process) => system.terminate(process),
                Action::Quarantine { path, sha256 } => system.quarantine(path, sha256),
                Action::RemoveAutostart(entry) => system.remove_autostart(entry),
                Action::RemoveExclusion { kind, value } => system.remove_exclusion(*kind, value),
                Action::EnableDefender => system.enable_defender(),
            }),
            Self::Undo(undo) => Answer::Ended(system.undo(undo)),
            Self::Discard(undo) => Answer::Ended(system.discard(undo)),
            Self::Measure(items) => {
                Answer::Measured(items.iter().map(|undo| system.held_size(undo)).collect())
            }
        }
    }

    /// What to take for the answer when none will ever come: a failure after which nobody knows
    /// what happened.
    pub fn lost(&self) -> Answer {
        match self {
            Self::Prepare(_) => Answer::Prepared(Err(Failure::UNKNOWN)),
            Self::Execute(_) | Self::Undo(_) | Self::Discard(_) => {
                Answer::Ended(Err(Failure::UNKNOWN))
            }
            Self::Measure(items) => Answer::Measured(vec![Err(Failure::UNKNOWN); items.len()]),
        }
    }
}
