//! Running the steps of a plan through the [`System`] the caller provides.

use serde::{Deserialize, Serialize};
use tripwarden_core::{Action, AutostartEntry, ExclusionKind, ProcessKey, Sha256, WinPath};

use crate::history::{Outcome, Record, StepEvent};
use crate::plan::{Plan, Refused};

/// The real system, implemented where the actions happen.
///
/// An action that returns an error must have left the system as it was: nothing is undone for it.
///
/// The bytes returned by [`System::prepare`] are all [`System::undo`] gets back. They are written
/// in the history before the action runs; if they are too large to be recorded, it does not run.
pub trait System {
    /// Reads what is needed to undo `action`, changing nothing. `None` when it cannot be undone.
    /// On an error the action is not run and the error is its outcome.
    fn prepare(&mut self, action: &Action) -> Result<Option<Vec<u8>>, Failure>;
    fn terminate(&mut self, process: &ProcessKey) -> Result<(), Failure>;
    fn quarantine(&mut self, path: &WinPath, sha256: &Sha256) -> Result<(), Failure>;
    fn remove_autostart(&mut self, entry: &AutostartEntry) -> Result<(), Failure>;
    fn remove_exclusion(&mut self, kind: ExclusionKind, value: &str) -> Result<(), Failure>;
    fn enable_defender(&mut self) -> Result<(), Failure>;
    /// Restores what `undo` describes. After an interruption nobody knows whether the change it
    /// describes happened, or whether an earlier undo of it took effect: in both cases this must
    /// leave the system in the state described and succeed.
    fn undo(&mut self, undo: &[u8]) -> Result<(), Failure>;
    /// How many bytes are kept to restore what `undo` describes, changing nothing.
    /// [`Failure::AlreadyGone`] when nothing is kept for it any more.
    fn held_size(&mut self, undo: &[u8]) -> Result<u64, Failure> {
        let _ = undo;
        Err(Failure::Refused)
    }
    /// Deletes for good what is kept to restore what `undo` describes: it cannot be undone after
    /// this. [`Failure::AlreadyGone`] when nothing is kept for it any more.
    fn discard(&mut self, undo: &[u8]) -> Result<(), Failure> {
        let _ = undo;
        Err(Failure::Refused)
    }
}

/// Why an action or an undo did not happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    /// What the action is about no longer exists.
    AlreadyGone,
    /// It exists but is no longer what the user saw.
    Changed,
    /// The system refused to do it.
    Refused,
    /// The setting is managed by an organisation.
    Managed,
    /// The rights to do it are missing.
    NotAllowed,
    /// Any other system error code.
    Other(i32),
}

/// System error codes after which nobody knows how an action ended: it was given up on and may
/// still happen (`WAIT_TIMEOUT`), or it broke down half way (`ERROR_INTERNAL_ERROR`).
const UNKNOWN_OUTCOMES: [i32; 2] = [258, 1359];

/// What happened to one step of the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepReport {
    /// Number of the step in the history.
    pub step: u32,
    pub action: Action,
    /// Positions in `Finding::actions` that this step covers.
    pub positions: Vec<usize>,
    /// `None` when the step did not run because it could not be recorded first.
    pub outcome: Option<Outcome>,
    /// `false` when the history does not hold the outcome. If the step ran, it stays there as
    /// half done, with the data to undo it.
    pub recorded: bool,
}

/// Result of running a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub finding: u64,
    pub steps: Vec<StepReport>,
    pub refused: Vec<Refused>,
}

impl Report {
    /// Whether every chosen action was done, or had nothing left to do, and was recorded.
    pub fn succeeded(&self) -> bool {
        self.refused.is_empty()
            && self.steps.iter().all(|step| {
                step.recorded && matches!(step.outcome, Some(Outcome::Done | Outcome::AlreadyGone))
            })
    }
}

/// Runs the steps in order. For each one `record` is called with the data to undo it, before
/// anything changes, and again with the outcome; a step that cannot be recorded first does not
/// run. An outcome that is not known is not recorded: the step stays half done, with the data to
/// undo it. A failed step does not stop the others.
pub fn run<E>(
    plan: &Plan,
    system: &mut impl System,
    mut record: impl FnMut(&Record) -> Result<(), E>,
) -> Report {
    let steps = (0u32..)
        .zip(plan.steps())
        .map(|(number, step)| {
            let mut save = |event| {
                record(&Record {
                    step: number,
                    action: step.action.clone(),
                    event,
                })
                .is_ok()
            };
            let (undo, ready) = match system.prepare(&step.action) {
                Ok(undo) => (undo, Ok(())),
                Err(failure) => (None, Err(failure)),
            };
            let (outcome, recorded) = if save(StepEvent::Started { undo }) {
                // A step that could not be prepared did not run, whatever the error.
                let ran = ready.is_ok();
                let outcome = match ready.and_then(|()| execute(system, &step.action)) {
                    Ok(()) => Outcome::Done,
                    Err(Failure::AlreadyGone) => Outcome::AlreadyGone,
                    Err(failure) => Outcome::Failed(failure),
                };
                let unknown = ran
                    && matches!(outcome, Outcome::Failed(Failure::Other(code))
                        if UNKNOWN_OUTCOMES.contains(&code));
                let recorded = !unknown && save(StepEvent::Finished(outcome.clone()));
                (Some(outcome), recorded)
            } else {
                (None, false)
            };
            StepReport {
                step: number,
                action: step.action.clone(),
                positions: step.positions.clone(),
                outcome,
                recorded,
            }
        })
        .collect();
    Report {
        finding: plan.finding(),
        steps,
        refused: plan.refused().to_vec(),
    }
}

fn execute(system: &mut impl System, action: &Action) -> Result<(), Failure> {
    match action {
        Action::TerminateProcess(process) => system.terminate(process),
        Action::Quarantine { path, sha256 } => system.quarantine(path, sha256),
        Action::RemoveAutostart(entry) => system.remove_autostart(entry),
        Action::RemoveExclusion { kind, value } => system.remove_exclusion(*kind, value),
        Action::EnableDefender => system.enable_defender(),
    }
}
