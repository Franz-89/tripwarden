//! Running the steps of a plan through the [`System`] the caller provides.

use serde::{Deserialize, Serialize};
use tripwarden_core::{Action, AutostartEntry, ExclusionKind, ProcessKey, Sha256, WinPath};

use crate::history::{Outcome, Record, StepEvent};
use crate::plan::{Plan, Refused};

/// The real system, implemented where the actions happen.
///
/// The bytes returned in [`Done`] are all [`System::undo`] gets back. They end up in the history,
/// which limits their size: an action whose undo data would not fit should fail without doing
/// anything, because a step that is done but cannot be written down stays marked as interrupted.
pub trait System {
    fn terminate(&mut self, process: &ProcessKey) -> Result<Done, Failure>;
    fn quarantine(&mut self, path: &WinPath, sha256: &Sha256) -> Result<Done, Failure>;
    fn remove_autostart(&mut self, entry: &AutostartEntry) -> Result<Done, Failure>;
    fn remove_exclusion(&mut self, kind: ExclusionKind, value: &str) -> Result<Done, Failure>;
    fn enable_defender(&mut self) -> Result<Done, Failure>;
    fn undo(&mut self, undo: &[u8]) -> Result<(), Failure>;
}

/// What a successful action leaves behind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Done {
    /// `None` when the action cannot be undone.
    pub undo: Option<Vec<u8>>,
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
    /// `false` when the history does not hold the outcome. If the step ran, this report is then
    /// the only place with its undo data.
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
                step.recorded
                    && matches!(step.outcome, Some(Outcome::Done(_) | Outcome::AlreadyGone))
            })
    }
}

/// Runs the steps in order. `record` is called before each step and again with its outcome; a step
/// that cannot be recorded first does not run. A failed step does not stop the others.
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
            let (outcome, recorded) = if save(StepEvent::Started) {
                let outcome = execute(system, &step.action);
                let recorded = save(StepEvent::Finished(outcome.clone()));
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

fn execute(system: &mut impl System, action: &Action) -> Outcome {
    let result = match action {
        Action::TerminateProcess(process) => system.terminate(process),
        Action::Quarantine { path, sha256 } => system.quarantine(path, sha256),
        Action::RemoveAutostart(entry) => system.remove_autostart(entry),
        Action::RemoveExclusion { kind, value } => system.remove_exclusion(*kind, value),
        Action::EnableDefender => system.enable_defender(),
    };
    match result {
        Ok(done) => Outcome::Done(done),
        Err(Failure::AlreadyGone) => Outcome::AlreadyGone,
        Err(failure) => Outcome::Failed(failure),
    }
}
