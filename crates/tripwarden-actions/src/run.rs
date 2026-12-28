//! Running the steps of a plan through the [`System`] the caller provides.

use serde::{Deserialize, Serialize};
use tripwarden_core::{Action, AutostartEntry, ExclusionKind, ProcessKey, Sha256, WinPath};

use crate::history::{Outcome, Record, StepEvent};
use crate::job::{Answer, Job};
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
    /// A link among the folders of its path leads elsewhere, and none is followed.
    Redirected,
    /// The setting is managed by an organisation.
    Managed,
    /// The rights to do it are missing.
    NotAllowed,
    /// Any other system error code.
    Other(i32),
}

impl Failure {
    /// It was given up on and may still happen (`WAIT_TIMEOUT`).
    pub(crate) const UNKNOWN: Self = Self::Other(258);

    /// Whether nobody knows what happened: it was given up on, or it broke down half way
    /// (`ERROR_INTERNAL_ERROR`).
    pub fn is_unknown(self) -> bool {
        self == Self::UNKNOWN || self == Self::Other(1359)
    }
}

/// What happened to one step of the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepReport {
    /// Number of the step in the history.
    pub step: u32,
    pub action: Action,
    /// Positions in `Finding::actions` that this step covers.
    pub positions: Vec<usize>,
    /// `None` when the step did not run: it could not be recorded first, or was not reached.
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

/// A plan being run, one [`Job`] at a time: whoever runs the jobs chooses where and when.
///
/// For each step `record` is called with the data to undo it, before the job that changes
/// something is returned, and again with the outcome; a step that cannot be recorded first does
/// not run. An outcome that is not known is not recorded: the step stays half done, with the data
/// to undo it. A failed step does not stop the others.
#[derive(Debug)]
pub struct Running {
    plan: Plan,
    /// The steps that have ended, one way or another.
    ended: Vec<StepReport>,
    /// The next one is recorded, and its action was handed out.
    executing: bool,
}

impl Running {
    pub fn new(plan: Plan) -> Self {
        Self {
            plan,
            ended: Vec::new(),
            executing: false,
        }
    }

    /// The number of the step under way, or of the next one.
    pub fn step(&self) -> u32 {
        u32::try_from(self.ended.len()).unwrap_or(u32::MAX)
    }

    /// Begins the next step. `None` when there is none.
    pub fn next_job(&self) -> Option<Job> {
        let step = self.plan.steps().get(self.ended.len())?;
        Some(Job::Prepare(step.action.clone()))
    }

    /// Takes the answer to the last job. Returns the job that goes on with the same step, if it
    /// has not ended.
    pub fn take<E>(
        &mut self,
        answer: Answer,
        mut record: impl FnMut(&Record) -> Result<(), E>,
    ) -> Option<Job> {
        let number = self.step();
        let step = self.plan.steps().get(self.ended.len())?;
        let mut save = |event| {
            record(&Record {
                step: number,
                action: step.action.clone(),
                event,
            })
            .is_ok()
        };
        let executing = std::mem::take(&mut self.executing);
        let (outcome, recorded) = match answer {
            Answer::Prepared(Ok(undo)) if !executing => {
                if save(StepEvent::Started { undo }) {
                    self.executing = true;
                    return Some(Job::Execute(step.action.clone()));
                }
                (None, false)
            }
            // It did not run, whatever the error.
            Answer::Prepared(Err(failure)) if !executing => {
                if save(StepEvent::Started { undo: None }) {
                    let outcome = outcome(Err(failure));
                    let recorded = save(StepEvent::Finished(outcome.clone()));
                    (Some(outcome), recorded)
                } else {
                    (None, false)
                }
            }
            Answer::Ended(result) if executing => {
                let outcome = outcome(result);
                let unknown = result.is_err_and(Failure::is_unknown);
                let recorded = !unknown && save(StepEvent::Finished(outcome.clone()));
                (Some(outcome), recorded)
            }
            // The answer to something else says nothing about this step.
            _ => (executing.then_some(outcome(Err(Failure::UNKNOWN))), false),
        };
        self.ended.push(StepReport {
            step: number,
            action: step.action.clone(),
            positions: step.positions.clone(),
            outcome,
            recorded,
        });
        None
    }

    /// What happened to each step. Those that were not begun did not run.
    pub fn report(self) -> Report {
        let mut steps = self.ended;
        let left = (0u32..).zip(self.plan.steps()).skip(steps.len());
        let left = left.map(|(number, step)| StepReport {
            step: number,
            action: step.action.clone(),
            positions: step.positions.clone(),
            outcome: None,
            recorded: false,
        });
        steps.extend(left);
        Report {
            finding: self.plan.finding(),
            steps,
            refused: self.plan.refused().to_vec(),
        }
    }
}

fn outcome(result: Result<(), Failure>) -> Outcome {
    match result {
        Ok(()) => Outcome::Done,
        Err(Failure::AlreadyGone) => Outcome::AlreadyGone,
        Err(failure) => Outcome::Failed(failure),
    }
}

/// Runs a whole plan at once, in the way described for [`Running`].
pub fn run<E>(
    plan: &Plan,
    system: &mut impl System,
    mut record: impl FnMut(&Record) -> Result<(), E>,
) -> Report {
    let mut running = Running::new(plan.clone());
    let mut next = running.next_job();
    while let Some(job) = next {
        let same_step = running.take(job.run(system), &mut record);
        next = same_step.or_else(|| running.next_job());
    }
    running.report()
}
