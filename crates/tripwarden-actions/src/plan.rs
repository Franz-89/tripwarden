//! From the positions chosen by the user to an ordered list of checked steps.

use std::fmt;

use tripwarden_core::{Action, Finding};

use crate::checks::{Refusal, is_windows_folder, refusal};

/// One action that passed the checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub action: Action,
    /// Positions in `Finding::actions` that this step covers, ascending.
    pub positions: Vec<usize>,
}

/// One chosen action that must not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused {
    pub position: usize,
    pub reason: Refusal,
}

/// Checked steps of one finding. Only [`plan`] builds it, so nothing unchecked can be run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    finding: u64,
    steps: Vec<Step>,
    refused: Vec<Refused>,
}

impl Plan {
    /// Id of the finding the plan was made from.
    pub fn finding(&self) -> u64 {
        self.finding
    }

    /// Steps in the order they run.
    pub fn steps(&self) -> &[Step] {
        &self.steps
    }

    /// Chosen actions left out, by ascending position.
    pub fn refused(&self) -> &[Refused] {
        &self.refused
    }
}

/// Why no plan could be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanError {
    /// The finding has no action at this position: the choice was made on other data.
    UnknownPosition(usize),
    /// Without a usable Windows folder, system files could not be told apart.
    InvalidWindowsFolder,
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownPosition(position) => {
                write!(f, "the finding has no action at position {position}")
            }
            Self::InvalidWindowsFolder => {
                f.write_str("the Windows folder must be an absolute folder on a drive")
            }
        }
    }
}

impl std::error::Error for PlanError {}

/// Checks the actions at the `chosen` positions of a finding and puts them in order: processes,
/// files, autostart entries, exclusions, Defender. Equal actions become one step. A forbidden
/// action is left out and listed in [`Plan::refused`]; the others still run, which is better on an
/// infected PC than doing nothing.
pub fn plan(finding: &Finding, chosen: &[usize], windows_folder: &str) -> Result<Plan, PlanError> {
    if !is_windows_folder(windows_folder) {
        return Err(PlanError::InvalidWindowsFolder);
    }
    let mut chosen = chosen.to_vec();
    chosen.sort_unstable();
    chosen.dedup();

    let mut steps: Vec<Step> = Vec::new();
    let mut refused = Vec::new();
    for position in chosen {
        let action = finding
            .actions
            .get(position)
            .ok_or(PlanError::UnknownPosition(position))?;
        if let Some(reason) = refusal(finding, action, windows_folder) {
            refused.push(Refused { position, reason });
        } else if let Some(step) = steps.iter_mut().find(|step| same(&step.action, action)) {
            step.positions.push(position);
        } else {
            steps.push(Step {
                action: action.clone(),
                positions: vec![position],
            });
        }
    }
    // Stable: within one kind the order of the finding is kept.
    steps.sort_by_key(|step| rank(&step.action));
    Ok(Plan {
        finding: finding.id,
        steps,
        refused,
    })
}

/// Processes first, so that they cannot put back what is removed next; Defender last, so that it
/// does not act on files that are still being handled.
fn rank(action: &Action) -> u8 {
    match action {
        Action::TerminateProcess(_) => 0,
        Action::Quarantine { .. } => 1,
        Action::RemoveAutostart(_) => 2,
        Action::RemoveExclusion { .. } => 3,
        Action::EnableDefender => 4,
    }
}

/// Equal actions, ignoring the case that Windows ignores in paths and registry names.
fn same(first: &Action, second: &Action) -> bool {
    let fold = |text: &str| text.to_lowercase().replace('/', "\\");
    match (first, second) {
        (Action::RemoveAutostart(a), Action::RemoveAutostart(b)) => {
            a.kind == b.kind
                && fold(&a.location) == fold(&b.location)
                && fold(&a.name) == fold(&b.name)
                && fold(&a.command) == fold(&b.command)
                && a.target == b.target
        }
        (
            Action::RemoveExclusion { kind, value },
            Action::RemoveExclusion {
                kind: other_kind,
                value: other_value,
            },
        ) => kind == other_kind && fold(value) == fold(other_value),
        // Paths of files compare without case already.
        _ => first == second,
    }
}
