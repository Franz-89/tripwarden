//! Decides which of the actions chosen by the user may run, in which order and with what outcome.
//! The real system stays behind [`System`].
//!
//! ```
//! use tripwarden_actions::plan;
//! use tripwarden_core::{Action, Finding, Level};
//!
//! let finding = Finding {
//!     id: 7,
//!     level: Level::High,
//!     clues: Vec::new(),
//!     programs: Vec::new(),
//!     files: Vec::new(),
//!     actions: vec![Action::EnableDefender],
//!     supersedes: Vec::new(),
//! };
//! let plan = plan(&finding, &[0], r"C:\Windows").unwrap();
//! assert_eq!(plan.steps()[0].action, Action::EnableDefender);
//! assert!(plan.refused().is_empty());
//! ```
//!
//! [`run`] then executes the plan, writing each step down before and after it, so that [`undo`] can
//! restore what was changed and [`resume`] can tell what an interruption left half done:
//!
//! ```
//! use tripwarden_actions::{Plan, Record, System, resume, run, undo};
//!
//! fn run_and_take_back(plan: &Plan, system: &mut impl System) -> bool {
//!     let mut history: Vec<Record> = Vec::new();
//!     let mut save = |record: &Record| {
//!         history.push(record.clone());
//!         Ok::<(), ()>(())
//!     };
//!     let done = run(plan, system, &mut save).succeeded();
//!     let written = history.clone();
//!     assert!(resume(&written).is_empty());
//!     done && undo(&written, None, system, |_| Ok::<(), ()>(())).succeeded()
//! }
//! ```
//!
//! The checks do not trust the rules engine: a finding read back from disk may be damaged.

#![forbid(unsafe_code)]

mod checks;
mod history;
mod plan;
mod run;
mod undo;

pub use checks::Refusal;
pub use history::{Interrupted, Outcome, Phase, Record, StepEvent, resume};
pub use plan::{Plan, PlanError, Refused, Step, plan};
pub use run::{Done, Failure, Report, StepReport, System, run};
pub use undo::{Skip, UndoReport, UndoResult, UndoStep, undo};
