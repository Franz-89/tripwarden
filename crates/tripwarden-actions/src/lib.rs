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
//!     proxy_programs: Vec::new(),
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
//! [`Running`] and [`Undoing`] do the same without waiting for the system: they hand out one
//! [`Job`] at a time, which another thread may carry out, and go on when they are given its answer.
//!
//! ```
//! use tripwarden_actions::{Plan, Record, Running, System};
//!
//! fn run_one_job_at_a_time(plan: Plan, system: &mut impl System) -> bool {
//!     let mut history: Vec<Record> = Vec::new();
//!     let mut running = Running::new(plan);
//!     let mut next = running.next_job();
//!     while let Some(job) = next {
//!         let answer = job.run(system);
//!         let save = |record: &Record| {
//!             history.push(record.clone());
//!             Ok::<(), ()>(())
//!         };
//!         next = running.take(answer, save).or_else(|| running.next_job());
//!     }
//!     running.report().succeeded()
//! }
//! ```
//!
//! The checks do not trust the rules engine: a finding read back from disk may be damaged.

#![forbid(unsafe_code)]

mod checks;
mod history;
mod job;
mod plan;
mod run;
mod undo;

pub use checks::Refusal;
pub use history::{Interrupted, Outcome, Phase, Record, StepEvent, resume};
pub use job::{Answer, Job};
pub use plan::{Plan, PlanError, Refused, Step, plan};
pub use run::{Failure, Report, Running, StepReport, System, run};
pub use undo::{Skip, UndoReport, UndoResult, UndoStep, Undoing, undo};
