//! Decides which of the actions chosen by the user may run, and in which order.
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
//! The checks do not trust the rules engine: a finding read back from disk may be damaged.

#![forbid(unsafe_code)]

mod checks;
mod plan;

pub use checks::Refusal;
pub use plan::{Plan, PlanError, Refused, Step, plan};
