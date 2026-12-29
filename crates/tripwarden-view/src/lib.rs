//! What the window and the tray icon show and ask, for whoever draws them.
//!
//! There is no thread, clock, file or connection here. What happens goes in as an [`Input`] with
//! the time it happened at, and what there is to do comes out as [`Effect`]s. Every text in a
//! view is ready to be drawn: in the language of the reader, and cleaned of the characters that
//! a hostile name could use to mislead.

#![forbid(unsafe_code)]

mod confirm;
mod decision;
#[cfg(test)]
mod decision_tests;
mod fresh;
mod input;
pub mod lines;
mod names;
mod outcome;
mod show;
mod words;

pub use confirm::{Confirmation, Item, confirmation, request};
pub use decision::Decision;
pub use fresh::{Fresh, read_fresh};
pub use input::{Alert, Effect, Failed, Input, Kind, List, Lost, Tab, UserAct};
pub use names::{PathText, path_text};
pub use outcome::{Ended, Outcome, Tone, not_shown, outcome};
pub use tripwarden_explain::{Language, Line};
