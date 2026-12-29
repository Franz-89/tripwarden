//! What the window and the tray icon show and ask, for whoever draws them.
//!
//! There is no thread, clock, file or connection here. What happens goes in as an [`Input`] with
//! the time it happened at, and what there is to do comes out as [`Effect`]s. Every text in a
//! view is ready to be drawn: in the language of the reader, and cleaned of the characters that
//! a hostile name could use to mislead.

#![forbid(unsafe_code)]

mod decision;
mod input;

pub use decision::Decision;
pub use input::{Alert, Effect, Failed, Input, Kind, List, Lost, Tab, UserAct};
