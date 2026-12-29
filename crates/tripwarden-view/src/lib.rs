//! What the window and the tray icon show and ask, for whoever draws them.
//!
//! There is no thread, clock, file or connection here. What happens goes in as an [`Input`] with
//! the time it happened at, and what there is to do comes out as [`Effect`]s. Every text in a
//! view is ready to be drawn: in the language of the reader, and cleaned of the characters that
//! a hostile name could use to mislead.

#![forbid(unsafe_code)]

mod alerts;
mod cards;
mod check;
mod clock;
mod decision;
mod detail;
mod findings;
mod ignorable;
mod input;
mod link;
mod lists;
mod model;
mod rights;
mod rows;
mod status;
mod views;
mod window_texts;

#[cfg(test)]
mod tests;

pub use decision::Decision;
pub use input::{Alert, Effect, Failed, Input, Kind, List, Lost, Tab, UserAct};
pub use model::Model;
pub use views::{
    ActionView, Button, CardView, CheckState, CheckView, ClueView, DetailsView, FindingsView,
    GroupView, IgnoredView, ItemView, Labels, ListView, MoreView, PageLabel, RunView, SettingView,
    SettingsView, StatusView, StepView, Tone,
};
