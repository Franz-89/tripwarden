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
mod confirm;
mod decision;
mod detail;
mod findings;
mod fresh;
mod input;
pub mod lines;
mod link;
mod lists;
mod model;
mod names;
mod offers;
mod outcome;
mod rows;
mod settings;
mod show;
mod status;
mod views;
mod window_texts;
mod words;

#[cfg(test)]
mod decision_tests;
#[cfg(test)]
mod tests;

pub use confirm::{Confirmation, Item, confirmation, request};
pub use decision::Decision;
pub use fresh::{Fresh, read_fresh};
pub use input::{Alert, Effect, Failed, Input, Kind, Lost, Preference, UserAct};
pub use model::Model;
pub use names::{PathText, path_text};
pub use outcome::{Ended, Outcome, not_shown, outcome};
pub use tripwarden_core::{Level, Timestamp};
pub use tripwarden_explain::{Context, Language, Line};
pub use views::{
    BadgeView, ButtonKind, ButtonView, CardView, CheckState, CheckView, DetailsView, FindingsView,
    GroupView, HeaderView, Labels, List, ListView, Mark, MomentView, MoreView, NoteView, Page,
    PageView, RowView, ScreenView, SectionView, Setting, SettingControl, SettingRow, SettingsGroup,
    SettingsView, StatusView, TabView, Theme, Tone, TrayView,
};
