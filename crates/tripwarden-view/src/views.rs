//! What is shown, ready to be drawn: every text is cleaned and in the language of the reader.

use tripwarden_core::Level;
use tripwarden_explain::{Moment, Section};
use tripwarden_protocol::State;

use crate::input::{Tab, UserAct};

/// Declares what is shown. The tests turn it into data, to look at every text of it without
/// naming the fields: one that is added later is looked at too.
macro_rules! shown {
    ($($(#[$note:meta])* $kind:ident $name:ident $body:tt)+) => {$(
        $(#[$note])*
        #[derive(Debug, Clone, PartialEq)]
        #[cfg_attr(test, derive(serde::Serialize))]
        pub $kind $name $body
    )+};
}

shown! {
    /// A button, always drawn.
    struct Button {
        pub text: String,
        /// What pressing it does, or why it does nothing now.
        #[cfg_attr(test, serde(serialize_with = "for_tests::press"))]
        pub press: Result<UserAct, String>,
    }

    /// How good some news is; for the state of the service, the colour of the icon.
    #[derive(Copy, Eq)]
    enum Tone {
        Good,
        /// Something is left to look at, or is not known.
        Attention,
        Bad,
        /// Nothing is being watched, or there is no connection. Never of an outcome.
        Off,
    }

    struct StatusView {
        pub tone: Tone,
        pub title: String,
        pub lines: Vec<String>,
        pub check: CheckView,
    }

    /// The full check of the PC. A button takes the place of the progress, or stands beside it.
    struct CheckView {
        pub state: CheckState,
        /// What the state says in words: the progress, or how long to wait.
        pub text: String,
        /// One more sentence, such as what went wrong the last time.
        pub note: Option<String>,
        /// Begins a check, or ends the one under way when that may be possible.
        pub button: Option<Button>,
    }

    #[derive(Copy, Eq)]
    enum CheckState {
        Ready,
        /// Asked for, not yet begun.
        Starting,
        /// `total` is 0 until it is known. `done` is never more than `total`.
        Running { done: u32, total: u32 },
        /// As `Running`, asked for by somebody else.
        Others { done: u32, total: u32 },
        /// Too soon. In the window it counts down; the icon does not, and keeps the first number.
        Wait { seconds: u32 },
        Unavailable,
    }

    /// The page of the findings.
    ///
    /// The first reading puts the high risks first, then the newest; while `loading` the cards
    /// can still change place. After it nothing moves by itself: a change shows in the card where
    /// it is, a new high risk goes on top and a new finding to check at the bottom of `main`. A
    /// card that becomes a high risk goes on top too, unless it is open. A card that is closed
    /// stays, without decisions, until the user comes back to the page.
    struct FindingsView {
        pub loading: bool,
        /// Said above everything: what could not be read, or that there is nothing.
        pub note: Option<String>,
        /// The open ones that are a high risk or worth checking.
        pub main: Vec<CardView>,
        pub information: GroupView,
        pub closed: GroupView,
        pub more: MoreView,
    }

    /// Findings behind a line with their number.
    struct GroupView {
        /// With the number.
        pub title: String,
        pub count: usize,
        /// The group is open: `cards` is empty when it is not.
        pub shown: bool,
        pub cards: Vec<CardView>,
    }

    /// The end of a list.
    struct MoreView {
        /// Present when there is more to read.
        pub button: Option<Button>,
        /// Says that the rest is not shown here.
        pub note: Option<String>,
    }

    struct CardView {
        pub id: u64,
        pub revision: u64,
        pub level: Level,
        pub level_word: String,
        pub state: State,
        /// How it was closed; `None` while it is open.
        pub state_word: Option<String>,
        pub title: String,
        pub when: String,
        pub summary: String,
        /// Present when the card is open.
        pub details: Option<DetailsView>,
        /// Opens or closes the details, then the decisions about the whole finding.
        pub buttons: Vec<Button>,
    }

    /// What an open card says more. Everything is empty until it is read.
    struct DetailsView {
        /// Being read, or why it could not be.
        pub note: Option<String>,
        pub again: Option<Button>,
        pub timeline: Vec<Moment>,
        pub actions: Vec<ActionView>,
        /// Only what can be ignored, once each, and only when there are more than one: the
        /// buttons of a single one are on the card.
        pub clues: Vec<ClueView>,
        /// Said after the actions and after the clues when some are not here.
        pub actions_left_out: Option<String>,
        pub clues_left_out: Option<String>,
        pub technical: Vec<Section>,
    }

    struct ActionView {
        pub text: String,
        /// Does this action alone.
        pub button: Button,
    }

    struct ClueView {
        pub text: String,
        /// Ignores what the clue is about, or its folder.
        pub buttons: Vec<Button>,
    }

    /// The actions run together on a finding.
    struct RunView {
        pub run: u64,
        pub finding: u64,
        pub title: String,
        pub when: String,
        pub steps: Vec<StepView>,
        pub left_out: Option<String>,
        /// Undoes everything that can be, when that is more than one step.
        pub undo: Option<Button>,
    }

    struct StepView {
        pub text: String,
        /// How it ended.
        pub outcome: String,
        pub undo: Option<Button>,
    }

    /// A file in quarantine.
    struct ItemView {
        pub item: u64,
        pub name: String,
        /// Where it was.
        pub path: String,
        pub when: String,
        pub size: String,
        pub finding: u64,
        pub finding_text: String,
        pub restore: Button,
        pub delete: Button,
    }

    struct IgnoredView {
        pub item: u64,
        /// What kind of thing it is.
        pub what: String,
        /// Which one.
        pub which: String,
        /// The title of the rule that no longer speaks of it.
        pub rule: String,
        pub when: String,
        pub remove: Button,
    }

    struct SettingsView {
        pub settings: Vec<SettingView>,
        pub limits_title: String,
        pub limits: Vec<String>,
    }

    struct SettingView {
        pub name: String,
        pub explanation: String,
        /// `None` when the service has not said.
        pub on: Option<bool>,
        /// Turns it on or off.
        pub button: Button,
    }

    /// The fixed words of the window and of the menu of the icon.
    struct Labels {
        pub app: String,
        pub pages: Vec<PageLabel>,
        pub theme: String,
        pub theme_system: String,
        pub theme_light: String,
        pub theme_dark: String,
        pub language: String,
        pub italian: String,
        pub english: String,
        /// The titles of the parts of an open card.
        pub timeline: String,
        pub actions: String,
        pub clues: String,
        pub technical: String,
        /// The menu of the icon.
        pub open: String,
        pub quit: String,
        /// The buttons of the frame, for who does not see them.
        pub close: String,
        pub minimize: String,
        pub maximize: String,
    }

    struct PageLabel {
        #[cfg_attr(test, serde(skip))]
        pub page: Tab,
        pub text: String,
        /// The open findings to look at; `None` for the other pages, or when not known.
        pub count: Option<u32>,
    }
}

/// A page of rows, newest first.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct ListView<Row> {
    pub loading: bool,
    /// What could not be read, or that there is nothing.
    pub note: Option<String>,
    pub rows: Vec<Row>,
    pub more: MoreView,
}

#[cfg(test)]
mod for_tests {
    use serde::{Serialize, Serializer};

    use crate::input::UserAct;

    /// An act holds only numbers: what is read is why there is none.
    pub fn press<S: Serializer>(
        press: &Result<UserAct, String>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        press.as_ref().err().serialize(serializer)
    }
}
