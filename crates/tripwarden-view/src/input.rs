//! What goes into the model and what comes out of it.

use tripwarden_core::Timestamp;
use tripwarden_explain::{Context, Language};
use tripwarden_protocol::{News, Request, Response};

use crate::decision::Decision;
use crate::views::{List, Page, Setting, Theme};

/// Which of the two programs that show something this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The icon warns, and reads little.
    Tray,
    /// The window reads the lists.
    Window,
}

/// Why there is no connection to the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lost {
    /// Nobody answers: the service is not running.
    Stopped,
    /// Another program took the name that the service answers to.
    NameTaken,
    /// The service speaks another version of the protocol.
    OtherVersion,
    /// The connection was there and ended.
    Dropped,
}

/// Why a request has no answer although the connection is still there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failed {
    /// It was not sent, or no answer came in time.
    NoAnswer,
    /// What came back could not be read.
    Unreadable,
}

/// Something that happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    Connected,
    /// Every request still without an answer will never have one.
    Lost(Lost),
    /// Every [`Effect::Send`] has one of these, or an [`Input::Lost`].
    Answer {
        ticket: u64,
        answer: Result<Response, Failed>,
    },
    News(News),
    User(UserAct),
    /// The time asked for with [`Effect::WakeAt`] has come. Also the first input of all.
    Woken,
    /// Who reads, their language or their time zone, is not what it was.
    Reader(Context),
    /// The look that was kept from the last time.
    Theme(Theme),
    /// Whether this copy of the program may ask for a decision; it may until told otherwise.
    Decisions {
        possible: bool,
    },
    /// The program that asked for a decision has ended: what it did may have changed the lists.
    DecisionOver,
}

/// Something the user did in the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserAct {
    Show(Page),
    /// The window was opened on this finding: its card opens, and the group it is in. Also before
    /// there is a connection: it is read and shown wherever it is.
    Find(u64),
    /// Opens or closes a card.
    Card {
        page: Page,
        card: u64,
        open: bool,
    },
    /// Opens or closes the informative findings.
    Group {
        open: bool,
    },
    /// Opens or closes the findings that are over.
    Closed {
        open: bool,
    },
    CheckNow,
    StopCheck,
    LoadMore(List),
    /// Presses a button of a card, by its number.
    Press {
        page: Page,
        card: u64,
        button: u32,
    },
    /// Picks one of the options of a setting, by its position.
    Choose {
        setting: Setting,
        option: usize,
    },
    Switch {
        setting: Setting,
        on: bool,
    },
}

/// What the user chose for this program alone, to be kept for the next time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preference {
    Theme(Theme),
    Language(Language),
}

/// Something to do, in the order given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Look for the service; the answer is [`Input::Connected`] or [`Input::Lost`].
    Connect,
    Send {
        ticket: u64,
        request: Request,
    },
    /// Give [`Input::Woken`] at this time. It takes the place of the one asked for before.
    WakeAt(Timestamp),
    /// Only of [`Kind::Tray`].
    Alert(Alert),
    /// Have the user confirm this in a program with the rights to do it.
    Decide(Decision),
    /// Keep this for the next time. It is in use already.
    Prefer(Preference),
    /// Something shown has changed: for [`Kind::Window`] a page, for [`Kind::Tray`] what
    /// [`Model::tray`](crate::Model::tray) gives.
    Redraw,
}

/// A notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    /// At most 63 units, as many as Windows shows.
    pub title: String,
    /// At most 255 units.
    pub text: String,
    /// What a click opens the window on.
    pub finding: Option<u64>,
}
