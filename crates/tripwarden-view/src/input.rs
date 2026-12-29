//! What goes into the model and what comes out of it.

use tripwarden_core::Timestamp;
use tripwarden_explain::Context;
use tripwarden_protocol::{News, Request, Response};

use crate::decision::Decision;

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
    /// Whether this copy of the program may ask for a decision; it may until told otherwise.
    Decisions {
        possible: bool,
    },
    /// The program that asked for a decision has ended: what it did may have changed the lists.
    DecisionOver,
}

/// The pages of the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Findings,
    History,
    Quarantine,
    Ignored,
    Settings,
}

/// The lists that are read a page at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum List {
    Findings,
    History,
    Quarantine,
    Ignored,
}

/// Something the user did in the window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserAct {
    Show(Tab),
    OpenCard(u64),
    CloseCard(u64),
    /// Opens or closes the group of the findings that are only information.
    ShowInformation(bool),
    /// Opens or closes the group of the findings that are over.
    ShowClosed(bool),
    CheckNow,
    StopCheck,
    LoadMore(List),
    /// Presses a button that carries a decision.
    Decide(Decision),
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
    /// Something shown has changed.
    Redraw,
}

/// A notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub title: String,
    pub text: String,
    /// What a click opens the window on.
    pub finding: Option<u64>,
}
