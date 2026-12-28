//! What can be asked of the service, and by whom.

use std::fmt;

use serde::{Deserialize, Serialize};

/// A request with the number its answer will carry, chosen by who asks.
///
/// An unknown field refuses the whole request: it may be a condition that this version would
/// silently ignore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
    pub id: u64,
    pub request: Request,
}

/// Everything the service can be asked to do.
///
/// A request never names a command or a process, and nothing that changes the PC names a file: it
/// points at something the service already knows, by its number, so that no caller can aim the
/// service at a target of its choice. Only [`Request::ScanFile`] names a file, to have it read.
/// In lists, `cursor` is the [`Page::next`](crate::Page::next) of the page before.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Status,
    /// How many findings the service has closed for lack of room so far.
    SetAside,
    Findings {
        cursor: Option<u64>,
        limit: PageLimit,
    },
    Finding {
        id: u64,
    },
    History {
        cursor: Option<u64>,
        limit: PageLimit,
    },
    IgnoredItems {
        cursor: Option<u64>,
        limit: PageLimit,
    },
    QuarantineList {
        cursor: Option<u64>,
        limit: PageLimit,
    },
    /// Asks for [`News`](crate::News) on this connection.
    Subscribe,
    /// Begins a full check of the PC. It goes on also when the caller disconnects.
    StartCheck,
    /// Ends the check under way: only for who asked for it, or an administrator. It may be
    /// another than the caller has in mind: see [`Request::StopCheckNumber`].
    StopCheck,
    /// Ends the check with this number, and no other: [`ErrorCode::NotFound`] when it is not
    /// the one under way.
    ///
    /// [`ErrorCode::NotFound`]: crate::ErrorCode::NotFound
    StopCheckNumber {
        number: u64,
    },
    /// How the last check that ended went.
    LastCheck,
    /// `actions` are positions in the actions of the finding, as it was at `revision`.
    RunActions {
        finding: u64,
        revision: u64,
        actions: Vec<u32>,
    },
    /// Closes a finding, as it was at `revision`, without running any of its actions. Nothing
    /// changes on the PC, so it is allowed while the service only observes.
    Dismiss {
        finding: u64,
        revision: u64,
    },
    /// `steps` are positions in the steps of the run.
    Undo {
        run: u64,
        steps: Vec<u32>,
    },
    RestoreQuarantined {
        item: u64,
    },
    DeleteQuarantined {
        item: u64,
    },
    /// Stops reporting what the clue at position `clue` of the finding was about.
    AddIgnored {
        finding: u64,
        revision: u64,
        clue: u32,
        target: IgnoreTarget,
    },
    RemoveIgnored {
        item: u64,
    },
    ChangeSetting(Setting),
    StopProtection,
    /// Reads one file now and says what is known of it: [`Response::Scanned`], after a while.
    /// The path is an absolute one on a disk of this PC, with `\` between its parts; anything
    /// else is an [`ErrorCode::InvalidRequest`] and nothing is opened. Never a folder or a
    /// pattern: who has a folder to look at lists it with their own rights. A part that ends
    /// with a dot or a space, or that has the name of a device, is refused too: Windows would
    /// open something else. It changes nothing,
    /// but the service reads what the caller may not be allowed to.
    ///
    /// [`Response::Scanned`]: crate::Response::Scanned
    /// [`ErrorCode::InvalidRequest`]: crate::ErrorCode::InvalidRequest
    ScanFile {
        path: String,
    },
}

impl Request {
    /// Whether it changes something on the PC or in what gets reported, or tells about files
    /// that the caller may not be allowed to read.
    pub fn needs_administrator(&self) -> bool {
        // No catch-all arm: a new request does not compile until this is decided for it.
        match self {
            Self::Status
            | Self::SetAside
            | Self::Findings { .. }
            | Self::Finding { .. }
            | Self::History { .. }
            | Self::IgnoredItems { .. }
            | Self::QuarantineList { .. }
            | Self::Subscribe
            | Self::StartCheck
            | Self::StopCheck
            | Self::StopCheckNumber { .. }
            | Self::LastCheck => false,
            Self::RunActions { .. }
            | Self::Dismiss { .. }
            | Self::Undo { .. }
            | Self::RestoreQuarantined { .. }
            | Self::DeleteQuarantined { .. }
            | Self::AddIgnored { .. }
            | Self::RemoveIgnored { .. }
            | Self::ChangeSetting(_)
            | Self::StopProtection
            | Self::ScanFile { .. } => true,
        }
    }
}

/// How much an ignore entry covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IgnoreTarget {
    /// The file, autostart entry, exclusion, extension, proxy, line of the `hosts` file or
    /// shortcut itself.
    Item,
    /// The folder that holds it.
    Folder,
}

/// A change to one of the [`Settings`](crate::Settings).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Setting {
    /// Report only: no action can be run.
    ObserveOnly(bool),
    FullScriptLogging(bool),
    HashLists(bool),
    YaraRules(bool),
}

/// How many items one page may hold, from 1 to [`PageLimit::MAX`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct PageLimit(u32);

impl PageLimit {
    pub const MAX: u32 = 100;

    pub fn new(limit: u32) -> Option<Self> {
        (1..=Self::MAX).contains(&limit).then_some(Self(limit))
    }

    pub fn get(self) -> u32 {
        self.0
    }
}

impl TryFrom<u32> for PageLimit {
    type Error = &'static str;

    fn try_from(limit: u32) -> Result<Self, Self::Error> {
        Self::new(limit).ok_or("page limit out of range")
    }
}

impl From<PageLimit> for u32 {
    fn from(limit: PageLimit) -> Self {
        limit.0
    }
}

/// Who is on the other end of a connection; the service finds out from the system, never from
/// what the caller says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caller {
    User,
    Administrator,
}

/// A user as the system identifies them, such as by a Windows SID. It has no serialized form and
/// does not show itself in a log: it stays in the service.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct UserId(String);

impl UserId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }
}

impl fmt::Debug for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserId(..)")
    }
}

/// The role of a caller and, when the system tells it, which user it is. A caller whose user is
/// not known is not taken to be the one who asked for anything before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Who {
    pub caller: Caller,
    pub user: Option<UserId>,
}

impl From<Caller> for Who {
    fn from(caller: Caller) -> Self {
        Self { caller, user: None }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused;

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("this request needs an administrator")
    }
}

impl std::error::Error for Refused {}

/// Whether `caller` may make `request`.
pub fn authorize(request: &Request, caller: Caller) -> Result<(), Refused> {
    if caller == Caller::User && request.needs_administrator() {
        return Err(Refused);
    }
    Ok(())
}
