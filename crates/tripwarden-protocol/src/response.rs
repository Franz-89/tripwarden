//! What the service sends: answers to requests and, to subscribers, news.

use serde::{Deserialize, Serialize};

use crate::frame::{FrameError, MAX_RESPONSE_BYTES};
use crate::request::{PageLimit, Refused};
use crate::view::{
    FindingSummary, FindingView, IgnoredItem, QuarantinedItem, Run, Status, UndoResult,
};

/// One message from the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerMessage {
    /// The answer to the request with this number.
    Reply { id: u64, response: Response },
    /// Sent to subscribers between two answers. [`News::Closing`] goes to any connection.
    News(News),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum News {
    /// A finding appeared or changed.
    Finding(FindingSummary),
    Status(Status),
    /// How far the running check has come.
    CheckProgress {
        done: u32,
        total: u32,
    },
    /// The service is about to close this connection, subscribed or not. Nothing follows; on a
    /// refused connection it comes only after both greetings. It may never arrive: the connection
    /// then just ends.
    Closing(ClosingReason),
}

/// Why the service closes a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClosingReason {
    TooManyConnections,
    /// More news was waiting to be read than the service keeps.
    TooMuchNews,
    ServiceStopping,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Response {
    Status(Status),
    /// Also those that the service no longer keeps, in this run and before.
    SetAside(u64),
    Findings(Page<FindingSummary>),
    Finding(Box<FindingView>),
    History(Page<Run>),
    IgnoredItems(Page<IgnoredItem>),
    QuarantineList(Page<QuarantinedItem>),
    /// The outcome of the actions just run.
    Ran(Run),
    /// The outcome of each step that was asked to be undone.
    Undone(Vec<UndoResult>),
    Done,
    Error(ErrorCode),
}

/// Why a request was not carried out. A code only: text taken from events could mislead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The finding is no longer the revision the user saw: show it again.
    Changed,
    NotFound,
    NotAuthorized,
    InvalidRequest,
    /// Actions are off while the service only observes.
    ObserveOnly,
    Busy,
    /// An action, an undo or a deletion asked for before is still under way: one at a time.
    ActionRunning,
    StorageFull,
    /// The answer does not fit in one message.
    TooLarge,
    Internal,
}

impl From<Refused> for ErrorCode {
    fn from(_: Refused) -> Self {
        Self::NotAuthorized
    }
}

/// Room left in a message for what surrounds the items of a page.
const AROUND_THE_ITEMS: usize = 1024;

/// Part of a list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// The cursor to ask the following page with; `None` on the last page.
    pub next: Option<u64>,
}

impl<T: Serialize> Page<T> {
    /// Takes items until `limit`, or until one more would not fit in a message. `items` are those
    /// after the cursor of the request; `cursor` gives the one to continue after an item.
    ///
    /// [`FrameError::TooLarge`] when the first item alone does not fit.
    pub fn fill(
        items: impl IntoIterator<Item = T>,
        limit: PageLimit,
        cursor: impl Fn(&T) -> u64,
    ) -> Result<Self, FrameError> {
        let mut page = Self {
            items: Vec::new(),
            next: None,
        };
        let mut room = MAX_RESPONSE_BYTES - AROUND_THE_ITEMS;
        for item in items {
            // One byte more for the comma between items.
            let size = serde_json::to_vec(&item)
                .map_err(|_| FrameError::Invalid)?
                .len()
                + 1;
            if u32::try_from(page.items.len()) == Ok(limit.get()) || size > room {
                let last = page.items.last().ok_or(FrameError::TooLarge)?;
                page.next = Some(cursor(last));
                break;
            }
            room -= size;
            page.items.push(item);
        }
        Ok(page)
    }
}
