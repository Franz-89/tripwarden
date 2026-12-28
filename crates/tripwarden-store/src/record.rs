//! What the lines of the store say.

use serde::{Deserialize, Serialize};
use tripwarden_core::{Finding, Level, Timestamp};

use crate::types::{ActionEntry, Ignored, Inventory, Settings, State};

/// Raised when an older version would read a file wrongly: it skips the lines it does not know,
/// and would show as open what was closed in a state it has never heard of. A file of version 1
/// is read as it is, and converted at the opening.
pub(crate) const VERSION: u32 = 2;

/// One line, one operation: after an interruption it is wholly there or not at all.
#[derive(Serialize, Deserialize)]
pub(crate) struct Entry {
    /// Last revision and last id used, on every line, so that any surviving line is enough to
    /// recover them.
    pub revision: u64,
    pub id: u64,
    pub record: Record,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Record {
    /// First line of every file.
    Header {
        version: u32,
    },
    /// The file holds everything from here on: what came before it is a copy of the older file.
    Complete,
    /// Only moves the two numbers forward.
    Mark,
    Finding {
        revision: u64,
        state: State,
        changed: Timestamp,
        /// Findings this write replaces, each with its new revision.
        superseded: Vec<(u64, u64)>,
        /// Closed findings this write removes to make room.
        removed: Vec<u64>,
        /// The user has still to be told of it, as something of this level.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        untold: Option<Level>,
        finding: Box<Finding>,
    },
    State {
        finding: u64,
        revision: u64,
        state: State,
        changed: Timestamp,
    },
    Ignored(Ignored),
    Unignored(u64),
    Action(ActionEntry),
    Inventory(Inventory),
    Settings(Settings),
    /// How many findings were set aside so far, those removed since included.
    SetAside(u64),
    /// The user was told of every finding that waited for it at this level.
    Told(Level),
}
