//! What the lines say, and what is known after reading them.

use serde::{Deserialize, Serialize};

pub(crate) const VERSION: u32 = 1;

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
    Header { version: u32 },
    /// The file holds everything from here on: what came before it is a copy of the older file.
    Complete,
    /// Only moves the two numbers forward.
    Mark,
}

/// The content of the store as far as it has been read.
#[derive(Default)]
pub(crate) struct State {
    pub revision: u64,
    pub id: u64,
}

impl State {
    /// A line that changes neither number.
    pub fn entry(&self, record: Record) -> Entry {
        Entry {
            revision: self.revision,
            id: self.id,
            record,
        }
    }

    pub fn apply(&mut self, entry: &Entry) {
        self.advance(entry.revision, entry.id);
    }

    pub fn advance(&mut self, revision: u64, id: u64) {
        self.revision = self.revision.max(revision);
        self.id = self.id.max(id);
    }

    /// Text was lost. Each lost line was at least one byte long, so skipping one number per byte
    /// keeps a number that only that text held from being given out again.
    pub fn lose(&mut self, bytes: u64) {
        self.revision = self.revision.saturating_add(bytes);
        self.id = self.id.saturating_add(bytes);
    }
}
