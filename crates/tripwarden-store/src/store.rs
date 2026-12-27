use std::path::Path;

use tripwarden_core::Timestamp;

use crate::error::{Error, Problem};
use crate::file::{self, Journal};
use crate::open;
use crate::record::{Entry, Record, State};

/// What must survive a restart. Only one `Store` may be open on a folder at a time.
pub struct Store {
    journal: Journal,
    state: State,
}

impl Store {
    /// Opens the store in an existing folder, or starts an empty one there, and says what had to
    /// be repaired.
    pub fn open(dir: &Path, _now: Timestamp) -> Result<(Self, Vec<Problem>), Error> {
        let opened = open::open(dir)?;
        let store = Self {
            journal: opened.journal,
            state: opened.state,
        };
        Ok((store, opened.problems))
    }

    /// The highest finding id ever used, even if its finding is gone: new ones start above it.
    pub fn last_id(&self) -> u64 {
        self.state.id
    }

    pub fn raise_last_id(&mut self, id: u64) -> Result<(), Error> {
        if id <= self.state.id {
            return Ok(());
        }
        self.commit(self.state.revision, id, Record::Mark)
    }

    /// Returns once everything written so far is on the disk.
    pub fn flush(&mut self) -> Result<(), Error> {
        Ok(self.journal.sync()?)
    }

    /// Writes one operation and then applies it, as the next opening will.
    fn commit(&mut self, revision: u64, id: u64, record: Record) -> Result<(), Error> {
        let entry = Entry {
            revision,
            id,
            record,
        };
        self.journal.append(&file::encode(&entry)?)?;
        self.state.apply(&entry);
        Ok(())
    }
}
