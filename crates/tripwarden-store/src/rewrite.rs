//! Writing what is kept into the next file, once the old one has grown with operations.
//!
//! The old file stays until the new one is wholly on the disk. Its end of snapshot is written
//! only after everything else has been synced, so a power cut cannot leave a file that looks
//! complete and is not.

use std::fs;
use std::mem;

use crate::error::{Error, Problem};
use crate::file::{self, Journal};
use crate::index::{Index, Place};
use crate::open;
use crate::record::{Entry, Record};
use crate::store::Store;

/// Operations appended after the snapshot beyond which the file is rewritten.
const JOURNAL_LIMIT: u64 = 8 << 20;
/// After a failed rewrite, the next attempt waits for the file to grow this much more.
const RETRY_AFTER: u64 = 1 << 20;

impl Store {
    /// Rewrites the file if it is long, or of an older version. The operation that made it so is
    /// already saved, so a failure is a problem to report and not an error of that operation. A
    /// file that cannot be converted goes on as it is: better than a service without a store.
    pub(crate) fn rewrite_if_due(&mut self) {
        let long = self.journal.len.saturating_sub(self.index.snapshot_end) > JOURNAL_LIMIT;
        if !(long || self.old_format) || self.journal.len < self.retry_at {
            return;
        }
        if let Err(error) = self.rewrite() {
            self.retry_at = self.journal.len.saturating_add(RETRY_AFTER);
            let kind = match error {
                Error::Io(error) => error.kind(),
                _ => std::io::ErrorKind::Other,
            };
            self.problems.push(Problem::NotRewritten { kind });
        }
    }

    pub(crate) fn rewrite(&mut self) -> Result<(), Error> {
        self.index.prune(self.now);
        let generation = open::generations(&self.dir)?
            .last()
            .map_or(self.generation, |&highest| highest.max(self.generation))
            .checked_add(1)
            .ok_or(Error::Exhausted)?;
        let path = file::path(&self.dir, generation);
        let mut journal = Journal::create(&path)?;
        match self.copy_into(&mut journal) {
            Ok((index, lost)) => {
                file::sync_folder(&self.dir);
                // The old file is closed before it is removed: Windows refuses otherwise.
                drop(mem::replace(&mut self.journal, journal));
                self.index = index;
                let damaged = mem::take(&mut self.damaged) || !lost.is_empty();
                self.problems
                    .extend(lost.iter().map(|&offset| Problem::DamagedLine { offset }));
                open::dispose(&self.dir, self.generation, damaged, &mut self.problems);
                self.generation = generation;
                self.retry_at = 0;
                self.old_format = false;
                file::sync_folder(&self.dir);
                Ok(())
            }
            Err(error) => {
                // A file left behind with its end of snapshot would win over the old one.
                let emptied = journal.truncate(0).is_ok();
                drop(journal);
                if fs::remove_file(&path).is_err() {
                    let file = format!("store-{generation}.log");
                    self.problems.push(Problem::NotRemoved { file });
                    self.journal.broken |= !emptied;
                }
                Err(error)
            }
        }
    }

    /// Writes the snapshot, and returns where things are in the new file together with the
    /// places of the old one that could not be read any more.
    fn copy_into(&self, journal: &mut Journal) -> Result<(Index, Vec<u64>), Error> {
        let old = &self.index;
        let mut new = Index::default();
        new.advance(old.revision, old.id);
        let mut lost = Vec::new();
        let header = Record::Header {
            version: crate::record::VERSION,
        };
        add(journal, &mut new, old.entry(header))?;

        // What the old file says about one line, or nothing if the line is damaged.
        let mut read = |place: Place| match self.journal.read(place) {
            Ok(record) => Ok(Some(record)),
            Err(Error::Damaged) => {
                lost.push(place.offset);
                Ok(None)
            }
            Err(error) => Err(error),
        };
        for finding in old.findings.values() {
            if let Some(Record::Finding {
                finding: content, ..
            }) = read(finding.place)?
            {
                let record = Record::Finding {
                    revision: finding.revision,
                    state: finding.state,
                    changed: finding.changed,
                    superseded: Vec::new(),
                    removed: Vec::new(),
                    untold: finding.untold,
                    finding: content,
                };
                add(journal, &mut new, old.entry(record))?;
            }
        }
        for item in &old.ignored {
            add(journal, &mut new, old.entry(Record::Ignored(item.clone())))?;
        }
        for &place in old.steps.values().flat_map(|step| &step.places) {
            if let Some(record) = read(place)? {
                add(journal, &mut new, old.entry(record))?;
            }
        }
        if let Some(place) = old.inventory
            && let Some(record) = read(place)?
        {
            add(journal, &mut new, old.entry(record))?;
        }
        if let Some(settings) = old.settings {
            add(journal, &mut new, old.entry(Record::Settings(settings)))?;
        }
        if old.set_aside > 0 {
            add(
                journal,
                &mut new,
                old.entry(Record::SetAside(old.set_aside)),
            )?;
        }
        journal.sync()?;
        add(journal, &mut new, old.entry(Record::Complete))?;
        journal.sync()?;
        Ok((new, lost))
    }
}

fn add(journal: &mut Journal, index: &mut Index, entry: Entry) -> Result<(), Error> {
    let line = file::encode(&entry)?;
    let place = Place {
        offset: journal.len,
        len: line.len(),
    };
    journal.append(&line, false)?;
    index.apply(entry, place);
    Ok(())
}
