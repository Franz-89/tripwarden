use std::collections::BTreeSet;
use std::mem;
use std::ops::Bound;
use std::path::{Path, PathBuf};

use tripwarden_core::Timestamp;

use crate::error::{Error, Limit, Problem};
use crate::file::{self, Journal};
use crate::index::{Index, Place};
use crate::open;
use crate::record::{Entry, Record};
use crate::types::{
    ActionEntry, FindingEntry, Ignored, Inventory, MovedFile, Settings, State, StepEntry,
    StepEvent, StoredFinding,
};
use tripwarden_core::{Finding, IgnoreEntry, Level};

/// Findings kept at most, besides [`RESERVED_FINDING`]; closed ones make room for new ones.
pub const MAX_FINDINGS: usize = 2000;
/// The id of a finding that always has a place, and gives it up for no other.
pub const RESERVED_FINDING: u64 = 0;
pub const MAX_IGNORED: usize = 1000;
pub const MAX_STEPS: usize = 10_000;
/// Largest undo data of one step.
pub const MAX_UNDO_BYTES: usize = 1 << 20;
/// Entries of one step beyond which no further attempt to undo it is recorded.
const MAX_STEP_ENTRIES: usize = 32;

/// What must survive a restart. Only one `Store` may be open on a folder at a time.
pub struct Store {
    pub(crate) journal: Journal,
    pub(crate) index: Index,
    pub(crate) dir: PathBuf,
    pub(crate) generation: u64,
    pub(crate) damaged: bool,
    /// The file is still in the format of an older version.
    pub(crate) old_format: bool,
    /// Every operation waits for the disk, as in [`Store::synced`].
    pub(crate) durable: bool,
    /// The latest time the caller has given.
    pub(crate) now: Timestamp,
    pub(crate) retry_at: u64,
    pub(crate) problems: Vec<Problem>,
}

impl Store {
    /// Opens the store in an existing folder, or starts an empty one there, and says what had to
    /// be repaired.
    pub fn open(dir: &Path, now: Timestamp) -> Result<(Self, Vec<Problem>), Error> {
        let opened = open::open(dir)?;
        let mut store = Self {
            journal: opened.journal,
            index: opened.state,
            dir: dir.to_owned(),
            generation: opened.generation,
            damaged: opened.damaged,
            old_format: opened.old_format,
            durable: false,
            now,
            retry_at: 0,
            problems: opened.problems,
        };
        store.index.prune(now);
        if store.old_format {
            store.rewrite_if_due();
        }
        let problems = store.take_problems();
        Ok((store, problems))
    }

    /// Whether the file is still of an older version. Until it is converted nothing is written
    /// to it: that version would not understand it, and would no longer read all of its store.
    pub fn needs_conversion(&self) -> bool {
        self.old_format
    }

    /// Converts a file of an older version, if the opening could not.
    pub fn convert(&mut self) -> Result<(), Error> {
        if self.old_format {
            self.rewrite()?;
        }
        Ok(())
    }

    /// The highest finding id ever used, even if its finding is gone: new ones start above it.
    pub fn last_id(&self) -> u64 {
        self.index.id
    }

    pub fn raise_last_id(&mut self, id: u64) -> Result<(), Error> {
        if id <= self.index.id {
            return Ok(());
        }
        self.commit(self.index.revision, id, Record::Mark, false)
    }

    /// Saves a new finding or the new content of a known one, and returns its revision. It is
    /// open again unless the user ignored it and it still proposes nothing. The findings it
    /// supersedes are marked as such, except those that were closed.
    pub fn save_finding(&mut self, finding: &Finding, now: Timestamp) -> Result<u64, Error> {
        self.save(finding, None, now)
    }

    /// The same, remembering until [`Store::told`] that the user has still to be told of it.
    pub fn save_untold(&mut self, finding: &Finding, now: Timestamp) -> Result<u64, Error> {
        self.save(finding, Some(finding.level), now)
    }

    fn save(
        &mut self,
        finding: &Finding,
        untold: Option<Level>,
        now: Timestamp,
    ) -> Result<u64, Error> {
        self.now = self.now.max(now);
        let mut revision = self.index.revision;
        let mut superseded: Vec<(u64, u64)> = Vec::new();
        let mut seen = BTreeSet::from([finding.id]);
        for &id in &finding.supersedes {
            let known = self.index.findings.get(&id);
            let stands =
                known.is_some_and(|known| matches!(known.state, State::Open | State::SetAside));
            if seen.insert(id) && stands {
                revision = after(revision)?;
                superseded.push((id, revision));
            }
        }
        let previous = self.index.findings.get(&finding.id);
        let state = match previous {
            Some(known) if known.state == State::Ignored && finding.actions.is_empty() => {
                State::Ignored
            }
            _ => State::Open,
        };
        let removed = match previous {
            Some(_) => Vec::new(),
            None if finding.id == RESERVED_FINDING => Vec::new(),
            None => self.room_for_a_finding(&superseded)?,
        };
        revision = after(revision)?;
        let record = Record::Finding {
            revision,
            state,
            changed: now,
            superseded,
            removed,
            untold: untold.or(previous.and_then(|known| known.untold)),
            finding: Box::new(finding.clone()),
        };
        self.commit(revision, self.index.id.max(finding.id), record, false)?;
        Ok(revision)
    }

    /// The closed findings to remove so that one more fits, oldest first. The user has decided
    /// nothing about those set aside: they go when there are no others.
    fn room_for_a_finding(&self, superseded: &[(u64, u64)]) -> Result<Vec<u64>, Error> {
        let reserved = self.index.findings.contains_key(&RESERVED_FINDING);
        let count = self.index.findings.len() - usize::from(reserved);
        if count < MAX_FINDINGS {
            return Ok(Vec::new());
        }
        let mut closed: Vec<_> = self
            .index
            .findings
            .iter()
            .filter(|&(&id, _)| id != RESERVED_FINDING)
            .filter(|&(&id, finding)| {
                finding.state != State::Open || superseded.iter().any(|&(other, _)| other == id)
            })
            .map(|(&id, finding)| {
                let set_aside = finding.state == State::SetAside;
                (set_aside, finding.changed, finding.revision, id)
            })
            .collect();
        closed.sort_unstable();
        let needed = count - MAX_FINDINGS + 1;
        if closed.len() < needed {
            return Err(Error::Full(Limit::Findings));
        }
        Ok(closed.into_iter().take(needed).map(|(.., id)| id).collect())
    }

    /// The findings the user has still to be told of, and at which level.
    pub fn untold(&self) -> Vec<(u64, Level)> {
        let findings = self.index.findings.iter();
        findings
            .filter_map(|(&id, finding)| Some((id, finding.untold?)))
            .collect()
    }

    /// The user was told of every finding that waited for it at this level.
    pub fn told(&mut self, level: Level) -> Result<(), Error> {
        if !self.untold().iter().any(|&(_, untold)| untold == level) {
            return Ok(());
        }
        let revision = after(self.index.revision)?;
        self.commit(revision, self.index.id, Record::Told(level), false)
    }

    /// How long a finding is on the disk; `None` when it is not there.
    pub fn size_of(&self, id: u64) -> Option<usize> {
        self.index.findings.get(&id).map(|known| known.place.len)
    }

    /// Returns the revision of the finding, which stays the same if it already had that state.
    pub fn set_state(&mut self, id: u64, state: State, now: Timestamp) -> Result<u64, Error> {
        self.now = self.now.max(now);
        let known = self
            .index
            .findings
            .get(&id)
            .ok_or(Error::UnknownFinding(id))?;
        if known.state == state {
            return Ok(known.revision);
        }
        let revision = after(self.index.revision)?;
        let record = Record::State {
            finding: id,
            revision,
            state,
            changed: now,
        };
        self.commit(revision, self.index.id, record, false)?;
        Ok(revision)
    }

    pub fn finding(&self, id: u64) -> Result<Option<StoredFinding>, Error> {
        let Some(known) = self.index.findings.get(&id) else {
            return Ok(None);
        };
        match self.journal.read(known.place)? {
            Record::Finding { finding, .. } if finding.id == id => Ok(Some(StoredFinding {
                entry: FindingEntry {
                    id,
                    revision: known.revision,
                    state: known.state,
                    changed: known.changed,
                },
                finding: *finding,
            })),
            _ => Err(Error::Damaged),
        }
    }

    /// A page of findings, last changed first. The next page is the one before the revision of
    /// the last entry.
    pub fn findings(&self, before: Option<u64>, limit: usize) -> Vec<FindingEntry> {
        let mut page: Vec<_> = self
            .index
            .findings
            .iter()
            .filter(|(_, finding)| before.is_none_or(|before| finding.revision < before))
            .map(|(&id, finding)| FindingEntry {
                id,
                revision: finding.revision,
                state: finding.state,
                changed: finding.changed,
            })
            .collect();
        page.sort_unstable_by_key(|entry| std::cmp::Reverse(entry.revision));
        page.truncate(limit);
        page
    }

    /// Returns the number that removes the item; an item already there keeps its number.
    pub fn add_ignored(&mut self, entry: IgnoreEntry, now: Timestamp) -> Result<u64, Error> {
        self.now = self.now.max(now);
        if let Some(known) = self.index.ignored.iter().find(|item| item.entry == entry) {
            return Ok(known.number);
        }
        if self.index.ignored.len() >= MAX_IGNORED {
            return Err(Error::Full(Limit::Ignored));
        }
        let number = after(self.index.revision)?;
        let record = Record::Ignored(Ignored {
            number,
            added: now,
            entry,
        });
        self.commit(number, self.index.id, record, false)?;
        Ok(number)
    }

    /// `false` when there is no such item.
    pub fn remove_ignored(&mut self, number: u64) -> Result<bool, Error> {
        if !self.index.ignored.iter().any(|item| item.number == number) {
            return Ok(false);
        }
        let revision = after(self.index.revision)?;
        self.commit(revision, self.index.id, Record::Unignored(number), false)?;
        Ok(true)
    }

    /// In the order they were added.
    pub fn ignored(&self) -> &[Ignored] {
        &self.index.ignored
    }

    /// A number for a new run of actions, never given before.
    pub fn start_run(&mut self) -> Result<u64, Error> {
        let run = after(self.index.revision)?;
        self.commit(run, self.index.id, Record::Mark, false)?;
        Ok(run)
    }

    /// Records what happened to a step. It is on the disk when this returns, so an action may
    /// be executed knowing that it will be found after a power cut. Undo data too large is
    /// refused when the step starts, before anything is changed.
    pub fn record_action(&mut self, entry: ActionEntry) -> Result<(), Error> {
        if let StepEvent::Started { undo: Some(undo) } = &entry.event
            && undo.len() > MAX_UNDO_BYTES
        {
            return Err(Error::TooLarge);
        }
        self.now = self.now.max(entry.at);
        let key = (entry.run, entry.step);
        // Only a step that has not happened yet is refused: an outcome is always accepted.
        match (self.index.steps.get(&key), &entry.event) {
            (None, StepEvent::Started { .. }) if self.index.steps.len() >= MAX_STEPS => {
                self.index.prune(entry.at);
                if self.index.steps.len() >= MAX_STEPS {
                    return Err(Error::Full(Limit::Steps));
                }
            }
            (Some(step), StepEvent::UndoStarted) if step.places.len() >= MAX_STEP_ENTRIES => {
                return Err(Error::Full(Limit::Steps));
            }
            _ => {}
        }
        let id = self.index.id.max(entry.finding);
        self.commit(self.index.revision, id, Record::Action(entry), true)
    }

    /// A page of the history, latest run first. The next page is the one before the run and
    /// step of the last entry.
    pub fn steps(&self, before: Option<(u64, u32)>, limit: usize) -> Vec<StepEntry> {
        let end = before.map_or(Bound::Unbounded, Bound::Excluded);
        self.index
            .steps
            .range((Bound::Unbounded, end))
            .rev()
            .take(limit)
            .map(|(&(run, step), index)| StepEntry {
                run,
                step,
                finding: index.finding,
                at: index.at,
                undoable: index.undoable,
                half_undone: index.half_undone,
            })
            .collect()
    }

    /// The files in quarantine because of an action, or that may be. Nothing is read from the
    /// disk.
    pub fn moved_files(&self) -> Vec<MovedFile> {
        let steps = self.index.steps.iter();
        let moved = steps.filter_map(|(&(run, _), step)| {
            let (file, at) = step.moved?;
            Some(MovedFile {
                file,
                at,
                run,
                finding: step.finding,
            })
        });
        moved.collect()
    }

    /// Everything recorded about a step, in order, undo data included.
    pub fn step(&self, run: u64, step: u32) -> Result<Vec<ActionEntry>, Error> {
        let Some(index) = self.index.steps.get(&(run, step)) else {
            return Ok(Vec::new());
        };
        index
            .places
            .iter()
            .map(|&place| match self.journal.read(place)? {
                Record::Action(entry) if (entry.run, entry.step) == (run, step) => Ok(entry),
                _ => Err(Error::Damaged),
            })
            .collect()
    }

    /// Replaces the inventory kept before.
    pub fn save_inventory(&mut self, inventory: Inventory) -> Result<(), Error> {
        let revision = after(self.index.revision)?;
        self.commit(revision, self.index.id, Record::Inventory(inventory), false)
    }

    pub fn inventory(&self) -> Result<Option<Inventory>, Error> {
        let Some(place) = self.index.inventory else {
            return Ok(None);
        };
        match self.journal.read(place)? {
            Record::Inventory(inventory) => Ok(Some(inventory)),
            _ => Err(Error::Damaged),
        }
    }

    /// Replaces the settings kept before.
    pub fn save_settings(&mut self, settings: Settings) -> Result<(), Error> {
        let revision = after(self.index.revision)?;
        self.commit(revision, self.index.id, Record::Settings(settings), false)
    }

    /// `None` until some are saved.
    pub fn settings(&self) -> Option<Settings> {
        self.index.settings
    }

    /// Counts findings that were set aside: the number outlives them.
    pub fn count_set_aside(&mut self, more: u64) -> Result<(), Error> {
        let revision = after(self.index.revision)?;
        let total = self.index.set_aside.saturating_add(more);
        self.commit(revision, self.index.id, Record::SetAside(total), false)
    }

    /// How many findings were set aside so far.
    pub fn set_aside(&self) -> u64 {
        self.index.set_aside
    }

    /// What was found wrong since the opening, or since this was last asked.
    pub fn take_problems(&mut self) -> Vec<Problem> {
        mem::take(&mut self.problems)
    }

    /// Runs operations each of which is on the disk when it returns. One that fails, also because
    /// the disk does not confirm it, is taken back: it is not found by the next opening either.
    pub fn synced<T>(
        &mut self,
        operations: impl FnOnce(&mut Self) -> Result<T, Error>,
    ) -> Result<T, Error> {
        // What was already so may be waiting for the disk.
        self.flush()?;
        self.durable = true;
        let result = operations(self);
        self.durable = false;
        result
    }

    /// Returns once everything written so far is on the disk.
    pub fn flush(&mut self) -> Result<(), Error> {
        self.journal.sync()
    }

    /// Writes one operation and then applies it, as the next opening will.
    fn commit(
        &mut self,
        revision: u64,
        id: u64,
        record: Record,
        durable: bool,
    ) -> Result<(), Error> {
        if self.old_format {
            return Err(Error::NotConverted);
        }
        let entry = Entry {
            revision,
            id,
            record,
        };
        let line = file::encode(&entry)?;
        let place = Place {
            offset: self.journal.len,
            len: line.len(),
        };
        self.journal.append(&line, durable || self.durable)?;
        self.index.apply(entry, place);
        self.rewrite_if_due();
        Ok(())
    }
}

fn after(number: u64) -> Result<u64, Error> {
    number.checked_add(1).ok_or(Error::Exhausted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::SYNCS;

    const NOW: Timestamp = Timestamp(0);

    #[test]
    fn after_a_failed_flush_nothing_is_declared_saved_until_reopened() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, _) = Store::open(dir.path(), NOW).unwrap();
        store.raise_last_id(1).unwrap();
        SYNCS.set(0);
        assert!(matches!(store.flush(), Err(Error::Io(_))));
        // The disk may have dropped the data, and answer the next sync with success.
        assert!(matches!(store.flush(), Err(Error::Broken)));
        assert!(matches!(store.raise_last_id(2), Err(Error::Broken)));
        drop(store);
        let (mut store, _) = Store::open(dir.path(), NOW).unwrap();
        store.raise_last_id(2).unwrap();
        store.flush().unwrap();
    }

    #[test]
    fn what_cannot_be_synced_is_not_found_by_the_next_opening() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, _) = Store::open(dir.path(), NOW).unwrap();
        store.raise_last_id(1).unwrap();
        store.synced(|store| store.raise_last_id(2)).unwrap();
        // The second sync is that of the operation itself.
        for syncs in [0, 1] {
            SYNCS.set(syncs);
            let result = store.synced(|store| store.raise_last_id(3));
            assert!(matches!(result, Err(Error::Io(_))));
            assert_eq!(store.last_id(), 2);
            drop(store);
            store = Store::open(dir.path(), NOW).unwrap().0;
            assert_eq!(store.last_id(), 2);
        }
    }

    #[test]
    fn an_action_that_cannot_be_synced_is_not_recorded_and_stops_the_writes() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, _) = Store::open(dir.path(), NOW).unwrap();
        let path = dir.path().join("store-1.log");
        let before = std::fs::read(&path).unwrap();
        let entry = ActionEntry {
            run: 1,
            step: 0,
            finding: 1,
            action: tripwarden_core::Action::EnableDefender,
            at: NOW,
            event: StepEvent::Started { undo: None },
        };
        SYNCS.set(0);
        assert!(matches!(
            store.record_action(entry.clone()),
            Err(Error::Io(_))
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(store.steps(None, 1).is_empty());
        assert!(matches!(store.record_action(entry), Err(Error::Broken)));
        assert!(matches!(store.flush(), Err(Error::Broken)));
    }
}
