//! The store with what can go wrong with it: findings that could not be saved are kept in
//! memory and tried again, and a store that stopped accepting writes is opened again.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use tripwarden_core::{Finding, IgnoreEntry, Timestamp};
use tripwarden_store::{
    ActionEntry, Error, FindingEntry, Ignored, Inventory, Problem, Settings, State, Store,
    StoredFinding,
};

use crate::clock::Timer;

/// Time between two attempts to save what could not be saved.
const RETRY: i64 = 10_000;
/// Findings kept in memory because they could not be saved.
pub(crate) const MAX_UNSAVED: usize = 500;
/// Revisions of findings that are not in the store, which never counts this far.
const UNSAVED_REVISIONS: u64 = 1 << 63;
/// A store whose ids got here was tampered with: the next ones could run out.
const MAX_ID: u64 = 1 << 62;

struct Unsaved {
    stored: StoredFinding,
    /// It does not fit in the store: trying again is of no use.
    too_large: bool,
}

pub(crate) struct Archive {
    dir: PathBuf,
    store: Option<Store>,
    /// The first id of this run.
    first_id: u64,
    unsaved: BTreeMap<u64, Unsaved>,
    last_revision: u64,
    /// Findings written since the last successful flush.
    unflushed: BTreeSet<u64>,
    dirty: bool,
    /// The last write failed for a reason that concerns every write.
    write_failed: bool,
    /// Nothing can be written before the store is opened again.
    broken: bool,
    /// The store must be left alone in this run.
    unusable: bool,
    /// The ids of this run follow those of the store, or are known to be above them.
    ids_agree: bool,
    tried: Timer,
    problems: Vec<Problem>,
    #[cfg(test)]
    pub fault: Fault,
}

/// What the tests make fail.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Fault {
    /// Writes that still succeed before the disk is full.
    pub room: Option<u32>,
    pub sync: bool,
}

impl Archive {
    /// Never fails: without a store, protection goes on.
    pub fn open(dir: PathBuf, now: Timestamp) -> Self {
        let mut archive = Self {
            dir,
            store: None,
            // Used when the store cannot be read. A store counts its ids one by one, so one that
            // becomes readable later is below the milliseconds of the clock.
            first_id: u64::try_from(now.0).unwrap_or(1).clamp(1, MAX_ID),
            unsaved: BTreeMap::new(),
            last_revision: UNSAVED_REVISIONS,
            unflushed: BTreeSet::new(),
            dirty: false,
            write_failed: false,
            broken: false,
            unusable: false,
            ids_agree: false,
            tried: Timer::started(now),
            problems: Vec::new(),
            #[cfg(test)]
            fault: Fault::default(),
        };
        if let Some(store) = archive.open_store(now) {
            archive.first_id = store.last_id() + 1;
            archive.ids_agree = true;
            archive.store = Some(store);
        }
        archive
    }

    fn open_store(&mut self, now: Timestamp) -> Option<Store> {
        match Store::open(&self.dir, now) {
            Ok((store, problems)) => {
                self.problems.extend(problems);
                self.unusable = store.last_id() >= MAX_ID;
                (!self.unusable).then_some(store)
            }
            Err(error) => {
                self.unusable = matches!(error, Error::NewerVersion { .. });
                None
            }
        }
    }

    pub fn first_id(&self) -> u64 {
        self.first_id
    }

    /// For what is only read.
    pub fn store(&self) -> Option<&Store> {
        self.store.as_ref()
    }

    /// Whether something cannot be saved.
    pub fn is_failing(&self) -> bool {
        self.store.is_none()
            || self.broken
            || self.write_failed
            || self.unsaved.values().any(|unsaved| !unsaved.too_large)
    }

    pub fn take_problems(&mut self) -> Vec<Problem> {
        if let Some(store) = &mut self.store {
            self.problems.extend(store.take_problems());
        }
        std::mem::take(&mut self.problems)
    }

    fn write<T>(
        &mut self,
        operation: impl FnOnce(&mut Store) -> Result<T, Error>,
    ) -> Result<T, Error> {
        if self.broken {
            return Err(Error::Broken);
        }
        let store = self.store.as_mut().ok_or(Error::Broken)?;
        #[cfg(test)]
        if let Some(room) = &mut self.fault.room {
            if *room == 0 {
                self.write_failed = true;
                return Err(Error::Io(std::io::ErrorKind::StorageFull.into()));
            }
            *room -= 1;
        }
        let result = operation(store);
        match &result {
            Ok(_) => {
                self.write_failed = false;
                self.dirty = true;
            }
            Err(Error::Io(_) | Error::Exhausted) => self.write_failed = true,
            Err(Error::Broken) => self.broken = true,
            // These concern one operation only.
            Err(_) => {}
        }
        result
    }

    /// Saves a finding in a state, and returns its revision.
    pub fn save(&mut self, finding: &Finding, state: State, now: Timestamp) -> Result<u64, Error> {
        self.write(|store| store.save_finding(finding, now))?;
        // The store reopens what changes. After an interruption between the two writes the
        // finding is open, which only makes the user look at it once more.
        let revision = self.write(|store| store.set_state(finding.id, state, now))?;
        self.unsaved.remove(&finding.id);
        self.unflushed.insert(finding.id);
        Ok(revision)
    }

    /// Keeps in memory a finding that could not be saved because of `error`.
    pub fn keep(&mut self, finding: &Finding, state: State, now: Timestamp, error: &Error) -> u64 {
        self.last_revision += 1;
        let entry = FindingEntry {
            id: finding.id,
            revision: self.last_revision,
            state,
            changed: now,
        };
        self.unsaved.insert(
            finding.id,
            Unsaved {
                stored: StoredFinding {
                    entry,
                    finding: finding.clone(),
                },
                too_large: matches!(error, Error::TooLarge),
            },
        );
        if self.unsaved.len() > MAX_UNSAVED
            && let Some(least) = self
                .unsaved
                .iter()
                .min_by_key(|(id, unsaved)| (unsaved.stored.finding.level, **id))
                .map(|(id, _)| *id)
        {
            self.unsaved.remove(&least);
        }
        self.last_revision
    }

    pub fn set_state(&mut self, id: u64, state: State, now: Timestamp) -> Result<u64, Error> {
        if let Some(unsaved) = self.unsaved.get_mut(&id) {
            self.last_revision += 1;
            unsaved.stored.entry.revision = self.last_revision;
            unsaved.stored.entry.state = state;
            unsaved.stored.entry.changed = now;
            return Ok(self.last_revision);
        }
        let revision = self.write(|store| store.set_state(id, state, now))?;
        self.unflushed.insert(id);
        Ok(revision)
    }

    /// The latest version of a finding, saved or not.
    pub fn finding(&self, id: u64) -> Result<Option<StoredFinding>, Error> {
        if let Some(unsaved) = self.unsaved.get(&id) {
            return Ok(Some(unsaved.stored.clone()));
        }
        self.store
            .as_ref()
            .map_or(Ok(None), |store| store.finding(id))
    }

    /// Every finding, saved or not, last changed first.
    pub fn findings(&self) -> Vec<FindingEntry> {
        let mut all: Vec<_> = self
            .unsaved
            .values()
            .map(|unsaved| unsaved.stored.entry)
            .collect();
        // Their revisions are above those of the store.
        all.sort_unstable_by_key(|entry| Reverse(entry.revision));
        if let Some(store) = &self.store {
            let saved = store.findings(None, usize::MAX);
            all.extend(saved.iter().filter(|entry| !self.is_unsaved(entry.id)));
        }
        all
    }

    pub fn is_unsaved(&self, id: u64) -> bool {
        self.unsaved.contains_key(&id)
    }

    /// Another finding has taken the place of this one: there is no need to save it any more.
    pub fn drop_unsaved(&mut self, id: u64) {
        self.unsaved.remove(&id);
    }

    /// In the order they were added; none while there is no store.
    pub fn ignored(&self) -> &[Ignored] {
        self.store.as_ref().map_or(&[], Store::ignored)
    }

    /// The item is on the disk when this succeeds.
    pub fn add_ignored(&mut self, entry: IgnoreEntry, now: Timestamp) -> Result<(), Error> {
        self.write(|store| store.add_ignored(entry, now))?;
        self.sync()
    }

    /// The item is gone from the disk when this succeeds.
    pub fn remove_ignored(&mut self, number: u64) -> Result<(), Error> {
        self.write(|store| store.remove_ignored(number))?;
        self.sync()
    }

    /// The settings are on the disk when this succeeds.
    pub fn save_settings(&mut self, settings: Settings) -> Result<(), Error> {
        self.write(|store| store.save_settings(settings))?;
        self.sync()
    }

    /// A number for a new run of actions.
    pub fn start_run(&mut self) -> Result<u64, Error> {
        self.write(Store::start_run)
    }

    /// What happened to a step of a run is on the disk when this succeeds.
    pub fn record_action(&mut self, entry: ActionEntry) -> Result<(), Error> {
        self.write(|store| store.record_action(entry))
    }

    pub fn sync(&mut self) -> Result<(), Error> {
        if self.flush() {
            Ok(())
        } else {
            Err(Error::Broken)
        }
    }

    pub fn save_inventory(&mut self, inventory: Inventory) -> Result<(), Error> {
        self.write(|store| store.save_inventory(inventory))
    }

    /// Whether everything written so far is on the disk.
    pub fn flush(&mut self) -> bool {
        if self.broken {
            return false;
        }
        let Some(store) = self.store.as_mut().filter(|_| self.dirty) else {
            return self.store.is_some();
        };
        #[cfg(test)]
        if self.fault.sync {
            self.broken = true;
            return false;
        }
        if store.flush().is_err() {
            self.broken = true;
            return false;
        }
        self.dirty = false;
        self.unflushed.clear();
        true
    }

    /// Whether it is time to try again what failed.
    pub fn is_due(&mut self, now: Timestamp) -> bool {
        if !self.is_failing() || !self.tried.passed(now, RETRY) {
            return false;
        }
        self.tried = Timer::started(now);
        true
    }

    /// Makes the store accept writes again if it can. Returns `true` when it was opened again:
    /// it may hold less than before, and what was not on the disk for sure waits to be saved.
    pub fn recover(&mut self, now: Timestamp) -> bool {
        if self.unusable {
            return false;
        }
        if self.store.is_some() && !self.broken {
            if self.write_failed {
                // Moves a number forward, to find out whether there is room again.
                let _ = self.start_run();
            }
            return false;
        }
        for id in std::mem::take(&mut self.unflushed) {
            if self.is_unsaved(id) {
                continue;
            }
            if let Ok(Some(stored)) = self.finding(id) {
                let StoredFinding { entry, finding } = stored;
                self.keep(&finding, entry.state, entry.changed, &Error::Broken);
            }
        }
        // Only one store at a time may be open on a folder.
        self.store = None;
        let Some(store) = self.open_store(now) else {
            return false;
        };
        if !self.ids_agree && store.last_id() >= self.first_id {
            // Two findings would have the same id.
            self.unusable = true;
            return false;
        }
        self.ids_agree = true;
        self.store = Some(store);
        self.broken = false;
        // Not trusted until it has written and synced something.
        if self.start_run().is_ok() {
            self.flush();
        }
        true
    }

    /// What waits to be saved, the worst first.
    pub fn waiting(&self) -> Vec<u64> {
        let mut waiting: Vec<_> = self
            .unsaved
            .iter()
            .filter(|(_, unsaved)| !unsaved.too_large)
            .map(|(&id, unsaved)| (Reverse(unsaved.stored.finding.level), id))
            .collect();
        waiting.sort_unstable();
        waiting.into_iter().map(|(_, id)| id).collect()
    }
}
