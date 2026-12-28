//! The store with what can go wrong with it: findings that could not be saved are kept in
//! memory and tried again, a store that stopped accepting writes is opened again, and one of an
//! older version is converted as soon as it can be.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use tripwarden_core::{Finding, IgnoreEntry, Level, Timestamp};
use tripwarden_store::{
    ActionEntry, Error, FindingEntry, Ignored, Inventory, MovedFile, Problem, Settings, State,
    Store, StoredFinding,
};

use crate::clock::Timer;
use crate::flood::FLOOD;

/// Time between two attempts to save what could not be saved.
const RETRY: i64 = 10_000;
/// Findings kept in memory because they could not be saved.
pub(crate) const MAX_UNSAVED: usize = 500;
/// Findings remembered because the store holds an old version of them, while it cannot be told.
const MAX_OUTDATED: usize = 10_000;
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
    /// Findings that memory had no room for: what the store holds of them, if anything, is not
    /// their last version, and is shown in this state until the store says so itself: the one the
    /// user chose, or set aside.
    outdated: BTreeMap<u64, State>,
    /// Those that memory had no room for since [`Archive::take_dropped`] was last called.
    dropped: Vec<StoredFinding>,
    /// Findings set aside that the store has not counted yet.
    uncounted: u64,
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
            outdated: BTreeMap::new(),
            dropped: Vec::new(),
            uncounted: 0,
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
            || self.store.as_ref().is_some_and(Store::needs_conversion)
            || self.broken
            || self.write_failed
            || !self.outdated.is_empty()
            || self.uncounted > 0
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

    /// The same, for what the user is told is done: it is on the disk when this succeeds, and is
    /// not found there later when this fails.
    fn write_synced<T>(
        &mut self,
        operation: impl FnOnce(&mut Store) -> Result<T, Error>,
    ) -> Result<T, Error> {
        #[cfg(test)]
        if self.fault.sync {
            self.broken = true;
            return Err(Error::Broken);
        }
        let result = self.write(|store| store.synced(operation))?;
        self.dirty = false;
        self.unflushed.clear();
        Ok(result)
    }

    /// Saves a finding in a state, and returns its revision. `untold` when the user has still to
    /// be told of it.
    pub fn save(
        &mut self,
        finding: &Finding,
        state: State,
        untold: bool,
        now: Timestamp,
    ) -> Result<u64, Error> {
        self.write(|store| {
            if untold {
                store.save_untold(finding, now)
            } else {
                store.save_finding(finding, now)
            }
        })?;
        // The store reopens what changes. After an interruption between the two writes the
        // finding is open, which only makes the user look at it once more.
        let revision = self.write(|store| store.set_state(finding.id, state, now))?;
        self.unsaved.remove(&finding.id);
        self.outdated.remove(&finding.id);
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
        self.outdated.remove(&finding.id);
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
        // The one that says that others were lost has a place of its own.
        let others = self.unsaved.len() - usize::from(self.is_unsaved(FLOOD));
        if others > MAX_UNSAVED {
            self.drop_the_least(now);
        }
        self.last_revision
    }

    /// What the user has closed goes first, then what was set aside; then the lowest level, then
    /// the oldest. The finding that says that others were lost never goes.
    fn drop_the_least(&mut self, now: Timestamp) {
        let rank = |id: &u64, unsaved: &Unsaved| {
            let StoredFinding { entry, finding } = &unsaved.stored;
            let set_aside = entry.state == State::SetAside;
            (entry.state == State::Open, set_aside, finding.level, *id)
        };
        let unsaved = self.unsaved.iter().filter(|&(&id, _)| id != FLOOD);
        let ranks = unsaved.map(|(id, unsaved)| rank(id, unsaved));
        let Some((_, unsaved)) = ranks
            .min()
            .and_then(|(.., id)| self.unsaved.remove_entry(&id))
        else {
            return;
        };
        let state = match unsaved.stored.entry.state {
            State::Open => State::SetAside,
            closed => closed,
        };
        self.outdated.insert(unsaved.stored.entry.id, state);
        if self.outdated.len() > MAX_OUTDATED {
            self.outdated.pop_first();
        }
        if unsaved.stored.entry.state == State::Open {
            self.uncounted = self.uncounted.saturating_add(1);
        }
        self.dropped.push(unsaved.stored);
        self.close_outdated(now);
    }

    /// The findings that memory had no room for since this was last asked, in the last version
    /// that was known.
    pub fn take_dropped(&mut self) -> Vec<StoredFinding> {
        std::mem::take(&mut self.dropped)
    }

    /// Writes down how the findings that memory had no room for stand, as far as the store accepts
    /// it.
    pub fn close_outdated(&mut self, now: Timestamp) {
        while let Some((&id, &state)) = self.outdated.first_key_value() {
            match self.write(|store| store.set_state(id, state, now)) {
                Ok(_) => {
                    self.unflushed.insert(id);
                }
                // It was never saved.
                Err(Error::UnknownFinding(_)) => {}
                Err(_) => return,
            }
            self.outdated.remove(&id);
        }
        self.save_count();
    }

    fn save_count(&mut self) {
        let more = self.uncounted;
        if more > 0 && self.write(|store| store.count_set_aside(more)).is_ok() {
            self.uncounted = 0;
        }
    }

    /// One more finding was set aside.
    pub fn count_set_aside(&mut self) {
        self.uncounted = self.uncounted.saturating_add(1);
        self.save_count();
    }

    /// How many findings were set aside, in this run and before.
    pub fn set_aside(&self) -> u64 {
        let counted = self.store.as_ref().map_or(0, Store::set_aside);
        counted.saturating_add(self.uncounted)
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
        self.outdated.remove(&id);
        self.unflushed.insert(id);
        Ok(revision)
    }

    /// Closes a finding of the store as the user has decided, which is on the disk when this
    /// succeeds.
    pub fn close(&mut self, id: u64, state: State, now: Timestamp) -> Result<(), Error> {
        self.write_synced(|store| store.set_state(id, state, now))?;
        self.outdated.remove(&id);
        Ok(())
    }

    /// The latest version of a finding, saved or not.
    pub fn finding(&self, id: u64) -> Result<Option<StoredFinding>, Error> {
        if let Some(unsaved) = self.unsaved.get(&id) {
            return Ok(Some(unsaved.stored.clone()));
        }
        let mut saved = match &self.store {
            Some(store) => store.finding(id)?,
            None => None,
        };
        if let Some(stored) = &mut saved {
            stored.entry = self.as_known(stored.entry);
        }
        Ok(saved)
    }

    /// What the store says of a finding, unless it is an old version.
    fn as_known(&self, mut entry: FindingEntry) -> FindingEntry {
        if let Some(&state) = self.outdated.get(&entry.id) {
            entry.state = state;
        }
        entry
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
            let saved = saved.into_iter();
            let saved = saved.filter(|entry| !self.is_unsaved(entry.id));
            all.extend(saved.map(|entry| self.as_known(entry)));
        }
        all
    }

    /// Whether a finding can still be asked for.
    pub fn has(&self, id: u64) -> bool {
        let store = self.store.as_ref();
        self.is_unsaved(id) || store.is_some_and(|store| store.size_of(id).is_some())
    }

    /// The files that actions put in quarantine, or may have, sorted by file.
    pub fn moved_files(&self) -> Vec<MovedFile> {
        let mut moved = self
            .store
            .as_ref()
            .map_or_else(Vec::new, Store::moved_files);
        moved.sort_unstable_by_key(|moved| moved.file);
        moved
    }

    /// How long a finding is on the disk: what reading it costs.
    pub fn size_of(&self, id: u64) -> usize {
        let store = self.store.as_ref();
        store.and_then(|store| store.size_of(id)).unwrap_or(0)
    }

    /// The findings of the store that the user has still to be told of.
    pub fn untold(&self) -> Vec<(u64, Level)> {
        self.store.as_ref().map_or_else(Vec::new, Store::untold)
    }

    /// The user was told of what waited at this level. When that cannot be written the user is
    /// told again after a restart.
    pub fn told(&mut self, level: Level) {
        if self.untold().iter().any(|&(_, untold)| untold == level) {
            let _ = self.write(|store| store.told(level));
        }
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
        self.write_synced(|store| store.add_ignored(entry, now))
            .map(drop)
    }

    /// The item is gone from the disk when this succeeds.
    pub fn remove_ignored(&mut self, number: u64) -> Result<(), Error> {
        self.write_synced(|store| store.remove_ignored(number))
            .map(drop)
    }

    /// The settings are on the disk when this succeeds.
    pub fn save_settings(&mut self, settings: Settings) -> Result<(), Error> {
        self.write_synced(|store| store.save_settings(settings))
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
        if let Some(store) = self.store.as_mut().filter(|_| !self.broken) {
            // Until it is converted every write is refused.
            if store.convert().is_ok() && self.write_failed {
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
        let counted = self.store.take().map(|store| store.set_aside());
        let Some(store) = self.open_store(now) else {
            return false;
        };
        if !self.ids_agree && store.last_id() >= self.first_id {
            // Two findings would have the same id.
            self.unusable = true;
            return false;
        }
        self.ids_agree = true;
        // What was counted may not have reached the disk.
        let lost = counted.unwrap_or(0).saturating_sub(store.set_aside());
        self.uncounted = self.uncounted.saturating_add(lost);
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
