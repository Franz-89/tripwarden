//! The autostart entries, exclusions and settings of each user known so far, and whether Defender
//! is on, compared with those of the last run.

use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash, Hasher};

use tripwarden_core::{
    AutostartEntry, Change, Event, EventKind, ExclusionKind, Timestamp, UserScope,
};
use tripwarden_store as store;

use crate::clock::Timer;
use crate::places::Places;

/// How often a changed inventory is saved at most.
const SAVE_INTERVAL: i64 = 10_000;
const MAX_ENTRIES: usize = 10_000;

#[derive(Default)]
pub(crate) struct Inventory {
    // By a digest of what tells them apart, so that the text is kept once.
    autostarts: BTreeMap<u64, AutostartEntry>,
    exclusions: BTreeMap<u64, (ExclusionKind, String)>,
    places: Places,
    /// `None` until this run or an earlier one has said something about it.
    defender_on: Option<bool>,
    /// There was an inventory of an earlier run: what it lacks was added since.
    compared: bool,
    /// Everything that exists has been listed at least once, in this run or in an earlier one.
    whole: bool,
    changed: bool,
    saved: Timer,
}

impl Inventory {
    /// Takes the inventory of an earlier run, if there was one. What this run has seen stays.
    pub fn load(&mut self, earlier: Option<store::Inventory>) {
        let Some(earlier) = earlier else { return };
        self.compared = true;
        self.whole = true;
        self.defender_on = self.defender_on.or(Some(earlier.defender_on));
        self.places.load(earlier.places);
        for entry in earlier.autostarts {
            self.autostarts
                .entry(autostart_key(&entry))
                .or_insert(entry);
        }
        for (kind, value) in earlier.exclusions {
            self.exclusions
                .entry(exclusion_key(kind, &value))
                .or_insert((kind, value));
        }
    }

    /// Everything that exists has been listed: from now on the inventory may be saved.
    pub fn is_whole(&mut self) {
        self.changed |= !self.whole;
        self.whole = true;
    }

    /// `None` until everything has been listed once.
    pub fn content(&self) -> Option<store::Inventory> {
        self.whole.then(|| store::Inventory {
            autostarts: self.autostarts.values().cloned().collect(),
            exclusions: self.exclusions.values().cloned().collect(),
            defender_on: self.defender_on == Some(true),
            places: self.places.content(),
        })
    }

    /// Remembers what an event says. Returns the event to use instead of it when it calls
    /// present something that was added while the service was off.
    pub fn observe(&mut self, event: &Event) -> Option<Event> {
        match &event.kind {
            EventKind::Autostart {
                change,
                entry,
                suspects,
            } => {
                let key = autostart_key(entry);
                if !record(&mut self.autostarts, key, *change, || entry.clone()) {
                    return None;
                }
                self.changed = true;
                self.was_added(*change).then(|| Event {
                    at: event.at,
                    kind: EventKind::Autostart {
                        change: Change::Added,
                        entry: entry.clone(),
                        suspects: suspects.clone(),
                    },
                })
            }
            EventKind::DefenderExclusion {
                change,
                kind,
                value,
                suspects,
            } => {
                let key = exclusion_key(*kind, value);
                let value_of = || (*kind, value.clone());
                if !record(&mut self.exclusions, key, *change, value_of) {
                    return None;
                }
                self.changed = true;
                self.was_added(*change).then(|| Event {
                    at: event.at,
                    kind: EventKind::DefenderExclusion {
                        change: Change::Added,
                        kind: *kind,
                        value: value.clone(),
                        suspects: suspects.clone(),
                    },
                })
            }
            kind => {
                let seen = self.places.observe(event)?;
                self.changed |= seen.changed;
                // It is told with the time of the first time, whenever it is seen again: the
                // same fact, and not one more.
                Some(Event {
                    at: seen.added?,
                    kind: added(kind),
                })
            }
        }
    }

    /// Everything of a place of a user has been observed.
    pub fn places_listed(&mut self, place: store::Place, scope: &UserScope) {
        self.changed |= self.places.listed(place, scope);
    }

    /// Remembers what is said of Defender; `true` when it was on and no longer is.
    pub fn defender_turned_off(&mut self, enabled: bool, replaced_by_other: Option<bool>) -> bool {
        // The same reading as the rules: with another antivirus, off is how it should be, and
        // when that is not known nothing can be told.
        let on = enabled || replaced_by_other == Some(true);
        if !on && replaced_by_other.is_none() || self.defender_on == Some(on) {
            return false;
        }
        self.changed = true;
        self.defender_on.replace(on) == Some(true)
    }

    fn was_added(&self, change: Change) -> bool {
        self.compared && change == Change::Present
    }

    /// Whether it is time to save the content.
    pub fn is_due(&mut self, now: Timestamp) -> bool {
        self.whole && self.changed && self.saved.passed(now, SAVE_INTERVAL)
    }

    /// Whether there is something that a closing service must still save.
    pub fn is_unsaved(&self) -> bool {
        self.whole && self.changed
    }

    /// An attempt to save was made; one that failed for a reason that may pass is made again.
    pub fn saved(&mut self, now: Timestamp, again: bool) {
        self.changed = again;
        self.saved = Timer::started(now);
    }

    /// The store may no longer hold what was saved.
    pub fn save_again(&mut self) {
        self.changed = true;
    }
}

/// The same event, saying that what it found was added.
fn added(kind: &EventKind) -> EventKind {
    let mut kind = kind.clone();
    if let EventKind::BrowserExtension { change, .. }
    | EventKind::Proxy { change, .. }
    | EventKind::Hosts { change, .. }
    | EventKind::Shortcut { change, .. } = &mut kind
    {
        *change = Change::Added;
    }
    kind
}

/// Applies a change to a list and returns whether the list is different.
fn record<T>(
    list: &mut BTreeMap<u64, T>,
    key: u64,
    change: Change,
    value: impl FnOnce() -> T,
) -> bool {
    match change {
        Change::Removed => list.remove(&key).is_some(),
        // Beyond the limit nothing can be told about it: it is left as the collector says.
        Change::Added | Change::Present if list.len() >= MAX_ENTRIES => false,
        Change::Added | Change::Present => {
            let missing = !list.contains_key(&key);
            if missing {
                list.insert(key, value());
            }
            missing
        }
    }
}

/// The target is left out: it is worked out from the command, not always in the same way.
fn autostart_key(entry: &AutostartEntry) -> u64 {
    let mut hasher = DefaultHasher::new();
    entry.kind.hash(&mut hasher);
    for text in [&entry.location, &entry.name, &entry.command] {
        text.to_lowercase().hash(&mut hasher);
    }
    hasher.finish()
}

fn exclusion_key(kind: ExclusionKind, value: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    kind.hash(&mut hasher);
    value.to_lowercase().hash(&mut hasher);
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use tripwarden_core::AutostartKind;

    use super::*;

    const NOW: Timestamp = Timestamp(1_800_000_000_000);

    fn autostart(change: Change, name: &str, command: &str) -> Event {
        Event {
            at: NOW,
            kind: EventKind::Autostart {
                change,
                entry: AutostartEntry {
                    kind: AutostartKind::RunKey,
                    location: r"HKU\S-1-5-21-1\Run".into(),
                    name: name.into(),
                    command: command.into(),
                    target: None,
                },
                suspects: Vec::new(),
            },
        }
    }

    fn exclusion(change: Change, value: &str) -> Event {
        Event {
            at: NOW,
            kind: EventKind::DefenderExclusion {
                change,
                kind: ExclusionKind::Path,
                value: value.into(),
                suspects: Vec::new(),
            },
        }
    }

    fn change(event: &Event) -> Change {
        match event.kind {
            EventKind::Autostart { change, .. } | EventKind::DefenderExclusion { change, .. } => {
                change
            }
            _ => panic!("another kind of event"),
        }
    }

    #[test]
    fn at_the_first_installation_present_stays_present() {
        let mut inventory = Inventory::default();
        inventory.load(None);
        let event = autostart(Change::Present, "Demo", "demo.exe");
        assert_eq!(inventory.observe(&event), None);
        // Nothing to save, or to give back, until everything has been listed.
        assert!(!inventory.is_due(NOW));
        assert_eq!(inventory.content(), None);
        inventory.is_whole();
        // An entry of a user who enters only now.
        let late = autostart(Change::Present, "Late", "late.exe");
        assert_eq!(inventory.observe(&late), None);
        assert!(inventory.is_due(NOW));
        assert_eq!(inventory.content().unwrap().autostarts.len(), 2);
    }

    #[test]
    fn what_an_earlier_run_did_not_have_was_added_since() {
        let mut first = Inventory::default();
        first.observe(&autostart(Change::Present, "Demo", "demo.exe"));
        first.observe(&exclusion(Change::Present, r"C:\Projects"));
        first.is_whole();
        let mut inventory = Inventory::default();
        inventory.load(first.content());

        for known in [
            autostart(Change::Present, "DEMO", "Demo.exe"),
            exclusion(Change::Present, r"c:\projects"),
        ] {
            assert_eq!(inventory.observe(&known), None);
        }
        assert!(!inventory.is_due(NOW));
        for new in [
            autostart(Change::Present, "Demo", "other.exe"),
            exclusion(Change::Present, r"C:\Other"),
        ] {
            assert_eq!(
                inventory.observe(&new).as_ref().map(change),
                Some(Change::Added)
            );
            // Told once: from then on it is known.
            assert_eq!(inventory.observe(&new), None);
        }
        assert!(inventory.is_due(NOW));
    }

    #[test]
    fn only_a_removal_removes() {
        let mut inventory = Inventory::default();
        inventory.load(Some(store::Inventory::default()));
        inventory.observe(&exclusion(Change::Added, r"C:\Projects"));
        inventory.observe(&exclusion(Change::Removed, r"C:\PROJECTS"));
        assert_eq!(inventory.content().unwrap().exclusions, []);
        let again = exclusion(Change::Present, r"C:\Projects");
        assert!(inventory.observe(&again).is_some());
    }

    #[test]
    fn the_lists_are_limited_and_saving_is_not_repeated_too_often() {
        let mut inventory = Inventory::default();
        inventory.load(Some(store::Inventory::default()));
        for number in 0..MAX_ENTRIES {
            inventory.observe(&autostart(Change::Added, &number.to_string(), "demo.exe"));
        }
        let more = autostart(Change::Present, "More", "demo.exe");
        assert_eq!(inventory.observe(&more), None);
        assert_eq!(inventory.content().unwrap().autostarts.len(), MAX_ENTRIES);

        inventory.saved(NOW, false);
        assert!(!inventory.is_due(NOW));
        inventory.observe(&exclusion(Change::Added, r"C:\Projects"));
        assert!(!inventory.is_due(Timestamp(NOW.0 + SAVE_INTERVAL - 1)));
        assert!(inventory.is_due(Timestamp(NOW.0 + SAVE_INTERVAL)));
    }

    #[test]
    fn only_a_clear_answer_says_that_defender_was_turned_off() {
        let mut inventory = Inventory::default();
        // Never seen on: nothing says it was turned off.
        assert!(!inventory.defender_turned_off(false, Some(false)));
        assert!(!inventory.defender_turned_off(true, Some(false)));
        // Whether another antivirus took its place cannot be told.
        assert!(!inventory.defender_turned_off(false, None));
        assert!(inventory.defender_turned_off(false, Some(false)));
        assert!(!inventory.defender_turned_off(false, Some(false)));
        // With another antivirus, off is how it should be.
        assert!(!inventory.defender_turned_off(false, Some(true)));
        assert!(inventory.defender_turned_off(false, Some(false)));
    }
}
