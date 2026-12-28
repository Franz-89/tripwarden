//! What was last seen of each source, and what changed since. Pure.

use std::collections::HashSet;

use tripwarden_core::{AutostartEntry, Change, ExclusionKind};

use crate::autostart::{SourceError, diff};

/// The inventory of an earlier run, to tell what changed while nothing was watching.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub struct Baseline {
    pub entries: Vec<AutostartEntry>,
    pub exclusions: Vec<(ExclusionKind, String)>,
}

/// The entries of one source as last known.
#[derive(Debug, Default)]
pub(crate) struct Known {
    entries: Vec<AutostartEntry>,
    /// Read at least once.
    read: bool,
    /// The places of the last reading whose entries were kept as they were, not read.
    stale: HashSet<String>,
    /// `entries` started from an earlier run.
    baseline: bool,
    /// Those of them that this run has not found yet: they are told as present when it does.
    untold: Vec<AutostartEntry>,
}

impl Known {
    /// Starts from what an earlier run saw, if there was one.
    pub(crate) fn new(earlier: Option<Vec<AutostartEntry>>) -> Self {
        let baseline = earlier.is_some();
        let entries = earlier.unwrap_or_default();
        Self {
            baseline,
            untold: entries.clone(),
            entries,
            read: false,
            stale: HashSet::new(),
        }
    }

    /// The entries as last known, each with whether the last reading found it: one that was
    /// only kept from before was not examined.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn last(&self) -> impl Iterator<Item = (&AutostartEntry, bool)> {
        self.entries
            .iter()
            .map(|entry| (entry, !self.stale.contains(&entry.location)))
    }

    pub(crate) fn read(&self) -> bool {
        self.read
    }

    /// Puts what was last known in the place of the entries in `fresh` whose file was in use:
    /// `busy` names them by location and name.
    pub(crate) fn hold_busy(&self, fresh: &mut Vec<AutostartEntry>, busy: &[(String, String)]) {
        for (location, name) in busy {
            let named = |e: &AutostartEntry| e.location == *location && e.name == *name;
            if !self.entries.iter().any(named) {
                continue;
            }
            fresh.retain(|e| !named(e));
            fresh.extend(self.entries.iter().filter(|e| named(e)).cloned());
        }
    }

    /// Takes a reading of the part of the source that `in_scope` accepts, where `failed` could
    /// not be read. What is at a failed place, or what `keep` accepts, stays as it was.
    pub(crate) fn update(
        &mut self,
        fresh: Vec<AutostartEntry>,
        failed: &[SourceError],
        in_scope: impl Fn(&AutostartEntry) -> bool,
        keep: impl Fn(&AutostartEntry) -> bool,
    ) -> Vec<(Change, AutostartEntry)> {
        let doubtful = |location: &str| {
            failed
                .iter()
                .any(|f| under(location, &f.source) || under(&f.source, location))
        };
        let kept: Vec<AutostartEntry> = self
            .entries
            .iter()
            .filter(|e| in_scope(e) && (doubtful(&e.location) || keep(e)))
            .cloned()
            .collect();
        let frozen: HashSet<&str> = kept.iter().map(|e| e.location.as_str()).collect();
        let answered = !fresh.is_empty() || failed.is_empty();
        let next: Vec<AutostartEntry> = self
            .entries
            .iter()
            .filter(|e| !in_scope(e))
            .chain(&kept)
            .chain(
                fresh
                    .iter()
                    .filter(|e| !frozen.contains(e.location.as_str())),
            )
            .cloned()
            .collect();
        // The first reading of a source that no earlier run saw compares with nothing.
        let mut changes = if self.read || self.baseline {
            diff(&self.entries, &next)
        } else {
            Vec::new()
        };
        // What was there already is told once: at the first reading, or, for what an earlier
        // run saw and could not be read then, when it first can.
        let new = if self.read {
            without(&fresh, &self.untold)
        } else {
            let added = changes
                .iter()
                .filter(|(change, _)| *change == Change::Added);
            added.map(|(_, entry)| entry.clone()).collect()
        };
        let present = without(&fresh, &new);
        let gone = changes
            .iter()
            .filter(|(change, _)| *change == Change::Removed);
        let heard: Vec<AutostartEntry> = gone
            .map(|(_, entry)| entry.clone())
            .chain(present.iter().cloned())
            .collect();
        self.untold = without(&self.untold, &heard);
        self.stale = kept.iter().map(|e| e.location.clone()).collect();
        changes.extend(present.into_iter().map(|entry| (Change::Present, entry)));
        self.read |= answered;
        self.entries = next;
        changes
    }
}

/// The entries of `from` that `those` lack, each as many times as it is missing.
fn without(from: &[AutostartEntry], those: &[AutostartEntry]) -> Vec<AutostartEntry> {
    diff(those, from)
        .into_iter()
        .filter(|(change, _)| *change == Change::Added)
        .map(|(_, entry)| entry)
        .collect()
}

/// Whether `location` is `folder` or lies inside it; case is ignored.
pub(crate) fn under(location: &str, folder: &str) -> bool {
    let (location, folder) = (location.as_bytes(), folder.as_bytes());
    let Some(head) = location.get(..folder.len()) else {
        return false;
    };
    head.eq_ignore_ascii_case(folder)
        && (folder.ends_with(b"\\")
            || matches!(location.get(folder.len()), None | Some(b'\\' | b':')))
}

/// The exclusions as last known.
#[derive(Debug, Default)]
pub(crate) struct KnownExclusions {
    entries: Vec<(ExclusionKind, String)>,
    read: bool,
    baseline: bool,
}

impl KnownExclusions {
    pub(crate) fn new(earlier: Option<Vec<(ExclusionKind, String)>>) -> Self {
        Self {
            baseline: earlier.is_some(),
            entries: earlier.unwrap_or_default(),
            read: false,
        }
    }

    /// Read at least once.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn read(&self) -> bool {
        self.read
    }

    /// Takes a complete reading; a failed one is not passed here.
    pub(crate) fn update(
        &mut self,
        fresh: Vec<(ExclusionKind, String)>,
    ) -> Vec<(Change, ExclusionKind, String)> {
        type Exclusion = (ExclusionKind, String);
        let keys = |list: &[Exclusion]| -> HashSet<(ExclusionKind, String)> {
            list.iter()
                .map(|(kind, value)| (*kind, value.to_lowercase()))
                .collect()
        };
        let (before, after) = (keys(&self.entries), keys(&fresh));
        let among = |set: &HashSet<Exclusion>, (kind, value): &Exclusion| {
            set.contains(&(*kind, value.to_lowercase()))
        };
        let told = |change| move |(kind, value): &Exclusion| (change, *kind, value.clone());
        let compared = self.read || self.baseline;
        let mut changes: Vec<_> = self
            .entries
            .iter()
            .filter(|e| compared && !among(&after, e))
            .map(told(Change::Removed))
            .collect();
        changes.extend(
            fresh
                .iter()
                .filter(|e| compared && !among(&before, e))
                .map(told(Change::Added)),
        );
        if !self.read {
            changes.extend(
                fresh
                    .iter()
                    .filter(|e| !compared || among(&before, e))
                    .map(told(Change::Present)),
            );
        }
        self.read = true;
        self.entries = fresh;
        changes
    }
}

#[cfg(test)]
mod tests {
    use tripwarden_core::AutostartKind;

    use super::*;

    fn entry(location: &str, command: &str) -> AutostartEntry {
        AutostartEntry {
            kind: AutostartKind::RunKey,
            location: location.to_owned(),
            name: "n".to_owned(),
            command: command.to_owned(),
            target: None,
        }
    }

    fn failed(source: &str) -> Vec<SourceError> {
        vec![SourceError {
            source: source.to_owned(),
            error: "e".to_owned(),
        }]
    }

    fn update(
        known: &mut Known,
        fresh: &[AutostartEntry],
        failed: &[SourceError],
    ) -> Vec<(Change, AutostartEntry)> {
        known.update(fresh.to_vec(), failed, |_| true, |_| false)
    }

    #[test]
    fn everything_is_present_at_the_start_and_later_changes_are_told() {
        let (a, b) = (entry("k", "a"), entry("k", "b"));
        let mut known = Known::new(None);
        assert_eq!(
            update(&mut known, std::slice::from_ref(&a), &[]),
            [(Change::Present, a.clone())]
        );
        assert_eq!(
            update(&mut known, std::slice::from_ref(&b), &[]),
            [(Change::Removed, a), (Change::Added, b.clone())]
        );
        assert_eq!(update(&mut known, &[b], &[]), []);
    }

    #[test]
    fn the_previous_inventory_gives_added_and_removed() {
        let (same, gone, new) = (entry("k", "same"), entry("k", "gone"), entry("k", "new"));
        let mut known = Known::new(Some(vec![same.clone(), gone.clone()]));
        assert_eq!(
            update(&mut known, &[same.clone(), new.clone()], &[]),
            [
                (Change::Removed, gone),
                (Change::Added, new),
                (Change::Present, same)
            ]
        );
    }

    #[test]
    fn a_failed_reading_keeps_the_previous_entries() {
        let (a, b) = (entry(r"HKLM\Run", "a"), entry(r"HKLM\Services\x", "b"));
        let mut known = Known::new(None);
        update(&mut known, &[a.clone(), b.clone()], &[]);
        // The whole source, one key, or a key below the one of the entry.
        assert_eq!(update(&mut known, &[], &failed("HKLM")), []);
        assert_eq!(
            update(
                &mut known,
                std::slice::from_ref(&a),
                &failed(r"hklm\services\x")
            ),
            []
        );
        let changed = entry(r"HKLM\Services\x", "c");
        assert_eq!(
            update(
                &mut known,
                &[a.clone(), changed],
                &failed(r"HKLM\Services\x\Parameters")
            ),
            []
        );
        // Once it can be read again nothing was lost and nothing is new.
        assert_eq!(update(&mut known, &[a, b], &[]), []);
    }

    #[test]
    fn what_an_earlier_run_saw_is_told_present_when_it_can_first_be_read() {
        let (loaded, unloaded) = (entry(r"HKLM\Run", "a"), entry(r"HKU\S-1\Run", "b"));
        let mut known = Known::new(Some(vec![loaded.clone(), unloaded.clone()]));
        // The user is not logged on: the hive is not read and the entry is kept.
        let changes = known.update(
            vec![loaded.clone()],
            &[],
            |_| true,
            |e| e.location.starts_with("HKU"),
        );
        assert_eq!(changes, [(Change::Present, loaded.clone())]);
        // The user logs on: the rules have not heard of the entry yet.
        let both = [loaded.clone(), unloaded.clone()];
        assert_eq!(
            update(&mut known, &both, &[]),
            [(Change::Present, unloaded)]
        );
        assert_eq!(update(&mut known, &both, &[]), []);

        // The same when a whole source could not be read at the start.
        let mut known = Known::new(Some(vec![loaded.clone()]));
        assert_eq!(update(&mut known, &[], &failed("HKLM")), []);
        assert_eq!(
            update(&mut known, std::slice::from_ref(&loaded), &[]),
            [(Change::Present, loaded)]
        );
    }

    #[test]
    fn a_source_that_never_answered_is_present_when_it_does() {
        let a = entry("k", "a");
        let mut known = Known::new(None);
        assert_eq!(update(&mut known, &[], &failed("k")), []);
        assert!(!known.read());
        assert_eq!(
            update(&mut known, std::slice::from_ref(&a), &[]),
            [(Change::Present, a.clone())]
        );
        // With a previous inventory a failed start tells nothing.
        let mut known = Known::new(Some(vec![a]));
        assert_eq!(update(&mut known, &[], &failed("k")), []);
    }

    #[test]
    fn only_the_scope_read_changes_and_what_is_kept_is_not_removed() {
        let (a, b) = (entry(r"\f\a", "a"), entry(r"\g", "b"));
        let mut known = Known::new(None);
        update(&mut known, &[a.clone(), b.clone()], &[]);
        let in_f = |e: &AutostartEntry| under(&e.location, r"\F");
        assert_eq!(
            known.update(Vec::new(), &[], in_f, |e| e.location == r"\f\a"),
            []
        );
        assert_eq!(
            known.update(Vec::new(), &[], in_f, |_| false),
            [(Change::Removed, a)]
        );
        assert_eq!(update(&mut known, &[b], &[]), []);
    }

    #[test]
    fn an_entry_whose_file_is_in_use_stays_as_it_was() {
        let (known_one, placeholder) = (entry("f", "real"), entry("f", "placeholder"));
        let mut known = Known::new(None);
        update(&mut known, std::slice::from_ref(&known_one), &[]);
        let mut fresh = vec![placeholder.clone()];
        known.hold_busy(&mut fresh, &[("f".to_owned(), "n".to_owned())]);
        assert_eq!(update(&mut known, &fresh, &[]), []);
        // One never read is what could be told of it.
        let mut fresh = vec![placeholder.clone()];
        Known::new(None).hold_busy(&mut fresh, &[("f".to_owned(), "n".to_owned())]);
        assert_eq!(fresh, [placeholder]);
    }

    #[test]
    fn folders_are_matched_on_whole_names() {
        for (location, folder, expected) in [
            (r"\a\b", r"\A", true),
            (r"\a\b", r"\", true),
            (r"\ab", r"\a", false),
            (r"root\x:C", r"root\x", true),
            (r"\a", r"\a\b", false),
        ] {
            assert_eq!(under(location, folder), expected, "{location} {folder}");
        }
    }

    #[test]
    fn exclusions_are_compared_without_case() {
        let path = |v: &str| (ExclusionKind::Path, v.to_owned());
        let told = |changes: Vec<(Change, ExclusionKind, String)>| -> Vec<(Change, String)> {
            changes.into_iter().map(|(c, _, v)| (c, v)).collect()
        };
        let mut known = KnownExclusions::new(None);
        assert_eq!(
            told(known.update(vec![path("A")])),
            [(Change::Present, "A".to_owned())]
        );
        assert_eq!(told(known.update(vec![path("a")])), []);
        assert_eq!(
            told(known.update(vec![path("b")])),
            [
                (Change::Removed, "a".to_owned()),
                (Change::Added, "b".to_owned())
            ]
        );
        let mut known = KnownExclusions::new(Some(vec![path("old"), path("Same")]));
        assert_eq!(
            told(known.update(vec![path("same"), path("new")])),
            [
                (Change::Removed, "old".to_owned()),
                (Change::Added, "new".to_owned()),
                (Change::Present, "same".to_owned())
            ]
        );
    }
}
