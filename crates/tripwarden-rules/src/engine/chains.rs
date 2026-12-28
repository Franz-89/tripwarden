//! The programs above those of a finding's clues. Later clues join by them, but nobody sees
//! them: when they are too many or too long the finding gives them up, before any clue. It keeps
//! their keys, by which it is still found, and what they are known for stays with them for as
//! long as they are remembered, and for the other findings that have them.

use std::collections::{HashMap, HashSet};
use std::hash::BuildHasher;

use tripwarden_core::ProcessKey;

use super::{Entry, RulesEngine};

/// What the finding and the tables that lead to it hold of a program given up: its key, a digest
/// of its file, and the places of both.
const GIVEN_UP: usize = 450;

impl RulesEngine {
    /// The findings that a process is part of, those that gave it up included.
    pub(super) fn findings_of(&self, key: ProcessKey) -> impl Iterator<Item = u64> {
        let held = self.processes.get(&key).map(|process| &process.groups);
        let gave_up = self.given_up.get(&key);
        held.into_iter().chain(gave_up).flatten().copied()
    }

    /// Gives up the programs above those of the clues, the farthest first, until no more than
    /// `processes` are left and `bytes` are freed. None that a clue names.
    pub(super) fn give_up_chain(&mut self, id: u64, processes: usize, bytes: usize) {
        let Some(group) = self.groups.get(&id) else {
            return;
        };
        let named: HashSet<ProcessKey> = group
            .entries
            .iter()
            .flat_map(|entry| self.named_programs(entry))
            .collect();
        // How far each is from the nearest clue. What is in no chain is above one.
        let mut above: HashMap<ProcessKey, usize> = group
            .members
            .keys()
            .filter(|key| !named.contains(key))
            .map(|&key| (key, usize::MAX))
            .collect();
        for entry in &group.entries {
            for (steps, key) in entry.chain.iter().enumerate() {
                if let Some(known) = above.get_mut(key) {
                    *known = steps.min(*known);
                }
            }
        }
        let mut farthest: Vec<(usize, ProcessKey)> =
            above.into_iter().map(|(key, steps)| (steps, key)).collect();
        farthest.sort_unstable_by(|one, other| other.cmp(one));

        let mut left = group.members.len();
        let mut freed = 0;
        let mut gone: HashMap<ProcessKey, Option<u64>> = HashMap::new();
        for (steps, key) in farthest {
            if left <= processes && freed >= bytes {
                break;
            }
            left -= 1;
            freed += self.process_bytes(key);
            // What is in no chain, as the shell from which a family starts, leads nowhere.
            let image = self
                .processes
                .get(&key)
                .and_then(|process| process.image.as_ref());
            let file = image.filter(|_| steps != usize::MAX);
            gone.insert(key, file.map(|file| self.keys.hash_one(file)));
        }
        if gone.is_empty() {
            return;
        }
        // Those that no clue leads to any more need not be remembered.
        let still: HashSet<ProcessKey> = group
            .entries
            .iter()
            .flat_map(|entry| self.links(entry).members)
            .collect();
        let given_up = group.given_up.keys().copied();
        let old: Vec<ProcessKey> = given_up.filter(|key| !still.contains(key)).collect();

        let Some(group) = self.groups.get_mut(&id) else {
            return;
        };
        let mut leaving = Vec::new();
        for entry in &mut group.entries {
            entry.members.retain(|key| {
                let stays = !gone.contains_key(key);
                if !stays {
                    leaving.push(*key);
                }
                stays
            });
        }
        for key in leaving {
            self.leave(id, key);
        }
        for (key, file) in gone {
            self.now_given_up(id, key, file);
        }
        for key in old {
            self.no_more_given_up(id, key);
        }
    }

    /// Whatever a clue of the finding names is not given up.
    pub(super) fn keep_named(&mut self, id: u64) {
        let Some(group) = self.groups.get(&id) else {
            return;
        };
        let entries = group.entries.iter();
        let named: HashSet<ProcessKey> = entries
            .flat_map(|entry| self.named_programs(entry))
            .collect();
        for key in named {
            self.no_more_given_up(id, key);
        }
    }

    /// Takes a process off those that a finding gave up: a clue names it now, or none leads to
    /// it.
    pub(super) fn no_more_given_up(&mut self, id: u64, key: ProcessKey) {
        let group = self.groups.get_mut(&id);
        if let Some(file) = group.and_then(|group| group.given_up.remove(&key)) {
            self.unlist_given_up(id, key, file);
        }
    }

    /// The same for all those that only the clues just given up led to.
    pub(super) fn forget_given_up(&mut self, id: u64, gone: &[Entry]) {
        let Some(group) = self
            .groups
            .get(&id)
            .filter(|group| !group.given_up.is_empty())
        else {
            return;
        };
        let chains = gone.iter().flat_map(|entry| &entry.chain);
        let mut old: HashSet<ProcessKey> = chains
            .filter(|key| group.given_up.contains_key(key))
            .copied()
            .collect();
        for key in group.entries.iter().flat_map(|entry| &entry.chain) {
            if old.is_empty() {
                return;
            }
            old.remove(key);
        }
        for key in old {
            self.no_more_given_up(id, key);
        }
    }

    /// What a finding still takes for those that it gave up.
    pub(super) fn given_up_bytes(&self, id: u64) -> usize {
        self.groups
            .get(&id)
            .map_or(0, |group| group.given_up.len() * GIVEN_UP)
    }

    pub(super) fn now_given_up(&mut self, id: u64, key: ProcessKey, file: Option<u64>) {
        // It may be there already, when the finding joined one that kept it.
        self.no_more_given_up(id, key);
        let Some(group) = self.groups.get_mut(&id) else {
            return;
        };
        group.given_up.insert(key, file);
        self.given_up.entry(key).or_default().insert(id);
        if let Some(file) = file {
            *self
                .given_up_files
                .entry(file)
                .or_default()
                .entry(id)
                .or_default() += 1;
        }
    }

    pub(super) fn unlist_given_up(&mut self, id: u64, key: ProcessKey, file: Option<u64>) {
        if let Some(ids) = self.given_up.get_mut(&key) {
            ids.remove(&id);
            if ids.is_empty() {
                self.given_up.remove(&key);
            }
        }
        if let Some(file) = file
            && let Some(ids) = self.given_up_files.get_mut(&file)
        {
            if let Some(count) = ids.get_mut(&id) {
                *count -= 1;
                if *count == 0 {
                    ids.remove(&id);
                }
            }
            if ids.is_empty() {
                self.given_up_files.remove(&file);
            }
        }
    }
}
