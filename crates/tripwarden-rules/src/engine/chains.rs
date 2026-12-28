//! The programs above those of a finding's clues. Later clues join by them, but nobody sees
//! them: when they are too many or too long the finding gives them up, before any clue. It keeps
//! their keys, by which it is still found, and what they are known for stays with them for as
//! long as they are remembered, and for the other findings that have them.

use std::collections::{HashMap, HashSet};

use tripwarden_core::ProcessKey;

use super::RulesEngine;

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
        let mut gone = HashSet::new();
        for (_, key) in farthest {
            if left <= processes && freed >= bytes {
                break;
            }
            left -= 1;
            freed += self.process_bytes(key);
            gone.insert(key);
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
        let given_up = group.given_up.iter().copied();
        let old: Vec<ProcessKey> = given_up.filter(|key| !still.contains(key)).collect();

        let Some(group) = self.groups.get_mut(&id) else {
            return;
        };
        let mut leaving = Vec::new();
        for entry in &mut group.entries {
            entry.members.retain(|key| {
                let stays = !gone.contains(key);
                if !stays {
                    leaving.push(*key);
                }
                stays
            });
        }
        group.given_up.extend(&gone);
        for key in leaving {
            self.leave(id, key);
        }
        for key in gone {
            self.given_up.entry(key).or_default().insert(id);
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
        if let Some(group) = self.groups.get_mut(&id) {
            group.given_up.remove(&key);
        }
        self.unlist_given_up(id, key);
    }

    /// The same for a finding that is no longer there.
    pub(super) fn unlist_given_up(&mut self, id: u64, key: ProcessKey) {
        if let Some(ids) = self.given_up.get_mut(&key) {
            ids.remove(&id);
            if ids.is_empty() {
                self.given_up.remove(&key);
            }
        }
    }
}
