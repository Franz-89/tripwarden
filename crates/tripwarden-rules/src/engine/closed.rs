//! What is remembered of a closed finding: what could still be done from it. The finding that
//! follows it takes its place only when nothing of that is lost, because whoever keeps the
//! findings closes the one whose place is taken, and its actions with it.

use std::collections::HashSet;

use tripwarden_core::{Action, Change, Finding, ProcessKey, Sha256, Subject, WinPath};

use super::{AutostartKey, Entry, RulesEngine, Setting, command_digest, named_file};

/// Most actions remembered of a finding, and longest path in them. One with more is never
/// superseded: it stays with all that it offers.
const MAX_OFFERS: usize = 100;
const MAX_PATH: usize = 1_000;

/// An action, without the texts that it compares.
#[derive(PartialEq, Eq)]
enum Offer {
    Terminate(ProcessKey),
    Quarantine(WinPath, Sha256),
    /// The entry, and the digest of the command to remove.
    Remove(AutostartKey, [u8; 32]),
    Restore(Setting),
}

impl Offer {
    fn of(action: &Action) -> Self {
        match action {
            Action::TerminateProcess(key) => Self::Terminate(*key),
            Action::Quarantine { path, sha256 } => Self::Quarantine(path.clone(), *sha256),
            Action::RemoveAutostart(entry) => {
                Self::Remove(AutostartKey::new(entry), command_digest(&entry.command))
            }
            Action::RemoveExclusion { kind, value } => {
                Self::Restore(Setting::exclusion(*kind, value))
            }
            Action::EnableDefender => Self::Restore(Setting::DefenderOff),
        }
    }

    fn size(&self) -> usize {
        let text = match self {
            Self::Quarantine(path, _) => path.text.len(),
            Self::Restore(Setting::Exclusion(_, value)) => value.len(),
            Self::Terminate(_) | Self::Remove(..) | Self::Restore(_) => 0,
        };
        size_of::<Self>() + text
    }
}

pub(super) struct Closed {
    /// `None` when they were too many to remember, in this finding or in all.
    offers: Option<Vec<Offer>>,
    /// Those that it followed in turn and had not superseded.
    follows: Vec<u64>,
}

impl Closed {
    fn size(&self) -> usize {
        self.offers.iter().flatten().map(Offer::size).sum()
    }
}

impl RulesEngine {
    /// Remembers what a finding about to close offers, if anything may follow it: that is what
    /// was returned last, because one with something to say does not close.
    pub(super) fn remember_closed(&mut self, id: u64) {
        let Some(group) = self.groups.get(&id) else {
            return;
        };
        let leads = |entry: &Entry| {
            matches!(entry.clue.subject, Subject::Autostart(_))
                || Setting::of(&entry.clue).is_some()
        };
        if !group.entries.iter().any(leads) {
            return;
        }
        let actions = self
            .finding(id)
            .map_or(Vec::new(), |finding| finding.actions);
        let long = |action: &Action| matches!(action, Action::Quarantine { path, .. } if path.text.len() > MAX_PATH);
        let too_much = actions.len() > MAX_OFFERS || actions.iter().any(long);
        let mut closed = Closed {
            offers: (!too_much).then(|| actions.iter().map(Offer::of).collect()),
            follows: group.follows.iter().copied().collect(),
        };
        // However many programs somebody puts in findings, this takes no more than a quarter of
        // what the open ones may. Beyond that a finding is never superseded, and loses nothing.
        if self.closed_bytes + closed.size() > self.limits.findings.bytes / 4 {
            closed.offers = None;
        }
        self.closed_bytes += closed.size();
        self.closed.insert(id, closed);
    }

    /// Makes a finding follow a closed one, and those that this followed. One that is not
    /// remembered was superseded already.
    pub(super) fn follow(&mut self, id: u64, closed: Option<u64>) {
        let Some(closed) = closed else {
            return;
        };
        if let (Some(known), Some(group)) = (self.closed.get(&closed), self.groups.get_mut(&id)) {
            group.follows.insert(closed);
            group.follows.extend(&known.follows);
        }
    }

    /// The closed findings whose place this one takes from now on: those from which nothing can
    /// be done any more that is not offered here.
    pub(super) fn now_superseded(&mut self, id: u64, finding: &Finding) -> Vec<u64> {
        let Some(group) = self
            .groups
            .get(&id)
            .filter(|group| !group.follows.is_empty())
        else {
            return Vec::new();
        };
        let offered: Vec<Offer> = finding.actions.iter().map(Offer::of).collect();
        let settled = |offer: &Offer| {
            offered.contains(offer)
                || !self.is_possible(offer)
                // The clue is here, and was found not to hold: nothing has to be done.
                || group.entries.iter().any(|entry| {
                    (entry.ignored || self.is_disproved(entry)) && self.is_about(entry, offer)
                })
        };
        let superseded: Vec<u64> = group
            .follows
            .iter()
            .copied()
            .filter(|closed| {
                self.closed.get(closed).is_none_or(|closed| {
                    let offers = closed.offers.as_ref();
                    offers.is_some_and(|offers| offers.iter().all(settled))
                })
            })
            .collect();
        for closed in &superseded {
            self.closed.remove(closed);
        }
        if let Some(group) = self.groups.get_mut(&id) {
            group.follows.retain(|closed| !superseded.contains(closed));
            group.supersedes.extend(&superseded);
        }
        superseded
    }

    /// Whether the action could still do something. What is not remembered may be there.
    fn is_possible(&self, offer: &Offer) -> bool {
        match offer {
            Offer::Terminate(key) => self.is_alive(*key),
            Offer::Quarantine(path, content) => self
                .facts_of(path)
                .and_then(|facts| facts.sha256)
                .is_none_or(|now| now == *content),
            Offer::Remove(key, command) => self.autostarts.get(key).is_none_or(|known| {
                let digest = known
                    .cut
                    .unwrap_or_else(|| command_digest(&known.entry.command));
                known.slot.change != Some(Change::Removed) && digest == *command
            }),
            Offer::Restore(setting) => self
                .settings
                .get(setting)
                .is_none_or(|slot| slot.change != Some(Change::Removed)),
        }
    }

    fn is_about(&self, entry: &Entry, offer: &Offer) -> bool {
        match (offer, &entry.clue.subject) {
            (Offer::Terminate(key), Subject::Process(of)) => key == of,
            (Offer::Quarantine(path, _), Subject::Process(of)) => self
                .program_file(*of)
                .is_some_and(|(image, _)| image == path),
            (Offer::Quarantine(path, _), _) => named_file(&entry.clue) == Some(path),
            (Offer::Remove(key, _), Subject::Autostart(of)) => *key == AutostartKey::new(of),
            (Offer::Restore(setting), _) => Setting::of(&entry.clue).as_ref() == Some(setting),
            _ => false,
        }
    }

    /// Forgets the closed findings that nothing leads to any more. The findings that follow one
    /// from which less can be done than before may now take its place.
    pub(super) fn review_closed(&mut self) {
        let withdrawn = std::mem::take(&mut self.withdrawn);
        if self.closed.is_empty() {
            self.closed_bytes = 0;
            return;
        }
        let mut led_to: HashSet<u64> = HashSet::new();
        led_to.extend(
            self.autostarts
                .values()
                .filter_map(|known| known.slot.expired),
        );
        led_to.extend(self.settings.values().filter_map(|slot| slot.expired));
        led_to.extend(self.groups.values().flat_map(|group| &group.follows));
        let followed: Vec<u64> = led_to
            .iter()
            .filter_map(|id| self.closed.get(id))
            .flat_map(|closed| closed.follows.iter().copied())
            .collect();
        led_to.extend(followed);
        self.closed.retain(|id, _| led_to.contains(id));
        // What left since the last time is only taken off here: until then it counts too much.
        self.closed_bytes = self.closed.values().map(Closed::size).sum();

        let mut changed = Vec::new();
        for (&id, group) in &self.groups {
            for closed in &group.follows {
                let offers = self
                    .closed
                    .get(closed)
                    .and_then(|closed| closed.offers.as_ref());
                let less =
                    |offers: &Vec<Offer>| offers.iter().any(|offer| !self.is_possible(offer));
                if offers.is_some_and(less) || withdrawn.contains(closed) {
                    changed.push(id);
                }
            }
        }
        self.dirty.extend(changed);
    }

    /// Takes an entry that was removed off the closed findings that offered to remove it: it is
    /// forgotten before anything else is known of them.
    pub(super) fn withdraw(&mut self, key: &AutostartKey) {
        let Some(known) = self.autostarts.get(key) else {
            return;
        };
        let mut closed: Vec<u64> = known.slot.expired.into_iter().collect();
        if let Some(group) = self.joined(&known.slot).and_then(|id| self.groups.get(&id)) {
            closed.extend(&group.follows);
        }
        // The last finding about the entry may be closed too, with the older ones behind it.
        let older = closed.iter().filter_map(|id| self.closed.get(id));
        let older: Vec<u64> = older
            .flat_map(|closed| closed.follows.iter().copied())
            .collect();
        closed.extend(older);
        for id in closed {
            let known = self.closed.get_mut(&id);
            let Some(offers) = known.and_then(|closed| closed.offers.as_mut()) else {
                continue;
            };
            let before = offers.len();
            offers.retain(|offer| !matches!(offer, Offer::Remove(of, _) if of == key));
            if offers.len() < before {
                self.withdrawn.insert(id);
            }
        }
    }
}

#[cfg(test)]
mod tests;
