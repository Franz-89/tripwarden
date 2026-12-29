//! The buttons of a card: their numbers, and what each one does when it is pressed.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, RandomState};

use tripwarden_explain::Language;
use tripwarden_protocol::{Part, Status};

use crate::decision::Decision;
use crate::views::{ButtonKind, ButtonView};
use crate::window_texts::texts;

/// The choices about a whole card: the same number for the same choice, for ever.
pub(crate) mod number {
    pub const DETAILS: u32 = 0;
    pub const ACT_ALL: u32 = 1;
    pub const IGNORE: u32 = 2;
    pub const IGNORE_FOLDER: u32 = 3;
    pub const DISMISS: u32 = 4;
    pub const UNDO: u32 = 5;
    pub const RESTORE: u32 = 6;
    pub const DELETE: u32 = 7;
    pub const UNIGNORE: u32 = 8;
    pub const TRY_AGAIN: u32 = 9;
    /// From here on, the choices about one part of a card.
    pub const FIRST_OWN: u32 = 100;
}

/// The most choices about single parts of a card, of each kind.
pub(crate) const MOST_ALONE: usize = 4;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Choice {
    /// Opens or closes the card.
    Details,
    TryAgain,
    Decide(Decision),
}

/// A button, and what it does.
#[derive(Debug, Clone)]
pub(crate) struct Offer {
    pub button: ButtonView,
    pub choice: Choice,
}

impl Offer {
    /// Opens the card, or closes it when it is `open`.
    pub fn details(open: bool, language: Language) -> Self {
        let t = &texts(language).card;
        Self {
            button: ButtonView {
                id: number::DETAILS,
                kind: ButtonKind::Details,
                label: if open { &t.hide } else { &t.details }.clone(),
                off: None,
            },
            choice: Choice::Details,
        }
    }
}

pub(crate) fn buttons(offers: Vec<Offer>) -> Vec<ButtonView> {
    offers.into_iter().map(|offer| offer.button).collect()
}

/// Which decisions can be asked for now.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Rights {
    /// The service answers.
    pub up: bool,
    /// This copy of the program may ask for a decision.
    pub possible: bool,
    pub observe_only: bool,
    pub store_failing: bool,
    pub language: Language,
}

impl Rights {
    pub fn new(up: bool, possible: bool, status: Option<&Status>, language: Language) -> Self {
        Self {
            up,
            possible,
            observe_only: status.is_some_and(|status| status.settings.observe_only),
            store_failing: status.is_some_and(|status| status.failed_parts.contains(&Part::Store)),
            language,
        }
    }

    /// Why the user cannot decide this now.
    pub fn why_not(&self, decision: &Decision) -> Option<&'static str> {
        let t = &texts(self.language).off;
        if !self.up {
            Some(&t.away)
        } else if !self.possible {
            Some(&t.not_allowed)
        } else if self.observe_only && matches!(decision, Decision::Act { .. }) {
            // The service refuses only these: putting something back is not acting on a finding.
            Some(&t.observe_only)
        } else if self.store_failing {
            Some(&t.store)
        } else {
            None
        }
    }

    pub fn offer(&self, id: u32, label: impl Into<String>, decision: Decision) -> Offer {
        Offer {
            button: ButtonView {
                id,
                kind: ButtonKind::Plain,
                label: label.into(),
                off: self.why_not(&decision).map(str::to_owned),
            },
            choice: Choice::Decide(decision),
        }
    }
}

/// Gives numbers to the choices about single parts of a card. None is ever used for two.
#[derive(Debug)]
pub(crate) struct Numbers {
    /// Its key is drawn anew for each process: what is numbered may be written by a malware, which
    /// could look for two things with the same digest if it knew the key.
    key: RandomState,
    next: u32,
}

/// The numbers of a card, by the digest of the whole content of what each is about.
#[derive(Debug, Default)]
pub(crate) struct Given(HashMap<u64, u32>);

impl Numbers {
    pub fn new() -> Self {
        Self {
            key: RandomState::new(),
            next: number::FIRST_OWN,
        }
    }

    /// The number of each of the `parts` that a card has now, in their order: the one it had, or
    /// a new one. What is not among them any more loses its own. The same thing twice has two.
    pub fn give<Part: Hash>(&mut self, given: &mut Given, parts: &[Part]) -> Vec<u32> {
        let mut now = HashMap::new();
        let mut numbers = Vec::with_capacity(parts.len());
        for part in parts {
            let mut copy = 0_u32;
            let mut digest = self.key.hash_one((part, copy));
            while now.contains_key(&digest) {
                copy += 1;
                digest = self.key.hash_one((part, copy));
            }
            let number = given.0.get(&digest).copied().unwrap_or_else(|| {
                let new = self.next;
                // At the end the last one repeats, after four thousand million of them.
                self.next = self.next.saturating_add(1);
                new
            });
            now.insert(digest, number);
            numbers.push(number);
        }
        given.0 = now;
        numbers
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_stays_with_its_thing_and_never_goes_to_another() {
        let mut numbers = Numbers::new();
        let mut card = Given::default();
        let first = numbers.give(&mut card, &["a", "b"]);
        // In another order, with a new one, and with the same twice.
        let second = numbers.give(&mut card, &["c", "b", "a", "a"]);
        assert_eq!([second[2], second[1]], [first[0], first[1]]);
        let mut all = second.clone();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), 4);
        // Gone and back it is another, because a button may still be drawn with the old number.
        numbers.give(&mut card, &["c"]);
        let third = numbers.give(&mut card, &["a", "c"]);
        assert!(!second.contains(&third[0]));
        assert_eq!(third[1], second[0]);
        // Nor does another card have any of them.
        let other = numbers.give(&mut Given::default(), &["a", "b", "c"]);
        let known = [first, second, third].concat();
        assert!(other.iter().all(|number| !known.contains(number)));
    }
}
