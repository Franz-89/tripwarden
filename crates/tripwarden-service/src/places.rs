//! The settings of the places of each user known so far, compared with those of the last run.
//!
//! Only digests are kept: enough to tell what is new, and nothing about the user is saved.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
use tripwarden_core::{Change, EventKind, UserScope};
use tripwarden_store::{Place, PlaceItems};

/// Settings remembered of one place for one user. Those beyond are told as the collector says.
const MAX_ITEMS: usize = 1_000;
/// Places of one user remembered: four for each of sixteen users. With the limit above this is
/// about 2.5 MB on disk at most.
const MAX_LISTINGS: usize = 64;

#[derive(Default)]
struct Listing {
    /// Everything it holds has been listed, in this run or in an earlier one.
    listed: bool,
    /// What each setting says and whether this run has seen it, by what names it.
    items: BTreeMap<u64, (u64, bool)>,
}

#[derive(Default)]
pub(crate) struct Places {
    listings: BTreeMap<(Place, Option<u64>), Listing>,
    /// The `hosts` file is not being read: a listing of it would tell nothing.
    hosts_unread: bool,
}

/// What an event says of one setting.
pub(crate) struct Seen {
    /// The setting is new, or says something else.
    pub different: bool,
    /// And it appeared since the place was listed.
    pub added: bool,
}

impl Places {
    pub fn load(&mut self, earlier: Vec<PlaceItems>) {
        for PlaceItems { place, user, items } in earlier {
            let Some(listing) = self.listing((place, user)) else {
                continue;
            };
            listing.listed = true;
            for (name, value) in items.into_iter().take(MAX_ITEMS) {
                // What this run has seen stays.
                listing.items.entry(name).or_insert((value, false));
            }
        }
    }

    pub fn content(&self) -> Vec<PlaceItems> {
        let listed = self.listings.iter().filter(|(_, listing)| listing.listed);
        listed
            .map(|(&(place, user), listing)| PlaceItems {
                place,
                user,
                items: listing
                    .items
                    .iter()
                    .map(|(&name, &(value, _))| (name, value))
                    .collect(),
            })
            .collect()
    }

    /// Takes an event about one of these places; `None` for the others.
    pub fn observe(&mut self, event: &EventKind) -> Option<Seen> {
        // Spellings that Windows and browsers take as the same are the same.
        let (place, scope, change, name, value) = match event {
            EventKind::BrowserExtension {
                change, extension, ..
            } => (
                Place::Extensions,
                &extension.scope,
                *change,
                digest(&[
                    &format!("{:?}{:?}", extension.browser, extension.source),
                    &extension.id,
                ]),
                digest(&[extension.update_url.as_deref().unwrap_or_default()]),
            ),
            // Which program serves it is left out: at the start it may not be listening yet.
            EventKind::Proxy { change, proxy, .. } => (
                Place::Proxies,
                &proxy.scope,
                *change,
                digest(&[&format!("{:?}", proxy.kind)]),
                digest(&[&proxy.value]),
            ),
            EventKind::Hosts { change, entry, .. } => (
                Place::Hosts,
                &UserScope::Machine,
                *change,
                digest(&[
                    entry.address.trim(),
                    entry.host.trim().trim_end_matches('.'),
                ]),
                0,
            ),
            EventKind::Shortcut {
                change, shortcut, ..
            } => (
                Place::Shortcuts,
                &shortcut.scope,
                *change,
                digest(&[&shortcut.path.text]),
                digest(&[&shortcut.target.text, &shortcut.arguments]),
            ),
            EventKind::HostsUnread { change, .. } => {
                self.hosts_unread = *change != Change::Removed;
                return None;
            }
            _ => return None,
        };
        let Some(listing) = self.listing((place, user(scope))) else {
            return Some(Seen {
                different: false,
                added: false,
            });
        };
        // A file can have several lines for a name: each address is a setting of its own.
        let different = if change == Change::Removed {
            let same = listing.items.get(&name).is_some_and(|&(v, _)| v == value);
            same && listing.items.remove(&name).is_some()
        } else if listing.items.len() >= MAX_ITEMS && !listing.items.contains_key(&name) {
            false
        } else {
            listing
                .items
                .insert(name, (value, true))
                .is_none_or(|(before, _)| before != value)
        };
        Some(Seen {
            different,
            added: different && listing.listed && change == Change::Present,
        })
    }

    /// Everything of a place of a user has been observed; `true` when this changes what is kept.
    pub fn listed(&mut self, place: Place, scope: &UserScope) -> bool {
        if place == Place::Hosts && self.hosts_unread {
            return false;
        }
        let Some(listing) = self.listing((place, user(scope))) else {
            return false;
        };
        let before = listing.items.len();
        listing.items.retain(|_, &mut (_, seen)| seen);
        let first = !std::mem::replace(&mut listing.listed, true);
        first || listing.items.len() != before
    }

    fn listing(&mut self, key: (Place, Option<u64>)) -> Option<&mut Listing> {
        if self.listings.len() >= MAX_LISTINGS && !self.listings.contains_key(&key) {
            return None;
        }
        Some(self.listings.entry(key).or_default())
    }
}

fn user(scope: &UserScope) -> Option<u64> {
    match scope {
        UserScope::Machine => None,
        UserScope::User(id) => Some(digest(&[id])),
    }
}

/// Stands for some texts, whatever their case. Saved on disk, so it must not change between
/// versions of the program.
fn digest(texts: &[&str]) -> u64 {
    let mut hasher = Sha256::new();
    for text in texts {
        let text = text.to_lowercase();
        hasher.update(text.len().to_le_bytes());
        hasher.update(text);
    }
    let mut first = [0; 8];
    for (byte, from) in first.iter_mut().zip(hasher.finalize()) {
        *byte = from;
    }
    u64::from_le_bytes(first)
}
