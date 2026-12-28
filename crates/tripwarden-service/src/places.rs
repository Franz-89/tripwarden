//! The settings of the places of each user known so far, compared with those of the last run.
//!
//! Only digests are kept: enough to tell what is new, and nothing about the user is saved. What
//! is new is always told, also when there is no room to remember it: a flood can only make some
//! of its own settings be told again at the next start, never hide another one.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
use tripwarden_core::{Change, Event, EventKind, Timestamp, UserScope};
use tripwarden_rules::hosts_entry_site;
use tripwarden_store::{Place, PlaceItems};

/// Settings remembered of one place for one user.
const MAX_ITEMS: usize = 1_000;
/// Lines of the `hosts` file remembered about each of the sites that count, about forty, so that
/// many lines about one take nothing from the others.
const MAX_LINES: usize = 256;
/// Places of one user remembered: three for each of twenty-one users, and `hosts`. A setting
/// takes at most 44 bytes on disk, so with the limits above this is less than 3.5 MB: 440 KB for
/// `hosts` and 44 KB for each of the others.
const MAX_LISTINGS: usize = 64;
/// Listings of earlier runs are numbered from zero and those seen in this one from here.
const THIS_RUN: u64 = 1 << 32;

#[derive(Default)]
struct Item {
    /// Seen since its place was last listed whole.
    seen: bool,
    /// When this run found that it was added.
    added: Option<Timestamp>,
}

#[derive(Default)]
struct Listing {
    /// Everything it holds has been listed, in this run or in an earlier one.
    listed: bool,
    /// By what names each setting and what it says. A name has one value, except where it can
    /// have several: see [`Shape`].
    items: BTreeMap<(u64, u64), Item>,
    /// The higher, the later it was seen.
    last: u64,
}

/// How the settings of a place relate to one another.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// A new value takes the place of the old one.
    One,
    /// The same extension can be in several profiles, each with an address of its own: listing
    /// one says nothing of the others, while a change puts an end to what was there.
    PerProfile,
    /// Named by the site they are about, lines are independent of one another.
    Lines,
}

impl Shape {
    fn of(place: Place) -> Self {
        match place {
            Place::Proxies | Place::Shortcuts => Self::One,
            Place::Extensions => Self::PerProfile,
            Place::Hosts => Self::Lines,
        }
    }
}

impl Listing {
    /// Makes room for one more setting with this name, at the expense of one not seen since the
    /// place was last listed. `false` when they all were.
    fn make_room(&mut self, shape: Shape, name: u64) -> bool {
        let (range, full) = if shape == Shape::Lines {
            let range = (name, 0)..=(name, u64::MAX);
            let count = self.items.range(range.clone()).count();
            (range, count >= MAX_LINES)
        } else {
            let all = (0, 0)..=(u64::MAX, u64::MAX);
            (all, self.items.len() >= MAX_ITEMS)
        };
        if !full {
            return true;
        }
        let unseen = self.items.range(range).find(|(_, item)| !item.seen);
        let unseen = unseen.map(|(&key, _)| key);
        unseen.is_some_and(|key| self.items.remove(&key).is_some())
    }

    /// Forgets the other values with the same name; `true` when there were.
    fn forget_others(&mut self, (name, value): (u64, u64)) -> bool {
        let same = self.items.range((name, 0)..=(name, u64::MAX));
        let others = same.map(|(&key, _)| key).filter(|&(_, kept)| kept != value);
        let others: Vec<_> = others.collect();
        for key in &others {
            self.items.remove(key);
        }
        !others.is_empty()
    }
}

#[derive(Default)]
pub(crate) struct Places {
    listings: BTreeMap<(Place, Option<u64>), Listing>,
    /// Counts what was seen in this run.
    seen: u64,
    /// The `hosts` file is not being read: a listing of it would tell nothing.
    hosts_unread: bool,
}

/// What an event says of one setting.
pub(crate) struct Seen {
    /// What is remembered is no longer the same.
    pub changed: bool,
    /// The event calls it present, and it was added at this time: since the place was listed in
    /// an earlier run, or during this one.
    pub added: Option<Timestamp>,
}

impl Places {
    pub fn load(&mut self, earlier: Vec<PlaceItems>) {
        // Those seen least recently were saved first.
        for (order, PlaceItems { place, user, items }) in (0..).zip(earlier) {
            let shape = Shape::of(place);
            let listing = self.listing((place, user), order);
            listing.listed = true;
            for (name, value) in items {
                // What this run has seen stays.
                let mut same = listing.items.range((name, 0)..=(name, u64::MAX));
                let replaced = shape == Shape::One && same.next().is_some();
                let known = listing.items.contains_key(&(name, value));
                if !known && !replaced && listing.make_room(shape, name) {
                    listing.items.insert((name, value), Item::default());
                }
            }
        }
    }

    pub fn content(&self) -> Vec<PlaceItems> {
        let listed = self.listings.iter().filter(|(_, listing)| listing.listed);
        let mut listed: Vec<_> = listed.collect();
        listed.sort_by_key(|(_, listing)| listing.last);
        listed
            .into_iter()
            .map(|(&(place, user), listing)| PlaceItems {
                place,
                user,
                items: listing.items.keys().copied().collect(),
            })
            .collect()
    }

    /// Takes an event about one of these places; `None` for the others.
    pub fn observe(&mut self, event: &Event) -> Option<Seen> {
        // Spellings that Windows and browsers take as the same are the same.
        let (place, scope, change, name, value) = match &event.kind {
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
            // The rules look at no other lines.
            EventKind::Hosts { change, entry, .. } => (
                Place::Hosts,
                &UserScope::Machine,
                *change,
                digest(&[hosts_entry_site(entry)?]),
                digest(&[
                    entry.address.trim(),
                    entry.host.trim().trim_end_matches('.'),
                ]),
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
        let (listing, mut changed) = self.see((place, user(scope)));
        let key = (name, value);
        if change == Change::Removed {
            changed |= listing.items.remove(&key).is_some();
            return Some(Seen {
                changed,
                added: None,
            });
        }
        let shape = Shape::of(place);
        if shape == Shape::One || (shape == Shape::PerProfile && change == Change::Added) {
            changed |= listing.forget_others(key);
        }
        let is_added = change == Change::Added;
        let added = if let Some(item) = listing.items.get_mut(&key) {
            item.seen = true;
            if is_added {
                item.added.get_or_insert(event.at);
            }
            item.added
        } else {
            let added = (is_added || listing.listed).then_some(event.at);
            if listing.make_room(shape, name) {
                listing.items.insert(key, Item { seen: true, added });
                changed = true;
            }
            added
        };
        Some(Seen {
            changed,
            added: added.filter(|_| !is_added),
        })
    }

    /// Everything of a place of a user has been observed; `true` when this changes what is kept.
    pub fn listed(&mut self, place: Place, scope: &UserScope) -> bool {
        if place == Place::Hosts && self.hosts_unread {
            return false;
        }
        let (listing, changed) = self.see((place, user(scope)));
        let before = listing.items.len();
        // The next listing starts from here.
        listing
            .items
            .retain(|_, item| std::mem::take(&mut item.seen));
        let first = !std::mem::replace(&mut listing.listed, true);
        changed || first || listing.items.len() != before
    }

    /// The listing an event is about, now the last seen; `true` when that is to be saved: which
    /// ones were seen least recently only matters when they are about to lose their place.
    fn see(&mut self, key: (Place, Option<u64>)) -> (&mut Listing, bool) {
        self.seen += 1;
        let last = THIS_RUN + self.seen;
        let full = self.listings.len() >= MAX_LISTINGS;
        let listing = self.listing(key, last);
        let before = std::mem::replace(&mut listing.last, last);
        let is_kept = listing.listed;
        (listing, full && is_kept && before < THIS_RUN)
    }

    /// The listing with this key. A new one takes the place of the one seen least recently when
    /// there are too many; those of the whole PC stay.
    fn listing(&mut self, key: (Place, Option<u64>), last: u64) -> &mut Listing {
        if self.listings.len() >= MAX_LISTINGS && !self.listings.contains_key(&key) {
            let of_users = self.listings.iter().filter(|((_, user), _)| user.is_some());
            let oldest = of_users.min_by_key(|(_, listing)| listing.last);
            if let Some(oldest) = oldest.map(|(&key, _)| key) {
                self.listings.remove(&oldest);
            }
        }
        self.listings.entry(key).or_insert_with(|| Listing {
            last,
            ..Listing::default()
        })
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
