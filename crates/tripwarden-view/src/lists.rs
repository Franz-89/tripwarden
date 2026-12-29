//! A list that is read a page at a time and only while its page is shown.

use std::collections::VecDeque;

use tripwarden_core::Timestamp;
use tripwarden_explain::Context;

use crate::clock::{Pause, Soonest, Timer};
use crate::findings::{MAX_OPEN, MOST, PAGE};
use crate::link::Pages;
use crate::offers::{Choice, Rights};
use crate::rows::Entry;
use crate::views::{ListView, MoreView};
use crate::window_texts::texts;

/// The least time between two readings from the top.
const APART: i64 = 2_000;

/// A button that is there and does nothing now.
#[derive(Debug)]
pub(crate) struct Off;

#[derive(Debug)]
struct Reading<Row> {
    pages: Pages,
    rows: Vec<Row>,
}

#[derive(Debug)]
pub(crate) struct Listing<Row> {
    pub rows: Vec<Row>,
    /// The open cards, the one opened first at the front.
    open: VecDeque<u64>,
    /// The cursor of what follows; `None` when nothing does.
    next: Option<u64>,
    /// What is being read. The rows shown stay until it is whole.
    reading: Option<Reading<Row>>,
    /// The user asked for more and it is being read.
    more: bool,
    /// Rows to read to, if there are as many.
    wanted: usize,
    /// Something may have changed since it was read.
    stale: bool,
    loaded: bool,
    apart: Option<Timer>,
    pause: Pause,
}

impl<Row: Entry> Listing<Row> {
    pub fn new() -> Self {
        Self {
            rows: Vec::new(),
            open: VecDeque::new(),
            next: None,
            reading: None,
            more: false,
            wanted: PAGE,
            stale: true,
            loaded: false,
            apart: None,
            pause: Pause::default(),
        }
    }

    pub fn read_again(&mut self) {
        self.stale = true;
    }

    /// The user left the page, or the connection is gone: what is being read serves no more.
    pub fn leave(&mut self) {
        if self.reading.take().is_some() {
            self.stale = true;
            self.more = false;
        }
    }

    pub fn connected(&mut self) {
        self.leave();
        self.stale = true;
        self.pause = Pause::default();
    }

    pub fn load_more(&mut self) {
        if self.next.is_none() || self.more || self.rows.len() >= MOST {
            return;
        }
        self.wanted = (self.rows.len() + PAGE).min(MOST);
        self.more = true;
        if self.reading.is_none() {
            self.reading = Some(Reading {
                pages: Pages::from(self.next),
                rows: self.rows.clone(),
            });
        }
    }

    /// The cursor of the page to read now, if one is needed; otherwise `soonest` learns when.
    pub fn next_page(&mut self, now: Timestamp, soonest: &mut Soonest) -> Option<Option<u64>> {
        if self.reading.is_none() && !self.stale || !self.pause.is_over(now, soonest) {
            return None;
        }
        if let Some(reading) = &self.reading {
            return Some(reading.pages.cursor);
        }
        if let Some(apart) = &mut self.apart
            && !apart.is_over(now)
        {
            soonest.add(apart.end());
            return None;
        }
        self.apart = Some(Timer::new(now, APART));
        self.stale = false;
        self.reading = Some(Reading {
            pages: Pages::from(None),
            rows: Vec::new(),
        });
        Some(None)
    }

    pub fn page(&mut self, rows: impl Iterator<Item = Row>, next: Option<u64>) {
        let Some(mut reading) = self.reading.take() else {
            return;
        };
        self.pause = Pause::default();
        let before = reading.rows.len();
        reading.rows.extend(rows.take(PAGE));
        reading.rows.truncate(MOST);
        let goes_on = reading.pages.turn(reading.rows.len() == before, next);
        if goes_on && reading.rows.len() < self.wanted {
            self.reading = Some(reading);
            return;
        }
        self.rows = reading.rows;
        let rows = &self.rows;
        self.open
            .retain(|&id| rows.iter().any(|row| row.id() == id));
        self.next = next.filter(|_| goes_on);
        self.loaded = true;
        self.more = false;
    }

    pub fn failed(&mut self, now: Timestamp, busy: bool) {
        if busy {
            self.pause.busy(now);
        } else {
            self.pause.failed(now);
        }
        // From the top: what follows a cursor may be what cannot be read.
        self.leave();
    }

    /// Opens or closes a card. One too many closes the one opened first.
    pub fn open(&mut self, id: u64, open: bool) {
        self.open.retain(|&other| other != id);
        if open && self.rows.iter().any(|row| row.id() == id) {
            if self.open.len() >= MAX_OPEN {
                self.open.pop_front();
            }
            self.open.push_back(id);
        }
    }

    pub fn is_open(&self, id: u64) -> bool {
        self.open.contains(&id)
    }

    /// What the button with this number on this card does, if it is there; `Err` when it is
    /// there and off.
    pub fn choice(&self, id: u64, button: u32, rights: Rights) -> Option<Result<Choice, Off>> {
        let row = self.rows.iter().find(|row| row.id() == id)?;
        let offers = row.offers(rights, self.open.contains(&id));
        let offer = offers.into_iter().find(|one| one.button.id == button)?;
        Some(if offer.button.off.is_none() {
            Ok(offer.choice)
        } else {
            Err(Off)
        })
    }

    /// `none`: what to say when there is nothing.
    pub fn view(&self, rights: Rights, context: &Context, none: &str) -> ListView {
        let t = &texts(rights.language).lists;
        let has_more = self.next.is_some();
        let note = if self.pause.is_failing() {
            Some(&*t.failed)
        } else if !self.loaded {
            Some(if rights.up { &*t.loading } else { &*t.away })
        } else if self.rows.is_empty() {
            Some(none)
        } else {
            has_no_room(has_more, self.rows.len()).then_some(&*t.rest)
        };
        let card = |row: &Row| row.card(rights, context, self.open.contains(&row.id()));
        ListView {
            note: note.map(str::to_owned),
            cards: self.rows.iter().map(card).collect(),
            more: more(rights, has_more, self.more, self.rows.len()),
        }
    }
}

/// Whether there is more than can be kept, with `count` rows.
pub(crate) fn has_no_room(has_more: bool, count: usize) -> bool {
    has_more && count >= MOST
}

/// The button after the last of `count` rows, while the user can ask for more.
pub(crate) fn more(
    rights: Rights,
    has_more: bool,
    waiting: bool,
    count: usize,
) -> Option<MoreView> {
    let t = &texts(rights.language).lists;
    let label = if waiting { &t.loading_more } else { &t.more };
    (has_more && rights.up && count < MOST).then(|| MoreView {
        label: label.clone(),
        waiting,
    })
}
