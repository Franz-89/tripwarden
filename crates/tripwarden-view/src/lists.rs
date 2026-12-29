//! A list that is read a page at a time and only while its page is shown.

use tripwarden_core::Timestamp;

use crate::clock::{Pause, Soonest, Timer};
use crate::findings::{MOST, PAGE};
use crate::input::{List, UserAct};
use crate::link::Pages;
use crate::rights::Rights;
use crate::views::{Button, ListView, MoreView};
use crate::window_texts::texts;

/// The least time between two readings from the top.
const APART: i64 = 2_000;

#[derive(Debug)]
struct Reading<Row> {
    pages: Pages,
    rows: Vec<Row>,
}

#[derive(Debug)]
pub(crate) struct Listing<Row> {
    list: List,
    pub rows: Vec<Row>,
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

impl<Row: Clone> Listing<Row> {
    pub fn new(list: List) -> Self {
        Self {
            list,
            rows: Vec::new(),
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

    pub fn view<Shown>(
        &self,
        rights: Rights,
        none: &str,
        show: impl Fn(&Row) -> Shown,
    ) -> ListView<Shown> {
        let t = &texts(rights.language).lists;
        let note = if self.pause.is_failing() {
            Some(&*t.failed)
        } else if !self.loaded {
            Some(&*t.loading)
        } else if self.rows.is_empty() {
            Some(none)
        } else {
            None
        };
        ListView {
            loading: !self.loaded,
            note: note.map(str::to_owned),
            rows: self.rows.iter().map(show).collect(),
            more: more(
                rights,
                self.next.is_some(),
                self.more,
                self.rows.len(),
                self.list,
            ),
        }
    }
}

/// The end of a list of `count` rows.
pub(crate) fn more(
    rights: Rights,
    has_more: bool,
    loading: bool,
    count: usize,
    list: List,
) -> MoreView {
    let t = texts(rights.language);
    let full = count >= MOST;
    let button = (has_more && !full).then(|| {
        let press = if loading {
            Err(t.lists.loading_more.clone())
        } else if !rights.up {
            Err(t.off.away.clone())
        } else {
            Ok(UserAct::LoadMore(list))
        };
        Button {
            text: if loading {
                t.lists.loading_more.clone()
            } else {
                t.lists.more.clone()
            },
            press,
        }
    });
    MoreView {
        button,
        note: (has_more && full).then(|| t.lists.rest.clone()),
    }
}
