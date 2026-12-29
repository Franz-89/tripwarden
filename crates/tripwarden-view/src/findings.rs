//! The findings that the window keeps: which ones, in which group and in which order.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, VecDeque};

use tripwarden_core::{Level, RuleId, Timestamp};
use tripwarden_protocol::{FindingSummary, State};

use crate::clock::Pause;
use crate::detail::Card;
use crate::link::Pages;

/// Findings kept without the user asking for more, and the most they can ask for.
const KEPT: usize = 500;
pub(crate) const MOST: usize = 2_000;
/// Items in a page.
pub(crate) const PAGE: usize = 100;
/// Pages read one after the other in search of the open findings.
const MAX_PAGES: u32 = 100;
/// Cards open at once.
pub(crate) const MAX_OPEN: usize = 20;

/// One finding of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Row {
    pub id: u64,
    pub revision: u64,
    pub state: State,
    pub level: Level,
    pub at: Timestamp,
    /// Each once.
    pub rules: Vec<RuleId>,
    /// Heard of on this connection: the others may have changed or be gone.
    seen: bool,
    group: Group,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Group {
    /// The open ones to look at.
    Main,
    Information,
    Closed,
}

/// Whether the user has still to decide. The service sets a finding aside for lack of room, which
/// whoever fills it with others can bring about: nobody has decided anything, and it takes the
/// same decisions as an open one.
pub(crate) fn is_undecided(state: State) -> bool {
    match state {
        State::Open | State::SetAside => true,
        State::Resolved | State::Ignored | State::Superseded | State::Dismissed => false,
    }
}

impl Group {
    fn of(state: State, level: Level) -> Self {
        match (state, level) {
            _ if !is_undecided(state) => Self::Closed,
            (_, Level::Info) => Self::Information,
            _ => Self::Main,
        }
    }
}

type Worth = (u8, bool, u64, u64);

impl Row {
    fn new(summary: &FindingSummary) -> Self {
        // Whoever answers may repeat them.
        let rules: BTreeSet<RuleId> = summary.rules.iter().copied().collect();
        Self {
            id: summary.id,
            revision: summary.revision,
            state: summary.state,
            level: summary.level,
            at: summary.last_at,
            rules: rules.into_iter().collect(),
            seen: true,
            group: Group::of(summary.state, summary.level),
        }
    }

    /// A high risk about which nobody has decided.
    pub fn is_high(&self) -> bool {
        self.waits() && self.level == Level::High
    }

    fn is_undecided(&self) -> bool {
        is_undecided(self.state)
    }

    /// Undecided, and more than information.
    fn waits(&self) -> bool {
        Group::of(self.state, self.level) == Group::Main
    }

    /// Among the open ones to look at that the service counts.
    fn is_counted(&self) -> bool {
        self.waits() && self.state == State::Open
    }

    /// In the order in which rows are given up: closed, information, to check, high, of each level
    /// those set aside first; then those not heard of lately and the one that has not changed for
    /// longest.
    fn worth(&self) -> Worth {
        let class = match (self.state, self.level) {
            _ if !is_undecided(self.state) => 0,
            (State::SetAside, Level::Info) => 1,
            (_, Level::Info) => 2,
            (State::SetAside, Level::Review) => 3,
            (_, Level::Review) => 4,
            (State::SetAside, Level::High) => 5,
            (_, Level::High) => 6,
        };
        (class, self.seen, self.revision, self.id)
    }
}

/// How many open findings there are, as the service counts them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Open {
    pub high: usize,
    pub review: usize,
}

#[derive(Debug, Default)]
pub(crate) struct Findings {
    rows: HashMap<u64, Row>,
    main: Vec<u64>,
    information: Vec<u64>,
    closed: Vec<u64>,
    /// Every row by [`Row::worth`].
    by_worth: BTreeSet<Worth>,
    to_look_at: usize,
    /// The open cards, the one opened first at the front.
    pub cards: VecDeque<Card>,
    /// Every finding of the service with this revision or a later one is kept. `None` when all
    /// are; not known before the list is read.
    gap: Option<u64>,
    /// The reading under way.
    pages: Option<Pages>,
    /// The list was not read on this connection.
    unread: bool,
    pub pause: Pause,
    /// Rows to read to, if there are as many.
    wanted: usize,
    /// The list was read once: from then on nothing moves by itself.
    settled: bool,
    /// The page was shown afresh before the list was read on this connection: it is put in order
    /// again when it is.
    sorts_later: bool,
    pub shows_information: bool,
    pub shows_closed: bool,
    /// What the user asked for more of, and how many there were.
    aim: Option<(Group, usize)>,
}

impl Findings {
    pub fn new() -> Self {
        Self {
            unread: true,
            wanted: PAGE,
            ..Self::default()
        }
    }

    pub fn row(&self, id: u64) -> Option<&Row> {
        self.rows.get(&id)
    }

    pub fn group(&self, group: Group) -> &[u64] {
        match group {
            Group::Main => &self.main,
            Group::Information => &self.information,
            Group::Closed => &self.closed,
        }
    }

    fn group_mut(&mut self, group: Group) -> &mut Vec<u64> {
        match group {
            Group::Main => &mut self.main,
            Group::Information => &mut self.information,
            Group::Closed => &mut self.closed,
        }
    }

    pub fn shows(&self, group: Group) -> bool {
        match group {
            Group::Main => true,
            Group::Information => self.shows_information,
            Group::Closed => self.shows_closed,
        }
    }

    pub fn card(&self, id: u64) -> Option<&Card> {
        self.cards.iter().find(|card| card.id == id)
    }

    /// Some of those to look at were set aside: there may be more of them further down, and the
    /// service does not count them.
    pub fn has_set_aside(&self) -> bool {
        [3, 5].into_iter().any(|class| {
            let mut rows = self
                .by_worth
                .range((class, false, 0, 0)..(class + 1, false, 0, 0));
            rows.next().is_some()
        })
    }

    /// Before the first reading is over.
    pub fn is_loading(&self) -> bool {
        !self.settled
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// The list was read to the end of what is wanted, on this connection.
    pub fn is_read(&self) -> bool {
        !self.unread
    }

    /// How many of those kept are open, not set aside, and to be looked at. Counted as they come and go: it is
    /// asked for with every news.
    pub fn to_look_at(&self) -> usize {
        self.to_look_at
    }

    /// The user asked for more and it is being read.
    pub fn is_loading_more(&self) -> bool {
        self.settled && !self.unread && self.pages.is_some()
    }

    /// The service has findings that are not kept, or may have.
    pub fn has_more(&self) -> bool {
        self.gap.is_some()
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    // Rows.

    fn insert(&mut self, row: Row) {
        self.by_worth.insert(row.worth());
        self.to_look_at += usize::from(row.is_counted());
        if let Some(old) = self.rows.insert(row.id, row) {
            self.forget(&old);
        }
    }

    /// Takes a row that is not kept any more out of what is counted.
    fn forget(&mut self, old: &Row) {
        // The row that took its place may be worth as much.
        if self
            .rows
            .get(&old.id)
            .is_none_or(|row| row.worth() != old.worth())
        {
            self.by_worth.remove(&old.worth());
        }
        self.to_look_at -= usize::from(old.is_counted());
    }

    fn remove(&mut self, id: u64) {
        if let Some(row) = self.rows.remove(&id) {
            self.forget(&row);
            self.group_mut(row.group).retain(|&other| other != id);
        }
    }

    /// Puts a row where new ones of its kind go.
    fn place(&mut self, id: u64, from: Option<Group>) {
        let Some(row) = self.rows.get_mut(&id) else {
            return;
        };
        row.group = Group::of(row.state, row.level);
        let (group, on_top) = (row.group, row.is_high());
        if let Some(from) = from {
            self.group_mut(from).retain(|&other| other != id);
        }
        let ids = self.group_mut(group);
        if on_top {
            ids.insert(0, id);
        } else {
            ids.push(id);
        }
    }

    /// Takes in what is told of a finding, in the news or in a page. `true` when a row changed
    /// place or is new.
    pub fn take(&mut self, summary: &FindingSummary) -> bool {
        let id = summary.id;
        let mut row = Row::new(summary);
        let Some(old) = self.rows.get(&id) else {
            self.insert(row);
            self.place(id, None);
            // Its card was opened before it was heard of: now it has a place, and must be seen.
            if self.card(id).is_some() {
                self.show_open_card(id);
            }
            return true;
        };
        // What was sent before is older than what is known. After the connection was lost the
        // service may have begun to count again.
        if old.seen && row.revision < old.revision {
            return false;
        }
        let group = old.group;
        let rises = row.is_high() && !old.is_high();
        let to = row.group;
        let moves = if !self.shows(group) {
            to != group
        } else if self.card(id).is_some() {
            false
        } else {
            // Of less importance than before, or closed: it stays where it is.
            rises || to != group && row.is_undecided() && group != Group::Main
        };
        row.group = group;
        self.insert(row);
        if moves {
            self.place(id, Some(group));
        }
        moves
    }

    /// Gives up what is beyond the limit, but not an open card. `true` when something went.
    pub fn trim(&mut self) -> bool {
        let limit = self.wanted.max(KEPT);
        let mut gone = false;
        while self.rows.len() > limit {
            let mut worst = self.by_worth.iter();
            let worst = worst.find(|&&(.., id)| self.card(id).is_none());
            let Some(&(_, seen, revision, id)) = worst else {
                break;
            };
            self.remove(id);
            if seen {
                let above = revision.saturating_add(1);
                self.gap = Some(self.gap.map_or(above, |gap| gap.max(above)));
            }
            gone = true;
        }
        gone
    }

    // Order.

    /// The user comes back to the page.
    pub fn show(&mut self) {
        self.sort();
        self.sorts_later = self.unread;
    }

    /// Every row in the group where it belongs, the high risks first and then the newest.
    fn sort(&mut self) {
        for group in [Group::Main, Group::Information, Group::Closed] {
            self.group_mut(group).clear();
        }
        let mut rows: Vec<&mut Row> = self.rows.values_mut().collect();
        rows.sort_by_key(|row| (!row.is_high(), Reverse((row.at, row.revision, row.id))));
        let mut placed = Vec::with_capacity(rows.len());
        for row in rows {
            row.group = Group::of(row.state, row.level);
            placed.push((row.group, row.id));
        }
        for (group, id) in placed {
            self.group_mut(group).push(id);
        }
    }

    /// Puts a row in the group where it belongs, when it is in another.
    fn bring_home(&mut self, id: u64) {
        if let Some(row) = self.rows.get(&id)
            && row.group != Group::of(row.state, row.level)
        {
            self.place(id, Some(row.group));
        }
    }

    pub fn show_group(&mut self, group: Group, shown: bool) {
        let is_shown = match group {
            Group::Main => return,
            Group::Information => &mut self.shows_information,
            Group::Closed => &mut self.shows_closed,
        };
        if *is_shown == shown {
            return;
        }
        *is_shown = shown;
        if shown {
            // What came while nobody looked at the group is in the order it came.
            let mut ids = std::mem::take(self.group_mut(group));
            ids.sort_by_key(|id| Reverse(self.rows.get(id).map(|row| (row.at, row.revision, *id))));
            *self.group_mut(group) = ids;
        } else {
            for id in self.group(group).to_vec() {
                self.bring_home(id);
            }
        }
    }

    // Cards.

    pub fn try_again(&mut self, id: u64) {
        if let Some(card) = self.cards.iter_mut().find(|card| card.id == id) {
            card.try_again();
        }
    }

    /// Opens a card and the group it is in, also when only the group was closed.
    pub fn find(&mut self, id: u64) {
        self.open(id);
        self.show_open_card(id);
    }

    /// Opens a card, also of a finding that is not in the list.
    pub fn open(&mut self, id: u64) {
        if self.card(id).is_some() {
            return;
        }
        if self.cards.len() >= MAX_OPEN
            && let Some(first) = self.cards.front().map(|card| card.id)
        {
            self.close(first);
        }
        self.cards.push_back(Card::new(id));
        self.show_open_card(id);
    }

    /// Opens the group that an open card is in.
    fn show_open_card(&mut self, id: u64) {
        if let Some(group) = self.rows.get(&id).map(|row| row.group) {
            self.show_group(group, true);
        }
    }

    pub fn close(&mut self, id: u64) {
        self.cards.retain(|card| card.id != id);
        // The list was read again without it: only its card kept it here.
        if !self.unread && self.rows.get(&id).is_some_and(|row| !row.seen) {
            self.remove(id);
            return;
        }
        // While it was open it stayed where it was, also if it became important.
        let row = self.rows.get(&id);
        if row.is_some_and(|row| Group::of(row.state, row.level) == Group::Main) {
            self.bring_home(id);
        }
    }

    // Reading.

    /// A new connection: what is kept stays, and is read again.
    pub fn connected(&mut self) {
        for row in self.rows.values_mut() {
            row.seen = false;
        }
        self.by_worth = self.rows.values().map(Row::worth).collect();
        for card in &mut self.cards {
            card.read_again();
        }
        self.unread = true;
        self.pages = None;
        self.aim = None;
        self.gap = Some(u64::MAX);
        self.pause = Pause::default();
        self.wanted = self.wanted.max(self.rows.len()).min(MOST);
    }

    pub fn lost(&mut self) {
        self.unread = true;
        self.pages = None;
    }

    /// More of a group. The service has one list: it is read until there is one more of these.
    pub fn load_more(&mut self, group: Group) {
        if self.unread || self.pages.is_some() || self.gap.is_none() || self.rows.len() >= MOST {
            return;
        }
        self.wanted = (self.rows.len() + PAGE).min(MOST);
        self.pages = Some(Pages::from(self.gap));
        self.aim = Some((group, self.group(group).len()));
    }

    /// The cursor of the next page to read, if one is needed.
    pub fn next_page(&mut self, open: Option<Open>) -> Option<Option<u64>> {
        if self.unread && self.pages.is_none() {
            self.pages = Some(Pages::from(None));
        }
        // How far to go is known only from what the service counts.
        let first = self.pages?.read() == 0;
        (first || open.is_some()).then_some(self.pages?.cursor)
    }

    /// Takes in a page. `true` when the first reading of all ended with it.
    pub fn page(&mut self, items: &[FindingSummary], next: Option<u64>) {
        let Some(pages) = &mut self.pages else {
            return;
        };
        let cursor = pages.cursor.unwrap_or(u64::MAX);
        let goes_on = pages.turn(items.is_empty(), next);
        if self.gap.is_some_and(|gap| gap <= cursor) {
            self.gap = next.filter(|_| goes_on);
        }
        for summary in items.iter().take(PAGE) {
            self.take(summary);
        }
        self.trim();
        if !goes_on {
            self.end_reading();
        } else if !self.settled {
            self.sort();
        }
    }

    /// Ends the reading when what was looked for is there.
    pub fn stop_reading_if_enough(&mut self, open: Option<Open>) {
        let (Some(pages), Some(open)) = (self.pages, open) else {
            return;
        };
        if pages.read() == 0 {
            return;
        }
        let seen = || self.rows.values().filter(|row| row.seen);
        // The service counts only the open ones: those set aside do not make up for them.
        let count = |level| {
            seen()
                .filter(|row| row.is_counted() && row.level == level)
                .count()
        };
        let high = count(Level::High);
        let review = count(Level::Review);
        // One that is not there yet has not changed for longer: it would be given up at once.
        let full = high + review >= self.wanted.max(KEPT);
        let found = high >= open.high && (review >= open.review || full);
        let aimed = self
            .aim
            .is_none_or(|(group, before)| self.group(group).len() > before);
        let enough = found && aimed && seen().count() >= self.wanted;
        if enough || pages.read() >= MAX_PAGES {
            self.end_reading();
        }
    }

    fn end_reading(&mut self) {
        self.pages = None;
        self.aim = None;
        if !std::mem::take(&mut self.unread) {
            return;
        }
        // Whatever changed is before what was read: the others were not heard of because they
        // are gone, or are further down.
        let unseen: Vec<u64> = self
            .rows
            .values()
            .filter(|row| !row.seen && self.card(row.id).is_none())
            .map(|row| row.id)
            .collect();
        for id in unseen {
            self.remove(id);
        }
        if !self.settled {
            self.settled = true;
            self.sort();
            let top = self.main.first().and_then(|id| self.rows.get(id));
            if let Some(top) = top.filter(|row| row.is_high())
                && self.cards.is_empty()
            {
                self.open(top.id);
            }
            return;
        }
        if std::mem::take(&mut self.sorts_later) {
            self.sort();
            return;
        }
        let over = self.rows.values().filter(|row| {
            let closed = Group::of(row.state, row.level) == Group::Closed;
            closed && self.card(row.id).is_none()
        });
        for id in over.map(|row| row.id).collect::<Vec<u64>>() {
            self.bring_home(id);
        }
    }
}
