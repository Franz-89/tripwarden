//! What the icon tells of by itself: the high risks, and a service that stays away.

use std::collections::{BTreeSet, HashMap, HashSet};

use tripwarden_core::{Level, RuleId, Timestamp};
use tripwarden_explain::{Context, explain};
use tripwarden_protocol::{FindingSummary, FindingView, State};

use crate::cards::level_word;
use crate::clock::{Pause, Soonest, Timer};
use crate::detail::summary;
use crate::findings::{Open, PAGE, is_undecided};
use crate::input::{Alert, Lost};
use crate::link::Pages;
use crate::rows::from_rules;
use crate::status::lost_words;
use crate::window_texts::texts;
use crate::words::fill;

const MINUTE: i64 = 60_000;
/// High risks remembered, told or not. The service keeps 2,000 findings: beyond this many the
/// user is not told of one more that is open, because forgetting another would tell of it twice.
/// Those set aside give their place first.
const MAX_KNOWN: usize = 3_000;
/// Pages read in search of the high risks.
const MAX_PAGES: u32 = 100;
/// What a notification of Windows has room for, in the units that Windows counts.
const TITLE_UNITS: usize = 63;
const TEXT_UNITS: usize = 255;

#[derive(Debug)]
struct Waiting {
    at: Timestamp,
    rules: Vec<RuleId>,
    /// Set aside by the service: nobody has decided about it, and it is told all the same.
    aside: bool,
    /// Heard of on this connection.
    seen: bool,
}

/// How a finding that the user was told of stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    Open,
    SetAside,
    /// Not among the open ones any more after a reconnection: decided about, or set aside.
    Unknown,
}

/// The findings that the user was told of. One that is decided about is forgotten: if it opens
/// again it is told again.
#[derive(Debug, Default)]
struct Told {
    all: HashMap<u64, Standing>,
    /// Those that are not open: the first to be forgotten, from the oldest.
    others: BTreeSet<u64>,
}

impl Told {
    fn insert(&mut self, id: u64, standing: Standing) {
        self.all.insert(id, standing);
        if standing == Standing::Open {
            self.others.remove(&id);
        } else {
            self.others.insert(id);
        }
    }

    fn remove(&mut self, id: u64) {
        self.all.remove(&id);
        self.others.remove(&id);
    }

    /// Makes room by forgetting one that is not open. `false` when there is none.
    fn forget_one(&mut self) -> bool {
        let Some(oldest) = self.others.pop_first() else {
            return false;
        };
        self.all.remove(&oldest);
        true
    }
}

/// The words for the one that waits alone.
#[derive(Debug)]
enum Words {
    /// They are asked for, or are to be.
    Wanted(u64),
    Read(u64, String),
    /// They could not be read: the rules are enough.
    None(u64),
}

#[derive(Debug)]
pub(crate) struct Alerts {
    told: Told,
    waiting: HashMap<u64, Waiting>,
    words: Option<Words>,
    /// The open high risks heard of on this connection.
    open: HashSet<u64>,
    /// The reading under way, in search of those that the service counts.
    pages: Option<Pages>,
    pub pause: Pause,
    /// Since the last alert.
    gate: Option<Timer>,
    /// Since the service is away.
    away: Option<Timer>,
    told_away: bool,
}

impl Alerts {
    pub fn new() -> Self {
        Self {
            told: Told::default(),
            waiting: HashMap::new(),
            words: None,
            open: HashSet::new(),
            pages: None,
            pause: Pause::default(),
            gate: None,
            away: None,
            told_away: false,
        }
    }

    /// The service is looked for the first time.
    pub fn begins(&mut self, now: Timestamp) {
        self.away.get_or_insert(Timer::new(now, MINUTE));
    }

    pub fn connected(&mut self) {
        self.open.clear();
        for waiting in self.waiting.values_mut() {
            waiting.seen = false;
        }
        self.pages = Some(Pages::from(None));
        self.pause = Pause::default();
        self.words = None;
    }

    /// `steady`: the connection had held, so the service is away since now. One that comes and
    /// goes was not back.
    pub fn lost(&mut self, now: Timestamp, steady: bool) {
        if steady {
            self.away = None;
            self.told_away = false;
        }
        self.away.get_or_insert(Timer::new(now, MINUTE));
        self.pages = None;
        if let Some(Words::Wanted(id)) = self.words {
            self.words = Some(Words::None(id));
        }
    }

    pub fn take(&mut self, summary: &FindingSummary) {
        let id = summary.id;
        if !is_undecided(summary.state) {
            self.told.remove(id);
            self.waiting.remove(&id);
            self.open.remove(&id);
            return;
        }
        if summary.level < Level::High {
            self.waiting.remove(&id);
            return;
        }
        let aside = summary.state == State::SetAside;
        if aside {
            self.open.remove(&id);
        } else if self.open.len() < MAX_KNOWN {
            self.open.insert(id);
        }
        match self.told.all.get(&id) {
            // Open again after nobody knows what.
            Some(Standing::Unknown) if !aside => self.told.remove(id),
            Some(_) => {
                let standing = if aside {
                    Standing::SetAside
                } else {
                    Standing::Open
                };
                self.told.insert(id, standing);
                return;
            }
            None => {}
        }
        if !self.waiting.contains_key(&id) && !self.has_room(aside) {
            return;
        }
        let mut rules = summary.rules.clone();
        rules.sort_unstable();
        rules.dedup();
        let waiting = Waiting {
            at: summary.last_at,
            rules,
            aside,
            seen: true,
        };
        self.waiting.insert(id, waiting);
    }

    /// Whether one more can wait to be told, after another has given its place if it must.
    fn has_room(&mut self, aside: bool) -> bool {
        if self.told.all.len() + self.waiting.len() < MAX_KNOWN || self.told.forget_one() {
            return true;
        }
        if aside {
            return false;
        }
        // All the others wait, or are open: one that is open takes the place of one that is not.
        // They are so many that the alert says no name but the newest.
        let mut waiting = self.waiting.iter();
        let other = waiting
            .find(|(_, waiting)| waiting.aside)
            .map(|(&id, _)| id);
        other.is_some_and(|id| self.waiting.remove(&id).is_some())
    }

    // Reading.

    pub fn next_page(&self, open: Option<Open>) -> Option<Option<u64>> {
        let pages = self.pages?;
        open.is_some().then_some(pages.cursor)
    }

    pub fn page(&mut self, items: &[FindingSummary], next: Option<u64>) {
        for summary in items.iter().take(PAGE) {
            self.take(summary);
        }
        if let Some(pages) = &mut self.pages
            && !pages.turn(items.is_empty(), next)
        {
            self.end_reading(true);
        }
    }

    pub fn stop_reading_if_enough(&mut self, open: Option<Open>) {
        let (Some(pages), Some(open)) = (self.pages, open) else {
            return;
        };
        // One that waits and was not heard of may have been set aside further down.
        let heard = self.waiting.values().all(|waiting| waiting.seen);
        let found = heard && self.open.len() >= open.high;
        if found || pages.read() >= MAX_PAGES {
            self.end_reading(found);
        }
    }

    /// `whole`: every open high risk was found, and what waits was heard of if it is there.
    fn end_reading(&mut self, whole: bool) {
        self.pages = None;
        if whole && self.open.len() < MAX_KNOWN {
            self.waiting.retain(|_, waiting| waiting.seen);
            // Something happened to the others while nobody listened.
            let all = self.told.all.iter();
            let gone = all
                .filter(|(id, standing)| **standing == Standing::Open && !self.open.contains(id));
            for id in gone.map(|(&id, _)| id).collect::<Vec<u64>>() {
                self.told.insert(id, Standing::Unknown);
            }
        }
    }

    // Words.

    /// The finding whose details are wanted, for the alert that is due.
    pub fn wanted(&self) -> Option<u64> {
        match self.words {
            Some(Words::Wanted(id)) if self.waiting.contains_key(&id) => Some(id),
            _ => None,
        }
    }

    pub fn answered(&mut self, id: u64, view: Option<&FindingView>, context: &Context) {
        if self.wanted() != Some(id) {
            return;
        }
        let Some(view) = view else {
            self.words = Some(Words::None(id));
            return;
        };
        // It may have been closed, and the news of it be on the way.
        self.take(&summary(id, view));
        self.words = Some(Words::Read(id, explain(&view.finding, context).summary));
    }

    /// The alert to give now, if there is one. `up`: there is a connection.
    pub fn due(
        &mut self,
        now: Timestamp,
        up: bool,
        lost: Option<Lost>,
        failing: bool,
        context: &Context,
        soonest: &mut Soonest,
    ) -> Option<Alert> {
        let is_away = match &mut self.away {
            Some(away) if !up && !self.told_away => {
                let over = away.is_over(now);
                if !over {
                    soonest.add(away.end());
                }
                over
            }
            _ => false,
        };
        // The high risks found by one reading are told together. When it does not go on, what
        // is known is told.
        let reading = up && self.pages.is_some() && !failing && !self.pause.is_failing();
        let has_news = !self.waiting.is_empty() && !reading;
        if !has_news && !is_away {
            return None;
        }
        if let Some(gate) = &mut self.gate
            && !gate.is_over(now)
        {
            soonest.add(gate.end());
            return None;
        }
        let alert = if has_news {
            self.news(up, context)
        } else {
            None
        };
        let alert = match alert {
            None if is_away => {
                self.told_away = true;
                let (title, text) =
                    lost_words(lost.unwrap_or(Lost::Stopped), texts(context.language));
                (title.to_owned(), text.to_owned(), None)
            }
            alert => alert?,
        };
        self.gate = Some(Timer::new(now, MINUTE));
        Some(Alert {
            title: fit(&alert.0, TITLE_UNITS),
            text: fit(&alert.1, TEXT_UNITS),
            finding: alert.2,
        })
    }

    /// Tells of what waits; `None` while the words for it are being read.
    fn news(&mut self, up: bool, context: &Context) -> Option<(String, String, Option<u64>)> {
        let t = texts(context.language);
        let newest = self.waiting.iter().max_by_key(|&(&id, one)| (one.at, id));
        let (&id, newest) = newest?;
        let (title, summary) = from_rules(&newest.rules, t);
        let count = self.waiting.len();
        let told = if count > 1 {
            let text = fill(&t.alerts.newest, &[("title", &title)]);
            let count = u64::try_from(count).unwrap_or(u64::MAX);
            (t.alerts.many.of(count), text)
        } else {
            let text = match self.words.take() {
                Some(Words::Read(read, text)) if read == id && !text.is_empty() => text,
                Some(Words::Read(read, _) | Words::None(read)) if read == id => summary,
                _ if !up => summary,
                _ => {
                    self.words = Some(Words::Wanted(id));
                    return None;
                }
            };
            (level_word(Level::High, t).to_owned(), text)
        };
        self.words = None;
        for (id, waiting) in self.waiting.drain() {
            let standing = if waiting.aside {
                Standing::SetAside
            } else {
                Standing::Open
            };
            self.told.insert(id, standing);
        }
        Some((told.0, told.1, Some(id)))
    }
}

/// The start of a text, when all of it has no room.
pub(crate) fn fit(text: &str, units: usize) -> String {
    if text.encode_utf16().count() <= units {
        return text.to_owned();
    }
    let mut left = units.saturating_sub(1);
    let start = text.chars().take_while(|c| {
        let room = left >= c.len_utf16();
        left = left.saturating_sub(c.len_utf16());
        room
    });
    let mut out: String = start.collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_text_is_cut_in_the_units_of_windows() {
        assert_eq!(fit("abc", 3), "abc");
        assert_eq!(fit("abcd", 3), "ab…");
        // Two units each: half of one is never left.
        assert_eq!(fit("😀😀😀", 4), "😀…");
        assert_eq!(fit("😀😀", 4), "😀😀");
    }
}
