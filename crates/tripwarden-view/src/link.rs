//! The connection to the service: when to look for it, and what was asked and is not answered yet.

use std::collections::VecDeque;

use tripwarden_core::Timestamp;

use crate::clock::{Soonest, Timer, wait_after};
use crate::input::Lost;
use crate::views::List;

/// A connection that held for this long is a good one: after it the waits start again from the
/// first. A service that accepts and drops would otherwise be asked every second.
const STEADY: i64 = 30_000;
/// What sends to the wait of 30 seconds at once: trying again soon would change nothing.
const LONG_WAIT: usize = usize::MAX;
/// Requests in any second. The service lets 20 through for each connection, and other programs of
/// the same user may be asking too.
const MAX_REQUESTS: usize = 10;
const SECOND: i64 = 1_000;

/// What a request is for. At most one of each kind waits for its answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ask {
    Subscribe,
    Status,
    LastCheck,
    StartCheck,
    StopCheck,
    /// A page of the findings.
    Findings,
    Detail {
        id: u64,
        /// The revision that was known when asking.
        known: u64,
    },
    List(List),
}

#[derive(Debug)]
enum Phase {
    /// Nothing was done yet.
    New,
    Connecting,
    Waiting(Timer),
    Up {
        steady: Timer,
        answered: bool,
    },
}

#[derive(Debug)]
pub(crate) struct Link {
    phase: Phase,
    /// Why there was no connection the last time, until there is one.
    lost: Option<Lost>,
    failures: usize,
    last_ticket: u64,
    asked: Vec<(u64, Ask)>,
    /// When the last requests were sent.
    sent: VecDeque<Timestamp>,
}

impl Link {
    pub fn new() -> Self {
        Self {
            phase: Phase::New,
            lost: None,
            failures: 0,
            last_ticket: 0,
            asked: Vec::new(),
            sent: VecDeque::new(),
        }
    }

    pub fn is_up(&self) -> bool {
        matches!(self.phase, Phase::Up { .. })
    }

    pub fn why_lost(&self) -> Option<Lost> {
        self.lost
    }

    /// Whether to look for the service now.
    pub fn connects(&mut self, now: Timestamp, soonest: &mut Soonest) -> bool {
        let connects = match &mut self.phase {
            Phase::New => true,
            Phase::Waiting(timer) => {
                let over = timer.is_over(now);
                if !over {
                    soonest.add(timer.end());
                }
                over
            }
            Phase::Connecting | Phase::Up { .. } => false,
        };
        if connects {
            self.phase = Phase::Connecting;
        }
        connects
    }

    pub fn connected(&mut self, now: Timestamp) {
        self.asked.clear();
        self.lost = None;
        self.phase = Phase::Up {
            steady: Timer::new(now, STEADY),
            answered: false,
        };
    }

    /// Whether the connection has held long enough to be counted on.
    pub fn is_steady(&mut self, now: Timestamp) -> bool {
        match &mut self.phase {
            Phase::Up {
                steady,
                answered: true,
            } => steady.is_over(now),
            _ => false,
        }
    }

    /// There is no connection. `false` when that was known, and a wait is under way.
    pub fn lost(&mut self, now: Timestamp, why: Lost) -> bool {
        if matches!(self.phase, Phase::Waiting(_)) {
            return false;
        }
        if self.is_steady(now) {
            self.failures = 0;
        }
        self.asked.clear();
        let wait = match why {
            Lost::OtherVersion | Lost::NameTaken => wait_after(LONG_WAIT),
            Lost::Stopped | Lost::Dropped => wait_after(self.failures),
        };
        self.failures = self.failures.saturating_add(1);
        self.lost = Some(why);
        self.phase = Phase::Waiting(Timer::new(now, wait));
        true
    }

    /// Whether an answer of this kind is awaited.
    pub fn awaits(&self, ask: Ask) -> bool {
        let kind = std::mem::discriminant(&ask);
        self.asked.iter().any(|&(_, other)| match (ask, other) {
            (Ask::List(list), Ask::List(other)) => list == other,
            _ => kind == std::mem::discriminant(&other),
        })
    }

    /// Whether one more request may be sent now.
    pub fn may_ask(&mut self, now: Timestamp, soonest: &mut Soonest) -> bool {
        // After the clock goes back the second starts again.
        for sent in &mut self.sent {
            *sent = (*sent).min(now);
        }
        while let Some(first) = self.sent.front()
            && now.0.saturating_sub(first.0) >= SECOND
        {
            self.sent.pop_front();
        }
        let free = self.sent.len() < MAX_REQUESTS;
        if !free && let Some(first) = self.sent.front() {
            soonest.add(Timestamp(first.0.saturating_add(SECOND)));
        }
        free
    }

    /// Takes note of a request, and gives its number.
    pub fn ask(&mut self, now: Timestamp, ask: Ask) -> u64 {
        self.last_ticket = self.last_ticket.wrapping_add(1);
        self.asked.push((self.last_ticket, ask));
        self.sent.push_back(now);
        self.last_ticket
    }

    /// What an answer is about; `None` when nobody waits for it any more.
    pub fn answered(&mut self, ticket: u64, came: bool) -> Option<Ask> {
        let position = self.asked.iter().position(|&(other, _)| other == ticket)?;
        if let Phase::Up { answered, .. } = &mut self.phase {
            *answered |= came;
        }
        Some(self.asked.swap_remove(position).1)
    }
}

/// Where a list is being read, from its top down.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Pages {
    pub cursor: Option<u64>,
    read: u32,
}

impl Pages {
    pub fn from(cursor: Option<u64>) -> Self {
        Self { cursor, read: 0 }
    }

    /// Goes on after a page: `false` when there is no other one. A list that does not go down
    /// would never end.
    pub fn turn(&mut self, empty: bool, next: Option<u64>) -> bool {
        self.read = self.read.saturating_add(1);
        let goes_down = next.is_some_and(|next| self.cursor.is_none_or(|cursor| next < cursor));
        self.cursor = next;
        !empty && goes_down
    }

    pub fn read(&self) -> u32 {
        self.read
    }
}
