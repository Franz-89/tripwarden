//! The one queue of the core thread. It is bounded: a source of events waits when it is full,
//! a request is refused. Events and everything else take turns, so that a flood of events does
//! not keep a request or a result waiting, and a stream of requests does not hold the events.

use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tripwarden_core::{Event, FileAnalysis};
use tripwarden_protocol::{Caller, News, Part, Request, Response};

/// Events that may wait for the core.
pub(crate) const EVENTS_WAITING: usize = 4096;
/// Requests and subscriptions that may wait; each pipe connection has at most one of each.
const REQUESTS_WAITING: usize = 64;

/// Someone who asked for news.
pub(crate) trait Subscriber: Send {
    /// `false` when it is gone and can be forgotten. Never waits.
    fn send(&self, news: News) -> bool;
}

/// What the collector says, in the order in which it happened.
#[derive(Debug)]
pub(crate) enum FromSource {
    Event(Box<Event>),
    /// Everything that existed at the start has been handed over.
    Listed,
    /// Each source, with why it does not work.
    Status(Vec<(&'static str, Option<String>)>),
    /// Events lost that no event tells.
    Lost(u64),
    /// Nothing more will come.
    Done,
}

/// A request with the place for its answer.
pub(crate) struct Asked {
    pub request: Request,
    pub caller: Caller,
    pub reply: SyncSender<Response>,
    /// Set by whoever comes first: the core that takes the request, or the caller that gives up.
    pub claimed: Arc<AtomicBool>,
}

pub(crate) enum Message {
    Source(FromSource),
    Request(Asked),
    Subscribe(Box<dyn Subscriber>),
    Analyzed(FileAnalysis),
    /// A part of the analysis stopped working, or works again.
    Part(Part, bool),
    /// The service must stop; told once.
    Stop,
}

#[derive(Default)]
struct State {
    events: VecDeque<FromSource>,
    others: VecDeque<Message>,
    /// The other lane goes first next time.
    others_turn: bool,
    stop: Option<Instant>,
    stop_told: bool,
    /// The core takes nothing more.
    closed: bool,
}

/// Shared by the core thread and everything that talks to it.
#[derive(Default)]
pub(crate) struct Queue {
    state: Mutex<State>,
    arrived: Condvar,
    room: Condvar,
}

impl Queue {
    fn lock(&self) -> MutexGuard<'_, State> {
        // Nothing is left half done under this lock.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits while the queue is full; `false` when the core takes nothing more.
    pub fn push_source(&self, item: FromSource) -> bool {
        let mut state = self.lock();
        while state.events.len() >= EVENTS_WAITING && !state.closed {
            state = self
                .room
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        if state.closed {
            return false;
        }
        state.events.push_back(item);
        self.arrived.notify_one();
        true
    }

    /// Waits at most `limit` for room; `false` when there was none.
    pub fn push(&self, message: Message, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        let mut state = self.lock();
        while state.others.len() >= REQUESTS_WAITING && !state.closed {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            state = self
                .room
                .wait_timeout(state, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        if state.closed {
            return false;
        }
        state.others.push_back(message);
        self.arrived.notify_one();
        true
    }

    /// For what the analysis thread says: it has little to say and none of it may be lost, so
    /// the limit of the requests does not count for it.
    pub fn push_result(&self, message: Message) {
        let mut state = self.lock();
        if !state.closed {
            state.others.push_back(message);
            self.arrived.notify_one();
        }
    }

    /// The next message, or `None` when there is none by `until`.
    pub fn pop(&self, until: Instant) -> Option<Message> {
        let mut state = self.lock();
        loop {
            if state.stop.is_some() && !state.stop_told {
                state.stop_told = true;
                return Some(Message::Stop);
            }
            let others_first = state.others_turn || state.events.is_empty();
            let message = if others_first && !state.others.is_empty() {
                state.others_turn = false;
                state.others.pop_front()
            } else {
                state.others_turn = true;
                state.events.pop_front().map(Message::Source)
            };
            if message.is_some() {
                self.room.notify_all();
                return message;
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            state = self
                .arrived
                .wait_timeout(state, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Asks the service to stop. From any thread, any number of times.
    pub fn stop(&self) {
        self.lock().stop.get_or_insert_with(Instant::now);
        self.arrived.notify_one();
    }

    /// Since when the service has been asked to stop.
    pub fn stopping_since(&self) -> Option<Instant> {
        self.lock().stop
    }

    /// The core takes nothing more: whoever waits is released, and whoever waits for an answer
    /// sees that none will come. Returns how many events were never looked at.
    pub fn close(&self) -> usize {
        let (events, others) = {
            let mut state = self.lock();
            state.closed = true;
            (
                std::mem::take(&mut state.events),
                std::mem::take(&mut state.others),
            )
        };
        self.room.notify_all();
        drop(others);
        events
            .iter()
            .filter(|item| matches!(item, FromSource::Event(_)))
            .count()
    }
}
