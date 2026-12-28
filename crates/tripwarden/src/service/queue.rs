//! The one queue of the core thread. It is bounded: a source of events waits when it is full,
//! a request is refused. What the administrators ask and what the service's own threads say take
//! turns with the rest, so that neither a flood of events nor a user keeps them waiting. The
//! rest is shared by time between the events and the requests of users, the larger part to the
//! events, however long a request takes.

use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tripwarden_core::{Event, FileAnalysis, FileFacts, UserScope};
use tripwarden_protocol::{Caller, News, Part, Request, Response, UserId};
use tripwarden_service::{JobResult, Place, Reading};
use tripwarden_win::CheckReport;

/// Events that may wait for the core.
pub(crate) const EVENTS_WAITING: usize = 4096;
/// Requests and subscriptions that may wait, of administrators and of users each; a pipe
/// connection has at most one of each.
const REQUESTS_WAITING: usize = 64;
/// Time of the core for events for one of time for the requests of users, while both wait.
const EVENTS_SHARE: i64 = 3;
/// How far ahead, in nanoseconds, the events can get while no user asks, and the users while
/// there are no events: what is older is forgotten.
const EVENTS_AHEAD: i64 = 10_000_000;
const USERS_AHEAD: i64 = 1_000_000_000;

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
    /// Everything of this place for this user has been handed over.
    PlaceListed(Place, UserScope),
    /// Each source, with why it does not work.
    Status(Vec<(&'static str, Option<String>)>),
    /// Events lost that no event tells.
    Lost(u64),
    /// How far the full check of this number has come, after all it had found.
    Check(u64, CheckReport),
    /// Nothing more will come.
    Done,
}

/// A request with the place for its answer.
pub(crate) struct Asked {
    pub request: Request,
    pub caller: Caller,
    /// Which user asks, when the system says.
    pub user: Option<UserId>,
    pub reply: SyncSender<Response>,
    /// Set by whoever comes first: the core that takes the request, or the caller that gives up.
    pub claimed: Arc<AtomicBool>,
}

pub(crate) enum Message {
    Source(FromSource),
    Request(Asked),
    /// Whoever made the request that was taken with this claim is gone.
    Left(Arc<AtomicBool>),
    Subscribe(Box<dyn Subscriber>),
    /// With the facts of the file when something was found in it.
    Analyzed(FileAnalysis, Reading, Option<Box<FileFacts>>),
    /// The thread of the actions is back from the job with this number; without a result when it
    /// broke down.
    Job {
        number: u64,
        result: Option<Box<JobResult>>,
    },
    /// A part of the analysis stopped working, or works again.
    Part(Part, bool),
    /// The analyzer program keeps failing by itself, or works again.
    AnalyzerProgram {
        broken: bool,
    },
    /// There are new compiled rules, or the first attempt to get them is over.
    RulesChanged,
    /// The service must stop; told once.
    Stop,
}

#[derive(Default)]
struct State {
    events: VecDeque<FromSource>,
    /// Everything that is not an event or what a user asks.
    others: VecDeque<Message>,
    users: VecDeque<Message>,
    /// `others` goes first next time.
    others_turn: bool,
    /// What was taken last, and when: the core works on it until it takes the next.
    working: Option<(Lane, Instant)>,
    /// Time of the events minus [`EVENTS_SHARE`] times the time of the users, in nanoseconds.
    balance: i64,
    stop: Option<Instant>,
    /// The core has started.
    ready: bool,
    /// A user asked for the stop.
    asked: bool,
    stop_told: bool,
    /// The core takes nothing more.
    closed: bool,
    /// The core wants the check of this number started (`true`) or stopped; the source thread
    /// has not looked.
    check: Option<(u64, bool)>,
}

#[derive(Clone, Copy)]
enum Lane {
    Others,
    Events,
    Users,
}

impl State {
    fn count_work(&mut self) {
        let Some((lane, since)) = self.working.take() else {
            return;
        };
        let spent = i64::try_from(since.elapsed().as_nanos()).unwrap_or(i64::MAX);
        let balance = match lane {
            Lane::Others => return,
            Lane::Events => self.balance.saturating_add(spent),
            Lane::Users => self
                .balance
                .saturating_sub(spent.saturating_mul(EVENTS_SHARE)),
        };
        self.balance = balance.clamp(-USERS_AHEAD, EVENTS_AHEAD);
    }

    fn take(&mut self) -> Option<(Lane, Message)> {
        let rest_is_empty = self.events.is_empty() && self.users.is_empty();
        if !self.others.is_empty() && (self.others_turn || rest_is_empty) {
            self.others_turn = false;
            return self
                .others
                .pop_front()
                .map(|message| (Lane::Others, message));
        }
        self.others_turn = true;
        let users_turn = self.events.is_empty() || self.balance > 0;
        if users_turn && let Some(message) = self.users.pop_front() {
            return Some((Lane::Users, message));
        }
        self.events
            .pop_front()
            .map(|event| (Lane::Events, Message::Source(event)))
    }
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
        let user = matches!(&message, Message::Request(asked) if asked.caller == Caller::User);
        let full = |state: &State| {
            let lane = if user { &state.users } else { &state.others };
            lane.len() >= REQUESTS_WAITING
        };
        let mut state = self.lock();
        while full(&state) && !state.closed {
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
        if user {
            state.users.push_back(message);
        } else {
            state.others.push_back(message);
        }
        self.arrived.notify_one();
        true
    }

    /// For what the service's own threads say: they have little to say and none of it may be
    /// lost, so the limit of the requests does not count for it, and they never wait.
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
        state.count_work();
        loop {
            if state.stop.is_some() && !state.stop_told {
                state.stop_told = true;
                return Some(Message::Stop);
            }
            if let Some((lane, message)) = state.take() {
                state.working = Some((lane, Instant::now()));
                self.room.notify_all();
                return Some(message);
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

    /// Asks the source thread to start the check `number`, or to stop it.
    pub fn want_check(&self, number: u64, on: bool) {
        self.lock().check = Some((number, on));
    }

    /// The latest such wish, once.
    pub fn take_check(&self) -> Option<(u64, bool)> {
        self.lock().check.take()
    }

    /// The core has started, with its threads.
    pub fn set_ready(&self) {
        self.lock().ready = true;
    }

    pub fn is_ready(&self) -> bool {
        self.lock().ready
    }

    /// As [`Queue::stop`], when a user asked for it: not because something failed.
    pub fn ask_stop(&self) {
        self.lock().asked = true;
        self.stop();
    }

    pub fn stop_asked(&self) -> bool {
        self.lock().asked
    }

    /// Since when the service has been asked to stop.
    pub fn stopping_since(&self) -> Option<Instant> {
        self.lock().stop
    }

    /// The core takes nothing more: whoever waits is released, and whoever waits for an answer
    /// sees that none will come. Returns how many events were never looked at.
    pub fn close(&self) -> usize {
        let (events, others, users) = {
            let mut state = self.lock();
            state.closed = true;
            (
                std::mem::take(&mut state.events),
                std::mem::take(&mut state.others),
                std::mem::take(&mut state.users),
            )
        };
        self.room.notify_all();
        drop((others, users));
        events
            .iter()
            .filter(|item| matches!(item, FromSource::Event(_)))
            .count()
    }
}
