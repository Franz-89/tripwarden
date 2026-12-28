//! The thread that reads the places, one scope of one place at a time. A user can keep a
//! reading of theirs from ever ending, so the thread is never waited for: when an answer is
//! too late it is left behind, another one reads the others, and that scope is tried again,
//! less and less often. A user can also change something all the time: a scope is read again
//! only after a rest of a hundred times what its last reading cost.
//!
//! Times are those the caller gives, and must not count the sleep of the PC.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::Duration;

use tripwarden_core::UserScope;

use super::Place;

/// Most threads at once: each one left behind stays until its reading ends, if ever.
const MOST_THREADS: usize = 8;
/// With this many left behind, a scope that was given up is not tried again: the rest of the
/// threads are for the others.
const MOST_RETRIED: usize = MOST_THREADS / 2;
/// Most threads left behind for one user, or for the machine.
const MOST_LEFT_OF_ONE: usize = 2;
/// How long a scope is left alone after it was given up; then twice as long each time.
const FIRST_DELAY: Duration = Duration::from_secs(60);
const LONGEST_DELAY: Duration = Duration::from_secs(60 * 60);
/// The shortest and longest rest of a scope between two readings.
const SHORTEST_REST: Duration = Duration::from_secs(5);
const LONGEST_REST: Duration = Duration::from_secs(60);

/// What is read on its own.
pub(crate) type Key = (Place, UserScope);

/// One thing asked and not yet started.
struct Queued<Q> {
    key: Key,
    question: Q,
    /// The number of the first ask it answers.
    ask: u64,
    /// It does not wait for the rest of its scope to be over.
    urgent: bool,
}

/// The reading the thread is on.
struct Busy {
    number: u64,
    ask: u64,
    key: Key,
    since: Duration,
}

/// A scope that could not be read.
struct Stuck {
    delay: Duration,
    /// Not tried before.
    after: Duration,
    /// Whether it has been asked for again since it is due.
    asked: bool,
}

/// What an answer is to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// The reading under way.
    Current(Key),
    /// One that was given up: it is too old to be used, and the scope can be read again.
    Late(Key),
    Unknown,
}

pub(crate) struct Worker<Q> {
    /// Reads what is asked and sends the answer with the number it was asked under.
    work: Arc<dyn Fn(u64, Q) + Send + Sync>,
    thread: Option<Sender<(u64, Q)>>,
    threads: usize,
    /// Asks and readings so far.
    asks: u64,
    readings: u64,
    queue: VecDeque<Queued<Q>>,
    busy: Option<Busy>,
    /// The readings given up whose answer may still come.
    left: HashMap<u64, Key>,
    stuck: HashMap<Key, Stuck>,
    /// When each scope was last read, and what that cost.
    read: HashMap<Key, (Duration, Duration)>,
    /// How long an answer is waited for.
    patience: Duration,
}

impl<Q: Send + 'static> Worker<Q> {
    pub(crate) fn new(patience: Duration, work: impl Fn(u64, Q) + Send + Sync + 'static) -> Self {
        Self {
            work: Arc::new(work),
            thread: None,
            threads: 0,
            asks: 0,
            readings: 0,
            queue: VecDeque::new(),
            busy: None,
            left: HashMap::new(),
            stuck: HashMap::new(),
            read: HashMap::new(),
            patience,
        }
    }

    /// Asks for `key` to be read. What already waits under it is given to `make`, and what that
    /// returns takes its place.
    pub(crate) fn ask(&mut self, key: Key, urgent: bool, make: impl FnOnce(Option<Q>) -> Q) {
        self.asks += 1;
        let at = self.queue.iter().position(|queued| queued.key == key);
        match at.and_then(|at| Some((at, self.queue.remove(at)?))) {
            Some((at, waiting)) => self.queue.insert(
                at,
                Queued {
                    question: make(Some(waiting.question)),
                    urgent: urgent || waiting.urgent,
                    ..waiting
                },
            ),
            None => self.queue.push_back(Queued {
                key,
                question: make(None),
                ask: self.asks,
                urgent,
            }),
        }
    }

    /// The number of the last ask.
    pub(crate) fn asked(&self) -> u64 {
        self.asks
    }

    /// Whether something of `place`, or of any, asked up to `ask` is not read yet.
    pub(crate) fn pending(&self, place: Option<Place>, ask: u64) -> bool {
        let of = |key: &Key, number: u64| number <= ask && place.is_none_or(|place| key.0 == place);
        self.busy
            .as_ref()
            .is_some_and(|busy| of(&busy.key, busy.ask))
            || self.queue.iter().any(|queued| of(&queued.key, queued.ask))
    }

    fn rested(&self, key: &Key, now: Duration) -> bool {
        self.read.get(key).is_none_or(|(at, cost)| {
            let rest = cost.saturating_mul(100).clamp(SHORTEST_REST, LONGEST_REST);
            now >= *at + rest
        })
    }

    /// What was done later with the reading of `key` cost this much more.
    pub(crate) fn add_cost(&mut self, key: &Key, more: Duration) {
        if let Some((_, cost)) = self.read.get_mut(key) {
            *cost += more;
        }
    }

    /// Hands the thread its next reading when it is free. Returns what will not be read now.
    pub(crate) fn dispatch(&mut self, now: Duration) -> Vec<Key> {
        let mut never = Vec::new();
        while self.busy.is_none() {
            let next = self.queue.iter().position(|queued| {
                let stuck = self.stuck.get(&queued.key);
                queued.urgent
                    || stuck.is_some_and(|stuck| now < stuck.after)
                    || self.rested(&queued.key, now)
            });
            let Some(queued) = next.and_then(|at| self.queue.remove(at)) else {
                break;
            };
            let Queued {
                key, question, ask, ..
            } = queued;
            let of_theirs = self.left.values().filter(|left| left.1 == key.1);
            let held = of_theirs.count() >= MOST_LEFT_OF_ONE
                || self
                    .stuck
                    .get(&key)
                    .is_some_and(|stuck| now < stuck.after || self.left.len() >= MOST_RETRIED);
            if held || !self.has_thread() {
                self.hold(key.clone(), now);
                never.push(key);
                continue;
            }
            self.readings += 1;
            let sent = self
                .thread
                .as_ref()
                .is_some_and(|thread| thread.send((self.readings, question)).is_ok());
            if sent {
                self.busy = Some(Busy {
                    number: self.readings,
                    ask,
                    key,
                    since: now,
                });
            } else {
                // It panicked: the next one gets the next reading.
                self.thread = None;
                self.threads -= 1;
                self.hold(key.clone(), now);
                never.push(key);
            }
        }
        never
    }

    /// Has `key`, which could not be read, tried again later.
    fn hold(&mut self, key: Key, now: Duration) {
        let stuck = self.stuck.entry(key).or_insert(Stuck {
            delay: FIRST_DELAY,
            after: now + FIRST_DELAY,
            asked: false,
        });
        if now >= stuck.after {
            stuck.after = now + stuck.delay;
            stuck.asked = false;
        }
    }

    /// What was given up and is now due to be asked for again, each once.
    pub(crate) fn due_again(&mut self, now: Duration) -> Vec<Key> {
        if self.left.len() >= MOST_RETRIED {
            return Vec::new();
        }
        let due = self.stuck.iter_mut();
        due.filter(|(_, stuck)| !stuck.asked && now >= stuck.after)
            .map(|(key, stuck)| {
                stuck.asked = true;
                key.clone()
            })
            .collect()
    }

    fn has_thread(&mut self) -> bool {
        if self.thread.is_some() {
            return true;
        }
        if self.threads >= MOST_THREADS {
            return false;
        }
        let (sender, questions) = mpsc::channel();
        let work = Arc::clone(&self.work);
        let spawned = thread::Builder::new()
            .name("tripwarden-places".to_owned())
            .spawn(move || {
                for (number, question) in questions {
                    work(number, question);
                }
            });
        if spawned.is_ok() {
            self.threads += 1;
            self.thread = Some(sender);
        }
        self.thread.is_some()
    }

    /// The answer of the reading `number` has come, after the work cost `cost`.
    pub(crate) fn answered(&mut self, number: u64, now: Duration, cost: Duration) -> Answer {
        if let Some(busy) = self.busy.take_if(|busy| busy.number == number) {
            self.stuck.remove(&busy.key);
            self.read.insert(busy.key.clone(), (now, cost));
            return Answer::Current(busy.key);
        }
        match self.left.remove(&number) {
            Some(key) => {
                // Its channel is closed: the thread ends.
                self.threads -= 1;
                self.stuck.remove(&key);
                Answer::Late(key)
            }
            None => Answer::Unknown,
        }
    }

    /// Gives up the reading under way when its answer is too late at `now`.
    pub(crate) fn overdue(&mut self, now: Duration) -> Option<Key> {
        let patience = self.patience;
        let busy = self
            .busy
            .take_if(|busy| now.saturating_sub(busy.since) >= patience)?;
        // Its channel closes: the thread ends if it ever comes back.
        self.thread = None;
        self.left.insert(busy.number, busy.key.clone());
        let delay = self
            .stuck
            .get(&busy.key)
            .map_or(FIRST_DELAY, |stuck| (stuck.delay * 2).min(LONGEST_DELAY));
        let stuck = Stuck {
            delay,
            after: now + delay,
            asked: false,
        };
        self.stuck.insert(busy.key.clone(), stuck);
        Some(busy.key)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::mpsc::Receiver;

    use super::*;

    const PATIENCE: Duration = Duration::from_secs(60);
    const NOW: Duration = Duration::from_secs(1000);

    fn user(sid: &str) -> Key {
        (Place::Shortcuts, UserScope::User(sid.to_owned()))
    }

    /// A worker whose readings of `held` never end, those of `late` when the gate opens, and
    /// the names it has read.
    fn worker() -> (
        Worker<&'static str>,
        Receiver<(u64, &'static str)>,
        Sender<()>,
    ) {
        let (answers, answered) = mpsc::channel();
        let (gate, opened) = mpsc::channel();
        let shared = Mutex::new((answers, opened));
        let worker = Worker::new(PATIENCE, move |number, name: &'static str| {
            if name.starts_with("held") {
                loop {
                    thread::park();
                }
            }
            let shared = shared.lock().expect("lock");
            if name.starts_with("late") {
                let _ = shared.1.recv();
            }
            let _ = shared.0.send((number, name));
        });
        (worker, answered, gate)
    }

    fn answer(answered: &Receiver<(u64, &'static str)>) -> (u64, &'static str) {
        answered
            .recv_timeout(Duration::from_secs(30))
            .expect("an answer")
    }

    /// Reads `key` once, giving what the reading cost.
    fn read_once(
        worker: &mut Worker<&'static str>,
        answered: &Receiver<(u64, &'static str)>,
        key: Key,
        now: Duration,
        cost: Duration,
    ) {
        worker.ask(key.clone(), false, |_| "once");
        assert_eq!(worker.dispatch(now), []);
        let (number, _) = answer(answered);
        assert_eq!(worker.answered(number, now, cost), Answer::Current(key));
    }

    #[test]
    fn a_reading_that_never_ends_holds_only_its_place_of_its_user() {
        let (mut worker, answered, _gate) = worker();
        let theirs = (Place::Proxy, user("S-1").1);
        worker.ask(user("S-1"), false, |_| "held");
        worker.ask(theirs.clone(), false, |_| "theirs too");
        assert_eq!(worker.dispatch(NOW), []);
        assert_eq!(worker.overdue(NOW), None);
        assert_eq!(worker.overdue(NOW + PATIENCE), Some(user("S-1")));
        let now = NOW + PATIENCE;
        worker.ask(user("S-1"), false, |_| "again");
        assert_eq!(worker.dispatch(now), []);
        let (number, name) = answer(&answered);
        assert_eq!(name, "theirs too");
        assert_eq!(
            worker.answered(number, now, Duration::ZERO),
            Answer::Current(theirs)
        );
        assert_eq!(worker.dispatch(now), [user("S-1")]);
    }

    #[test]
    fn what_was_given_up_is_tried_again_after_a_growing_delay() {
        let (mut worker, _answered, _gate) = worker();
        worker.ask(user("S-1"), false, |_| "held");
        worker.dispatch(NOW);
        let mut now = NOW + PATIENCE;
        assert!(worker.overdue(now).is_some());
        assert_eq!(worker.due_again(now + FIRST_DELAY - PATIENCE), []);
        now += FIRST_DELAY;
        assert_eq!(worker.due_again(now), [user("S-1")]);
        assert_eq!(worker.due_again(now), []);
        worker.ask(user("S-1"), false, |_| "held");
        assert_eq!(worker.dispatch(now), []);
        now += PATIENCE;
        assert!(worker.overdue(now).is_some());
        // Twice as long the second time.
        assert_eq!(worker.due_again(now + 2 * FIRST_DELAY - PATIENCE), []);
        now += 2 * FIRST_DELAY;
        assert_eq!(worker.due_again(now), [user("S-1")]);
        // Two threads are left behind for this user: not one more.
        worker.ask(user("S-1"), false, |_| "held");
        assert_eq!(worker.dispatch(now), [user("S-1")]);
        assert_eq!(worker.threads, MOST_LEFT_OF_ONE);
    }

    #[test]
    fn one_user_holds_two_threads_at_most() {
        let (mut worker, _answered, _gate) = worker();
        let scope = user("S-1").1;
        let places = [Place::Extensions, Place::Proxy, Place::Shortcuts];
        for place in places {
            worker.ask((place, scope.clone()), false, |_| "held");
        }
        let mut now = NOW;
        for _ in 0..MOST_LEFT_OF_ONE {
            assert_eq!(worker.dispatch(now), []);
            now += PATIENCE;
            assert!(worker.overdue(now).is_some());
        }
        assert_eq!(worker.dispatch(now), [(Place::Shortcuts, scope)]);
        assert_eq!(worker.threads, MOST_LEFT_OF_ONE);
    }

    #[test]
    fn a_late_answer_gives_the_thread_back() {
        let (mut worker, answered, gate) = worker();
        worker.ask(user("S-1"), false, |_| "late");
        worker.dispatch(NOW);
        assert!(worker.overdue(NOW + PATIENCE).is_some());
        gate.send(()).expect("open");
        let (number, _) = answer(&answered);
        let late = worker.answered(number, NOW + PATIENCE, Duration::ZERO);
        assert_eq!(late, Answer::Late(user("S-1")));
        assert_eq!(worker.threads, 0);
        // And it is read at once.
        read_once(
            &mut worker,
            &answered,
            user("S-1"),
            NOW + PATIENCE,
            Duration::ZERO,
        );
    }

    #[test]
    fn so_many_threads_are_left_behind_and_no_more() {
        let (mut worker, _answered, _gate) = worker();
        let mut now = NOW;
        for n in 0..MOST_THREADS + 2 {
            worker.ask(user(&format!("S-{n}")), false, |_| "held");
        }
        let mut never = 0;
        for _ in 0..MOST_THREADS {
            never += worker.dispatch(now).len();
            now += PATIENCE;
            assert!(worker.overdue(now).is_some());
        }
        never += worker.dispatch(now).len();
        assert_eq!((never, worker.threads), (2, MOST_THREADS));
        assert!(!worker.pending(None, worker.asked()));
    }

    #[test]
    fn a_round_waits_for_its_own_asks_only() {
        let (mut worker, answered, _gate) = worker();
        worker.ask(user("S-1"), false, |_| "a");
        let round = worker.asked();
        worker.ask(user("S-2"), false, |_| "b");
        worker.dispatch(NOW);
        assert!(worker.pending(Some(Place::Shortcuts), round));
        assert!(!worker.pending(Some(Place::Hosts), round));
        let (number, _) = answer(&answered);
        // A new ask of the same does not keep the round open.
        worker.ask(user("S-1"), false, |_| "again");
        worker.answered(number, NOW, Duration::ZERO);
        assert!(!worker.pending(None, round));
    }

    #[test]
    fn a_scope_rests_for_a_hundred_times_what_it_cost() {
        let (mut worker, answered, _gate) = worker();
        let ms = Duration::from_millis;
        for (cost, rest) in [
            (ms(1), SHORTEST_REST),
            (ms(300), ms(30_000)),
            (ms(60_000), Duration::from_secs(60)),
        ] {
            let key = user(&format!("S-{}", cost.as_millis()));
            read_once(&mut worker, &answered, key.clone(), NOW, cost);
            worker.ask(key, false, |_| "next");
            worker.dispatch(NOW + rest - ms(1));
            assert!(worker.busy.is_none(), "{cost:?}");
            worker.dispatch(NOW + rest);
            assert!(worker.busy.is_some(), "{cost:?}");
            let (number, _) = answer(&answered);
            worker.answered(number, NOW, ms(0));
        }
        let key = user("S-more");
        read_once(&mut worker, &answered, key.clone(), NOW, ms(200));
        worker.add_cost(&key, ms(100));
        worker.ask(key.clone(), false, |_| "next");
        worker.dispatch(NOW + ms(29_999));
        assert!(worker.busy.is_none());
        // A check does not wait.
        worker.ask(key, true, |_| "checked");
        worker.dispatch(NOW + ms(1));
        assert!(worker.busy.is_some());
    }
}
