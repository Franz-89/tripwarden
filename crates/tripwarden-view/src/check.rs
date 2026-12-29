//! The full check of the PC, as far as this program knows of it.

use tripwarden_core::Timestamp;
use tripwarden_explain::{Context, when};
use tripwarden_protocol::{CheckOutcome, CheckResult, ErrorCode, Response};

use crate::clock::{Soonest, Timer};
use crate::input::Kind;
use crate::views::{CheckState, CheckView};
use crate::window_texts::texts;
use crate::words::fill;

const SECOND: i64 = 1_000;
/// The longest wait believed, in seconds: the service asks for five minutes at most.
const MAX_WAIT: u32 = 3_600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wish {
    Start,
    Stop,
}

#[derive(Debug)]
pub(crate) struct Check {
    kind: Kind,
    /// What the user asked for: until it is answered, also after it was sent.
    pub wish: Option<Wish>,
    running: bool,
    done: u32,
    total: u32,
    number: Option<u64>,
    /// Asked for by this user; `None` when not known.
    ours: Option<bool>,
    /// The service took note that it has to end.
    stopping: bool,
    wait: Option<Timer>,
    /// The last wish that failed.
    failed: Option<Wish>,
    /// The last one that ended, and when if it was while this program looked.
    last: Option<(CheckResult, Option<Timestamp>)>,
}

impl Check {
    pub fn new(kind: Kind) -> Self {
        Self {
            kind,
            wish: None,
            running: false,
            done: 0,
            total: 0,
            number: None,
            ours: None,
            stopping: false,
            wait: None,
            failed: None,
            last: None,
        }
    }

    /// What is known of the one under way is not known on another connection. The last one and
    /// the wait stay.
    pub fn lost(&mut self) {
        self.set_running(false);
        self.wish = None;
        self.failed = None;
    }

    /// As the state of the service says.
    pub fn set_running(&mut self, running: bool) {
        if self.running == running {
            return;
        }
        self.running = running;
        (self.done, self.total) = (0, 0);
        self.number = None;
        self.ours = None;
        self.stopping = false;
        if running {
            self.failed = None;
        }
    }

    pub fn progress(&mut self, done: u32, total: u32) {
        self.set_running(true);
        (self.done, self.total) = (done.min(total), total);
    }

    pub fn ended(&mut self, result: CheckResult, now: Timestamp) {
        self.set_running(false);
        self.last = Some((result, Some(now)));
    }

    pub fn has_date(&self) -> bool {
        matches!(self.last, Some((_, Some(_))))
    }

    pub fn start(&mut self) {
        if !self.running && self.wish.is_none() && self.wait.is_none() {
            self.wish = Some(Wish::Start);
            self.failed = None;
        }
    }

    pub fn stop(&mut self) {
        if self.running && self.wish.is_none() && !self.stopping && self.ours != Some(false) {
            self.wish = Some(Wish::Stop);
            self.failed = None;
        }
    }

    /// The one that the user wants ended, when it has a number that is known.
    pub fn number(&self) -> Option<u64> {
        self.number
    }

    /// `None` when there was no answer that can be read.
    pub fn answered(&mut self, wish: Wish, answer: Option<&Response>, now: Timestamp) {
        self.wish = None;
        match (wish, answer) {
            (Wish::Start, Some(&Response::CheckStarted { number })) => {
                // Its end may have been told already.
                if self.last.is_none_or(|(last, _)| last.number != number) {
                    self.set_running(true);
                    self.number = Some(number);
                    self.ours = Some(true);
                }
            }
            (Wish::Start, Some(&Response::CheckRunning { number, yours, .. })) => {
                self.set_running(true);
                self.number = Some(number);
                self.ours = Some(yours);
            }
            (Wish::Start, Some(&Response::CheckTooSoon { seconds })) => {
                let seconds = seconds.clamp(1, MAX_WAIT);
                self.wait = Some(Timer::new(now, i64::from(seconds) * SECOND));
            }
            (Wish::Stop, Some(Response::Done)) => self.stopping = self.running,
            (Wish::Stop, Some(Response::Error(ErrorCode::OthersCheck))) => self.ours = Some(false),
            // It ended by itself: the news say how.
            (Wish::Stop, Some(Response::Error(ErrorCode::NotFound))) => {}
            _ => self.failed = Some(wish),
        }
    }

    pub fn last(&mut self, result: CheckResult) {
        // When it ended is known only for one that ended in the meantime.
        if self.last.is_none_or(|(last, _)| last != result) {
            self.last = Some((result, None));
        }
    }

    /// Ends the wait when it is over; `soonest` learns when there is something to show.
    pub fn pass(&mut self, now: Timestamp, soonest: &mut Soonest) {
        let Some(timer) = &mut self.wait else {
            return;
        };
        if timer.is_over(now) {
            self.wait = None;
            return;
        }
        let left = timer.left(now);
        // The icon has no countdown to draw, and is not to be woken for it.
        let next = match self.kind {
            Kind::Window => (left - 1) % SECOND + 1,
            Kind::Tray => left,
        };
        soonest.add(Timestamp(now.0.saturating_add(next)));
    }

    /// Seconds left to wait.
    fn seconds(&self, now: Timestamp) -> Option<u32> {
        let left = self.wait.as_ref()?.left(now);
        u32::try_from((left + SECOND - 1) / SECOND).ok()
    }

    /// `off` says why no check can be asked for.
    pub fn view(&self, context: &Context, off: Option<&str>) -> CheckView {
        let t = &texts(context.language).check;
        let view = |label: &str, state| CheckView {
            label: label.to_owned(),
            state,
        };
        if let Some(reason) = off {
            let reason = reason.to_owned();
            return view(&t.start, CheckState::Unavailable { reason });
        }
        let running = |stop: Option<&String>| CheckState::Running {
            done: self.done.into(),
            total: self.total.into(),
            stop: stop.cloned(),
        };
        if self.running {
            if self.is_stopping() {
                return view(&t.stopping, running(None));
            }
            let number = |count: u32| crate::status::number(count, context.language);
            let label = match self.total {
                0 => t.running_unknown.clone(),
                total => {
                    let (done, total) = (number(self.done), number(total));
                    fill(&t.running, &[("done", &done), ("total", &total)])
                }
            };
            let stop = (self.ours != Some(false)).then_some(&t.stop);
            return view(&label, running(stop));
        }
        if self.wish == Some(Wish::Start) {
            return view(&t.starting, running(None));
        }
        match self.seconds(context.now) {
            Some(seconds) if self.kind == Kind::Window => {
                let time = format!("{}:{:02}", seconds / 60, seconds % 60);
                view(&fill(&t.wait, &[("time", &time)]), CheckState::Wait)
            }
            Some(_) => view(&t.wait_some, CheckState::Wait),
            None => view(&t.start, CheckState::Ready),
        }
    }

    fn is_stopping(&self) -> bool {
        self.stopping || self.wish == Some(Wish::Stop)
    }

    /// What there is to say of the one under way, or of a wish that failed.
    pub fn note(&self, context: &Context) -> Option<&'static str> {
        let all = texts(context.language);
        let t = &all.check;
        if self.failed == Some(Wish::Stop) && self.running {
            Some(&t.stop_failed)
        } else if self.failed == Some(Wish::Start) && !self.running {
            Some(&t.failed)
        } else if self.running && self.ours == Some(false) {
            Some(&t.others)
        } else if self.running {
            Some(&all.status.checking)
        } else {
            None
        }
    }

    /// How the last check went. It does not say that the PC is clean: the findings speak.
    pub fn last_line(&self, context: &Context) -> Option<String> {
        let t = &texts(context.language).check;
        let (last, at) = self.last?;
        let mut sentences = vec![match last.outcome {
            CheckOutcome::Complete => t.last_complete.clone(),
            CheckOutcome::Stopped(_) => t.last_stopped.clone(),
            CheckOutcome::Incomplete => t.last_incomplete.clone(),
            CheckOutcome::ServiceStopping => t.last_service.clone(),
        }];
        if let Some(at) = at {
            sentences.push(fill(&t.when, &[("when", &when(at, context))]));
        }
        if last.items_not_read > 0 {
            sentences.push(t.not_read.of(last.items_not_read.into()));
        }
        if last.analyses_waiting > 0 {
            sentences.push(t.waiting.of(last.analyses_waiting.into()));
        }
        Some(sentences.join(" "))
    }
}
