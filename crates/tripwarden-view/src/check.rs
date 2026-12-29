//! The full check of the PC, as far as this program knows of it.

use tripwarden_core::Timestamp;
use tripwarden_explain::{Context, when};
use tripwarden_protocol::{CheckOutcome, CheckResult, ErrorCode, Response};

use crate::clock::{Soonest, Timer};
use crate::input::{Kind, UserAct};
use crate::views::{Button, CheckState, CheckView};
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
    wait: Option<(Timer, u32)>,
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
                let timer = Timer::new(now, i64::from(seconds) * SECOND);
                self.wait = Some((timer, seconds));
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
        let Some((timer, _)) = &mut self.wait else {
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

    /// Seconds left to wait, as shown.
    pub fn seconds(&self, now: Timestamp) -> Option<u32> {
        let (timer, asked) = self.wait.as_ref()?;
        match self.kind {
            Kind::Tray => Some(*asked),
            Kind::Window => u32::try_from((timer.left(now) + SECOND - 1) / SECOND).ok(),
        }
    }

    /// `off` says why no check can be asked for.
    pub fn view(&self, context: &Context, off: Option<&str>) -> CheckView {
        let t = &texts(context.language).check;
        let act = |text: &String, act| {
            Some(Button {
                text: text.clone(),
                press: Ok(act),
            })
        };
        let pressed = |text: &String| {
            Some(Button {
                text: text.clone(),
                press: Err(text.clone()),
            })
        };
        let view = |state, text: &str, note: Option<&String>, button| CheckView {
            state,
            text: text.to_owned(),
            note: note.cloned(),
            button,
        };
        if let Some(why) = off {
            let button = Button {
                text: t.start.clone(),
                press: Err(why.to_owned()),
            };
            return view(CheckState::Unavailable, why, None, Some(button));
        }
        if self.running {
            let (done, total) = (self.done, self.total);
            let numbers = [("done", &*done.to_string()), ("total", &total.to_string())];
            let text = match total {
                0 => t.running_unknown.clone(),
                _ => fill(&t.running, &numbers),
            };
            if self.ours == Some(false) {
                return view(
                    CheckState::Others { done, total },
                    &text,
                    Some(&t.others),
                    None,
                );
            }
            let button = if self.stopping || self.wish == Some(Wish::Stop) {
                pressed(&t.stopping)
            } else {
                act(&t.stop, UserAct::StopCheck)
            };
            let note = (self.failed == Some(Wish::Stop)).then_some(&t.stop_failed);
            return view(CheckState::Running { done, total }, &text, note, button);
        }
        if self.wish == Some(Wish::Start) {
            return view(
                CheckState::Starting,
                &t.starting,
                None,
                pressed(&t.starting),
            );
        }
        if let Some(seconds) = self.seconds(context.now) {
            let text = match self.kind {
                Kind::Window => {
                    let time = format!("{}:{:02}", seconds / 60, seconds % 60);
                    fill(&t.wait, &[("time", &time)])
                }
                Kind::Tray => t.wait_some.clone(),
            };
            let button = Button {
                text: t.start.clone(),
                press: Err(t.wait_why.clone()),
            };
            return view(
                CheckState::Wait { seconds },
                &text,
                Some(&t.wait_why),
                Some(button),
            );
        }
        let note = (self.failed == Some(Wish::Start)).then_some(&t.failed);
        view(
            CheckState::Ready,
            &t.start,
            note,
            act(&t.start, UserAct::CheckNow),
        )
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
