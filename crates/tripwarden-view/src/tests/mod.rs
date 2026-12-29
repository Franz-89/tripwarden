//! The model against a service made up for the tests.

mod alerts;
mod cards;
mod check;
mod connection;
mod findings;
mod lists;
mod random;
mod service;
pub mod words;

use std::collections::VecDeque;

use tripwarden_core::Timestamp;
use tripwarden_explain::{Context, Language};
use tripwarden_protocol::{News, Request, Response};

use crate::views::*;
use crate::{Alert, Decision, Effect, Failed, Input, Kind, List, Lost, Model, Tab, UserAct};
use service::Service;

/// 2026-12-27 18:00:00 UTC.
pub const START: i64 = 20_814 * 86_400_000 + 18 * 3_600_000;
const SECOND: i64 = 1_000;

pub fn context(language: Language) -> Context {
    Context {
        user_name: "giulia".into(),
        computer_name: "PC-CUCINA".into(),
        now: Timestamp(START),
        utc_offset_minutes: 60,
        language,
    }
}

/// Everything that is shown.
#[derive(Debug, PartialEq, serde::Serialize)]
pub struct Screen {
    status: StatusView,
    findings: FindingsView,
    history: ListView<RunView>,
    quarantine: ListView<ItemView>,
    ignored: ListView<IgnoredView>,
    settings: SettingsView,
    labels: Labels,
}

pub fn screen(model: &Model) -> Screen {
    Screen {
        status: model.status(),
        findings: model.findings(),
        history: model.history(),
        quarantine: model.quarantine(),
        ignored: model.ignored(),
        settings: model.settings(),
        labels: model.labels(),
    }
}

/// The program around the model: it does what the effects say, and fails the test when the model
/// breaks a rule.
pub struct Bench {
    pub model: Model,
    pub service: Service,
    pub now: i64,
    /// Where the next look for the service leads.
    pub reachable: Result<(), Lost>,
    pub up: bool,
    alarm: Option<i64>,
    inbox: VecDeque<Input>,
    /// Answers wait here while `held`.
    pub held: bool,
    pub waiting: VecDeque<(u64, Request, Response)>,
    pub sent: Vec<(i64, Request)>,
    pub connects: Vec<i64>,
    pub alerts: Vec<(i64, Alert)>,
    pub decided: Vec<Decision>,
    pub redraws: usize,
    pub woken: usize,
    /// Off where comparing everything each time would take too long.
    pub compares: bool,
    /// Off while the clock says nothing of how much time really passes.
    pub good_clock: bool,
}

impl Bench {
    pub fn new(kind: Kind) -> Self {
        Self::with(kind, Service::new())
    }

    pub fn with(kind: Kind, service: Service) -> Self {
        Self {
            model: Model::new(kind, context(Language::English)),
            service,
            now: START,
            reachable: Ok(()),
            up: false,
            alarm: None,
            inbox: VecDeque::new(),
            held: false,
            waiting: VecDeque::new(),
            sent: Vec::new(),
            connects: Vec::new(),
            alerts: Vec::new(),
            decided: Vec::new(),
            redraws: 0,
            woken: 0,
            compares: true,
            good_clock: true,
        }
    }

    /// A window, or an icon, that has read all it wants from this service.
    pub fn ready(kind: Kind, service: Service) -> Self {
        let mut bench = Self::with(kind, service);
        bench.input(Input::Woken);
        bench.wait(20 * SECOND);
        bench
    }

    pub fn window(service: Service) -> Self {
        Self::ready(Kind::Window, service)
    }

    /// Gives an input, and those that follow at once.
    pub fn input(&mut self, input: Input) {
        self.inbox.push_back(input);
        while let Some(input) = self.inbox.pop_front() {
            self.one(input);
        }
    }

    fn one(&mut self, input: Input) {
        let told = format!("{input:.300?}");
        let before = self.compares.then(|| screen(&self.model));
        let effects = self.model.apply(Timestamp(self.now), input);
        let redraws = effects.iter().filter(|one| **one == Effect::Redraw).count();
        assert!(redraws <= 1, "{told}");
        assert!(redraws == 0 || effects.last() == Some(&Effect::Redraw));
        if let Some(before) = before {
            let after = screen(&self.model);
            assert_eq!(redraws == 1, before != after, "{told}\n{after:#?}");
        }
        self.redraws += redraws;
        let wakes = effects.iter().filter(|e| matches!(e, Effect::WakeAt(_)));
        assert!(wakes.count() <= 1);
        for effect in effects {
            self.act(effect);
        }
    }

    fn act(&mut self, effect: Effect) {
        match effect {
            Effect::Connect => {
                assert!(!self.up, "it is connected already");
                self.connects.push(self.now);
                self.up = self.reachable.is_ok();
                self.inbox.push_back(match self.reachable {
                    Ok(()) => Input::Connected,
                    Err(why) => Input::Lost(why),
                });
            }
            Effect::Send { ticket, request } => {
                assert!(self.up, "there is no connection");
                self.sent.push((self.now, request.clone()));
                if self.good_clock {
                    let since = self.now - SECOND;
                    let recent = self.sent.iter().rev().take_while(|(at, _)| *at > since);
                    assert!(recent.count() <= 10, "too many requests in a second");
                }
                let same = |other: &Request| {
                    std::mem::discriminant(other) == std::mem::discriminant(&request)
                };
                let twice = self.waiting.iter().any(|(_, other, _)| same(other));
                assert!(!twice, "asked twice at once: {request:?}");
                let response = self.service.answer(&request);
                self.waiting.push_back((ticket, request, response));
                if !self.held {
                    self.release();
                }
            }
            Effect::WakeAt(at) => {
                assert!(at.0 > self.now, "woken at once");
                self.alarm = Some(at.0);
            }
            Effect::Alert(alert) => self.alerts.push((self.now, alert)),
            Effect::Decide(decision) => self.decided.push(decision),
            Effect::Redraw => {}
        }
    }

    /// Lets the answers that wait arrive.
    pub fn release(&mut self) {
        for (ticket, _, response) in std::mem::take(&mut self.waiting) {
            let answer = Ok(response);
            self.inbox.push_back(Input::Answer { ticket, answer });
        }
    }

    pub fn answer_held(&mut self) {
        self.held = false;
        self.release();
        self.flush();
    }

    /// The requests that wait get no answer.
    pub fn no_answers(&mut self) {
        for (ticket, ..) in std::mem::take(&mut self.waiting) {
            let answer = Err(Failed::NoAnswer);
            self.inbox.push_back(Input::Answer { ticket, answer });
        }
        self.flush();
    }

    fn flush(&mut self) {
        if let Some(first) = self.inbox.pop_front() {
            self.input_first(first);
        }
    }

    fn input_first(&mut self, first: Input) {
        self.inbox.push_front(first);
        while let Some(input) = self.inbox.pop_front() {
            self.one(input);
        }
    }

    /// Lets time pass, with a clock that goes as it should.
    pub fn wait(&mut self, ms: i64) {
        let end = self.now + ms;
        while let Some(at) = self.alarm.filter(|&at| at <= end) {
            self.now = self.now.max(at);
            self.wake();
        }
        self.now = end;
    }

    pub fn wake(&mut self) {
        self.alarm = None;
        self.woken += 1;
        self.input(Input::Woken);
    }

    /// The service tells something, then its state if that is another, as the real one does.
    pub fn news(&mut self, news: News) {
        self.input(Input::News(news));
        self.input(Input::News(News::Status(self.service.status())));
    }

    pub fn user(&mut self, act: UserAct) {
        self.input(Input::User(act));
    }

    pub fn show(&mut self, tab: Tab) {
        self.user(UserAct::Show(tab));
    }

    pub fn drop(&mut self, why: Lost) {
        self.up = false;
        self.waiting.clear();
        self.input(Input::Lost(why));
    }

    /// The connection falls and comes back.
    pub fn reconnect(&mut self) {
        self.drop(Lost::Dropped);
        self.wait(40 * SECOND);
        assert!(self.up);
    }

    pub fn count(&self, wanted: impl Fn(&Request) -> bool) -> usize {
        self.sent
            .iter()
            .filter(|(_, request)| wanted(request))
            .count()
    }

    pub fn details_read(&self) -> Vec<u64> {
        let sent = self.sent.iter();
        let ids = sent.filter_map(|(_, request)| match request {
            Request::Finding { id } => Some(*id),
            _ => None,
        });
        ids.collect()
    }

    pub fn main(&self) -> Vec<u64> {
        ids(&self.model.findings().main)
    }

    pub fn card(&self, id: u64) -> CardView {
        let view = self.model.findings();
        let groups = [view.main, view.information.cards, view.closed.cards];
        let mut cards = groups.into_iter().flatten();
        cards
            .find(|card| card.id == id)
            .expect("the card is not shown")
    }
}

pub fn ids(cards: &[CardView]) -> Vec<u64> {
    cards.iter().map(|card| card.id).collect()
}

/// The button with this text.
pub fn button<'a>(buttons: &'a [Button], text: &str) -> &'a Button {
    let found = buttons.iter().find(|button| button.text == text);
    found.unwrap_or_else(|| panic!("no {text:?} among {buttons:#?}"))
}
