//! Everything together: what happens goes in, what there is to do comes out.

use tripwarden_core::Timestamp;
use tripwarden_explain::Context;
use tripwarden_protocol::{ErrorCode, News, Page as Part, PageLimit, Request, Response, Status};

use crate::alerts::Alerts;
use crate::cards::{Drawing, Which};
use crate::check::{Check, Wish};
use crate::clock::{Pause, Soonest, day, midnight};
use crate::detail::{Trouble, summary};
use crate::findings::{Findings, Group, Open, is_undecided};
use crate::input::{Effect, Failed, Input, Kind, Preference, UserAct};
use crate::link::{Ask, Link};
use crate::lists::{Listing, Off};
use crate::offers::{Choice, Numbers, Rights};
use crate::rows::{IgnoredRow, ItemRow, RunRow};
use crate::settings::{change, header, language_at, theme_at};
use crate::status::{self, Informative};
use crate::views::{
    FindingsView, Labels, List, ListView, Page, PageView, ScreenView, Setting, SettingsView,
    StatusView, Theme, TrayView,
};
use crate::window_texts::texts;

/// What the window or the tray icon knows.
///
/// The first input is [`Input::Woken`]. The time that the views speak of is that of the last
/// input.
///
/// ```
/// use tripwarden_view::{Context, Effect, Input, Kind, Language, Lost, Model, Timestamp, Tone};
///
/// let context = Context {
///     user_name: "giulia".into(),
///     computer_name: "PC-CUCINA".into(),
///     now: Timestamp(0),
///     utc_offset_minutes: 60,
///     language: Language::English,
/// };
/// let mut model = Model::new(Kind::Window, context);
/// assert_eq!(model.apply(Timestamp(0), Input::Woken), [Effect::Connect]);
/// let effects = model.apply(Timestamp(5), Input::Lost(Lost::Stopped));
/// assert_eq!(effects, [Effect::WakeAt(Timestamp(1_005)), Effect::Redraw]);
/// assert_eq!(model.status().tone, Tone::Off);
/// ```
#[derive(Debug)]
pub struct Model {
    kind: Kind,
    /// Its time is that of the last input.
    context: Context,
    link: Link,
    /// The time asked for with the last [`Effect::WakeAt`], until it comes.
    alarm: Option<Timestamp>,
    decisions: bool,
    /// The page that the user looks at.
    page: Page,
    theme: Theme,

    unsubscribed: bool,
    /// Asking for the news failed: what happened until it works is not known.
    missed_news: bool,
    subscribing: Pause,
    status: Option<Status>,
    /// `status` was heard of on this connection.
    current: bool,
    status_unread: bool,
    reading_status: Pause,
    last_check_unread: bool,

    check: Check,
    findings: Findings,
    numbers: Numbers,
    reading_details: Pause,
    history: Listing<RunRow>,
    quarantine: Listing<ItemRow>,
    ignored: Listing<IgnoredRow>,
    alerts: Alerts,
}

/// What is shown, to tell whether an input changed it.
#[derive(PartialEq)]
enum Shown {
    Icon(TrayView),
    Window(Box<Pages>),
}

#[derive(PartialEq)]
struct Pages {
    findings: FindingsView,
    settings: SettingsView,
    footer: String,
    /// Only the news leave these as they are.
    lists: Option<[ListView; 3]>,
}

fn is_busy(answer: &Result<Response, Failed>) -> bool {
    matches!(answer, Ok(Response::Error(ErrorCode::Busy)))
}

impl Model {
    /// `kind`: the icon warns and reads little, the window reads the lists.
    pub fn new(kind: Kind, context: Context) -> Self {
        Self {
            kind,
            context,
            link: Link::new(),
            alarm: None,
            decisions: true,
            page: Page::Findings,
            theme: Theme::default(),
            unsubscribed: true,
            missed_news: false,
            subscribing: Pause::default(),
            status: None,
            current: false,
            status_unread: true,
            reading_status: Pause::default(),
            last_check_unread: true,
            check: Check::new(kind),
            findings: Findings::new(),
            numbers: Numbers::new(),
            reading_details: Pause::default(),
            history: Listing::new(),
            quarantine: Listing::new(),
            ignored: Listing::new(),
            alerts: Alerts::new(),
        }
    }

    /// Takes in what happened at `now`, and says what to do. [`Effect::Redraw`] comes only when
    /// something that a view returns is not what it was.
    pub fn apply(&mut self, now: Timestamp, input: Input) -> Vec<Effect> {
        let offset = self.context.utc_offset_minutes;
        let same_day = day(now, offset) == day(self.context.now, offset);
        // The news can come by the thousands, and building every view for each would cost more
        // than what they tell. A new day changes how every time is told.
        let reach = match &input {
            Input::News(News::Finding(summary)) if same_day => Which::One(summary.id),
            Input::News(_) if same_day => Which::None,
            _ => Which::All,
        };
        let before = self.shown(reach);
        self.context.now = now;

        let mut effects = Vec::new();
        match input {
            Input::Woken => self.alarm = None,
            Input::Connected => self.connected(now),
            Input::Lost(why) => {
                let steady = self.link.is_steady(now);
                if self.link.lost(now, why) {
                    self.lost(now, steady);
                }
            }
            Input::Answer { ticket, answer } => {
                if let Some(ask) = self.link.answered(ticket, answer.is_ok()) {
                    self.answered(ask, answer);
                }
            }
            Input::News(news) => self.news(news),
            Input::User(act) => effects.extend(self.user(act)),
            Input::Reader(context) => self.reader(context),
            Input::Theme(theme) => self.theme = theme,
            Input::Decisions { possible } => self.decisions = possible,
            Input::DecisionOver => self.read_lists_again(),
        }
        self.go_on(&mut effects);
        // Asked for already by a press on a button that is gone; it comes last.
        let asked = effects.contains(&Effect::Redraw);
        effects.retain(|effect| *effect != Effect::Redraw);
        if asked || before != self.shown(reach) {
            effects.push(Effect::Redraw);
        }
        effects
    }

    // Views.

    /// Everything around and in a page. The icon has only the state.
    pub fn screen(&self, page: Page) -> ScreenView {
        let t = texts(self.context.language);
        ScreenView {
            tabs: status::tabs(self.known_status(), self.context.language),
            page: match page {
                Page::Findings => PageView::Findings(self.findings()),
                Page::History => PageView::History(self.history()),
                Page::Quarantine => PageView::Quarantine(self.quarantine()),
                Page::Settings => PageView::Settings(self.settings()),
                Page::Ignored => {
                    let header = header(&t.settings.ignored, self.context.language);
                    PageView::Ignored(header, self.ignored())
                }
            },
            footer: self.footer(),
        }
    }

    pub fn status(&self) -> StatusView {
        status::view(
            self.known_status(),
            self.link.why_lost(),
            &self.check,
            &self.context,
        )
    }

    pub fn findings(&self) -> FindingsView {
        self.findings_with(Which::All)
    }

    pub fn history(&self) -> ListView {
        let none = &texts(self.context.language).lists.no_history;
        self.history.view(self.rights(), &self.context, none)
    }

    pub fn quarantine(&self) -> ListView {
        let none = &texts(self.context.language).lists.no_quarantine;
        self.quarantine.view(self.rights(), &self.context, none)
    }

    pub fn ignored(&self) -> ListView {
        let none = &texts(self.context.language).lists.no_ignored;
        self.ignored.view(self.rights(), &self.context, none)
    }

    pub fn settings(&self) -> SettingsView {
        let settings = self.status.as_ref().map(|status| status.settings);
        crate::settings::view(settings, self.theme, self.rights())
    }

    /// The words that no page has: the menu of the icon, the frame of the window. A change of
    /// theirs alone gives no [`Effect::Redraw`]: ask for them when they are needed.
    pub fn labels(&self) -> Labels {
        let lost = self.link.why_lost();
        status::labels(self.known_status(), lost, self.context.language)
    }

    /// What the icon shows. The window has it too.
    pub fn tray(&self) -> TrayView {
        let lost = self.link.why_lost();
        status::tray(self.status(), lost, self.context.language)
    }

    pub fn theme(&self) -> Theme {
        self.theme
    }

    fn footer(&self) -> String {
        let group = Group::Information;
        let informative = self.findings.is_read().then(|| Informative {
            count: self.findings.group(group).len(),
            all: !self.findings.has_more(),
        });
        status::footer(self.known_status(), informative, self.context.language)
    }

    fn drawing(&self, which: Which) -> Drawing<'_> {
        Drawing {
            findings: &self.findings,
            rights: self.rights(),
            context: &self.context,
            open: self.open(),
            which,
        }
    }

    fn findings_with(&self, which: Which) -> FindingsView {
        let lists = self.drawing(which).view();
        FindingsView {
            status: self.status(),
            list: lists.list,
            informative: lists.informative,
            closed: lists.closed,
        }
    }

    fn shown(&self, reach: Which) -> Shown {
        if self.kind == Kind::Tray {
            return Shown::Icon(self.tray());
        }
        Shown::Window(Box::new(Pages {
            findings: self.findings_with(reach),
            settings: self.settings(),
            footer: self.footer(),
            lists: matches!(reach, Which::All)
                .then(|| [self.history(), self.quarantine(), self.ignored()]),
        }))
    }

    /// The state of the service, if it was told on this connection.
    fn known_status(&self) -> Option<&Status> {
        let current = self.link.is_up() && self.current;
        self.status.as_ref().filter(|_| current)
    }

    fn open(&self) -> Option<Open> {
        let count = |count: u32| usize::try_from(count).unwrap_or(usize::MAX);
        self.known_status().map(|status| Open {
            high: count(status.open_high),
            review: count(status.open_review),
        })
    }

    fn rights(&self) -> Rights {
        let known = self.known_status();
        Rights::new(
            known.is_some(),
            self.decisions,
            known,
            self.context.language,
        )
    }

    // What happened.

    fn connected(&mut self, now: Timestamp) {
        self.link.connected(now);
        self.unsubscribed = true;
        self.missed_news = false;
        self.subscribing = Pause::default();
        self.current = false;
        self.last_check_unread = true;
        self.reading_details = Pause::default();
        self.read_all_again();
    }

    fn read_all_again(&mut self) {
        self.status_unread = true;
        self.reading_status = Pause::default();
        self.findings.connected();
        self.history.connected();
        self.quarantine.connected();
        self.ignored.connected();
        self.alerts.connected();
    }

    fn lost(&mut self, now: Timestamp, steady: bool) {
        self.current = false;
        self.check.lost();
        self.findings.lost();
        self.history.leave();
        self.quarantine.leave();
        self.ignored.leave();
        self.alerts.lost(now, steady);
    }

    fn read_lists_again(&mut self) {
        self.history.read_again();
        self.quarantine.read_again();
        self.ignored.read_again();
    }

    fn set_status(&mut self, status: Status) {
        self.check.set_running(status.check_running);
        self.status = Some(status);
        self.current = true;
    }

    fn answered(&mut self, ask: Ask, answer: Result<Response, Failed>) {
        let now = self.context.now;
        let busy = is_busy(&answer);
        let language = self.context.language;
        let hold = |pause: &mut Pause| {
            if busy {
                pause.busy(now);
            } else {
                pause.failed(now);
            }
        };
        match (ask, answer) {
            (Ask::Subscribe, Ok(Response::Done)) => {
                self.unsubscribed = false;
                if std::mem::take(&mut self.missed_news) {
                    self.read_all_again();
                }
            }
            (Ask::Subscribe, _) => {
                self.missed_news = true;
                hold(&mut self.subscribing);
            }
            (Ask::Status, Ok(Response::Status(status))) => {
                self.status_unread = false;
                self.reading_status = Pause::default();
                self.set_status(status);
            }
            (Ask::Status, _) => hold(&mut self.reading_status),
            (Ask::LastCheck, answer) => {
                self.last_check_unread = false;
                if let Ok(Response::LastCheck {
                    check: Some(last), ..
                }) = answer
                {
                    self.check.last(last);
                }
            }
            (Ask::StartCheck, answer) => {
                self.check.answered(Wish::Start, answer.ok().as_ref(), now);
            }
            (Ask::StopCheck, answer) => {
                self.check.answered(Wish::Stop, answer.ok().as_ref(), now);
            }
            (Ask::Findings, Ok(Response::Findings(Part { items, next }))) => match self.kind {
                Kind::Tray => {
                    self.alerts.pause = Pause::default();
                    self.alerts.page(&items, next);
                }
                Kind::Window => {
                    self.findings.pause = Pause::default();
                    self.findings.page(&items, next);
                }
            },
            (Ask::Findings, _) => match self.kind {
                Kind::Tray => hold(&mut self.alerts.pause),
                Kind::Window => hold(&mut self.findings.pause),
            },
            (Ask::Detail { id, known }, answer) => self.detail(id, known, answer),
            (Ask::List(List::History), Ok(Response::History(Part { items, next }))) => {
                let rows = items.iter().map(|run| RunRow::new(run, language));
                self.history.page(rows, next);
            }
            (Ask::List(List::Quarantine), Ok(Response::QuarantineList(Part { items, next }))) => {
                let rows = items.iter().map(|item| ItemRow::new(item, language));
                self.quarantine.page(rows, next);
            }
            (Ask::List(List::Ignored), Ok(Response::IgnoredItems(Part { items, next }))) => {
                let rows = items.iter().map(|item| IgnoredRow::new(item, language));
                self.ignored.page(rows, next);
            }
            // Only of a page that is still shown.
            (Ask::List(list), _) if self.shown_list() != Some(list) => {}
            (Ask::List(List::History), _) => self.history.failed(now, busy),
            (Ask::List(List::Quarantine), _) => self.quarantine.failed(now, busy),
            (Ask::List(List::Ignored), _) => self.ignored.failed(now, busy),
            (Ask::List(List::Findings | List::Informative | List::Closed), _) => {}
        }
    }

    fn detail(&mut self, id: u64, known: u64, answer: Result<Response, Failed>) {
        let now = self.context.now;
        if self.kind == Kind::Tray {
            let view = match &answer {
                Ok(Response::Finding(view)) => Some(&**view),
                _ => None,
            };
            self.alerts.answered(id, view, &self.context);
            return;
        }
        if is_busy(&answer) {
            self.reading_details.busy(now);
            return;
        }
        if self.findings.card(id).is_none() {
            return;
        }
        if let Ok(Response::Finding(view)) = &answer {
            self.findings.take(&summary(id, view));
        }
        let cards = &mut self.findings.cards;
        let Some(card) = cards.iter_mut().find(|card| card.id == id) else {
            return;
        };
        match answer {
            Ok(Response::Finding(view)) => {
                card.answered(known, &view, &self.context, &mut self.numbers)
            }
            Ok(Response::Error(ErrorCode::NotFound)) => card.failed(known, Trouble::Gone),
            Ok(Response::Error(ErrorCode::TooLarge)) => card.failed(known, Trouble::TooLarge),
            _ => card.failed(known, Trouble::Failed),
        }
    }

    fn news(&mut self, news: News) {
        let now = self.context.now;
        match news {
            News::Finding(summary) if self.kind == Kind::Tray => self.alerts.take(&summary),
            News::Finding(summary) => {
                let row = self.findings.row(summary.id);
                let was_undecided = row.is_none_or(|row| is_undecided(row.state));
                self.findings.take(&summary);
                self.findings.trim();
                if was_undecided && !is_undecided(summary.state) {
                    // What closed it may have left something in the other lists.
                    self.read_lists_again();
                }
            }
            News::Status(status) => self.set_status(status),
            News::CheckProgress { done, total } => self.check.progress(done, total),
            News::CheckEnded(result) => self.check.ended(result, now),
            // The end of the connection says the same, and comes also when this does not.
            News::Closing(_) => {}
        }
    }

    fn reader(&mut self, context: Context) {
        let now = self.context.now;
        let context = Context { now, ..context };
        if context == self.context {
            return;
        }
        self.context = context;
        // Their texts are in the words for the reader there was. They stay until the others come.
        for card in &mut self.findings.cards {
            card.read_again();
        }
        self.read_lists_again();
    }

    fn user(&mut self, act: UserAct) -> Option<Effect> {
        match act {
            UserAct::CheckNow => {
                if self.known_status().is_some_and(|status| status.protecting) {
                    self.check.start();
                }
            }
            UserAct::StopCheck => {
                if self.known_status().is_some() {
                    self.check.stop();
                }
            }
            // The icon has no pages.
            _ if self.kind == Kind::Tray => {}
            UserAct::Show(page) => self.show(page),
            UserAct::Find(card) => {
                self.show(Page::Findings);
                self.findings.find(card);
            }
            UserAct::Card { page, card, open } => self.open_card(page, card, open),
            UserAct::Group { open } => self.findings.show_group(Group::Information, open),
            UserAct::Closed { open } => self.findings.show_group(Group::Closed, open),
            UserAct::LoadMore(list) => {
                if self.link.is_up() {
                    match list {
                        List::Findings => self.findings.load_more(Group::Main),
                        List::Informative => self.findings.load_more(Group::Information),
                        List::Closed => self.findings.load_more(Group::Closed),
                        List::History => self.history.load_more(),
                        List::Quarantine => self.quarantine.load_more(),
                        List::Ignored => self.ignored.load_more(),
                    }
                }
            }
            UserAct::Press { page, card, button } => return self.press(page, card, button),
            UserAct::Choose { setting, option } => return self.choose(setting, option),
            UserAct::Switch { setting, on } => {
                // The switch goes on showing what the service says: it changes when that does.
                let change = change(setting, on)?;
                let is_on = self.rights().why_not(&change).is_none();
                return is_on.then_some(Effect::Decide(change));
            }
        }
        None
    }

    fn open_card(&mut self, page: Page, card: u64, open: bool) {
        match page {
            Page::Findings if open => self.findings.open(card),
            Page::Findings => self.findings.close(card),
            Page::History => self.history.open(card, open),
            Page::Quarantine => self.quarantine.open(card, open),
            Page::Ignored => self.ignored.open(card, open),
            Page::Settings => {}
        }
    }

    /// The button may have been drawn before something changed. Its number says which choice it
    /// was: when it is not there any more, the page is drawn again and nothing else happens.
    fn press(&mut self, page: Page, card: u64, button: u32) -> Option<Effect> {
        let rights = self.rights();
        let choice = match page {
            Page::Findings => self.drawing(Which::None).choice(card, button),
            Page::History => self.history.choice(card, button, rights),
            Page::Quarantine => self.quarantine.choice(card, button, rights),
            Page::Ignored => self.ignored.choice(card, button, rights),
            Page::Settings => None,
        };
        match choice {
            None => Some(Effect::Redraw),
            Some(Err(Off)) => None,
            Some(Ok(Choice::Decide(decision))) => Some(Effect::Decide(decision)),
            Some(Ok(Choice::TryAgain)) => {
                self.findings.try_again(card);
                None
            }
            Some(Ok(Choice::Details)) => {
                let is_open = match page {
                    Page::Findings => self.findings.card(card).is_some(),
                    Page::History => self.history.is_open(card),
                    Page::Quarantine => self.quarantine.is_open(card),
                    Page::Ignored => self.ignored.is_open(card),
                    Page::Settings => false,
                };
                self.open_card(page, card, !is_open);
                None
            }
        }
    }

    fn choose(&mut self, setting: Setting, option: usize) -> Option<Effect> {
        let preference = match setting {
            Setting::Theme => {
                let theme = theme_at(option).filter(|&theme| theme != self.theme)?;
                self.theme = theme;
                Preference::Theme(theme)
            }
            Setting::Language => {
                let language = language_at(option)?;
                if language == self.context.language {
                    return None;
                }
                self.reader(Context {
                    language,
                    ..self.context.clone()
                });
                Preference::Language(language)
            }
            Setting::ObserveOnly
            | Setting::YaraRules
            | Setting::HashLists
            | Setting::ScriptLogging => return None,
        };
        Some(Effect::Prefer(preference))
    }

    fn show(&mut self, page: Page) {
        if page != self.page {
            match self.page {
                Page::History => self.history.leave(),
                Page::Quarantine => self.quarantine.leave(),
                Page::Ignored => self.ignored.leave(),
                Page::Findings | Page::Settings => {}
            }
            if page == Page::Findings {
                self.findings.show();
            }
            self.page = page;
        }
        match page {
            Page::History => self.history.read_again(),
            Page::Quarantine => self.quarantine.read_again(),
            Page::Ignored => self.ignored.read_again(),
            Page::Findings | Page::Settings => {}
        }
    }

    /// The list whose page is shown; that of the findings goes by itself.
    fn shown_list(&self) -> Option<List> {
        match self.page {
            Page::History => Some(List::History),
            Page::Quarantine => Some(List::Quarantine),
            Page::Ignored => Some(List::Ignored),
            Page::Findings | Page::Settings => None,
        }
    }

    // What there is to do.

    fn go_on(&mut self, effects: &mut Vec<Effect>) {
        let now = self.context.now;
        let mut soonest = Soonest::default();
        if self.link.connects(now, &mut soonest) {
            self.alerts.begins(now);
            effects.push(Effect::Connect);
        }
        self.check.pass(now, &mut soonest);
        let open = self.open();
        match self.kind {
            Kind::Window => self.findings.stop_reading_if_enough(open),
            Kind::Tray => {
                self.alerts.stop_reading_if_enough(open);
                let alert = self.alerts.due(
                    now,
                    self.link.is_up(),
                    self.link.why_lost(),
                    self.reading_status.is_failing(),
                    &self.context,
                    &mut soonest,
                );
                effects.extend(alert.map(Effect::Alert));
            }
        }
        while self.link.is_up()
            && let Some((ask, request)) = self.next_request(now, &mut soonest)
            && self.link.may_ask(now, &mut soonest)
        {
            let ticket = self.link.ask(now, ask);
            effects.push(Effect::Send { ticket, request });
        }
        if self.has_dates() {
            soonest.add(midnight(now, self.context.utc_offset_minutes));
        }
        if let Some(at) = soonest.0 {
            // Never at once: that would go round without end.
            let at = at.max(Timestamp(now.0.saturating_add(1)));
            if self.alarm != Some(at) {
                self.alarm = Some(at);
                effects.push(Effect::WakeAt(at));
            }
        }
    }

    /// Whether something shown says "today".
    fn has_dates(&self) -> bool {
        let lists = self.history.rows.len() + self.quarantine.rows.len() + self.ignored.rows.len();
        self.check.has_date() || !self.findings.is_empty() || lists > 0
    }

    /// The first thing that is missing and not asked for yet. Nothing waits in a queue: what is
    /// no longer missing when its turn comes is not asked for.
    fn next_request(&mut self, now: Timestamp, soonest: &mut Soonest) -> Option<(Ask, Request)> {
        // As many as fit in a page: the limit is always a good one.
        let limit = PageLimit::new(PageLimit::MAX)?;
        if self.unsubscribed
            && !self.link.awaits(Ask::Subscribe)
            && self.subscribing.is_over(now, soonest)
        {
            return Some((Ask::Subscribe, Request::Subscribe));
        }
        if self.status_unread
            && !self.link.awaits(Ask::Status)
            && self.reading_status.is_over(now, soonest)
        {
            return Some((Ask::Status, Request::Status));
        }
        match self.check.wish {
            Some(Wish::Start) if !self.link.awaits(Ask::StartCheck) => {
                return Some((Ask::StartCheck, Request::StartCheck));
            }
            Some(Wish::Stop) if !self.link.awaits(Ask::StopCheck) => {
                // By its number when it is known: another may have begun in the meantime.
                let request = match self.check.number() {
                    Some(number) => Request::StopCheckNumber { number },
                    None => Request::StopCheck,
                };
                return Some((Ask::StopCheck, request));
            }
            _ => {}
        }
        let open = self.open();
        if !self.link.awaits(Ask::Findings) {
            let cursor = match self.kind {
                Kind::Tray => {
                    let cursor = self.alerts.next_page(open);
                    cursor.filter(|_| self.alerts.pause.is_over(now, soonest))
                }
                Kind::Window if self.page == Page::Findings => {
                    let cursor = self.findings.next_page(open);
                    cursor.filter(|_| self.findings.pause.is_over(now, soonest))
                }
                Kind::Window => None,
            };
            if let Some(cursor) = cursor {
                return Some((Ask::Findings, Request::Findings { cursor, limit }));
            }
        }
        let detail = Ask::Detail { id: 0, known: 0 };
        if !self.link.awaits(detail)
            && let Some((id, known)) = self.wanted_detail()
            && self.reading_details.is_over(now, soonest)
        {
            return Some((Ask::Detail { id, known }, Request::Finding { id }));
        }
        if self.kind == Kind::Tray {
            return None;
        }
        if let Some(list) = self.shown_list()
            && !self.link.awaits(Ask::List(list))
        {
            let request = match list {
                List::History => {
                    let cursor = self.history.next_page(now, soonest);
                    cursor.map(|cursor| Request::History { cursor, limit })
                }
                List::Quarantine => {
                    let cursor = self.quarantine.next_page(now, soonest);
                    cursor.map(|cursor| Request::QuarantineList { cursor, limit })
                }
                List::Ignored => {
                    let cursor = self.ignored.next_page(now, soonest);
                    cursor.map(|cursor| Request::IgnoredItems { cursor, limit })
                }
                List::Findings | List::Informative | List::Closed => None,
            };
            if let Some(request) = request {
                return Some((Ask::List(list), request));
            }
        }
        (self.last_check_unread && !self.link.awaits(Ask::LastCheck))
            .then_some((Ask::LastCheck, Request::LastCheck))
    }

    /// The finding to read whole, and the version of it that is known.
    fn wanted_detail(&self) -> Option<(u64, u64)> {
        if self.kind == Kind::Tray {
            return self.alerts.wanted().map(|id| (id, 0));
        }
        if self.page != Page::Findings {
            return None;
        }
        let known = |id| self.findings.row(id).map_or(0, |row| row.revision);
        // First the last one opened that has nothing to show.
        let cards = self.findings.cards.iter().rev();
        let mut wanted = cards.filter(|card| card.wants(known(card.id)));
        let first = wanted.clone().find(|card| card.read.is_none());
        let card = first.or_else(|| wanted.next())?;
        Some((card.id, known(card.id)))
    }
}
