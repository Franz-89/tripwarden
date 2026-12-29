//! What the mouse and the keyboard do. It knows no window and is told the time, so everything
//! here can be tested.
use crate::{
    args::Goal,
    driver::Driver,
    metrics::{self as m, Point, Rect},
    screen::{Layout, Measure, Opening, State, Target},
    view::{Page, PageView, ScreenView, Setting, UserAct},
};
use std::time::{Duration, Instant};
use windows_core::Result;

mod arrange;
mod serve;
#[cfg(test)]
mod tests;

use arrange::switches;

const LENS_TIME: Duration = Duration::from_millis(180);
const OPENING_TIME: Duration = Duration::from_millis(160);
const KNOB_TIME: Duration = Duration::from_millis(120);
/// For how long a control that was not under the mouse, or had not the focus, a moment ago takes
/// no click: the user was aiming at something else.
const UNEXPECTED: Duration = Duration::from_millis(400);
/// One press of an arrow key.
const STEP: f32 = 40.0;
/// One notch of the wheel, as Windows counts it.
const NOTCH: f32 = 120.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Key {
    Next,
    Previous,
    /// Enter and Space.
    Press,
    Escape,
    /// The tab with this index.
    Tab(usize),
    NextTab,
    PreviousTab,
    Settings,
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    End,
}

/// What the interface needs from outside while something happens.
pub(crate) struct Around<'a> {
    pub(crate) driver: &'a mut dyn Driver,
    pub(crate) measure: &'a mut dyn Measure,
    pub(crate) now: Instant,
    /// Whether things may slide instead of jumping.
    pub(crate) motion: bool,
}

pub(crate) struct Ui {
    page: Page,
    /// The last tab shown: the settings go back to it.
    tab: Page,
    view: ScreenView,
    layout: Layout,
    state: State,
    /// The state at the last drawing.
    drawn: Option<State>,
    pointer: Option<Point>,
    /// The mouse button went down on it and is still down.
    pressed: Option<Target>,
    /// Where the scrollbar's thumb is held, from its top.
    grab: f32,
    /// Where the keyboard is; `state.focus` shows it only after a key press.
    focus: Option<Target>,
    scrolls: Vec<(Page, f32)>,
    /// A finding to go to as soon as it is there.
    wanted: Option<u64>,
    /// When something else last came under the mouse, or under the focus, by itself.
    moved: Option<Instant>,
    lens: Option<(Rect, Instant)>,
    /// The card and how much taller it has become.
    opening: Option<(Opening, Instant)>,
    /// The switch and its new position.
    knob: Option<(Setting, bool, Instant)>,
    /// Another number for every new layout.
    generation: u64,
}

impl Ui {
    pub(crate) fn new(
        driver: &dyn Driver,
        measure: &mut dyn Measure,
        (width, height): (f32, f32),
    ) -> Result<Self> {
        let view = driver.view(Page::Findings);
        Ok(Self {
            page: Page::Findings,
            tab: Page::Findings,
            layout: Layout::new(&view, width, height, measure, None)?,
            view,
            state: State::default(),
            drawn: None,
            pointer: None,
            pressed: None,
            grab: 0.0,
            focus: None,
            scrolls: Vec::new(),
            wanted: None,
            moved: None,
            lens: None,
            opening: None,
            knob: None,
            generation: 0,
        })
    }

    pub(crate) fn view(&self) -> &ScreenView {
        &self.view
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// Where the keyboard is, shown or not.
    pub(crate) fn focus(&self) -> Option<Target> {
        self.focus
    }

    pub(crate) fn layout(&self) -> &Layout {
        &self.layout
    }

    pub(crate) fn state(&self) -> &State {
        &self.state
    }

    /// Whether the screen must be drawn again; it is taken as drawn.
    pub(crate) fn take_changes(&mut self) -> bool {
        self.drawn.replace(self.state) != Some(self.state)
    }

    pub(crate) fn redraw(&mut self) {
        self.drawn = None;
    }

    /// New sizes. `fresh` when the texts may measure differently than before.
    pub(crate) fn resize(
        &mut self,
        measure: &mut dyn Measure,
        (width, height): (f32, f32),
        fresh: bool,
        now: Instant,
    ) -> Result<()> {
        if fresh {
            self.layout.blocks.clear();
        }
        self.arrange(None, measure, (width, height), now)
    }

    /// Asks the driver for the page again.
    pub(crate) fn refresh(&mut self, around: &mut Around<'_>) -> Result<()> {
        let view = around.driver.view(self.page);
        if view == self.view {
            self.reach(around.now);
            return Ok(());
        }
        let opened = self.opened(&view);
        let flipped = self.flipped(&view);
        let size = (self.layout.width, self.layout.height);
        self.arrange(Some(view), around.measure, size, around.now)?;
        if around.motion {
            if let Some((card, before)) = opened {
                let missing = self.card_height(card).unwrap_or(before) - before;
                let opening = Opening { card, missing };
                self.opening = (missing > 0.0).then_some((opening, around.now));
            }
            if let Some((setting, on)) = flipped {
                self.knob = Some((setting, on, around.now));
            }
        }
        self.reach(around.now);
        self.animate(around.now, around.motion);
        Ok(())
    }

    /// Shows what the window was opened for. The findings may still have to be read.
    pub(crate) fn open(&mut self, goal: Goal, around: &mut Around<'_>) -> Result<()> {
        match goal {
            Goal::Front => Ok(()),
            Goal::Settings => self.show(Page::Settings, around),
            Goal::Finding(number) => {
                self.show(Page::Findings, around)?;
                self.wanted = Some(number.get());
                self.act(UserAct::Find(number.get()), around)
            }
        }
    }

    /// Puts the wanted finding at the top, if it is there.
    fn reach(&mut self, now: Instant) {
        let Some(card) = self.wanted.filter(|_| self.page == Page::Findings) else {
            return;
        };
        let mut blocks = self.layout.blocks.iter();
        let Some(block) = blocks.find(|block| block.card == Some(card)) else {
            return;
        };
        let above = self.layout.viewport.top + m::GAP / 2.0;
        self.state.scroll = self.layout.clamp_scroll(block.top - above);
        self.wanted = None;
        let details = Target::Details(card);
        if self.position(details).is_some() {
            self.focus = Some(details);
            self.state.focus = self.state.focus.and(self.focus);
        }
        self.hover();
        // It did not come from the mouse or from a key.
        self.moved = Some(now);
    }

    fn under(&self) -> Option<Target> {
        self.layout.hit(self.pointer?, &self.state)
    }

    fn hover(&mut self) {
        let under = self.under();
        let held = self.pressed;
        self.state.hover = under.filter(|_| held.is_none() || held == under);
        self.state.pressed = held.filter(|_| held == under || held == Some(Target::Scrollbar));
    }

    fn unexpected(&self, now: Instant) -> bool {
        self.moved
            .is_some_and(|moved| now.saturating_duration_since(moved) < UNEXPECTED)
    }

    pub(crate) fn pointer_moved(&mut self, point: Point) {
        let before = self.state.hover;
        self.pointer = Some(point);
        if self.pressed == Some(Target::Scrollbar) {
            self.state.scroll = self.layout.scroll_at(point.y - self.grab);
        }
        self.hover();
        if self.state.hover != before {
            // The user went there.
            self.moved = None;
        }
    }

    pub(crate) fn pointer_left(&mut self) {
        if self.pressed.is_none() {
            self.pointer = None;
        }
        self.hover();
    }

    /// The mouse button goes down. Returns whether to follow the mouse outside the window.
    pub(crate) fn press(&mut self, point: Point, now: Instant) -> bool {
        self.pointer = Some(point);
        self.wanted = None;
        self.state.focus = None;
        self.pressed = self.under();
        if self.pressed == Some(Target::Scrollbar) {
            if let Some(bar) = self.layout.scrollbar(self.state.scroll) {
                self.grab = if bar.thumb.contains(point) {
                    point.y - bar.thumb.top
                } else {
                    bar.thumb.height() / 2.0
                };
            }
        } else if self.unexpected(now) {
            self.pressed = None;
        }
        self.pointer_moved(point);
        self.pressed.is_some()
    }

    /// The mouse button goes up: a click, when it is still over the same control.
    pub(crate) fn release(&mut self, point: Point, around: &mut Around<'_>) -> Result<()> {
        self.pointer_moved(point);
        let pressed = self.pressed.take();
        let under = self.under();
        self.hover();
        match pressed {
            Some(target) if target != Target::Scrollbar && under == pressed => {
                self.focus = pressed;
                self.activate(target, around)
            }
            _ => Ok(()),
        }
    }

    /// The mouse went to another window with its button down.
    pub(crate) fn cancel(&mut self) {
        self.pressed = None;
        self.hover();
    }

    /// `lines` for each notch; `None` for a page.
    pub(crate) fn wheel(&mut self, delta: i16, lines: Option<u32>) {
        let notch = match lines {
            Some(lines) => lines.min(100) as f32 * m::LINE,
            None => self.page_step(),
        };
        self.scroll_by(-f32::from(delta) / NOTCH * notch);
    }

    fn page_step(&self) -> f32 {
        (self.layout.viewport.height() - STEP).max(STEP)
    }

    fn scroll_by(&mut self, amount: f32) {
        self.wanted = None;
        self.state.scroll = self.layout.clamp_scroll(self.state.scroll + amount);
        self.hover();
    }

    /// Returns whether the key means something here.
    pub(crate) fn key(&mut self, key: Key, around: &mut Around<'_>) -> Result<bool> {
        self.wanted = None;
        match key {
            Key::Next => self.step(true),
            Key::Previous => self.step(false),
            Key::Press => match self.state.focus {
                Some(target) if !self.unexpected(around.now) && self.usable(target) => {
                    self.activate(target, around)?;
                }
                Some(_) => {}
                // Never press what is not shown as chosen: the first key only shows it.
                None => self.state.focus = self.focus,
            },
            Key::Escape => return self.escape(around),
            Key::Tab(index) => {
                if let Some(page) = self.view.tabs.get(index).map(|tab| tab.page) {
                    self.show(page, around)?;
                }
            }
            Key::NextTab | Key::PreviousTab => {
                let tabs = &self.view.tabs;
                let now = tabs.iter().position(|tab| tab.page == self.tab);
                let step = if key == Key::NextTab {
                    1
                } else {
                    tabs.len().saturating_sub(1)
                };
                let next = (now.unwrap_or(0) + step) % tabs.len().max(1);
                if let Some(page) = tabs.get(next).map(|tab| tab.page) {
                    self.show(page, around)?;
                }
            }
            Key::Settings => self.show(Page::Settings, around)?,
            Key::Up => self.scroll_by(-STEP),
            Key::Down => self.scroll_by(STEP),
            Key::PageUp => self.scroll_by(-self.page_step()),
            Key::PageDown => self.scroll_by(self.page_step()),
            Key::Home => self.scroll_by(-self.layout.max_scroll),
            Key::End => self.scroll_by(self.layout.max_scroll),
        }
        Ok(true)
    }

    /// Moves the focus to the next control that can be used, around the ends.
    fn step(&mut self, forward: bool) {
        let controls = self.layout.controls(&self.state);
        let count = controls.len();
        let focus = self.focus;
        let now = controls
            .iter()
            .position(|(target, ..)| Some(*target) == focus);
        let next = (1..=count)
            .map(|step| match (now, forward) {
                (Some(now), true) => (now + step) % count,
                (Some(now), false) => (now + count - step) % count,
                (None, true) => step - 1,
                (None, false) => count - step,
            })
            .find(|&index| controls[index].2);
        if let Some(index) = next {
            self.focus_on(controls[index].0);
        }
    }

    fn focus_on(&mut self, target: Target) {
        self.focus = Some(target);
        self.state.focus = self.focus;
        self.moved = None;
        // The final places, not the ones of an opening card.
        let still = State {
            opening: None,
            ..self.state
        };
        let mut controls = self.layout.controls(&still).into_iter();
        let found = controls.find(|(other, ..)| *other == target);
        if let Some((_, rect, _)) = found
            && !target.floats()
        {
            let view = self.layout.viewport;
            let rect = rect.expand(m::GAP + 2.0 * m::FOCUS);
            let below = (rect.bottom - view.bottom).max(0.0);
            // The top wins when both do not fit.
            let above = (view.top - (rect.top - below)).max(0.0);
            self.scroll_by(below - above);
        }
    }

    fn escape(&mut self, around: &mut Around<'_>) -> Result<bool> {
        let open = |card: u64| {
            let mut cards = self.view.page.cards();
            cards.any(|view| view.id == card && view.details.is_some())
        };
        let focused = match self.focus {
            Some(Target::Details(card) | Target::Button { card, .. }) if open(card) => Some(card),
            _ => None,
        };
        let card = focused.or_else(|| {
            let shown = self.layout.viewport.down(self.state.scroll);
            let mut opened = self.layout.blocks.iter().filter_map(|block| {
                let card = block.card.filter(|card| open(*card))?;
                let visible =
                    block.top < shown.bottom && block.top + block.rect.height() > shown.top;
                Some((card, visible))
            });
            let first = opened.next()?;
            let mut visible = std::iter::once(first).chain(opened);
            Some(visible.find(|(_, visible)| *visible).unwrap_or(first).0)
        });
        if let Some(card) = card {
            let page = self.page;
            let open = false;
            self.act(UserAct::Card { page, card, open }, around)?;
            return Ok(true);
        }
        if matches!(self.page, Page::Settings | Page::Ignored) {
            self.back(around)?;
            return Ok(true);
        }
        Ok(false)
    }

    fn act(&mut self, act: UserAct, around: &mut Around<'_>) -> Result<()> {
        around.driver.act(act);
        self.refresh(around)
    }

    fn activate(&mut self, target: Target, around: &mut Around<'_>) -> Result<()> {
        let page = self.page;
        let act = match target {
            Target::Tab(page) | Target::Link(page) => return self.show(page, around),
            Target::Settings => return self.show(Page::Settings, around),
            Target::Back => return self.back(around),
            Target::Scrollbar | Target::Confirm | Target::Cancel => return Ok(()),
            Target::Check => UserAct::CheckNow,
            Target::StopCheck => UserAct::StopCheck,
            Target::More(list) => UserAct::LoadMore(list),
            Target::Button { card, button } => UserAct::Press { page, card, button },
            Target::Choice { setting, option } => UserAct::Choose { setting, option },
            Target::Details(card) => {
                let mut cards = self.view.page.cards();
                let open = cards.any(|view| view.id == card && view.details.is_none());
                UserAct::Card { page, card, open }
            }
            Target::Group | Target::Closed => {
                let PageView::Findings(view) = &self.view.page else {
                    return Ok(());
                };
                let (group, closed) = (&view.informative, target == Target::Closed);
                let group = if closed { &view.closed } else { group };
                let open = group.as_ref().is_some_and(|group| group.open.is_none());
                if closed {
                    UserAct::Closed { open }
                } else {
                    UserAct::Group { open }
                }
            }
            Target::Switch(setting) => {
                let mut switches = switches(&self.view);
                match switches.find(|(other, _)| *other == setting) {
                    Some((_, on)) => UserAct::Switch { setting, on: !on },
                    None => return Ok(()),
                }
            }
        };
        self.act(act, around)
    }

    fn back(&mut self, around: &mut Around<'_>) -> Result<()> {
        let page = match self.page {
            Page::Ignored => Page::Settings,
            _ => self.tab,
        };
        self.show(page, around)
    }

    fn show(&mut self, page: Page, around: &mut Around<'_>) -> Result<()> {
        let left = self.page;
        if page == left {
            return Ok(());
        }
        self.scrolls.retain(|(other, _)| *other != left);
        self.scrolls.push((left, self.state.scroll));
        let from = self.state.lens.or_else(|| {
            let tab = self.layout.tabs.get(self.layout.selected_tab?)?;
            Some(tab.rect)
        });
        // A page opened from another starts at its top; one that is gone back to does not.
        let deeper = matches!(
            (left, page),
            (_, Page::Ignored)
                | (
                    Page::Findings | Page::History | Page::Quarantine,
                    Page::Settings
                )
        );
        let known = self.scrolls.iter().find(|(other, _)| *other == page);
        let scroll = known.filter(|_| !deeper).map_or(0.0, |(_, scroll)| *scroll);

        around.driver.act(UserAct::Show(page));
        self.page = page;
        if !matches!(page, Page::Settings | Page::Ignored) {
            self.tab = page;
        }
        let (focus, ring) = (self.focus.take(), self.state.focus.take().is_some());
        self.opening = None;
        self.knob = None;
        self.state.scroll = 0.0;
        let view = around.driver.view(page);
        let size = (self.layout.width, self.layout.height);
        self.arrange(Some(view), around.measure, size, around.now)?;
        self.state.scroll = self.layout.clamp_scroll(scroll);
        self.hover();

        let candidates = [
            focus.filter(|focus| focus.floats()),
            Some(Target::Link(left)),
            (left == Page::Settings && page != Page::Ignored).then_some(Target::Settings),
            Some(Target::Back),
            Some(Target::Tab(page)),
        ];
        let mut found = candidates.into_iter().flatten();
        let next = found.find(|target| self.position(*target).is_some());
        match next {
            Some(target) if ring => self.focus_on(target),
            next => self.focus = next,
        }

        self.lens = match (from, self.layout.selected_tab) {
            (Some(from), Some(_)) if around.motion => Some((from, around.now)),
            _ => None,
        };
        self.animate(around.now, around.motion);
        Ok(())
    }

    /// Moves what slides to where it is `now`. Returns whether something still slides.
    pub(crate) fn animate(&mut self, now: Instant, motion: bool) -> bool {
        // How much is done, slower towards the end; `None` when it is over.
        let done = |start: Instant, time: Duration| {
            let part = now.saturating_duration_since(start).as_secs_f32() / time.as_secs_f32();
            (motion && part < 1.0).then(|| 1.0 - (1.0 - part).powi(3))
        };
        self.state.lens = self.lens.and_then(|(from, start)| {
            let part = done(start, LENS_TIME)?;
            let to = self.layout.tabs.get(self.layout.selected_tab?)?.rect;
            let mix = |a: f32, b: f32| a + (b - a) * part;
            Some(Rect {
                left: mix(from.left, to.left),
                right: mix(from.right, to.right),
                ..to
            })
        });
        self.state.opening = self.opening.and_then(|(opening, start)| {
            let part = done(start, OPENING_TIME)?;
            Some(Opening {
                missing: opening.missing * (1.0 - part),
                ..opening
            })
        });
        self.state.knob = self.knob.and_then(|(setting, on, start)| {
            let part = done(start, KNOB_TIME)?;
            Some((setting, if on { part } else { 1.0 - part }))
        });
        self.lens = self.lens.filter(|_| self.state.lens.is_some());
        self.opening = self.opening.filter(|_| self.state.opening.is_some());
        self.knob = self.knob.filter(|_| self.state.knob.is_some());
        self.hover();
        self.lens.is_some() || self.opening.is_some() || self.knob.is_some()
    }

    pub(crate) fn animating(&self) -> bool {
        self.lens.is_some() || self.opening.is_some() || self.knob.is_some()
    }
}
