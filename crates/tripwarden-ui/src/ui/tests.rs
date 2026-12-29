use super::*;
use crate::{
    screen::tests::{Wide, card, centre, details, findings, settings},
    view::{CardView, Labels, ListView, Theme},
};

/// Shows what it holds and writes down what it is told.
struct Fake {
    cards: Vec<CardView>,
    observe_only: bool,
    acts: Vec<UserAct>,
}

impl Driver for Fake {
    fn act(&mut self, act: UserAct) {
        self.acts.push(act);
        match act {
            UserAct::Card { card, open, .. } => {
                for view in self.cards.iter_mut().filter(|view| view.id == card) {
                    view.details = open.then(|| details("setup.exe"));
                }
            }
            UserAct::Find(card) => {
                for view in self.cards.iter_mut().filter(|view| view.id == card) {
                    view.details = Some(details("setup.exe"));
                }
            }
            UserAct::Press { card, .. } => self.cards.retain(|view| view.id != card),
            UserAct::Switch { on, .. } => self.observe_only = on,
            _ => {}
        }
    }

    fn woken(&mut self) -> bool {
        true
    }

    fn view(&self, page: Page) -> ScreenView {
        let mut view = findings(self.cards.clone());
        view.page = match page {
            Page::Findings => view.page,
            Page::History => PageView::History(ListView::default()),
            Page::Quarantine => PageView::Quarantine(ListView::default()),
            Page::Settings => return settings("this", self.observe_only),
            Page::Ignored => {
                let PageView::Settings(settings) = settings("", true).page else {
                    unreachable!()
                };
                PageView::Ignored(settings.header, ListView::default())
            }
        };
        view
    }

    fn theme(&self) -> Theme {
        Theme::Light
    }

    fn labels(&self) -> Labels {
        crate::uia::tests::labels()
    }
}

struct Bench {
    fake: Fake,
    ui: Ui,
    now: Instant,
    motion: bool,
}

const WIDTH: f32 = 900.0;
const HEIGHT: f32 = 500.0;

impl Bench {
    fn new(cards: u64) -> Self {
        let fake = Fake {
            cards: (1..=cards).map(|id| card(id, "setup.exe")).collect(),
            observe_only: false,
            acts: Vec::new(),
        };
        Self {
            ui: Ui::new(&fake, &mut Wide, (WIDTH, HEIGHT)).unwrap(),
            fake,
            now: Instant::now(),
            motion: false,
        }
    }

    fn with<T>(&mut self, call: impl FnOnce(&mut Ui, &mut Around<'_>) -> Result<T>) -> T {
        let mut around = Around {
            driver: &mut self.fake,
            measure: &mut Wide,
            now: self.now,
            motion: self.motion,
        };
        call(&mut self.ui, &mut around).unwrap()
    }

    fn key(&mut self, key: Key) -> bool {
        self.with(|ui, around| ui.key(key, around))
    }

    /// Something changed in the service.
    fn news(&mut self) {
        self.with(|ui, around| ui.refresh(around));
    }

    fn wait(&mut self, milliseconds: u64) {
        self.now += Duration::from_millis(milliseconds);
    }

    fn place(&self, target: Target) -> Rect {
        let controls = self.ui.layout.controls(&self.ui.state);
        let mut controls = controls.into_iter();
        controls.find(|(other, ..)| *other == target).unwrap().1
    }

    /// Puts the mouse on it.
    fn point(&mut self, target: Target) -> Point {
        let point = centre(self.place(target));
        self.ui.pointer_moved(point);
        point
    }

    fn click(&mut self, target: Target) {
        let point = self.point(target);
        self.click_at(point);
    }

    fn click_at(&mut self, point: Point) {
        self.ui.press(point, self.now);
        self.with(|ui, around| ui.release(point, around));
    }
}

const FIRST: Target = Target::Button { card: 1, button: 1 };
const PRESS_FIRST: UserAct = UserAct::Press {
    page: Page::Findings,
    card: 1,
    button: 1,
};

#[test]
fn a_click_is_a_press_and_a_release_on_the_same_control() {
    let mut bench = Bench::new(3);
    let first = bench.point(FIRST);
    assert_eq!(bench.ui.state.hover, Some(FIRST));
    let other = centre(bench.place(Target::Details(1)));

    assert!(bench.ui.press(first, bench.now));
    assert_eq!(bench.ui.state.pressed, Some(FIRST));
    bench.ui.pointer_moved(other);
    assert_eq!((bench.ui.state.pressed, bench.ui.state.hover), (None, None));
    bench.with(|ui, around| ui.release(other, around));
    assert!(bench.fake.acts.is_empty());
    assert_eq!(bench.ui.state.hover, Some(Target::Details(1)));

    // Another window takes the mouse.
    bench.ui.press(other, bench.now);
    bench.ui.cancel();
    bench.with(|ui, around| ui.release(other, around));
    assert!(bench.fake.acts.is_empty());

    bench.click_at(first);
    assert_eq!(bench.fake.acts, [PRESS_FIRST]);
    // A click does not show the ring.
    assert_eq!(bench.ui.state.focus, None);
}

#[test]
fn a_button_that_is_off_takes_nothing() {
    let mut bench = Bench::new(1);
    bench.click(Target::Button { card: 1, button: 2 });
    assert_eq!(bench.ui.state.hover, None);
    assert!(bench.fake.acts.is_empty());
}

#[test]
fn tab_goes_through_every_button_in_view_and_around() {
    let mut bench = Bench::new(4);
    let controls = bench.ui.layout.controls(&State::default());
    let usable: Vec<_> = controls
        .into_iter()
        .filter_map(|(target, _, enabled)| enabled.then_some(target))
        .collect();
    for forward in [true, false] {
        let key = if forward { Key::Next } else { Key::Previous };
        let mut seen = Vec::new();
        bench.ui.focus = None;
        for _ in 0..usable.len() {
            bench.key(key);
            let focus = bench.ui.state.focus.unwrap();
            let place = bench.place(focus);
            let area = if focus.floats() {
                Rect::new(0.0, 0.0, WIDTH, m::TOP)
            } else {
                bench.ui.layout.viewport
            };
            assert!(place.top >= area.top && place.bottom <= area.bottom);
            seen.push(focus);
        }
        if !forward {
            seen.reverse();
        }
        assert_eq!(seen, usable);
    }
    // Around the end.
    bench.key(Key::Previous);
    assert_eq!(bench.ui.state.focus, usable.last().copied());
}

#[test]
fn enter_opens_and_escape_closes_the_card() {
    let mut bench = Bench::new(3);
    bench.ui.focus_on(Target::Details(2));
    assert!(bench.key(Key::Press));
    assert!(bench.fake.cards[1].details.is_some());
    bench.key(Key::Next);
    assert!(bench.key(Key::Escape));
    assert!(bench.fake.cards[1].details.is_none());
    // Nothing is left to close: the key is not ours.
    assert!(!bench.key(Key::Escape));
    assert_eq!(bench.fake.acts.len(), 2);
}

#[test]
fn enter_never_presses_what_is_not_shown_as_chosen() {
    let mut bench = Bench::new(2);
    bench.key(Key::Press);
    bench.click(Target::Details(1));
    bench.wait(1000);
    bench.fake.acts.clear();
    bench.key(Key::Press);
    assert_eq!(bench.ui.state.focus, Some(Target::Details(1)));
    assert!(bench.fake.acts.is_empty());
    bench.key(Key::Press);
    assert_eq!(bench.fake.acts.len(), 1);
}

#[test]
fn the_tabs_and_the_settings_have_their_keys() {
    let mut bench = Bench::new(9);
    bench.key(Key::End);
    let end = bench.ui.state.scroll;
    assert!(end > 0.0);
    bench.key(Key::Tab(2));
    assert_eq!(bench.ui.page, Page::Quarantine);
    assert_eq!(bench.ui.state.scroll, 0.0);
    bench.key(Key::NextTab);
    assert_eq!(
        (bench.ui.page, bench.ui.state.scroll),
        (Page::Findings, end)
    );
    bench.key(Key::PreviousTab);
    assert_eq!(bench.ui.page, Page::Quarantine);
    bench.key(Key::Tab(7));
    assert_eq!(bench.ui.page, Page::Quarantine);

    bench.key(Key::Settings);
    assert_eq!(bench.ui.layout.selected_tab, None);
    bench.click(Target::Link(Page::Ignored));
    assert_eq!(bench.ui.page, Page::Ignored);
    bench.key(Key::Escape);
    assert_eq!(bench.ui.page, Page::Settings);
    bench.click(Target::Back);
    assert_eq!(bench.ui.page, Page::Quarantine);
}

#[test]
fn the_focus_goes_with_the_page() {
    let mut bench = Bench::new(1);
    bench.ui.focus_on(Target::Settings);
    bench.key(Key::Press);
    assert_eq!(bench.ui.state.focus, Some(Target::Settings));
    bench.ui.focus_on(Target::Link(Page::Ignored));
    bench.key(Key::Press);
    assert_eq!(bench.ui.state.focus, Some(Target::Back));
    bench.key(Key::Press);
    assert_eq!(bench.ui.state.focus, Some(Target::Link(Page::Ignored)));
    bench.key(Key::Escape);
    assert_eq!(bench.ui.state.focus, Some(Target::Settings));
}

#[test]
fn settings_are_changed_from_what_is_shown() {
    let mut bench = Bench::new(0);
    bench.key(Key::Settings);
    bench.fake.acts.clear();
    let setting = Setting::ObserveOnly;
    bench.click(Target::Switch(setting));
    bench.click(Target::Switch(setting));
    bench.click(Target::Switch(Setting::YaraRules));
    let theme = Setting::Theme;
    bench.click(Target::Choice {
        setting: theme,
        option: 2,
    });
    let expected = [
        UserAct::Switch { setting, on: true },
        UserAct::Switch { setting, on: false },
        UserAct::Choose {
            setting: theme,
            option: 2,
        },
    ];
    assert_eq!(bench.fake.acts, expected);
}

#[test]
fn scrolling_stops_at_both_ends() {
    let mut bench = Bench::new(9);
    let most = bench.ui.layout.max_scroll;
    for (key, expected) in [
        (Key::Up, 0.0),
        (Key::Down, STEP),
        (Key::Home, 0.0),
        (Key::PageDown, bench.ui.layout.viewport.height() - STEP),
        (Key::PageUp, 0.0),
        (Key::End, most),
        (Key::PageDown, most),
    ] {
        bench.key(key);
        assert_eq!(bench.ui.state.scroll, expected, "{key:?}");
    }
    bench.key(Key::Home);
    // A precise touchpad sends parts of a notch.
    for _ in 0..12 {
        bench.ui.wheel(-10, Some(3));
    }
    assert!((bench.ui.state.scroll - 3.0 * m::LINE).abs() < 0.01);
    bench.ui.wheel(i16::MIN, Some(u32::MAX - 1));
    assert_eq!(bench.ui.state.scroll, most);
    bench.ui.wheel(i16::MAX, None);
    assert_eq!(bench.ui.state.scroll, 0.0);
}

#[test]
fn the_scrollbar_follows_the_mouse_from_where_it_is_held() {
    let mut bench = Bench::new(9);
    let bar = bench.ui.layout.scrollbar(0.0).unwrap();
    let held = Point {
        x: bar.thumb.right - 2.0,
        y: bar.thumb.top + 5.0,
    };
    assert!(bench.ui.press(held, bench.now));
    assert_eq!(bench.ui.state.scroll, 0.0);
    let far = Point { x: 10.0, y: 9999.0 };
    bench.ui.pointer_moved(far);
    assert_eq!(bench.ui.state.scroll, bench.ui.layout.max_scroll);
    bench.ui.pointer_moved(held);
    assert_eq!(bench.ui.state.scroll, 0.0);
    bench.with(|ui, around| ui.release(held, around));
    bench.ui.pointer_moved(far);
    assert_eq!(bench.ui.state.scroll, 0.0);
}

/// A new finding arrives first while the user is about to press a button.
#[test]
fn what_is_under_the_mouse_stays_there() {
    let mut bench = Bench::new(6);
    bench.fake.act(UserAct::Card {
        page: Page::Findings,
        card: 1,
        open: true,
    });
    bench.news();
    let before = bench.point(FIRST);
    bench.fake.acts.clear();
    for id in 50..53 {
        bench.fake.cards.insert(0, card(id, "new.exe"));
        bench.fake.cards[id as usize - 49].summary.push_str("More.");
        bench.news();
        assert_eq!(bench.ui.state.hover, Some(FIRST));
        assert_eq!(centre(bench.place(FIRST)), before);
    }
    assert!(bench.fake.cards[3].details.is_some());
    bench.click_at(before);
    assert_eq!(bench.fake.acts, [PRESS_FIRST]);
}

#[test]
fn at_the_top_with_the_mouse_elsewhere_a_new_card_is_seen() {
    let mut bench = Bench::new(6);
    bench.fake.cards.insert(0, card(50, "new.exe"));
    bench.news();
    assert_eq!(bench.ui.state.scroll, 0.0);

    // Scrolled down, the page stays where the user reads.
    bench.key(Key::PageDown);
    let place = bench.place(Target::Details(2));
    bench.fake.cards.insert(0, card(51, "new.exe"));
    bench.news();
    assert_eq!(bench.place(Target::Details(2)), place);
}

#[test]
fn a_click_meant_for_a_card_that_went_away_does_not_reach_the_next() {
    let mut bench = Bench::new(6);
    let point = bench.point(FIRST);
    bench.click_at(point);
    assert_eq!(bench.fake.acts, [PRESS_FIRST]);
    // The next card took its place under the mouse: a double click must not press it.
    let next = Target::Button { card: 2, button: 1 };
    assert_eq!(bench.ui.state.hover, Some(next));
    bench.wait(150);
    bench.click_at(point);
    assert_eq!(bench.fake.acts.len(), 1);
    bench.wait(500);
    bench.click_at(point);
    assert_eq!(bench.fake.acts.len(), 2);

    // The same with the keyboard.
    let mut bench = Bench::new(6);
    bench.ui.focus_on(FIRST);
    bench.key(Key::Press);
    bench.wait(100);
    bench.key(Key::Press);
    assert_eq!(bench.fake.acts, [PRESS_FIRST]);
    assert!(bench.ui.state.focus.is_some());
}

#[test]
fn a_control_that_changes_under_a_held_button_is_not_pressed() {
    let mut bench = Bench::new(2);
    let point = bench.point(FIRST);
    bench.ui.press(point, bench.now);
    bench.fake.cards.remove(0);
    bench.news();
    bench.with(|ui, around| ui.release(point, around));
    assert!(bench.fake.acts.is_empty());

    let point = bench.point(Target::Button { card: 2, button: 1 });
    bench.wait(1000);
    bench.ui.press(point, bench.now);
    bench.fake.cards[0].buttons[0].off = Some("Too late.".into());
    bench.news();
    bench.with(|ui, around| ui.release(point, around));
    assert!(bench.fake.acts.is_empty());
}

#[test]
fn a_list_that_shrinks_under_the_scroll_shows_its_end() {
    let mut bench = Bench::new(40);
    bench.key(Key::End);
    bench.ui.focus_on(Target::Details(40));
    bench.fake.cards.truncate(3);
    bench.news();
    let state = &bench.ui.state;
    assert_eq!(state.scroll, bench.ui.layout.max_scroll);
    assert!(state.focus.is_some_and(|focus| bench.ui.usable(focus)));

    bench.fake.cards.clear();
    bench.news();
    assert_eq!(bench.ui.state.scroll, 0.0);
    assert!(bench.ui.usable(bench.ui.focus.unwrap()));
}

#[test]
fn things_slide_only_for_their_time_and_only_with_motion() {
    let mut bench = Bench::new(3);
    bench.key(Key::Tab(1));
    bench.click(Target::Tab(Page::Findings));
    bench.click(Target::Details(1));
    assert!(!bench.ui.animating());
    bench.key(Key::Escape);

    bench.motion = true;
    let below = bench.place(Target::Details(2)).top;
    bench.click(Target::Details(1));
    assert!(bench.ui.animating());
    assert_eq!(bench.place(Target::Details(2)).top, below);
    bench.wait(80);
    assert!(bench.ui.animate(bench.now, true));
    let halfway = bench.place(Target::Details(2)).top;
    bench.wait(81);
    assert!(!bench.ui.animate(bench.now, true));
    assert!(below < halfway && halfway < bench.place(Target::Details(2)).top);
    assert_eq!(bench.ui.state.opening, None);

    bench.key(Key::Tab(2));
    let from = bench.ui.layout.tabs[0].rect;
    assert_eq!(bench.ui.state.lens.map(|lens| lens.left), Some(from.left));
    // The rest is shown at once when Windows asks for no animations.
    assert!(!bench.ui.animate(bench.now, false));
    assert_eq!(bench.ui.state.lens, None);
}

#[test]
fn nothing_is_drawn_when_nothing_changes() {
    let mut bench = Bench::new(3);
    assert!(bench.ui.take_changes());
    bench.news();
    bench.ui.pointer_moved(Point { x: 1.0, y: 300.0 });
    bench.ui.pointer_moved(Point { x: 2.0, y: 300.0 });
    bench.key(Key::Up);
    assert!(!bench.ui.take_changes());
    bench.point(FIRST);
    assert!(bench.ui.take_changes());
}

fn find(bench: &mut Bench, number: u64) {
    let goal = Goal::finding(number).unwrap();
    bench.with(|ui, around| ui.open(goal, around));
}

/// Where the top of the card is, from the top of the content.
fn top_of(bench: &Bench, card: u64) -> f32 {
    let mut blocks = bench.ui.layout.blocks.iter();
    let block = blocks.find(|block| block.card == Some(card)).unwrap();
    block.top - bench.ui.state.scroll - bench.ui.layout.viewport.top
}

#[test]
fn opening_on_a_finding_shows_its_card_open() {
    let mut bench = Bench::new(30);
    bench.key(Key::Settings);
    find(&mut bench, 20);
    assert_eq!(bench.ui.page, Page::Findings);
    assert!(bench.fake.cards[19].details.is_some());
    assert_eq!(top_of(&bench, 20), m::GAP / 2.0);

    // It comes under the mouse by itself: a click meant for something else does nothing.
    let point = bench.point(Target::Details(20));
    bench.ui.wheel(120, None);
    bench.wait(1000);
    find(&mut bench, 20);
    assert_eq!(top_of(&bench, 20), m::GAP / 2.0);
    let acts = bench.fake.acts.len();
    assert_eq!(bench.ui.under(), Some(Target::Details(20)));
    bench.click_at(point);
    assert_eq!(bench.fake.acts.len(), acts);
    bench.wait(1000);
    bench.click_at(point);
    assert_eq!(bench.fake.acts.len(), acts + 1);
}

#[test]
fn a_finding_that_is_still_to_be_read_is_waited_for() {
    let mut bench = Bench::new(30);
    let late = std::mem::take(&mut bench.fake.cards);
    bench.news();
    find(&mut bench, 20);
    bench.fake.cards = late.clone();
    bench.news();
    assert_eq!(top_of(&bench, 20), m::GAP / 2.0);

    // Not once the user went on to something else.
    bench.fake.cards.clear();
    bench.news();
    find(&mut bench, 20);
    bench.key(Key::Down);
    bench.fake.cards = late;
    bench.news();
    assert_eq!(bench.ui.state.scroll, 0.0);
}

#[test]
fn a_number_without_a_finding_changes_nothing() {
    let mut bench = Bench::new(3);
    let scroll = bench.ui.state.scroll;
    find(&mut bench, 999);
    bench.with(|ui, around| ui.open(Goal::Front, around));
    assert_eq!(bench.ui.page, Page::Findings);
    assert_eq!(bench.ui.state.scroll, scroll);
    bench.with(|ui, around| ui.open(Goal::Settings, around));
    assert_eq!(bench.ui.page, Page::Settings);
}
