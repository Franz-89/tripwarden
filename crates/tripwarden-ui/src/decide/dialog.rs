//! What the mouse and the keyboard do in the window of a decision. It knows no window and is told
//! the time, so the rules that keep a decision from being confirmed by mistake can be tested.
use crate::{
    metrics::{self as m, Point},
    screen::{Content, Measure, Sheet, State, Target},
    ui::Key,
};
use std::time::{Duration, Instant};
use tripwarden_view::{Confirmation, Outcome};
use windows_core::Result;

/// For how long nothing can be confirmed after the window comes to the front: the click or the
/// key may have been meant for something else.
pub(super) const TOO_SOON: Duration = Duration::from_millis(700);
/// One press of an arrow key.
const STEP: f32 = 40.0;
/// One notch of the wheel, as Windows counts it.
const NOTCH: f32 = 120.0;

#[derive(Debug)]
pub(super) enum Stage {
    Asking(Confirmation),
    /// Confirmed: from here on closing the window stops nothing.
    Working(Confirmation),
    Over(Outcome),
}

/// What the user wants after an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Wish {
    Nothing,
    /// To have it done.
    Confirm,
    /// To close the window.
    Leave,
}

/// The words that neither a confirmation nor an outcome has.
#[derive(Clone, Copy, Debug)]
pub(super) struct Words {
    pub(super) working: &'static str,
    pub(super) close: &'static str,
}

pub(super) struct Dialog {
    stage: Stage,
    words: Words,
    size: (f32, f32),
    sheet: Sheet,
    state: State,
    /// As it was last drawn.
    drawn: Option<(State, bool)>,
    pointer: Option<Point>,
    pressed: Option<Target>,
    /// Where the scrollbar's thumb is held, from its top.
    grab: f32,
    /// When the window last came to the front; `None` while it is not known to be there.
    front: Option<Instant>,
    /// How far down what is on the screen is; `None` until this very content, at this size, got
    /// there.
    presented: Option<f32>,
    /// The last card was in sight, in a window that was there.
    read: bool,
}

impl Dialog {
    pub(super) fn new(
        stage: Stage,
        words: Words,
        size: (f32, f32),
        measure: &mut dyn Measure,
    ) -> Result<Self> {
        Ok(Self {
            sheet: sheet(&stage, words, size, measure)?,
            stage,
            words,
            size,
            state: at_first(),
            drawn: None,
            pointer: None,
            pressed: None,
            grab: 0.0,
            front: None,
            presented: None,
            read: false,
        })
    }

    pub(super) fn stage(&self) -> &Stage {
        &self.stage
    }

    pub(super) fn sheet(&self) -> &Sheet {
        &self.sheet
    }

    pub(super) fn state(&self) -> &State {
        &self.state
    }

    /// Whether it must be drawn again; it is taken as drawn.
    pub(super) fn take_changes(&mut self) -> bool {
        let now = (self.state, self.sheet.usable(Target::Confirm));
        self.drawn.replace(now) != Some(now)
    }

    pub(super) fn redraw(&mut self) {
        self.drawn = None;
    }

    pub(super) fn resize(
        &mut self,
        size: (f32, f32),
        measure: &mut dyn Measure,
        now: Instant,
    ) -> Result<()> {
        self.size = size;
        self.arrange(measure, now)
    }

    /// Goes on to `stage`, from its top and with nothing chosen but the way out.
    pub(super) fn go_on(
        &mut self,
        stage: Stage,
        measure: &mut dyn Measure,
        now: Instant,
    ) -> Result<()> {
        // The cards of a decision that was confirmed stay where they are.
        let scroll = match stage {
            Stage::Working(_) => self.state.scroll,
            _ => 0.0,
        };
        self.stage = stage;
        self.state = State {
            scroll,
            ..at_first()
        };
        self.pressed = None;
        self.read = false;
        self.arrange(measure, now)
    }

    /// The window shows what is here now.
    pub(super) fn presented(&mut self, now: Instant) {
        self.presented = Some(self.state.scroll);
        self.look(now);
    }

    /// Nobody can tell what the window shows.
    pub(super) fn not_presented(&mut self, now: Instant) {
        self.presented = None;
        self.look(now);
    }

    fn arrange(&mut self, measure: &mut dyn Measure, now: Instant) -> Result<()> {
        self.not_presented(now);
        self.sheet = sheet(&self.stage, self.words, self.size, measure)?;
        self.state.scroll = self.sheet.page().clamp_scroll(self.state.scroll);
        self.redraw();
        self.look(now);
        Ok(())
    }

    /// The window came to the front.
    pub(super) fn in_front(&mut self, now: Instant) {
        self.front = Some(now);
        self.state.focus = Some(Target::Cancel);
        self.pressed = None;
        self.look(now);
    }

    /// The window is not in front, or not yet.
    pub(super) fn behind(&mut self, now: Instant) {
        self.front = None;
        self.look(now);
    }

    pub(super) fn is_in_front(&self) -> bool {
        self.front.is_some()
    }

    /// Time went by, or something moved: whether it can be confirmed now, and what the mouse is
    /// over.
    pub(super) fn look(&mut self, now: Instant) {
        let at_the_end = |scroll| self.sheet.at_the_end(scroll);
        self.read |= self.front.is_some() && self.presented.is_some_and(at_the_end);
        let ready = self
            .front
            .is_some_and(|front| now.saturating_duration_since(front) >= TOO_SOON);
        let asking = matches!(&self.stage, Stage::Asking(asked) if asked.confirm.is_some());
        let known = self.read && self.presented.is_some();
        self.sheet.allow_confirming(asking && known && ready);
        let under = self.under();
        let held = self.pressed;
        self.state.hover = under.filter(|_| held.is_none() || held == under);
        self.state.pressed = held.filter(|_| held == under || held == Some(Target::Scrollbar));
    }

    fn under(&self) -> Option<Target> {
        self.sheet.hit(self.pointer?, &self.state)
    }

    pub(super) fn pointer_moved(&mut self, point: Point, now: Instant) {
        self.pointer = Some(point);
        if self.pressed == Some(Target::Scrollbar) {
            self.state.scroll = self.sheet.page().scroll_at(point.y - self.grab);
        }
        self.look(now);
    }

    pub(super) fn pointer_left(&mut self, now: Instant) {
        if self.pressed.is_none() {
            self.pointer = None;
        }
        self.look(now);
    }

    /// The mouse button goes down. Returns whether to follow the mouse outside the window.
    pub(super) fn press(&mut self, point: Point, now: Instant) -> bool {
        self.pointer = Some(point);
        self.look(now);
        self.pressed = self.under();
        if self.pressed == Some(Target::Scrollbar)
            && let Some(bar) = self.sheet.page().scrollbar(self.state.scroll)
        {
            self.grab = if bar.thumb.contains(point) {
                point.y - bar.thumb.top
            } else {
                bar.thumb.height() / 2.0
            };
        }
        self.pointer_moved(point, now);
        self.pressed.is_some()
    }

    /// The mouse button goes up: a click, when it is still over the same button.
    pub(super) fn release(&mut self, point: Point, now: Instant) -> Wish {
        self.pointer_moved(point, now);
        let pressed = self.pressed.take();
        let under = self.under();
        self.look(now);
        match pressed {
            Some(target) if under == pressed => self.activate(target),
            _ => Wish::Nothing,
        }
    }

    /// The mouse went to another window with its button down.
    pub(super) fn cancel_press(&mut self, now: Instant) {
        self.pressed = None;
        self.look(now);
    }

    fn activate(&self, target: Target) -> Wish {
        match target {
            Target::Cancel => Wish::Leave,
            Target::Confirm if self.sheet.usable(target) => Wish::Confirm,
            _ => Wish::Nothing,
        }
    }

    /// `lines` for each notch; `None` for a page.
    pub(super) fn wheel(&mut self, delta: i16, lines: Option<u32>, now: Instant) {
        let notch = match lines {
            Some(lines) => lines.min(100) as f32 * m::LINE,
            None => self.page_step(),
        };
        self.scroll_by(-f32::from(delta) / NOTCH * notch, now);
    }

    fn page_step(&self) -> f32 {
        (self.sheet.page().viewport.height() - STEP).max(STEP)
    }

    fn scroll_by(&mut self, amount: f32, now: Instant) {
        let scroll = self.state.scroll + amount;
        self.state.scroll = self.sheet.page().clamp_scroll(scroll);
        self.look(now);
    }

    pub(super) fn key(&mut self, key: Key, now: Instant) -> Wish {
        self.look(now);
        let most = self.sheet.page().max_scroll;
        match key {
            Key::Next => self.step(true),
            Key::Previous => self.step(false),
            Key::Press => {
                let focus = self.state.focus.unwrap_or(Target::Cancel);
                return self.activate(focus);
            }
            Key::Escape => return Wish::Leave,
            Key::Up => self.scroll_by(-STEP, now),
            Key::Down => self.scroll_by(STEP, now),
            Key::PageUp => self.scroll_by(-self.page_step(), now),
            Key::PageDown => self.scroll_by(self.page_step(), now),
            Key::Home => self.scroll_by(-most, now),
            Key::End => self.scroll_by(most, now),
            Key::Tab(_) | Key::NextTab | Key::PreviousTab | Key::Settings => {}
        }
        Wish::Nothing
    }

    /// Moves the focus to the next button that can be pressed, around the ends.
    fn step(&mut self, forward: bool) {
        let targets: Vec<_> = self.sheet.targets().collect();
        let focus = self.state.focus;
        let now = targets.iter().position(|target| Some(*target) == focus);
        let step = if forward { 1 } else { targets.len().max(1) - 1 };
        let next = now.map_or(0, |now| (now + step) % targets.len());
        self.state.focus = targets.get(next).copied();
    }
}

fn at_first() -> State {
    State {
        focus: Some(Target::Cancel),
        ..State::default()
    }
}

fn sheet(
    stage: &Stage,
    Words { working, close }: Words,
    (width, height): (f32, f32),
    measure: &mut dyn Measure,
) -> Result<Sheet> {
    let content = match stage {
        Stage::Asking(asked) => Content::Asking(asked),
        Stage::Working(asked) => Content::Working {
            asked,
            label: working,
            close,
        },
        Stage::Over(outcome) => Content::Over { outcome, close },
    };
    Sheet::new(&content, width, height, measure)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::tests::{Wide, centre};
    use tripwarden_view::{Item, Line, Tone};

    const WORDS: Words = Words {
        working: "Working",
        close: "Close",
    };

    struct Bench {
        dialog: Dialog,
        now: Instant,
    }

    impl Bench {
        /// In a window that has just come to the front.
        fn new(stage: Stage) -> Self {
            let mut dialog = Dialog::new(stage, WORDS, (500.0, 300.0), &mut Wide).unwrap();
            let now = Instant::now();
            dialog.in_front(now);
            dialog.presented(now);
            Self { dialog, now }
        }

        /// As the window does after every change.
        fn paint(&mut self) {
            self.dialog.presented(self.now);
        }

        fn wait(&mut self, milliseconds: u64) {
            self.now += Duration::from_millis(milliseconds);
            self.dialog.look(self.now);
        }

        fn key(&mut self, key: Key) -> Wish {
            self.dialog.key(key, self.now)
        }

        fn click(&mut self, target: Target) -> Wish {
            let point = centre(self.dialog.sheet().button(target).unwrap());
            self.dialog.press(point, self.now);
            self.dialog.release(point, self.now)
        }

        fn can_confirm(&self) -> bool {
            self.dialog.sheet().usable(Target::Confirm)
        }
    }

    fn asked(lines: usize) -> Confirmation {
        Confirmation {
            changed: None,
            title: "Do it?".into(),
            items: vec![Item {
                what: "Something".into(),
                lines: (0..lines)
                    .map(|_| Line {
                        label: "File".into(),
                        value: "x".into(),
                    })
                    .collect(),
            }],
            warnings: Vec::new(),
            confirm: Some("Go ahead".into()),
            refused: None,
            cancel: "Cancel".into(),
        }
    }

    fn outcome() -> Outcome {
        Outcome {
            tone: Tone::Good,
            title: "Done".into(),
            steps: Vec::new(),
            notes: Vec::new(),
        }
    }

    #[test]
    fn nothing_is_confirmed_in_the_first_moments() {
        let mut bench = Bench::new(Stage::Asking(asked(1)));
        for wait in [0, 300, 399] {
            bench.wait(wait);
            assert!(!bench.can_confirm());
            assert_eq!(bench.click(Target::Confirm), Wish::Nothing);
            bench.key(Key::Next);
            assert_eq!(bench.dialog.state().focus, Some(Target::Cancel));
        }
        bench.wait(1);
        assert!(bench.can_confirm());
        assert_eq!(bench.click(Target::Confirm), Wish::Confirm);

        // Back from another window: again.
        bench.dialog.behind(bench.now);
        bench.wait(5000);
        assert_eq!(bench.click(Target::Confirm), Wish::Nothing);
        bench.dialog.in_front(bench.now);
        assert_eq!(bench.click(Target::Confirm), Wish::Nothing);
        bench.wait(700);
        assert_eq!(bench.click(Target::Confirm), Wish::Confirm);
    }

    #[test]
    fn a_press_that_began_too_soon_is_not_a_click() {
        let mut bench = Bench::new(Stage::Asking(asked(1)));
        let point = centre(bench.dialog.sheet().button(Target::Confirm).unwrap());
        assert!(!bench.dialog.press(point, bench.now));
        bench.wait(5000);
        assert_eq!(bench.dialog.release(point, bench.now), Wish::Nothing);
    }

    #[test]
    fn a_long_one_is_confirmed_only_after_its_end_was_in_sight() {
        let mut bench = Bench::new(Stage::Asking(asked(100)));
        bench.wait(60_000);
        assert!(!bench.can_confirm());
        assert_eq!(bench.click(Target::Confirm), Wish::Nothing);
        for _ in 0..3 {
            bench.key(Key::PageDown);
            bench.paint();
            assert!(!bench.can_confirm());
        }
        bench.key(Key::End);
        // Not before the end is on the screen.
        assert!(!bench.can_confirm());
        bench.paint();
        assert!(bench.can_confirm());
        // It has been read: going back up does not take that away.
        bench.key(Key::Home);
        bench.paint();
        assert_eq!(bench.click(Target::Confirm), Wish::Confirm);
    }

    #[test]
    fn what_was_never_in_front_was_not_read() {
        let stage = Stage::Asking(asked(1));
        let mut dialog = Dialog::new(stage, WORDS, (500.0, 300.0), &mut Wide).unwrap();
        dialog.presented(Instant::now());
        dialog.look(Instant::now() + TOO_SOON * 10);
        assert!(!dialog.sheet().usable(Target::Confirm));
    }

    #[test]
    fn what_was_never_on_the_screen_is_not_confirmed() {
        let stage = Stage::Asking(asked(1));
        let mut dialog = Dialog::new(stage, WORDS, (500.0, 300.0), &mut Wide).unwrap();
        let mut now = Instant::now();
        dialog.in_front(now);
        now += TOO_SOON * 10;
        dialog.look(now);
        assert!(!dialog.sheet().usable(Target::Confirm));
        dialog.key(Key::Next, now);
        assert_eq!(dialog.key(Key::Press, now), Wish::Leave);
        dialog.presented(now);
        assert!(dialog.sheet().usable(Target::Confirm));

        // At another size it is another picture, and one that failed shows nothing.
        dialog.resize((600.0, 300.0), &mut Wide, now).unwrap();
        assert!(!dialog.sheet().usable(Target::Confirm));
        dialog.presented(now);
        assert!(dialog.sheet().usable(Target::Confirm));
        dialog.not_presented(now);
        assert!(!dialog.sheet().usable(Target::Confirm));
    }

    #[test]
    fn enter_cancels_until_the_focus_is_moved_on_purpose() {
        let mut bench = Bench::new(Stage::Asking(asked(1)));
        assert_eq!(bench.key(Key::Press), Wish::Leave);
        bench.wait(1000);
        assert_eq!(bench.key(Key::Press), Wish::Leave);
        // Neither the mouse over the button nor a press that ends elsewhere is on purpose.
        let point = centre(bench.dialog.sheet().button(Target::Confirm).unwrap());
        bench.dialog.press(point, bench.now);
        let away = Point { x: 1.0, y: 1.0 };
        assert_eq!(bench.dialog.release(away, bench.now), Wish::Nothing);
        assert_eq!(bench.key(Key::Press), Wish::Leave);
        for key in [Key::Next, Key::Previous] {
            bench.key(key);
            assert_eq!(bench.dialog.state().focus, Some(Target::Confirm));
            assert_eq!(bench.key(Key::Press), Wish::Confirm);
            bench.key(key);
            assert_eq!(bench.key(Key::Press), Wish::Leave);
        }
        // A window that comes back starts from the way out.
        bench.key(Key::Next);
        bench.dialog.in_front(bench.now);
        assert_eq!(bench.key(Key::Press), Wish::Leave);
    }

    #[test]
    fn escape_only_ever_leaves() {
        let mut bench = Bench::new(Stage::Asking(asked(1)));
        bench.wait(1000);
        bench.key(Key::Next);
        assert_eq!(bench.key(Key::Escape), Wish::Leave);
        for stage in [Stage::Working(asked(1)), Stage::Over(outcome())] {
            bench.dialog.go_on(stage, &mut Wide, bench.now).unwrap();
            assert_eq!(bench.key(Key::Escape), Wish::Leave);
        }
    }

    #[test]
    fn it_is_confirmed_only_once() {
        let mut bench = Bench::new(Stage::Asking(asked(1)));
        bench.wait(1000);
        bench.key(Key::Next);
        assert_eq!(bench.key(Key::Press), Wish::Confirm);
        let stage = Stage::Working(asked(1));
        bench.dialog.go_on(stage, &mut Wide, bench.now).unwrap();
        bench.wait(1000);
        assert!(!bench.can_confirm());
        assert_eq!(bench.click(Target::Confirm), Wish::Nothing);
        bench.key(Key::Next);
        assert_eq!(bench.key(Key::Press), Wish::Leave);
        let stage = Stage::Over(outcome());
        bench.dialog.go_on(stage, &mut Wide, bench.now).unwrap();
        assert!(bench.dialog.sheet().button(Target::Confirm).is_none());
        assert_eq!(bench.click(Target::Cancel), Wish::Leave);
    }

    #[test]
    fn what_cannot_be_done_has_only_the_way_out() {
        let refused = Confirmation {
            confirm: None,
            refused: Some("It is closed.".into()),
            ..asked(0)
        };
        let mut bench = Bench::new(Stage::Asking(refused));
        bench.wait(1000);
        assert!(!bench.can_confirm());
        bench.key(Key::Next);
        assert_eq!(bench.key(Key::Press), Wish::Leave);
    }
}
