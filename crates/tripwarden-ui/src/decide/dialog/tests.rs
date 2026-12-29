//! The rules, with no window and with a time that is only said.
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
    let rest = Duration::from_millis(1);
    assert_eq!(bench.dialog.too_soon(bench.now), Some(rest));
    bench.wait(1);
    assert_eq!(bench.dialog.too_soon(bench.now), None);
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
fn a_reader_confirms_only_when_a_click_would() {
    let mut bench = Bench::new(Stage::Asking(asked(100)));
    let serve = |bench: &mut Bench, act| bench.dialog.serve(act, bench.now);
    let press = Act::Press(Target::Confirm);
    assert_eq!(serve(&mut bench, press), Wish::Nothing);
    bench.wait(60_000);
    assert_eq!(serve(&mut bench, press), Wish::Nothing);
    serve(&mut bench, Act::Focus(Target::Confirm));
    assert_eq!(bench.dialog.state().focus, Some(Target::Cancel));
    // Down to the end: as with the keys, only what was then drawn counts.
    serve(&mut bench, Act::Scroll(f32::MAX));
    assert_eq!(serve(&mut bench, press), Wish::Nothing);
    bench.paint();
    bench.dialog.behind(bench.now);
    assert_eq!(serve(&mut bench, press), Wish::Nothing);
    bench.dialog.in_front(bench.now);
    bench.wait(699);
    assert_eq!(serve(&mut bench, press), Wish::Nothing);
    bench.wait(1);
    assert_eq!(serve(&mut bench, press), Wish::Confirm);
    assert_eq!(serve(&mut bench, Act::Press(Target::Cancel)), Wish::Leave);
}

#[test]
fn what_has_to_be_read_again_is_not_confirmed_before() {
    let mut bench = Bench::new(Stage::Asking(asked(100)));
    bench.key(Key::End);
    bench.paint();
    bench.key(Key::Home);
    bench.paint();
    bench.wait(1000);
    assert!(bench.can_confirm());
    bench.dialog.forget_reading(bench.now);
    bench.paint();
    assert_eq!(bench.click(Target::Confirm), Wish::Nothing);
    bench.key(Key::End);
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
    assert_eq!(dialog.state().focus, Some(Target::Cancel));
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
    let cancels = |bench: &Bench| bench.dialog.state().focus == Some(Target::Cancel);
    let mut bench = Bench::new(Stage::Asking(asked(1)));
    assert!(cancels(&bench));
    bench.wait(1000);
    assert!(cancels(&bench));
    // Neither the mouse over the button nor a press that ends elsewhere is on purpose.
    let point = centre(bench.dialog.sheet().button(Target::Confirm).unwrap());
    bench.dialog.press(point, bench.now);
    let away = Point { x: 1.0, y: 1.0 };
    assert_eq!(bench.dialog.release(away, bench.now), Wish::Nothing);
    assert!(cancels(&bench));
    for key in [Key::Next, Key::Previous] {
        bench.key(key);
        assert_eq!(bench.dialog.state().focus, Some(Target::Confirm));
        assert_eq!(bench.key(Key::Press), Wish::Confirm);
        bench.key(key);
        assert!(cancels(&bench));
    }
    // A window that comes back starts from the way out.
    bench.key(Key::Next);
    bench.dialog.in_front(bench.now);
    assert!(cancels(&bench));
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
fn nothing_is_confirmed_after_the_way_out() {
    let ways: [fn(&mut Bench) -> Wish; 4] = [
        |bench| bench.key(Key::Escape),
        |bench| bench.key(Key::Press),
        |bench| bench.click(Target::Cancel),
        |bench| {
            let now = bench.now;
            bench.dialog.serve(Act::Press(Target::Cancel), now)
        },
    ];
    for leave in ways {
        let mut bench = Bench::new(Stage::Asking(asked(1)));
        bench.wait(1000);
        assert!(bench.can_confirm());
        assert_eq!(leave(&mut bench), Wish::Leave);
        for _ in 0..2 {
            assert!(!bench.can_confirm());
            assert_eq!(bench.click(Target::Confirm), Wish::Nothing);
            bench.key(Key::Next);
            assert_ne!(bench.key(Key::Press), Wish::Confirm);
            let press = Act::Press(Target::Confirm);
            assert_eq!(bench.dialog.serve(press, bench.now), Wish::Nothing);
            // Nor when everything that it waits for happens again.
            let size = (600.0, 300.0);
            bench.dialog.resize(size, &mut Wide, bench.now).unwrap();
            bench.dialog.in_front(bench.now);
            bench.paint();
            bench.wait(60_000);
        }
    }

    // The button is held down with the mouse when the user leaves with the keyboard.
    let mut bench = Bench::new(Stage::Asking(asked(1)));
    bench.wait(1000);
    let point = centre(bench.dialog.sheet().button(Target::Confirm).unwrap());
    bench.dialog.press(point, bench.now);
    assert_eq!(bench.key(Key::Escape), Wish::Leave);
    assert_eq!(bench.dialog.release(point, bench.now), Wish::Nothing);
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
