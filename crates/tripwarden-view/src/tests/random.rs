//! Many things in an order that nobody chose. The bench looks after every one of them: a redraw
//! comes exactly when something shown has changed, and no limit is passed.

use tripwarden_core::Level;
use tripwarden_protocol::{CheckOutcome, State};

use super::service::{Service, exclusion, remove_exclusion};
use super::*;

/// The same numbers every time.
struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % 1_000_003).unwrap() % sides
    }

    fn pick<T: Clone>(&mut self, from: &[T]) -> Option<T> {
        (!from.is_empty()).then(|| from[self.roll(from.len())].clone())
    }
}

const LEVELS: [Level; 3] = [Level::Info, Level::Review, Level::High];

/// Every act that a button on the screen offers.
fn acts(model: &Model) -> Vec<UserAct> {
    let view = model.findings();
    let mut buttons: Vec<Button> = Vec::new();
    buttons.extend(model.status().check.button);
    buttons.extend(view.more.button);
    for card in [view.main, view.information.cards, view.closed.cards].concat() {
        buttons.extend(card.buttons);
        if let Some(details) = card.details {
            buttons.extend(details.again);
            buttons.extend(details.actions.into_iter().map(|action| action.button));
        }
    }
    buttons
        .into_iter()
        .filter_map(|button| button.press.ok())
        .collect()
}

fn step(bench: &mut Bench, dice: &mut Dice, ids: &mut Vec<u64>) {
    let tabs = [
        Tab::Findings,
        Tab::Findings,
        Tab::History,
        Tab::Ignored,
        Tab::Settings,
    ];
    match dice.roll(22) {
        0..=2 => {
            let level = LEVELS[dice.roll(3)];
            let id = bench.service.add(level, bench.now);
            ids.push(id);
            if bench.up {
                bench.news(bench.service.news(id));
            }
        }
        3..=6 => {
            let Some(id) = dice.pick(ids) else {
                return;
            };
            let what = dice.roll(5);
            let level = LEVELS[dice.roll(3)];
            let news = bench.service.change(id, |view| match what {
                0 => view.state = State::Resolved,
                1 => view.state = State::Open,
                2 => view.finding.level = level,
                3 => view.finding.clues.push(exclusion(".scr", START)),
                _ => view.finding.actions.push(remove_exclusion(".scr")),
            });
            if bench.up {
                bench.news(news);
            }
        }
        7..=11 => {
            if let Some(act) = dice.pick(&acts(&bench.model)) {
                bench.user(act);
            }
        }
        12 => bench.show(tabs[dice.roll(5)]),
        13 => bench.user(UserAct::ShowInformation(dice.roll(2) == 0)),
        14 => bench.user(UserAct::ShowClosed(dice.roll(2) == 0)),
        15 => {
            if bench.up {
                bench.held = false;
                bench.drop(Lost::Dropped);
            }
        }
        16 => {
            bench.held = dice.roll(2) == 0;
            if !bench.held {
                bench.answer_held();
            }
        }
        17 => {
            let first = Input::Decisions {
                possible: dice.roll(4) > 0,
            };
            bench.input(first);
            bench.input(Input::DecisionOver);
        }
        18 => {
            let languages = [Language::Italian, Language::English];
            bench.input(Input::Reader(context(languages[dice.roll(2)])));
        }
        19 => {
            bench.service.settings.observe_only = dice.roll(2) == 0;
            bench.service.lost_events = u64::try_from(dice.roll(3)).unwrap();
            if bench.service.check.is_some() && bench.up {
                let news = bench.service.end_check(CheckOutcome::Complete);
                bench.news(news);
            } else if bench.up {
                bench.input(Input::News(News::Status(bench.service.status())));
            }
        }
        _ => {
            let waits = [100, SECOND, 5 * SECOND, 40 * SECOND, 5 * 3_600 * SECOND];
            bench.wait(waits[dice.roll(5)]);
        }
    }
}

#[test]
fn whatever_happens_the_window_ends_up_showing_what_the_service_has() {
    for seed in 1..=60 {
        let mut dice = Dice(seed * 7_919);
        let mut bench = Bench::new(Kind::Window);
        let mut ids = Vec::new();
        bench.input(Input::Woken);
        for _ in 0..250 {
            step(&mut bench, &mut dice, &mut ids);
        }
        bench.answer_held();
        bench.wait(120 * SECOND);
        assert!(bench.up);
        bench.show(Tab::Settings);
        bench.show(Tab::Findings);
        bench.wait(10 * SECOND);

        let mut main = bench.main();
        main.sort_unstable();
        let mut open = bench.service.open(Level::High);
        open.extend(bench.service.open(Level::Review));
        open.sort_unstable();
        assert_eq!(main, open, "seed {seed}");
        for card in bench.model.findings().main {
            let known = bench.service.summary(card.id);
            assert_eq!((card.revision, card.level), (known.revision, known.level));
            let Some(details) = card.details else {
                continue;
            };
            assert_eq!(details.note, None, "seed {seed}");
            for button in details.actions.iter().map(|action| &action.button) {
                if let Ok(UserAct::Decide(Decision::Act { revision, .. })) = &button.press {
                    assert_eq!(*revision, known.revision, "seed {seed}");
                }
            }
        }
        let texts = crate::decision_tests::texts(&screen(&bench.model));
        assert!(
            texts
                .iter()
                .all(|text| !text.is_empty() && !text.contains('{'))
        );
    }
}

#[test]
fn whatever_happens_the_icon_tells_of_every_high_risk_and_not_too_often() {
    for seed in 1..=60 {
        let mut dice = Dice(seed * 104_729);
        let mut bench = Bench::with(Kind::Tray, Service::new());
        let mut ids = Vec::new();
        bench.input(Input::Woken);
        for _ in 0..250 {
            step(&mut bench, &mut dice, &mut ids);
        }
        bench.answer_held();
        bench.wait(300 * SECOND);
        let times: Vec<i64> = bench.alerts.iter().map(|(at, _)| *at).collect();
        assert!(times.windows(2).all(|two| two[1] - two[0] >= 60 * SECOND));
        // One more is told: nothing has stopped.
        let before = bench.alerts.len();
        let id = bench.service.add(Level::High, bench.now);
        bench.news(bench.service.news(id));
        assert_eq!(bench.alerts.len(), before + 1, "seed {seed}");
        assert_eq!(bench.alerts[before].1.finding, Some(id));
        let sent = bench.sent.len();
        bench.wait(3_600 * SECOND);
        assert_eq!((bench.alerts.len(), bench.sent.len()), (before + 1, sent));
    }
}
