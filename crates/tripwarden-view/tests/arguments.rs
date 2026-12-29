//! A decision on its way to the program that has it confirmed.

use tripwarden_protocol::{IgnoreTarget, Setting};
use tripwarden_view::Decision;

fn args(line: &str) -> Vec<String> {
    line.split(' ').map(Into::into).collect()
}

#[test]
fn each_decision_has_its_words() {
    let (finding, revision) = (12, 7);
    let cases = [
        (
            Decision::Act {
                finding,
                revision,
                actions: vec![0, 1],
            },
            "act 12 7 1,2",
        ),
        (Decision::Dismiss { finding, revision }, "dismiss 12 7"),
        (
            Decision::Ignore {
                finding,
                revision,
                clue: 2,
                target: IgnoreTarget::Item,
            },
            "ignore 12 7 3 item",
        ),
        (
            Decision::Ignore {
                finding,
                revision,
                clue: 0,
                target: IgnoreTarget::Folder,
            },
            "ignore 12 7 1 folder",
        ),
        (Decision::Unignore { item: 4 }, "unignore 4"),
        (
            Decision::Undo {
                run: 9,
                steps: vec![0, 1],
            },
            "undo 9 1,2",
        ),
        (Decision::Restore { item: 5 }, "restore 5"),
        (Decision::Delete { item: 5 }, "delete 5"),
        (
            Decision::Set(Setting::ObserveOnly(true)),
            "set observe-only on",
        ),
        (
            Decision::Set(Setting::FullScriptLogging(false)),
            "set full-script-logging off",
        ),
        (Decision::Set(Setting::HashLists(true)), "set hash-lists on"),
        (
            Decision::Set(Setting::YaraRules(false)),
            "set yara-rules off",
        ),
    ];
    for (decision, line) in cases {
        assert_eq!(decision.to_args(), args(line));
        assert_eq!(Decision::from_args(&args(line)), Some(decision), "{line}");
    }
}

/// Numbers that look random and are the same at each run.
struct Numbers(u64);

impl Numbers {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        // Small, middling and enormous ones.
        self.0 >> (self.0 % 64)
    }

    fn position(&mut self) -> u32 {
        u32::try_from(self.next() & u64::from(u32::MAX)).unwrap()
    }

    fn positions(&mut self) -> Vec<u32> {
        let count = 1 + self.next() % 150;
        let mut some: Vec<u32> = (0..count).map(|_| self.position()).collect();
        some.sort_unstable();
        some.dedup();
        some
    }
}

#[test]
fn what_is_written_is_read_back() {
    let mut n = Numbers(0x9e37_79b9_7f4a_7c15);
    for _ in 0..3_000 {
        let on = n.next().is_multiple_of(2);
        for decision in [
            Decision::Act {
                finding: n.next(),
                revision: n.next(),
                actions: n.positions(),
            },
            Decision::Dismiss {
                finding: n.next(),
                revision: n.next(),
            },
            Decision::Ignore {
                finding: n.next(),
                revision: n.next(),
                clue: n.position(),
                target: if on {
                    IgnoreTarget::Item
                } else {
                    IgnoreTarget::Folder
                },
            },
            Decision::Unignore { item: n.next() },
            Decision::Undo {
                run: n.next(),
                steps: n.positions(),
            },
            Decision::Restore { item: n.next() },
            Decision::Delete { item: n.next() },
            Decision::Set(Setting::YaraRules(on)),
        ] {
            let args = decision.to_args();
            let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || ",-".contains(c);
            assert!(args.iter().all(|arg| arg.chars().all(plain)), "{args:?}");
            assert_eq!(Decision::from_args(&args), Some(decision), "{args:?}");
        }
    }
}

#[test]
fn positions_are_written_once_and_in_order() {
    let decision = Decision::Undo {
        run: 1,
        steps: vec![4, 0, 4, 2],
    };
    assert_eq!(decision.to_args(), args("undo 1 1,3,5"));
}

#[test]
fn nothing_else_is_accepted() {
    for line in [
        "",
        "act",
        "act 12 7",
        "act 12 7 1,2 3",
        "act 12 7 ",
        "act 12 7 0",
        "act 12 7 01",
        "act 12 7 +1",
        "act 12 7 -1",
        "act 12 7 1,",
        "act 12 7 ,1",
        "act 12 7 1,,2",
        "act 12 7 1;2",
        "act 12 7 2,1",
        "act 12 7 1,1",
        "act 12 7 4294967297",
        "act 012 7 1",
        "act +12 7 1",
        "act 12 07 1",
        "act 12 -7 1",
        "act 18446744073709551616 7 1",
        "act \u{661} 7 1",
        "act a 7 1",
        "Act 12 7 1",
        "--decide act 12 7 1",
        "dismiss 12",
        "dismiss 12 7 1",
        "dismiss 0x12 7",
        "ignore 12 7 3",
        "ignore 12 7 0 item",
        "ignore 12 7 1,2 item",
        "ignore 12 7 3 Item",
        "ignore 12 7 3 file",
        "unignore",
        "unignore 4 4",
        "undo 9",
        "undo 9 all",
        "restore C:\\a.exe",
        "restore 5.0",
        "delete",
        "delete 5\n",
        "set",
        "set observe-only",
        "set observe-only true",
        "set observe-only ON",
        "set observe_only on",
        "set yara-rules on off",
        "stop",
    ] {
        assert_eq!(Decision::from_args(&args(line)), None, "{line:?}");
    }
    assert_eq!(Decision::from_args(&[]), None);
    let spaced = ["dismiss".to_owned(), " 12".to_owned(), "7".to_owned()];
    assert_eq!(Decision::from_args(&spaced), None);
}

#[test]
fn the_longest_one_fits_a_command_line_and_no_longer_one_is_accepted() {
    let most = u32::try_from(Decision::MAX_POSITIONS).unwrap();
    let act = |count: u32| Decision::Act {
        finding: u64::MAX,
        revision: u64::MAX,
        actions: (0..count).map(|less| u32::MAX - less).rev().collect(),
    };
    let args = act(most).to_args();
    assert!(args.join(" ").len() < 1_800);
    assert_eq!(Decision::from_args(&args), Some(act(most)));
    assert_eq!(Decision::from_args(&act(most + 1).to_args()), None);
    assert_eq!(Decision::from_args(&act(100_000).to_args()), None);
    assert_eq!(Decision::from_args(&act(0).to_args()), None);
}
