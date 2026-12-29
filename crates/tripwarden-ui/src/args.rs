//! What the program is asked to do. Numbers and a few known words are the only things that are
//! ever passed on the command line, and one number between two copies of the program.
use crate::ask::DECIDE;
use std::{ffi::OsString, num::NonZeroU64};
use tripwarden_view::Decision;

/// What to show when the window opens or comes back to the front.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Goal {
    /// The window as it is.
    Front,
    Settings,
    Finding(NonZeroU64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mode {
    Window(Goal),
    Tray,
    /// Asks for this decision, as an administrator.
    Decide(Decision),
}

const FINDING: &str = "--finding";
/// Findings are counted one by one from 1: a greater number is not one of them.
const LAST: u64 = i64::MAX as u64;
/// No decision has more words than this.
const WORDS: usize = 8;

impl Goal {
    /// `None` when no finding can have this number.
    pub fn finding(number: u64) -> Option<Self> {
        let number = NonZeroU64::new(number).filter(|number| number.get() <= LAST)?;
        Some(Self::Finding(number))
    }

    /// No finding has the number 0, which stands for the settings.
    pub(crate) fn from_number(number: u64) -> Option<Self> {
        if number == 0 {
            Some(Self::Settings)
        } else {
            Self::finding(number)
        }
    }

    pub(crate) fn number(self) -> Option<u64> {
        match self {
            Self::Front => None,
            Self::Settings => Some(0),
            Self::Finding(number) => Some(number.get()),
        }
    }

    /// The arguments that [`parse`] reads as this.
    pub(crate) fn arguments(self) -> Vec<String> {
        let number = self.number();
        number.map_or_else(Vec::new, |number| vec![FINDING.into(), number.to_string()])
    }
}

/// `None` when the arguments, without the name of the program, are not exactly ones it knows.
pub fn parse(arguments: impl IntoIterator<Item = OsString>) -> Option<Mode> {
    // Text that is not Unicode is none of ours.
    let given = arguments.into_iter().take(WORDS + 2);
    let given: Vec<String> = given
        .map(OsString::into_string)
        .collect::<Result<_, _>>()
        .ok()?;
    let words: Vec<&str> = given.iter().map(String::as_str).collect();
    match words[..] {
        [] => Some(Mode::Window(Goal::Front)),
        ["--tray"] => Some(Mode::Tray),
        [FINDING, number] => {
            // `parse` alone also takes a plus sign.
            let digits = number.bytes().all(|byte| byte.is_ascii_digit());
            let number = number.parse().ok().filter(|_| digits)?;
            Goal::from_number(number).map(Mode::Window)
        }
        [DECIDE, ..] => Decision::from_args(&given[1..]).map(Mode::Decide),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::ffi::OsStringExt;

    fn read(arguments: &[&str]) -> Option<Mode> {
        parse(arguments.iter().map(Into::into))
    }

    #[test]
    fn only_the_known_arguments_are_read() {
        let finding = |number| Goal::finding(number).map(Mode::Window);
        assert_eq!(read(&[]), Some(Mode::Window(Goal::Front)));
        assert_eq!(read(&["--tray"]), Some(Mode::Tray));
        assert_eq!(read(&["--finding", "7"]), finding(7));
        assert_eq!(read(&["--finding", "9223372036854775807"]), finding(LAST));
        assert_eq!(
            read(&["--finding", "0"]),
            Some(Mode::Window(Goal::Settings))
        );
        for refused in [
            &[""][..],
            &["--finding"],
            &["--finding", ""],
            &["--finding", "-1"],
            &["--finding", "+1"],
            &["--finding", " 1"],
            &["--finding", "1.0"],
            &["--finding", "9223372036854775808"],
            &["--finding", "99999999999999999999999"],
            &["--finding", "1", "2"],
            &["--finding", "1", "--tray"],
            &["--finding=1"],
            &["--tray", "--tray"],
            &["--TRAY"],
            &["--decide"],
            &["--decide", "act"],
            &["--decide", "act", "12", "7", ""],
            &["--decide", "act", "12", "7", "1,2", "3"],
            &["--decide", "act", "012", "7", "1,2"],
            &["--decide", "restore", "1", "--pipe", "x"],
            &["--tray", "--decide", "restore", "1"],
            &["restore", "1"],
            &["--help"],
            &["7"],
        ] {
            assert_eq!(read(refused), None, "{refused:?}");
        }
        let act = Decision::Act {
            finding: 12,
            revision: 7,
            actions: vec![0, 1],
        };
        let words = ["--decide", "act", "12", "7", "1,2"];
        assert_eq!(read(&words), Some(Mode::Decide(act)));
        let broken = OsString::from_wide(&[0xd800]);
        assert_eq!(parse([broken.clone()]), None);
        assert_eq!(parse(["--tray".into(), broken]), None);
    }

    #[test]
    fn a_goal_survives_the_command_line_and_the_message() {
        let goals = [1, 41, LAST].map(|number| Goal::finding(number).unwrap());
        for goal in goals.into_iter().chain([Goal::Front, Goal::Settings]) {
            let arguments = goal.arguments().into_iter().map(Into::into);
            assert_eq!(parse(arguments), Some(Mode::Window(goal)));
            if let Some(number) = goal.number() {
                assert_eq!(Goal::from_number(number), Some(goal));
            }
        }
        assert_eq!(Goal::from_number(LAST + 1), None);
        assert_eq!(Goal::from_number(u64::MAX), None);
        assert_eq!(Goal::finding(0), None);
    }
}
