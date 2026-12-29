//! What the program is asked to do. A number is the only thing that is ever passed, on the
//! command line and between two copies of the program.
use std::{ffi::OsString, num::NonZeroU64};

/// What to show when the window opens or comes back to the front.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Goal {
    /// The window as it is.
    Front,
    Settings,
    Finding(NonZeroU64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Window(Goal),
    Tray,
}

const FINDING: &str = "--finding";
/// Findings are counted one by one from 1: a greater number is not one of them.
const LAST: u64 = i64::MAX as u64;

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
    let mut arguments = arguments.into_iter();
    let given = [arguments.next(), arguments.next(), arguments.next()];
    // Text that is not Unicode is none of ours.
    match given
        .each_ref()
        .map(|one| one.as_ref().map(|one| one.to_str()))
    {
        [None, ..] => Some(Mode::Window(Goal::Front)),
        [Some(Some("--tray")), None, _] => Some(Mode::Tray),
        [Some(Some(FINDING)), Some(Some(number)), None] => {
            // `parse` alone also takes a plus sign.
            let digits = number.bytes().all(|byte| byte.is_ascii_digit());
            let number = number.parse().ok().filter(|_| digits)?;
            Goal::from_number(number).map(Mode::Window)
        }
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
            &["--decide", "act", "12", "7", "1,2"],
            &["--help"],
            &["7"],
        ] {
            assert_eq!(read(refused), None, "{refused:?}");
        }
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
