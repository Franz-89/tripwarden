// From RustTaskManager, by the same author and under the same licence.
//! The menu of the icon, the one Windows draws.
use std::ptr::null;
use tripwarden_view::{Labels, Tone};
use windows_sys::Win32::{
    Foundation::{HWND, POINT},
    UI::WindowsAndMessaging::*,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Choice {
    Open,
    CheckNow,
    Settings,
    Close,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Line {
    Choice(&'static str, Choice),
    /// A choice that cannot be taken now, or a sentence.
    Grey(&'static str),
    Gap,
}

fn lines(state: Tone, labels: &Labels) -> [Line; 6] {
    [
        Line::Choice(labels.menu_open, Choice::Open),
        if state == Tone::Off {
            Line::Grey(labels.menu_check)
        } else {
            Line::Choice(labels.menu_check, Choice::CheckNow)
        },
        Line::Choice(labels.menu_settings, Choice::Settings),
        Line::Gap,
        Line::Choice(labels.menu_close, Choice::Close),
        Line::Grey(labels.menu_protection),
    ]
}

/// Shows the menu and waits for the choice; messages go on arriving meanwhile.
pub(super) fn choose(window: HWND, at: POINT, state: Tone, labels: &Labels) -> Option<Choice> {
    let lines = lines(state, labels);
    // SAFETY: The menu is live until it is destroyed here, and the labels are terminated. The
    // window has to be in front or the menu would not close when the user clicks elsewhere; the
    // empty message completes that, as Windows asks.
    let chosen = unsafe {
        let menu = CreatePopupMenu();
        for (id, line) in (1..).zip(lines) {
            let (flags, label) = match line {
                Line::Choice(label, _) => (MF_STRING, label),
                Line::Grey(label) => (MF_STRING | MF_GRAYED, label),
                Line::Gap => (MF_SEPARATOR, ""),
            };
            let label: Vec<u16> = label.encode_utf16().chain([0]).collect();
            AppendMenuW(menu, flags, id, label.as_ptr());
        }
        // The one that a click on the icon does.
        SetMenuDefaultItem(menu, 1, 0);
        SetForegroundWindow(window);
        let flags = TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON;
        let chosen = TrackPopupMenu(menu, flags, at.x, at.y, 0, window, null());
        PostMessageW(window, WM_NULL, 0, 0);
        DestroyMenu(menu);
        chosen
    };
    let index = usize::try_from(chosen).ok()?.checked_sub(1)?;
    match lines.get(index)? {
        Line::Choice(_, choice) => Some(*choice),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tripwarden_view::{Context, Kind, Language, Model, Timestamp};

    fn labels(language: Language) -> Labels {
        let reader = Context {
            user_name: String::new(),
            computer_name: String::new(),
            now: Timestamp(0),
            utc_offset_minutes: 0,
            language,
        };
        Model::new(Kind::Tray, reader).labels()
    }

    #[test]
    fn a_check_is_offered_only_when_something_answers() {
        let labels = labels(Language::Italian);
        for state in [Tone::Good, Tone::Attention, Tone::Bad, Tone::Off] {
            let lines = lines(state, &labels);
            let has = |choice| {
                let mut lines = lines.iter();
                lines.any(|line| matches!(line, Line::Choice(_, other) if *other == choice))
            };
            assert!([Choice::Open, Choice::Settings, Choice::Close].map(has) == [true; 3]);
            assert_eq!(has(Choice::CheckNow), state != Tone::Off);
            assert_eq!(lines[5], Line::Grey(labels.menu_protection));
        }
    }

    #[test]
    fn every_line_has_its_own_letter() {
        for language in [Language::Italian, Language::English] {
            let mut letters: Vec<char> = lines(Tone::Good, &labels(language))
                .iter()
                .filter_map(|line| match line {
                    Line::Choice(label, _) => label.split_once('&')?.1.chars().next(),
                    _ => None,
                })
                .map(|letter| letter.to_ascii_lowercase())
                .collect();
            assert_eq!(letters.len(), 4);
            letters.sort_unstable();
            letters.dedup();
            assert_eq!(letters.len(), 4, "{language:?}");
        }
    }
}
