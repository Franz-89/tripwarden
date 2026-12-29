//! Text from the PC made safe to show, whole or with its middle left out.

use tripwarden_explain::clean;

use crate::words::{Marks, fill};

/// The most characters shown of a command line.
pub(crate) const COMMAND_CHARS: usize = 2_000;
/// Longer runs of spaces are counted instead of shown: they could push what follows out of sight.
const SPACES: usize = 8;

/// `text` on one line, cleaned, with long runs of spaces counted. Over `max` characters, a run
/// being one, the middle is left out, and how much of it is said.
pub(crate) fn showable(text: &str, max: usize, marks: &Marks) -> String {
    let text = clean(text, usize::MAX);
    let mut pieces = Vec::new();
    let mut rest = text.as_str();
    while let Some(first) = rest.chars().next() {
        let run = &rest[..rest.len() - rest.trim_start().len()];
        let size = if is_long(run) {
            run.len()
        } else {
            first.len_utf8()
        };
        let (piece, after) = rest.split_at(size);
        pieces.push(piece);
        rest = after;
    }

    let written = |pieces: &[&str]| -> String {
        let mut out = String::new();
        for piece in pieces {
            if is_long(piece) {
                out.push_str(&counted(&marks.spaces, &[piece]));
            } else {
                out.push_str(piece);
            }
        }
        out
    };
    if pieces.len() <= max {
        return written(&pieces);
    }
    let (head, rest) = pieces.split_at(max - max / 4);
    let (middle, tail) = rest.split_at(rest.len() - max / 4);
    written(head) + &counted(&marks.left_out, middle) + &written(tail)
}

/// Whether a piece is a run of spaces to count: every other one is a single character.
fn is_long(piece: &str) -> bool {
    piece.chars().nth(SPACES).is_some()
}

fn counted(mark: &str, pieces: &[&str]) -> String {
    let count: usize = pieces.iter().map(|piece| piece.chars().count()).sum();
    fill(mark, &[("count", &count.to_string())])
}

#[cfg(test)]
mod tests {
    use tripwarden_explain::Language;

    use super::*;
    use crate::words::words;

    fn shown(text: &str, max: usize) -> String {
        showable(text, max, &words(Language::English).marks)
    }

    #[test]
    fn a_name_is_whole_however_long() {
        let long = format!(r"C:\{}\end.exe", "a".repeat(40_000));
        assert_eq!(shown(&long, usize::MAX), long);
        assert_eq!(shown("", usize::MAX), "");
        assert_eq!(
            shown("a\u{202e}fdp.exe\nb", usize::MAX),
            "a\u{fffd}fdp.exe b"
        );
    }

    #[test]
    fn spaces_cannot_push_the_end_out_of_sight() {
        assert_eq!(shown("a        b", usize::MAX), "a        b");
        assert_eq!(shown("a         b", usize::MAX), "a[9 spaces]b");
        // Every kind of space, mixed with line breaks.
        for space in ["\u{a0}", "\u{3000}", " \n", "\u{2003}\t"] {
            let text = format!("a.txt{}.exe", space.repeat(50));
            let count = 50 * space.chars().count();
            assert_eq!(
                shown(&text, usize::MAX),
                format!("a.txt[{count} spaces].exe")
            );
        }
    }

    #[test]
    fn a_long_command_loses_its_middle_and_says_how_much() {
        assert_eq!(shown(&"x".repeat(100), 100), "x".repeat(100));
        let text = "a".repeat(80) + &"b".repeat(900) + &"c".repeat(20);
        let expected =
            "a".repeat(75) + " [... 900 characters left out ...] bbbbb" + &"c".repeat(20);
        assert_eq!(shown(&text, 100), expected);
        // What is left out is counted as it was, also where it was spaces.
        let text = "a".repeat(80) + &" ".repeat(900) + &"c".repeat(100);
        assert!(shown(&text, 100).contains("[... 980 characters left out ...]"));
    }
}
