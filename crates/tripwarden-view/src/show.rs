//! Text from the PC made safe to show, whole or with its middle left out.

use tripwarden_explain::clean;

use crate::words::{Marks, fill};

/// The most characters shown of a command line.
const COMMAND_CHARS: usize = 2_000;
/// Longer runs of spaces in a command are counted instead of shown: they could push what follows
/// out of sight.
const SPACES: usize = 8;
/// What stands between the parts of a path.
pub(crate) const SEPARATORS: [char; 2] = ['\\', '/'];

/// A name or a path on one line, cleaned. Only a single plain space inside a name is shown as it
/// is: more of them, those at an end of a name or of a folder, and characters that look like one,
/// are counted. Over `max` characters, counted spaces being one, the middle is left out, and how
/// much of it is said.
pub(crate) fn name(text: &str, max: usize, marks: &Marks) -> String {
    write(
        &pieces(text, |run, at_an_end| at_an_end || run != " "),
        max,
        marks,
    )
}

/// A command line on one line, cleaned, with only long runs of spaces counted. The middle of a
/// very long one is left out, and how much of it is said.
pub(crate) fn command(text: &str, marks: &Marks) -> String {
    let text = clean(text, usize::MAX);
    let pieces = pieces(&text, |run, _| run.chars().nth(SPACES).is_some());
    write(&pieces, COMMAND_CHARS, marks)
}

enum Piece {
    Char(char),
    /// So many spaces, to be counted.
    Spaces(usize),
}

/// The pieces of a text. `counted` says whether a run of spaces, which may be at an end of a part
/// of a path, is to be counted.
fn pieces(text: &str, counted: impl Fn(&str, bool) -> bool) -> Vec<Piece> {
    let mut pieces = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let (word, after) = rest.split_at(rest.find(char::is_whitespace).unwrap_or(rest.len()));
        pieces.extend(clean(word, usize::MAX).chars().map(Piece::Char));
        let (run, after) = after.split_at(after.len() - after.trim_start().len());
        let at_an_end = word.is_empty()
            || word.ends_with(SEPARATORS)
            || after.is_empty()
            || after.starts_with(SEPARATORS);
        if run.is_empty() {
            // The end of the text.
        } else if counted(run, at_an_end) {
            pieces.push(Piece::Spaces(run.chars().count()));
        } else {
            pieces.extend(run.chars().map(Piece::Char));
        }
        rest = after;
    }
    pieces
}

fn write(pieces: &[Piece], max: usize, marks: &Marks) -> String {
    let written = |pieces: &[Piece]| -> String {
        let mut out = String::new();
        for piece in pieces {
            match piece {
                Piece::Char(c) => out.push(*c),
                Piece::Spaces(count) => out.push_str(&marks.spaces.of(*count as u64)),
            }
        }
        out
    };
    if pieces.len() <= max {
        return written(pieces);
    }
    let (head, rest) = pieces.split_at(max - max / 4);
    let (middle, tail) = rest.split_at(rest.len() - max / 4);
    let left_out: usize = middle
        .iter()
        .map(|piece| match piece {
            Piece::Char(_) => 1,
            Piece::Spaces(count) => *count,
        })
        .sum();
    let left_out = fill(&marks.left_out, &[("count", &left_out.to_string())]);
    written(head) + &left_out + &written(tail)
}

#[cfg(test)]
mod tests {
    use tripwarden_explain::Language;

    use crate::words::words;

    fn name(text: &str, max: usize) -> String {
        super::name(text, max, &words(Language::English).marks)
    }

    fn command(text: &str) -> String {
        super::command(text, &words(Language::English).marks)
    }

    #[test]
    fn a_name_is_whole_however_long() {
        let long = format!(r"C:\{}\end.exe", "a".repeat(40_000));
        assert_eq!(name(&long, usize::MAX), long);
        assert_eq!(name("", usize::MAX), "");
        assert_eq!(name("a\u{202e}fdp.exe", usize::MAX), "a\u{fffd}fdp.exe");
    }

    #[test]
    fn every_odd_space_in_a_path_is_seen() {
        for (path, shown) in [
            (
                r"C:\Program Files\My App\a b.exe",
                r"C:\Program Files\My App\a b.exe",
            ),
            ("fattura.pdf      .exe", "fattura.pdf[6 spaces].exe"),
            ("a  b", "a[2 spaces]b"),
            (r"C:\ a\b.exe", r"C:\[1 space]a\b.exe"),
            (r"C:\a \b.exe", r"C:\a[1 space]\b.exe"),
            ("C:/a /b.exe", "C:/a[1 space]/b.exe"),
            (r"C:\a\b.exe ", r"C:\a\b.exe[1 space]"),
            (" a", "[1 space]a"),
            ("   ", "[3 spaces]"),
            // They only look like a space.
            ("a\u{a0}b", "a[1 space]b"),
            ("a\u{3000} \tb\nc", "a[3 spaces]b[1 space]c"),
        ] {
            assert_eq!(name(path, usize::MAX), shown, "{path:?}");
        }
    }

    #[test]
    fn spaces_cannot_push_the_end_of_a_command_out_of_sight() {
        assert_eq!(command("a        b "), "a        b ");
        assert_eq!(command("a         b"), "a[9 spaces]b");
        // Every kind of space, mixed with line breaks.
        for space in ["\u{a0}", "\u{3000}", " \n", "\u{2003}\t"] {
            let text = format!("a.txt{}.exe", space.repeat(50));
            let count = 50 * space.chars().count();
            assert_eq!(command(&text), format!("a.txt[{count} spaces].exe"));
        }
    }

    #[test]
    fn a_long_text_loses_its_middle_and_says_how_much() {
        assert_eq!(name(&"x".repeat(100), 100), "x".repeat(100));
        let text = "a".repeat(80) + &"b".repeat(900) + &"c".repeat(20);
        let expected =
            "a".repeat(75) + " [... 900 characters left out ...] bbbbb" + &"c".repeat(20);
        assert_eq!(name(&text, 100), expected);
        assert!(command(&"x".repeat(5_000)).contains("[... 3000 characters left out ...]"));
        // What is left out is counted as it was, also where it was spaces.
        let text = "a".repeat(80) + &" ".repeat(900) + &"c".repeat(100);
        assert!(name(&text, 100).contains("[... 980 characters left out ...]"));
    }
}
