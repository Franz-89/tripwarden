//! Text broken into lines. It may be hostile: it is cut between characters, never inside one, and
//! the work stops with the last line, however long the text is.
use super::Measure;
use crate::TextStyle;
use windows_core::Result;

/// No line holds more characters than this; far more than any width shows.
const LONGEST: usize = 512;

/// The text up to [`LONGEST`] characters, on one line.
pub(super) fn one_line(text: &str) -> String {
    join("", text.split_whitespace())
}

fn join<'a>(first: &'a str, rest: impl Iterator<Item = &'a str>) -> String {
    let mut line = String::new();
    let mut room = LONGEST;
    for word in std::iter::once(first).chain(rest) {
        let space = if line.is_empty() { "" } else { " " };
        for ch in space.chars().chain(word.chars()) {
            if room == 0 {
                line.push('…');
                return line;
            }
            line.push(ch);
            room -= 1;
        }
    }
    line
}

/// Breaks `text` between words into at most `most` lines no wider than `width`; a word wider than
/// a line is cut between characters. The last line keeps what is left, and drawing ends it with
/// an ellipsis if it is too wide.
pub(super) fn wrap(
    text: &str,
    style: TextStyle,
    width: f32,
    most: usize,
    measure: &mut dyn Measure,
) -> Result<Vec<String>> {
    let space = measure.width("a a", style)? - measure.width("aa", style)?;
    let mut words = text.split_whitespace().peekable();
    let mut lines = Vec::new();
    let mut cut_word = "";
    loop {
        let first = if cut_word.is_empty() {
            match words.next() {
                Some(word) => word,
                None => return Ok(lines),
            }
        } else {
            std::mem::take(&mut cut_word)
        };
        if lines.len() + 1 >= most {
            lines.push(join(first, words));
            return Ok(lines);
        }
        let mut used = match fit(first, style, width, measure)? {
            Fit::Whole(used) => used,
            Fit::Cut(head, rest) => {
                lines.push(head.to_owned());
                cut_word = rest;
                continue;
            }
        };
        let mut line = first.to_owned();
        while let Some(word) = words.peek() {
            let Fit::Whole(next) = fit(word, style, width, measure)? else {
                break;
            };
            if used + space + next > width {
                break;
            }
            used += space + next;
            line.push(' ');
            line.push_str(word);
            words.next();
        }
        lines.push(line);
    }
}

enum Fit<'a> {
    Whole(f32),
    Cut(&'a str, &'a str),
}

/// The word as it is, or cut after the last character that fits (at least one).
fn fit<'a>(
    word: &'a str,
    style: TextStyle,
    width: f32,
    measure: &mut dyn Measure,
) -> Result<Fit<'a>> {
    let (probe, rest) = split(word, LONGEST);
    if rest.is_empty() {
        let used = measure.width(word, style)?;
        if used <= width {
            return Ok(Fit::Whole(used));
        }
    }
    let (mut fits, mut too_many) = (1, probe.chars().count() + 1);
    while fits + 1 < too_many {
        let middle = fits + (too_many - fits) / 2;
        if measure.width(split(probe, middle).0, style)? <= width {
            fits = middle;
        } else {
            too_many = middle;
        }
    }
    let (head, rest) = split(word, fits);
    Ok(if rest.is_empty() {
        Fit::Whole(width)
    } else {
        Fit::Cut(head, rest)
    })
}

/// Splits after `count` characters.
fn split(text: &str, count: usize) -> (&str, &str) {
    let at = text
        .char_indices()
        .nth(count)
        .map_or(text.len(), |(at, _)| at);
    text.split_at(at)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Tens;
    impl Measure for Tens {
        fn width(&mut self, text: &str, _: TextStyle) -> Result<f32> {
            Ok(text.chars().count() as f32 * 10.0)
        }
    }

    fn lines(text: &str, width: f32, most: usize) -> Vec<String> {
        wrap(text, TextStyle::Body, width, most, &mut Tens).unwrap()
    }

    #[test]
    fn breaks_between_words() {
        assert_eq!(lines("ab cd efg h", 50.0, 9), ["ab cd", "efg h"]);
        assert!(lines(" \n ", 50.0, 9).is_empty());
    }

    #[test]
    fn a_word_wider_than_the_line_is_cut_by_characters() {
        assert_eq!(
            lines("ab abcdefghij k", 40.0, 9),
            ["ab", "abcd", "efgh", "ij k"]
        );
        assert_eq!(lines("àèìòùñ", 20.0, 9), ["àè", "ìò", "ùñ"]);
        // Not even one character fits: still one per line, and an end.
        assert_eq!(lines("日本", 5.0, 9), ["日", "本"]);
    }

    #[test]
    fn the_last_line_keeps_the_rest() {
        assert_eq!(lines("ab cd ef gh ij", 50.0, 2), ["ab cd", "ef gh ij"]);
        assert_eq!(lines("abcdefghij", 30.0, 2), ["abc", "defghij"]);
    }

    #[test]
    fn the_work_does_not_grow_with_the_text() {
        struct Counting(usize);
        impl Measure for Counting {
            fn width(&mut self, text: &str, style: TextStyle) -> Result<f32> {
                self.0 += 1;
                Tens.width(text, style)
            }
        }
        for text in ["é".repeat(2_000_000), "a ".repeat(1_000_000)] {
            let mut measure = Counting(0);
            let lines = wrap(&text, TextStyle::Body, 700.0, 3, &mut measure).unwrap();
            assert_eq!(lines.len(), 3);
            assert!(lines[2].ends_with('…') && lines[2].chars().count() == LONGEST + 1);
            assert!(measure.0 < 200, "{} measures", measure.0);
        }
    }
}
