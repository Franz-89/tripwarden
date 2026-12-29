//! Makes untrusted text safe to show on one line.

/// What replaces the middle of a text that is too long.
pub(crate) const CUT: &str = " […] ";
/// What says that the end of a text is missing.
const CUT_END: &str = " […]";

/// Whether a character draws nothing, or changes how the text around it is
/// drawn (bidirectional controls, zero width characters, tags and so on).
pub(crate) fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}'
        | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
        | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
        | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
        | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
        | '\u{e0000}'..='\u{e0fff}')
}

fn is_break(c: char) -> bool {
    matches!(c, '\t'..='\r' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

/// Returns `text` as one visible line of at most `max_chars` characters.
///
/// A run of line breaks and tabs becomes one space. Other control and
/// invisible characters become `U+FFFD`, so the reader sees that something was
/// there. An emoji or symbol keeps the one selector that picks its style.
///
/// ```
/// use tripwarden_explain::clean;
///
/// assert_eq!(clean("a\u{202e}fdp.exe\nb", 100), "a\u{fffd}fdp.exe b");
/// ```
pub fn clean(text: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(text.len());
    let mut previous = ' ';
    let mut in_break = false;
    for c in text.chars() {
        if is_break(c) {
            if !in_break {
                out.push(' ');
            }
            in_break = true;
        } else {
            let selector = matches!(c, '\u{fe0e}' | '\u{fe0f}')
                && !previous.is_ascii()
                && previous != '\u{fffd}'
                && !is_invisible(previous);
            let hidden = c.is_control() || (is_invisible(c) && !selector);
            out.push(if hidden { '\u{fffd}' } else { c });
            in_break = false;
        }
        previous = c;
    }
    shorten(out, max_chars, &[])
}

/// Keeps the beginning of a text whose end is missing, and says so. The cut
/// does not fall inside one of the `whole` strings.
pub(crate) fn keep_start(text: String, max_chars: usize, whole: &[&str]) -> String {
    let max = max_chars.saturating_sub(CUT_END.chars().count());
    let mut end = text.char_indices().nth(max).map_or(text.len(), |(i, _)| i);
    for word in whole.iter().filter(|w| !w.is_empty()) {
        for (start, found) in text.match_indices(word) {
            if start < end && end < start + found.len() {
                end = start;
            }
        }
    }
    format!("{}{CUT_END}", &text[..end])
}

/// Keeps the beginning and the end of a long text. Neither cut falls inside one
/// of the `whole` strings.
pub(crate) fn shorten(text: String, max_chars: usize, whole: &[&str]) -> String {
    // A text has at least as many bytes as characters.
    if text.len() <= max_chars || text.chars().nth(max_chars).is_none() {
        return text;
    }
    let cut_chars = CUT.chars().count();
    let (head_chars, tail_chars) = if max_chars > cut_chars {
        let kept = max_chars - cut_chars;
        (kept - kept / 2, kept / 2)
    } else {
        (max_chars, 0)
    };
    let byte_at = |n: usize| text.char_indices().nth(n).map_or(text.len(), |(i, _)| i);
    let mut head = byte_at(head_chars);
    let mut tail = match tail_chars {
        0 => text.len(),
        n => text
            .char_indices()
            .nth_back(n - 1)
            .map_or(text.len(), |(i, _)| i),
    };
    for word in whole.iter().filter(|w| !w.is_empty()) {
        for (start, found) in text.match_indices(word) {
            let end = start + found.len();
            if start < head && head < end {
                head = start;
            }
            if start < tail && tail < end {
                tail = end;
            }
        }
    }
    if tail_chars == 0 {
        text[..head].to_string()
    } else {
        format!("{}{CUT}{}", &text[..head], &text[tail..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_what_misleads() {
        let cases = [
            ("", ""),
            ("plain text, è ok 🙂", "plain text, è ok 🙂"),
            ("a\r\n\t\nb\u{2028}\u{2029}c\u{85}d", "a b c d"),
            (
                "a\0b\u{1b}[31m\u{7f}\u{9b}",
                "a\u{fffd}b\u{fffd}[31m\u{fffd}\u{fffd}",
            ),
            ("x\u{202e}fdp.exe", "x\u{fffd}fdp.exe"),
            ("pass\u{200b}word\u{feff}", "pass\u{fffd}word\u{fffd}"),
            ("a\u{fe0f}", "a\u{fffd}"),
            ("❤\u{fe0f}", "❤\u{fe0f}"),
            ("❤\u{fe0f}\u{fe0f}", "❤\u{fe0f}\u{fffd}"),
        ];
        for (input, expected) in cases {
            assert_eq!(clean(input, 100), expected, "{input:?}");
        }
        for c in "\u{61c}\u{200e}\u{200f}\u{202a}\u{202b}\u{202c}\u{202d}\u{2066}\u{2067}\u{2068}\u{2069}\u{ad}\u{2060}\u{e0001}\u{e0041}\u{e007f}\u{e0100}".chars() {
            assert_eq!(clean(&c.to_string(), 10), "\u{fffd}", "{c:?}");
        }
    }

    #[test]
    fn keeps_both_ends_within_the_limit() {
        let cases = [
            ("abcdefghij", 10, "abcdefghij"),
            ("abcdefghijk", 10, "abc […] jk"),
            ("èèèèèèèèèèèè", 9, "èè […] èè"),
            ("abcdefgh", 5, "abcde"),
            ("abcdefgh", 0, ""),
        ];
        for (input, max, expected) in cases {
            assert_eq!(clean(input, max), expected, "{input:?} {max}");
        }
        for max in 0..30 {
            assert!(clean(&"ß🙂".repeat(20), max).chars().count() <= max);
        }
    }

    #[test]
    fn never_cuts_inside_a_whole_word() {
        let text = "aa [secret] bbbbbbbb [secret] cc".to_string();
        for max in 6..text.len() {
            let out = shorten(text.clone(), max, &["[secret]"]);
            let rest = out.replace("[secret]", "").replace(CUT, "");
            assert!(!rest.contains(['[', ']', 's']), "{out}");
        }
    }
}
