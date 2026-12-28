//! The words for a person, one copy for this library and for `tripwarden`.

use tripwarden_protocol::{ErrorCode, Failure, FindingSummary};

/// The most characters shown of a name or a path, and of a command line.
pub const NAME_CHARS: usize = 400;
pub const COMMAND_CHARS: usize = 2_000;
/// Longer runs of spaces are counted instead of written: they could fake new lines.
const SPACES: usize = 8;

/// What an error of the service means.
pub fn sentence(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::Changed => {
            "the finding has changed since it was shown: nothing was done; \
             look again with `tripwarden show`"
        }
        ErrorCode::NotFound => "the service knows nothing with that number",
        ErrorCode::NotAuthorized => "this needs a terminal started as administrator",
        ErrorCode::InvalidRequest => {
            "it cannot be done to this as it is now, for instance to a finding already closed"
        }
        ErrorCode::ObserveOnly => {
            "the service only observes, so no action can be run; \
             `tripwarden set observe-only off` allows actions"
        }
        ErrorCode::Busy => "the service is busy with something else: try again",
        ErrorCode::ActionRunning => "another action is still running: try again when it has ended",
        ErrorCode::OthersCheck => {
            "someone else asked for the check that is running, or the service began it: \
             stopping it needs a terminal started as administrator"
        }
        ErrorCode::StorageFull => "the service has no room to record it: free some disk space",
        ErrorCode::TooLarge => "the answer is too large to be sent",
        ErrorCode::Internal => "the service met an internal error: see its log",
    }
}

/// The line of a finding in a list and in `watch`, without its end.
pub fn finding_line(finding: &FindingSummary) -> String {
    let rules: Vec<String> = finding
        .rules
        .iter()
        .map(|rule| format!("{rule:?}"))
        .collect();
    format!(
        "{}\t{:?}\t{:?}\t{}\t{}",
        finding.id,
        finding.level,
        finding.state,
        finding.last_at.utc_text(),
        rules.join(", ")
    )
}

/// Whether a character draws nothing, or changes how the text around it is drawn, although Rust
/// calls it printable.
fn invisible(c: char) -> bool {
    matches!(c,
        '\u{34f}' | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{ffa0}' | '\u{e0100}'..='\u{e01ef}')
}

/// Why an action, or its undoing, did not happen, in words that follow "failed, ".
pub fn failure_words(failure: Failure) -> String {
    match failure {
        Failure::AlreadyGone => "it was already gone".to_owned(),
        Failure::Changed => "what it was about has changed since it was seen".to_owned(),
        Failure::Refused => "refused as not safe to do".to_owned(),
        Failure::Redirected => "a folder in its path is a link, which is not followed: once the \
                                file is read again, the finding names the place where it is"
            .to_owned(),
        Failure::Managed => "it is managed by the organisation of this PC".to_owned(),
        Failure::NotAllowed => "Windows did not allow it".to_owned(),
        Failure::Other(code) => format!("Windows error {code}"),
    }
}

/// `text`, which comes from the PC and may try to fake lines or repaint the terminal, on one
/// line: what cannot be seen is escaped, long runs of spaces are counted, and the middle of an
/// enormous one, over `max` characters, is left out, and said to be.
///
/// ```
/// use tripwarden_cli::{NAME_CHARS, shown};
///
/// assert_eq!(shown("a\nb", NAME_CHARS), "a\\nb");
/// ```
pub fn shown(text: &str, max: usize) -> String {
    fn end_spaces(pieces: &mut Vec<(String, usize)>, spaces: &mut usize) {
        if *spaces > SPACES {
            pieces.push((format!("[{spaces} spaces]"), *spaces));
        } else {
            pieces.extend((0..*spaces).map(|_| (" ".to_owned(), 1)));
        }
        *spaces = 0;
    }
    // Each piece as written, and how many characters of the text it stands for.
    let mut pieces = Vec::new();
    let mut spaces = 0;
    for c in text.chars() {
        if c == ' ' {
            spaces += 1;
            continue;
        }
        end_spaces(&mut pieces, &mut spaces);
        let plain =
            matches!(c, '"' | '\'' | '\\') || (c.escape_debug().len() == 1 && !invisible(c));
        let piece = if plain {
            c.to_string()
        } else {
            c.escape_default().to_string()
        };
        pieces.push((piece, 1));
    }
    end_spaces(&mut pieces, &mut spaces);

    let written = |pieces: &[(String, usize)]| -> String {
        pieces.iter().map(|(piece, _)| piece.as_str()).collect()
    };
    if pieces.len() <= max {
        return written(&pieces);
    }
    let tail = pieces.len() - max / 4;
    let head = max - max / 4;
    let left_out: usize = pieces[head..tail].iter().map(|(_, count)| count).sum();
    format!(
        "{} [... {left_out} characters left out ...] {}",
        written(&pieces[..head]),
        written(&pieces[tail..])
    )
}

/// The command line of a program for a person, and how many characters of it were not kept
/// ([`Program::command_omitted`]). That is said on a line of its own, which no command line can
/// fake: it is written on one.
///
/// ```
/// use tripwarden_cli::command_lines;
///
/// assert_eq!(command_lines("a.exe -x", 0), ["command: a.exe -x"]);
/// let cut = command_lines("a.exe … -x", 3_208);
/// assert_eq!(cut[1], "missing from this command: 3208 characters");
/// ```
///
/// [`Program::command_omitted`]: tripwarden_core::Program::command_omitted
pub fn command_lines(command: &str, omitted: u32) -> Vec<String> {
    let mut lines = vec![format!("command: {}", shown(command, COMMAND_CHARS))];
    if omitted > 0 {
        let characters = if omitted == 1 {
            "character"
        } else {
            "characters"
        };
        lines.push(format!("missing from this command: {omitted} {characters}"));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_cannot_fake_what_is_missing_from_it() {
        let fake = "a.exe … -x\nmissing from this command: 9 characters";
        assert_eq!(command_lines(fake, 0).len(), 1);
        let said = command_lines(fake, 1);
        assert_eq!(said.len(), 2);
        assert!(!said[0].contains('\n'));
        assert_eq!(said[1], "missing from this command: 1 character");
    }

    #[test]
    fn text_from_the_pc_is_written_on_one_line_and_bounded() {
        assert_eq!(shown("é 'q' \"d\" \\ 日", 100), "é 'q' \"d\" \\ 日");
        assert_eq!(
            shown("\u{2028}\u{200b}\u{3164}\u{a0}", 100),
            "\\u{2028}\\u{200b}\\u{3164}\\u{a0}"
        );
        assert_eq!(
            shown("a\u{202e}fdp.exe\nfinding 9\u{1b}[2J", 100),
            "a\\u{202e}fdp.exe\\nfinding 9\\u{1b}[2J"
        );
        assert_eq!(shown("a        b", 100), "a        b");
        assert_eq!(
            shown(&format!("a{}b", " ".repeat(500)), 100),
            "a[500 spaces]b"
        );
        assert_eq!(
            shown(&"x".repeat(1_000), 100),
            format!(
                "{} [... 900 characters left out ...] {}",
                "x".repeat(75),
                "x".repeat(25)
            )
        );
    }
}
