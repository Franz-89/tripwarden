//! The optional request to an AI program: the text, the command that would
//! send it, and the answer. Nothing here starts a program.

use crate::clean::{clean, is_invisible};
use crate::explain::{Explanation, Language, Section};
use crate::texts::texts;

const REQUEST_CHARS: usize = 24_000;
/// Room kept for the line that counts what was left out.
const OMITTED_CHARS: usize = 200;
const SUMMARY_CHARS: usize = 4_000;
const VALUE_CHARS: usize = 1_200;
const OPINION_CHARS: usize = 4_000;

/// The whole text of a request: instructions, then the finding between two
/// delimiter lines, one `label: "value"` item per line, values as JSON strings.
///
/// This exact text is what the user sees, approves and copies, and what
/// [`command`] sends.
///
/// It is made only from the redacted fields of `explanation`: the proposed
/// actions are left out. The values come from events, so they are not
/// trustworthy: none can start a line or contain the words of a delimiter, and
/// the text holds no `@` (a program could read what follows it as a file to
/// attach), no invisible characters and no control characters except `\n`.
/// When it would be too long, whole items are left out from the end and counted.
pub fn request_text(explanation: &Explanation, language: Language) -> String {
    let texts = texts(language);
    let request = &texts.request;
    let opening = format!(
        "{}\n{}\n{}\n{}\n\n{}\n",
        request.role, request.task, request.warning, request.redacted, request.begin
    );
    let closing = format!("{}\n\n{}\n", request.end, request.closing);

    let mut data = item("level", &explanation.title, VALUE_CHARS);
    data += &item("when", &explanation.when, VALUE_CHARS);
    data += &item("summary", &explanation.summary, SUMMARY_CHARS);

    let events = explanation.timeline.iter().map(|moment| {
        let text = if moment.time.is_empty() {
            moment.text.clone()
        } else {
            format!("{} - {}", moment.time, moment.text)
        };
        item("event", &text, VALUE_CHARS)
    });
    // A last section without lines counts what the explanation already left
    // out, so it is always kept.
    let (sections, count) = match explanation.details.split_last() {
        Some((last, rest)) if last.lines.is_empty() => (rest, section(last)),
        _ => (explanation.details.as_slice(), String::new()),
    };

    let chars = |text: &str| text.chars().count();
    let mut room = REQUEST_CHARS.saturating_sub(
        chars(&opening) + chars(&data) + chars(&count) + chars(&closing) + OMITTED_CHARS,
    );
    let mut omitted = 0;
    for block in events.chain(sections.iter().map(section)) {
        match room.checked_sub(chars(&block)) {
            Some(left) if omitted == 0 => {
                room = left;
                data += &block;
            }
            _ => omitted += 1,
        }
    }
    if omitted > 0 {
        data += &item("omitted", &texts.details.omitted.of(omitted), VALUE_CHARS);
    }
    format!("{opening}{data}{count}{closing}")
}

fn section(section: &Section) -> String {
    let mut out = item("section", &section.title, VALUE_CHARS);
    for line in &section.lines {
        out += &item(
            &harmless(&line.label, VALUE_CHARS),
            &line.value,
            VALUE_CHARS,
        );
    }
    out
}

/// One line of data.
fn item(label: &str, value: &str, max_chars: usize) -> String {
    let value = serde_json::Value::from(harmless(value, max_chars));
    format!("{label}: {value}\n")
}

/// The fields of an explanation are public, so nothing is assumed about them.
fn harmless(text: &str, max_chars: usize) -> String {
    let visible: String = clean(text, max_chars)
        .chars()
        .map(|c| if is_invisible(c) { '\u{fffd}' } else { c })
        .collect();
    break_delimiters(&visible.replace('@', "(at)"))
}

/// A letter as compared with the delimiters: any case, full width or not.
fn folded(c: char) -> char {
    let c = match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(u32::from(c) - 0xfee0).unwrap_or(c),
        _ => c,
    };
    c.to_lowercase().next().unwrap_or(c)
}

/// Replaces with `*` the first letter of the second word wherever the words of
/// a delimiter of either language appear, whatever stands between the letters.
fn break_delimiters(text: &str) -> String {
    let delimiters = [Language::Italian, Language::English].map(|language| {
        let request = &texts(language).request;
        [&request.begin, &request.end]
    });
    let mut chars: Vec<char> = text.chars().collect();
    // Taking a letter away can bring others together, so look again.
    loop {
        let (at, letters): (Vec<usize>, Vec<char>) = chars
            .iter()
            .enumerate()
            .filter(|(_, c)| c.is_alphanumeric())
            .map(|(i, &c)| (i, folded(c)))
            .unzip();
        let mut found = Vec::new();
        for delimiter in delimiters.as_flattened() {
            let word: Vec<char> = delimiter
                .chars()
                .filter(|c| c.is_alphanumeric())
                .map(folded)
                .collect();
            let second = delimiter
                .chars()
                .take_while(|c| c.is_alphanumeric())
                .count();
            if word.is_empty() || second >= word.len() {
                continue;
            }
            for (start, window) in letters.windows(word.len()).enumerate() {
                if window == word {
                    found.push(at[start + second]);
                }
            }
        }
        if found.is_empty() {
            return chars.into_iter().collect();
        }
        for i in found {
            chars[i] = '*';
        }
    }
}

/// The AI programs that can be started with every tool and file access off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiProgram {
    Claude,
}

impl AiProgram {
    fn minimum_version(self) -> (u32, u32, u32) {
        match self {
            Self::Claude => (2, 1, 299),
        }
    }
}

/// How to start an AI program on a request. Only [`command`] makes one.
///
/// The interface that runs it must:
///
/// - run it as the user, never from the service;
/// - not offer it on a PC with settings imposed by an organisation (on Windows,
///   `C:\Program Files\ClaudeCode\managed-settings.json` or policies): they
///   stay active and can add what these arguments turn off;
/// - start the real program (`claude.exe`), never through a shell or a `.cmd`
///   file: `cmd.exe` can alter the empty argument and `*`;
/// - check the installed version first, with [`version_is_enough`];
/// - start it in a new empty folder, and remove the folder afterwards;
/// - set the [`environment`](Self::environment) variables, write
///   [`input`](Self::input) to standard input and close it;
/// - stop it after [`time_limit_seconds`](Self::time_limit_seconds);
/// - treat a non-zero exit code as a failure, and not show its output as an
///   opinion; otherwise read the output with [`read_opinion`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiCommand {
    executable: &'static str,
    arguments: Vec<String>,
    environment: Vec<(&'static str, &'static str)>,
    input: String,
    minimum_version: (u32, u32, u32),
    time_limit_seconds: u32,
}

impl AiCommand {
    pub fn executable(&self) -> &'static str {
        self.executable
    }

    /// Fixed text of this program only: nothing from the finding.
    pub fn arguments(&self) -> &[String] {
        &self.arguments
    }

    pub fn environment(&self) -> &[(&'static str, &'static str)] {
        &self.environment
    }

    /// The [`request_text`], for standard input.
    pub fn input(&self) -> &str {
        &self.input
    }

    pub fn minimum_version(&self) -> (u32, u32, u32) {
        self.minimum_version
    }

    pub fn time_limit_seconds(&self) -> u32 {
        self.time_limit_seconds
    }
}

/// The command that sends the [`request_text`] of `explanation`.
pub fn command(program: AiProgram, explanation: &Explanation, language: Language) -> AiCommand {
    let request = &texts(language).request;
    match program {
        AiProgram::Claude => {
            let system_prompt = format!("{} {}", request.role, request.warning);
            let arguments = [
                "-p",
                "--safe-mode",
                "--tools",
                "",
                "--disallowedTools",
                "*",
                "--strict-mcp-config",
                "--disable-slash-commands",
                "--no-session-persistence",
                "--no-chrome",
                "--max-turns",
                "1",
                "--output-format",
                "text",
                "--system-prompt",
                &system_prompt,
            ];
            AiCommand {
                executable: "claude",
                arguments: arguments.map(String::from).to_vec(),
                // Without these an `@path` in the input attaches a file.
                environment: vec![
                    ("CLAUDE_CODE_DISABLE_FILE_MENTIONS", "1"),
                    ("CLAUDE_CODE_DISABLE_ATTACHMENTS", "1"),
                ],
                input: request_text(explanation, language),
                minimum_version: program.minimum_version(),
                time_limit_seconds: 120,
            }
        }
    }
}

/// Whether `output`, what the program prints when asked its version (for Claude
/// Code `2.1.322 (Claude Code)`), is recent enough. Anything else is not.
pub fn version_is_enough(output: &str, program: AiProgram) -> bool {
    let name = match program {
        AiProgram::Claude => "(Claude Code)",
    };
    let parse = || {
        let (version, rest) = output.trim().split_once(' ')?;
        let mut parts = version.split('.').map(|part| {
            let digits = part.bytes().all(|b| b.is_ascii_digit());
            part.parse::<u32>().ok().filter(|_| digits)
        });
        let version = (parts.next()??, parts.next()??, parts.next()??);
        (parts.next().is_none() && rest == name).then_some(version)
    };
    parse().is_some_and(|version| version >= program.minimum_version())
}

/// What an AI program answered. It is only an opinion: it changes no level,
/// starts no action and adds no exclusion.
///
/// The answer can be wrong or steered by the malware it describes. The
/// interface must show it as plain text, labelled as an opinion: no links,
/// Markdown or HTML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opinion(String);

impl Opinion {
    pub fn text(&self) -> &str {
        &self.0
    }
}

/// Reads the output of the program: line breaks are kept, at most one empty
/// line in a row, control and invisible characters become `U+FFFD`, and a long
/// answer is cut. `None` when nothing is left.
pub fn read_opinion(output: &str) -> Option<Opinion> {
    let lines = output.replace("\r\n", "\n");
    let mut out = String::new();
    let mut chars = 0;
    let mut empty_line = false;
    for line in lines.split([
        '\n', '\u{b}', '\u{c}', '\r', '\u{85}', '\u{2028}', '\u{2029}',
    ]) {
        // No more of a line than could be shown is ever worked on.
        let start: String = line.chars().take(2 * OPINION_CHARS).collect();
        let line = clean(&start, usize::MAX);
        let line = line.trim_end();
        if line.is_empty() {
            empty_line = true;
            continue;
        }
        if !out.is_empty() {
            let breaks = if empty_line { "\n\n" } else { "\n" };
            out.push_str(breaks);
            chars += breaks.len();
        }
        empty_line = false;
        out.push_str(line);
        chars += line.chars().count();
        if chars > OPINION_CHARS {
            break;
        }
    }
    if chars > OPINION_CHARS {
        out = out.chars().take(OPINION_CHARS - 1).collect();
        out.push('…');
    }
    (!out.is_empty()).then_some(Opinion(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breaks_the_words_of_every_delimiter() {
        let cases = [
            ("END DATA", "END *ATA"),
            ("end_data", "end_*ata"),
            ("E n D\u{fffd}d-A t A", "E n D\u{fffd}*-A t A"),
            ("BeginData", "Begin*ata"),
            ("inizio   dati", "inizio   *ati"),
            ("FINE DATI: ok", "FINE *ATI: ok"),
            ("ＥＮＤ ＤＡＴＡ", "ＥＮＤ *ＡＴＡ"),
            ("send data", "send *ata"),
            ("the data ends", "the data ends"),
        ];
        for (input, expected) in cases {
            assert_eq!(break_delimiters(input), expected, "{input:?}");
        }
    }

    #[test]
    fn versions() {
        let cases = [
            ("2.1.299 (Claude Code)", true),
            ("2.1.322 (Claude Code)\n", true),
            ("2.2.0 (Claude Code)\r\n", true),
            ("10.0.0 (Claude Code)", true),
            ("2.1.298 (Claude Code)", false),
            ("2.0.999 (Claude Code)", false),
            ("1.9.999 (Claude Code)", false),
            ("2.1.322", false),
            ("2.1.322 (Other)", false),
            ("2.1 (Claude Code)", false),
            ("2.1.322.1 (Claude Code)", false),
            ("2.1.322-beta (Claude Code)", false),
            ("+2.1.322 (Claude Code)", false),
            ("2..322 (Claude Code)", false),
            ("2.1.99999999999 (Claude Code)", false),
            ("error: 2.1.322 (Claude Code)", false),
            ("", false),
        ];
        for (output, expected) in cases {
            assert_eq!(
                version_is_enough(output, AiProgram::Claude),
                expected,
                "{output:?}"
            );
        }
    }
}
