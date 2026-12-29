//! Paths written to be taken for something else, such as `invoice.pdf      .exe`.

use tripwarden_core::WinPath;
use tripwarden_explain::{Language, clean};

use crate::lines::Style;
use crate::show::{self, SEPARATORS};
use crate::words::{Words, fill, words};

/// The most characters of a name repeated in the warning about it.
const NAME_CHARS: usize = 120;
/// Longer endings are not endings but part of the name.
const ENDING_CHARS: usize = 10;

/// The endings of the files that Windows runs when they are opened.
const PROGRAMS: [&str; 15] = [
    "exe", "com", "scr", "pif", "cpl", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh",
    "hta", "msi",
];
/// The endings of shortcuts: they open something else, and Windows never shows them.
const SHORTCUTS: [&str; 2] = ["lnk", "url"];
/// The endings of what one expects to look at, and not to run.
const HARMLESS: [&str; 27] = [
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "rtf", "txt", "csv", "htm",
    "html", "jpg", "jpeg", "png", "gif", "bmp", "mp3", "wav", "mp4", "avi", "mov", "zip", "rar",
    "7z",
];

/// A path ready to be shown.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct PathText {
    /// Cleaned, with every space that could go unseen counted.
    pub text: String,
    /// What is odd in it, in words, to be shown next to it.
    pub warning: Option<String>,
}

/// The real path of a file or of a folder, for a person. Over `max_chars` characters its middle is
/// left out, and how much of it is said; `usize::MAX` keeps it whole.
///
/// ```
/// use tripwarden_core::WinPath;
/// use tripwarden_view::{Language, path_text};
///
/// let path = WinPath::new(r"C:\Mail\invoice.pdf      .exe");
/// let shown = path_text(&path, usize::MAX, Language::English);
/// assert_eq!(shown.text, r"C:\Mail\invoice.pdf[6 spaces].exe");
/// assert!(shown.warning.unwrap().contains("ends with “.exe”"));
/// ```
pub fn path_text(path: &WinPath, max_chars: usize, language: Language) -> PathText {
    let words = words(language);
    let name = |text: &str| show::name(text, max_chars, &words.marks);
    PathText {
        text: Style::new(&words.lines, &name, &name, &name).path(path),
        warning: warning(&path.text, words),
    }
}

/// What is odd in a path, when something is.
pub(crate) fn warning(path: &str, words: &Words) -> Option<String> {
    let odd = &words.odd_names;
    let path = path.trim_end_matches(SEPARATORS);
    let (folders, name) = match path.rfind(SEPARATORS) {
        Some(at) => (&path[..at], &path[at + 1..]),
        None => ("", path),
    };

    let mut said = Vec::new();
    let in_a_row = spaces_in_a_row(name);
    if in_a_row > 1 {
        said.push(fill(&odd.in_a_row, &[("count", &in_a_row.to_string())]));
    }
    if at_an_end(name) {
        said.push(odd.at_an_end.clone());
    }
    if name.contains(is_like_a_space) {
        said.push(odd.like_a_space.clone());
    }
    if has_hidden(name) {
        said.push(odd.hidden.clone());
    }
    let (stem, ending) = ending(name).unzip();
    let runs = ending.is_some_and(|ending| is_among(ending, &PROGRAMS));
    let opens = runs || ending.is_some_and(|ending| is_among(ending, &SHORTCUTS));
    if opens && let Some(seeming) = stem.and_then(seeming) {
        said.push(fill(&odd.looks_like, &[("ending", seeming)]));
    }
    if let Some(ending) = ending
        && !said.is_empty()
    {
        let words = if runs { &odd.ends_program } else { &odd.ends };
        said.push(fill(words, &[("ending", ending)]));
    }

    let is_odd = |folder: &str| {
        spaces_in_a_row(folder) > 1
            || at_an_end(folder)
            || folder.contains(is_like_a_space)
            || has_hidden(folder)
    };
    if folders.split(SEPARATORS).any(is_odd) {
        said.push(odd.folder.clone());
    }
    if said.is_empty() {
        return None;
    }
    let name = show::name(name, NAME_CHARS, &words.marks);
    said.insert(0, fill(&odd.careful, &[("name", &name)]));
    Some(said.join(" "))
}

fn spaces_in_a_row(name: &str) -> usize {
    let runs = name.split(|c: char| !c.is_whitespace());
    runs.map(|run| run.chars().count()).max().unwrap_or(0)
}

fn at_an_end(name: &str) -> bool {
    name.starts_with(char::is_whitespace) || name.ends_with(char::is_whitespace)
}

/// Whether a character is drawn as nothing but room, and is not the space of the keyboard.
fn is_like_a_space(c: char) -> bool {
    (c.is_whitespace() && c != ' ')
        || matches!(
            c,
            '\u{115f}' | '\u{1160}' | '\u{2800}' | '\u{3164}' | '\u{ffa0}'
        )
}

/// Whether a name has characters that draw nothing or turn around what follows them: those that
/// the cleaning puts a sign in the place of.
fn has_hidden(name: &str) -> bool {
    name.split(char::is_whitespace).any(|word| {
        let cleaned = clean(word, usize::MAX);
        let mut pairs = word.chars().zip(cleaned.chars());
        pairs.any(|(c, shown)| c != shown && !is_like_a_space(c))
    })
}

/// A name without its ending, and the ending. `None` when it has none, or one so odd that nothing
/// can be said of it.
fn ending(name: &str) -> Option<(&str, &str)> {
    let (stem, ending) = name.rsplit_once('.')?;
    let plain = !ending.is_empty()
        && ending.len() <= ENDING_CHARS
        && ending.chars().all(|c| c.is_ascii_alphanumeric());
    plain.then_some((stem, ending))
}

/// The harmless ending that comes just before the real one.
fn seeming(stem: &str) -> Option<&str> {
    // Some characters that look like a space are letters for Unicode.
    let blank = |c: char| !c.is_alphanumeric() || is_like_a_space(c);
    let (_, seeming) = ending(stem.trim_end_matches(blank))?;
    is_among(seeming, &HARMLESS).then_some(seeming)
}

fn is_among(ending: &str, endings: &[&str]) -> bool {
    endings.iter().any(|one| one.eq_ignore_ascii_case(ending))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn said(path: &str) -> String {
        warning(path, words(Language::English)).unwrap_or_default()
    }

    #[test]
    fn an_ordinary_path_has_no_warning() {
        for path in [
            r"C:\Program Files\My App\a b.exe",
            r"C:\Users\giulia\Documenti\fattura.pdf",
            r"C:\a\setup.1.2.exe",
            r"C:\a\jquery.min.js",
            r"C:\a\archive.tar.gz",
            r"C:\a\report.exe.pdf",
            r"C:\a\notes.txt.pdf",
            r"C:\a\❤️ foto.jpg",
            r"C:\a\日本語.exe",
            r"C:\",
            "C:",
            "",
        ] {
            assert_eq!(said(path), "", "{path}");
        }
    }

    #[test]
    fn each_trick_is_told_in_words() {
        let row = "6 spaces in a row";
        let end = "begins or ends with a space";
        let like = "look like a space but are not";
        let hidden = "cannot be seen";
        let folder = "A folder on its path";
        let pdf = "looks like a “.pdf” file";
        let exe = "ends with “.exe”: that is how programs end";
        let all = [row, end, like, hidden, folder, pdf, exe];
        for (path, expected) in [
            ("C:\\a\\fattura.pdf      .exe", vec![row, pdf, exe]),
            ("C:\\a\\fattura.pdf.exe", vec![pdf, exe]),
            ("C:\\a\\fattura.PDF .exe", vec![pdf, exe]),
            ("C:\\a\\fattura.pdf\u{a0}.exe", vec![like, pdf, exe]),
            (
                "C:\\a\\fattura.pdf\u{3164}\u{2800}.exe",
                vec![like, pdf, exe],
            ),
            ("C:\\a\\fattura\u{202e}fdp.exe", vec![hidden, exe]),
            ("C:\\a\\ fattura.exe", vec![end, exe]),
            // Nothing is claimed of an ending that is not a plain one.
            ("C:\\a\\fattura.exe ", vec![end]),
            ("C:\\a \\b.exe", vec![folder]),
            ("C:\\ \\b.exe", vec![folder]),
            ("C:\\a      b\\c.txt", vec![folder]),
            ("C:/a\u{200b}/b.txt", vec![folder]),
            ("fattura.pdf      .exe", vec![row, pdf, exe]),
        ] {
            let said = said(path).replace("PDF”", "pdf”");
            for words in all {
                assert_eq!(said.contains(words), expected.contains(&words), "{said}");
            }
        }
        let shortcut = said(r"C:\a\fattura.pdf.lnk");
        assert!(shortcut.contains(pdf), "{shortcut}");
        assert!(shortcut.ends_with("It ends with “.lnk”."), "{shortcut}");
        let text = said("C:\\a\\my  notes.txt");
        assert!(text.contains("2 spaces") && text.ends_with("It ends with “.txt”."));
        let unclear = said("C:\\a\\fattura.exe ");
        assert!(!unclear.contains("It ends with"), "{unclear}");
        // A folder that ends with a separator has a name too.
        assert!(said("C:\\a  b\\").contains("2 spaces"));
    }

    #[test]
    fn the_name_in_a_warning_is_shown_safely_and_not_whole() {
        let said = said(&format!("C:\\{}\u{202e}  x\u{1b}.exe", "a".repeat(30_000)));
        assert!(said.chars().count() < 600, "{said}");
        assert!(!said.contains(['\u{202e}', '\u{1b}']));
        assert!(said.contains("[2 spaces]x"), "{said}");
    }

    #[test]
    fn a_path_can_be_cut_and_keeps_its_ending() {
        let path = WinPath {
            text: format!("C:\\{}\\fattura.pdf   .exe", "a".repeat(1_000)),
            lossy: true,
        };
        let shown = path_text(&path, 100, Language::Italian);
        assert!(shown.text.contains("fattura.pdf[3 spazi].exe (il nome"));
        assert!(shown.text.contains("caratteri non mostrati"));
        assert!(
            shown
                .warning
                .unwrap()
                .contains("Contiene 3 spazi di seguito.")
        );
    }
}
