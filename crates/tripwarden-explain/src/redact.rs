//! Replaces personal data and secrets with placeholders.
//!
//! Matching ignores case, quotes, the `^` and backtick escapes and invisible
//! characters. Callers that show the result clean the text first: [`Redactor::safe`]
//! does both, and reads no more than `INPUT_CHARS` of the text. All scanning takes
//! time proportional to the length of the text.
//! When in doubt, text is replaced.
//!
//! Passwords and names with no announcing word are found by their place in a
//! command: `net user`, `net use`, `/user`, `/u`, `-u`, `/ru`, `/rp`, `-p`,
//! `/p`, the options in `SECRET_OPTIONS` after their program, and `-pVALUE`
//! after the programs known to take it. Paths after them stay, and so does a
//! port, but only after a program known to take a port there. Other ordinary
//! values may be taken, as the package in `cargo -p name` or the file in
//! `sort -u list.txt`.
//!
//! Long mixed runs: 20 or more characters of `A-Z a-z 0-9 + / _ = -` containing
//! both letters and digits are a secret, not counting GUIDs inside them, unless
//! they read as words. Split at `+ / _ = -`, every piece must be only letters,
//! only digits, at most 5 characters, or one group of letters and one of at most
//! 4 digits; and pieces mixing the two must be one, or at most half of all.

use serde::Deserialize;

use crate::clean::{clean, is_invisible, keep_start, shorten};

/// The texts written in place of what is removed.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Placeholders {
    pub user: String,
    pub computer: String,
    pub email: String,
    pub address: String,
    pub secret: String,
    pub encoded: String,
}

pub struct Redactor {
    user_name: Vec<char>,
    computer_name: Vec<char>,
    placeholders: Placeholders,
}

/// What a span holds. When spans overlap, the later variant wins.
#[derive(Clone, Copy, PartialEq, PartialOrd)]
enum Kind {
    Address,
    Computer,
    User,
    Email,
    Secret,
    Encoded,
}

/// Characters of a text that are analysed: the longest command line Windows
/// accepts. Anything longer is hostile, and reading it all would cost too much.
pub(crate) const INPUT_CHARS: usize = 32_767;

/// What is read of `text`, and whether that is not all of it. A secret may
/// cross the limit, so the word there is dropped whole, and so is a quoted
/// value left open.
fn bounded(text: &str) -> (&str, bool) {
    let Some((limit, _)) = text.char_indices().nth(INPUT_CHARS) else {
        return (text, false);
    };
    let head = &text[..limit];
    let mut head = &head[..head.rfind(char::is_whitespace).unwrap_or(0)];
    for quote in ['"', '\''] {
        if head.matches(quote).count() % 2 == 1 {
            head = &head[..head.rfind(quote).unwrap_or(0)];
        }
    }
    (head, true)
}

/// Words that make the name containing them announce a secret.
const SECRET_WORDS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "pass",
    "secret",
    "securestring",
    "token",
    "apikey",
    "api-key",
    "api_key",
    "api key",
    "accesskey",
    "access-key",
    "access_key",
    "access key",
    "accountkey",
    "privatekey",
    "private-key",
    "private_key",
    "private key",
    "auth",
    "credential",
    "bearer",
];

/// Start of a known kind of key, and how many characters must follow it.
const KEY_PREFIXES: &[(&str, usize)] = &[
    ("sk-", 12),
    ("ghp_", 6),
    ("gho_", 6),
    ("ghu_", 6),
    ("ghs_", 6),
    ("ghr_", 6),
    ("github_pat_", 6),
    ("glpat-", 6),
    ("xoxa-", 6),
    ("xoxb-", 6),
    ("xoxp-", 6),
    ("xoxr-", 6),
    ("xoxs-", 6),
    ("akia", 12),
    ("asia", 12),
    ("aiza", 20),
    ("eyj", 13),
];

/// Programs that take a password attached to `-p`.
const ATTACHED_PASSWORD_PROGRAMS: &[&str] = &[
    "mysql",
    "mysqldump",
    "mysqladmin",
    "mysqlimport",
    "mysqlcheck",
    "mariadb",
    "mariadb-dump",
    "mariadb-admin",
    "sshpass",
    "psexec",
    "psexec64",
    "plink",
    "pscp",
    "psftp",
    "7z",
    "7za",
    "7zr",
    "rar",
    "unrar",
    "winrar",
];

/// Programs, and the options that give them a secret, written in lower case as
/// `-x value`, `--name=value`, `/x:value` or, with one letter, `-xvalue`.
const SECRET_OPTIONS: &[(&[&str], &[&str])] = &[
    (
        &["curl"],
        &[
            "-u",
            "--user",
            "--proxy-user",
            "-b",
            "--cookie",
            "--oauth2-bearer",
        ],
    ),
    (
        &["wget"],
        &[
            "--password",
            "--http-password",
            "--ftp-password",
            "--proxy-password",
        ],
    ),
    (
        &[
            "sshpass", "psexec", "psexec64", "sqlcmd", "osql", "bcp", "certutil", "zip", "unzip",
            "7z", "7za", "7zr", "rar", "unrar", "winrar",
        ],
        &["-p"],
    ),
    (&["redis-cli"], &["-a", "--pass"]),
    (&["plink", "pscp", "psftp"], &["-pw"]),
    (
        &[
            "schtasks",
            "taskkill",
            "tasklist",
            "systeminfo",
            "driverquery",
            "gpresult",
            "getmac",
            "eventcreate",
        ],
        &["/p", "/rp"],
    ),
    (&["cmdkey"], &["/pass"]),
    (&["ssh-keygen"], &["-n", "-p"]),
    (&["openssl"], &["-k"]),
];

/// Programs whose `-p` is a port or a port mapping, not a password.
const PORT_PROGRAMS: &[&str] = &["ssh", "docker", "podman", "psql", "redis-cli"];

/// Programs whose `-P` is a port.
const UPPER_PORT_PROGRAMS: &[&str] = &[
    "mysql",
    "mysqldump",
    "mysqladmin",
    "mysqlimport",
    "mysqlcheck",
    "mariadb",
    "mariadb-dump",
    "mariadb-admin",
    "plink",
    "pscp",
    "psftp",
    "scp",
    "sftp",
];

/// Headers whose value is a secret.
const SECRET_HEADERS: &[&str] = &[
    "authorization:",
    "proxy-authorization:",
    "cookie:",
    "set-cookie:",
];

/// Endings of a part of an identifier that names a secret.
const SECRET_PARTS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "apikey",
    "accesskey",
    "accountkey",
    "privatekey",
];

/// Whether a part of `name`, split at `_`, `.` and `-`, names a secret.
fn names_secret(name: &[char]) -> bool {
    name.split(|&c| matches!(c, '_' | '.' | '-')).any(|part| {
        let is = |text: &str| part.iter().copied().eq(text.chars());
        is("key")
            || is("pass")
            || SECRET_PARTS.iter().any(|end| {
                let from = part.len().checked_sub(end.chars().count());
                from.is_some_and(|from| part[from..].iter().copied().eq(end.chars()))
            })
    })
}

fn secret_options(program: &str) -> Option<&'static [&'static str]> {
    SECRET_OPTIONS
        .iter()
        .find(|(programs, _)| programs.contains(&program))
        .map(|&(_, options)| options)
}

/// A word of a command line, without quotes and noise, in lower case, with the
/// position of each character in the text.
#[derive(Default)]
struct Word {
    low: Vec<char>,
    at: Vec<usize>,
}

impl Word {
    fn is(&self, text: &str) -> bool {
        self.low.iter().copied().eq(text.chars())
    }

    fn starts(&self, text: &str) -> bool {
        let mut chars = self.low.iter();
        text.chars().all(|c| chars.next() == Some(&c))
    }

    /// The file name, without `.exe` and the trailing dots Windows ignores,
    /// also when it is attached to the `/c` of `cmd`.
    fn program(&self) -> String {
        let attached = self.low.len() > 2 && (self.starts("/c") || self.starts("/k"));
        let low = &self.low[if attached { 2 } else { 0 }..];
        let from = low.iter().rposition(|&c| is_separator(c));
        let name: String = low[from.map_or(0, |i| i + 1)..].iter().collect();
        let name = name.trim_end_matches(['.', ' ']);
        name.strip_suffix(".exe").unwrap_or(name).to_string()
    }

    fn is_option(&self) -> bool {
        matches!(self.low.first(), Some('-' | '/'))
    }

    fn is_path(&self) -> bool {
        matches!(self.low.first(), Some('\\' | '/' | '%' | '~'))
            || self.starts(".\\")
            || self.starts("./")
            || self.starts("..")
            || self.low.get(1) == Some(&':')
                && self.low[0].is_alphabetic()
                // `a:x` is a name and a password, not a drive.
                && self.low.get(2).is_none_or(|&c| is_separator(c))
    }

    /// A port or a port mapping, such as `8080:80/tcp`.
    fn is_port(&self) -> bool {
        let text: String = self.low.iter().collect();
        let numbers = text.strip_suffix("/tcp").or(text.strip_suffix("/udp"));
        numbers
            .unwrap_or(&text)
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, ':' | '.' | '-'))
    }
}

/// Whether quoted text is itself a command, as in `cmd /c "..."`: it holds an
/// option, or a program that takes passwords followed by more words.
fn holds_command(quoted: &[char]) -> bool {
    let mut after_program = false;
    quoted.split(|c| c.is_whitespace()).any(|part| {
        let word = Word {
            low: part
                .iter()
                .filter(|&&c| !is_noise(c))
                .map(|&c| fold(c))
                .collect(),
            at: Vec::new(),
        };
        if word.low.is_empty() {
            return false;
        }
        let found = after_program || word.is_option();
        let program = word.program();
        after_program |= matches!(program.as_str(), "net" | "net1" | "runas" | "wmic")
            || secret_options(&program).is_some()
            || ATTACHED_PASSWORD_PROGRAMS.contains(&program.as_str());
        found
    })
}

/// Splits `raw` into commands, and those into words. Quoted text stays in one
/// word, unless it is itself a command: then quotes only separate words.
fn commands(raw: &[char]) -> Vec<Vec<Word>> {
    let mut commands = vec![Vec::new()];
    let mut word = Word::default();
    let mut quoted = None;
    // Quote characters known to have no closing one further on.
    let mut unclosed = Vec::new();
    for (i, &c) in raw.iter().enumerate() {
        if is_noise(c) {
            continue;
        }
        if is_quote(c) {
            if quoted == Some(c) {
                quoted = None;
                continue;
            }
            if quoted.is_none() && !unclosed.contains(&c) {
                match raw[i + 1..].iter().position(|&n| n == c) {
                    Some(length) if !holds_command(&raw[i + 1..i + 1 + length]) => {
                        quoted = Some(c);
                        continue;
                    }
                    Some(_) => {}
                    None => unclosed.push(c),
                }
            }
        }
        let next_is_space = raw.get(i + 1).is_none_or(|n| n.is_whitespace());
        let ends_command =
            quoted.is_none() && (matches!(c, '&' | '|' | '>') || (c == ';' && next_is_space));
        if ends_command || (quoted.is_none() && (c.is_whitespace() || is_quote(c))) {
            if !word.low.is_empty() {
                let done = std::mem::take(&mut word);
                if let Some(command) = commands.last_mut() {
                    command.push(done);
                }
            }
            if ends_command {
                commands.push(Vec::new());
            }
        } else {
            word.low.push(fold(c));
            word.at.push(i);
        }
    }
    if let Some(command) = commands.last_mut()
        && !word.low.is_empty()
    {
        command.push(word);
    }
    commands
}

/// Whether a web address is given to a Windows program that runs scripts.
pub(crate) fn hands_address_to_script_host(command: &str) -> bool {
    let raw: Vec<char> = bounded(command).0.chars().collect();
    commands(&raw).iter().any(|words| {
        let mut host = false;
        words.iter().any(|word| {
            let text: String = word.low.iter().collect();
            if host && (text.contains("http://") || text.contains("https://")) {
                return true;
            }
            host |= matches!(word.program().as_str(), "mshta" | "wscript" | "cscript");
            false
        })
    })
}

/// Characters that do not change what a command means to whoever runs it.
fn is_noise(c: char) -> bool {
    matches!(c, '^' | '`' | '\u{fffd}') || is_invisible(c)
}

fn is_quote(c: char) -> bool {
    matches!(c, '"' | '\'')
}

fn fold(c: char) -> char {
    match c {
        '\u{2013}'..='\u{2015}' => '-',
        _ => c.to_lowercase().next().unwrap_or(c),
    }
}

fn is_separator(c: char) -> bool {
    matches!(c, '\\' | '/')
}

fn is_name_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '.')
}

fn is_run_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '_' | '=' | '-')
}

fn fold_name(name: &str) -> Vec<char> {
    name.trim()
        .chars()
        .filter(|&c| !is_noise(c) && !is_quote(c))
        .map(fold)
        .collect()
}

/// The text being redacted. `low` and `at` are the text without noise and
/// quotes, in lower case, with the position of each character in `raw`.
struct Scan {
    raw: Vec<char>,
    low: Vec<char>,
    at: Vec<usize>,
    /// Spans over `raw`, end excluded.
    spans: Vec<(usize, usize, Kind)>,
    /// For each position in `raw`, where a placeholder starting there ends.
    placeholder_end: Vec<usize>,
}

impl Scan {
    fn starts(&self, i: usize, word: &str) -> bool {
        let mut rest = self.low.get(i..).unwrap_or_default().iter();
        word.chars().all(|c| rest.next() == Some(&c))
    }

    /// End of the run of characters from `i` that satisfy `test`.
    fn run(&self, mut i: usize, test: impl Fn(char) -> bool) -> usize {
        while self.low.get(i).is_some_and(|&c| test(c)) {
            i += 1;
        }
        i
    }

    /// Adds the span covering `low[from..to]`.
    fn add_low(&mut self, from: usize, to: usize, kind: Kind) {
        if from < to {
            self.spans.push((self.at[from], self.at[to - 1] + 1, kind));
        }
    }

    fn add(&mut self, from: usize, to: usize, kind: Kind) {
        if from < to {
            self.spans.push((from, to, kind));
        }
    }

    /// The character next to `i` in `raw`, going `step` and skipping noise.
    fn neighbour(&self, mut i: usize, step: isize) -> Option<char> {
        loop {
            i = i.checked_add_signed(step)?;
            let c = *self.raw.get(i)?;
            if !is_noise(c) {
                return Some(c);
            }
        }
    }

    fn skip_space(&self, mut i: usize) -> usize {
        while self
            .raw
            .get(i)
            .is_some_and(|&c| c.is_whitespace() || is_noise(c))
        {
            i += 1;
        }
        i
    }

    /// The value starting at `raw[i]`, as a span without surrounding quotes.
    /// With `pairs`, a `;` or `&` followed by `name=` ends it too.
    fn value(&self, i: usize, pairs: bool) -> (usize, usize) {
        let raw = &self.raw;
        let len = raw.len();
        let Some(&first) = raw.get(i) else {
            return (len, len);
        };
        let closing = |from: usize, quote: char| {
            (from..len).find(|&j| raw[j] == quote && (j == 0 || raw[j - 1] != '\\'))
        };
        let ends_here = |j: usize| {
            raw.get(j)
                .is_none_or(|&c| c.is_whitespace() || matches!(c, ';' | ',' | '&' | '}' | ')'))
        };
        // A quoted value, unless the quotes are only the start of a longer one.
        if is_quote(first) {
            match closing(i + 1, first) {
                None => return (i + 1, len),
                Some(end) if ends_here(end + 1) => return (i + 1, end),
                Some(_) => {}
            }
        }
        if first == '(' {
            let mut depth = 0usize;
            for (j, &c) in raw.iter().enumerate().skip(i) {
                match c {
                    '(' => depth += 1,
                    ')' if depth <= 1 => return (i, j + 1),
                    ')' => depth -= 1,
                    _ => {}
                }
            }
            return (i, len);
        }
        let mut j = i;
        while j < len {
            let c = raw[j];
            if self.placeholder_end[j] > j {
                j = self.placeholder_end[j];
                continue;
            }
            if c.is_whitespace() {
                break;
            }
            if pairs && matches!(c, ';' | '&') {
                let mut k = j + 1;
                while k < len && is_name_char(raw[k]) {
                    k += 1;
                }
                let ends = k == len || raw[k].is_whitespace() || matches!(raw[k], ';' | '&');
                if (k == j + 1 && ends) || (k > j + 1 && k < len && raw[k] == '=') {
                    break;
                }
            }
            if is_quote(c) {
                // A quote before a delimiter closes something opened earlier.
                if j > i && ends_here(j + 1) {
                    break;
                }
                j = closing(j + 1, c).map_or(len, |end| end + 1);
                continue;
            }
            j += 1;
        }
        (i, j)
    }

    /// The name after `Users` in a path, whatever it is.
    fn user_folders(&mut self) {
        for i in 1..self.low.len() {
            if !(self.starts(i, "users") && matches!(self.low[i - 1], '\\' | '/' | ':')) {
                continue;
            }
            let after = self.run(i + 5, is_separator);
            if after == i + 5 || after == self.low.len() {
                continue;
            }
            let start = self.at[after];
            if self.placeholder_end[start] > start {
                continue;
            }
            let mut end = start;
            while let Some(&c) = self.raw.get(end) {
                let closing_quote =
                    c == '\'' && self.raw.get(end + 1).is_none_or(|n| !n.is_alphanumeric());
                if is_separator(c) || "\"<>:|?*".contains(c) || closing_quote {
                    break;
                }
                end += 1;
            }
            while end > start && self.raw[end - 1].is_whitespace() {
                end -= 1;
            }
            let name: String = self.raw[start..end]
                .iter()
                .filter(|&&c| !is_noise(c))
                .map(|&c| fold(c))
                .collect();
            let shared = ["public", "default", "default user", "all users"]
                .iter()
                .any(|s| {
                    name.strip_prefix(s)
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with(" -"))
                });
            let variable = name.len() > 1 && name.starts_with('%') && name.ends_with('%');
            if !shared && !variable {
                self.add(start, end, Kind::User);
            }
        }
    }

    /// A known name as a whole word; a one character name only inside a path.
    fn names(&mut self, name: &[char], kind: Kind) {
        if name.is_empty() {
            return;
        }
        for i in 0..self.low.len() {
            if !self.low[i..].starts_with(name) {
                continue;
            }
            let end = i + name.len();
            let before = self.neighbour(self.at[i], -1);
            let after = self.neighbour(self.at[end - 1], 1);
            let whole = !before.is_some_and(char::is_alphanumeric)
                && !after.is_some_and(char::is_alphanumeric);
            let in_path = before.is_some_and(is_separator) || after.is_some_and(is_separator);
            if whole && (name.len() > 1 || in_path) {
                self.add_low(i, end, kind);
            }
        }
    }

    /// Credentials before `@`, and email addresses.
    fn at_signs(&mut self) {
        // Credentials in a URL: everything before the last `@` of the authority.
        let mut url_at = vec![false; self.low.len()];
        for i in 0..self.low.len() {
            if !self.starts(i, "://") {
                continue;
            }
            let start = i + 3;
            let end = self.run(start, |c| {
                !c.is_whitespace() && !matches!(c, '/' | '\\' | '?' | '#')
            });
            if let Some(last) = (start..end).rev().find(|&j| self.low[j] == '@') {
                url_at[last] = true;
                self.add_low(start, last, Kind::Secret);
            }
        }
        let mut previous = 0;
        for i in 0..self.low.len() {
            if self.low[i] != '@' {
                continue;
            }
            if url_at[i] {
                previous = i + 1;
                continue;
            }
            let mut chunk = i;
            while chunk > previous {
                let c = self.low[chunk - 1];
                if c.is_whitespace() || matches!(c, '/' | '\\' | '=' | ',' | ';') {
                    break;
                }
                chunk -= 1;
            }
            previous = i + 1;
            // `name:password@host` without a scheme.
            if let Some(colon) = (chunk..i).find(|&j| self.low[j] == ':')
                && colon + 1 < i
                && !(colon >= chunk + 6 && self.starts(colon - 6, "mailto"))
            {
                self.add_low(chunk, i, Kind::Secret);
                continue;
            }
            let mut start = i;
            while start > chunk {
                let c = self.low[start - 1];
                if !(c.is_alphanumeric() || "._%+-~'".contains(c)) {
                    break;
                }
                start -= 1;
            }
            let mut end = self.run(i + 1, |c| c.is_alphanumeric() || matches!(c, '.' | '-'));
            while end > i + 1 && matches!(self.low[end - 1], '.' | '-') {
                end -= 1;
            }
            let domain = &self.low[i + 1..end];
            let dotted = domain.iter().rposition(|&c| c == '.').is_some_and(|dot| {
                domain.len() > dot + 2 && domain[dot + 1..].iter().any(|c| c.is_alphabetic())
            });
            if start < i && dotted {
                self.add_low(start, end, Kind::Email);
            }
        }
    }

    /// Keys carried in the path of a web address: the user's own key in the
    /// MalwareBazaar download address, and long random looking parts.
    fn address_keys(&mut self) {
        let in_address = |c: char| !c.is_whitespace();
        let in_part = |c: char| !c.is_whitespace() && !matches!(c, '/' | '\\' | '?' | '#');
        // Each address is read once, which keeps this linear.
        let mut taken = 0;
        for i in 0..self.low.len() {
            let ours = self.starts(i, "abuse.ch");
            if i < taken || !(ours || self.starts(i, "://")) {
                continue;
            }
            taken = self.run(i, in_address);
            let mut from = self.run(i + 3, in_part);
            let abuse = self.low[i..from]
                .windows(8)
                .any(|w| w.iter().copied().eq("abuse.ch".chars()));
            let mut secret = false;
            while from < taken && matches!(self.low[from], '/' | '\\') {
                let start = from + 1;
                from = self.run(start, in_part);
                // Whatever follows `exports` is the key, however it looks.
                let part = &self.low[start..from];
                let random = !reads_as_words(part);
                let key = secret || random;
                secret = abuse && part.iter().copied().eq("exports".chars());
                if key {
                    self.add_low(start, from, Kind::Secret);
                }
            }
        }
    }

    /// Private and local addresses. A port stays.
    fn ipv4(&mut self) {
        let part = |c: char| c.is_ascii_digit() || c == '.';
        let mut i = 0;
        while i < self.low.len() {
            let end = self.run(i, part);
            if end == i {
                i += 1;
                continue;
            }
            // The last four groups seen: value, start, end.
            let mut groups: Vec<(Option<u8>, usize, usize)> = Vec::new();
            let mut start = i;
            for j in i..=end {
                if j < end && self.low[j] != '.' {
                    continue;
                }
                let digits: String = self.low[start..j].iter().take(4).collect();
                let value = if j - start <= 3 {
                    digits.parse().ok()
                } else {
                    None
                };
                if groups.len() == 4 {
                    groups.remove(0);
                }
                groups.push((value, start, j));
                if let [
                    (Some(a), from, _),
                    (Some(b), ..),
                    (Some(_), ..),
                    (Some(_), _, to),
                ] = groups[..]
                    && (a == 10
                        || (a == 172 && (16..32).contains(&b))
                        || (a == 192 && b == 168)
                        || (a == 169 && b == 254)
                        || (a == 100 && (64..128).contains(&b)))
                {
                    self.add_low(from, to, Kind::Address);
                }
                start = j + 1;
            }
            i = end;
        }
    }

    /// `fc00::/7` and `fe80::/10`, with a zone if there is one.
    fn ipv6(&mut self) {
        let part = |c: char| c.is_ascii_hexdigit() || matches!(c, ':' | '.');
        let mut i = 0;
        while i < self.low.len() {
            let mut end = self.run(i, part);
            if end == i {
                i += 1;
                continue;
            }
            let colons = self.low[i..end].iter().filter(|&&c| c == ':').count();
            let first = (i..end).find(|&j| {
                (j == i || self.low[j - 1] == ':')
                    && self.run(j, |c| c.is_ascii_hexdigit()) == j + 4
                    && self.low.get(j + 4) == Some(&':')
                    && self.low[j] == 'f'
                    && (matches!(self.low[j + 1], 'c' | 'd')
                        || (self.low[j + 1] == 'e'
                            && matches!(self.low[j + 2], '8'..='9' | 'a' | 'b')))
            });
            if let Some(first) = first
                && colons >= 2
            {
                if self.low.get(end) == Some(&'%') {
                    end = self.run(end + 1, char::is_alphanumeric);
                }
                self.add_low(first, end, Kind::Address);
            }
            i = end;
        }
    }

    /// Windows account identifiers, of the PC or domain and of Entra ID.
    fn sids(&mut self) {
        for i in 0..self.low.len() {
            let prefix = ["s-1-5-21-", "s-1-12-1-"]
                .into_iter()
                .find(|prefix| self.starts(i, prefix));
            if let Some(prefix) = prefix {
                let mut end = self.run(i + prefix.len(), |c| c.is_ascii_digit() || c == '-');
                while self.low[end - 1] == '-' {
                    end -= 1;
                }
                self.add_low(i, end, Kind::User);
            }
        }
    }

    /// Values of options, variables, headers and connection string parts whose
    /// name announces a secret.
    fn named_secrets(&mut self) {
        // Where the name around each character starts and ends.
        let len = self.low.len();
        let mut name_start = vec![0; len];
        let mut name_end = vec![len; len + 1];
        for i in 0..len {
            let joined = i > 0 && is_name_char(self.low[i]) && is_name_char(self.low[i - 1]);
            name_start[i] = if joined { name_start[i - 1] } else { i };
        }
        for i in (0..len).rev() {
            name_end[i] = if is_name_char(self.low[i]) {
                name_end[i + 1]
            } else {
                i
            };
        }

        // Names inside a long value are not read again, which keeps this linear.
        // A short value is: it may be the name of the next secret.
        let mut taken = 0;
        for i in 0..len {
            if self.at[i] < taken {
                continue;
            }
            let start = name_start[i];
            let starts_name = start == i && is_name_char(self.low[i]);
            let slash = start > 0
                && self.low[start - 1] == '/'
                && self
                    .neighbour(self.at[start - 1], -1)
                    .is_none_or(|c| c.is_whitespace() || is_quote(c));
            let option = slash || self.low[start] == '-';

            let word = SECRET_WORDS.iter().find(|w| {
                self.starts(i, w)
                    && !(**w == "pass" && i >= 2 && self.starts(i - 2, "by"))
                    && !(**w == "auth" && self.starts(i + 4, "or") && !self.starts(i + 4, "ori"))
            });
            // A setting or variable name, as in `set MY_KEY value`, gives its
            // value after a space or a comma. A file in a path does not.
            let identifier = starts_name && !option && {
                let mut name = &self.low[i..name_end[i]];
                while let [rest @ .., '.'] = name {
                    name = rest;
                }
                let capitals = (i..i + name.len()).all(|k| !self.raw[self.at[k]].is_lowercase());
                // Dashes at the end close a `-----BEGIN ... KEY-----` line.
                (capitals || name.contains(&'_') || name.contains(&'.'))
                    && name.last() != Some(&'-')
                    && self.neighbour(self.at[i], -1) != Some('\\')
                    && names_secret(name)
            };
            let mut spaced = option || identifier;
            let mut attached_only = false;
            let mut user_option = false;
            let mut signed = false;
            let end = if identifier {
                name_end[i]
            } else if let Some(word) = word {
                let end = i + word.chars().count();
                spaced |= matches!(*word, "bearer" | "securestring");
                name_end[end - 1].max(end)
            } else if starts_name {
                let end = name_end[i];
                let name: String = self.low[i..end.min(i + 16)].iter().collect();
                let bare = name.trim_start_matches('-');
                signed = matches!(bare, "key" | "sig" | "signature");
                user_option = matches!(name.as_str(), "-u" | "--user" | "--proxy-user");
                let password_option = (slash && matches!(bare, "p" | "pw")) || name == "-pw";
                if !(signed || user_option || password_option) {
                    continue;
                }
                // A spaced `/p value` is read as part of the command line.
                attached_only = slash && bare == "p";
                end
            } else {
                continue;
            };

            let mut j = self.at[end - 1] + 1;
            if self.raw.get(j).is_some_and(|&c| is_quote(c)) {
                j += 1;
            }
            let gap = self.skip_space(j);
            let mut assigned = false;
            let value = if matches!(self.raw.get(gap), Some('=' | ':')) {
                assigned = true;
                self.skip_space(gap + 1)
            } else if identifier && self.raw.get(gap) == Some(&',') {
                self.skip_space(gap + 1)
            } else if gap > j && (spaced || user_option) && !attached_only {
                if self.raw.get(gap) == Some(&'-') {
                    continue;
                }
                gap
            } else {
                continue;
            };
            // `key` and `sig` alone are too common without `=` or an option.
            if signed && !(option || assigned) {
                continue;
            }
            let (mut from, mut to) = self.value(value, assigned);
            // `Authorization: Bearer x`: the scheme is not the secret.
            let scheme: String = self.raw[from..to]
                .iter()
                .take(7)
                .map(|&c| fold(c))
                .collect();
            if matches!(scheme.as_str(), "bearer" | "basic" | "token" | "apikey") {
                let next = self.skip_space(to);
                if next > to {
                    (from, to) = self.value(next, assigned);
                }
            }
            // A colon after a drive letter is a path, not `name:password`.
            let drive = self.raw.get(from + 1) == Some(&':')
                && self.raw.get(from + 2).is_some_and(|&c| is_separator(c));
            if user_option && (drive || !self.raw[from..to].contains(&':')) {
                continue;
            }
            self.add(from, to, Kind::Secret);
            if to > from + 64 {
                taken = to;
            }
        }
    }

    /// Keys recognised by how they start, and private key blocks.
    fn known_keys(&mut self) {
        let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
        let mut taken = 0;
        for i in 0..self.low.len() {
            if i < taken {
                continue;
            }
            if self.starts(i, "-----begin") {
                let header_end =
                    (i + 10..self.low.len().min(i + 60)).find(|&j| self.starts(j, "private key"));
                if let Some(header_end) = header_end {
                    let end = (header_end..self.low.len())
                        .find(|&j| self.starts(j, "-----end"))
                        .and_then(|j| (j..self.low.len()).find(|&k| self.starts(k, "key-----")))
                        .map_or(self.low.len(), |k| k + 8);
                    self.add_low(i, end, Kind::Secret);
                    taken = end;
                }
                continue;
            }
            if self
                .neighbour(self.at[i], -1)
                .is_some_and(char::is_alphanumeric)
            {
                continue;
            }
            for &(prefix, more) in KEY_PREFIXES {
                if !self.starts(i, prefix) {
                    continue;
                }
                let end = self.run(i, part);
                if end - i >= prefix.len() + more {
                    self.add_low(i, end, Kind::Secret);
                }
                taken = end;
            }
        }
    }

    /// Adds `word` from its character `from` to its end.
    fn add_word(&mut self, word: &Word, from: usize, kind: Kind) {
        if let (Some(&start), Some(&end)) = (word.at.get(from), word.at.last()) {
            self.add(start, end + 1, kind);
        }
    }

    /// Adds a user name, leaving the domain or computer before it.
    fn add_account(&mut self, word: &Word, from: usize) {
        let value = word.low.get(from..).unwrap_or_default();
        let name = value.iter().rposition(|&c| c == '\\');
        let system = value.ends_with(&['s', 'y', 's', 't', 'e', 'm']) || word.is("nt");
        if !system {
            self.add_word(word, from + name.map_or(0, |i| i + 1), Kind::User);
        }
    }

    /// The value of a header that carries a secret; its scheme stays.
    fn secret_header(&mut self, word: &Word) {
        // Also written as `--header=Name: value`.
        let start = match word.low.iter().position(|&c| c == '=') {
            Some(at) if word.is_option() => at + 1,
            _ => 0,
        };
        let header = |name: &&&str| {
            let rest = word.low.get(start..).unwrap_or_default();
            name.chars().eq(rest.iter().copied().take(name.len()))
        };
        let Some(name) = SECRET_HEADERS.iter().find(header) else {
            return;
        };
        let skip_space = |mut i: usize| {
            while word.low.get(i).is_some_and(|c| c.is_whitespace()) {
                i += 1;
            }
            i
        };
        let mut from = skip_space(start + name.len());
        for scheme in ["bearer ", "basic ", "token ", "apikey "] {
            let rest = word.low.get(from..).unwrap_or_default();
            if scheme.chars().eq(rest.iter().copied().take(scheme.len())) {
                from = skip_space(from + scheme.len());
            }
        }
        self.add_word(word, from, Kind::Secret);
    }

    /// Where a secret is when `word` is one of `options`, or one of the short
    /// options of `curl` written together, as in `-sSu`.
    fn option_value<'a>(
        &self,
        word: &'a Word,
        next: Option<&'a Word>,
        options: &[&str],
        curl: bool,
    ) -> Option<(&'a Word, usize)> {
        let split = word.low.iter().position(|&c| matches!(c, '=' | ':'));
        let name = &word.low[..split.unwrap_or(word.low.len())];
        if options.iter().any(|o| name.iter().copied().eq(o.chars())) {
            return match split {
                Some(split) => Some((word, split + 1)),
                None => next.map(|value| (value, 0)),
            };
        }
        let upper = |i: usize, c: char| word.at.get(i).is_some_and(|&j| self.raw[j] == c);
        let short = word.low.len() > 2 && word.low[0] == '-' && word.low[1] != '-';
        if curl && word.low.first() == Some(&'-') && word.low.get(1) != Some(&'-') {
            // `-E file:password` is the only one that must be upper case.
            let at = (1..word.low.len())
                .take_while(|&i| word.low[i].is_ascii_alphabetic())
                .find(|&i| matches!(word.low[i], 'u' | 'b') || upper(i, 'E'))?;
            let (value, from) = if at + 1 < word.low.len() {
                (word, at + 1)
            } else {
                (next?, 0)
            };
            let certificate = upper(at, 'E') && !value.low.iter().skip(from + 2).any(|&c| c == ':');
            return (!certificate).then_some((value, from));
        }
        let port = upper(1, 'P') && word.low.iter().skip(2).all(char::is_ascii_digit);
        let attached = short
            && !port
            && options
                .iter()
                .any(|o| o.len() == 2 && word.starts(o) && o.starts_with('-'));
        attached.then_some((word, 2))
    }

    /// Names and passwords found by their place in a command.
    fn command_line(&mut self) {
        for words in commands(&self.raw) {
            let mut net = false;
            // Inside `net user` or `net use`, and how many arguments were seen.
            let mut net_user = None;
            let mut net_use = false;
            let mut attached = false;
            let mut rar = false;
            // Options that give a secret to the programs seen so far.
            let mut options: Vec<&str> = Vec::new();
            let mut curl = false;
            let (mut port, mut upper_port) = (false, false);
            let mut gh = false;
            // `reg add /v API_KEY /d value`, in either order.
            if words
                .windows(2)
                .any(|w| w[0].is("/v") && names_secret(&w[1].low))
            {
                options.push("/d");
            }
            for (i, word) in words.iter().enumerate() {
                let next = words.get(i + 1);
                let program = word.program();
                attached |= ATTACHED_PASSWORD_PROGRAMS.contains(&program.as_str());
                rar |= matches!(program.as_str(), "rar" | "unrar" | "winrar");
                curl |= program == "curl";
                port |= PORT_PROGRAMS.contains(&program.as_str());
                upper_port |= UPPER_PORT_PROGRAMS.contains(&program.as_str());
                options.extend(secret_options(&program).unwrap_or_default());
                // `docker login -p`, and the same in other tools.
                if word.is("login") {
                    options.push("-p");
                }
                gh |= program == "gh";
                // `gh secret set NAME --body value`.
                if gh && word.is("secret") {
                    options.extend(["--body", "-b"]);
                }
                self.secret_header(word);
                if let Some((value, from)) = self.option_value(word, next, &options, curl) {
                    self.add_word(value, from, Kind::Secret);
                }

                // Arguments of `net user` and `net use` may start with `-`.
                let argument = (net_user.is_some() || net_use) && word.starts("-");
                if word.is_option() && !argument {
                    // `/name:value` or `-name value`.
                    let colon = word.low.iter().position(|&c| c == ':');
                    let name: String = word.low[..colon.unwrap_or(word.low.len())]
                        .iter()
                        .take(8)
                        .collect();
                    let (value, from) = match colon {
                        Some(colon) => (Some(word), colon + 1),
                        None => (next.filter(|v| !v.is_option() || v.is_path()), 0),
                    };
                    if let Some(value) = value {
                        match name.as_str() {
                            "/user" | "/u" | "/ru" => self.add_account(value, from),
                            // `name:password` is taken whole as a secret.
                            "-u" if !value.is_path() && !value.low.contains(&':') => {
                                self.add_account(value, from);
                            }
                            "/rp" => self.add_word(value, from, Kind::Secret),
                            "-p" | "/p" if !value.is_path() => {
                                let upper = word.at.get(1).is_some_and(|&j| self.raw[j] == 'P');
                                let is_port = if upper { upper_port || port } else { port };
                                if !(is_port && value.is_port()) {
                                    self.add_word(value, from, Kind::Secret);
                                }
                            }
                            _ => {}
                        }
                    }
                    let upper = word.at.get(1).is_some_and(|&j| self.raw[j] == 'P');
                    let port = upper && word.low.iter().skip(2).all(char::is_ascii_digit);
                    if attached && word.starts("-p") && !word.is("-pw") && !port {
                        self.add_word(word, 2, Kind::Secret);
                    }
                    if rar && word.starts("-hp") {
                        self.add_word(word, 3, Kind::Secret);
                    }
                } else if net && (word.is("user") || word.is("use")) {
                    net_use = word.is("use");
                    net_user = (!net_use).then_some(0);
                    net = false;
                } else if let Some(seen) = &mut net_user {
                    if !word.is("*") {
                        if *seen == 0 {
                            self.add_account(word, 0);
                        } else {
                            self.add_word(word, 0, Kind::Secret);
                        }
                    }
                    *seen += 1;
                } else if net_use {
                    let device = word.low.last() == Some(&':') || word.is("*");
                    if !device && !word.starts("\\\\") {
                        self.add_word(word, 0, Kind::Secret);
                    }
                } else {
                    net = matches!(program.as_str(), "net" | "net1");
                }
            }
        }
    }

    fn long_runs(&mut self) {
        let mut i = 0;
        while i < self.low.len() {
            let end = self.run(i, is_run_char);
            if end == i {
                i += 1;
                continue;
            }
            if end - i >= 20 && !reads_as_words(&self.low[i..end]) {
                self.add_low(i, end, Kind::Secret);
            }
            i = end;
        }
    }

    /// The command passed to PowerShell as base64.
    fn encoded_commands(&mut self) {
        for i in 0..self.low.len() {
            if !matches!(self.low[i], '-' | '/') {
                continue;
            }
            let end = self.run(i + 1, |c| c.is_ascii_alphabetic());
            let name: String = self.low[i + 1..end.min(i + 16)].iter().collect();
            if name.is_empty() || !("encodedcommand".starts_with(&name) || name == "ec") {
                continue;
            }
            let mut j = self.at[end - 1] + 1;
            if self.raw.get(j).is_some_and(|&c| c == ':' || is_quote(c)) {
                j += 1;
            }
            let value = self.skip_space(j);
            if value == self.at[end - 1] + 1 {
                continue;
            }
            // Read only as far as base64 goes, so this stays linear.
            let mut from = value;
            if self.raw.get(from).is_some_and(|&c| is_quote(c)) {
                from += 1;
            }
            let (mut to, mut chars) = (from, 0);
            while let Some(&c) = self.raw.get(to) {
                if c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=') {
                    chars += 1;
                } else if !is_noise(c) {
                    break;
                }
                to += 1;
            }
            let ends = self
                .raw
                .get(to)
                .is_none_or(|&c| c.is_whitespace() || is_quote(c));
            if chars >= 16 && ends {
                self.add(from, to, Kind::Encoded);
            }
        }
    }
}

fn is_guid(run: &[char]) -> bool {
    run.len() == 36
        && run.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == '-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// See the rule for long mixed runs at the top of this module.
fn reads_as_words(run: &[char]) -> bool {
    let mut rest = Vec::with_capacity(run.len());
    let mut i = 0;
    while i < run.len() {
        if run.get(i..i + 36).is_some_and(is_guid) {
            rest.push('/');
            i += 36;
        } else {
            rest.push(run[i]);
            i += 1;
        }
    }
    let letters = rest.iter().any(char::is_ascii_alphabetic);
    let digits = rest.iter().any(char::is_ascii_digit);
    if rest.len() < 20 || !(letters && digits) {
        return true;
    }
    let (mut words, mut mixed) = (0, 0);
    for word in rest
        .split(|c| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
    {
        words += 1;
        let count = word.iter().filter(|c| c.is_ascii_digit()).count();
        if count == 0 || count == word.len() {
            continue;
        }
        mixed += 1;
        let changes = word
            .windows(2)
            .filter(|p| p[0].is_ascii_digit() != p[1].is_ascii_digit())
            .count();
        if word.len() > 5 && (changes > 1 || count > 4) {
            return false;
        }
    }
    mixed <= 1 || mixed * 2 <= words
}

impl Redactor {
    /// An empty name means it is not known.
    pub fn new(user_name: &str, computer_name: &str, placeholders: Placeholders) -> Self {
        Self {
            user_name: fold_name(user_name),
            computer_name: fold_name(computer_name),
            placeholders,
        }
    }

    fn all_placeholders(&self) -> [&str; 6] {
        let p = &self.placeholders;
        [
            &p.user,
            &p.computer,
            &p.email,
            &p.address,
            &p.secret,
            &p.encoded,
        ]
    }

    fn placeholder(&self, kind: Kind) -> &str {
        let p = &self.placeholders;
        match kind {
            Kind::User => &p.user,
            Kind::Computer => &p.computer,
            Kind::Email => &p.email,
            Kind::Address => &p.address,
            Kind::Secret => &p.secret,
            Kind::Encoded => &p.encoded,
        }
    }

    #[cfg(test)]
    pub fn redact(&self, text: &str) -> String {
        self.repeat(text, true)
    }

    /// With `guess`, secrets are also found by their place in a command and by
    /// how they look.
    fn repeat(&self, text: &str, guess: bool) -> String {
        // A placeholder can give the text next to it a boundary it did not
        // have, so look again until nothing changes. The limit keeps the time
        // proportional to the length.
        let mut out = self.pass(text, guess);
        if out == text {
            return out;
        }
        for _ in 0..3 {
            let next = self.pass(&out, guess);
            if next == out {
                break;
            }
            out = next;
        }
        out
    }

    fn pass(&self, text: &str, guess: bool) -> String {
        let raw: Vec<char> = text.chars().collect();
        let mut placeholder_end = vec![0; raw.len()];
        for placeholder in self.all_placeholders() {
            let word: Vec<char> = placeholder.chars().collect();
            if word.is_empty() {
                continue;
            }
            for i in 0..raw.len() {
                if raw[i..].starts_with(&word) {
                    placeholder_end[i] = placeholder_end[i].max(i + word.len());
                }
            }
        }
        let (mut low, mut at) = (Vec::new(), Vec::new());
        for (i, &c) in raw.iter().enumerate() {
            if !is_noise(c) && !is_quote(c) {
                low.push(fold(c));
                at.push(i);
            }
        }
        let mut scan = Scan {
            raw,
            low,
            at,
            spans: Vec::new(),
            placeholder_end,
        };
        scan.user_folders();
        scan.names(&self.user_name, Kind::User);
        scan.names(&self.computer_name, Kind::Computer);
        scan.at_signs();
        scan.address_keys();
        scan.ipv4();
        scan.ipv6();
        scan.sids();
        scan.known_keys();
        scan.named_secrets();
        if guess {
            scan.command_line();
            scan.long_runs();
            scan.encoded_commands();
        }

        // Whatever lies inside a placeholder was already redacted.
        let mut reach = 0;
        let reaches: Vec<usize> = scan
            .placeholder_end
            .iter()
            .map(|&end| {
                reach = reach.max(end);
                reach
            })
            .collect();
        scan.spans.retain(|&(from, to, _)| reaches[from] < to);
        scan.spans.sort_by_key(|&(from, ..)| from);

        let mut out = String::with_capacity(text.len());
        let mut copied = 0;
        let mut spans = scan.spans.into_iter().peekable();
        while let Some((from, mut to, mut kind)) = spans.next() {
            while let Some((_, next_to, next_kind)) = spans.next_if(|&(next, ..)| next < to) {
                to = to.max(next_to);
                if next_kind > kind {
                    kind = next_kind;
                }
            }
            out.extend(&scan.raw[copied..from]);
            out.push_str(self.placeholder(kind));
            copied = to;
        }
        out.extend(&scan.raw[copied..]);
        out
    }

    /// Cleans, redacts, and only then shortens: a cut cannot leave part of a
    /// secret that is no longer recognised.
    pub(crate) fn safe(&self, text: &str, max_chars: usize) -> String {
        self.fit(text, max_chars, true)
    }

    /// [`Self::safe`] for paths, file names and names of automatic starts: a
    /// random looking name is evidence there, so it is not taken for a secret.
    /// Personal data, announced secrets and keys of a known kind are still replaced.
    pub(crate) fn safe_path(&self, text: &str, max_chars: usize) -> String {
        self.fit(text, max_chars, false)
    }

    fn fit(&self, text: &str, max_chars: usize, guess: bool) -> String {
        let (read, cut) = bounded(text);
        let redacted = self.repeat(&clean(read, usize::MAX), guess);
        let placeholders = self.all_placeholders();
        if cut {
            // Only the start is shown: the end of what was read is where
            // something may have been cut in two.
            keep_start(redacted, max_chars, &placeholders)
        } else {
            shorten(redacted, max_chars, &placeholders)
        }
    }
}

#[cfg(test)]
mod tests;
