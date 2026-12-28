//! What the other places where a program can settle say, on their own.

use std::net::Ipv4Addr;

use tripwarden_core::{
    Browser, BrowserExtension, BrowserShortcut, ExtensionSource, HostsEntry, Weight, WinPath,
};

use crate::definitions::program_name;
use crate::tables::{
    ADDONS_STORE, BANK_SITES, BROWSERS, CHROME_STORE, DANGEROUS_OPTIONS, EDGE_STORE,
    FIREFOX_OPTION, PAGE_ENDINGS, SECURITY_SITES, UPDATE_SITES,
};

/// Longest name of a host, with its final dot.
const MAX_HOST_BYTES: usize = 254;

/// How much an extension says; `None` when it says nothing. A policy forced on a PC nobody is
/// known to manage is the sign; installers also use the registry and files, so those need an
/// update address that is not a store of that browser.
pub(crate) fn extension_weight(
    extension: &BrowserExtension,
    managed: Option<bool>,
) -> Option<Weight> {
    match extension.source {
        ExtensionSource::Policy => (managed == Some(false)).then_some(Weight::Medium),
        ExtensionSource::Registry | ExtensionSource::File => {
            let url = extension.update_url.as_deref()?;
            (!from_store(extension.browser, url)).then_some(Weight::Weak)
        }
    }
}

fn from_store(browser: Browser, url: &str) -> bool {
    let stores: &[(&str, &str)] = match browser {
        Browser::Chrome => &[CHROME_STORE],
        // Edge takes extensions of the Chrome store too.
        Browser::Edge => &[EDGE_STORE, CHROME_STORE],
        Browser::Firefox => &[ADDONS_STORE],
    };
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    // A backslash ends the host for browsers, as a slash does.
    let end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    let (host, path) = rest.split_at(end);
    let host = host.strip_suffix('.').unwrap_or(host);
    scheme.eq_ignore_ascii_case("https")
        && stores
            .iter()
            .any(|(store, start)| host.eq_ignore_ascii_case(store) && path.starts_with(start))
}

/// Whether a line of the `hosts` file is worth reporting. The collector asks before sending, so
/// that a long list of blocked advertisements sends nothing.
pub fn hosts_entry_matters(entry: &HostsEntry) -> bool {
    hosts_site(entry).is_some()
}

/// The site, among those a line of the `hosts` file is judged by, that this one is about; `None`
/// when it does not [matter](hosts_entry_matters). Lines about the same site make one clue.
pub fn hosts_entry_site(entry: &HostsEntry) -> Option<&'static str> {
    hosts_site(entry).map(|(site, _)| site)
}

/// The listed site a line is about, and whether it only blocks it. Lists that block
/// advertisements and trackers are common, so blocking counts for security and update sites only.
pub(crate) fn hosts_site(entry: &HostsEntry) -> Option<(&'static str, bool)> {
    if entry.host.len() > MAX_HOST_BYTES {
        return None;
    }
    let host = normal_host(&entry.host);
    let blocked = entry.blocks();
    let banks = if blocked { &[] } else { BANK_SITES };
    [SECURITY_SITES, UPDATE_SITES, banks]
        .into_iter()
        .flatten()
        .find(|site| {
            host.strip_suffix(**site)
                .is_some_and(|under| under.is_empty() || under.ends_with('.'))
        })
        .map(|site| (*site, blocked))
}

/// Every site a line of the `hosts` file can be about.
pub(crate) fn listed_sites() -> impl Iterator<Item = &'static str> {
    [SECURITY_SITES, UPDATE_SITES, BANK_SITES]
        .into_iter()
        .flatten()
        .copied()
}

/// A name as it is compared: without its final dot, whatever its case. Only ASCII letters are
/// folded, so that a letter that merely looks like one of them stays different.
pub(crate) fn normal_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// The browser that the program `path` is, also under its short name: Windows calls
/// `chrome_proxy.exe` `CHROME~1.EXE`, the first six characters and a number.
pub fn browser_of(path: &WinPath) -> Option<&'static str> {
    let name = program_name(path).to_ascii_lowercase();
    let stem = name.split_once('~').and_then(|(stem, number)| {
        let numbered = !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit());
        (stem.len() == 6 && numbered).then_some(stem)
    });
    let is = |browser: &&&str| match stem {
        // A name of at most eight characters is its own short name.
        Some(stem) => browser.len() > 8 && browser.starts_with(stem),
        None => **browser == name,
    };
    BROWSERS.iter().find(is).copied()
}

/// What a shortcut adds to a browser and how much it says: a dangerous option, else an address.
pub fn shortcut_reason(shortcut: &BrowserShortcut) -> Option<(Weight, String)> {
    let browser = browser_of(&shortcut.target)?;
    let firefox = browser == "firefox";
    let mut address = None;
    let mut profile = false;
    for argument in windows_arguments(&shortcut.arguments) {
        // Browsers trim each argument before reading it.
        let token = argument.trim();
        // What follows is the name of a profile, unless it is another option.
        if std::mem::take(&mut profile) && !token.starts_with(['-', '/']) {
            continue;
        }
        // Chromium on Windows takes `--`, `-` and `/`, in any case.
        let option = token
            .strip_prefix("--")
            .or_else(|| token.strip_prefix('-'))
            .or_else(|| token.strip_prefix('/'));
        match option {
            Some(option) => {
                let name = option.split('=').next().unwrap_or(option);
                let name = name.to_ascii_lowercase();
                if DANGEROUS_OPTIONS.contains(&name.as_str()) || (firefox && name == FIREFOX_OPTION)
                {
                    return Some((Weight::Medium, format!("--{name}")));
                }
                // Firefox takes the profile as the next word, which may look like a site.
                profile = firefox && matches!(name.as_str(), "p" | "profile");
            }
            None if address.is_none() && is_address(token) => address = Some(token.to_owned()),
            None => {}
        }
    }
    address.map(|address| (Weight::Weak, address))
}

/// The arguments of a command line as Windows gives them to a program, that is as
/// `CommandLineToArgvW` splits what follows the name of the program. Only spaces and tabs
/// separate, only double quotes quote, and backslashes count only before a quote.
pub(crate) fn windows_arguments(line: &str) -> Vec<String> {
    let mut arguments = Vec::new();
    let mut argument = String::new();
    let mut started = false;
    // Quotes counted since the text was last unquoted: inside quotes when 1.
    let mut quotes = 0;
    let mut backslashes = 0_usize;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if matches!(ch, ' ' | '\t') && quotes == 0 {
            if std::mem::take(&mut started) {
                arguments.push(std::mem::take(&mut argument));
            }
            backslashes = 0;
            continue;
        }
        started = true;
        match ch {
            '\\' => {
                argument.push(ch);
                backslashes += 1;
            }
            '"' => {
                // Half of the backslashes before a quote stay; an odd one makes it text.
                let text = backslashes % 2 == 1;
                argument.truncate(argument.len() - backslashes.div_ceil(2));
                backslashes = 0;
                if text {
                    argument.push('"');
                } else {
                    quotes += 1;
                }
                // Of the quotes that follow at once, every third is one of the text.
                while chars.next_if_eq(&'"').is_some() {
                    quotes += 1;
                    if quotes == 3 {
                        argument.push('"');
                        quotes = 0;
                    }
                }
                if quotes == 2 {
                    quotes = 0;
                }
            }
            _ => {
                argument.push(ch);
                backslashes = 0;
            }
        }
    }
    if started {
        arguments.push(argument);
    }
    arguments
}

/// The arguments of a command line as the C runtime of Microsoft gives them to a program built
/// with it. It differs from [`windows_arguments`] in one thing: inside quotes, two quotes in a
/// row are a quote of the text and leave the quotes open.
pub(crate) fn runtime_arguments(line: &str) -> Vec<String> {
    let mut arguments = Vec::new();
    let mut argument = String::new();
    let (mut started, mut quoted) = (false, false);
    let mut backslashes = 0_usize;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if matches!(ch, ' ' | '\t') && !quoted {
            if std::mem::take(&mut started) {
                arguments.push(std::mem::take(&mut argument));
            }
            backslashes = 0;
            continue;
        }
        started = true;
        if ch == '\\' {
            argument.push(ch);
            backslashes += 1;
            continue;
        }
        if ch != '"' {
            argument.push(ch);
        } else {
            // Half of the backslashes before a quote stay; an odd one makes it text.
            argument.truncate(argument.len() - backslashes.div_ceil(2));
            if backslashes % 2 == 1 || (quoted && chars.next_if_eq(&'"').is_some()) {
                argument.push('"');
            } else {
                quoted = !quoted;
            }
        }
        backslashes = 0;
    }
    if started {
        arguments.push(argument);
    }
    arguments
}

/// Whether a browser would open a word of its command line as something from the internet.
fn is_address(word: &str) -> bool {
    let word = word.to_lowercase();
    let schemes = ["http:", "https:", "ftp:", "data:", "javascript:"];
    if schemes.iter().any(|scheme| word.starts_with(scheme)) || word.starts_with("www.") {
        return true;
    }
    if word.contains("://") {
        return !word.starts_with("file:");
    }
    if word.contains('\\') {
        return false;
    }
    // A name without a scheme, as in `example.com/page`.
    let host = word.split(['/', '?', '#']).next().unwrap_or_default();
    let host = match host.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() => host,
        _ => host,
    };
    let host = host.trim_end_matches('.');
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    let mut labels = host.split('.').rev();
    let ending = labels.next().unwrap_or_default();
    let is_label =
        |label: &str| !label.is_empty() && label.chars().all(|c| c.is_alphanumeric() || c == '-');
    let mut under = labels.peekable();
    under.peek().is_some()
        && under.all(is_label)
        && ending.chars().count() >= 2
        && (ending.chars().all(char::is_alphabetic) || ending.starts_with("xn--"))
        && !PAGE_ENDINGS.contains(&ending)
}

#[cfg(test)]
mod tests {
    use super::{runtime_arguments, windows_arguments};

    #[test]
    fn arguments_are_split_as_windows_does() {
        let cases: &[(&str, &[&str])] = &[
            ("", &[]),
            (" \t ", &[]),
            ("a  b\tc", &["a", "b", "c"]),
            (r#""a b" c"#, &["a b", "c"]),
            (r#"a"b c"d"#, &["ab cd"]),
            (r#""" x """#, &["", "x", ""]),
            (r#""unclosed quote"#, &["unclosed quote"]),
            (r"a\\b c\", &[r"a\\b", r"c\"]),
            (r#"a\" b"#, &[r#"a""#, "b"]),
            (r#"a\\"b c""#, &[r"a\b c"]),
            (r#"a\\\"b"#, &[r#"a\"b"#]),
            (r#""a""b c"#, &[r#"a"b"#, "c"]),
            (r#""""a b""""#, &[r#""a"#, r#"b""#]),
            ("' a'", &["'", "a'"]),
            ("a\nb", &["a\nb"]),
        ];
        for (line, arguments) in cases {
            assert_eq!(windows_arguments(line), *arguments, "{line:?}");
        }
    }

    #[test]
    fn arguments_are_split_as_the_c_runtime_does() {
        let cases: &[(&str, &[&str])] = &[
            ("", &[]),
            ("a  b\tc", &["a", "b", "c"]),
            (r#"a"b c"d"#, &["ab cd"]),
            (r#""" x """#, &["", "x", ""]),
            (r#""unclosed quote"#, &["unclosed quote"]),
            (r"a\\b c\", &[r"a\\b", r"c\"]),
            (r#"a\" b"#, &[r#"a""#, "b"]),
            (r#"a\\"b c""#, &[r"a\b c"]),
            (r#"a\\\"b"#, &[r#"a\"b"#]),
            // The quotes stay open after two of them.
            (r#""a""b c"#, &[r#"a"b c"#]),
            (r#""a"" b" c"#, &[r#"a" b"#, "c"]),
            (r#""""a b""""#, &[r#""a b""#]),
            (r#"x\""a"" b\\" -w"#, &[r#"x"a" b\"#, "-w"]),
        ];
        for (line, arguments) in cases {
            assert_eq!(runtime_arguments(line), *arguments, "{line:?}");
        }
    }
}
