//! What the other places where a program can settle say, on their own.

use std::net::Ipv4Addr;

use tripwarden_core::{
    Browser, BrowserExtension, BrowserShortcut, ExtensionSource, HostsEntry, Weight,
};

use crate::definitions::{program_name, tokens};
use crate::tables::{
    ADDONS_STORE, BANK_SITES, BROWSERS, CHROME_STORE, DANGEROUS_OPTIONS, EDGE_STORE, PAGE_ENDINGS,
    SECURITY_SITES, UPDATE_SITES,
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

/// A name as it is compared: without its final dot, whatever its case. Only ASCII letters are
/// folded, so that a letter that merely looks like one of them stays different.
pub(crate) fn normal_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// What a shortcut adds to a browser and how much it says: a dangerous option, else an address.
pub(crate) fn shortcut_reason(shortcut: &BrowserShortcut) -> Option<(Weight, String)> {
    let browser = program_name(&shortcut.target).to_ascii_lowercase();
    if !BROWSERS.contains(&browser.as_str()) {
        return None;
    }
    let firefox = browser == "firefox";
    let mut address = None;
    let mut profile = false;
    for token in tokens(&shortcut.arguments) {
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
                if DANGEROUS_OPTIONS.contains(&name.as_str()) {
                    return Some((Weight::Medium, format!("--{name}")));
                }
                // Firefox takes the profile as the next word, which may look like a site.
                profile = firefox && matches!(name.as_str(), "p" | "profile");
            }
            None if address.is_none() && is_address(&token) => address = Some(token),
            None => {}
        }
    }
    address.map(|address| (Weight::Weak, address))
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
