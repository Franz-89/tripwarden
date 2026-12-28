//! What the other places where a program can settle say, on their own.

use tripwarden_core::{Browser, BrowserExtension, ExtensionSource, HostsEntry, Weight};

use crate::tables::{
    ADDONS_STORE, BANK_SITES, CHROME_STORE, EDGE_STORE, SECURITY_SITES, UPDATE_SITES,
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
