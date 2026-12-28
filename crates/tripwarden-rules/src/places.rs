//! What the other places where a program can settle say, on their own.

use tripwarden_core::{Browser, BrowserExtension, ExtensionSource, Weight};

use crate::tables::{ADDONS_STORE, CHROME_STORE, EDGE_STORE};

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
