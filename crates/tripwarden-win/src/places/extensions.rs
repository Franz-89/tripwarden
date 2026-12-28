//! What browser policies and files say about extensions to install.

use std::collections::HashMap;
use std::rc::Rc;

use serde_json::Value;
use tripwarden_core::BrowserExtension;

/// One item of `ExtensionInstallForcelist`: `id`, or `id;update address`.
pub(super) fn forced(item: &str) -> Option<(String, Option<String>)> {
    let (id, url) = match item.split_once(';') {
        Some((id, url)) => (id, Some(url.trim())),
        None => (item, None),
    };
    let url = url.filter(|url| !url.is_empty()).map(str::to_owned);
    Some((id.trim().to_owned(), url)).filter(|(id, _)| !id.is_empty())
}

/// Whether an `installation_mode` of `ExtensionSettings` installs the extension.
pub(super) fn installs(mode: &str) -> bool {
    matches!(mode, "force_installed" | "normal_installed")
}

/// Most extensions of one user, or of the machine, and most memory their texts take.
pub(super) const MAX_EXTENSIONS: usize = 500;
pub(super) const MAX_TEXT_BYTES: usize = 256 * 1024;

/// What one JSON installs, each identifier with its address, within the limits above: one
/// entry can name any number of identifiers for one long address.
#[derive(Debug, Default, PartialEq)]
pub(super) struct Listed {
    pub items: Vec<(String, Option<Rc<str>>)>,
    bytes: usize,
    /// There was more: it is not read whole.
    pub cut: bool,
}

impl Listed {
    /// Whether there was room.
    fn add(&mut self, id: &str, url: Option<&Rc<str>>) -> bool {
        let bytes = self.bytes + id.len() + url.map_or(0, |url| url.len());
        if self.items.len() >= MAX_EXTENSIONS || bytes > MAX_TEXT_BYTES {
            self.cut = true;
            return false;
        }
        self.bytes = bytes;
        self.items.push((id.to_owned(), url.cloned()));
        true
    }
}

/// The extensions that the JSON of `ExtensionSettings` installs; `None` when it cannot be
/// read.
pub(super) fn settings(json: &str) -> Option<Listed> {
    let settings = parse(json)?;
    let mut found = Listed::default();
    installed(&settings, &mut found);
    Some(found)
}

/// The extensions that a `policies.json` of Firefox installs.
pub(super) fn policies_file(json: &str) -> Option<Listed> {
    let file = parse(json)?;
    let mut found = Listed::default();
    installed(&file["policies"]["ExtensionSettings"], &mut found);
    let listed = file["policies"]["Extensions"]["Install"].as_array();
    for source in listed.into_iter().flatten().filter_map(Value::as_str) {
        // Only the address is given: it stands for the identifier too.
        if !found.add(source, Some(&Rc::from(source))) {
            break;
        }
    }
    Some(found)
}

/// Where each browser gets the extensions of its own store.
const STORES: [&str; 3] = [
    "https://clients2.google.com/",
    "https://edge.microsoft.com/",
    "https://addons.mozilla.org/",
];

/// One item for each identifier that one source of one browser names: the rules keep no more,
/// and an address that is not a store's is the one to tell.
pub(super) fn one_each(found: Vec<BrowserExtension>) -> Vec<BrowserExtension> {
    let outside = |url: &Option<String>| {
        url.as_ref()
            .is_some_and(|url| !STORES.iter().any(|store| url.starts_with(store)))
    };
    let mut kept: Vec<BrowserExtension> = Vec::new();
    let mut at = HashMap::new();
    for item in found {
        let key = (item.browser, item.id.clone(), item.source);
        match at.get(&key) {
            Some(&at) => {
                let before: &mut BrowserExtension = &mut kept[at];
                if outside(&item.update_url) && !outside(&before.update_url) {
                    *before = item;
                }
            }
            None => {
                at.insert(key, kept.len());
                kept.push(item);
            }
        }
    }
    kept
}

/// Nesting is limited by the parser.
fn parse(json: &str) -> Option<Value> {
    serde_json::from_str(&without_trailing_commas(
        json.trim_start_matches('\u{FEFF}'),
    ))
    .ok()
}

/// `json` without the commas before a closing bracket, which the browsers take.
fn without_trailing_commas(json: &str) -> String {
    let mut plain = String::with_capacity(json.len());
    // Where the last comma outside a string is, while only spaces follow it.
    let mut comma = None;
    let (mut quoted, mut escaped) = (false, false);
    for c in json.chars() {
        if quoted {
            quoted = escaped || c != '"';
            escaped = !escaped && c == '\\';
        } else if matches!(c, ']' | '}') {
            if let Some(at) = comma.take() {
                plain.remove(at);
            }
        } else if c == ',' {
            comma = Some(plain.len());
        } else if !c.is_whitespace() {
            comma = None;
            quoted = c == '"';
        }
        plain.push(c);
    }
    plain
}

fn installed(settings: &Value, found: &mut Listed) {
    for (key, of) in settings.as_object().into_iter().flatten() {
        // `*` and `update_url:..` set defaults: they install nothing.
        let mode = of["installation_mode"].as_str();
        if key == "*" || key.starts_with("update_url:") || !mode.is_some_and(installs) {
            continue;
        }
        // Firefox names the address `install_url`.
        let url = of["update_url"].as_str().or(of["install_url"].as_str());
        let url = url.map(Rc::from);
        // Chrome takes several identifiers in one key.
        for id in key.split(',').map(str::trim).filter(|id| !id.is_empty()) {
            if !found.add(id, url.as_ref()) {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(id: &str, url: Option<&str>) -> (String, Option<String>) {
        (id.to_owned(), url.map(str::to_owned))
    }

    fn listed(read: Option<Listed>) -> Option<Vec<(String, Option<String>)>> {
        let items = read?.items.into_iter();
        Some(items.map(|(id, url)| found(&id, url.as_deref())).collect())
    }

    #[test]
    fn items_of_the_forced_list() {
        assert_eq!(
            forced("abc;https://u/x"),
            Some(found("abc", Some("https://u/x")))
        );
        assert_eq!(forced(" abc ; "), Some(found("abc", None)));
        assert_eq!(forced(";https://u"), None);
        assert_eq!(forced(""), None);
    }

    #[test]
    fn only_the_settings_that_install() {
        let json = r#"{"*":{"installation_mode":"force_installed"},
            "update_url:https://x":{"installation_mode":"force_installed"},
            "a,b":{"installation_mode":"force_installed","update_url":"u"},
            "c@d":{"installation_mode":"normal_installed","install_url":"v"},
            "e":{"installation_mode":"blocked"},"f":{},"g":1}"#;
        assert_eq!(
            listed(settings(json)),
            Some(vec![
                found("a", Some("u")),
                found("b", Some("u")),
                found("c@d", Some("v"))
            ])
        );
        for broken in ["", "[", &"[".repeat(100_000)] {
            assert_eq!(listed(settings(broken)), None, "{}", broken.len());
        }
        for nothing in ["1", "[1]"] {
            assert_eq!(listed(settings(nothing)), Some(Vec::new()), "{nothing}");
        }
    }

    #[test]
    fn an_address_outside_the_stores_is_the_one_told() {
        let item = |url: &str| BrowserExtension {
            browser: tripwarden_core::Browser::Chrome,
            id: "a".to_owned(),
            source: tripwarden_core::ExtensionSource::Policy,
            update_url: Some(url.to_owned()),
            scope: tripwarden_core::UserScope::Machine,
        };
        let store = item("https://clients2.google.com/service/update2/crx");
        let other = item("https://elsewhere.example/crx");
        for found in [[store.clone(), other.clone()], [other.clone(), store]] {
            assert_eq!(one_each(found.to_vec()), std::slice::from_ref(&other));
        }
    }

    #[test]
    fn a_policies_file_of_firefox() {
        let json = "\u{FEFF}{\"policies\":{\"Extensions\":{\"Install\":[\"file:///a.xpi\",2]},
            \"ExtensionSettings\":{\"x@y\":{\"installation_mode\":\"force_installed\"}}}}";
        assert_eq!(
            listed(policies_file(json)),
            Some(vec![
                found("x@y", None),
                found("file:///a.xpi", Some("file:///a.xpi"))
            ])
        );
        assert_eq!(listed(policies_file("{}")), Some(Vec::new()));
        assert_eq!(listed(policies_file("{")), None);
    }

    #[test]
    fn many_identifiers_do_not_multiply_a_long_address() {
        let ids = (0..2000)
            .map(|n| format!("i{n}"))
            .collect::<Vec<_>>()
            .join(",");
        let url = "u".repeat(10_000);
        let json = format!(
            r#"{{"{ids}":{{"installation_mode":"force_installed","update_url":"{url}"}}}}"#
        );
        let found = settings(&json).expect("settings");
        let items = found.items.iter();
        let bytes: usize = items
            .map(|(id, url)| id.len() + url.as_ref().map_or(0, |url| url.len()))
            .sum();
        assert!(bytes <= MAX_TEXT_BYTES, "{bytes} bytes");
        assert!(found.cut);
        // One address, however many share it.
        let first = found.items[0].1.as_ref().expect("an address");
        let shared = |url: &Option<Rc<str>>| url.as_ref().is_some_and(|url| Rc::ptr_eq(url, first));
        assert!(found.items.iter().all(|(_, url)| shared(url)));

        let short = json.replace(&url, "u");
        let found = settings(&short).expect("settings");
        assert_eq!((found.items.len(), found.cut), (MAX_EXTENSIONS, true));
    }

    #[test]
    fn trailing_commas_are_taken() {
        let json = r#"{"a,]":{"installation_mode":"force_installed",},}"#;
        assert_eq!(
            listed(settings(json)),
            Some(vec![found("a", None), found("]", None)])
        );
    }
}
