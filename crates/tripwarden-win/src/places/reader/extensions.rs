//! Extensions that policies, registry keys and files of Firefox tell a browser to install. The
//! places are those the vendors publish for Chrome, Edge and Firefox.

use std::io::Read;
use std::ptr;

use tripwarden_core::{Browser, BrowserExtension, ExtensionSource, UserScope};
use windows_sys::Win32::Foundation::FALSE;
use windows_sys::Win32::NetworkManagement::NetManagement::{
    DSREG_DEVICE_JOIN, NetApiBufferFree, NetFreeAadJoinInformation, NetGetAadJoinInformation,
    NetGetJoinInformation, NetSetupDomainName,
};
use windows_sys::Win32::System::Registry::HKEY;

use super::super::extensions::{
    Listed, MAX_EXTENSIONS, MAX_TEXT_BYTES, forced, installs, one_each, policies_file, settings,
};
use super::{Failures, Hive, TOO_LARGE, folder, held, key};
use crate::autostart::registry::{Key, Value};
use crate::places::Place;
use crate::watch::{Root, Target};
use crate::winpath::{canonical, patience};

/// Most values or subkeys of one key, and most data of its values.
const MAX_ITEMS: usize = 1000;
const MAX_DATA_BYTES: usize = 4 * 1024 * 1024;
/// Longest `policies.json`, or JSON in a value.
const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// The views of the registry entries of extensions and of `App Paths`. The browsers read those
/// of the machine in the 32-bit view; a user has one.
fn views(scope: &UserScope) -> &'static [&'static str] {
    match scope {
        UserScope::Machine => &["", r"\Wow6432Node"],
        UserScope::User(_) => &[""],
    }
}

/// Each browser built on Chromium: its policy key and the key of its registry entries.
const CHROMIUM: [(Browser, &str, &str); 2] = [
    (
        Browser::Chrome,
        r"Policies\Google\Chrome",
        r"Google\Chrome\Extensions",
    ),
    (
        Browser::Edge,
        r"Policies\Microsoft\Edge",
        r"Microsoft\Edge\Extensions",
    ),
];
const FIREFOX_POLICIES: &str = r"Policies\Mozilla\Firefox";
const APP_PATH: &str = r"Microsoft\Windows\CurrentVersion\App Paths\firefox.exe";

#[derive(Default)]
pub(super) struct Gathered {
    pub found: Vec<BrowserExtension>,
    /// There was more than is kept.
    pub cut: bool,
}

/// What one user, or the machine, has.
struct Of<'a> {
    scope: &'a UserScope,
    found: Vec<BrowserExtension>,
    bytes: usize,
    cut: bool,
}

impl Of<'_> {
    fn add(&mut self, browser: Browser, source: ExtensionSource, id: String, url: Option<String>) {
        let size = id.len() + url.as_ref().map_or(0, String::len);
        if self.found.len() >= MAX_EXTENSIONS || self.bytes + size > MAX_TEXT_BYTES {
            self.cut = true;
            return;
        }
        self.bytes += size;
        self.found.push(BrowserExtension {
            browser,
            id,
            source,
            update_url: url,
            scope: self.scope.clone(),
        });
    }

    fn add_listed(&mut self, browser: Browser, source: ExtensionSource, listed: Listed) {
        self.cut |= listed.cut;
        for (id, url) in listed.items {
            self.add(browser, source, id, url.map(|url| url.to_string()));
        }
    }
}

pub(super) fn read(hive: &Hive, failures: &mut Failures) -> Gathered {
    let mut of = Of {
        scope: &hive.scope,
        found: Vec::new(),
        bytes: 0,
        cut: false,
    };
    for (browser, policy, _) in CHROMIUM {
        let path = format!(r"{}\{policy}", hive.software);
        chromium_policy(hive.root, &path, browser, &mut of, failures);
    }
    for view in views(&hive.scope) {
        for (browser, _, entries) in CHROMIUM {
            let path = format!(r"{}{view}\{entries}", hive.software);
            registry_entries(hive.root, &path, browser, &mut of, failures);
        }
    }
    let firefox = format!(r"{}\{FIREFOX_POLICIES}", hive.software);
    firefox_policy(hive.root, &firefox, &mut of, failures);
    for install in installations(hive, failures) {
        let file = canonical(&format!(r"{install}\distribution\policies.json"));
        policies(&file, &mut of, failures);
    }
    Gathered {
        found: one_each(of.found),
        cut: of.cut,
    }
}

/// The values of a key that are text.
fn texts(root: HKEY, path: &str, failures: &mut Failures) -> Vec<(String, String)> {
    let Some(key) = failures.open(root, path) else {
        return Vec::new();
    };
    match key.values_up_to(MAX_ITEMS, MAX_DATA_BYTES) {
        Ok((values, more)) => {
            if more {
                failures.add(path, "more values than are read");
            }
            values
                .into_iter()
                .filter_map(|(name, value)| match value {
                    Value::Text(text) => Some((name, text)),
                    Value::TooLarge => {
                        failures.add(path, TOO_LARGE);
                        None
                    }
                    _ => None,
                })
                .collect()
        }
        Err(code) => {
            failures.add(path, format!("Win32 error {code}"));
            Vec::new()
        }
    }
}

/// The subkeys of a key, each open.
fn subkeys(root: HKEY, path: &str, failures: &mut Failures) -> Vec<(String, Key)> {
    let Some(key) = failures.open(root, path) else {
        return Vec::new();
    };
    match key.subkeys_up_to(MAX_ITEMS) {
        Ok((names, more)) => {
            if more {
                failures.add(path, "more keys than are read");
            }
            names
                .into_iter()
                .filter_map(|name| Some((name.clone(), failures.open(key.0, &name)?)))
                .collect()
        }
        Err(code) => {
            failures.add(path, format!("Win32 error {code}"));
            Vec::new()
        }
    }
}

/// The extensions that `ExtensionSettings` of a policy key installs, written as JSON in a
/// value or as keys, one for each extension.
fn extension_settings(
    root: HKEY,
    path: &str,
    browser: Browser,
    of: &mut Of,
    failures: &mut Failures,
) {
    let source = ExtensionSource::Policy;
    let value = failures
        .open(root, path)
        .and_then(|key| failures.value(&key, "ExtensionSettings", path));
    if let Some(Value::Text(json) | Value::Lines(json)) = value {
        let read = (json.len() as u64 <= MAX_FILE_BYTES)
            .then(|| settings(&json))
            .flatten();
        match read {
            Some(found) => of.add_listed(browser, source, found),
            None => failures.add(path, "ExtensionSettings cannot be read"),
        }
    }
    for (id, key) in subkeys(root, &format!(r"{path}\ExtensionSettings"), failures) {
        let mode = failures.text(&key, "installation_mode", path);
        if id != "*" && mode.is_some_and(|mode| installs(&mode)) {
            // Firefox names the address `install_url`.
            let url = failures.text(&key, "update_url", path);
            let url = url.or_else(|| failures.text(&key, "install_url", path));
            of.add(browser, source, id, url);
        }
    }
}

fn chromium_policy(root: HKEY, path: &str, browser: Browser, of: &mut Of, failures: &mut Failures) {
    let list = format!(r"{path}\ExtensionInstallForcelist");
    for (_, item) in texts(root, &list, failures) {
        if let Some((id, url)) = forced(&item) {
            of.add(browser, ExtensionSource::Policy, id, url);
        }
    }
    extension_settings(root, path, browser, of, failures);
}

fn registry_entries(
    root: HKEY,
    path: &str,
    browser: Browser,
    of: &mut Of,
    failures: &mut Failures,
) {
    for (id, key) in subkeys(root, path, failures) {
        // A file on disk is where it gets itself when there is no address.
        let url = failures
            .text(&key, "update_url", path)
            .or_else(|| failures.text(&key, "path", path));
        if url.is_some() {
            of.add(browser, ExtensionSource::Registry, id, url);
        }
    }
}

fn firefox_policy(root: HKEY, path: &str, of: &mut Of, failures: &mut Failures) {
    let source = ExtensionSource::Policy;
    let install = format!(r"{path}\Extensions\Install");
    for (_, address) in texts(root, &install, failures) {
        of.add(Browser::Firefox, source, address.clone(), Some(address));
    }
    extension_settings(root, path, Browser::Firefox, of, failures);
}

/// The folders where Firefox may be installed for this hive.
fn installations(hive: &Hive, failures: &mut Failures) -> Vec<String> {
    let usual: &[&str] = match hive.scope {
        UserScope::Machine => &["ProgramFiles", "ProgramFiles(x86)"],
        UserScope::User(_) => &["LOCALAPPDATA"],
    };
    let mut folders: Vec<String> = usual
        .iter()
        .filter_map(|variable| hive.env.get(variable))
        .map(|folder| format!(r"{folder}\Mozilla Firefox"))
        .collect();
    for view in views(&hive.scope) {
        let path = format!(r"{}{view}\{APP_PATH}", hive.software);
        if let Some(key) = failures.open(hive.root, &path)
            && let Some(program) = failures.text(&key, "", &path)
        {
            let program = canonical(&hive.env.expand(program.trim_matches('"')));
            if let Some((folder, _)) = program.rsplit_once('\\') {
                folders.push(folder.to_owned());
            }
        }
    }
    folders.sort_by_key(|folder| folder.to_lowercase());
    folders.dedup_by_key(|folder| folder.to_lowercase());
    folders
}

fn policies(path: &str, of: &mut Of, failures: &mut Failures) {
    let text = held::file(path).and_then(|file| {
        let mut text = String::new();
        // One byte more tells a file that is too long from a whole one.
        patience::bounded(|| file.take(MAX_FILE_BYTES + 1).read_to_string(&mut text))?;
        Ok(text)
    });
    let found = match text {
        Ok(text) if text.len() as u64 <= MAX_FILE_BYTES => policies_file(&text),
        Ok(_) => None,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(_) => None,
    };
    match found {
        Some(found) => of.add_listed(Browser::Firefox, ExtensionSource::File, found),
        None => failures.add(path, "not read"),
    }
}

/// What to watch of the places of one hive.
pub(super) fn targets(root: Root, hive: &Hive) -> Vec<(Place, Target)> {
    let software = &hive.software;
    let mut paths: Vec<String> = CHROMIUM
        .iter()
        .flat_map(|(_, policy, _)| [*policy])
        .chain([FIREFOX_POLICIES])
        .map(|path| format!(r"{software}\{path}"))
        .collect();
    for view in views(&hive.scope) {
        let entries = CHROMIUM.iter().map(|(_, _, entries)| entries);
        paths.extend(entries.map(|entries| format!(r"{software}{view}\{entries}")));
    }
    let mut targets: Vec<(Place, Target)> = paths
        .iter()
        .map(|path| (Place::Extensions, key(root, path, true)))
        .collect();
    // A key that cannot be read is told by the readings.
    let installations = installations(hive, &mut Failures::default());
    targets.extend(
        installations
            .into_iter()
            .filter(|path| !path.starts_with(r"\\"))
            .map(|install| format!(r"{install}\distribution"))
            .map(|path| (Place::Extensions, folder(path, false))),
    );
    targets
}

/// Whether an organisation manages this PC: joined to a domain or to Entra ID, or enrolled in a
/// device manager. `None` when some of it cannot be told and none of the rest says so.
pub(super) fn managed() -> Option<bool> {
    let answers = [domain_joined(), entra_joined(), enrolled()];
    if answers.contains(&Some(true)) {
        return Some(true);
    }
    answers.iter().all(Option::is_some).then_some(false)
}

fn domain_joined() -> Option<bool> {
    let mut name = ptr::null_mut();
    let mut status = 0;
    // SAFETY: the name is allocated by the call and freed once.
    unsafe {
        if NetGetJoinInformation(ptr::null(), &mut name, &mut status) != 0 {
            return None;
        }
        NetApiBufferFree(name.cast());
    }
    Some(status == NetSetupDomainName)
}

fn entra_joined() -> Option<bool> {
    let mut info = ptr::null_mut();
    // SAFETY: `info` receives memory freed once; it is null on a PC that is not joined.
    unsafe {
        if NetGetAadJoinInformation(ptr::null(), &mut info) < 0 {
            return None;
        }
        if info.is_null() {
            return Some(false);
        }
        let joined = (*info).joinType == DSREG_DEVICE_JOIN;
        NetFreeAadJoinInformation(info);
        Some(joined)
    }
}

fn enrolled() -> Option<bool> {
    use windows_sys::Win32::Management::MobileDeviceManagementRegistration::IsDeviceRegisteredWithManagement;
    let mut enrolled = FALSE;
    // SAFETY: `enrolled` receives the answer; no name is asked for.
    let status = unsafe { IsDeviceRegisteredWithManagement(&mut enrolled, 0, ptr::null_mut()) };
    (status >= 0).then_some(enrolled != FALSE)
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;

    use super::*;
    use crate::watch::system_tests::TestKey;

    #[test]
    fn policies_and_registry_entries_of_a_key_are_read() {
        let test = TestKey::new();
        let chrome = r"\Policies\Google\Chrome";
        test.create(&format!(r"{chrome}\ExtensionInstallForcelist"));
        test.below(&format!(r"{chrome}\ExtensionInstallForcelist"))
            .set_and_keep("1", "aaa;https://u/x");
        test.below(chrome).set_and_keep(
            "ExtensionSettings",
            r#"{"bbb":{"installation_mode":"normal_installed","update_url":"v"}}"#,
        );
        test.create(&format!(r"{chrome}\ExtensionSettings\ccc"));
        test.below(&format!(r"{chrome}\ExtensionSettings\ccc"))
            .set_and_keep("installation_mode", "force_installed");
        let entries = r"\Google\Chrome\Extensions";
        test.create(&format!(r"{entries}\ddd"));
        test.below(&format!(r"{entries}\ddd"))
            .set_and_keep("path", r"C:\x.crx");
        test.create(&format!(r"{entries}\eee"));

        let mut failures = Failures::default();
        let mut of = Of {
            scope: &UserScope::Machine,
            found: Vec::new(),
            bytes: 0,
            cut: false,
        };
        let path = format!("{}{chrome}", test.0);
        chromium_policy(
            HKEY_CURRENT_USER,
            &path,
            Browser::Chrome,
            &mut of,
            &mut failures,
        );
        let path = format!("{}{entries}", test.0);
        registry_entries(
            HKEY_CURRENT_USER,
            &path,
            Browser::Chrome,
            &mut of,
            &mut failures,
        );

        assert!(failures.errors.is_empty(), "{:?}", failures.errors);
        let told: Vec<(&str, ExtensionSource, Option<&str>)> = of
            .found
            .iter()
            .map(|e| (e.id.as_str(), e.source, e.update_url.as_deref()))
            .collect();
        let policy = ExtensionSource::Policy;
        assert_eq!(
            told,
            [
                ("aaa", policy, Some("https://u/x")),
                ("bbb", policy, Some("v")),
                ("ccc", policy, None),
                ("ddd", ExtensionSource::Registry, Some(r"C:\x.crx"))
            ]
        );
    }

    #[test]
    fn firefox_settings_as_keys_and_a_value_that_cannot_be_read() {
        let test = TestKey::new();
        let firefox = r"\Policies\Mozilla\Firefox";
        test.create(&format!(r"{firefox}\ExtensionSettings\a@b"));
        let below = || test.below(&format!(r"{firefox}\ExtensionSettings\a@b"));
        below().set_and_keep("installation_mode", "force_installed");
        below().set_and_keep("install_url", "u");
        test.below(firefox)
            .set_and_keep("ExtensionSettings", "{broken");

        let mut failures = Failures::default();
        let mut of = Of {
            scope: &UserScope::Machine,
            found: Vec::new(),
            bytes: 0,
            cut: false,
        };
        let path = format!("{}{firefox}", test.0);
        firefox_policy(HKEY_CURRENT_USER, &path, &mut of, &mut failures);
        assert_eq!(of.found.len(), 1);
        assert_eq!(of.found[0].update_url.as_deref(), Some("u"));
        assert_eq!(failures.errors.len(), 1);
    }

    #[test]
    fn a_key_read_in_part_or_with_a_value_too_large_is_told() {
        let test = TestKey::new();
        test.create(r"\many");
        for n in 0..=MAX_ITEMS {
            test.below(r"\many").set_and_keep(&n.to_string(), "a");
        }
        test.create(r"\large");
        test.below(r"\large")
            .set_and_keep("1", &"x".repeat(600_000));

        for below in ["many", "large"] {
            let mut failures = Failures::default();
            let path = format!(r"{}\{below}", test.0);
            texts(HKEY_CURRENT_USER, &path, &mut failures);
            assert_eq!(failures.errors.len(), 1, "{below}");
        }
        let mut failures = Failures::default();
        let path = format!(r"{}\large", test.0);
        let key = failures.open(HKEY_CURRENT_USER, &path).expect("the key");
        assert_eq!(failures.text(&key, "1", &path), None);
        assert_eq!(failures.errors.len(), 1);
    }

    #[test]
    fn one_hive_has_room_for_so_many() {
        let mut of = Of {
            scope: &UserScope::Machine,
            found: Vec::new(),
            bytes: 0,
            cut: false,
        };
        for n in 0..MAX_EXTENSIONS + 5 {
            of.add(Browser::Edge, ExtensionSource::Policy, n.to_string(), None);
        }
        assert_eq!(of.found.len(), MAX_EXTENSIONS);
        assert!(of.cut);
    }
}
