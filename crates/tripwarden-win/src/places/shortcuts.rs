//! Which shortcuts are of a browser.

use tripwarden_core::{BrowserShortcut, UserScope, WinPath};
use tripwarden_rules::browser_of;

use super::lnk::Link;
use crate::winpath::canonical;

/// The shortcut at `path`, in `folder`, when it starts a browser, or when `told` says it did:
/// then what it starts now is to be told. A file can name several programs: a browser among
/// them is the one that counts, so that another cannot hide it. `expand` gives each name as a
/// path, without looking at what it leads to.
pub(super) fn of_a_browser(
    link: &Link,
    path: &str,
    folder: &str,
    scope: &UserScope,
    told: bool,
    expand: impl Fn(&str) -> String,
) -> Option<BrowserShortcut> {
    let relative = link.relative.iter();
    let relative = relative.map(|relative| format!(r"{folder}\{relative}"));
    let targets: Vec<String> = link
        .targets
        .iter()
        .cloned()
        .chain(relative)
        .map(|target| expand(&canonical(&target)))
        .collect();
    // As the rules will decide it.
    let browser = targets
        .iter()
        .find(|target| browser_of(&path_of(target)).is_some());
    let target = match browser {
        Some(target) => target.clone(),
        None if told => targets.into_iter().next().unwrap_or_default(),
        None => return None,
    };
    Some(BrowserShortcut {
        path: path_of(path),
        target: path_of(&target),
        arguments: link.arguments.clone(),
        scope: scope.clone(),
    })
}

/// A replacement character means the real name is different.
fn path_of(text: &str) -> WinPath {
    WinPath {
        lossy: text.contains(char::REPLACEMENT_CHARACTER),
        text: text.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::super::lnk;
    use super::*;

    fn read(informed: &str, environment: &str, told: bool) -> Option<BrowserShortcut> {
        let bytes = lnk::tests::shortcut(&[], informed, "-x", environment);
        let link = lnk::tests::parsed(&bytes).expect("a shortcut");
        let scope = UserScope::Machine;
        of_a_browser(&link, r"C:\d\a.lnk", r"C:\d", &scope, told, str::to_owned)
    }

    #[test]
    fn a_browser_is_found_among_the_names_of_a_shortcut() {
        let found = read(r"C:\a\notepad.exe", r"C:\b\Chrome.EXE", false).expect("a browser");
        assert_eq!(found.target.text, r"C:\b\Chrome.EXE");
        assert_eq!(found.arguments, "-x");
        let found = read(r"C:\a\msedge.exe", r"C:\b\other.exe", false).expect("a browser");
        assert_eq!(found.target.text, r"C:\a\msedge.exe");
        assert_eq!(read(r"C:\a\notepad.exe", "", false), None);
        assert_eq!(read(r"C:\a\chrome.exe.bat", "", false), None);
    }

    #[test]
    fn a_short_name_does_not_hide_a_browser() {
        assert!(read(r"C:\p\CHROME~1.EXE", "", false).is_some());
        assert!(read(r"C:\p\MSEDGE~2.EXE", "", false).is_some());
        for other in ["NOTEPA~1.EXE", "CHROMI~1.EXE", "CHROME~x.EXE", "AB~1.EXE"] {
            assert!(
                read(&format!(r"C:\p\{other}"), "", false).is_none(),
                "{other}"
            );
        }
    }

    #[test]
    fn a_shortcut_to_a_short_name_gives_a_finding() {
        use tripwarden_core::{Change, Engine, Event, EventKind, Timestamp};
        use tripwarden_rules::{Config, RulesEngine};

        let target = r"C:\p\CHROME~1.EXE";
        let bytes = lnk::tests::shortcut(&[], target, "--load-extension=c", "");
        let link = lnk::tests::parsed(&bytes).expect("a shortcut");
        let scope = UserScope::Machine;
        let found = of_a_browser(&link, r"C:\d.lnk", r"C:\d", &scope, false, str::to_owned);
        let event = Event {
            at: Timestamp(1),
            kind: EventKind::Shortcut {
                change: Change::Present,
                shortcut: found.expect("a browser"),
                suspects: Vec::new(),
            },
        };
        let findings = RulesEngine::new(Config::default()).observe(&event);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn one_that_no_longer_starts_a_browser_is_told_with_what_it_starts() {
        let found = read(r"C:\a\notepad.exe", "", true).expect("told before");
        assert_eq!(found.target.text, r"C:\a\notepad.exe");
    }
}
