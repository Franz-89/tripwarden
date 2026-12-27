//! What starts by itself on this PC. The inventory only reads the system.

#[cfg(windows)]
pub(crate) mod com;
mod command;
#[cfg(windows)]
mod folders;
#[cfg(windows)]
pub(crate) mod registry;
mod tasks;
#[cfg(any(windows, test))]
mod wmi;

use std::collections::HashMap;

use tripwarden_core::{AutostartEntry, Change};

pub use command::command_target;
pub use tasks::parse_task;

/// A source, or one key, folder or file of it, that could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceError {
    pub source: String,
    pub error: String,
}

/// Everything that starts by itself, and what could not be looked at.
#[derive(Debug, Default)]
pub struct Inventory {
    pub entries: Vec<AutostartEntry>,
    pub failed: Vec<SourceError>,
    /// Registry values skipped because they are not of the expected type.
    pub unreadable: u64,
}

/// The changes from `before` to `after`; an entry that was modified is removed and added.
pub fn diff(before: &[AutostartEntry], after: &[AutostartEntry]) -> Vec<(Change, AutostartEntry)> {
    // How many times each entry of `from` is missing in `other`.
    fn missing<'a>(
        from: &'a [AutostartEntry],
        other: &[AutostartEntry],
    ) -> Vec<&'a AutostartEntry> {
        let mut available: HashMap<&AutostartEntry, usize> = HashMap::new();
        for entry in other {
            *available.entry(entry).or_default() += 1;
        }
        let lacking = from
            .iter()
            .filter(move |entry| match available.get_mut(entry) {
                Some(count) if *count > 0 => {
                    *count -= 1;
                    false
                }
                _ => true,
            });
        lacking.collect()
    }
    let removed = missing(before, after)
        .into_iter()
        .map(|entry| (Change::Removed, entry.clone()));
    let added = missing(after, before)
        .into_iter()
        .map(|entry| (Change::Added, entry.clone()));
    removed.chain(added).collect()
}

/// Reads every autostart of this PC.
#[cfg(windows)]
pub fn inventory() -> Inventory {
    system::inventory()
}

/// A command line or path between quotes, unless it already starts with one.
#[cfg(any(windows, test))]
fn quote(path: &str) -> String {
    if path.starts_with('"') {
        path.to_owned()
    } else {
        format!("\"{path}\"")
    }
}

#[cfg(windows)]
use system::Variables;

#[cfg(windows)]
mod system {
    use std::collections::HashMap;
    use std::path::Path;

    use tripwarden_core::{AutostartEntry, AutostartKind, WinPath};

    use super::com::Com;
    use super::command::expand;
    use super::{Inventory, SourceError, command_target, folders, registry, tasks, wmi};
    use crate::file_facts::long_path;

    /// Variables that have the same value for every account.
    const MACHINE_VARIABLES: [&str; 11] = [
        "ALLUSERSPROFILE",
        "CommonProgramFiles",
        "CommonProgramFiles(x86)",
        "ComSpec",
        "ProgramData",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "PUBLIC",
        "SystemDrive",
        "SystemRoot",
    ];

    /// The environment in which a command runs, as far as it is known; names ignore case.
    #[derive(Debug, Clone, Default)]
    pub(super) struct Variables(HashMap<String, String>);

    impl Variables {
        fn machine() -> Self {
            let mut variables = Self::default();
            for name in MACHINE_VARIABLES {
                if let Ok(value) = std::env::var(name) {
                    variables.set(name, value);
                }
            }
            if let Some(root) = variables.get("SystemRoot") {
                variables.set("windir", root);
            }
            variables
        }

        pub(super) fn set(&mut self, name: &str, value: String) {
            self.0.insert(name.to_ascii_uppercase(), value);
        }

        pub(super) fn get(&self, name: &str) -> Option<String> {
            self.0.get(&name.to_ascii_uppercase()).cloned()
        }

        pub(super) fn expand(&self, text: &str) -> String {
            expand(text, &|name| self.get(name))
        }

        /// The file `command` runs, looking at the local disks only.
        pub(super) fn target(&self, command: &str) -> Option<WinPath> {
            let target = command_target(command, &|name| self.get(name), &|path| {
                !path.starts_with(r"\\") && Path::new(path).is_file()
            })?;
            Some(WinPath {
                text: long_path(target.text),
                ..target
            })
        }
    }

    impl Inventory {
        pub(super) fn add(
            &mut self,
            kind: AutostartKind,
            location: &str,
            name: &str,
            command: String,
            target: Option<WinPath>,
        ) {
            self.entries.push(AutostartEntry {
                kind,
                location: location.to_owned(),
                name: name.to_owned(),
                command,
                target,
            });
        }

        pub(super) fn fail(&mut self, source: &str, error: String) {
            self.failed.push(SourceError {
                source: source.to_owned(),
                error,
            });
        }
    }

    pub(super) fn inventory() -> Inventory {
        let mut found = Inventory::default();
        let env = Variables::machine();

        registry::machine(&env, &mut found);
        let users = registry::users(&env, &mut found);
        for user in users.iter().filter(|user| user.loaded) {
            registry::user(&user.sid, &user.env, &mut found);
        }
        {
            let _com = Com::start();
            if let Some(folder) = registry::common_startup(&env, &mut found) {
                folders::read_folder(Path::new(&folder), &env, &mut found);
            }
            for user in &users {
                if let Some(folder) = &user.startup {
                    folders::read_folder(Path::new(folder), &user.env, &mut found);
                }
            }
        }
        match env.get("SystemRoot") {
            Some(root) => {
                let folder = format!(r"{root}\System32\Tasks");
                tasks::read_folder(Path::new(&folder), "", &env, &mut found);
            }
            None => found.fail("scheduled tasks", "SystemRoot is not set".to_owned()),
        }
        registry::services(&env, &mut found);
        match wmi::consumers() {
            Ok(consumers) => {
                for consumer in &consumers {
                    let (mut entry, program) = wmi::entry(consumer);
                    entry.target = program.and_then(|program| env.target(&program));
                    found.entries.push(entry);
                }
            }
            Err(error) => found.fail(r"root\subscription", error),
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use tripwarden_core::{AutostartKind, WinPath};

    use super::*;

    fn entry(name: &str, command: &str) -> AutostartEntry {
        AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKLM\Run".to_owned(),
            name: name.to_owned(),
            command: command.to_owned(),
            target: None,
        }
    }

    #[test]
    fn order_does_not_matter() {
        let (a, b) = (entry("a", "1"), entry("b", "2"));
        assert_eq!(diff(&[a.clone(), b.clone()], &[b, a]), []);
    }

    #[test]
    fn a_changed_command_or_target_is_removed_and_added() {
        let (old, new) = (entry("a", "1"), entry("a", "2"));
        assert_eq!(
            diff(std::slice::from_ref(&old), std::slice::from_ref(&new)),
            [(Change::Removed, old.clone()), (Change::Added, new)]
        );
        // A service can keep its command while its DLL changes.
        let mut moved = old.clone();
        moved.target = Some(WinPath::new(r"C:\b.dll"));
        assert_eq!(
            diff(std::slice::from_ref(&old), std::slice::from_ref(&moved)),
            [(Change::Removed, old), (Change::Added, moved)]
        );
    }

    #[test]
    fn duplicates_are_counted() {
        let a = entry("a", "1");
        let two = [a.clone(), a.clone()];
        let one = [a.clone()];
        assert_eq!(diff(&two, &one), [(Change::Removed, a.clone())]);
        assert_eq!(diff(&one, &two), [(Change::Added, a)]);
    }
}

#[cfg(all(test, windows))]
mod system_tests {
    use tripwarden_core::AutostartKind;

    use super::*;

    #[test]
    fn finds_what_every_windows_starts() {
        let found = inventory();
        let count = |kind| found.entries.iter().filter(|e| e.kind == kind).count();
        assert!(count(AutostartKind::Service) > 0);
        assert!(count(AutostartKind::Winlogon) > 0);
        assert!(count(AutostartKind::ScheduledTask) > 0 || !found.failed.is_empty());
        assert!(
            found
                .entries
                .iter()
                .all(|e| !e.location.is_empty() && !e.command.is_empty()
                    || e.kind == AutostartKind::WmiSubscription)
        );
    }
}
