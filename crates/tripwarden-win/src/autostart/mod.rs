//! What starts by itself on this PC. The inventory only reads the system.

#[cfg(windows)]
pub(crate) mod com;
mod command;
#[cfg(windows)]
pub(crate) mod folders;
#[cfg(windows)]
pub(crate) mod registry;
pub(crate) mod tasks;
#[cfg(any(windows, test))]
pub(crate) mod wmi;

use std::collections::HashMap;

use tripwarden_core::{AutostartEntry, Change};

#[cfg(any(windows, test))]
use command::MAX_COMMAND_BYTES;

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
    /// Entries, as location and name, whose file was in use: what they run is not known now.
    pub busy: Vec<(String, String)>,
    /// Entries of each kind kept, and those beyond the limit, left out.
    #[cfg_attr(not(any(windows, test)), allow(dead_code))]
    kept: [usize; 6],
    #[cfg_attr(not(any(windows, test)), allow(dead_code))]
    over: [u64; 6],
}

/// Most entries of one kind: a user can write as many values as they like.
#[cfg(any(windows, test))]
const MAX_ENTRIES: usize = 10_000;

#[cfg(any(windows, test))]
impl Inventory {
    /// Adds `entry`, its command cut to what is looked into, unless there are already too
    /// many of its kind: the excess is told in `failed`.
    pub(crate) fn push(&mut self, mut entry: AutostartEntry) {
        let kind = entry.kind as usize;
        if self.kept[kind] >= MAX_ENTRIES {
            self.over[kind] += 1;
            // Not the place of any entry: nothing is kept back because of it.
            let source = format!("limit {kind}");
            let error = format!("{} entries beyond the limit left out", self.over[kind]);
            match self.failed.iter_mut().find(|f| f.source == source) {
                Some(failed) => failed.error = error,
                None => self.failed.push(SourceError { source, error }),
            }
            return;
        }
        self.kept[kind] += 1;
        let cut = entry.command.floor_char_boundary(MAX_COMMAND_BYTES);
        entry.command.truncate(cut);
        self.entries.push(entry);
    }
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
pub(crate) use registry::{User, common_startup, users};
#[cfg(windows)]
pub(crate) use system::Variables;
#[cfg(windows)]
pub(crate) use system::{
    read_changed_tasks, read_folders, read_registry, read_services, read_tasks, read_wmi,
    task_folder, variables,
};
#[cfg(windows)]
pub(crate) use wmi::process_command_lines;

#[cfg(windows)]
mod system {
    use std::collections::{BTreeMap, HashMap};
    use std::path::Path;

    use tripwarden_core::{AutostartEntry, AutostartKind, WinPath};

    use super::com::Com;
    use super::command::expand;
    use super::registry::User;
    use super::{Inventory, SourceError, command_target, folders, registry, tasks, wmi};
    use crate::file_facts::long_path;
    use crate::winpath::is_local;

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
    pub(crate) struct Variables(HashMap<String, String>);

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

        pub(crate) fn get(&self, name: &str) -> Option<String> {
            self.0.get(&name.to_ascii_uppercase()).cloned()
        }

        pub(super) fn expand(&self, text: &str) -> String {
            expand(text, &|name| self.get(name))
        }

        /// The file `command` runs, looking at the local disks only.
        pub(crate) fn target(&self, command: &str) -> Option<WinPath> {
            let target = command_target(command, &|name| self.get(name), &|path| {
                is_local(path) && Path::new(path).is_file()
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
            self.push(AutostartEntry {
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

    pub(crate) fn variables() -> Variables {
        Variables::machine()
    }

    /// Every autostart, one source after the other.
    pub(super) fn inventory() -> Inventory {
        let mut found = Inventory::default();
        let env = Variables::machine();
        let users = registry::users(&env, &mut found);
        read_registry(&env, &users, &mut found);
        read_folders(&env, &users, &mut found);
        read_tasks(&env, &mut found);
        read_services(&env, &mut found);
        read_wmi(&env, &mut found);
        found
    }

    /// `Run` and `RunOnce` keys and Winlogon, of the machine and of the loaded users.
    pub(crate) fn read_registry(env: &Variables, users: &[User], found: &mut Inventory) {
        registry::machine(env, found);
        for user in users.iter().filter(|user| user.loaded) {
            registry::user(&user.sid, &user.env, found);
        }
    }

    /// The common startup folder and those of the users.
    pub(crate) fn read_folders(env: &Variables, users: &[User], found: &mut Inventory) {
        let _com = Com::start();
        if let Some(folder) = registry::common_startup(env, found) {
            folders::read_folder(Path::new(&folder), env, found);
        }
        for user in users {
            if let Some(folder) = &user.startup {
                folders::read_folder(Path::new(folder), &user.env, found);
            }
        }
    }

    /// The folder of the task files.
    pub(crate) fn task_folder(env: &Variables) -> Option<String> {
        env.get("SystemRoot")
            .map(|root| format!(r"{root}\System32\Tasks"))
    }

    pub(crate) fn read_tasks(env: &Variables, found: &mut Inventory) {
        match task_folder(env) {
            Some(folder) => tasks::read_folder(Path::new(&folder), "", env, found),
            None => found.fail(r"\", "SystemRoot is not set".to_owned()),
        }
    }

    /// Reads again the task files in `changed` only; returns the task names and folders that
    /// were read.
    pub(crate) fn read_changed_tasks(
        env: &Variables,
        changed: &BTreeMap<String, bool>,
        found: &mut Inventory,
    ) -> Vec<String> {
        match task_folder(env) {
            Some(folder) => tasks::read_changed(Path::new(&folder), changed, env, found),
            None => Vec::new(),
        }
    }

    pub(crate) fn read_services(env: &Variables, found: &mut Inventory) {
        registry::services(env, found);
    }

    pub(crate) fn read_wmi(env: &Variables, found: &mut Inventory) {
        match wmi::consumers() {
            Ok(consumers) => {
                for consumer in &consumers {
                    let (mut entry, program) = wmi::entry(consumer);
                    entry.target = program.and_then(|program| env.target(&program));
                    found.push(entry);
                }
            }
            Err(error) => found.fail(r"root\subscription", error),
        }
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
    fn a_source_is_cut_at_its_cap_and_the_excess_is_told() {
        let mut found = Inventory::default();
        for n in 0..MAX_ENTRIES + 3 {
            found.push(entry(&n.to_string(), &"é".repeat(20 * 1024)));
        }
        let mut other = entry("s", "1");
        other.kind = AutostartKind::Service;
        found.push(other);
        assert_eq!(found.entries.len(), MAX_ENTRIES + 1);
        assert!(found.entries[0].command.len() <= 32 * 1024);
        assert_eq!(found.failed.len(), 1);
        assert!(
            found.failed[0].error.starts_with("3 entries"),
            "{:?}",
            found.failed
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
