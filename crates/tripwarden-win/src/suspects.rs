//! Which recently started processes may have caused a change. Pure.

use std::collections::{BTreeMap, VecDeque};

use tripwarden_core::{EventKind, ExclusionKind, ProcessKey, Timestamp, WinPath};

/// How long a process is remembered after it started.
const KEPT_MS: i64 = 10 * 60 * 1000;
/// Window of the fallback for a change that no command line names.
const JUST_STARTED_MS: i64 = 30 * 1000;
/// With more candidates than this, none is told.
const MAX_SUSPECTS: usize = 5;
/// Most processes remembered, and most memory they take.
const MAX_PROCESSES: usize = 20_000;
const MAX_BYTES: usize = 16 * 1024 * 1024;
/// Shortest text looked for in a command line: shorter ones are found by chance.
const MIN_NEEDLE: usize = 4;

struct Entry {
    /// Lowercase.
    image: Option<String>,
    /// Lowercase, with `\` for `/`.
    command_line: Option<String>,
    ended: Option<Timestamp>,
}

impl Entry {
    fn bytes(&self) -> usize {
        let text = |t: &Option<String>| t.as_ref().map_or(0, String::capacity);
        // The maps keep the key twice, beside the entry itself.
        size_of::<Self>() + 64 + text(&self.image) + text(&self.command_line)
    }
}

/// The processes started in the last 10 minutes, ended ones included. The monitor itself is
/// never kept.
pub(crate) struct RecentProcesses {
    windows: String,
    own_pid: u32,
    entries: BTreeMap<(u32, i64), Entry>,
    /// Keys in the order they came.
    order: VecDeque<(u32, i64)>,
    bytes: usize,
}

impl RecentProcesses {
    pub(crate) fn new(windows_folder: &str, own_pid: u32) -> Self {
        Self {
            windows: normalize(windows_folder),
            own_pid,
            entries: BTreeMap::new(),
            order: VecDeque::new(),
            bytes: 0,
        }
    }

    pub(crate) fn started(
        &mut self,
        process: ProcessKey,
        image: Option<&str>,
        command_line: Option<&str>,
    ) {
        if process.pid == self.own_pid {
            return;
        }
        let key = (process.pid, process.started.0);
        let entry = Entry {
            image: image.map(normalize),
            command_line: command_line.map(normalize),
            ended: None,
        };
        self.bytes += entry.bytes();
        match self.entries.insert(key, entry) {
            Some(old) => self.bytes -= old.bytes(),
            None => self.order.push_back(key),
        }
        self.expire(process.started);
    }

    pub(crate) fn ended(&mut self, process: ProcessKey, at: Timestamp) {
        if let Some(entry) = self.entries.get_mut(&(process.pid, process.started.0)) {
            entry.ended = Some(at);
        }
    }

    /// Forgets what is too old at `now`, or beyond the limits.
    pub(crate) fn expire(&mut self, now: Timestamp) {
        while let Some(&key) = self.order.front() {
            let old = now.0.saturating_sub(key.1) > KEPT_MS;
            if !old && self.order.len() <= MAX_PROCESSES && self.bytes <= MAX_BYTES {
                break;
            }
            self.order.pop_front();
            if let Some(entry) = self.entries.remove(&key) {
                self.bytes -= entry.bytes();
            }
        }
    }

    /// The remembered process that held `pid` at time `at`.
    pub(crate) fn lookup(&self, pid: u32, at: Timestamp) -> Option<ProcessKey> {
        let ((pid, started), entry) = self.entries.range((pid, i64::MIN)..=(pid, at.0)).last()?;
        entry
            .ended
            .is_none_or(|ended| at <= ended)
            .then_some(ProcessKey {
                pid: *pid,
                started: Timestamp(*started),
            })
    }

    /// The processes started in the `window_ms` up to `at` that `matches` accepts, up to one
    /// more than can be told.
    fn started_within(
        &self,
        at: Timestamp,
        window_ms: i64,
        matches: impl Fn(&Entry) -> bool,
    ) -> Vec<ProcessKey> {
        let from = at.0.saturating_sub(window_ms);
        self.entries
            .iter()
            .filter(|&(&(_, started), entry)| (from..=at.0).contains(&started) && matches(entry))
            .map(|(&(pid, started), _)| ProcessKey {
                pid,
                started: Timestamp(started),
            })
            .take(MAX_SUSPECTS + 1)
            .collect()
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }

    fn in_windows(&self, path: &str) -> bool {
        let path = path.trim_start_matches('"');
        !self.windows.is_empty() && WinPath::new(path).starts_with_folder(&self.windows)
    }
}

fn normalize(text: &str) -> String {
    let mut normal = text.to_lowercase().replace('/', "\\");
    normal.shrink_to_fit();
    normal
}

/// Most texts looked for in one command line.
const MAX_CLUES: usize = 64;

/// The processes that may have made the `changes`, seen together at `at`: those started in the
/// 10 minutes before whose command line names something that changed; failing that, those started in the 30 seconds
/// before from outside the Windows folder. None when more than 5 would be.
pub(crate) fn suspects(
    changes: &[&EventKind],
    processes: &RecentProcesses,
    at: Timestamp,
) -> Vec<ProcessKey> {
    let mut wanted: Vec<Clue> = Vec::new();
    for change in changes {
        for clue in clues(change, processes) {
            if wanted.len() >= MAX_CLUES {
                break;
            }
            if !wanted.contains(&clue) {
                wanted.push(clue);
            }
        }
    }
    let clues = wanted;
    let mut found = processes.started_within(at, KEPT_MS, |entry| {
        entry
            .command_line
            .as_deref()
            .is_some_and(|line| clues.iter().any(|clue| clue.in_line(line)))
    });
    if found.is_empty() {
        found = processes.started_within(at, JUST_STARTED_MS, |entry| {
            entry
                .image
                .as_deref()
                .is_some_and(|image| !processes.in_windows(image))
        });
    }
    if found.len() > MAX_SUSPECTS {
        found.clear();
    }
    found.sort_by_key(|process| (process.started, process.pid));
    found
}

/// What a command line that made a change would contain.
#[derive(PartialEq, Eq)]
enum Clue {
    Text(String),
    /// An excluded extension, which is short: a whole word, in a line about extensions.
    Extension(String),
}

impl Clue {
    fn in_line(&self, line: &str) -> bool {
        match self {
            Self::Text(text) => line.contains(text.as_str()),
            Self::Extension(extension) => {
                let separator = |c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | '=' | ',' | ';' | '(' | ')')
                };
                line.contains("extension")
                    && line.split(separator).any(|word| {
                        word.trim_start_matches('*').trim_start_matches('.') == extension
                    })
            }
        }
    }
}

fn clues(change: &EventKind, processes: &RecentProcesses) -> Vec<Clue> {
    let mut texts = Vec::new();
    match change {
        EventKind::DefenderExclusion {
            kind: ExclusionKind::Extension,
            value,
            ..
        } => {
            let extension = normalize(value.trim_start_matches('*').trim_start_matches('.'));
            return (!extension.is_empty())
                .then_some(Clue::Extension(extension))
                .into_iter()
                .collect();
        }
        EventKind::DefenderExclusion { value, .. } => {
            texts.push(normalize(value.trim_end_matches(['*', '\\', '/'])));
        }
        EventKind::Autostart { entry, .. } => {
            let name = entry.name.rsplit('\\').next().unwrap_or_default();
            texts.push(normalize(name));
            // What Windows itself runs is started all the time.
            let command = normalize(&entry.command);
            if !processes.in_windows(&command) {
                texts.push(command);
            }
            if let Some(target) = &entry.target
                && !processes.in_windows(&normalize(&target.text))
            {
                texts.push(normalize(&target.text));
                texts.extend(target.file_name().map(normalize));
            }
        }
        EventKind::BrowserExtension { extension, .. } => texts.push(normalize(&extension.id)),
        EventKind::Proxy { proxy, .. } => texts.push(normalize(&proxy.value)),
        EventKind::Hosts { .. } | EventKind::HostsUnread { .. } => {
            texts.push(normalize(r"drivers\etc\hosts"));
        }
        EventKind::FolderUnread { location, .. } => texts.push(normalize(&location.text)),
        EventKind::Shortcut { shortcut, .. } => {
            texts.push(normalize(&shortcut.path.text));
            texts.extend(shortcut.path.file_name().map(normalize));
        }
        _ => {}
    }
    texts
        .into_iter()
        .filter(|text| text.chars().count() >= MIN_NEEDLE)
        .map(Clue::Text)
        .collect()
}

#[cfg(test)]
mod tests {
    use tripwarden_core::{AutostartEntry, AutostartKind, Change};

    use super::*;

    const AT: i64 = 1_700_000_000_000;
    const OWN: u32 = 999;

    fn key(pid: u32, ago_s: i64) -> ProcessKey {
        ProcessKey {
            pid,
            started: Timestamp(AT - ago_s * 1000),
        }
    }

    fn recent(processes: &[(u32, i64, &str, &str)]) -> RecentProcesses {
        let mut recent = RecentProcesses::new(r"C:\Windows", OWN);
        for &(pid, ago, image, command) in processes {
            recent.started(key(pid, ago), Some(image), Some(command));
        }
        recent
    }

    fn autostart(name: &str, command: &str, target: &str) -> EventKind {
        EventKind::Autostart {
            change: Change::Added,
            entry: AutostartEntry {
                kind: AutostartKind::RunKey,
                location: r"HKLM\Run".to_owned(),
                name: name.to_owned(),
                command: command.to_owned(),
                target: (!target.is_empty()).then(|| WinPath::new(target)),
            },
            suspects: Vec::new(),
        }
    }

    fn exclusion(kind: ExclusionKind, value: &str) -> EventKind {
        EventKind::DefenderExclusion {
            change: Change::Added,
            kind,
            value: value.to_owned(),
            suspects: Vec::new(),
        }
    }

    fn found(change: &EventKind, processes: &RecentProcesses) -> Vec<u32> {
        suspects(&[change], processes, Timestamp(AT))
            .iter()
            .map(|p| p.pid)
            .collect()
    }

    const SYSTEM: &str = r"C:\Windows\System32\reg.exe";
    const OUTSIDE: &str = r"C:\Users\user\x.exe";

    #[test]
    fn a_command_line_naming_the_change_is_preferred() {
        let processes = recent(&[
            (1, 500, SYSTEM, "reg add HKLM\\Run /v Updater /d x"),
            (2, 500, SYSTEM, "reg add /d C:/Tools/Agent.EXE"),
            (3, 500, SYSTEM, "cmd /c \"C:\\Tools\\agent.exe\" -run"),
            (4, 5, OUTSIDE, "x.exe"),
        ]);
        let change = autostart(
            "Updater",
            r#""C:\Tools\agent.exe" -run"#,
            r"C:\Tools\agent.exe",
        );
        assert_eq!(found(&change, &processes), [1, 2, 3]);
        // The file name alone is enough.
        let processes = recent(&[(5, 100, SYSTEM, "copy agent.exe somewhere")]);
        assert_eq!(found(&change, &processes), [5]);
    }

    #[test]
    fn the_name_of_a_task_is_its_last_part() {
        let processes = recent(&[(1, 60, SYSTEM, "schtasks /create /tn Nightly /tr x")]);
        let change = autostart(r"\Vendor\Nightly", "x.exe", "");
        assert_eq!(found(&change, &processes), [1]);
    }

    #[test]
    fn what_belongs_to_windows_is_not_a_clue() {
        let powershell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        let processes = recent(&[(1, 100, powershell, powershell)]);
        let command = format!("{powershell} -w hidden");
        let change = autostart("Qz", &command, powershell);
        assert_eq!(found(&change, &processes), [] as [u32; 0]);
    }

    #[test]
    fn short_names_are_not_looked_for() {
        let processes = recent(&[(1, 100, SYSTEM, "a 1 b")]);
        assert_eq!(found(&autostart("1", "a", ""), &processes), [] as [u32; 0]);
    }

    #[test]
    fn exclusions_are_found_by_value() {
        let processes = recent(&[
            (
                1,
                500,
                SYSTEM,
                r"powershell Add-MpPreference -ExclusionPath C:\Tools",
            ),
            (
                2,
                500,
                SYSTEM,
                "powershell Add-MpPreference -ExclusionExtension 'exe'",
            ),
            (3, 500, SYSTEM, r"a.exe C:\b.exe"),
        ]);
        let path = exclusion(ExclusionKind::Path, r"C:\Tools\*");
        assert_eq!(found(&path, &processes), [1]);
        for value in ["exe", ".exe"] {
            let extension = exclusion(ExclusionKind::Extension, value);
            assert_eq!(found(&extension, &processes), [2], "{value}");
        }
    }

    #[test]
    fn otherwise_the_programs_just_started_outside_windows() {
        let mut processes = recent(&[
            (1, 31, OUTSIDE, "old"),
            (2, 30, OUTSIDE, "new"),
            (3, 5, r"C:\WINDOWS\System32\a.exe", "windows"),
            (4, 1, OUTSIDE, "new"),
        ]);
        // Unknown image, and one started after the change.
        processes.started(key(5, 1), None, Some("unknown"));
        processes.started(key(6, -5), Some(OUTSIDE), Some("later"));
        let state = EventKind::DefenderState {
            enabled: false,
            replaced_by_other: None,
            suspects: Vec::new(),
        };
        assert_eq!(found(&state, &processes), [2, 4]);
        assert_eq!(
            found(&autostart("Nothing", "n.exe", ""), &processes),
            [2, 4]
        );
    }

    #[test]
    fn never_more_than_five_and_never_the_monitor() {
        let change = autostart("Updater", "x", "");
        let mut list: Vec<(u32, i64, &str, &str)> =
            (1..=5).map(|pid| (pid, 100, SYSTEM, "Updater")).collect();
        list.push((OWN, 100, OUTSIDE, "Updater"));
        assert_eq!(found(&change, &recent(&list)), [1, 2, 3, 4, 5]);
        list.push((6, 100, SYSTEM, "Updater"));
        // Too many: not even the fallback is used.
        list.push((7, 1, OUTSIDE, "other"));
        assert!(found(&change, &recent(&list)).is_empty());

        let just: Vec<(u32, i64, &str, &str)> = (1..=6).map(|pid| (pid, 1, OUTSIDE, "x")).collect();
        assert!(found(&change, &recent(&just)).is_empty());
        assert!(found(&change, &recent(&[(OWN, 1, OUTSIDE, "x")])).is_empty());
    }

    #[test]
    fn ended_processes_count_for_ten_minutes() {
        let mut processes = recent(&[(1, 599, SYSTEM, "Updater"), (2, 601, SYSTEM, "Updater")]);
        processes.ended(key(1, 599), Timestamp(AT - 500_000));
        let change = autostart("Updater", "x", "");
        assert_eq!(found(&change, &processes), [1]);
        assert_eq!(
            processes.lookup(1, Timestamp(AT - 550_000)),
            Some(key(1, 599))
        );
        assert_eq!(processes.lookup(1, Timestamp(AT - 400_000)), None);
        processes.expire(Timestamp(AT + 2000));
        assert_eq!(processes.len(), 0);
        assert_eq!(processes.bytes, 0);
    }

    #[test]
    fn memory_is_bounded_in_number_and_size() {
        let mut processes = RecentProcesses::new(r"C:\Windows", OWN);
        for pid in 0..20_100 {
            processes.started(key(pid + 1000, 1), None, None);
        }
        assert_eq!(processes.len(), MAX_PROCESSES);

        let long = "a".repeat(32 * 1024);
        for pid in 0..2000 {
            processes.started(key(pid + 100_000, 1), None, Some(&long));
        }
        assert!(processes.bytes <= MAX_BYTES);
        // As many as fit, not fewer.
        assert!(processes.bytes > MAX_BYTES - 2 * long.len());
    }
}
