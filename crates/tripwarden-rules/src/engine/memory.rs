//! Limits in bytes for the tables that keep texts, which the number of their records does not
//! bound. A record is counted when it enters, changes or leaves: going through a table at every
//! event would cost more than the events.

use std::collections::HashSet;

use tripwarden_core::{
    AnalysisOutcome, Change, FileAnalysis, FileFacts, ProcessKey, Signature, UserScope, WinPath,
};

use super::{Autostart, AutostartKey, FileRecord, Process, RulesEngine, Setting, Slot, shorten_to};

const MB: usize = 1 << 20;
/// Most the remembered processes take.
const MAX_PROCESS_BYTES: usize = 16 * MB;
/// What the processes no finding names keep, however much the others take: without it, many
/// suspected processes would leave no room to follow anything new.
const MIN_LOOSE_PROCESS_BYTES: usize = 4 * MB;
const MAX_FILE_BYTES: usize = 16 * MB;
const MAX_AUTOSTART_BYTES: usize = 8 * MB;
const MAX_SETTING_BYTES: usize = 8 * MB;
/// Most the open findings take, counted as they are written.
const MAX_FINDINGS_BYTES: usize = 16 * MB;
/// A record longer than this leaves before the shorter ones, so that a flood of long texts
/// pushes out itself and not what is ordinary.
const LONG_RECORD: usize = 1_024;
const LONG_FINDING: usize = 16 * 1_024;
/// What the command line of a process in no finding is cut to when memory is short.
const SHORT_COMMAND_CHARS: usize = 256;
/// What a record takes beside itself and its texts: the slots of the tables that lead to it.
const AROUND: usize = 64;

/// The bytes of one table.
#[derive(Default)]
pub(super) struct Held {
    bytes: usize,
    /// Not looked at again below this: when little can be removed, trying at every event would
    /// go through the whole table each time.
    check_at: usize,
}

impl Held {
    pub(super) fn change(&mut self, before: usize, after: usize) {
        self.bytes = (self.bytes + after).saturating_sub(before);
    }

    /// How much to remove so that a quarter of the limit is free, when the table is over it: the
    /// more is freed, the more rarely the table is gone through.
    fn excess(&self, limit: usize) -> Option<usize> {
        (self.bytes > limit.max(self.check_at)).then(|| self.bytes - (limit - limit / 4))
    }

    fn looked(&mut self, limit: usize) {
        self.check_at = self.bytes + limit / 4;
    }
}

/// The bytes of each table that has a limit.
#[derive(Default)]
pub(super) struct Memory {
    pub(super) processes: Held,
    pub(super) files: Held,
    pub(super) autostarts: Held,
    pub(super) settings: Held,
    pub(super) findings: Held,
}

impl Memory {
    /// What could not be removed before may be removable now.
    pub(super) fn look_again(&mut self) {
        let tables = [
            &mut self.processes,
            &mut self.files,
            &mut self.autostarts,
            &mut self.settings,
            &mut self.findings,
        ];
        for table in tables {
            table.check_at = 0;
        }
    }
}

fn facts_bytes(facts: &FileFacts) -> usize {
    let signer = match &facts.signature {
        Some(Signature::Trusted { signer }) => signer.len(),
        _ => 0,
    };
    facts.path.text.len() + signer
}

fn analysis_bytes(analysis: &FileAnalysis) -> usize {
    let known = analysis
        .known
        .as_ref()
        .and_then(|known| known.name.as_ref())
        .map_or(0, String::len);
    let yara = match &analysis.outcome {
        AnalysisOutcome::Completed { yara } => yara
            .iter()
            .map(|found| size_of_val(found) + found.rule.len())
            .sum(),
        _ => 0,
    };
    analysis.path.text.len() + known + yara
}

impl Process {
    pub(super) fn size(&self) -> usize {
        // The path is also the key of the processes that run it.
        let image = self.image.as_ref().map_or(0, |path| 2 * path.text.len());
        size_of::<(ProcessKey, Process)>()
            + AROUND
            + image
            + self.command_line.as_ref().map_or(0, String::len)
            + self.facts.as_ref().map_or(0, facts_bytes)
    }
}

impl FileRecord {
    /// What the record is counted to take: nothing before it says anything, as when it is new.
    pub(super) fn counted(&self, path: &WinPath) -> usize {
        if self.facts.is_none() && self.analysis.is_none() {
            return 0;
        }
        // The path is kept as the key and in the facts.
        size_of::<FileRecord>()
            + AROUND
            + path.text.len()
            + self.facts.as_ref().map_or(0, facts_bytes)
            + self.analysis.as_ref().map_or(0, analysis_bytes)
    }
}

impl Autostart {
    pub(super) fn size(&self) -> usize {
        let entry = &self.entry;
        let named = entry.location.len() + entry.name.len();
        let target = entry.target.as_ref().map_or(0, |path| path.text.len());
        let texts = named + entry.command.len() + target;
        let dormant: usize = self
            .dormant
            .iter()
            .map(|waiting| size_of_val(waiting) + texts)
            .sum();
        // The key and the target are kept twice more, to be found by either.
        size_of::<(AutostartKey, Autostart)>()
            + AROUND
            + texts
            + 2 * (named + target)
            + self.suspects.len() * size_of::<ProcessKey>()
            + dormant
    }
}

fn setting_bytes(setting: &Setting) -> usize {
    let user = |scope: &UserScope| match scope {
        UserScope::Machine => 0,
        UserScope::User(id) => id.len(),
    };
    let texts = match setting {
        Setting::DefenderOff | Setting::Hosts(..) | Setting::HostsUnread => 0,
        Setting::Exclusion(_, text) | Setting::Threat(text) => text.len(),
        Setting::Extension(_, text, _, scope) | Setting::Proxy(_, text, scope) => {
            text.len() + user(scope)
        }
        Setting::Shortcut(path, scope) => path.text.len() + user(scope),
    };
    size_of::<(Setting, Slot)>() + AROUND + texts
}

/// The records to remove to free this much: the lowest class first, in each the long ones, and
/// of those the oldest.
fn to_free<K>(
    records: impl Iterator<Item = (u8, usize, i64, K)>,
    long: usize,
    excess: usize,
) -> Vec<K> {
    let mut records: Vec<_> = records.collect();
    records.sort_unstable_by_key(|&(class, bytes, age, _)| (class, bytes <= long, age));
    let mut freed = 0;
    records
        .into_iter()
        .take_while(|(_, bytes, ..)| {
            let more = freed < excess;
            freed += bytes;
            more
        })
        .map(|(.., key)| key)
        .collect()
}

impl RulesEngine {
    /// Counts again a process that may have changed, given what it took before.
    pub(super) fn count_process(&mut self, key: ProcessKey, before: usize) {
        self.memory
            .processes
            .change(before, self.process_bytes(key));
    }

    pub(super) fn process_bytes(&self, key: ProcessKey) -> usize {
        self.processes.get(&key).map_or(0, Process::size)
    }

    pub(super) fn count_autostart(&mut self, key: &AutostartKey, before: usize) {
        self.memory
            .autostarts
            .change(before, self.autostart_bytes(key));
    }

    pub(super) fn autostart_bytes(&self, key: &AutostartKey) -> usize {
        self.autostarts.get(key).map_or(0, Autostart::size)
    }

    pub(super) fn count_new_setting(&mut self, setting: &Setting) {
        if !self.settings.contains_key(setting) {
            self.memory.settings.change(0, setting_bytes(setting));
        }
    }

    pub(super) fn forget_setting(&mut self, setting: &Setting) {
        if self.settings.remove(setting).is_some() {
            self.memory.settings.change(setting_bytes(setting), 0);
        }
    }

    pub(super) fn count_finding(&mut self, id: u64, length: usize) {
        if let Some(group) = self.groups.get_mut(&id) {
            self.memory.findings.change(group.bytes, length);
            group.bytes = length;
        }
    }

    /// Brings every table back within its limit. The findings come first: closing one leaves
    /// processes, settings and entries that nothing holds any more.
    pub(super) fn keep_within_bytes(&mut self) {
        if let Some(excess) = self.memory.findings.excess(MAX_FINDINGS_BYTES) {
            let records = self
                .groups
                .iter()
                .map(|(&id, group)| (0, group.bytes, group.touched, id));
            for id in to_free(records, LONG_FINDING, excess) {
                self.close_group(id);
            }
            self.memory.findings.looked(MAX_FINDINGS_BYTES);
            self.memory.processes.check_at = 0;
        }
        if let Some(excess) = self.memory.autostarts.excess(MAX_AUTOSTART_BYTES) {
            let records = self
                .autostarts
                .iter()
                .filter(|(_, known)| !self.is_open(known.slot.group))
                .map(|(key, known)| {
                    // What is gone leaves first.
                    let class = u8::from(known.slot.change != Some(Change::Removed));
                    (class, known.size(), known.slot.seen, key.clone())
                });
            for key in to_free(records, LONG_RECORD, excess) {
                self.forget_autostart(&key);
            }
            self.memory.autostarts.looked(MAX_AUTOSTART_BYTES);
        }
        if let Some(excess) = self.memory.settings.excess(MAX_SETTING_BYTES) {
            let records = self
                .settings
                .iter()
                .filter(|(_, slot)| !self.is_open(slot.group))
                .map(|(setting, slot)| (0, setting_bytes(setting), slot.seen, setting.clone()));
            for setting in to_free(records, LONG_RECORD, excess) {
                self.forget_setting(&setting);
            }
            self.memory.settings.looked(MAX_SETTING_BYTES);
        }
        if let Some(excess) = self.memory.files.excess(MAX_FILE_BYTES) {
            let records = self
                .files
                .iter()
                .filter(|(path, _)| !self.is_needed(path))
                .map(|(path, record)| (0, record.counted(path), record.used, path.clone()));
            for path in to_free(records, LONG_RECORD, excess) {
                self.forget_file(&path);
            }
            self.memory.files.looked(MAX_FILE_BYTES);
        }
        if let Some(excess) = self.memory.processes.excess(MAX_PROCESS_BYTES) {
            self.shed_processes(excess);
            self.memory.processes.looked(MAX_PROCESS_BYTES);
        }
    }

    pub(super) fn forget_file(&mut self, path: &WinPath) {
        if let Some(record) = self.files.remove(path) {
            self.memory.files.change(record.counted(path), 0);
        }
    }

    /// Frees memory of the processes no finding names; those a finding names always stay, and
    /// are bounded by the limit of the findings.
    ///
    /// First the long command lines are cut, which only shortens what a finding would show of a
    /// process that joins it later: the rules judged the whole line when it started. Then
    /// processes are forgotten: the ended ones, then the ended ones a running process descends
    /// from, and only then running ones, whose later events and children are no longer joined
    /// to what they did.
    fn shed_processes(&mut self, excess: usize) {
        let target = self.memory.processes.bytes - excess;
        let seen = |process: &Process| {
            if process.alive {
                process.at
            } else {
                process.ended
            }
        };
        // Only those with a long line, which is often all it takes: far fewer to put in order.
        let mut long: Vec<(i64, ProcessKey)> = self
            .processes
            .iter()
            .filter(|(_, process)| {
                process.groups.is_empty()
                    && process
                        .command_line
                        .as_ref()
                        .is_some_and(|command| command.len() > SHORT_COMMAND_CHARS)
            })
            .map(|(&key, process)| (seen(process), key))
            .collect();
        long.sort_unstable_by_key(|&(seen, _)| seen);
        for (_, key) in long {
            if self.memory.processes.bytes <= target {
                return;
            }
            let before = self.process_bytes(key);
            if let Some(command) = self
                .processes
                .get_mut(&key)
                .and_then(|process| process.command_line.as_mut())
            {
                *command = shorten_to(command, SHORT_COMMAND_CHARS);
                self.count_process(key, before);
            }
        }

        let mut above_running = HashSet::new();
        for process in self.processes.values().filter(|process| process.alive) {
            let mut parent = process.parent;
            while let Some(key) = parent
                && above_running.insert(key)
            {
                parent = self.parent_of(key);
            }
        }
        let records: Vec<_> = self
            .processes
            .iter()
            .filter(|(_, process)| process.groups.is_empty())
            .map(|(&key, process)| {
                let class = match (process.alive, above_running.contains(&key)) {
                    (false, false) => 0,
                    (false, true) => 1,
                    (true, _) => 2,
                };
                (class, process.size(), seen(process), key)
            })
            .collect();
        let held: usize = records.iter().map(|(_, bytes, ..)| bytes).sum();
        let excess = (self.memory.processes.bytes.saturating_sub(target))
            .min(held.saturating_sub(MIN_LOOSE_PROCESS_BYTES));
        let gone = to_free(records.into_iter(), LONG_RECORD, excess);
        self.forget_processes(&gone);
    }
}

#[cfg(test)]
mod tests;
