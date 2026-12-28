//! A full check of the PC, as far as the monitor does it: it reads every source again and says
//! all that is there, then the processes, then hands their files to be read.
//!
//! It happens here because this thread alone knows what each source last said: what changed
//! since is told as a change, and what is told as present cannot overtake a later removal.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::mpsc::TrySendError;

use tripwarden_core::{Change, Event, EventKind, ExclusionKind};

use super::{EVERY_SOURCE, Item, State};
use crate::autostart::{Inventory, process_command_lines};
use crate::changes::{Known, under};
use crate::check::{CheckRun, Listed};
use crate::collector::{Running, add_command_lines, announced_again, now_timestamp};
use crate::facts_worker::FactsJob;
use crate::process_table::running_processes_counting;

/// The pid of `System`: it and its own processes have no file.
const SYSTEM_PID: u32 = 4;

/// The check under way.
pub(super) struct Checking {
    run: Arc<CheckRun>,
    /// The sources still to be read.
    sources: VecDeque<Item>,
    found: Listed,
    /// The files to read, each once, by lowercase path.
    files: BTreeMap<String, String>,
    /// The places that could not be listed, each once.
    failed: BTreeSet<String>,
    /// The files, until the facts thread takes them.
    job: Option<FactsJob>,
}

/// What a reading for a check could not read, and what it says of Defender. The autostart
/// entries are taken from what is known after it.
#[derive(Default)]
pub(super) struct Seen {
    /// Entries, by location and name, whose file was in use.
    busy: Vec<(String, String)>,
    pub(super) exclusions: Vec<(ExclusionKind, String)>,
    pub(super) defender: Option<(bool, Option<bool>)>,
    pub(super) failed: Vec<String>,
}

impl State {
    /// Notes what could not be read, when a check reads.
    pub(super) fn saw(&mut self, found: &Inventory) {
        if let Some(seen) = &mut self.seen {
            seen.failed
                .extend(found.failed.iter().map(|failed| failed.source.clone()));
            seen.busy.extend_from_slice(&found.busy);
        }
    }

    /// Whether the check has work for the next turn.
    pub(super) fn check_is_reading(&self) -> bool {
        self.checking
            .as_ref()
            .is_some_and(|checking| !checking.sources.is_empty())
    }

    /// Does the next part of a check: one source at a time, so that changes are followed
    /// meanwhile. It waits for the first listing to be over.
    pub(super) fn check_step(&mut self, first_listing_over: bool) {
        let asked = self.shared.check.lock().ok().and_then(|mut run| run.take());
        if let Some(run) = asked {
            self.checking = Some(Checking {
                run,
                sources: EVERY_SOURCE.into(),
                found: Listed::default(),
                files: BTreeMap::new(),
                failed: BTreeSet::new(),
                job: None,
            });
        }
        let Some(mut checking) = self.checking.take() else {
            return;
        };
        if checking.run.is_cancelled() {
            return;
        }
        if first_listing_over {
            if checking.job.is_some() {
                // Taken below.
            } else if let Some(source) = checking.sources.pop_front() {
                self.check_source(source, &mut checking);
            } else {
                self.check_processes(&mut checking);
                self.hand_over(&mut checking);
            }
        }
        if let Some(job) = checking.job.take() {
            let queue = self.facts.lock().ok();
            match queue.as_ref().and_then(|queue| queue.as_ref()) {
                Some(queue) => match queue.try_send(job) {
                    Ok(()) => return,
                    Err(TrySendError::Full(job)) => checking.job = Some(job),
                    Err(TrySendError::Disconnected(_)) => checking.run.cancel(),
                },
                None => checking.run.cancel(),
            }
        }
        self.checking = Some(checking);
    }

    /// Reads one source again: what changed is told as ever, then all that is there.
    fn check_source(&mut self, source: Item, checking: &mut Checking) {
        // A change noticed and not yet read is read now.
        let pending: &[Item] = match source {
            Item::Users => &[Item::Users, Item::Registry, Item::Folders],
            _ => std::slice::from_ref(&source),
        };
        for &item in pending {
            self.debounce.forget(item);
        }
        self.seen = Some(Seen::default());
        let held = self.held.len();
        // What this reading finds changed may have a notification still on its way, which
        // would then find nothing new: the reading stands for it, with a time, so that
        // whoever made the change can still be named.
        self.read(source, None, Some(now_timestamp()));
        // The time after the reading: whoever made a change during it had started by then.
        let now = now_timestamp();
        for change in self.held.iter_mut().skip(held) {
            change.at = change.at.map(|_| now);
        }
        let Some(seen) = self.seen.take() else {
            return;
        };
        self.tell_source(source, seen, checking);
    }

    /// Says all that is known of a source just read, leaving out what that reading could not
    /// examine.
    fn tell_source(&mut self, source: Item, seen: Seen, checking: &mut Checking) {
        checking.failed.extend(seen.failed);
        checking.failed.extend(
            seen.busy
                .iter()
                .map(|(location, name)| format!(r"{location}\{name}")),
        );
        let known: &[&Known] = match source {
            Item::Users => &[&self.registry, &self.folders],
            Item::Registry => &[&self.registry],
            Item::Folders => &[&self.folders],
            Item::Tasks => &[&self.tasks],
            Item::Services => &[&self.services],
            Item::Wmi => &[&self.wmi],
            Item::Defender => &[],
        };
        let busy: HashSet<(&str, &str)> = seen
            .busy
            .iter()
            .map(|(location, name)| (location.as_str(), name.as_str()))
            .collect();
        let mut entries = Vec::new();
        for (entry, read) in known.iter().flat_map(|known| known.last()) {
            if busy.contains(&(entry.location.as_str(), entry.name.as_str())) {
                continue;
            }
            if read {
                entries.push(entry.clone());
            } else if !checking.failed.iter().any(|f| under(&entry.location, f)) {
                checking.failed.insert(entry.location.clone());
            }
        }
        for entry in entries {
            match &entry.target {
                Some(target) if !target.lossy => {
                    checking.found.items += 1;
                    add_file(&mut checking.files, &target.text);
                }
                _ => checking.found.without_file += 1,
            }
            // One whose change waits for its suspects is told by that change.
            let held = self.held.iter().any(
                |held| matches!(&held.kind, EventKind::Autostart { entry: e, .. } if *e == entry),
            );
            if !held {
                self.tell_present(
                    checking,
                    EventKind::Autostart {
                        change: Change::Present,
                        entry,
                        suspects: Vec::new(),
                    },
                );
            }
        }
        if let Some((enabled, replaced_by_other)) = seen.defender {
            checking.found.items += 1;
            let held = self
                .held
                .iter()
                .any(|held| matches!(held.kind, EventKind::DefenderState { .. }));
            if !held {
                self.tell_present(
                    checking,
                    EventKind::DefenderState {
                        enabled,
                        replaced_by_other,
                        suspects: Vec::new(),
                    },
                );
            }
        }
        for (kind, value) in seen.exclusions {
            checking.found.items += 1;
            let held = self.held.iter().any(|held| {
                matches!(&held.kind, EventKind::DefenderExclusion { kind: k, value: v, .. }
                    if *k == kind && *v == value)
            });
            if !held {
                self.tell_present(
                    checking,
                    EventKind::DefenderExclusion {
                        change: Change::Present,
                        kind,
                        value,
                        suspects: Vec::new(),
                    },
                );
            }
        }
    }

    fn tell_present(&self, checking: &mut Checking, kind: EventKind) {
        let event = Event {
            at: now_timestamp(),
            kind,
        };
        if !self.outbox.send_waiting(event, checking.run.cancelled()) {
            // Lost, and counted as such: the check is not complete.
            checking.failed.insert("event channel".to_owned());
        }
    }

    /// Says the running processes again, with the keys they are known by, and notes their
    /// images.
    fn check_processes(&mut self, checking: &mut Checking) {
        self.tell_processes(running_processes_counting(), checking);
    }

    fn tell_processes(&mut self, listing: Option<(Vec<Running>, u32)>, checking: &mut Checking) {
        let Some((mut running, unopened)) = listing else {
            checking.failed.insert("running processes".to_owned());
            return;
        };
        checking.found.processes_unread = unopened;
        for process in &running {
            match &process.image {
                Some(image) => {
                    checking.found.items += 1;
                    add_file(&mut checking.files, image);
                }
                None => {
                    let of_system =
                        process.key.pid == SYSTEM_PID || process.parent_pid == Some(SYSTEM_PID);
                    checking.found.processes_unread += u32::from(!of_system);
                }
            }
        }
        let now = now_timestamp();
        // Only a process whose start was lost needs its command line.
        let unknown = self.table.lock().is_ok_and(|table| {
            running
                .iter()
                .any(|process| table.lookup(process.key.pid, now).is_none())
        });
        if unknown {
            add_command_lines(&mut running, &process_command_lines().unwrap_or_default());
        }
        let events = match self.table.lock() {
            Ok(mut table) => announced_again(&mut table, running, now),
            Err(_) => Vec::new(),
        };
        for event in events {
            if !self.outbox.send_waiting(event, checking.run.cancelled()) {
                checking.failed.insert("event channel".to_owned());
            }
        }
    }

    /// Everything is listed: the total is known and the files can be read.
    fn hand_over(&mut self, checking: &mut Checking) {
        let count = |length: usize| u32::try_from(length).unwrap_or(u32::MAX);
        checking.found.files = count(checking.files.len());
        checking.found.places_unread = count(checking.failed.len());
        checking.run.listed(checking.found);
        if !checking.files.is_empty() {
            checking.job = Some(FactsJob::Check {
                files: std::mem::take(&mut checking.files).into_values().collect(),
                run: Arc::clone(&checking.run),
            });
        }
    }
}

fn add_file(files: &mut BTreeMap<String, String>, path: &str) {
    files
        .entry(path.to_lowercase())
        .or_insert_with(|| path.to_owned());
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{self, Receiver};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use tripwarden_core::{AutostartEntry, AutostartKind, ProcessKey, Timestamp, WinPath};

    use super::super::{INBOX_CAPACITY, Setup};
    use super::*;
    use crate::autostart::SourceError;
    use crate::collector::Outbox;
    use crate::process_table::ProcessTable;

    fn state() -> (State, Receiver<Event>) {
        let (events, received) = mpsc::sync_channel(100_000);
        let (sender, _inbox) = mpsc::sync_channel(INBOX_CAPACITY);
        let setup = Setup {
            outbox: Arc::new(Outbox::new(events)),
            facts: Arc::default(),
            table: Arc::new(Mutex::new(ProcessTable::default())),
            previous: None,
            shared: Arc::default(),
        };
        (State::new(setup, sender), received)
    }

    fn checking() -> Checking {
        Checking {
            run: Arc::default(),
            sources: VecDeque::new(),
            found: Listed::default(),
            files: BTreeMap::new(),
            failed: BTreeSet::new(),
            job: None,
        }
    }

    fn entry(location: &str, name: &str, target: Option<&str>) -> AutostartEntry {
        AutostartEntry {
            kind: AutostartKind::StartupFolder,
            location: location.to_owned(),
            name: name.to_owned(),
            command: target.map_or_else(|| format!(r"{location}\{name}"), str::to_owned),
            target: target.map(|text| WinPath {
                text: text.to_owned(),
                lossy: false,
            }),
        }
    }

    /// Only reads the system.
    #[test]
    fn a_check_tells_what_is_known_and_leaves_out_what_it_could_not_read() {
        let (mut state, received) = state();
        let known = [
            entry(r"C:\s", "held.lnk", Some(r"C:\p\held.exe")),
            entry(r"C:\s", "other.lnk", Some(r"C:\p\other.exe")),
            entry(r"C:\s", "free.exe", Some(r"C:\s\free.exe")),
            entry(r"C:\locked", "kept.exe", Some(r"C:\locked\kept.exe")),
        ];
        state
            .folders
            .update(known.to_vec(), &[], |_| true, |_| false);

        // One held shortcut: the next one comes out as held too, and a folder cannot be read.
        let mut found = Inventory::default();
        found.entries = vec![
            entry(r"C:\s", "held.lnk", None),
            entry(r"C:\s", "other.lnk", None),
            entry(r"C:\s", "new.lnk", None),
            known[2].clone(),
        ];
        found.busy = ["held.lnk", "other.lnk", "new.lnk"]
            .map(|name| (r"C:\s".to_owned(), name.to_owned()))
            .to_vec();
        found.failed = vec![SourceError {
            source: r"C:\locked".to_owned(),
            error: "denied".to_owned(),
        }];
        state.seen = Some(Seen::default());
        state.saw(&found);
        let seen = state.seen.take().expect("seen");
        state.folders.hold_busy(&mut found.entries, &found.busy);
        state
            .folders
            .update(found.entries, &found.failed, |_| true, |_| false);
        let mut checking = checking();
        state.tell_source(Item::Folders, seen, &mut checking);

        let told: Vec<AutostartEntry> = received
            .try_iter()
            .filter_map(|event| match event.kind {
                EventKind::Autostart { change, entry, .. } => {
                    assert_eq!(change, Change::Present);
                    Some(entry)
                }
                _ => None,
            })
            .collect();
        assert_eq!(told, [known[2].clone()]);
        assert_eq!(checking.files.len(), 1);
        assert_eq!(checking.found.items, 1);
        // Three shortcuts in use and one folder.
        assert_eq!(checking.failed.len(), 4);
    }

    #[test]
    fn processes_that_cannot_be_listed_are_a_source_that_failed() {
        let (mut state, _received) = state();
        let mut checking = checking();
        state.tell_processes(None, &mut checking);
        assert!(checking.failed.contains("running processes"));
    }

    /// Only reads the system.
    #[test]
    fn a_change_that_a_check_finds_first_keeps_its_suspects() {
        let (mut state, received) = state();
        // Services read and empty: every service there is looks added to the check.
        state.services.update(Vec::new(), &[], |_| true, |_| false);
        let mut checking = checking();
        state.check_source(Item::Services, &mut checking);
        let name = state
            .held
            .iter()
            .find_map(|held| match &held.kind {
                EventKind::Autostart { entry, .. } if entry.name.len() > 8 => {
                    Some(entry.name.clone())
                }
                _ => None,
            })
            .expect("this PC has services");
        // Whoever made it had already started; its notification has not come yet.
        let maker = ProcessKey {
            pid: 4242,
            started: Timestamp(now_timestamp().0 - 5_000),
        };
        state.recent.started(
            maker,
            Some(r"C:\tools\maker.exe"),
            Some(&format!("maker.exe create {name}")),
        );
        state.release(Instant::now(), true);
        let suspects = received
            .try_iter()
            .find_map(|event| match event.kind {
                EventKind::Autostart {
                    change: Change::Added,
                    entry,
                    suspects,
                } if entry.name == name => Some(suspects),
                _ => None,
            })
            .expect("told as added");
        assert!(suspects.iter().any(|process| process.pid == 4242));
    }
}
