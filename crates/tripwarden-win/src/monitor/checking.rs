//! A full check of the PC, as far as the monitor does it: it reads every source again and says
//! all that is there, then the processes, then hands their files to be read.
//!
//! It happens here because this thread alone knows what each source last said: what changed
//! since is told as a change, and what is told as present cannot overtake a later removal.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::mpsc::TrySendError;

use tripwarden_core::{
    AutostartKind, BrowserExtension, BrowserShortcut, Change, Event, EventKind, ExclusionKind,
    HostsEntry, ProxySetting, UserScope, WinPath,
};

use super::{EVERY_SOURCE, Item, State, Who};
use crate::autostart::{Inventory, process_command_lines};
use crate::changes::{Known, under};
use crate::check::{CheckRun, Listed};
use crate::collector::{Running, add_command_lines, announced_again, now_timestamp};
use crate::facts_worker::FactsJob;
use crate::places::Place;
use crate::process_table::running_processes_counting;

/// The pid of `System`: it and its own processes have no file.
const SYSTEM_PID: u32 = 4;

/// The check under way.
pub(super) struct Checking {
    run: Arc<CheckRun>,
    /// The sources still to be read.
    sources: VecDeque<Item>,
    /// The place whose readings have been asked for and have not all come.
    /// A source that also waits for the startup folders, with what it could not read.
    folders: Option<(Item, Seen, u64)>,
    awaiting: Option<(Place, u64)>,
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

impl Seen {
    fn add(&mut self, other: Seen) {
        self.busy.extend(other.busy);
        self.failed.extend(other.failed);
    }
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
        self.checking.as_ref().is_some_and(|checking| {
            !checking.sources.is_empty()
                && checking.awaiting.is_none()
                && checking.folders.is_none()
        })
    }

    /// Does the next part of a check: one source at a time, so that changes are followed
    /// meanwhile. It waits for the first listing to be over.
    pub(super) fn check_step(&mut self, first_listing_over: bool) {
        let asked = self.shared.check.lock().ok().and_then(|mut run| run.take());
        if let Some(run) = asked {
            self.checking = Some(Checking {
                run,
                sources: EVERY_SOURCE.into(),
                awaiting: None,
                folders: None,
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
            } else if let Some((source, mut seen, round)) = checking.folders.take() {
                if self.folder_reads.pending(None, round) {
                    checking.folders = Some((source, seen, round));
                } else {
                    if let Some(folders) = self.folders_seen.take() {
                        seen.add(folders);
                    }
                    if self.folders_missing {
                        seen.failed.extend(self.folder_paths.iter().cloned());
                    }
                    self.tell_source(source, seen, &mut checking);
                }
            } else if let Some((place, round)) = checking.awaiting {
                if !self.reads.pending(Some(place), round) {
                    checking.awaiting = None;
                    let seen = Seen {
                        failed: self.places.failed(place),
                        ..Seen::default()
                    };
                    self.tell_source(Item::Place(place, Who::All), seen, &mut checking);
                }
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
        self.folders_seen = None;
        // The answers of a place come later: all of it is told then.
        if let Item::Place(place, _) = source {
            self.read(source, None, Some(now_timestamp()));
            self.seen = None;
            checking.awaiting = Some((place, self.reads.asked()));
            return;
        }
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
        // The answer of the startup folders comes later: all is told then.
        let round = self.folder_reads.asked();
        if self.folder_reads.pending(None, round) {
            checking.folders = Some((source, seen, round));
            return;
        }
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
            Item::Defender | Item::Place(..) => &[],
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
        if matches!(source, Item::Users | Item::Folders) {
            let unread: Vec<_> = self
                .folders_unread
                .iter()
                .map(|(location, told)| (location.clone(), *told))
                .collect();
            for (location, (change, reason)) in unread {
                let held = self.held.iter().any(|held| {
                    matches!(&held.kind, EventKind::FolderUnread { location: at, .. } if at.text == location)
                });
                if !held {
                    self.tell_present(
                        checking,
                        EventKind::FolderUnread {
                            change,
                            location: WinPath::new(location),
                            reason,
                            suspects: Vec::new(),
                        },
                    );
                }
            }
        }
        // What was not read is not examined, however well it was known.
        let missing = self.folders_missing;
        entries.retain(|entry| !(missing && entry.kind == AutostartKind::StartupFolder));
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
        if let Item::Place(place, _) = source {
            self.tell_place(place, checking);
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

    /// Says all that is known of a place just read; what waits for its suspects is told by
    /// that change.
    fn tell_place(&mut self, place: Place, checking: &mut Checking) {
        let whole: Vec<UserScope> = self.places.whole(place).cloned().collect();
        // What was read only in part is said too, but not listed.
        for kind in self.unqueued(place, |scope| !whole.contains(scope)) {
            self.tell_known(checking, kind);
        }
        for scope in whole {
            self.list(place, scope, |state, kind| state.tell_known(checking, kind));
        }
    }

    /// What is known of `place`, for the scopes `of`, that is not waiting to be sent.
    pub(super) fn unqueued(&self, place: Place, of: impl Fn(&UserScope) -> bool) -> Vec<EventKind> {
        let waiting: HashSet<Subject> = self
            .held
            .iter()
            .filter_map(|held| Subject::of(&held.kind))
            .collect();
        let mut known = self.places.present(place);
        known.retain(|kind| {
            super::key_of(kind).is_some_and(|(_, scope)| of(&scope))
                && Subject::of(kind).is_none_or(|subject| !waiting.contains(&subject))
        });
        known
    }

    fn tell_known(&mut self, checking: &mut Checking, kind: EventKind) {
        checking.found.items += 1;
        if let EventKind::Proxy { proxy, .. } = &kind
            && let Some(program) = proxy.local_program.as_ref().filter(|path| !path.lossy)
        {
            add_file(&mut checking.files, &program.text);
        }
        self.tell_present(checking, kind);
    }

    fn tell_present(&mut self, checking: &mut Checking, kind: EventKind) {
        let key = super::key_of(&kind);
        let event = Event {
            at: now_timestamp(),
            kind,
        };
        if !self.outbox.send_waiting(event, checking.run.cancelled()) {
            // Lost, and counted as such: the check is not complete.
            checking.failed.insert("event channel".to_owned());
            self.dropped.extend(key);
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

/// What an event about a place is about, apart from what happened to it.
#[derive(PartialEq, Eq, Hash)]
enum Subject<'a> {
    Extension(&'a BrowserExtension),
    Proxy(&'a ProxySetting),
    Hosts(&'a HostsEntry),
    HostsUnread,
    FolderUnread(&'a str),
    Shortcut(&'a BrowserShortcut),
}

impl<'a> Subject<'a> {
    fn of(kind: &'a EventKind) -> Option<Self> {
        Some(match kind {
            EventKind::BrowserExtension { extension, .. } => Self::Extension(extension),
            EventKind::Proxy { proxy, .. } => Self::Proxy(proxy),
            EventKind::Hosts { entry, .. } => Self::Hosts(entry),
            EventKind::HostsUnread { .. } => Self::HostsUnread,
            EventKind::FolderUnread { location, .. } => Self::FolderUnread(&location.text),
            EventKind::Shortcut { shortcut, .. } => Self::Shortcut(shortcut),
            _ => return None,
        })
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
    use std::time::{Duration, Instant};

    use tripwarden_core::{
        AutostartEntry, AutostartKind, BrowserShortcut, HostsEntry, ProcessKey, Timestamp,
        Unexamined, UserScope, WinPath,
    };

    use super::super::{
        FOLDERS, FolderRequest, INBOX_CAPACITY, Message, RELEASED_AT_ONCE, Setup, TURN_EVERY,
    };
    use super::*;
    use crate::autostart::SourceError;
    use crate::autostart::folders::NOT_ALL_READ;
    use crate::autostart::folders::{Part, Taken, read_turns};
    use crate::autostart::{User, Variables};
    use crate::collector::Outbox;
    use crate::monitor::FoldersRead;
    use crate::places::read;
    use crate::places::{Applied, GIVE_UP, Worker, awake};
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
            awaiting: None,
            folders: None,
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

    /// Only reads the system.
    #[test]
    fn an_answer_that_waits_in_the_inbox_is_not_given_up() {
        let (events, _received) = mpsc::sync_channel(100_000);
        let (sender, inbox) = mpsc::sync_channel(INBOX_CAPACITY);
        let setup = Setup {
            outbox: Arc::new(Outbox::new(events)),
            facts: Arc::default(),
            table: Arc::new(Mutex::new(ProcessTable::default())),
            previous: None,
            shared: Arc::default(),
        };
        let mut state = State::new(setup, sender.clone());
        state.read(Item::Place(Place::Hosts, Who::All), None, None);
        state.read_next(awake());
        let answer = loop {
            let message = inbox.recv_timeout(Duration::from_secs(60)).expect("answer");
            if matches!(message, Message::PlaceRead(..)) {
                break message;
            }
        };
        sender.send(answer).expect("back in the inbox");
        state.judge(&inbox, awake() + 2 * GIVE_UP);
        assert_eq!(state.places.error(Place::Hosts), None);
        assert!(!state.reads.pending(None, state.reads.asked()));
    }

    fn shortcut(name: &str) -> BrowserShortcut {
        BrowserShortcut {
            path: WinPath::new(format!(r"C:\Users\user\Desktop\{name}.lnk")),
            target: WinPath::new(r"C:\chrome.exe"),
            arguments: String::new(),
            scope: UserScope::Machine,
        }
    }

    fn said(received: &Receiver<Event>) -> Vec<(Change, String)> {
        received
            .try_iter()
            .filter_map(|event| match event.kind {
                EventKind::Shortcut {
                    change, shortcut, ..
                } => Some((change, shortcut.path.text)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_scope_is_listed_only_after_all_it_has_was_said() {
        let (mut state, received) = state();
        let [old, new] = [shortcut("old"), shortcut("new")];
        state.places.read_shortcuts(vec![old.clone(), new.clone()]);
        let added = EventKind::Shortcut {
            change: Change::Added,
            shortcut: new.clone(),
            suspects: Vec::new(),
        };
        // A reading that lists the scope again, such as after the folders of a user moved.
        state.applied(
            Applied {
                place: Place::Shortcuts,
                scope: UserScope::Machine,
                events: vec![added],
                listed: true,
            },
            Some(now_timestamp()),
        );
        state.release(Instant::now(), true);
        assert_eq!(
            said(&received),
            [
                (Change::Added, new.path.text),
                (Change::Present, old.path.text)
            ]
        );
        let listed = std::mem::take(&mut *state.shared.places_listed.lock().expect("lock"));
        assert_eq!(listed, [(Place::Shortcuts, UserScope::Machine)]);
    }

    /// The one that waits would make the service forget what was said before it, and the next
    /// one forget it for good.
    #[test]
    fn a_new_mark_takes_the_place_of_one_that_still_waits() {
        let (mut state, received) = state();
        let [old, new] = [shortcut("old"), shortcut("new")];
        state.places.read_shortcuts(vec![old.clone(), new.clone()]);
        let added = EventKind::Shortcut {
            change: Change::Added,
            shortcut: new.clone(),
            suspects: Vec::new(),
        };
        state.queue(added, Some(now_timestamp()));
        for _ in 0..2 {
            state.list(Place::Shortcuts, UserScope::Machine, |state, kind| {
                state.queue(kind, None);
            });
        }
        assert_eq!(state.marks.len(), 1);
        state.release(Instant::now(), true);
        assert_eq!(
            said(&received),
            [
                (Change::Added, new.path.text),
                (Change::Present, old.path.text)
            ]
        );
    }

    /// Only reads the system.
    #[test]
    fn folders_of_shortcuts_with_turns_left_are_read_again_without_waiting_for_a_check() {
        let (mut state, _received) = state();
        let start = Instant::now();
        let pending = |state: &State| {
            state
                .reads
                .pending(Some(Place::Shortcuts), state.reads.asked())
        };
        state.places.read_in_turns(true);
        state.periodic(start + TURN_EVERY);
        assert!(pending(&state));
        state.reads = Worker::new(GIVE_UP, |_, _| {});
        // A round that is over is followed at the usual pace.
        state.places.read_in_turns(false);
        state.periodic(start + 2 * TURN_EVERY);
        assert!(!pending(&state));
    }

    /// Only reads the system.
    #[test]
    fn a_check_waits_for_the_startup_folders() {
        let (events, _received) = mpsc::sync_channel(100_000);
        let (sender, inbox) = mpsc::sync_channel(INBOX_CAPACITY);
        let setup = Setup {
            outbox: Arc::new(Outbox::new(events)),
            facts: Arc::default(),
            table: Arc::new(Mutex::new(ProcessTable::default())),
            previous: None,
            shared: Arc::default(),
        };
        let mut state = State::new(setup, sender);
        let mut checking = checking();
        checking.sources = VecDeque::from([Item::Folders]);
        state.checking = Some(checking);
        state.check_step(true);
        let left = state.checking.as_ref().expect("still under way");
        assert!(left.folders.is_some());
        let deadline = Instant::now() + Duration::from_secs(60);
        while !state.folders.read() {
            assert!(Instant::now() < deadline, "no answer");
            state.read_next(awake());
            if let Ok(message) = inbox.recv_timeout(Duration::from_millis(50)) {
                state.take(message);
            }
        }
        state.check_step(true);
        let left = state.checking.as_ref().expect("still under way");
        assert!(left.folders.is_none());
    }

    fn folder_request(joined: bool, new: &[&str]) -> FolderRequest {
        FolderRequest {
            env: crate::autostart::variables(),
            users: Vec::new(),
            new: new.iter().map(|sid| (*sid).to_owned()).collect(),
            joined,
            at: None,
            users_failed: false,
            checking: false,
            turns: Default::default(),
            named: Vec::new(),
            busy: Vec::new(),
        }
    }

    /// Readings that are sent and given up at once.
    fn give_up(state: &mut State) {
        let now = awake();
        state.read_next(now);
        state.read_next(now + Duration::from_millis(1));
    }

    #[test]
    fn startup_folders_that_are_not_read_fail_the_check_and_hold_back_the_listing() {
        let (mut state, _received) = state();
        state.baseline = true;
        state.places_first = true;
        state.folder_reads = Worker::new(Duration::ZERO, |_, _| {});
        let mut checking = checking();
        checking.sources = VecDeque::from([Item::Folders]);
        state.checking = Some(checking);
        state.check_step(true);
        give_up(&mut state);
        state.check_step(true);
        let failed = &state.checking.as_ref().expect("still under way").failed;
        assert!(!failed.is_empty());
        assert!(!state.has_listed());
    }

    #[test]
    fn startup_folders_asked_again_keep_what_the_first_notice_said() {
        let (mut state, _received) = state();
        state.folder_reads = Worker::new(Duration::ZERO, |_, _| {});
        state.ask_folders(folder_request(true, &["S-1"]));
        give_up(&mut state);
        state.ask_folders(folder_request(false, &[]));
        let mut asked = None;
        state.folder_reads.ask(FOLDERS, false, |waiting| {
            let waiting = waiting.expect("waits");
            asked = Some((waiting.joined, waiting.new.clone()));
            waiting
        });
        assert_eq!(asked, Some((true, vec!["S-1".to_owned()])));
    }

    #[test]
    fn a_place_asked_again_keeps_the_time_of_the_first_notice() {
        let (mut state, _received) = state();
        state.reads = Worker::new(GIVE_UP, |_, _| {});
        let first = Timestamp(123);
        state.read(Item::Place(Place::Hosts, Who::All), None, Some(first));
        state.read_next(awake());
        state.ask_again(Place::Hosts, &UserScope::Machine);
        let mut asked = None;
        state
            .reads
            .ask((Place::Hosts, UserScope::Machine), false, |waiting| {
                let waiting = waiting.expect("waits");
                asked = waiting.at;
                waiting
            });
        assert_eq!(asked, Some(first));
    }

    #[test]
    fn what_a_startup_folder_read_in_part_had_is_not_removed() {
        let (mut state, _received) = state();
        let known = [entry(r"C:\s", "a.lnk", None), entry(r"C:\s", "b.lnk", None)];
        state
            .folders
            .update(known.to_vec(), &[], |_| true, |_| false);
        let mut found = Inventory::default();
        found.entries = vec![entry(r"C:\s", "c.lnk", None)];
        found.failed.push(SourceError {
            source: r"C:\s".to_owned(),
            error: NOT_ALL_READ.to_owned(),
        });
        let parts = [Part {
            location: r"C:\s".to_owned(),
            files: Some(["a.lnk", "c.lnk"].map(str::to_owned).into()),
            next: Some("d".to_owned()),
        }];
        state.apply_folders(folder_request(false, &[]), found, &parts);
        let changes: Vec<Change> = state
            .held
            .iter()
            .filter_map(|held| match &held.kind {
                EventKind::Autostart { change, .. } => Some(*change),
                _ => None,
            })
            .collect();
        // The one that is not listed any more is gone.
        assert_eq!(changes, [Change::Removed, Change::Added]);
    }

    #[test]
    fn a_busy_startup_file_does_not_date_later_notices() {
        let (mut state, _received) = state();
        state.folder_reads = Worker::new(GIVE_UP, |_, _| {});
        let mut request = folder_request(true, &["S-1"]);
        request.at = Some(Timestamp(1));
        state.ask_folders(request);
        state.read_next(awake());
        let mut found = Inventory::default();
        found.busy = vec![(r"C:\s".to_owned(), "a.lnk".to_owned())];
        let answer = FoldersRead {
            request: folder_request(false, &[]),
            found,
            taken: Default::default(),
            cost: Duration::ZERO,
        };
        state.take_folders(state.folder_reads.asked(), answer);
        assert_eq!(state.folders_busy, ["a.lnk"]);
        let mut later = folder_request(false, &[]);
        later.at = Some(Timestamp(2));
        state.ask_folders(later);
        let mut asked = None;
        state.folder_reads.ask(FOLDERS, false, |waiting| {
            let waiting = waiting.expect("waits");
            asked = Some((waiting.joined, waiting.at));
            waiting
        });
        assert_eq!(asked, Some((false, Some(Timestamp(2)))));
    }

    #[test]
    fn a_startup_folder_not_read_whole_is_told_until_it_is() {
        let (mut state, _received) = state();
        state.folder_reads = Worker::new(GIVE_UP, |_, _| {});
        state.folder_most = 2;
        let request = || {
            let mut request = folder_request(false, &[]);
            request.users = vec![User {
                sid: "S-1-5-21-0-0-0-1".to_owned(),
                loaded: true,
                env: Variables::default(),
                startup: Some(r"C:\s".to_owned()),
            }];
            request
        };
        let part = |files: usize, next: Option<&str>| Part {
            location: r"C:\s".to_owned(),
            files: Some((0..files).map(|number| number.to_string()).collect()),
            next: next.map(str::to_owned),
        };
        let mut read = |parts: &[Part], at| {
            state.held.clear();
            let mut request = request();
            request.at = at;
            state.apply_folders(request, Inventory::default(), parts);
            state
                .held
                .iter()
                .filter_map(|held| match &held.kind {
                    EventKind::FolderUnread {
                        change,
                        reason,
                        location,
                        ..
                    } if location.text == r"C:\s" => Some((*change, *reason)),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let at = Some(Timestamp(5));
        let (large, slow) = (Unexamined::TooLarge, Unexamined::Unreadable);
        // Read whole at first: it may have been told in an earlier run.
        assert_eq!(read(&[], None), [(Change::Removed, slow)]);
        assert_eq!(read(&[], at), []);
        assert_eq!(read(&[part(3, Some("2"))], at), [(Change::Added, large)]);
        assert_eq!(read(&[part(3, Some("2"))], at), []);
        // The round ends, and the folder is still more than one reading takes.
        assert_eq!(read(&[part(3, None)], at), []);
        assert_eq!(read(&[part(2, None)], at), [(Change::Removed, large)]);
        // Only the time: told at the third reading in a row.
        assert_eq!(read(&[part(2, Some("1"))], at), []);
        assert_eq!(read(&[part(2, Some("1"))], at), []);
        assert_eq!(read(&[part(2, None)], at), []);
        assert_eq!(read(&[part(2, Some("1"))], at), []);
        assert_eq!(read(&[part(2, Some("1"))], at), []);
        assert_eq!(read(&[part(2, Some("1"))], at), [(Change::Added, slow)]);
    }

    #[test]
    fn startup_folders_with_turns_left_go_on_and_tell_what_was_there_as_present() {
        let (mut state, _received) = state();
        state.folder_reads = Worker::new(GIVE_UP, |_, _| {});
        let part = |next: Option<&str>| Part {
            location: r"C:\s".to_owned(),
            files: None,
            next: next.map(str::to_owned),
        };
        state.ask_folders(folder_request(false, &[]));
        state.read_next(awake());
        let answer = FoldersRead {
            request: folder_request(false, &[]),
            found: Inventory::default(),
            taken: Taken {
                parts: vec![part(Some("m"))],
                ..Taken::default()
            },
            cost: Duration::ZERO,
        };
        state.take_folders(state.folder_reads.asked(), answer);
        assert_eq!(state.folder_turns.len(), 1);
        let due = state.folder_due.expect("another turn");
        assert!(due >= Instant::now() + Duration::from_secs(29));
        state.periodic(due);
        assert!(state.folder_due.is_none());

        // In the first round, only what was notified is new.
        let mut found = Inventory::default();
        found.entries = vec![
            entry(r"C:\s", "old.lnk", None),
            entry(r"C:\s", "new.lnk", None),
        ];
        state.held.clear();
        let mut request = folder_request(false, &[]);
        request.named = vec!["new.lnk".to_owned()];
        state.apply_folders(request, found, &[part(None)]);
        let changes: Vec<Change> = state
            .held
            .iter()
            .filter_map(|held| match &held.kind {
                EventKind::Autostart { change, .. } => Some(*change),
                _ => None,
            })
            .collect();
        assert_eq!(changes, [Change::Present, Change::Added]);
    }

    /// One turn of `folder`, as the thread of the startup folders reads it, taken back into
    /// `state`. Also reads the common startup folder, which only reads the system.
    fn folder_turn(state: &mut State, folder: &str, most: usize) -> Vec<String> {
        let mut request = folder_request(false, &[]);
        request.users = vec![User {
            sid: "S-1".to_owned(),
            loaded: true,
            env: Variables::default(),
            startup: Some(folder.to_owned()),
        }];
        // A thread of its own each time, which owes no rest to the one before.
        state.folder_reads = Worker::new(GIVE_UP, |_, _| {});
        state.ask_folders(folder_request(false, &[]));
        // What the monitor asks for.
        state.folder_reads.ask(FOLDERS, true, |waiting| {
            let waiting = waiting.expect("asked");
            request.turns = waiting.turns.clone();
            request.named = waiting.named.clone();
            request.busy = waiting.busy.clone();
            waiting
        });
        state.read_next(awake());
        let mut found = Inventory::default();
        let (turns, named, busy) = (&request.turns, &request.named, &request.busy);
        let taken = read_turns(
            &request.env,
            &request.users,
            turns,
            named,
            busy,
            most,
            &mut found,
        );
        let names = found
            .entries
            .iter()
            .filter(|entry| entry.location == folder)
            .map(|entry| entry.name.clone())
            .collect();
        let answer = FoldersRead {
            request,
            found,
            taken,
            cost: Duration::ZERO,
        };
        // The first reading this thread was sent.
        state.take_folders(1, answer);
        names
    }

    #[test]
    fn a_new_startup_entry_is_told_within_two_rounds_whatever_happens() {
        use std::os::windows::fs::OpenOptionsExt;
        let temp = crate::file_facts::long_path(std::env::temp_dir().display().to_string());
        let folder = format!(r"{temp}\tripwarden-bound-{}", std::process::id());
        std::fs::create_dir_all(&folder).expect("create folder");
        let write = |name: &str| {
            std::fs::write(format!(r"{folder}\{name}"), b"").expect("write");
        };
        let (decoys, most) = (12, 3);
        write("a.lnk");
        (0..decoys).for_each(|n| write(&format!("m{n:02}.txt")));
        // Held: no one else may open it.
        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(format!(r"{folder}\a.lnk"))
            .expect("hold");
        let (mut state, _received) = state();
        state.names_kept = 2;
        folder_turn(&mut state, &folder, most);
        folder_turn(&mut state, &folder, most);
        // Behind where the round is, and never told by its name.
        write("m03a.txt");
        let bound = 2 * (decoys + 2usize).div_ceil(most);
        let told = (1..=bound + 1).find(|_| {
            state.name_in_folders((0..5).map(|n| format!("churn{n}")));
            folder_turn(&mut state, &folder, most)
                .iter()
                .any(|name| name == "m03a.txt")
        });
        drop(held);
        std::fs::remove_dir_all(&folder).expect("remove folder");
        assert!(told.is_some_and(|turns| turns <= bound), "{told:?}");
    }

    #[test]
    fn a_full_startup_folder_tells_what_is_new_and_forgets_an_old_one() {
        let (mut state, _received) = state();
        state.known_kept = 2;
        let file = |name: &str| entry(r"C:\s", name, None);
        let known = [file("a.lnk"), file("b.lnk")];
        state
            .folders
            .update(known.to_vec(), &[], |_| true, |_| false);
        let part = || Part {
            location: r"C:\s".to_owned(),
            files: Some(["a.lnk", "b.lnk", "c.lnk"].map(str::to_owned).into()),
            next: Some("d".to_owned()),
        };
        let apply = |state: &mut State, name: &str| {
            state.held.clear();
            let mut found = Inventory::default();
            found.entries = vec![file(name)];
            let mut request = folder_request(false, &[]);
            request.named = vec![name.to_owned()];
            state.apply_folders(request, found, &[part()]);
            state
                .held
                .iter()
                .filter_map(|held| match &held.kind {
                    EventKind::Autostart { change, entry, .. } => {
                        Some((*change, entry.name.clone()))
                    }
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let remembered = |state: &State| -> Vec<String> {
            let known = state.folders.last();
            let mut names: Vec<String> = known.map(|(entry, _)| entry.name.clone()).collect();
            names.sort();
            names
        };
        assert_eq!(
            apply(&mut state, "c.lnk"),
            [(Change::Added, "c.lnk".to_owned())]
        );
        assert_eq!(state.errors["startup_folders"][r"C:\s"], NOT_ALL_READ);
        let after = remembered(&state);
        assert!(after.len() == 2 && after.contains(&"c.lnk".to_owned()));
        // The forgotten one is met again: not new, and the one learnt later goes first.
        let gone = if after.contains(&"a.lnk".to_owned()) {
            "b.lnk"
        } else {
            "a.lnk"
        };
        assert_eq!(
            apply(&mut state, gone),
            [(Change::Present, gone.to_owned())]
        );
        assert_eq!(remembered(&state), ["a.lnk", "b.lnk"]);
    }

    #[test]
    fn a_name_owed_to_a_place_goes_only_once_it_is_read() {
        let (mut state, _received) = state();
        state.reads = Worker::new(GIVE_UP, |_, _| {});
        let key = (Place::Shortcuts, UserScope::Machine);
        let notify = |state: &mut State, names: Vec<String>| {
            let files = names.into_iter().map(|name| (name, false)).collect();
            let item = Item::Place(Place::Shortcuts, Who::Machine);
            state.read(item, Some(files), Some(Timestamp(1)));
        };
        notify(&mut state, vec!["a.lnk".to_owned()]);
        let first = state.reads.asked();
        state.read_next(awake());
        notify(&mut state, vec!["b.lnk".to_owned()]);
        // The answer to the first request.
        let mut request = state.places.request(Place::Shortcuts, None, &state.env);
        request.changed = vec!["a.lnk".to_owned()];
        let mut reading = read(request);
        reading.changed = vec!["a.lnk".to_owned()];
        state.take_reading(first, reading);
        assert_eq!(state.owed[&key].names, ["b.lnk"]);
        notify(&mut state, (0..2000).map(|n| format!("{n}.lnk")).collect());
        assert!(state.owed[&key].covered < state.owed[&key].overflows);
    }

    /// Only reads the system.
    #[test]
    fn the_startup_folders_are_not_opened_by_the_monitor() {
        let (events, _received) = mpsc::sync_channel(100_000);
        let (sender, inbox) = mpsc::sync_channel(INBOX_CAPACITY);
        let setup = Setup {
            outbox: Arc::new(Outbox::new(events)),
            facts: Arc::default(),
            table: Arc::new(Mutex::new(ProcessTable::default())),
            previous: None,
            shared: Arc::default(),
        };
        let mut state = State::new(setup, sender);
        state.read(Item::Folders, None, None);
        assert!(!state.folders.read());
        // Without them nothing is listed.
        state.places_first = true;
        assert!(!state.has_listed());
        let deadline = Instant::now() + Duration::from_secs(60);
        while !state.folders.read() {
            assert!(Instant::now() < deadline, "no answer");
            state.read_next(awake());
            if let Ok(message) = inbox.recv_timeout(Duration::from_millis(50)) {
                state.take(message);
            }
        }
    }

    #[test]
    fn what_is_queued_by_the_thousand_is_sent_a_part_at_a_time() {
        let (mut state, received) = state();
        for number in 0..2 * RELEASED_AT_ONCE {
            let line = HostsEntry {
                address: "0.0.0.0".to_owned(),
                host: format!("h{number}.example.com"),
            };
            let kind = EventKind::Hosts {
                change: Change::Present,
                entry: line,
                suspects: Vec::new(),
            };
            state.queue(kind, None);
        }
        state.list(Place::Hosts, UserScope::Machine, |_, _| {});
        state.release(Instant::now(), false);
        assert_eq!(received.try_iter().count(), RELEASED_AT_ONCE);
        assert!(state.shared.places_listed.lock().expect("lock").is_empty());
        state.release(Instant::now(), false);
        assert_eq!(received.try_iter().count(), RELEASED_AT_ONCE);
        assert!(!state.shared.places_listed.lock().expect("lock").is_empty());
    }

    /// Only reads the system.
    #[test]
    fn no_scope_is_listed_when_one_of_its_events_was_lost() {
        let (events, received) = mpsc::sync_channel(1);
        let (sender, _inbox) = mpsc::sync_channel(INBOX_CAPACITY);
        let shared = Arc::new(super::super::Shared::default());
        let setup = Setup {
            outbox: Arc::new(Outbox::new(events)),
            facts: Arc::default(),
            table: Arc::new(Mutex::new(ProcessTable::default())),
            previous: None,
            shared: Arc::clone(&shared),
        };
        let mut state = State::new(setup, sender);
        drop(received);
        let event = EventKind::HostsUnread {
            change: Change::Added,
            reason: tripwarden_core::Unexamined::TooLarge,
            suspects: Vec::new(),
        };
        state.queue(event, None);
        state.list(Place::Hosts, UserScope::Machine, |_, _| {});
        state.list(Place::Proxy, UserScope::Machine, |_, _| {});
        state.release(Instant::now(), true);
        let listed = std::mem::take(&mut *shared.places_listed.lock().expect("lock"));
        assert_eq!(listed, [(Place::Proxy, UserScope::Machine)]);
    }

    /// Only reads the system.
    #[test]
    fn a_check_waits_for_the_answers_of_a_place() {
        let (events, _received) = mpsc::sync_channel(100_000);
        let (sender, inbox) = mpsc::sync_channel(INBOX_CAPACITY);
        let setup = Setup {
            outbox: Arc::new(Outbox::new(events)),
            facts: Arc::default(),
            table: Arc::new(Mutex::new(ProcessTable::default())),
            previous: None,
            shared: Arc::default(),
        };
        let shared = Arc::clone(&setup.shared);
        let mut state = State::new(setup, sender);
        let mut checking = checking();
        checking.sources = VecDeque::from([Item::Place(Place::Hosts, Who::All)]);
        state.checking = Some(checking);
        state.check_step(true);
        assert!(!state.check_is_reading());
        state.check_step(true);
        let left = state.checking.as_ref().expect("still under way");
        assert!(matches!(left.awaiting, Some((Place::Hosts, _))));
        state.read_next(awake());
        let answer = loop {
            let message = inbox.recv_timeout(Duration::from_secs(60)).expect("answer");
            if matches!(message, Message::PlaceRead(..)) {
                break message;
            }
        };
        state.take(answer);
        state.check_step(true);
        let left = state.checking.as_ref().expect("still under way");
        assert_eq!(left.awaiting, None);
        // Told only once what was queued before it has been sent.
        state.release(Instant::now(), true);
        let listed = std::mem::take(&mut *shared.places_listed.lock().expect("lock"));
        assert_eq!(listed, [(Place::Hosts, UserScope::Machine)]);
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
