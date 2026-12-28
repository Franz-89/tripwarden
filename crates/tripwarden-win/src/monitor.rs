//! The thread that follows everything but the processes: it is told what changed, reads that
//! source again and sends the differences with their suspects. The system is only read.

mod checking;

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tripwarden_core::{
    AutostartEntry, AutostartKind, Change, Event, EventKind, ProcessKey, Timestamp,
};

use crate::autostart::{self, Inventory, SourceError, User, Variables, common_startup, registry};
use crate::changes::{Baseline, Known, KnownExclusions, under};
use crate::check::CheckRun;
use crate::collector::{FactsQueue, Outbox, SourceStatus, now_timestamp};
use crate::defender::{self, SeenDetections, defender_state, read_exclusions};
use crate::event_log::{LogRecord, LogStatus, LogSubscription};
use crate::facts_worker::FactsJob;
use crate::powershell::{self, ScriptAssembler, ScriptBlock};
use crate::process_table::ProcessTable;
use crate::suspects::{RecentProcesses, suspects};
use crate::watch::{Debounce, Files, Root, Target, Watcher};

/// Room for what the sources say while a slow one is being read.
pub(crate) const INBOX_CAPACITY: usize = 8192;
/// How long after a change its suspects are chosen: process events arrive with some delay.
const HOLD: Duration = Duration::from_millis(2500);
const TICK: Duration = Duration::from_millis(250);
const STATUS_EVERY: Duration = Duration::from_secs(1);
/// Loaded users are looked at this often, in case their notification was missed.
const USERS_EVERY: Duration = Duration::from_secs(60);
/// Every source is read again and every watch is set up again this often: the safety net for
/// whatever notification was missed, and for watched places that moved.
const CHECK_EVERY: Duration = Duration::from_secs(10 * 60);
/// How long after a startup folder held a file in use it is read again.
const BUSY_AGAIN: Duration = Duration::from_secs(30);
/// Detections this old are reported at the start.
const DETECTION_HISTORY_MS: i64 = 30 * 24 * 60 * 60 * 1000;

const SYSTEM_CHANNEL: &str = "System";
/// A service was installed.
const SERVICE_INSTALLED_ID: u32 = 7045;
const WMI_CHANNEL: &str = "Microsoft-Windows-WMI-Activity/Operational";
/// A permanent WMI subscription was registered.
const WMI_SUBSCRIPTION_ID: u32 = 5861;
const SHELL_FOLDERS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders";
const USER_SHELL_FOLDERS: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";

/// What can be read on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Item {
    Defender,
    /// The users changed: their keys and folders.
    Users,
    Registry,
    Folders,
    Tasks,
    Services,
    Wmi,
}

/// Reading these reads every source: `Users` includes the run keys and the startup folders.
const EVERY_SOURCE: [Item; 5] = [
    Item::Defender,
    Item::Users,
    Item::Tasks,
    Item::Services,
    Item::Wmi,
];

pub(crate) enum Message {
    Started {
        process: ProcessKey,
        image: Option<String>,
        command_line: Option<String>,
    },
    Ended {
        process: ProcessKey,
        at: Timestamp,
    },
    Changed {
        item: Item,
        files: Files,
        at: Option<Timestamp>,
    },
    /// A record of a script block.
    Script(LogRecord),
}

/// What the monitor shares with the collector.
#[derive(Default)]
pub(crate) struct Shared {
    pub(crate) stop: AtomicBool,
    /// Every source has been read once and what it listed has been sent.
    listed: AtomicBool,
    /// A change could not be queued: everything has to be read again.
    overflow: AtomicBool,
    /// Process events that did not fit, so that suspects may be missing.
    pub(crate) missed: AtomicU64,
    status: Mutex<Vec<SourceStatus>>,
    /// A check just asked for.
    check: Mutex<Option<Arc<CheckRun>>>,
}

pub(crate) struct Setup {
    pub outbox: Arc<Outbox>,
    pub facts: FactsQueue,
    pub table: Arc<Mutex<ProcessTable>>,
    pub previous: Option<Baseline>,
    pub shared: Arc<Shared>,
}

/// The running monitor; dropping it stops it.
pub(crate) struct Monitor {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl Monitor {
    /// Returns once changes are being watched; what exists is read afterwards.
    pub(crate) fn start(
        setup: Setup,
        sender: SyncSender<Message>,
        inbox: Receiver<Message>,
    ) -> Result<Self, String> {
        let shared = Arc::clone(&setup.shared);
        let (ready, armed) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("tripwarden-monitor".to_owned())
            .spawn(move || {
                let mut state = State::new(setup, sender);
                let _ = ready.send(());
                state.run(&inbox);
                // Whoever waits to hand something over is released before being joined.
                drop(inbox);
                drop(state);
            })
            .map_err(|err| format!("failed to spawn the monitor thread: {err}"))?;
        armed
            .recv()
            .map_err(|_| "the monitor thread stopped".to_owned())?;
        Ok(Self {
            shared,
            thread: Some(thread),
        })
    }

    pub(crate) fn status(&self) -> Vec<SourceStatus> {
        let mut status = self
            .shared
            .status
            .lock()
            .map(|status| status.clone())
            .unwrap_or_default();
        if self.thread.as_ref().is_none_or(JoinHandle::is_finished) {
            status.push(SourceStatus {
                name: "monitor",
                error: Some("the monitor thread stopped".to_owned()),
            });
        }
        status
    }

    /// Asks for a full check, followed through `run`.
    pub(crate) fn check(&self, run: Arc<CheckRun>) {
        if let Ok(mut asked) = self.shared.check.lock() {
            *asked = Some(run);
        }
    }

    pub(crate) fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }

    pub(crate) fn listed(&self) -> bool {
        self.shared.listed.load(Ordering::Acquire)
    }

    pub(crate) fn join(mut self) {
        self.stop();
    }

    fn stop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A change waiting for the process events that may explain it.
struct Held {
    ready: Instant,
    /// When the change was noticed; `None` when it happened at an unknown time.
    at: Option<Timestamp>,
    kind: EventKind,
}

struct State {
    outbox: Arc<Outbox>,
    facts: FactsQueue,
    table: Arc<Mutex<ProcessTable>>,
    shared: Arc<Shared>,
    sender: SyncSender<Message>,
    env: Variables,
    started: Instant,
    recent: RecentProcesses,

    registry: Known,
    folders: Known,
    tasks: Known,
    services: Known,
    wmi: Known,
    exclusions: KnownExclusions,
    defender: Option<(bool, Option<bool>)>,
    baseline: bool,

    /// Failed places of each source, with why.
    errors: BTreeMap<&'static str, BTreeMap<String, String>>,

    loaded: HashSet<String>,
    ever_loaded: HashSet<String>,
    /// The startup folder of each user while their hive was loaded.
    startup: BTreeMap<String, String>,
    user_targets: Vec<(Item, Target)>,
    user_watcher: Option<Watcher>,
    machine_watcher: Option<Watcher>,
    logs: Vec<(&'static str, Result<LogSubscription, Option<String>>)>,

    debounce: Debounce<Item>,
    held: VecDeque<Held>,
    scripts: ScriptAssembler,
    blocks: VecDeque<(Instant, ScriptBlock)>,

    status_at: Instant,
    users_at: Instant,
    check_at: Instant,
    /// Set while a file of a startup folder was in use, with the time of the change.
    busy: Option<(Instant, Option<Timestamp>)>,

    checking: Option<checking::Checking>,
    /// Filled by the readings made for a check.
    seen: Option<checking::Seen>,
}

impl State {
    /// Subscribes and watches, so that nothing changing from now on is missed.
    fn new(setup: Setup, sender: SyncSender<Message>) -> Self {
        let env = autostart::variables();
        let windows = env.get("SystemRoot").unwrap_or_default();
        let baseline = setup.previous.is_some();
        let earlier = |kinds: &[AutostartKind]| -> Option<Vec<AutostartEntry>> {
            setup.previous.as_ref().map(|previous| {
                previous
                    .entries
                    .iter()
                    .filter(|e| kinds.contains(&e.kind))
                    .cloned()
                    .collect()
            })
        };
        let now = Instant::now();
        let mut state = Self {
            registry: Known::new(earlier(&[AutostartKind::RunKey, AutostartKind::Winlogon])),
            folders: Known::new(earlier(&[AutostartKind::StartupFolder])),
            tasks: Known::new(earlier(&[AutostartKind::ScheduledTask])),
            services: Known::new(earlier(&[AutostartKind::Service])),
            wmi: Known::new(earlier(&[AutostartKind::WmiSubscription])),
            exclusions: KnownExclusions::new(setup.previous.as_ref().map(|p| p.exclusions.clone())),
            defender: None,
            baseline,
            errors: BTreeMap::new(),
            loaded: HashSet::new(),
            ever_loaded: HashSet::new(),
            startup: BTreeMap::new(),
            user_targets: Vec::new(),
            user_watcher: None,
            machine_watcher: None,
            logs: Vec::new(),
            debounce: Debounce::default(),
            held: VecDeque::new(),
            scripts: ScriptAssembler::default(),
            blocks: VecDeque::new(),
            status_at: now,
            users_at: now + USERS_EVERY,
            check_at: now + CHECK_EVERY,
            busy: None,
            checking: None,
            seen: None,
            recent: RecentProcesses::new(&windows, std::process::id()),
            started: now,
            env,
            outbox: setup.outbox,
            facts: setup.facts,
            table: setup.table,
            shared: setup.shared,
            sender,
        };
        state.subscribe();
        let targets = state.machine_targets();
        state.machine_watcher = state.watch(targets);
        let mut found = Inventory::default();
        let users = state.users(&mut found);
        state.watch_users(&users);
        state.publish();
        state
    }

    fn subscribe(&mut self) {
        let since = now_timestamp();
        let history = Timestamp(since.0.saturating_sub(DETECTION_HISTORY_MS));

        let outbox = Arc::clone(&self.outbox);
        let shared = Arc::clone(&self.shared);
        let sender = self.sender.clone();
        let mut seen = SeenDetections::default();
        let ids: Vec<u32> = defender::DETECTION_IDS
            .into_iter()
            .chain(defender::CHANGE_IDS)
            .collect();
        let detections = LogSubscription::start(defender::CHANNEL, &ids, Some(history), move |r| {
            if let Some((id, kind)) = defender::detection(&r) {
                // Not seen until it is accepted: its other record can still report it.
                seen.once(&id, || {
                    outbox.send_waiting(Event { at: r.at, kind }, &shared.stop)
                });
            } else if defender::CHANGE_IDS.contains(&r.id) && r.at >= since {
                let _ = sender.send(changed(Item::Defender, r.at));
            }
        });
        self.log("defender_log", detections);

        for (name, channel, id, item) in [
            (
                "system_log",
                SYSTEM_CHANNEL,
                SERVICE_INSTALLED_ID,
                Item::Services,
            ),
            ("wmi_log", WMI_CHANNEL, WMI_SUBSCRIPTION_ID, Item::Wmi),
        ] {
            let sender = self.sender.clone();
            let subscription = LogSubscription::start(channel, &[id], None, move |r| {
                let _ = sender.send(changed(item, r.at));
            });
            self.log(name, subscription);
        }

        for (name, channel) in ["powershell_log", "powershell_core_log"]
            .into_iter()
            .zip(powershell::CHANNELS)
        {
            let sender = self.sender.clone();
            let ids = [powershell::SCRIPT_BLOCK_ID];
            let subscription = LogSubscription::start(channel, &ids, None, move |r| {
                let _ = sender.send(Message::Script(r));
            });
            self.log(name, subscription);
        }
    }

    fn log(
        &mut self,
        name: &'static str,
        subscription: Result<LogSubscription, crate::event_log::LogReadError>,
    ) {
        use crate::event_log::LogReadError;
        let subscription = subscription.map_err(|err| {
            // PowerShell 7 is often not installed.
            let expected = name == "powershell_core_log" && err == LogReadError::MissingChannel;
            (!expected).then(|| err.to_string())
        });
        self.logs.push((name, subscription));
    }

    fn watch(&mut self, targets: Vec<(Item, Target)>) -> Option<Watcher> {
        let sender = self.sender.clone();
        let shared = Arc::clone(&self.shared);
        let watcher = Watcher::start(targets, move |item, files| {
            let message = Message::Changed {
                item,
                files,
                at: Some(now_timestamp()),
            };
            // A watching thread is never held: the monitor may be waiting for it to end.
            if let Err(TrySendError::Full(_)) = sender.try_send(message) {
                shared.overflow.store(true, Ordering::Release);
            }
        });
        match watcher {
            Ok(watcher) => Some(watcher),
            Err(error) => {
                self.errors
                    .entry("watch")
                    .or_default()
                    .insert(String::new(), error);
                None
            }
        }
    }

    fn machine_targets(&self) -> Vec<(Item, Target)> {
        let key = |root, path: &str, subtree| Target::Key {
            root,
            path: path.to_owned(),
            subtree,
        };
        let mut targets: Vec<(Item, Target)> = registry::RUN_KEYS
            .into_iter()
            .chain([registry::WINLOGON])
            .map(|path| (Item::Registry, key(Root::Machine, path, false)))
            .collect();
        targets.push((Item::Users, key(Root::Machine, SHELL_FOLDERS, false)));
        targets.push((Item::Users, key(Root::Users, "", false)));
        // The exclusions, and the policy that can make the local ones count for nothing.
        let exclusions = format!(r"{}\Exclusions", defender::DEFENDER_KEY);
        targets.push((Item::Defender, key(Root::Machine, &exclusions, true)));
        targets.push((
            Item::Defender,
            key(Root::Machine, defender::POLICY_KEY, true),
        ));
        targets.push((Item::Services, key(Root::Machine, registry::SERVICES, true)));
        if let Some(path) = common_startup(&self.env, &mut Inventory::default()) {
            targets.push((
                Item::Folders,
                Target::Folder {
                    path,
                    subtree: false,
                },
            ));
        }
        if let Some(path) = autostart::task_folder(&self.env) {
            targets.push((
                Item::Tasks,
                Target::Folder {
                    path,
                    subtree: true,
                },
            ));
        }
        targets
    }

    /// The users, with the startup folder that was last seen for those not logged on.
    fn users(&mut self, found: &mut Inventory) -> Vec<User> {
        let mut users = autostart::users(&self.env, found);
        for user in &mut users {
            if user.loaded {
                if let Some(folder) = &user.startup {
                    self.startup.insert(user.sid.clone(), folder.clone());
                }
            } else if let Some(folder) = self.startup.get(&user.sid) {
                user.startup = Some(folder.clone());
            }
        }
        self.loaded = users
            .iter()
            .filter(|u| u.loaded)
            .map(|u| u.sid.clone())
            .collect();
        users
    }

    /// Watches the keys and folders of `users`, when they are not those already watched.
    fn watch_users(&mut self, users: &[User]) {
        let mut targets = Vec::new();
        for user in users {
            if user.loaded {
                let key = |path: &str| Target::Key {
                    root: Root::Users,
                    path: format!(r"{}\{path}", user.sid),
                    subtree: false,
                };
                targets.extend(
                    registry::RUN_KEYS
                        .into_iter()
                        .chain([registry::WINLOGON])
                        .map(|path| (Item::Registry, key(path))),
                );
                targets.push((Item::Users, key(USER_SHELL_FOLDERS)));
            }
            if let Some(path) = &user.startup {
                let path = path.clone();
                targets.push((
                    Item::Folders,
                    Target::Folder {
                        path,
                        subtree: false,
                    },
                ));
            }
        }
        if targets != self.user_targets {
            // The new watcher starts before the old one stops: nothing falls in between.
            self.user_watcher = self.watch(targets.clone());
            self.user_targets = targets;
        }
    }

    fn run(&mut self, inbox: &Receiver<Message>) {
        // Services write their own keys all the time: hundreds of bursts in 10 minutes.
        self.debounce.seldom(Item::Services);
        let mut initial = VecDeque::from(EVERY_SOURCE);
        while !self.shared.stop.load(Ordering::Acquire) {
            let now = Instant::now();
            let next = [
                self.debounce.next_due(),
                self.held.front().map(|held| held.ready),
            ]
            .into_iter()
            .flatten()
            .min()
            .map_or(TICK, |at| at.saturating_duration_since(now).min(TICK));
            let wait = if initial.is_empty() && !self.check_is_reading() {
                next
            } else {
                Duration::ZERO
            };
            match inbox.recv_timeout(wait) {
                Ok(message) => self.take(message),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            for message in inbox.try_iter().take(INBOX_CAPACITY) {
                self.take(message);
            }
            if self.shared.overflow.swap(false, Ordering::AcqRel) {
                for item in EVERY_SOURCE {
                    self.debounce.push(item, None, None, Instant::now());
                }
            }
            if let Some(item) = initial.pop_front() {
                self.read(item, None, None);
            }
            for (item, files, at) in self.debounce.due(Instant::now()) {
                if self.shared.stop.load(Ordering::Acquire) {
                    break;
                }
                self.read(item, files, at);
            }
            self.check_step(initial.is_empty());
            self.release(Instant::now(), false);
            if initial.is_empty() && self.has_listed() {
                self.shared.listed.store(true, Ordering::Release);
            }
            self.periodic(Instant::now());
        }
        // What was already seen is delivered; a later run finds the rest.
        for message in inbox.try_iter().take(INBOX_CAPACITY) {
            self.take(message);
        }
        self.release(Instant::now(), true);
        self.publish();
    }

    /// Whether all that existed at the start has been sent. Without an earlier inventory, not
    /// before every source has answered: the inventory made now would otherwise lack one, and
    /// what it has would look added later.
    fn has_listed(&self) -> bool {
        let sources = [
            &self.registry,
            &self.folders,
            &self.tasks,
            &self.services,
            &self.wmi,
        ];
        let all = sources.iter().all(|known| known.read()) && self.exclusions.read();
        // What was listed waits behind a change only until that one is sent.
        (self.baseline || all)
            && !self
                .held
                .iter()
                .any(|held| held.at.is_none() || is_present(&held.kind))
    }

    fn take(&mut self, message: Message) {
        match message {
            Message::Started {
                process,
                image,
                command_line,
            } => self
                .recent
                .started(process, image.as_deref(), command_line.as_deref()),
            Message::Ended { process, at } => self.recent.ended(process, at),
            Message::Changed { item, files, at } => {
                self.debounce.push(item, files, at, Instant::now());
            }
            Message::Script(record) => {
                let mut blocks = Vec::new();
                self.scripts
                    .push(&record, self.started.elapsed(), &mut blocks);
                self.hold_blocks(blocks);
            }
        }
    }

    fn hold_blocks(&mut self, blocks: Vec<ScriptBlock>) {
        let ready = Instant::now() + HOLD;
        self.blocks
            .extend(blocks.into_iter().map(|block| (ready, block)));
    }

    fn periodic(&mut self, now: Instant) {
        let mut blocks = Vec::new();
        self.scripts.expire(self.started.elapsed(), &mut blocks);
        self.hold_blocks(blocks);
        if now >= self.users_at {
            self.users_at = now + USERS_EVERY;
            let before = self.loaded.clone();
            self.users(&mut Inventory::default());
            if self.loaded != before {
                self.debounce.push(Item::Users, None, None, now);
            }
        }
        if now >= self.check_at {
            self.check_at = now + CHECK_EVERY;
            self.rearm();
            for item in EVERY_SOURCE {
                self.debounce.push(item, None, None, now);
            }
        }
        if let Some((_, at)) = self.busy.filter(|&(due, _)| now >= due) {
            self.busy = None;
            self.debounce.push(Item::Folders, None, at, now);
        }
        if now >= self.status_at {
            self.status_at = now + STATUS_EVERY;
            self.publish();
        }
    }

    /// Watches every place again: one that moved, or was renamed or replaced, is followed to
    /// its old name. The new watchers start before the old ones stop.
    fn rearm(&mut self) {
        self.errors.remove("watch");
        let targets = self.machine_targets();
        if let Some(watcher) = self.watch(targets) {
            self.machine_watcher = Some(watcher);
        }
        if let Some(watcher) = self.watch(self.user_targets.clone()) {
            self.user_watcher = Some(watcher);
        }
    }

    fn read(&mut self, item: Item, files: Files, at: Option<Timestamp>) {
        match item {
            Item::Defender => self.read_defender(at),
            Item::Users => self.read_users(true, true, at),
            Item::Registry => self.read_users(true, false, at),
            Item::Folders => self.read_users(false, true, at),
            Item::Tasks => self.read_tasks(files, at),
            Item::Services => {
                let mut found = Inventory::default();
                autostart::read_services(&self.env, &mut found);
                self.saw(&found);
                self.note("services", &found.failed, |_| true);
                let changes =
                    self.services
                        .update(found.entries, &found.failed, |_| true, |_| false);
                self.hold(changes, at);
            }
            Item::Wmi => {
                let mut found = Inventory::default();
                autostart::read_wmi(&self.env, &mut found);
                self.saw(&found);
                self.note("wmi", &found.failed, |_| true);
                let changes = self
                    .wmi
                    .update(found.entries, &found.failed, |_| true, |_| false);
                self.hold(changes, at);
            }
        }
    }

    /// Reads the run keys, the startup folders, or both: they depend on who is logged on.
    fn read_users(&mut self, keys: bool, folders: bool, at: Option<Timestamp>) {
        let mut listed = Inventory::default();
        let users = self.users(&mut listed);
        let first = !self.registry.read();
        let new: Vec<String> = self.loaded.difference(&self.ever_loaded).cloned().collect();
        self.ever_loaded.extend(new.iter().cloned());
        self.watch_users(&users);
        // What a user who has just logged on has was there before: it is not a change.
        let joined = !first && !new.is_empty();
        let at = if joined { None } else { at };
        let new_folders: Vec<&String> = users
            .iter()
            .filter(|u| new.contains(&u.sid))
            .filter_map(|u| u.startup.as_ref())
            .collect();
        let belongs_to_new = |entry: &AutostartEntry| {
            new.iter()
                .any(|sid| under(&entry.location, &format!(r"HKU\{sid}")))
                || new_folders.iter().any(|f| under(&entry.location, f))
        };
        let baseline = self.baseline;
        let as_present = |changes: Vec<(Change, AutostartEntry)>| {
            let convert = joined && !baseline;
            changes
                .into_iter()
                .map(|(change, entry)| {
                    let present = convert && change == Change::Added && belongs_to_new(&entry);
                    (if present { Change::Present } else { change }, entry)
                })
                .collect::<Vec<_>>()
        };

        let mut changes = Vec::new();
        if keys || joined {
            let mut found = Inventory::default();
            found.failed.clone_from(&listed.failed);
            autostart::read_registry(&self.env, &users, &mut found);
            self.saw(&found);
            let loaded = &self.loaded;
            // The keys of a hive that is not loaded are not read: they stay as they were.
            let unloaded = |entry: &AutostartEntry| {
                entry
                    .location
                    .strip_prefix(r"HKU\")
                    .and_then(|rest| rest.split('\\').next())
                    .is_some_and(|sid| !loaded.contains(sid))
            };
            let told = self
                .registry
                .update(found.entries, &found.failed, |_| true, unloaded);
            changes.extend(as_present(told));
            self.errors.insert("registry", places(&found.failed));
        }
        if folders || joined {
            let mut found = Inventory::default();
            autostart::read_folders(&self.env, &users, &mut found);
            self.saw(&found);
            self.folders.hold_busy(&mut found.entries, &found.busy);
            self.busy = (!found.busy.is_empty()).then(|| (Instant::now() + BUSY_AGAIN, at));
            let users_failed = !listed.failed.is_empty();
            let common = common_startup(&self.env, &mut Inventory::default());
            let was_read = |location: &str| {
                users
                    .iter()
                    .filter_map(|u| u.startup.as_ref())
                    .chain(common.as_ref())
                    .any(|folder| location.eq_ignore_ascii_case(folder))
            };
            // The folder of a user who is not logged on may have been moved where it cannot
            // be known.
            let elsewhere = |entry: &AutostartEntry| {
                (users_failed && !was_read(&entry.location))
                    || users.iter().filter(|u| !u.loaded).any(|u| {
                        u.env
                            .get("USERPROFILE")
                            .is_some_and(|profile| under(&entry.location, &profile))
                            && u.startup
                                .as_ref()
                                .is_some_and(|f| !entry.location.eq_ignore_ascii_case(f))
                    })
            };
            let told = self
                .folders
                .update(found.entries, &found.failed, |_| true, elsewhere);
            changes.extend(as_present(told));
            let mut errors = places(&found.failed);
            errors.extend(found.busy.iter().map(|(location, name)| {
                (format!(r"{location}\{name}"), "shortcut in use".to_owned())
            }));
            self.errors.insert("startup_folders", errors);
        }
        self.hold(changes, at);
    }

    fn read_tasks(&mut self, files: Files, at: Option<Timestamp>) {
        let mut found = Inventory::default();
        let changes = match files {
            Some(files) if self.tasks.read() => {
                let read = autostart::read_changed_tasks(&self.env, &files, &mut found);
                let in_scope = |location: &str| read.iter().any(|name| under(location, name));
                self.note("scheduled_tasks", &found.failed, in_scope);
                self.tasks.update(
                    found.entries,
                    &found.failed,
                    |entry| in_scope(&entry.location),
                    |_| false,
                )
            }
            _ => {
                autostart::read_tasks(&self.env, &mut found);
                self.saw(&found);
                self.note("scheduled_tasks", &found.failed, |_| true);
                self.tasks
                    .update(found.entries, &found.failed, |_| true, |_| false)
            }
        };
        self.hold(changes, at);
    }

    /// Replaces the failures of the places of `name` that were read.
    fn note(&mut self, name: &'static str, failed: &[SourceError], read: impl Fn(&str) -> bool) {
        let errors = self.errors.entry(name).or_default();
        errors.retain(|place, _| !read(place));
        errors.extend(places(failed));
    }

    fn read_defender(&mut self, at: Option<Timestamp>) {
        let mut errors = BTreeMap::new();
        let state = defender_state();
        if let Some(seen) = &mut self.seen {
            seen.defender = state;
            if state.is_none() {
                seen.failed.push("Defender state".to_owned());
            }
        }
        match state {
            Some(state) if self.defender != Some(state) => {
                self.defender = Some(state);
                let (enabled, replaced_by_other) = state;
                self.queue(
                    EventKind::DefenderState {
                        enabled,
                        replaced_by_other,
                        suspects: Vec::new(),
                    },
                    at,
                );
            }
            Some(_) => {}
            None => {
                errors.insert("state".to_owned(), "state unknown".to_owned());
            }
        }
        match read_exclusions() {
            Ok(found) => {
                if let Some(seen) = &mut self.seen {
                    seen.exclusions.clone_from(&found.entries);
                }
                for (change, kind, value) in self.exclusions.update(found.entries) {
                    self.queue(
                        EventKind::DefenderExclusion {
                            change,
                            kind,
                            value,
                            suspects: Vec::new(),
                        },
                        at,
                    );
                }
            }
            Err(err) => {
                if let Some(seen) = &mut self.seen {
                    seen.failed.push("Defender exclusions".to_owned());
                }
                errors.insert("exclusions".to_owned(), format!("exclusions: {err}"));
            }
        }
        self.errors.insert("defender", errors);
    }

    fn hold(&mut self, changes: Vec<(Change, AutostartEntry)>, at: Option<Timestamp>) {
        for (change, entry) in changes {
            self.queue(
                EventKind::Autostart {
                    change,
                    entry,
                    suspects: Vec::new(),
                },
                at,
            );
        }
    }

    fn queue(&mut self, kind: EventKind, at: Option<Timestamp>) {
        let now = Instant::now();
        let ready = if at.is_some() { now + HOLD } else { now };
        self.held.push_back(Held { ready, at, kind });
    }

    /// Sends what has waited long enough, or everything.
    fn release(&mut self, now: Instant, all: bool) {
        while self.held.front().is_some_and(|h| all || h.ready <= now) {
            let Some(Held { at, mut kind, .. }) = self.held.pop_front() else {
                break;
            };
            self.send(at, &mut kind);
        }
        while self.blocks.front().is_some_and(|b| all || b.0 <= now) {
            let Some((_, block)) = self.blocks.pop_front() else {
                break;
            };
            let process = self
                .table
                .lock()
                .ok()
                .and_then(|table| table.lookup(block.pid, block.at))
                .or_else(|| self.recent.lookup(block.pid, block.at));
            self.outbox.send(Event {
                at: block.at,
                kind: EventKind::ScriptBlock {
                    process,
                    text: block.text,
                    truncated: block.truncated,
                },
            });
        }
    }

    fn send(&mut self, at: Option<Timestamp>, kind: &mut EventKind) {
        let candidates = match at {
            Some(at) if !is_present(kind) => suspects(kind, &self.recent, at),
            _ => Vec::new(),
        };
        let mut target = None;
        match kind {
            EventKind::Autostart {
                change,
                entry,
                suspects,
            } => {
                *suspects = candidates;
                if *change != Change::Removed {
                    target = entry.target.clone().filter(|path| !path.lossy);
                }
            }
            EventKind::DefenderExclusion { suspects, .. }
            | EventKind::DefenderState { suspects, .. } => *suspects = candidates,
            _ => {}
        }
        let event = Event {
            at: at.unwrap_or_else(now_timestamp),
            kind: kind.clone(),
        };
        // What was already there is not urgent: it can wait for room.
        if at.is_some() {
            self.outbox.send(event);
        } else {
            self.outbox.send_waiting(event, &self.shared.stop);
        }
        if let Some(path) = target
            && let Ok(queue) = self.facts.lock()
            && let Some(queue) = queue.as_ref()
            && queue.try_send(FactsJob::Background(path.text)).is_err()
        {
            self.outbox.lose();
        }
    }

    fn publish(&mut self) {
        let mut status = Vec::new();
        for name in [
            "registry",
            "startup_folders",
            "scheduled_tasks",
            "services",
            "wmi",
            "defender",
        ] {
            let error = self.errors.get(name).and_then(summary);
            status.push(SourceStatus { name, error });
        }
        let mut gaps = Vec::new();
        for (name, subscription) in &self.logs {
            let error = match subscription {
                Ok(subscription) => {
                    let log = subscription.status();
                    gaps.extend(log_gaps(&log).map(|gap| format!("{name}: {gap}")));
                    log.error.map(|error| error.to_string())
                }
                Err(error) => error.clone(),
            };
            status.push(SourceStatus { name, error });
        }
        status.push(SourceStatus {
            name: "log_records",
            error: (!gaps.is_empty()).then(|| gaps.join("; ")),
        });
        let unwatched: usize = [&self.machine_watcher, &self.user_watcher]
            .into_iter()
            .flatten()
            .map(Watcher::unwatched)
            .sum();
        let error = self
            .errors
            .get("watch")
            .and_then(summary)
            .or_else(|| (unwatched > 0).then(|| format!("{unwatched} places not watched")));
        status.push(SourceStatus {
            name: "watch",
            error,
        });
        let missed = self.shared.missed.load(Ordering::Acquire);
        status.push(SourceStatus {
            name: "suspects",
            error: (missed > 0).then(|| format!("{missed} process events missed")),
        });
        if let Ok(mut shared) = self.shared.status.lock() {
            *shared = status;
        }
    }
}

fn changed(item: Item, at: Timestamp) -> Message {
    Message::Changed {
        item,
        files: None,
        at: Some(at),
    }
}

fn is_present(kind: &EventKind) -> bool {
    matches!(
        kind,
        EventKind::Autostart {
            change: Change::Present,
            ..
        } | EventKind::DefenderExclusion {
            change: Change::Present,
            ..
        }
    )
}

fn places(failed: &[SourceError]) -> BTreeMap<String, String> {
    failed
        .iter()
        .map(|f| (f.source.clone(), f.error.clone()))
        .collect()
}

/// How many places failed and why the first did; their names can be personal.
fn summary(errors: &BTreeMap<String, String>) -> Option<String> {
    let first = errors.values().next()?;
    Some(format!("{} not read: {first}", errors.len()))
}

/// What a log that is being read did not give. It is past: the reading went on after it.
fn log_gaps(status: &LogStatus) -> Option<String> {
    let LogStatus {
        cleared,
        rotated,
        unreadable,
        ..
    } = status;
    (cleared + rotated + unreadable > 0).then(|| {
        format!("records missed: cleared {cleared}, overwritten {rotated}, unreadable {unreadable}")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_records_that_were_missed_are_a_gap() {
        assert_eq!(log_gaps(&LogStatus::default()), None);
        let status = LogStatus {
            cleared: 1,
            unreadable: 2,
            ..LogStatus::default()
        };
        assert_eq!(
            log_gaps(&status).as_deref(),
            Some("records missed: cleared 1, overwritten 0, unreadable 2")
        );
    }

    fn state(previous: Option<Baseline>) -> State {
        let (events, _received) = mpsc::sync_channel(8);
        let (sender, _inbox) = mpsc::sync_channel(INBOX_CAPACITY);
        let setup = Setup {
            outbox: Arc::new(Outbox::new(events)),
            facts: Arc::default(),
            table: Arc::new(Mutex::new(ProcessTable::default())),
            previous,
            shared: Arc::default(),
        };
        State::new(setup, sender)
    }

    /// Only reads the system.
    #[test]
    fn without_an_earlier_inventory_nothing_is_listed_until_every_source_answers() {
        let answer = |known: &mut Known| {
            known.update(Vec::new(), &[], |_| true, |_| false);
        };
        let mut new = state(None);
        for known in [
            &mut new.registry,
            &mut new.folders,
            &mut new.tasks,
            &mut new.services,
        ] {
            answer(known);
        }
        new.exclusions.update(Vec::new());
        assert!(!new.has_listed(), "WMI has not answered");
        answer(&mut new.wmi);
        assert!(new.has_listed());

        // With an earlier inventory there is nothing to wait for.
        assert!(state(Some(Baseline::default())).has_listed());
    }

    /// Only reads the system.
    #[test]
    fn every_source_is_read_again_from_time_to_time() {
        let (events, _received) = mpsc::sync_channel(8);
        let (sender, _inbox) = mpsc::sync_channel(INBOX_CAPACITY);
        let setup = Setup {
            outbox: Arc::new(Outbox::new(events)),
            facts: Arc::default(),
            table: Arc::new(Mutex::new(ProcessTable::default())),
            previous: None,
            shared: Arc::default(),
        };
        let mut state = State::new(setup, sender);
        let now = Instant::now() + CHECK_EVERY;
        state.periodic(now);
        let due: Vec<Item> = state
            .debounce
            .due(now + Duration::from_secs(5))
            .into_iter()
            .map(|(item, ..)| item)
            .collect();
        assert_eq!(due, EVERY_SOURCE);
    }
}
