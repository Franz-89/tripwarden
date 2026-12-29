//! The thread that follows everything but the processes: it is told what changed, reads that
//! source again and sends the differences with their suspects. The system is only read.

mod checking;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tripwarden_core::{
    AutostartEntry, AutostartKind, Change, Event, EventKind, ProcessKey, Timestamp, Unexamined,
    UserScope, WinPath,
};

use crate::autostart::folders::{self, NOT_ALL_READ, Part};
use crate::autostart::{self, Inventory, SourceError, User, Variables, common_startup, registry};
use crate::changes::{Baseline, Known, KnownExclusions, under};
use crate::check::CheckRun;
use crate::collector::{FactsQueue, Outbox, SourceStatus, now_timestamp};
use crate::defender::{self, SeenDetections, defender_state, read_exclusions};
use crate::digest::digest;
use crate::event_log::{LogRecord, LogStatus, LogSubscription};
use crate::facts_worker::FactsJob;
use crate::places::{
    Answer, Applied, GIVE_UP, MAX_USERS, Place, Places, Reading, Request, SLOW_READINGS, Worker,
    awake, read, thread_cpu, user_scope,
};
use crate::powershell::{self, ScriptAssembler, ScriptBlock};
use crate::process_table::ProcessTable;
use crate::suspects::{RecentProcesses, suspects};
use crate::watch::{Debounce, Files, Root, Target, Watcher};
use crate::winpath::is_local;

/// Room for what the sources say while a slow one is being read.
pub(crate) const INBOX_CAPACITY: usize = 8192;
/// How long after a change its suspects are chosen: process events arrive with some delay.
const HOLD: Duration = Duration::from_millis(2500);
const TICK: Duration = Duration::from_millis(250);
/// How often a folder of shortcuts that takes more than one reading is read on: with the
/// rest after a reading, at most 100 times what it cost and 60 seconds.
const TURN_EVERY: Duration = Duration::from_secs(30);
/// Most changed files of a folder of shortcuts that are read by name.
///
/// A round of the turns of a startup folder always ends. A turn passes 1,000 free files, or
/// about 40 held ones, and comes TURN_EVERY after the one before, its three lists taking up
/// to 10 s each. A new entry not told by its name is told by the end of the round after the
/// one under way: with 100,000 free files, 200 turns, a little over two hours; with 5,000
/// of them held, about 440 turns of at most a minute, some seven and a half hours. This
/// holds while no more than 1,000 files a turn are added before where the round is.
const MAX_CHANGED: usize = 1000;
/// Most entries remembered of one startup folder: past it old ones are forgotten.
const MAX_KNOWN_IN_FOLDER: usize = 10_000;
/// Most entries forgotten, and most learnt after the first inventory, told apart by digest.
const MAX_DIGESTS: usize = 100_000;
/// The startup folders are read all together.
const FOLDERS: (Place, UserScope) = (Place::Shortcuts, UserScope::Machine);
/// How long their reading is waited for. Each folder and file has its own limit: this is for
/// a request that cannot be cancelled.
const FOLDERS_GIVE_UP: Duration = Duration::from_secs(20 * 60);
/// Most events sent before what else waits for the monitor is looked at: a place can have
/// thousands, and they are not all given to the channel at once.
const RELEASED_AT_ONCE: usize = 1024;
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
    Place(Place, Who),
}

/// Whose settings of a place are to be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Who {
    /// The machine and every user.
    All,
    Machine,
    /// One user, by their number among those seen.
    User(u16),
}

const EVERY_PLACE: [Place; 4] = [
    Place::Extensions,
    Place::Proxy,
    Place::Hosts,
    Place::Shortcuts,
];

/// The changes of one place and scope noticed and not yet read.
struct Owed {
    /// When they were first noticed.
    at: Timestamp,
    /// The files named.
    names: Vec<String>,
    /// How many times more were named than are kept, and how many of these a reading of
    /// every folder from its start has made up for.
    overflows: u64,
    covered: u64,
}

/// What the thread of the startup folders is asked, with what is needed to tell what it finds.
struct FolderRequest {
    env: Variables,
    users: Vec<User>,
    /// The users who have just logged on.
    new: Vec<String>,
    joined: bool,
    at: Option<Timestamp>,
    /// The list of the users was not whole.
    users_failed: bool,
    checking: bool,
    /// Where each folder with turns left goes on.
    turns: folders::Turns,
    /// The files notified as changed, read whatever the turns.
    named: Vec<String>,
    /// The files in use at an earlier reading.
    busy: Vec<String>,
}

/// What a notice said of the startup folders.
struct FolderNotice {
    new: Vec<String>,
    joined: bool,
    at: Option<Timestamp>,
}

pub(crate) struct FoldersRead {
    request: FolderRequest,
    found: Inventory,
    taken: folders::Taken,
    cost: Duration,
}

/// Reading these reads every source: `Users` includes the run keys and the startup folders.
const EVERY_SOURCE: [Item; 9] = [
    Item::Defender,
    Item::Users,
    Item::Tasks,
    Item::Services,
    Item::Wmi,
    Item::Place(Place::Extensions, Who::All),
    Item::Place(Place::Proxy, Who::All),
    Item::Place(Place::Hosts, Who::All),
    Item::Place(Place::Shortcuts, Who::All),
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
    /// The answer of a reading of a place, with the number it was asked under.
    PlaceRead(u64, Box<Reading>),
    FoldersRead(u64, Box<FoldersRead>),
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
    /// The places read whole, for one scope each, whose events have been sent.
    places_listed: Mutex<Vec<(Place, UserScope)>>,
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

    /// The places of which a scope has been read whole since the last call, with all it has
    /// sent as present before this returns.
    pub(crate) fn take_places_listed(&self) -> Vec<(Place, UserScope)> {
        self.shared
            .places_listed
            .lock()
            .map(|mut listed| std::mem::take(&mut *listed))
            .unwrap_or_default()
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
    places: Places,
    /// Reads the places, which their users can hold up.
    reads: Worker<Request>,
    /// The users by the number their items go by.
    sids: Vec<String>,
    /// Every place has been asked about once and has answered, or never will.
    places_first: bool,
    /// Events queued and sent, and the scopes to tell as read whole once as many are sent.
    queued: u64,
    released: u64,
    marks: VecDeque<(u64, Place, UserScope)>,
    /// Those of which an event was lost: they are never told as read whole.
    dropped: HashSet<(Place, UserScope)>,
    /// The last ask of the first listing of the places.
    first_round: Option<u64>,
    /// The suspects last chosen for each place and scope: what one reading changes is looked
    /// for at once.
    place_suspects: HashMap<(Place, UserScope), (Timestamp, Vec<ProcessKey>)>,

    /// Failed places of each source, with why.
    errors: BTreeMap<&'static str, BTreeMap<String, String>>,

    loaded: HashSet<String>,
    ever_loaded: HashSet<String>,
    /// The startup folder of each user while their hive was loaded.
    startup: BTreeMap<String, String>,
    /// Those of each user.
    user_targets: Vec<Vec<(Item, Target)>>,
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
    folder_reads: Worker<FolderRequest>,
    /// What the readings of the startup folders not yet answered were asked, so that one
    /// asked again keeps it.
    folders_open: Option<FolderNotice>,
    /// The last one was given up, never started, or has to be done again.
    folders_again: bool,
    folders_missing: bool,
    /// The folders of the last one asked.
    folder_paths: Vec<String>,
    /// The changes of places not yet read.
    owed: HashMap<(Place, UserScope), Owed>,
    /// Where the startup folders with turns left go on, and when the next turn is due.
    folder_turns: folders::Turns,
    folder_due: Option<Instant>,
    /// The folders still in the first round of their first reading: what they give was
    /// there.
    folders_first: HashSet<String>,
    /// The startup folders told as not read whole, and why.
    folders_unread: BTreeMap<String, (Change, Unexamined)>,
    /// Readings in a row that the time alone left unfinished, and the change to say then.
    folders_slow: BTreeMap<String, (u8, Change)>,
    /// The startup folders read whole at least once in this run.
    folders_whole: HashSet<String>,
    /// Most files that one reading takes of a startup folder.
    folder_most: usize,
    /// The files notified as changed in the startup folders and not yet read.
    folders_named: Vec<String>,
    /// The startup files in use, to be read again.
    folders_busy: Vec<String>,
    /// More were named or in use than are kept: another round is owed once this one ends.
    folders_owed: bool,
    /// Most names kept in each of the two lists, and most entries known of a folder.
    names_kept: usize,
    known_kept: usize,
    /// Digests of the entries learnt after the first inventory, which are forgotten before
    /// those of it, and of the forgotten ones, which are not new when met again.
    folders_later: HashSet<u64>,
    folders_forgotten: HashSet<u64>,
    /// What the reading of the startup folders made for a check could not read.
    folders_seen: Option<checking::Seen>,
    turns_at: Instant,
    /// Set while a file of a startup folder was in use, with what was noticed of it.
    busy: Option<(Instant, FolderNotice)>,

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
        let answers = sender.clone();
        let reads = Worker::new(GIVE_UP, move |number, request| {
            let reading = Box::new(read(request));
            // Nobody listens any more when the monitor has stopped.
            let _ = answers.send(Message::PlaceRead(number, reading));
        });
        let answers = sender.clone();
        let folder_reads = Worker::new(FOLDERS_GIVE_UP, move |number, request: FolderRequest| {
            let used = thread_cpu();
            let mut found = Inventory::default();
            let taken = folders::read_turns(
                &request.env,
                &request.users,
                &request.turns,
                &request.named,
                &request.busy,
                folders::MAX_FOLDER_ENTRIES,
                &mut found,
            );
            let cost = thread_cpu().saturating_sub(used);
            let answer = FoldersRead {
                request,
                found,
                taken,
                cost,
            };
            // Nobody listens any more when the monitor has stopped.
            let _ = answers.send(Message::FoldersRead(number, Box::new(answer)));
        });
        let mut state = Self {
            folder_reads,
            folders_open: None,
            folders_again: false,
            folders_missing: false,
            folder_paths: Vec::new(),
            owed: HashMap::new(),
            folder_turns: folders::Turns::new(),
            folder_due: None,
            folders_first: HashSet::new(),
            folders_unread: BTreeMap::new(),
            folders_slow: BTreeMap::new(),
            folders_whole: HashSet::new(),
            folder_most: folders::MAX_FOLDER_ENTRIES,
            folders_named: Vec::new(),
            folders_busy: Vec::new(),
            folders_owed: false,
            names_kept: MAX_CHANGED,
            known_kept: MAX_KNOWN_IN_FOLDER,
            folders_later: HashSet::new(),
            folders_forgotten: HashSet::new(),
            folders_seen: None,
            turns_at: now + TURN_EVERY,
            registry: Known::new(earlier(&[AutostartKind::RunKey, AutostartKind::Winlogon])),
            folders: Known::new(earlier(&[AutostartKind::StartupFolder])),
            tasks: Known::new(earlier(&[AutostartKind::ScheduledTask])),
            services: Known::new(earlier(&[AutostartKind::Service])),
            wmi: Known::new(earlier(&[AutostartKind::WmiSubscription])),
            exclusions: KnownExclusions::new(setup.previous.as_ref().map(|p| p.exclusions.clone())),
            defender: None,
            baseline,
            places: Places::default(),
            reads,
            sids: Vec::new(),
            places_first: false,
            queued: 0,
            released: 0,
            marks: VecDeque::new(),
            dropped: HashSet::new(),
            first_round: None,
            place_suspects: HashMap::new(),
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
        state.machine_watcher = state.watch(vec![targets]);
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

    fn watch(&mut self, targets: Vec<Vec<(Item, Target)>>) -> Option<Watcher> {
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
        let places = self.places.machine_targets(&self.env);
        targets.extend(
            places
                .into_iter()
                .map(|(place, target)| (Item::Place(place, Who::Machine), target)),
        );
        targets
    }

    /// The number of a user, under which the changes of their places are kept apart.
    fn who(&mut self, sid: &str) -> Who {
        let at = self.sids.iter().position(|known| known == sid);
        let at = at.unwrap_or_else(|| {
            self.sids.push(sid.to_owned());
            self.sids.len() - 1
        });
        let who = u16::try_from(at).map_or(Who::All, Who::User);
        // Read seldom, however often something changes there.
        for place in EVERY_PLACE {
            self.debounce.seldom(Item::Place(place, who));
        }
        who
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
        let mut groups = Vec::new();
        for user in users {
            let mut targets = Vec::new();
            let who = self.who(&user.sid);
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
                // The folders of the shortcuts may move.
                targets.push((Item::Place(Place::Shortcuts, who), key(USER_SHELL_FOLDERS)));
            }
            let places = self.places.user_targets(user, &self.env);
            targets.extend(
                places
                    .into_iter()
                    .map(|(place, target)| (Item::Place(place, who), target)),
            );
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
            groups.push(targets);
        }
        if groups != self.user_targets {
            // A folder is told as changed once it is watched: nothing falls in between.
            self.user_watcher = self.watch(groups.clone());
            self.user_targets = groups;
        }
    }

    fn run(&mut self, inbox: &Receiver<Message>) {
        // Services write their own keys all the time: hundreds of bursts in 10 minutes.
        self.debounce.seldom(Item::Services);
        for place in EVERY_PLACE {
            self.debounce.seldom(Item::Place(place, Who::All));
            self.debounce.seldom(Item::Place(place, Who::Machine));
        }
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
            if initial.is_empty() {
                let round = *self.first_round.get_or_insert(self.reads.asked());
                self.places_first |= !self.reads.pending(None, round);
            }
            if initial.is_empty() && self.has_listed() {
                self.shared.listed.store(true, Ordering::Release);
            }
            self.periodic(Instant::now());
            self.judge(inbox, awake());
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
        // Never without the startup folders, whatever an earlier run saw.
        (self.baseline || all)
            && self.folders.read()
            && self.places_first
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
            Message::PlaceRead(number, reading) => self.take_reading(number, *reading),
            Message::FoldersRead(number, answer) => self.take_folders(number, *answer),
            Message::Script(record) => {
                let mut blocks = Vec::new();
                self.scripts
                    .push(&record, self.started.elapsed(), &mut blocks);
                self.hold_blocks(blocks);
            }
        }
    }

    /// What a reading of a place found, unless it was given up.
    fn take_reading(&mut self, number: u64, reading: Reading) {
        let key = match self.reads.answered(number, awake(), reading.cost) {
            Answer::Current(answered) => answered,
            // Too old to be used: what it was of is read again.
            Answer::Late((place, scope)) => {
                self.places.recovered(place, &scope);
                return self.ask_again(place, &scope);
            }
            Answer::Unknown => return,
        };
        if let Some(owed) = self.owed.get_mut(&key) {
            owed.names.retain(|name| !reading.changed.contains(name));
            owed.covered = owed.covered.max(reading.round);
            if owed.names.is_empty() && owed.covered >= owed.overflows {
                self.owed.remove(&key);
            }
        }
        // What a check finds changed happened before its answer came.
        let at = if reading.checking {
            Some(now_timestamp())
        } else {
            reading.at
        };
        let applied = self.places.apply(reading);
        self.applied(applied, at);
    }

    /// Queues what a reading changed, noticed at `at`.
    fn applied(&mut self, applied: Applied, at: Option<Timestamp>) {
        self.place_suspects
            .remove(&(applied.place, applied.scope.clone()));
        for kind in applied.events {
            // What is found to have been there all along happened at an unknown time.
            let at = if is_present(&kind) { None } else { at };
            self.queue(kind, at);
        }
        if applied.listed {
            self.list(applied.place, applied.scope, |state, kind| {
                state.queue(kind, None);
            });
        }
    }

    /// The only way to tell `place` as read whole for `scope`. Whoever is told then forgets
    /// what it has not been sent since the last time, so all that is known of it goes to `say`
    /// first, except what waits to be sent anyway; the mark follows what is queued by then.
    fn list(&mut self, place: Place, scope: UserScope, mut say: impl FnMut(&mut Self, EventKind)) {
        // A mark that still waits is given up for this one: between the two, the service would
        // take what was said before it for not said.
        self.marks
            .retain(|(_, marked, of)| (*marked, of) != (place, &scope));
        let of = |other: &UserScope| *other == scope;
        for kind in self.unqueued(place, of) {
            say(self, kind);
        }
        self.marks.push_back((self.queued, place, scope));
    }

    /// Takes the answers that have come, then judges the reading still under way.
    fn judge(&mut self, inbox: &Receiver<Message>, now: Duration) {
        for message in inbox.try_iter().take(INBOX_CAPACITY) {
            self.take(message);
        }
        self.read_next(now);
    }

    /// Gives up the reading that takes too long, and asks for the next one.
    fn read_next(&mut self, now: Duration) {
        if let Some((place, scope)) = self.reads.overdue(now) {
            self.places.lost(place, &scope);
        }
        for (place, scope) in self.reads.due_again(now) {
            self.ask_again(place, &scope);
        }
        for (place, scope) in self.reads.dispatch(now) {
            self.places.lost(place, &scope);
        }
        let overdue = self.folder_reads.overdue(now).is_some();
        if !self.folder_reads.due_again(now).is_empty() {
            self.debounce
                .push(Item::Folders, None, None, Instant::now());
        }
        if overdue || !self.folder_reads.dispatch(now).is_empty() {
            (self.folders_again, self.folders_missing) = (true, true);
            let errors = self.errors.entry("startup_folders").or_default();
            errors.insert(String::new(), "not read: held up".to_owned());
        }
    }

    /// Asks for what could not be read before.
    fn ask_again(&mut self, place: Place, scope: &UserScope) {
        let owed = self.owed.get(&(place, scope.clone()));
        let owed = owed.map(|owed| (owed.at, owed.names.clone()));
        let (at, files) = match owed {
            Some((at, names)) => {
                let names = names.into_iter().map(|name| (name, false));
                (Some(at), Some(names.collect::<BTreeMap<_, _>>()))
            }
            None => (None, None),
        };
        // Without a file named, everything is read.
        let files = files.filter(|files| !files.is_empty());
        let who = match scope {
            UserScope::Machine => Who::Machine,
            UserScope::User(_) => {
                let known = self.sids.iter().find(|sid| user_scope(sid) == *scope);
                let Some(sid) = known.cloned() else { return };
                self.who(&sid)
            }
        };
        self.ask_place(place, who, files, at);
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
            let mut listed = Inventory::default();
            let users = self.users(&mut listed);
            // Only a whole list of the users says who is gone.
            if listed.failed.is_empty() && !users.is_empty() {
                for kind in self.places.forget_users(&users) {
                    self.queue(kind, None);
                }
            }
            if self.loaded != before {
                self.debounce.push(Item::Users, None, None, now);
            }
            // A program may have started to listen where a proxy points, and nothing says so
            // when a file is let go of.
            let at = Some(now_timestamp());
            if self.places.has_local_proxy() {
                let item = Item::Place(Place::Proxy, Who::All);
                self.debounce.push(item, None, at, now);
            }
            if self.places.hosts_to_retry() {
                let item = Item::Place(Place::Hosts, Who::All);
                self.debounce.push(item, None, at, now);
            }
        }
        if now >= self.check_at {
            self.check_at = now + CHECK_EVERY;
            self.rearm();
            for item in EVERY_SOURCE {
                self.debounce.push(item, None, None, now);
            }
        }
        if let Some((_, notice)) = self.busy.take_if(|(due, _)| now >= *due) {
            let at = notice.at;
            // Only this reading is given what was noticed before.
            (self.folders_again, self.folders_open) = (true, Some(notice));
            self.read_users(false, true, at);
        }
        if self.folder_due.take_if(|due| now >= *due).is_some() {
            self.debounce.push(Item::Folders, None, None, now);
        }
        if now >= self.turns_at {
            self.turns_at = now + TURN_EVERY;
            // Only while a round is unfinished: the next one waits for a change or a check.
            let mut scopes = self.places.unfinished();
            let owed = self.owed.iter().filter(|((place, _), owed)| {
                *place == Place::Shortcuts
                    && (owed.covered < owed.overflows || !owed.names.is_empty())
            });
            for ((_, scope), _) in owed {
                if !scopes.contains(scope) {
                    scopes.push(scope.clone());
                }
            }
            for scope in scopes {
                self.ask_again(Place::Shortcuts, &scope);
            }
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
        if let Some(watcher) = self.watch(vec![targets]) {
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
            Item::Folders => {
                self.name_in_folders(files.iter().flat_map(BTreeMap::keys).cloned());
                self.read_users(false, true, at);
            }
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
            Item::Place(place, who) => self.ask_place(place, who, files, at),
        }
    }

    /// Asks for `place` to be read for `who`; the answer comes as a message.
    fn ask_place(&mut self, place: Place, who: Who, files: Files, at: Option<Timestamp>) {
        if !concerns(place, files.as_ref()) {
            return;
        }
        let users = autostart::users(&self.env, &mut Inventory::default());
        let machine = matches!(who, Who::All | Who::Machine).then_some(None);
        let one = match who {
            Who::User(number) => self.sids.get(usize::from(number)),
            _ => None,
        };
        // The shortcuts are files, read also of who is logged off.
        let wanted = |user: &&User| {
            place != Place::Hosts
                && (place == Place::Shortcuts || user.loaded)
                && (who == Who::All || one == Some(&user.sid))
        };
        let users = users.iter().filter(wanted).take(MAX_USERS).map(Some);
        for user in machine.into_iter().chain(users) {
            let scope = user.map_or(UserScope::Machine, |user| user_scope(&user.sid));
            let mut request = self.places.request(place, user, &self.env);
            request.at = at;
            if place == Place::Shortcuts {
                request.changed = changed_shortcuts(files.as_ref());
            }
            if let Some(at) = at {
                // One asked again keeps the time of the first notice.
                let owed = self.owed.entry((place, scope.clone()));
                let owed = owed.or_insert_with(|| Owed {
                    at,
                    names: Vec::new(),
                    overflows: 0,
                    covered: 0,
                });
                request.at = Some(owed.at);
                for name in request.changed.drain(..) {
                    if owed.names.contains(&name) {
                        continue;
                    }
                    if owed.names.len() < MAX_CHANGED {
                        owed.names.push(name);
                    } else {
                        owed.overflows += 1;
                    }
                }
                request.changed.clone_from(&owed.names);
                if owed.covered < owed.overflows {
                    request.covers(owed.overflows);
                }
            }
            request.checking = self.seen.is_some();
            self.reads.ask((place, scope), request.checking, |waiting| {
                if let Some(waiting) = waiting {
                    request.at = request.at.max(waiting.at);
                    request.checking |= waiting.checking;
                    let room = MAX_CHANGED.saturating_sub(request.changed.len());
                    let more = waiting.changed.into_iter();
                    let more: Vec<String> = more
                        .filter(|name| !request.changed.contains(name))
                        .collect();
                    request.changed.extend(more.into_iter().take(room));
                }
                request
            });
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
        if !first && !new.is_empty() {
            for item in EVERY_SOURCE {
                if matches!(item, Item::Place(..)) {
                    self.debounce.push(item, None, None, Instant::now());
                }
            }
        }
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
        self.hold(changes, at);
        if folders || joined {
            self.ask_folders(FolderRequest {
                env: self.env.clone(),
                users,
                new,
                joined,
                at,
                users_failed: !listed.failed.is_empty(),
                checking: self.seen.is_some(),
                turns: folders::Turns::new(),
                named: Vec::new(),
                busy: Vec::new(),
            });
        }
    }

    /// Notes files of the startup folders to read whatever the turns.
    fn name_in_folders(&mut self, names: impl IntoIterator<Item = String>) {
        let kept = self.names_kept;
        self.folders_owed |= !add_names(&mut self.folders_named, names, kept);
    }

    /// Asks for the startup folders to be read: they are opened by a thread of their own,
    /// for their owners can hold them up. The answer comes as a message.
    fn ask_folders(&mut self, mut request: FolderRequest) {
        if std::mem::take(&mut self.folders_again)
            && let Some(first) = &self.folders_open
        {
            request.new.extend(first.new.iter().cloned());
            request.joined |= first.joined;
            // A logon has no time, and what it brought must not get one from a later notice.
            request.at = if first.joined && first.at.is_none() {
                None
            } else {
                first.at.or(request.at)
            };
        }
        self.folders_open = Some(FolderNotice {
            new: request.new.clone(),
            joined: request.joined,
            at: request.at,
        });
        let common = common_startup(&request.env, &mut Inventory::default());
        let theirs = request.users.iter().filter_map(|user| user.startup.clone());
        self.folder_paths = common.into_iter().chain(theirs).collect();
        request.named = self.folders_named.clone();
        request.busy = self.folders_busy.clone();
        request.turns = self.folder_turns.clone();
        let urgent = request.checking || !self.folders.read();
        self.folder_reads.ask(FOLDERS, urgent, |waiting| {
            if let Some(waiting) = waiting {
                request.new.extend(waiting.new);
                request.joined |= waiting.joined;
                request.at = request.at.max(waiting.at);
                request.checking |= waiting.checking;
            }
            request
        });
    }

    fn take_folders(&mut self, number: u64, answer: FoldersRead) {
        match self.folder_reads.answered(number, awake(), answer.cost) {
            Answer::Current(_) => {}
            // Too old to be used: they are read again.
            Answer::Late(_) => {
                self.folders_again = true;
                return self
                    .debounce
                    .push(Item::Folders, None, None, Instant::now());
            }
            Answer::Unknown => return,
        }
        let FoldersRead {
            request,
            found,
            taken,
            ..
        } = answer;
        self.folders_missing = false;
        self.folders_again = false;
        if !self.folder_reads.pending(None, self.folder_reads.asked()) {
            self.folders_open = None;
        }
        let read =
            |asked: &[String], name: &String| asked.contains(name) && !taken.left.contains(name);
        self.folders_named
            .retain(|name| !read(&request.named, name));
        self.folders_busy.retain(|name| !read(&request.busy, name));
        // Still in use: to the back of the list, so that each gets its try.
        let busy = found.busy.iter().map(|(_, name)| name.clone());
        let kept = self.names_kept;
        self.folders_owed |= !add_names(&mut self.folders_busy, busy, kept);
        // A round always goes on to its end: an answer only moves on from where it was
        // asked to start, and one asked before the last move says nothing of the turns.
        for (location, from) in &request.turns {
            let failed = found.failed.iter().any(|f| f.source == *location);
            let there = taken.parts.iter().any(|part| part.location == *location);
            if !there && !failed && self.folder_turns.get(location) == Some(from) {
                self.folder_turns.remove(location);
            }
        }
        for part in &taken.parts {
            if self.folder_turns.get(&part.location) != request.turns.get(&part.location) {
                continue;
            }
            match &part.next {
                Some(next) => self
                    .folder_turns
                    .insert(part.location.clone(), next.clone()),
                None => self.folder_turns.remove(&part.location),
            };
        }
        let another = self.folders_owed && self.folder_turns.is_empty();
        self.folders_owed &= !another;
        let unfinished = another || !self.folder_turns.is_empty() || !taken.left.is_empty();
        if unfinished {
            // Not put off by every reading in between.
            self.folder_due
                .get_or_insert_with(|| Instant::now() + TURN_EVERY);
        } else {
            self.folder_due = None;
        }
        if request.checking {
            self.seen = Some(checking::Seen::default());
        }
        self.apply_folders(request, found, &taken.parts);
        if let Some(seen) = self.seen.take() {
            self.folders_seen = Some(seen);
        }
    }

    fn apply_folders(&mut self, request: FolderRequest, mut found: Inventory, parts: &[Part]) {
        let FolderRequest {
            users,
            new,
            joined,
            at,
            users_failed,
            checking,
            named,
            ..
        } = request;
        let first_reading = !self.folders.read();
        // What a check finds changed happened before its answer came.
        let at = if checking && !joined {
            Some(now_timestamp())
        } else {
            at
        };
        let baseline = self.baseline;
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
        self.saw(&found);
        self.folders.hold_busy(&mut found.entries, &found.busy);
        // Of a folder read in part, what was known and is still listed stays, and what was
        // reached is told as ever.
        let failed: Vec<SourceError> = found
            .failed
            .iter()
            .filter(|failed| failed.error != NOT_ALL_READ)
            .cloned()
            .collect();
        for part in parts {
            let first = !self.folders.read() || new_folders.iter().any(|f| part.location == **f);
            if part.next.is_none() {
                continue;
            }
            if first && !baseline {
                self.folders_first.insert(part.location.clone());
            }
        }
        let unread: Vec<AutostartEntry> = self
            .folders
            .last()
            .map(|(entry, _)| entry)
            .filter(|known| {
                parts.iter().any(|part| {
                    part.location == known.location
                        && (part.files.as_ref()).is_none_or(|files| files.contains(&known.name))
                })
            })
            .filter(|known| {
                let same = |entry: &AutostartEntry| {
                    entry.location == known.location && entry.name == known.name
                };
                !found.entries.iter().any(same)
            })
            .cloned()
            .collect();
        found.entries.extend(unread);
        let forgotten = self.make_room(&mut found.entries, parts, &named);
        if found.busy.is_empty() {
            self.busy = None;
        } else {
            let before = self.busy.take().and_then(|(_, notice)| notice.at);
            let notice = FolderNotice {
                new: new.clone(),
                joined,
                at: at.or(before),
            };
            self.busy = Some((Instant::now() + BUSY_AGAIN, notice));
        }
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
            .update(found.entries, &failed, |_| true, elsewhere);
        let changes: Vec<(Change, AutostartEntry)> = told
            .into_iter()
            // Forgotten for want of room: still there.
            .filter(|(change, entry)| {
                *change != Change::Removed
                    || !forgotten.contains(&(entry.location.clone(), entry.name.clone()))
            })
            .map(|(change, entry)| {
                let convert = joined && !baseline && change == Change::Added;
                // In the first round what was notified is new all the same.
                let later_turn = change == Change::Added
                    && self.folders_first.contains(&entry.location)
                    && !named.contains(&entry.name);
                let present = later_turn || convert && belongs_to_new(&entry);
                (if present { Change::Present } else { change }, entry)
            })
            .map(|(change, entry)| {
                if change != Change::Added {
                    return (change, entry);
                }
                let digest = digest_of(&entry);
                if self.folders_forgotten.remove(&digest) {
                    return (Change::Present, entry);
                }
                if self.folders_later.len() < MAX_DIGESTS {
                    self.folders_later.insert(digest);
                }
                (change, entry)
            })
            .collect();
        let mut errors = places(&found.failed);
        errors.extend(
            found.busy.iter().map(|(location, name)| {
                (format!(r"{location}\{name}"), "shortcut in use".to_owned())
            }),
        );
        errors.extend(
            forgotten
                .into_iter()
                .map(|(location, _)| (location, NOT_ALL_READ.to_owned())),
        );
        self.errors.insert("startup_folders", errors);
        for part in parts.iter().filter(|part| part.next.is_none()) {
            self.folders_first.remove(&part.location);
        }
        self.hold(changes, at);
        let watched: Vec<&String> = users
            .iter()
            .filter_map(|u| u.startup.as_ref())
            .chain(common.as_ref())
            .collect();
        for &location in &watched {
            let part = parts.iter().find(|part| part.location == *location);
            let told = self.folders_unread.get(location).copied();
            let new = first_reading || new_folders.contains(&location);
            let mut first = if new { Change::Present } else { Change::Added };
            let reason = match folder_end(location, part, &failed, self.folder_most) {
                FolderEnd::Whole => {
                    self.folders_slow.remove(location);
                    self.folders_unread.remove(location);
                    let once = self.folders_whole.insert(location.clone());
                    if let Some((_, reason)) = told {
                        self.tell_folder(Change::Removed, location, reason, at);
                    } else if once {
                        // It may have been told in an earlier run, and emptied since.
                        let reason = Unexamined::Unreadable;
                        self.tell_folder(Change::Removed, location, reason, None);
                    }
                    continue;
                }
                FolderEnd::Unsaid => {
                    self.folders_slow.remove(location);
                    continue;
                }
                // A slow disk is no news until it has been slow for a while.
                FolderEnd::Slow => {
                    let slow = self.folders_slow.entry(location.clone());
                    let slow = slow.or_insert((0, first));
                    slow.0 = slow.0.saturating_add(1);
                    if slow.0 < SLOW_READINGS {
                        continue;
                    }
                    first = slow.1;
                    Unexamined::Unreadable
                }
                FolderEnd::Left(reason) => {
                    self.folders_slow.remove(location);
                    reason
                }
            };
            let change = told.map_or(first, |(change, _)| change);
            if told.is_none_or(|(_, before)| before != reason) {
                self.folders_unread
                    .insert(location.clone(), (change, reason));
                self.tell_folder(change, location, reason, at);
            }
        }
        // Those of users that are gone, when all the users are known.
        if !users_failed {
            let gone: Vec<String> = self
                .folders_unread
                .keys()
                .filter(|location| !watched.contains(location))
                .cloned()
                .collect();
            for location in gone {
                if let Some((_, reason)) = self.folders_unread.remove(&location) {
                    self.tell_folder(Change::Removed, &location, reason, at);
                }
            }
        }
    }

    fn tell_folder(
        &mut self,
        change: Change,
        location: &str,
        reason: Unexamined,
        at: Option<Timestamp>,
    ) {
        let kind = EventKind::FolderUnread {
            change,
            location: WinPath::new(location),
            reason,
            suspects: Vec::new(),
        };
        // What was found so at the start happened at an unknown time.
        let at = at.filter(|_| change != Change::Present);
        self.queue(kind, at);
    }

    /// Takes out of `entries`, for each folder read in part that has more than are
    /// remembered of one, old ones that have not changed and were not named, those of the
    /// first inventory last. What is new is never among them: it is told. Returns those
    /// taken out, by location and name.
    fn make_room(
        &mut self,
        entries: &mut Vec<AutostartEntry>,
        parts: &[Part],
        named: &[String],
    ) -> HashSet<(String, String)> {
        let mut forgotten = HashSet::new();
        for part in parts {
            let here = entries.iter().filter(|e| e.location == part.location);
            let excess = here.count().saturating_sub(self.known_kept);
            if excess == 0 {
                continue;
            }
            let known: HashMap<&str, &AutostartEntry> = self
                .folders
                .last()
                .map(|(entry, _)| entry)
                .filter(|entry| entry.location == part.location)
                .map(|entry| (entry.name.as_str(), entry))
                .collect();
            let mut old: Vec<(bool, &AutostartEntry)> = entries
                .iter()
                .filter(|entry| {
                    entry.location == part.location
                        && !named.contains(&entry.name)
                        && known.get(entry.name.as_str()) == Some(entry)
                })
                .map(|entry| (!self.folders_later.contains(&digest_of(entry)), entry))
                .collect();
            old.sort_by_key(|(first, _)| *first);
            for (_, entry) in old.into_iter().take(excess) {
                if self.folders_forgotten.len() < MAX_DIGESTS {
                    self.folders_forgotten.insert(digest_of(entry));
                }
                forgotten.insert((entry.location.clone(), entry.name.clone()));
            }
        }
        entries.retain(|e| !forgotten.contains(&(e.location.clone(), e.name.clone())));
        forgotten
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
        self.queued += 1;
    }

    /// Sends what has waited long enough, or everything.
    fn release(&mut self, now: Instant, all: bool) {
        let mut room = RELEASED_AT_ONCE;
        while (all || room > 0) && self.held.front().is_some_and(|h| all || h.ready <= now) {
            room = room.saturating_sub(1);
            let Some(Held { at, mut kind, .. }) = self.held.pop_front() else {
                break;
            };
            self.send(at, &mut kind);
            self.released += 1;
        }
        while self
            .marks
            .front()
            .is_some_and(|(after, ..)| *after <= self.released)
        {
            let Some((_, place, scope)) = self.marks.pop_front() else {
                break;
            };
            if self.dropped.contains(&(place, scope.clone())) {
                continue;
            }
            if let Ok(mut listed) = self.shared.places_listed.lock() {
                let read = (place, scope);
                if !listed.contains(&read) {
                    listed.push(read);
                }
            }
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
            Some(at) if !is_present(kind) => {
                // Looking through the command lines is part of what a reading costs.
                let used = thread_cpu();
                let candidates = self.suspects_of(kind, at);
                if let Some(key) = key_of(kind) {
                    self.reads.add_cost(&key, thread_cpu().saturating_sub(used));
                }
                candidates
            }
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
            | EventKind::DefenderState { suspects, .. }
            | EventKind::BrowserExtension { suspects, .. }
            | EventKind::Hosts { suspects, .. }
            | EventKind::HostsUnread { suspects, .. }
            | EventKind::FolderUnread { suspects, .. }
            | EventKind::Shortcut { suspects, .. } => *suspects = candidates,
            EventKind::Proxy {
                change,
                proxy,
                suspects,
            } => {
                *suspects = candidates;
                if *change != Change::Removed {
                    target = proxy.local_program.clone().filter(|path| !path.lossy);
                }
            }
            _ => {}
        }
        let event = Event {
            at: at.unwrap_or_else(now_timestamp),
            kind: kind.clone(),
        };
        // What was already there is not urgent: it can wait for room, and so can the lines of
        // the hosts file, which come by the thousand.
        let key = key_of(&event.kind);
        let sent = if at.is_some() && !matches!(event.kind, EventKind::Hosts { .. }) {
            self.outbox.send(event)
        } else {
            self.outbox.send_waiting(event, &self.shared.stop)
        };
        if !sent {
            self.dropped.extend(key);
        }
        if let Some(path) = target
            && let Ok(queue) = self.facts.lock()
            && let Some(queue) = queue.as_ref()
            && queue.try_send(FactsJob::Background(path.text)).is_err()
        {
            self.outbox.lose();
        }
    }

    /// The suspects of `kind`. The changes of places come many at a time: they are looked for
    /// together, once, in the command lines.
    fn suspects_of(&mut self, kind: &EventKind, at: Timestamp) -> Vec<ProcessKey> {
        let Some(key) = key_of(kind) else {
            return suspects(&[kind], &self.recent, at);
        };
        match self.place_suspects.get(&key) {
            Some((chosen_at, chosen)) if *chosen_at == at => chosen.clone(),
            _ => {
                let waiting = self
                    .held
                    .iter()
                    .filter(|held| held.at == Some(at) && key_of(&held.kind).as_ref() == Some(&key))
                    .map(|held| &held.kind);
                let together: Vec<&EventKind> = std::iter::once(kind).chain(waiting).collect();
                let chosen = suspects(&together, &self.recent, at);
                self.place_suspects.insert(key, (at, chosen.clone()));
                chosen
            }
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
        for (name, place) in [
            ("browser_extensions", Place::Extensions),
            ("proxy", Place::Proxy),
            ("hosts", Place::Hosts),
            ("shortcuts", Place::Shortcuts),
        ] {
            let error = self.places.error(place);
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

/// Stands for a startup entry as it was told.
fn digest_of(entry: &AutostartEntry) -> u64 {
    let (location, name) = (entry.location.to_lowercase(), entry.name.to_lowercase());
    digest(&(location, name, &entry.command))
}

/// Adds those of `names` not in `list` while it holds fewer than `kept`, and says whether
/// there was room for all.
fn add_names(list: &mut Vec<String>, names: impl IntoIterator<Item = String>, kept: usize) -> bool {
    let mut room = true;
    for name in names {
        if list.contains(&name) {
            continue;
        }
        if list.len() < kept {
            list.push(name);
        } else {
            room = false;
        }
    }
    room
}

/// The shortcut files among `files`.
fn changed_shortcuts(files: Option<&BTreeMap<String, bool>>) -> Vec<String> {
    let names = files.into_iter().flat_map(BTreeMap::keys);
    names
        .filter(|name| name.to_ascii_lowercase().ends_with(".lnk"))
        .cloned()
        .collect()
}

/// The place and scope that an event of a place is about.
/// How a reading of a startup folder ended.
enum FolderEnd {
    Whole,
    /// Not read, in a way that only the status tells.
    Unsaid,
    /// The time ran out.
    Slow,
    Left(Unexamined),
}

fn folder_end(
    location: &str,
    part: Option<&Part>,
    failed: &[SourceError],
    most: usize,
) -> FolderEnd {
    if let Some(part) = part {
        let files = part.files.as_ref();
        return if files.is_some_and(|files| files.len() > most) {
            FolderEnd::Left(Unexamined::TooLarge)
        } else if part.next.is_some() || files.is_none() {
            FolderEnd::Slow
        } else {
            FolderEnd::Whole
        };
    }
    // One that could not be opened.
    let Some(failed) = failed.iter().find(|failed| failed.source == location) else {
        return FolderEnd::Whole;
    };
    let is = |code: u32| failed.error.ends_with(&format!("(os error {code})"));
    // Sharing and lock violations, and a wait that was cancelled; then access denied.
    if !is_local(location) {
        FolderEnd::Unsaid
    } else if is(32) || is(33) || is(995) {
        FolderEnd::Left(Unexamined::Held)
    } else if is(5) {
        FolderEnd::Left(Unexamined::Unreadable)
    } else {
        FolderEnd::Unsaid
    }
}

fn key_of(kind: &EventKind) -> Option<(Place, UserScope)> {
    Some(match kind {
        EventKind::BrowserExtension { extension, .. } => {
            (Place::Extensions, extension.scope.clone())
        }
        EventKind::Proxy { proxy, .. } => (Place::Proxy, proxy.scope.clone()),
        EventKind::Hosts { .. } | EventKind::HostsUnread { .. } => {
            (Place::Hosts, UserScope::Machine)
        }
        EventKind::Shortcut { shortcut, .. } => (Place::Shortcuts, shortcut.scope.clone()),
        // It names no user: listed and read again with those of the machine.
        EventKind::FolderUnread { .. } => (Place::Shortcuts, UserScope::Machine),
        _ => return None,
    })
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
        } | EventKind::BrowserExtension {
            change: Change::Present,
            ..
        } | EventKind::Proxy {
            change: Change::Present,
            ..
        } | EventKind::Hosts {
            change: Change::Present,
            ..
        } | EventKind::HostsUnread {
            change: Change::Present,
            ..
        } | EventKind::FolderUnread {
            change: Change::Present,
            ..
        } | EventKind::Shortcut {
            change: Change::Present,
            ..
        }
    )
}

/// Whether the files that changed in a watched folder can matter to `place`: a desktop or the
/// folder of the hosts file changes for other things too.
fn concerns(place: Place, files: Option<&BTreeMap<String, bool>>) -> bool {
    let Some(files) = files else { return true };
    let mut files = files.iter();
    match place {
        Place::Shortcuts => files
            .any(|(name, structural)| *structural || name.to_ascii_lowercase().ends_with(".lnk")),
        Place::Hosts => files.any(|(name, _)| name.eq_ignore_ascii_case("hosts")),
        Place::Extensions | Place::Proxy => true,
    }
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
    fn a_startup_entry_is_told_apart_with_a_key_nobody_knows() {
        let entry = AutostartEntry {
            kind: AutostartKind::StartupFolder,
            name: "a.lnk".to_owned(),
            location: r"C:\Users\user\Startup".to_owned(),
            command: r"C:\Users\user\a.exe".to_owned(),
            target: None,
        };
        let mut plain = std::hash::DefaultHasher::new();
        std::hash::Hash::hash(&entry.location.to_lowercase(), &mut plain);
        std::hash::Hash::hash(&entry.name.to_lowercase(), &mut plain);
        std::hash::Hash::hash(&entry.command, &mut plain);
        assert_ne!(digest_of(&entry), std::hash::Hasher::finish(&plain));
    }

    #[test]
    fn a_folder_that_changes_for_other_things_is_not_read_again() {
        let changed = |name: &str, structural| BTreeMap::from([(name.to_owned(), structural)]);
        let concerns = |place, name, structural| concerns(place, Some(&changed(name, structural)));
        assert!(!concerns(Place::Shortcuts, "download.part", false));
        assert!(concerns(Place::Shortcuts, "A.LNK", false));
        assert!(concerns(Place::Shortcuts, "folder", true));
        assert!(concerns(Place::Hosts, "Hosts", false));
        assert!(!concerns(Place::Hosts, "lmhosts", true));
        assert!(super::concerns(Place::Hosts, None));
    }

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
        new.places_first = true;
        assert!(!new.has_listed(), "WMI has not answered");
        answer(&mut new.wmi);
        assert!(new.has_listed());

        // With an earlier inventory only the places, which have none, are waited for.
        let mut known = state(Some(Baseline::default()));
        assert!(!known.has_listed());
        known.places_first = true;
        assert!(!known.has_listed(), "the startup folders have not answered");
        answer(&mut known.folders);
        assert!(known.has_listed());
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
