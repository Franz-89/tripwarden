//! Reads the places on this PC. The system is only read, and nothing of the network is touched:
//! the service would send it the credentials of the machine.
//!
//! A [`Request`] is for one place and one user, or the machine, and is read on the thread of
//! [`super::worker`], since a user can hold up what is theirs. [`Places`] stays with the
//! monitor: what was last seen, and what each [`Reading`] changes of it.

mod extensions;
mod held;
mod proxy;
mod shortcuts;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Read};
use std::panic::{self, AssertUnwindSafe};
use std::time::{Duration, Instant};

use tripwarden_core::{
    BrowserExtension, BrowserShortcut, Change, EventKind, ExtensionSource, HostsEntry,
    ProxySetting, Timestamp, Unexamined, UserScope, WinPath,
};
use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS};
use windows_sys::Win32::System::Threading::{GetCurrentThread, GetThreadTimes};
use windows_sys::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTime;

use super::hosts::{self, HostsChange, KnownHosts};
use super::{Found, Known, Place};
use crate::autostart::registry::{Key, Value};
use crate::autostart::{User, Variables};
use crate::watch::{Root, Target};
use crate::winpath::{OpenError, canonical, open_local_file, patience};

/// Most shortcuts remembered of one scope, as many as the service keeps.
const MAX_KNOWN_SHORTCUTS: usize = 1000;
/// Most forgotten ones of one scope that are still told apart from new ones.
const MAX_FORGOTTEN: usize = 100_000;
/// Stands for a shortcut as it was told.
fn digest(item: &BrowserShortcut) -> u64 {
    let path = item.path.text.to_lowercase();
    crate::digest::digest(&(path, &item.target.text, &item.arguments))
}

/// Whether `path` is one of the files `changed` names below a folder.
fn named(path: &str, changed: &[String]) -> bool {
    let path = path.to_lowercase();
    changed
        .iter()
        .any(|name| path.ends_with(&format!(r"\{}", name.to_lowercase())))
}

/// Most users whose places are read: one user cannot add to them.
pub(crate) const MAX_USERS: usize = 100;
/// Longest one reading of one place, for one user or the machine, may be held up, all told:
/// opening folders, listing them, opening files and reading them.
const BUDGET: Duration = Duration::from_secs(20);
/// The same for the hosts file, which can be large.
const HOSTS_BUDGET: Duration = Duration::from_secs(30);
/// How long the answer of a reading is waited for: longer than its budget, which not every
/// wait obeys.
pub(crate) const GIVE_UP: Duration = Duration::from_secs(60);
/// How often the system is asked whether it is managed.
const MANAGED_EVERY: Duration = Duration::from_secs(10 * 60);
const TCPIP: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";

/// One reading to do, with what of the earlier ones it needs.
pub(crate) struct Request {
    place: Place,
    /// `None` for the machine.
    user: Option<User>,
    /// The variables of the machine.
    env: Variables,
    /// When the change that asks for it was noticed.
    pub(crate) at: Option<Timestamp>,
    /// Asked by a check: what it finds changed is dated when it comes.
    pub(crate) checking: bool,
    /// Where the shortcuts of the user were.
    folders: Option<shortcuts::UserFolders>,
    /// What was told of the `hosts` file.
    hosts_memory: hosts::Memory,
    /// Where the folders of shortcuts that take more than one reading go on.
    turns: shortcuts::Turns,
    /// Shortcut files notified as changed, as the watch of their folder names them.
    pub(crate) changed: Vec<String>,
    /// The overflows of the names that this reading makes up for, being made of every
    /// folder from its start; 0 for none.
    pub(crate) round: u64,
    /// Shortcuts already known, looked at again while their folder is read in turns.
    first: Vec<String>,
    /// The shortcuts already told, by lowercase path.
    told: HashSet<String>,
    /// The proxies already told.
    proxies: Vec<ProxySetting>,
    ask_managed: bool,
}

/// What a reading found.
pub(crate) struct Reading {
    place: Place,
    scope: UserScope,
    pub(crate) at: Option<Timestamp>,
    pub(crate) checking: bool,
    found: Items,
    /// Nothing that was known of the scope is taken back.
    frozen: bool,
    /// Shortcut files and folders that could not be read.
    unread: Vec<String>,
    /// The folders of shortcuts left before their end, and why.
    partial: BTreeMap<String, shortcuts::Left>,
    /// Those read to their end.
    whole_folders: Vec<String>,
    /// What could not be read, and why.
    errors: BTreeMap<String, String>,
    folders: Option<shortcuts::UserFolders>,
    /// Where the folders of shortcuts go on.
    /// The files asked for by name that were read.
    pub(crate) changed: Vec<String>,
    pub(crate) round: u64,
    /// Known shortcuts that are not there any more.
    missing: Vec<String>,
    turns: shortcuts::Turns,
    /// Whether an organisation manages this PC, when it was asked.
    managed: Option<Option<bool>>,
    /// The user logged off while their settings were being read: what was found says nothing.
    gone: bool,
    /// The processor time the reading took: waiting for a held file costs nothing.
    pub(crate) cost: Duration,
}

enum Items {
    Extensions(Vec<BrowserExtension>),
    Proxy(Vec<ProxySetting>),
    Hosts(hosts::Reading),
    Shortcuts(Vec<BrowserShortcut>),
}

/// What a reading changed.
pub(crate) struct Applied {
    pub(crate) place: Place,
    pub(crate) scope: UserScope,
    /// Without suspects.
    pub(crate) events: Vec<EventKind>,
    /// The scope has been read whole and is to be listed.
    pub(crate) listed: bool,
}

/// What was last seen of the places.
#[derive(Default)]
pub(crate) struct Places {
    extensions: Known<BrowserExtension>,
    proxies: Known<ProxySetting>,
    hosts: KnownHosts,
    shortcuts: Known<BrowserShortcut>,
    /// The folders of shortcuts told as not read whole, and why.
    unread_folders: HashMap<(UserScope, String), (Change, Unexamined)>,
    /// Readings in a row that the time alone left unfinished, and the change to say then.
    slow_folders: HashMap<(UserScope, String), (u8, Change)>,
    /// Those read whole at least once in this run.
    whole_folders: HashSet<(UserScope, String)>,
    /// The folders each user had at their last reading.
    folders: BTreeMap<String, shortcuts::UserFolders>,
    turns: HashMap<(Place, UserScope), shortcuts::Turns>,
    /// What was told of the shortcuts forgotten for want of room, as digests.
    forgotten: HashMap<UserScope, HashSet<u64>>,
    /// Those told as new after the first inventory, which are forgotten before those of it.
    later: HashMap<UserScope, HashSet<u64>>,
    /// The folders, by scope, whose first turns are not over: what they give was there.
    first_turns: HashMap<UserScope, HashSet<String>>,
    /// The scopes of which the last reading was whole.
    whole: HashSet<(Place, UserScope)>,
    /// The scopes that have been read whole once: all they had has been told.
    listed: HashSet<(Place, UserScope)>,
    /// Whether an organisation manages this PC, and when it was asked.
    managed: Option<bool>,
    asked_managed: Option<Instant>,
    /// What of each place could not be read, by user (empty for the machine), and why.
    errors: BTreeMap<Place, BTreeMap<String, BTreeMap<String, String>>>,
}

/// A shortcut apart from the folder it is in.
fn in_any_folder(shortcut: &BrowserShortcut) -> (String, String, String) {
    let path = &shortcut.path.text;
    let name = path.rsplit('\\').next().unwrap_or_default();
    (
        name.to_lowercase(),
        shortcut.target.text.to_lowercase(),
        shortcut.arguments.clone(),
    )
}

/// Whose settings are read, and where they are.
struct Hive<'a> {
    root: HKEY,
    /// Of `SOFTWARE`.
    software: String,
    scope: UserScope,
    env: &'a Variables,
}

impl<'a> Hive<'a> {
    fn of(user: Option<&'a User>, machine: &'a Variables) -> Self {
        match user {
            None => Self {
                root: HKEY_LOCAL_MACHINE,
                software: "SOFTWARE".to_owned(),
                scope: UserScope::Machine,
                env: machine,
            },
            Some(user) => Self {
                root: HKEY_USERS,
                software: format!(r"{}\Software", user.sid),
                scope: user_scope(&user.sid),
                env: &user.env,
            },
        }
    }
}

pub(crate) fn user_scope(sid: &str) -> UserScope {
    UserScope::User(sid.to_ascii_uppercase())
}

fn sid_of(scope: &UserScope) -> &str {
    match scope {
        UserScope::Machine => "",
        UserScope::User(sid) => sid,
    }
}

const TOO_LARGE: &str = "a value too large to read";

/// The failures of one reading.
#[derive(Default)]
struct Failures {
    errors: BTreeMap<String, String>,
}

impl Failures {
    fn add(&mut self, place: &str, error: impl ToString) {
        self.errors.insert(place.to_owned(), error.to_string());
    }

    /// A key that does not exist is no failure.
    fn open(&mut self, root: HKEY, path: &str) -> Option<Key> {
        match Key::open(root, path) {
            Ok(key) => key,
            Err(code) => {
                self.add(path, format!("Win32 error {code}"));
                None
            }
        }
    }

    fn value(&mut self, key: &Key, name: &str, place: &str) -> Option<Value> {
        match key.value(name) {
            Ok(Some(Value::TooLarge)) => {
                self.add(place, TOO_LARGE);
                None
            }
            Ok(value) => value,
            Err(code) => {
                self.add(place, format!("Win32 error {code}"));
                None
            }
        }
    }

    fn text(&mut self, key: &Key, name: &str, place: &str) -> Option<String> {
        match self.value(key, name, place) {
            Some(Value::Text(text)) => Some(text),
            _ => None,
        }
    }
}

fn why(error: &io::Error) -> Unexamined {
    use windows_sys::Win32::Foundation::{
        ERROR_LOCK_VIOLATION, ERROR_OPERATION_ABORTED, ERROR_SHARING_VIOLATION,
    };
    let held = [
        ERROR_SHARING_VIOLATION,
        ERROR_LOCK_VIOLATION,
        ERROR_OPERATION_ABORTED,
    ];
    match error.raw_os_error() {
        Some(code) if held.contains(&(code as u32)) => Unexamined::Held,
        _ if error.kind() == io::ErrorKind::TimedOut => Unexamined::Held,
        _ => Unexamined::Unreadable,
    }
}

/// The folder of the hosts file; an error when the system does not say where it was moved.
fn hosts_folder(env: &Variables) -> Result<String, ()> {
    let configured = match Key::open(HKEY_LOCAL_MACHINE, TCPIP).map_err(drop)? {
        Some(key) => match key.value("DataBasePath").map_err(drop)? {
            Some(Value::Text(path)) => Some(env.expand(&path)),
            Some(_) => return Err(()),
            None => None,
        },
        None => None,
    };
    let root = env.get("SystemRoot").unwrap_or_default();
    let folder = configured.unwrap_or_else(|| format!(r"{root}\System32\drivers\etc"));
    Ok(canonical(&folder))
}

/// Reads until a moment, so that the limit covers the work between the reads too.
struct Until<R>(R, Instant);

impl<R: Read> Read for Until<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if Instant::now() >= self.1 {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.0.read(buffer)
    }
}

fn read_hosts(env: &Variables, memory: &hosts::Memory, deadline: Instant) -> hosts::Reading {
    let Ok(folder) = hosts_folder(env) else {
        return hosts::Reading::unread(Unexamined::Unreadable);
    };
    let file = match open_local_file(&WinPath::new(format!(r"{folder}\hosts"))) {
        Ok(file) => file,
        Err(OpenError::System(error)) if error.kind() == io::ErrorKind::NotFound => {
            return hosts::Reading::default();
        }
        Err(OpenError::System(error)) => return hosts::Reading::unread(why(&error)),
        Err(OpenError::NotAccepted(_)) if patience::exhausted() => {
            return hosts::Reading::unread(Unexamined::Held);
        }
        Err(OpenError::NotAccepted(_)) => return hosts::Reading::unread(Unexamined::Unreadable),
    };
    let file = Until(file, deadline);
    hosts::scan(file, tripwarden_rules::hosts_entry_site, memory)
        .unwrap_or_else(|error| hosts::Reading::unread(why(&error)))
}

/// The time the PC has been awake: waits are measured with it, so that sleep does not count.
pub(crate) fn awake() -> Duration {
    let mut time = 0;
    // SAFETY: `time` receives the answer, in units of 100 nanoseconds.
    unsafe { QueryUnbiasedInterruptTime(&mut time) };
    Duration::from_nanos(time.saturating_mul(100))
}

/// The processor time this thread has used, in kernel and user mode. It advances in steps of
/// some milliseconds.
pub(crate) fn thread_cpu() -> Duration {
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let [mut created, mut exited, mut kernel, mut user] = [zero; 4];
    // SAFETY: the pseudo handle of this thread; each structure receives a time.
    let read = unsafe {
        GetThreadTimes(
            GetCurrentThread(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    };
    if read == 0 {
        return Duration::ZERO;
    }
    // In units of 100 nanoseconds.
    let units =
        |time: FILETIME| (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
    Duration::from_nanos((units(kernel) + units(user)).saturating_mul(100))
}

/// Does one reading. It can take as long as a user likes: nothing may wait for it.
pub(crate) fn read(request: Request) -> Reading {
    let budget = match request.place {
        Place::Hosts => HOSTS_BUDGET,
        _ => BUDGET,
    };
    let used = thread_cpu();
    let deadline = Instant::now() + budget;
    let mut reading = Reading::new(&request);
    let mut filled = Ok(());
    reading.attempt(|reading| {
        filled = patience::within(budget, || {
            fill(&request, reading, deadline);
            Ok(())
        });
    });
    // What was cancelled may have looked like something that is not there.
    if filled.is_err() || Instant::now() >= deadline {
        reading.frozen = true;
        let held = "held up for too long".to_owned();
        reading.errors.insert("time".to_owned(), held);
    }
    // The settings of a user who logged off meanwhile are no longer there to be seen.
    reading.gone = request
        .user
        .as_ref()
        .is_some_and(|user| user.loaded && matches!(Key::open(HKEY_USERS, &user.sid), Ok(None)));
    reading.cost = thread_cpu().saturating_sub(used);
    reading
}

fn fill(request: &Request, reading: &mut Reading, deadline: Instant) {
    let hive = Hive::of(request.user.as_ref(), &request.env);
    let mut failures = Failures::default();
    match request.place {
        Place::Extensions => {
            let read = extensions::read(&hive, &mut failures);
            reading.frozen = read.cut || !failures.errors.is_empty();
            if read.cut {
                failures.add("limit", "more extensions than are kept");
            }
            reading.found = Items::Extensions(read.found);
            if request.ask_managed {
                reading.managed = Some(extensions::managed());
            }
        }
        Place::Proxy => {
            let found = proxy::read(&hive, &request.proxies, &mut failures);
            reading.frozen = !failures.errors.is_empty();
            reading.found = Items::Proxy(found);
        }
        Place::Hosts => {
            let read = read_hosts(&request.env, &request.hosts_memory, deadline);
            if let Some(reason) = read.unread {
                failures.add("hosts", format!("not read: {reason:?}"));
            }
            reading.found = Items::Hosts(read);
        }
        Place::Shortcuts => {
            let read = shortcuts::read(request, deadline, &mut failures);
            reading.frozen = read.cut || read.frozen;
            if read.cut {
                failures.add("limit", "more shortcuts than are read");
            }
            reading.found = Items::Shortcuts(read.found);
            reading.unread = read.unread;
            reading.partial = read.partial;
            reading.whole_folders = read.whole;
            reading.turns = read.turns;
            reading.changed = read.changed;
            reading.missing = read.missing;
            reading.folders = read.folders;
        }
    }
    reading.errors.extend(failures.errors);
}

impl Request {
    /// Notes that this reading makes up for `overflows` of the names, if no round is under
    /// way: one that is goes on to its end.
    pub(crate) fn covers(&mut self, overflows: u64) {
        if self.turns.is_empty() {
            self.round = overflows;
        }
    }
}

impl Reading {
    /// Does `work` on the reading. If it panics the reading has failed: nothing that was
    /// known is taken back.
    fn attempt(&mut self, work: impl FnOnce(&mut Self)) {
        if panic::catch_unwind(AssertUnwindSafe(|| work(self))).is_ok() {
            return;
        }
        self.frozen = true;
        if self.place == Place::Hosts {
            self.found = Items::Hosts(hosts::Reading::unread(Unexamined::Unreadable));
        }
        let failed = "the reading failed".to_owned();
        self.errors.insert("reading".to_owned(), failed);
    }

    /// One that found nothing yet.
    fn new(request: &Request) -> Self {
        Self {
            place: request.place,
            scope: request
                .user
                .as_ref()
                .map_or(UserScope::Machine, |user| user_scope(&user.sid)),
            at: request.at,
            checking: request.checking,
            found: match request.place {
                Place::Extensions => Items::Extensions(Vec::new()),
                Place::Proxy => Items::Proxy(Vec::new()),
                Place::Hosts => Items::Hosts(hosts::Reading::default()),
                Place::Shortcuts => Items::Shortcuts(Vec::new()),
            },
            frozen: false,
            unread: Vec::new(),
            partial: BTreeMap::new(),
            whole_folders: Vec::new(),
            errors: BTreeMap::new(),
            folders: None,
            changed: Vec::new(),
            round: request.round,
            missing: Vec::new(),
            turns: shortcuts::Turns::new(),
            managed: None,
            gone: false,
            cost: Duration::ZERO,
        }
    }
}

/// Readings in a row that the time may leave unfinished before the folder is told.
pub(crate) const SLOW_READINGS: u8 = 3;

impl Places {
    /// What to ask in order to read `place` for `user`, or for the machine.
    pub(crate) fn request(&self, place: Place, user: Option<&User>, env: &Variables) -> Request {
        let scope = user.map_or(UserScope::Machine, |user| user_scope(&user.sid));
        let shortcuts = self.shortcuts.items().iter();
        let proxies = self.proxies.items().iter();
        Request {
            place,
            user: user.cloned(),
            env: env.clone(),
            at: None,
            checking: false,
            changed: Vec::new(),
            round: 0,
            folders: self.folders.get(sid_of(&scope)).cloned(),
            turns: self
                .turns
                .get(&(place, scope.clone()))
                .cloned()
                .unwrap_or_default(),
            first: self
                .turns
                .get(&(place, scope.clone()))
                .filter(|turns| !turns.is_empty())
                .map(|_| {
                    let of_scope = self.shortcuts.items().iter();
                    let of_scope = of_scope.filter(|item| item.scope == scope);
                    of_scope.map(|item| item.path.text.clone()).collect()
                })
                .unwrap_or_default(),
            hosts_memory: match place {
                Place::Hosts => self.hosts.memory().clone(),
                _ => hosts::Memory::default(),
            },
            told: shortcuts
                .filter(|item| place == Place::Shortcuts && item.scope == scope)
                .map(|item| item.path.text.to_lowercase())
                .collect(),
            proxies: proxies
                .filter(|item| item.scope == scope)
                .cloned()
                .collect(),
            ask_managed: place == Place::Extensions
                && scope == UserScope::Machine
                && self
                    .asked_managed
                    .is_none_or(|asked| asked.elapsed() >= MANAGED_EVERY),
        }
    }

    /// Takes a reading into what is known.
    pub(crate) fn apply(&mut self, reading: Reading) -> Applied {
        let Reading {
            place,
            scope,
            found,
            frozen,
            unread,
            partial,
            whole_folders,
            errors,
            folders,
            changed,
            missing,
            turns,
            managed,
            gone,
            ..
        } = reading;
        if gone {
            return Applied {
                place,
                scope,
                events: Vec::new(),
                listed: false,
            };
        }
        // Shortcuts looked for in other folders than before were there before, unless no
        // folder had them.
        let mut known_before = None;
        if let Some(folders) = folders {
            let before = self.folders.insert(sid_of(&scope).to_owned(), folders);
            if before.is_some_and(|before| Some(&before) != self.folders.get(sid_of(&scope))) {
                let known = self.shortcuts.items().iter();
                let of_scope = known.filter(|item| item.scope == scope);
                known_before = Some(of_scope.map(in_any_folder).collect::<HashSet<_>>());
                self.shortcuts.unread(&scope);
                self.listed.remove(&(Place::Shortcuts, scope.clone()));
            }
        }
        let folder_events = match place {
            Place::Shortcuts => self.folders_read(&scope, partial, &whole_folders, &unread, frozen),
            _ => Vec::new(),
        };
        let whole = !frozen && unread.is_empty() && errors.is_empty();
        let scopes = std::slice::from_ref(&scope);
        let events: Vec<EventKind> = match found {
            Items::Extensions(found) => {
                let told = self.extensions.update(found, scopes, |_| frozen);
                let changed = self.take_managed(managed);
                let mut events: Vec<EventKind> = told
                    .into_iter()
                    .map(|(change, item)| self.extension(change, item))
                    .collect();
                // What an organisation forces means something else: it is said again.
                if changed {
                    let policies = self
                        .extensions
                        .items()
                        .iter()
                        .filter(|item| item.source == ExtensionSource::Policy);
                    let again: Vec<EventKind> = policies
                        .map(|item| self.extension(Change::Present, item.clone()))
                        .collect();
                    events.extend(again);
                }
                events
            }
            Items::Proxy(mut found) => {
                // A reading asked before the program of a proxy was found does not know it.
                for proxy in found
                    .iter_mut()
                    .filter(|proxy| proxy.local_program.is_none())
                {
                    let mut known = self.proxies.items().iter();
                    let same = known.find(|known| proxy.says_more_of(known));
                    proxy.local_program = same.and_then(|same| same.local_program.clone());
                }
                let told = self.proxies.update(found, scopes, |_| frozen);
                told.into_iter()
                    .map(|(change, item)| proxy_event(change, item))
                    .collect()
            }
            Items::Hosts(found) => {
                let told = self.hosts.update(found, Instant::now());
                told.into_iter()
                    .map(|change| match change {
                        HostsChange::Line(change, entry) => hosts_event(change, entry),
                        HostsChange::Unread(change, reason) => unread_event(change, reason),
                    })
                    .collect()
            }
            Items::Shortcuts(found) => {
                let under = |path: &str| {
                    unread
                        .iter()
                        .any(|place| crate::changes::under(path, place))
                };
                let read: HashSet<String> =
                    found.iter().map(|item| item.path.text.clone()).collect();
                let told = self.shortcuts.update(found, scopes, |item| {
                    frozen && !missing.contains(&item.path.text) || under(&item.path.text)
                });
                let back = self.back_again(&scope, &told);
                let mut was_there = self.was_there(&scope, &turns, &told);
                // What was just notified is new, whatever the turns have not reached yet.
                was_there.retain(|item| !named(&item.path.text, &changed));
                was_there.extend(back);
                let added: HashSet<&BrowserShortcut> = told
                    .iter()
                    .filter(|(change, item)| *change == Change::Added && !was_there.contains(item))
                    .map(|(_, item)| item)
                    .collect();
                self.forget_oldest_shortcuts(&scope, &read, &changed, &added);
                let later = self.later.entry(scope.clone()).or_default();
                for item in added {
                    if later.len() < MAX_FORGOTTEN {
                        later.insert(digest(item));
                    }
                }
                let appeared = |item: &BrowserShortcut| {
                    known_before
                        .as_ref()
                        .is_some_and(|known| !known.contains(&in_any_folder(item)))
                };
                told.into_iter()
                    .map(|(change, item)| match change {
                        Change::Present if appeared(&item) => shortcut_event(Change::Added, item),
                        Change::Added if was_there.contains(&item) => {
                            shortcut_event(Change::Present, item)
                        }
                        change => shortcut_event(change, item),
                    })
                    .collect()
            }
        };
        let mut events = events;
        events.extend(folder_events);
        self.turns.insert((place, scope.clone()), turns);
        let of_place = self.errors.entry(place).or_default();
        if errors.is_empty() {
            of_place.remove(sid_of(&scope));
        } else {
            of_place.insert(sid_of(&scope).to_owned(), errors);
        }
        if whole {
            self.whole.insert((place, scope.clone()));
        } else {
            self.whole.remove(&(place, scope.clone()));
        }
        // A scope whose folders never fit one reading is never whole: it gets no mark, and
        // what is gone from it is not told.
        let listed = whole && self.listed.insert((place, scope.clone()));
        Applied {
            place,
            scope,
            events,
            listed,
        }
    }

    /// The shortcuts of `told` found new only because this is the first time their turn has
    /// come; then notes which folders have had all their turns.
    fn was_there(
        &mut self,
        scope: &UserScope,
        turns: &shortcuts::Turns,
        told: &[(Change, BrowserShortcut)],
    ) -> HashSet<BrowserShortcut> {
        if !self.turns.contains_key(&(Place::Shortcuts, scope.clone())) {
            let folders = turns.keys().cloned().collect();
            self.first_turns.insert(scope.clone(), folders);
            return HashSet::new();
        }
        let Some(folders) = self.first_turns.get_mut(scope) else {
            return HashSet::new();
        };
        // One that changed, which is told as removed and added, is a change.
        let gone = told.iter().filter(|(change, _)| *change == Change::Removed);
        let gone: HashSet<&str> = gone.map(|(_, item)| item.path.text.as_str()).collect();
        let was_there = told
            .iter()
            .filter(|(change, item)| {
                *change == Change::Added
                    && !gone.contains(item.path.text.as_str())
                    && folders
                        .iter()
                        .any(|folder| crate::changes::under(&item.path.text, folder))
            })
            .map(|(_, item)| item.clone())
            .collect();
        folders.retain(|folder| turns.contains_key(folder));
        was_there
    }

    /// Turns bring one part of a folder after another: past what the service keeps of a
    /// scope, old shortcuts are forgotten, never a notified one. Those learnt after the
    /// first inventory go first, and of each kind those not just read; what this reading
    /// found new goes last.
    fn forget_oldest_shortcuts(
        &mut self,
        scope: &UserScope,
        read: &HashSet<String>,
        changed: &[String],
        added: &HashSet<&BrowserShortcut>,
    ) {
        let later = self.later.get(scope);
        let items = self.shortcuts.items().iter();
        let of_scope: Vec<&BrowserShortcut> = items.filter(|item| item.scope == *scope).collect();
        let excess = of_scope.len().saturating_sub(MAX_KNOWN_SHORTCUTS);
        if excess == 0 {
            return;
        }
        let mut old: Vec<&BrowserShortcut> = of_scope
            .into_iter()
            .filter(|item| !named(&item.path.text, changed))
            .collect();
        old.sort_by_cached_key(|item| {
            (
                added.contains(item),
                !later.is_some_and(|later| later.contains(&digest(item))),
                read.contains(&item.path.text),
            )
        });
        let gone: HashSet<BrowserShortcut> = old.into_iter().take(excess).cloned().collect();
        let forgotten = self.forgotten.entry(scope.clone()).or_default();
        for item in &gone {
            if forgotten.len() < MAX_FORGOTTEN {
                forgotten.insert(digest(item));
            }
        }
        self.shortcuts.forget(|item| gone.contains(item));
    }

    /// The shortcuts of `told` that were forgotten and are there as they were: not news.
    fn back_again(
        &mut self,
        scope: &UserScope,
        told: &[(Change, BrowserShortcut)],
    ) -> Vec<BrowserShortcut> {
        let Some(forgotten) = self.forgotten.get_mut(scope) else {
            return Vec::new();
        };
        told.iter()
            .filter(|(change, item)| *change == Change::Added && forgotten.remove(&digest(item)))
            .map(|(_, item)| item.clone())
            .collect()
    }

    /// The scopes with folders of shortcuts that have turns left.
    pub(crate) fn unfinished(&self) -> Vec<UserScope> {
        let turns = self.turns.iter();
        let unfinished = turns.filter(|(_, turns)| !turns.is_empty());
        unfinished.map(|((_, scope), _)| scope.clone()).collect()
    }

    /// A reading that was given up has come after all: nothing is stuck any more.
    pub(crate) fn recovered(&mut self, place: Place, scope: &UserScope) {
        if let Some(of_place) = self.errors.get_mut(&place) {
            of_place.remove(sid_of(scope));
        }
    }

    /// Whether what is known of being managed changed.
    fn take_managed(&mut self, asked: Option<Option<bool>>) -> bool {
        let Some(managed) = asked else { return false };
        let asked_before = self.asked_managed.replace(Instant::now()).is_some();
        let changed = asked_before && managed != self.managed;
        self.managed = managed;
        changed
    }

    /// A reading of `key` that never came, or will never be done.
    pub(crate) fn lost(&mut self, place: Place, scope: &UserScope) {
        let errors = BTreeMap::from([("reading".to_owned(), "never ended".to_owned())]);
        let of_place = self.errors.entry(place).or_default();
        of_place.insert(sid_of(scope).to_owned(), errors);
        self.whole.remove(&(place, scope.clone()));
    }

    /// Forgets the users who are no longer on this PC, telling what they had as removed.
    pub(crate) fn forget_users(&mut self, users: &[User]) -> Vec<EventKind> {
        let there: HashSet<UserScope> = users.iter().map(|user| user_scope(&user.sid)).collect();
        let there = |scope: &UserScope| *scope == UserScope::Machine || there.contains(scope);
        let extensions = self.extensions.keep_scopes(there);
        let mut events: Vec<EventKind> = extensions
            .into_iter()
            .map(|(change, item)| self.extension(change, item))
            .collect();
        let proxies = self.proxies.keep_scopes(there).into_iter();
        events.extend(proxies.map(|(change, item)| proxy_event(change, item)));
        let shortcuts = self.shortcuts.keep_scopes(there).into_iter();
        events.extend(shortcuts.map(|(change, item)| shortcut_event(change, item)));
        self.folders
            .retain(|sid, _| sid.is_empty() || there(&user_scope(sid)));
        self.turns.retain(|(_, scope), _| there(scope));
        self.first_turns.retain(|scope, _| there(scope));
        self.forgotten.retain(|scope, _| there(scope));
        self.later.retain(|scope, _| there(scope));
        self.listed.retain(|(_, scope)| there(scope));
        self.whole.retain(|(_, scope)| there(scope));
        for errors in self.errors.values_mut() {
            errors.retain(|sid, _| sid.is_empty() || there(&user_scope(sid)));
        }
        events
    }

    /// The scopes of `place` of which the last reading was whole.
    pub(crate) fn whole(&self, place: Place) -> impl Iterator<Item = &UserScope> {
        self.whole
            .iter()
            .filter(move |(of, _)| *of == place)
            .map(|(_, scope)| scope)
    }

    /// What to say of the folders of shortcuts of `scope` after a reading: added when one is
    /// left before its end, removed once it was read to it.
    fn folders_read(
        &mut self,
        scope: &UserScope,
        partial: BTreeMap<String, shortcuts::Left>,
        whole: &[String],
        unread: &[String],
        frozen: bool,
    ) -> Vec<EventKind> {
        let change = if self.turns.contains_key(&(Place::Shortcuts, scope.clone())) {
            Change::Added
        } else {
            Change::Present
        };
        let mut events = Vec::new();
        for path in whole {
            let key = (scope.clone(), path.clone());
            let told = self.unread_folders.remove(&key);
            // It may have been told in an earlier run, and emptied since.
            if self.whole_folders.insert(key) || told.is_some() {
                let reason = told.map_or(Unexamined::Unreadable, |(_, reason)| reason);
                events.push(folder_event(Change::Removed, path, reason));
            }
        }
        // A folder that is not configured any more, when it is known which are.
        if !frozen {
            let not_read = |path: &String| {
                !whole.contains(path) && !partial.contains_key(path) && !unread.contains(path)
            };
            let told = self.unread_folders.keys();
            let of_scope = told.filter(|(of, path)| of == scope && not_read(path));
            let gone: Vec<(UserScope, String)> = of_scope.cloned().collect();
            for key in gone {
                if let Some((_, reason)) = self.unread_folders.remove(&key) {
                    events.push(folder_event(Change::Removed, &key.1, reason));
                }
            }
        }
        self.slow_folders.retain(|(of, path), _| {
            of != scope || partial.get(path) == Some(&shortcuts::Left::Slow)
        });
        for (path, left) in partial {
            let key = (scope.clone(), path);
            let mut change = change;
            let reason = match left {
                shortcuts::Left::Large => Unexamined::TooLarge,
                shortcuts::Left::Held => Unexamined::Held,
                shortcuts::Left::Denied => Unexamined::Unreadable,
                // A slow disk is no news until it has been slow for a while.
                shortcuts::Left::Slow => {
                    let slow = self.slow_folders.entry(key.clone()).or_insert((0, change));
                    slow.0 = slow.0.saturating_add(1);
                    if slow.0 < SLOW_READINGS {
                        continue;
                    }
                    change = slow.1;
                    Unexamined::Unreadable
                }
            };
            // While it lasts it is said with the change it was first said with.
            let told = self.unread_folders.get(&key).copied();
            let change = told.map_or(change, |(change, _)| change);
            if told.is_none_or(|(_, before)| before != reason) {
                events.push(folder_event(change, &key.1, reason));
                self.unread_folders.insert(key, (change, reason));
            }
        }
        events
    }

    /// All that is known of `place`, as present.
    pub(crate) fn present(&self, place: Place) -> Vec<EventKind> {
        let change = Change::Present;
        match place {
            Place::Extensions => {
                let items = self.extensions.items().iter().cloned();
                items.map(|item| self.extension(change, item)).collect()
            }
            Place::Proxy => {
                let items = self.proxies.items().iter().cloned();
                items.map(|item| proxy_event(change, item)).collect()
            }
            Place::Hosts => {
                let unread = self.hosts.unread();
                let unread = unread.map(|reason| unread_event(change, reason));
                let lines = self.hosts.lines.items().iter().cloned();
                unread
                    .into_iter()
                    .chain(lines.map(|line| hosts_event(change, line)))
                    .collect()
            }
            Place::Shortcuts => {
                let items = self.shortcuts.items().iter().cloned();
                let folders = self.unread_folders.iter();
                let folders = folders
                    .map(|((_, path), &(change, reason))| folder_event(change, path, reason));
                folders
                    .chain(items.map(|item| shortcut_event(change, item)))
                    .collect()
            }
        }
    }

    /// What of `place` was not read, one item for each place of the machine and each user.
    pub(crate) fn failed(&self, place: Place) -> Vec<String> {
        let of_place = self.errors.get(&place).into_iter().flatten();
        of_place
            .flat_map(|(sid, errors)| {
                if sid.is_empty() {
                    errors.keys().cloned().collect()
                } else {
                    vec![format!("{place:?} of {sid}")]
                }
            })
            .collect()
    }

    /// The failures of `place` in one line, without names, which can be personal.
    pub(crate) fn error(&self, place: Place) -> Option<String> {
        let of_place = self.errors.get(&place)?;
        let users = of_place.keys().filter(|sid| !sid.is_empty()).count();
        let users = (users > 0).then(|| format!("{users} users not fully read"));
        let machine = of_place
            .get("")
            .and_then(|errors| Some((errors.len(), errors.values().next()?)))
            .map(|(count, first)| format!("{count} not read: {first}"));
        let told: Vec<String> = machine.into_iter().chain(users).collect();
        (!told.is_empty()).then(|| told.join("; "))
    }

    /// Whether the hosts file is to be tried again: one let go of is not told. A file that is
    /// too large stays so until it changes, and is costly to read.
    pub(crate) fn hosts_to_retry(&self) -> bool {
        self.hosts
            .unread()
            .is_some_and(|reason| reason != Unexamined::TooLarge)
    }

    /// Whether a proxy points to this PC, where a program may have started to listen.
    pub(crate) fn has_local_proxy(&self) -> bool {
        self.proxies.items().iter().any(proxy::points_here)
    }

    /// The keys and folders of the machine to watch.
    pub(crate) fn machine_targets(&self, env: &Variables) -> Vec<(Place, Target)> {
        let mut targets = extensions::targets(Root::Machine, &Hive::of(None, env));
        targets.extend(proxy::targets(Root::Machine, "SOFTWARE"));
        targets.push((Place::Hosts, key(Root::Machine, TCPIP, false)));
        if let Ok(path) = hosts_folder(env) {
            targets.push((Place::Hosts, folder(path, false)));
        }
        targets.extend(shortcuts::machine_targets(env));
        targets
    }

    /// The keys and folders of a user to watch: the folders also while they are logged off.
    pub(crate) fn user_targets(&self, user: &User, env: &Variables) -> Vec<(Place, Target)> {
        let last = self.folders.get(sid_of(&user_scope(&user.sid)));
        let mut targets = shortcuts::user_targets(user, env, last);
        if user.loaded {
            let hive = Hive::of(Some(user), env);
            targets.extend(proxy::targets(Root::Users, &hive.software));
            targets.extend(extensions::targets(Root::Users, &hive));
        }
        targets
    }

    fn extension(&self, change: Change, extension: BrowserExtension) -> EventKind {
        EventKind::BrowserExtension {
            change,
            extension,
            managed: self.managed,
            suspects: Vec::new(),
        }
    }
}

fn key(root: Root, path: &str, subtree: bool) -> Target {
    Target::Key {
        root,
        path: path.to_owned(),
        subtree,
    }
}

fn folder(path: String, subtree: bool) -> Target {
    Target::Folder { path, subtree }
}

fn proxy_event(change: Change, proxy: ProxySetting) -> EventKind {
    EventKind::Proxy {
        change,
        proxy,
        suspects: Vec::new(),
    }
}

fn hosts_event(change: Change, entry: HostsEntry) -> EventKind {
    EventKind::Hosts {
        change,
        entry,
        suspects: Vec::new(),
    }
}

fn unread_event(change: Change, reason: Unexamined) -> EventKind {
    EventKind::HostsUnread {
        change,
        reason,
        suspects: Vec::new(),
    }
}

fn folder_event(change: Change, path: &str, reason: Unexamined) -> EventKind {
    EventKind::FolderUnread {
        change,
        location: WinPath::new(path),
        reason,
        suspects: Vec::new(),
    }
}

fn shortcut_event(change: Change, shortcut: BrowserShortcut) -> EventKind {
    EventKind::Shortcut {
        change,
        shortcut,
        suspects: Vec::new(),
    }
}

/// Only for the tests of the monitor.
#[cfg(test)]
impl Places {
    pub(crate) fn read_in_turns(&mut self, more: bool) {
        let mut read = tests::reading(Place::Shortcuts, Items::Shortcuts(Vec::new()));
        read.frozen = more;
        if more {
            let folder = r"C:\Users\user\Desktop".to_owned();
            read.turns.insert(folder, vec!["next.lnk".to_owned()]);
        }
        self.apply(read);
    }

    pub(crate) fn read_shortcuts(&mut self, found: Vec<BrowserShortcut>) {
        self.apply(tests::reading(Place::Shortcuts, Items::Shortcuts(found)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autostart::{Inventory, users, variables};

    const EVERY: [Place; 4] = [
        Place::Extensions,
        Place::Proxy,
        Place::Hosts,
        Place::Shortcuts,
    ];

    /// Reads `place` for the machine and every user, here and now.
    fn read_all(
        places: &mut Places,
        place: Place,
        env: &Variables,
        users: &[User],
    ) -> Vec<EventKind> {
        let users = users
            .iter()
            .filter(|user| place == Place::Shortcuts || user.loaded)
            .filter(|_| place != Place::Hosts);
        std::iter::once(None)
            .chain(users.map(Some))
            .flat_map(|user| {
                let request = places.request(place, user, env);
                places.apply(read(request)).events
            })
            .collect()
    }

    pub(super) fn reading(place: Place, found: Items) -> Reading {
        Reading {
            place,
            scope: UserScope::Machine,
            at: None,
            checking: false,
            found,
            frozen: false,
            unread: Vec::new(),
            partial: BTreeMap::new(),
            whole_folders: Vec::new(),
            errors: BTreeMap::new(),
            folders: None,
            changed: Vec::new(),
            round: 0,
            missing: Vec::new(),
            turns: shortcuts::Turns::new(),
            managed: None,
            gone: false,
            cost: Duration::ZERO,
        }
    }

    #[test]
    fn a_folder_of_shortcuts_not_read_whole_is_added_and_then_removed() {
        let mut places = Places::default();
        let folder = r"C:\Users\user\Desktop";
        let read = |places: &mut Places, partial: bool| {
            let mut reading = reading(Place::Shortcuts, Items::Shortcuts(Vec::new()));
            if partial {
                let why = (folder.to_owned(), shortcuts::Left::Large);
                reading.partial = BTreeMap::from([why]);
            } else {
                reading.whole_folders = vec![folder.to_owned()];
            }
            let events = places.apply(reading).events;
            events
                .into_iter()
                .map(|event| match event {
                    EventKind::FolderUnread {
                        change, location, ..
                    } => (change, location.text),
                    other => panic!("{other:?}"),
                })
                .collect::<Vec<_>>()
        };
        let told = |change| [(change, folder.to_owned())];
        assert_eq!(read(&mut places, true), told(Change::Present));
        assert_eq!(read(&mut places, true), []);
        assert_eq!(places.present(Place::Shortcuts).len(), 1);
        assert_eq!(read(&mut places, false), told(Change::Removed));
        // The first whole reading has listed them: from now on it is new.
        assert_eq!(read(&mut places, true), told(Change::Added));
    }

    #[test]
    fn a_slow_folder_is_told_after_three_readings_and_a_whole_one_is_said_once() {
        let mut places = Places::default();
        let folder = r"C:\Users\user\Desktop";
        let read = |places: &mut Places, left: Option<shortcuts::Left>| {
            let mut reading = reading(Place::Shortcuts, Items::Shortcuts(Vec::new()));
            match left {
                Some(left) => reading.partial = BTreeMap::from([(folder.to_owned(), left)]),
                None => reading.whole_folders = vec![folder.to_owned()],
            }
            let events = places.apply(reading).events;
            let changes = events.into_iter().map(|event| match event {
                EventKind::FolderUnread { change, .. } => change,
                other => panic!("{other:?}"),
            });
            changes.collect::<Vec<_>>()
        };
        // Read whole at first: it may have been told in an earlier run.
        assert_eq!(read(&mut places, None), [Change::Removed]);
        assert_eq!(read(&mut places, None), []);
        let slow = Some(shortcuts::Left::Slow);
        assert_eq!(read(&mut places, slow), []);
        assert_eq!(read(&mut places, slow), []);
        assert_eq!(read(&mut places, None), []);
        assert_eq!(read(&mut places, slow), []);
        assert_eq!(read(&mut places, slow), []);
        assert_eq!(read(&mut places, slow), [Change::Added]);
    }

    /// Only reads the system.
    #[test]
    fn a_reading_of_a_user_who_logged_off_is_thrown_away() {
        let env = variables();
        // As loaded as a user who logged off just after being listed.
        let user = User {
            sid: "S-1-5-21-0-0-0-1".to_owned(),
            loaded: true,
            env: env.clone(),
            startup: None,
        };
        let mut places = Places::default();
        let request = places.request(Place::Proxy, Some(&user), &env);
        let applied = places.apply(read(request));
        assert!(!applied.listed);
        assert!(applied.events.is_empty() && places.error(Place::Proxy).is_none());
    }

    #[test]
    fn a_reading_that_panics_has_failed_and_takes_nothing_back() {
        let mut read = reading(Place::Hosts, Items::Hosts(hosts::Reading::default()));
        read.attempt(|_| panic!("a test"));
        assert!(read.frozen && !read.errors.is_empty());
        assert!(matches!(&read.found, Items::Hosts(found) if found.unread.is_some()));
    }

    #[test]
    fn a_proxy_keeps_the_program_that_a_reading_asked_before_did_not_know() {
        let served = |program: Option<&str>| ProxySetting {
            kind: tripwarden_core::ProxyKind::Server,
            value: "127.0.0.1:8080".to_owned(),
            local_program: program.map(WinPath::new),
            scope: UserScope::Machine,
        };
        let mut places = Places::default();
        let mut with = |program| {
            let found = Items::Proxy(vec![served(program)]);
            places.apply(reading(Place::Proxy, found)).events
        };
        with(Some(r"C:\a.exe"));
        // Asked while the first one was under way, when nobody listened any more.
        assert!(with(None).is_empty());
        assert_eq!(places.proxies.items(), [served(Some(r"C:\a.exe"))]);
    }

    fn numbered(number: usize) -> BrowserShortcut {
        BrowserShortcut {
            path: WinPath::new(format!(r"C:\Users\user\Desktop\{number}.lnk")),
            target: WinPath::new(r"C:\chrome.exe"),
            arguments: String::new(),
            scope: UserScope::Machine,
        }
    }

    fn in_turns(found: Vec<BrowserShortcut>, more: bool) -> Reading {
        let mut read = reading(Place::Shortcuts, Items::Shortcuts(found));
        read.frozen = more;
        if more {
            let folder = r"C:\Users\user\Desktop".to_owned();
            read.turns.insert(folder, vec!["next.lnk".to_owned()]);
        }
        read
    }

    fn changes(events: Vec<EventKind>) -> Vec<Change> {
        events
            .into_iter()
            .filter_map(|kind| match kind {
                EventKind::Shortcut { change, .. } => Some(change),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn what_the_first_turns_find_was_there_and_what_later_ones_find_is_new() {
        let mut places = Places::default();
        let mut with = |found, more| changes(places.apply(in_turns(found, more)).events);
        assert_eq!(with(vec![numbered(0)], true), [Change::Present]);
        assert_eq!(with(vec![numbered(1)], true), [Change::Present]);
        // The turns are over.
        let mut last = in_turns(vec![numbered(2)], false);
        last.frozen = true;
        assert_eq!(changes(places.apply(last).events), [Change::Present]);
        let mut with = |found, more| changes(places.apply(in_turns(found, more)).events);
        let found = vec![numbered(2), numbered(3)];
        assert_eq!(with(found, true), [Change::Added]);
    }

    #[test]
    fn a_known_shortcut_that_is_gone_is_removed_while_turns_are_left() {
        let mut places = Places::default();
        places.apply(in_turns(vec![numbered(0), numbered(1)], true));
        let mut read = in_turns(Vec::new(), true);
        read.missing = vec![numbered(0).path.text];
        assert_eq!(changes(places.apply(read).events), [Change::Removed]);
    }

    #[test]
    fn a_shortcut_is_told_apart_with_a_key_nobody_knows() {
        let item = BrowserShortcut {
            scope: UserScope::Machine,
            path: WinPath::new(r"C:\Users\user\a.lnk"),
            target: WinPath::new(r"C:\Users\user\a.exe"),
            arguments: "--a".to_owned(),
        };
        let mut plain = std::hash::DefaultHasher::new();
        std::hash::Hash::hash(&item.path.text.to_lowercase(), &mut plain);
        std::hash::Hash::hash(&item.target.text, &mut plain);
        std::hash::Hash::hash(&item.arguments, &mut plain);
        assert_ne!(digest(&item), std::hash::Hasher::finish(&plain));
    }

    #[test]
    fn one_forgotten_as_soon_as_it_is_back_stays_told() {
        let mut places = Places::default();
        let all: Vec<BrowserShortcut> = (0..3 * MAX_KNOWN_SHORTCUTS).map(numbered).collect();
        places.apply(in_turns(all.clone(), true));
        places.first_turns.clear();
        // Back, and forgotten again by the same reading.
        places.apply(in_turns(all, true));
        let events = places.apply(in_turns(vec![numbered(0)], true)).events;
        assert_eq!(changes(events), [Change::Present]);
    }

    #[test]
    fn what_was_learnt_later_is_forgotten_before_the_first_inventory() {
        let mut places = Places::default();
        let first: Vec<BrowserShortcut> = (0..MAX_KNOWN_SHORTCUTS).map(numbered).collect();
        places.apply(in_turns(first.clone(), true));
        places.first_turns.clear();
        for number in [2000, 2001] {
            let events = places.apply(in_turns(vec![numbered(number)], true)).events;
            assert_eq!(changes(events), [Change::Added]);
        }
        let known = places.shortcuts.items();
        assert!(known.contains(&numbered(2001)) && !known.contains(&numbered(2000)));
        let of_first = first.iter().filter(|item| known.contains(item)).count();
        assert_eq!(of_first, MAX_KNOWN_SHORTCUTS - 1);
    }

    #[test]
    fn a_shortcut_forgotten_for_want_of_room_is_not_new_again() {
        let mut places = Places::default();
        places.apply(in_turns(vec![numbered(5000)], true));
        for turn in 0..8 {
            let found = (0..200).map(|n| numbered(turn * 200 + n)).collect();
            places.apply(in_turns(found, true));
        }
        places.first_turns.clear();
        assert!(!places.shortcuts.items().contains(&numbered(5000)));
        let events = places.apply(in_turns(vec![numbered(5000)], true)).events;
        assert_eq!(changes(events), [Change::Present]);
    }

    #[test]
    fn names_past_the_room_do_not_start_a_round_over() {
        let mut places = Places::default();
        places.apply(in_turns(vec![numbered(0)], true));
        let env = Variables::default();
        let mut request = places.request(Place::Shortcuts, None, &env);
        request.covers(1);
        assert!(!request.turns.is_empty());
        assert_eq!(request.round, 0);
        places.apply(in_turns(Vec::new(), false));
        let mut request = places.request(Place::Shortcuts, None, &env);
        request.covers(1);
        assert_eq!(request.round, 1);
    }

    #[test]
    fn a_notified_shortcut_is_new_even_in_the_first_turns() {
        let mut places = Places::default();
        places.apply(in_turns(vec![numbered(0)], true));
        let mut read = in_turns(vec![numbered(1)], true);
        read.changed = vec!["1.lnk".to_owned()];
        assert_eq!(changes(places.apply(read).events), [Change::Added]);
    }

    #[test]
    fn turns_do_not_make_what_is_known_grow_without_end() {
        let mut places = Places::default();
        for turn in 0..8 {
            let found = (0..200).map(|n| numbered(turn * 200 + n)).collect();
            places.apply(in_turns(found, true));
        }
        let known = places.shortcuts.items();
        assert_eq!(known.len(), MAX_KNOWN_SHORTCUTS);
        assert_eq!(known.last(), Some(&numbered(1599)));
    }

    #[test]
    fn a_scope_read_in_part_is_listed_once_it_is_read_whole() {
        let mut places = Places::default();
        let mut with = |frozen| {
            let mut read = reading(Place::Shortcuts, Items::Shortcuts(Vec::new()));
            read.frozen = frozen;
            places.apply(read).listed
        };
        assert!(!with(true));
        assert!(with(false));
        assert!(!with(false));
    }

    #[test]
    fn what_appears_after_a_folder_moved_and_no_folder_had_is_new() {
        let shortcut = |path: &str, arguments: &str| BrowserShortcut {
            path: WinPath::new(path),
            target: WinPath::new(r"C:\chrome.exe"),
            arguments: arguments.to_owned(),
            scope: UserScope::Machine,
        };
        let mut places = Places::default();
        let mut with = |desktop: &str, found: Vec<BrowserShortcut>| {
            let mut read = reading(Place::Shortcuts, Items::Shortcuts(found));
            read.folders = Some(shortcuts::UserFolders::at(desktop));
            places.apply(read).events
        };
        with(r"C:\a", vec![shortcut(r"C:\a\x.lnk", "")]);
        let found = vec![
            shortcut(r"C:\b\x.lnk", ""),
            shortcut(r"C:\b\y.lnk", "--load-extension=c"),
        ];
        let new: Vec<String> = with(r"C:\b", found)
            .into_iter()
            .filter_map(|kind| match kind {
                EventKind::Shortcut {
                    change: Change::Added,
                    shortcut,
                    ..
                } => Some(shortcut.path.text),
                _ => None,
            })
            .collect();
        assert_eq!(new, [r"C:\b\y.lnk"]);
    }

    #[test]
    fn policy_extensions_are_said_again_when_the_pc_becomes_managed() {
        let item = |id: &str, source| BrowserExtension {
            browser: tripwarden_core::Browser::Chrome,
            id: id.to_owned(),
            source,
            update_url: None,
            scope: UserScope::Machine,
        };
        let found = || {
            vec![
                item("a", ExtensionSource::Policy),
                item("b", ExtensionSource::Registry),
            ]
        };
        let mut places = Places::default();
        let mut with = |managed| {
            let mut read = reading(Place::Extensions, Items::Extensions(found()));
            read.managed = managed;
            places.apply(read)
        };
        let first = with(Some(Some(false)));
        assert!(first.listed);
        assert_eq!(first.events.len(), 2);
        assert_eq!(with(None).events, []);
        assert_eq!(with(Some(Some(false))).events, []);
        let again = with(Some(Some(true))).events;
        assert!(matches!(
            &again[..],
            [EventKind::BrowserExtension {
                change: Change::Present,
                managed: Some(true),
                extension: BrowserExtension {
                    source: ExtensionSource::Policy,
                    ..
                },
                ..
            }]
        ));
    }

    #[test]
    fn shortcuts_of_a_folder_that_moved_were_there_before() {
        let shortcut = |path: &str| BrowserShortcut {
            path: WinPath::new(path),
            target: WinPath::new(r"C:\chrome.exe"),
            arguments: String::new(),
            scope: UserScope::Machine,
        };
        let mut places = Places::default();
        let mut with = |desktop: &str, path: &str| {
            let found = Items::Shortcuts(vec![shortcut(path)]);
            let mut read = reading(Place::Shortcuts, found);
            read.folders = Some(shortcuts::UserFolders::at(desktop));
            places.apply(read).events
        };
        with(r"C:\a", r"C:\a\x.lnk");
        let moved = with(r"C:\b", r"C:\b\x.lnk");
        let changes: Vec<Change> = moved
            .iter()
            .filter_map(|kind| match kind {
                EventKind::Shortcut { change, .. } => Some(*change),
                _ => None,
            })
            .collect();
        assert_eq!(changes, [Change::Removed, Change::Present]);
    }

    #[test]
    fn what_was_not_read_is_told_by_the_number_of_users() {
        let mut places = Places::default();
        for sid in ["S-1", "S-2"] {
            places.lost(Place::Proxy, &UserScope::User(sid.to_owned()));
        }
        assert_eq!(
            places.error(Place::Proxy).as_deref(),
            Some("2 users not fully read")
        );
        assert_eq!(places.failed(Place::Proxy).len(), 2);
        assert_eq!(places.error(Place::Hosts), None);
    }

    /// Only reads the system.
    #[test]
    fn every_place_of_this_pc_is_read() {
        let env = variables();
        let users = users(&env, &mut Inventory::default());
        let mut places = Places::default();
        for place in EVERY {
            let mut events = read_all(&mut places, place, &env, &users);
            // A folder read whole is said once, in case an earlier run told it.
            events.retain(|event| {
                !matches!(
                    event,
                    EventKind::FolderUnread {
                        change: Change::Removed,
                        ..
                    }
                )
            });
            assert_eq!(events.len(), places.present(place).len(), "{place:?}");
            assert_eq!(read_all(&mut places, place, &env, &users), [], "{place:?}");
        }
        assert!(!places.machine_targets(&env).is_empty());
    }

    /// Run by hand: how many of each are on this PC, without saying what they are.
    #[test]
    #[ignore = "a look at this PC"]
    fn counts_on_this_pc() {
        let env = variables();
        let users = users(&env, &mut Inventory::default());
        let mut places = Places::default();
        for place in EVERY {
            let begun = Instant::now();
            let events = read_all(&mut places, place, &env, &users);
            let took = begun.elapsed();
            let of_machine = |event: &EventKind| match event {
                EventKind::BrowserExtension { extension, .. } => {
                    extension.scope == UserScope::Machine
                }
                EventKind::Proxy { proxy, .. } => proxy.scope == UserScope::Machine,
                EventKind::Shortcut { shortcut, .. } => shortcut.scope == UserScope::Machine,
                _ => true,
            };
            let machine = events.iter().filter(|e| of_machine(e)).count();
            let failed = places.failed(place).len();
            println!(
                "{place:?}: {} (machine {machine}), not read {failed}, {took:?}",
                events.len()
            );
        }
        println!("users: {}, managed: {:?}", users.len(), places.managed);
    }
}
