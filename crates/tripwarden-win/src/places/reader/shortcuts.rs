//! The shortcuts of the browsers on the desktops, in the Start menu and pinned to the taskbar.
//! The folders of a user are theirs to fill: they are walked with limits, and each file is
//! opened without following links and read as bytes, never given to the shell. What a shortcut
//! starts is never looked at.

use std::collections::{BTreeMap, BinaryHeap, HashSet};
use std::fs::File;
use std::io;
use std::time::Instant;

use tripwarden_core::{BrowserShortcut, Unexamined, UserScope};
use windows_sys::Win32::Foundation::ERROR_MORE_DATA;
use windows_sys::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS};

use super::super::lnk;
use super::super::shortcuts::of_a_browser;
use super::{Failures, Request, folder, held, user_scope};
use crate::autostart::registry::{Key, Value};
use crate::autostart::{User, Variables};
use crate::places::Place;
use crate::watch::Target;
use crate::winpath::{canonical, patience};

/// Why the end of a folder was not reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Left {
    /// The time of the reading ran out.
    Slow,
    /// It holds more than one reading takes.
    Large,
    Held,
    Denied,
}

/// What an error that keeps a folder from being read says of it, if anything.
fn refusal(error: &io::Error) -> Option<Left> {
    match super::why(error) {
        Unexamined::Held => Some(Left::Held),
        _ if error.kind() == io::ErrorKind::PermissionDenied => Some(Left::Denied),
        _ => None,
    }
}

/// Most folders and shortcut files looked at, and shortcuts read, in each of the folders, so
/// that one folder does not take the room of another. Other files cost only their listing.
const MAX_ENTRIES: usize = 4000;
const MAX_FILES: usize = 1000;
/// Most shortcuts not known before that one reading of a folder takes, and most memory they
/// take: the next one goes on from there.
const MAX_KEPT: usize = 200;
const MAX_KEPT_BYTES: usize = 512 * 1024;
/// Most known shortcuts looked at again in one reading.
const MAX_KNOWN: usize = MAX_KEPT;
/// The longest configured folder taken: every path below it repeats it.
const MAX_FOLDER_PATH: usize = 4096;
/// How deep the Start menu is walked.
const MAX_DEPTH: usize = 6;

const SHELL_FOLDERS: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders";
const USER_SHELL_FOLDERS: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";

/// Where the next reading of a folder with more than one reading takes goes on: the names of
/// the entry it starts at, from that folder down.
pub(super) type Cursor = Vec<String>;
/// The cursors of the folders of one scope, by path.
pub(super) type Turns = BTreeMap<String, Cursor>;

/// Most changed files that are read by name.
pub(super) const MAX_CHANGED: usize = MAX_FILES;

/// What of one folder has been looked at.
#[derive(Default)]
struct Count {
    entries: usize,
    files: usize,
}

/// Where the shortcuts of one user are, as they have configured it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct UserFolders {
    desktop: Option<String>,
    start_menu: Option<String>,
}

#[cfg(test)]
impl UserFolders {
    pub(super) fn at(desktop: &str) -> Self {
        Self {
            desktop: Some(desktop.to_owned()),
            start_menu: None,
        }
    }
}

/// A folder to read, and whether what is below it too.
struct Folder {
    path: String,
    deep: bool,
}

#[derive(Default)]
pub(super) struct Gathered {
    pub found: Vec<BrowserShortcut>,
    /// Files and folders that could not be read.
    pub unread: Vec<String>,
    /// The folders that take more readings, with where each goes on.
    pub turns: Turns,
    /// Those folders, by why their end was not reached.
    pub partial: BTreeMap<String, Left>,
    /// The folders read from start to end at once.
    pub whole: Vec<String>,
    /// The files asked for by name that were read.
    pub changed: Vec<String>,
    /// Known shortcuts that are not there any more.
    pub missing: Vec<String>,
    /// There was more than is read or kept.
    pub cut: bool,
    /// A configured folder, or where they are configured, could not be read: nothing that was
    /// known is taken back.
    pub frozen: bool,
    pub folders: Option<UserFolders>,
}

/// The folders that the values `names` of a shell folders key give; `Ok(None)` without the
/// key, an error when it or one of them cannot be read.
fn configured(
    root: HKEY,
    path: &str,
    names: [&str; 2],
    env: &Variables,
) -> Result<Option<[Option<String>; 2]>, u32> {
    let Some(key) = Key::open(root, path)? else {
        return Ok(None);
    };
    let value = |name: &str| match key.value(name)? {
        Some(Value::Text(path)) => Ok(Some(env.expand(&path))),
        Some(Value::TooLarge) => Err(ERROR_MORE_DATA),
        _ => Ok(None),
    };
    Ok(Some([value(names[0])?, value(names[1])?]))
}

/// The folders to read for one user or the machine.
struct Listed {
    folders: Vec<Folder>,
    /// As configured, to remember.
    configured: UserFolders,
    /// Where they are configured could not be read.
    denied: bool,
}

fn machine_folders(env: &Variables) -> Listed {
    let names = ["Common Desktop", "Common Start Menu"];
    let found = configured(HKEY_LOCAL_MACHINE, SHELL_FOLDERS, names, env);
    let denied = found.is_err();
    let [desktop, start_menu] = found.ok().flatten().unwrap_or_default();
    let under =
        |variable: &str, below: &str| env.get(variable).map(|base| format!(r"{base}\{below}"));
    let desktop = desktop.or_else(|| under("PUBLIC", "Desktop"));
    let start_menu = start_menu.or_else(|| under("ProgramData", r"Microsoft\Windows\Start Menu"));
    Listed {
        folders: list(None, desktop, start_menu),
        configured: UserFolders::default(),
        denied,
    }
}

/// Whether the profile of `user` is one Windows keeps in its own folder for its services: no
/// one clicks a shortcut there.
fn of_a_service(user: &User, env: &Variables) -> bool {
    let profile = user.env.get("USERPROFILE");
    let windows = env.get("SystemRoot");
    profile
        .zip(windows)
        .is_some_and(|(profile, windows)| crate::changes::under(&canonical(&profile), &windows))
}

/// The folders of a user: as configured while their hive is loaded, then as `last` seen, else
/// those Windows makes in a profile.
fn folders_of(user: &User, last: Option<&UserFolders>) -> Listed {
    let mut folders = last.cloned().unwrap_or_default();
    let mut denied = false;
    if user.loaded {
        let path = format!(r"{}\{USER_SHELL_FOLDERS}", user.sid);
        match configured(HKEY_USERS, &path, ["Desktop", "Start Menu"], &user.env) {
            Ok(Some([desktop, start_menu])) => {
                folders = UserFolders {
                    desktop,
                    start_menu,
                };
            }
            Ok(None) => {}
            Err(_) => denied = true,
        }
    }
    let under = |variable: &str, below: &str| {
        user.env
            .get(variable)
            .map(|base| format!(r"{base}\{below}"))
    };
    let desktop = folders.desktop.clone();
    let desktop = desktop.or_else(|| under("USERPROFILE", "Desktop"));
    let start_menu = folders.start_menu.clone();
    let start_menu = start_menu.or_else(|| under("APPDATA", r"Microsoft\Windows\Start Menu"));
    let pinned = under(
        "APPDATA",
        r"Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar",
    );
    Listed {
        folders: list(pinned, desktop, start_menu),
        configured: folders,
        denied,
    }
}

/// The folders in the order they are read: what is clicked most first.
fn list(
    pinned: Option<String>,
    desktop: Option<String>,
    start_menu: Option<String>,
) -> Vec<Folder> {
    [(pinned, false), (desktop, false), (start_menu, true)]
        .into_iter()
        .filter_map(|(path, deep)| {
            let path = canonical(&path?);
            Some(Folder { path, deep })
        })
        .collect()
}

/// Whether `path` is a place of the system named as a folder of shortcuts: the root of a
/// drive, or in the folder of Windows or of the programs. Reading it would take all the time.
fn refused(path: &str, env: &Variables) -> bool {
    let path = path.trim_end_matches('\\');
    path.len() <= 2
        || path.len() > MAX_FOLDER_PATH
        || ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)"]
            .iter()
            .filter_map(|variable| env.get(variable))
            .any(|base| crate::changes::under(path, &base))
}

pub(super) fn read(request: &Request, deadline: Instant, failures: &mut Failures) -> Gathered {
    let (scope, env, listed) = match &request.user {
        None => (
            UserScope::Machine,
            &request.env,
            machine_folders(&request.env),
        ),
        Some(user) => {
            let mut listed = folders_of(user, request.folders.as_ref());
            if of_a_service(user, &request.env) {
                listed.folders.clear();
            }
            (user_scope(&user.sid), &user.env, listed)
        }
    };
    let mut frozen = listed.denied;
    if listed.denied {
        failures.add("shell folders", "not read");
    }
    // Folders that were not read say nothing of where they are now.
    let configured = (request.user.is_some() && !listed.denied).then_some(listed.configured);
    let folders: Vec<Folder> = listed
        .folders
        .into_iter()
        .enumerate()
        .filter(|(index, folder)| {
            let refused = refused(&folder.path, &request.env);
            if refused {
                frozen = true;
                failures.add(&format!("folder {index}"), "a folder of the system");
            }
            !refused
        })
        .map(|(_, folder)| folder)
        .collect();
    let told = |path: &str| request.told.contains(&path.to_lowercase());
    let mut walk = Walk::new(&scope, env, &told, deadline);
    let turns = walk.all(&folders, &request.turns, &request.changed, &request.first);
    let found = walk.kept();
    for path in &walk.unread {
        failures.add(path, "not read");
    }
    Gathered {
        found,
        partial: walk.partial,
        whole: walk.whole,
        unread: walk.unread,
        turns,
        changed: walk.changed,
        missing: walk.missing,
        cut: walk.cut,
        frozen: frozen || walk.frozen,
        folders: configured,
    }
}

struct Walk<'a> {
    scope: &'a UserScope,
    env: &'a Variables,
    told: &'a dyn Fn(&str) -> bool,
    deadline: Instant,
    /// For the files read one after the other: many held ones must not add up. Each folder
    /// and each list of files has one of its own, so that none spends another's.
    scan: patience::Scan,
    found: Vec<BrowserShortcut>,
    changed: Vec<String>,
    missing: Vec<String>,
    /// Those not known before found in the folder being walked, and the memory they take.
    fresh: usize,
    fresh_bytes: usize,
    /// Read already, by lowercase path.
    done: HashSet<String>,
    unread: Vec<String>,
    /// Most of each folder looked at and read in one reading.
    most_entries: usize,
    most_files: usize,
    most_kept: usize,
    cut: bool,
    /// A configured folder could not be read.
    frozen: bool,
    partial: BTreeMap<String, Left>,
    whole: Vec<String>,
    /// Why the folder being walked was left before its end, when that is worth telling.
    why: Option<Left>,
}

fn is_link_file(name: &str) -> bool {
    name.rsplit_once('.')
        .is_some_and(|(_, extension)| extension.eq_ignore_ascii_case("lnk"))
}

/// The path of a program as a shortcut names it. The disk is not asked about it: it is
/// whatever its writer says, and may hold the one who asks for ever.
fn expanded(env: &Variables, target: &str) -> String {
    canonical(&env.expand(target))
}

impl<'a> Walk<'a> {
    fn new(
        scope: &'a UserScope,
        env: &'a Variables,
        told: &'a dyn Fn(&str) -> bool,
        deadline: Instant,
    ) -> Self {
        Self {
            scope,
            env,
            told,
            deadline,
            scan: patience::Scan::default(),
            found: Vec::new(),
            changed: Vec::new(),
            missing: Vec::new(),
            fresh: 0,
            fresh_bytes: 0,
            done: HashSet::new(),
            unread: Vec::new(),
            most_entries: MAX_ENTRIES,
            most_files: MAX_FILES,
            most_kept: MAX_KEPT,
            cut: false,
            frozen: false,
            partial: BTreeMap::new(),
            whole: Vec::new(),
            why: None,
        }
    }

    fn out_of_time(&self) -> bool {
        self.scan.spent() || Instant::now() >= self.deadline
    }

    /// One reading of `folders`: the files `changed` names, whose turn may be far; a turn of
    /// each folder; then those `known`, to see what has become of them.
    fn all(
        &mut self,
        folders: &[Folder],
        turns: &Turns,
        changed: &[String],
        known: &[String],
    ) -> Turns {
        self.named(folders, changed);
        let mut next = Turns::new();
        for folder in folders {
            let from = turns.get(&folder.path).map_or(&[][..], Vec::as_slice);
            self.scan = patience::Scan::default();
            let at_the_start = from.is_empty();
            let left = self.folder(folder, from);
            if left.is_some() || self.unread.contains(&folder.path) {
                if let Some(why) = self.why {
                    self.partial.insert(folder.path.clone(), why);
                }
            } else if at_the_start {
                // The end of a round says nothing of a folder larger than one reading.
                self.whole.push(folder.path.clone());
            }
            if let Some(cursor) = left {
                next.insert(folder.path.clone(), cursor);
            }
        }
        self.scan = patience::Scan::default();
        for path in known.iter().take(MAX_KNOWN) {
            if folders
                .iter()
                .any(|folder| crate::changes::under(path, &folder.path))
                && !self.done.contains(&path.to_lowercase())
                && !self.out_of_time()
                && self.file(path, || held::file(path))
            {
                self.missing.push(path.clone());
            }
        }
        next
    }

    /// Reads the files named `changed` below a folder, as its watch names them.
    fn named(&mut self, folders: &[Folder], changed: &[String]) {
        for name in changed.iter().take(MAX_CHANGED) {
            // What there is no time for stays to be read.
            let mut read = true;
            for folder in folders {
                if folder.deep || !name.contains('\\') {
                    if self.out_of_time() {
                        read = false;
                        continue;
                    }
                    let path = format!(r"{}\{name}", folder.path.trim_end_matches('\\'));
                    if !self.done.contains(&path.to_lowercase()) {
                        self.file(&path, || held::file(&path));
                    }
                }
            }
            if read {
                self.changed.push(name.clone());
            }
        }
    }

    /// Reads from `from` on, and says where the next reading goes on when this one does not
    /// reach the end. Entries are taken in the order of their names, whatever the order they
    /// are listed in, so that each one has its turn.
    fn folder(&mut self, folder: &Folder, from: &[String]) -> Option<Cursor> {
        // What comes before is not looked at now: nothing that was known is taken back.
        self.cut |= !from.is_empty();
        self.why = None;
        if self.out_of_time() {
            self.why = Some(Left::Slow);
            self.cut = true;
            return Some(from.to_vec());
        }
        match held::folder(&folder.path) {
            Ok(opened) => {
                let mut count = Count::default();
                (self.fresh, self.fresh_bytes) = (0, 0);
                let next = self.directory(folder.deep, &opened, &folder.path, 0, from, &mut count);
                self.cut |= next.is_some();
                next
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            // A folder on the network, missing its drive or behind a link is not watched, and
            // the status says so: that is no news of a folder that someone keeps from us.
            Err(error) => {
                self.why = refusal(&error);
                self.frozen = true;
                self.unread.push(folder.path.clone());
                (!from.is_empty()).then(|| from.to_vec())
            }
        }
    }

    /// [`Self::folder`] for the open directory at `path`, `depth` below the folder.
    fn directory(
        &mut self,
        deep: bool,
        opened: &File,
        path: &str,
        depth: usize,
        from: &[String],
        count: &mut Count,
    ) -> Option<Cursor> {
        // As NTFS orders names, and then letter by letter where it takes two as different.
        let order = |name: &str| (name.to_uppercase(), name.to_owned());
        let start = from.first().map(|name| order(name));
        // The first entries in order, one more than can be looked at so as to know the next.
        let most = self.most_entries.saturating_sub(count.entries) + 1;
        let mut first = BinaryHeap::new();
        let mut late = false;
        let listed = held::entries(opened, |name, is_folder| {
            if Instant::now() >= self.deadline {
                self.cut = true;
                late = true;
                return false;
            }
            let taken = if is_folder {
                deep && depth < MAX_DEPTH
            } else {
                is_link_file(&name)
            };
            if taken {
                let (upper, name) = order(&name);
                let entry = (upper, name, is_folder);
                let before = start
                    .as_ref()
                    .is_some_and(|(upper, name)| (&entry.0, &entry.1) < (upper, name));
                if !before {
                    first.push(entry);
                    if first.len() > most {
                        first.pop();
                    }
                }
            }
            true
        });
        if let Err(error) = listed {
            self.frozen |= depth == 0;
            self.unread.push(path.to_owned());
            if depth == 0 {
                self.why = refusal(&error);
            }
        }
        // The names that were not listed may come before those that were.
        if late {
            self.why = Some(Left::Slow);
            return Some(from.to_vec());
        }
        for (_, name, is_folder) in first.into_sorted_vec() {
            let rest = match from.split_first() {
                Some((at, rest)) if *at == name => rest,
                _ => &[],
            };
            let late = self.out_of_time();
            if late
                || count.entries >= self.most_entries
                || (!is_folder
                    && (count.files >= self.most_files
                        || self.fresh >= self.most_kept
                        || self.fresh_bytes >= MAX_KEPT_BYTES))
            {
                self.why = Some(if late { Left::Slow } else { Left::Large });
                return Some([&[name], rest].concat());
            }
            count.entries += 1;
            let below = format!(r"{}\{name}", path.trim_end_matches('\\'));
            // Not valid UTF-16: it cannot be opened by what it was turned into.
            if name.contains(char::REPLACEMENT_CHARACTER) {
                self.unread.push(below);
            } else if is_folder {
                match held::subfolder(opened, &name) {
                    Ok(inner) => {
                        let next = self.directory(deep, &inner, &below, depth + 1, rest, count);
                        if let Some(next) = next {
                            return Some([vec![name], next].concat());
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    // A link found on the way down is not part of the folder: Windows has its
                    // own.
                    Err(error) if error.kind() == io::ErrorKind::Unsupported => {}
                    Err(_) => self.unread.push(below),
                }
            } else if !self.done.contains(&below.to_lowercase()) {
                count.files += 1;
                self.file(&below, || held::file_in(opened, &name));
            }
        }
        None
    }

    /// Reads the shortcut at `path`, which `open` opens.
    /// Says whether there is nothing there.
    fn file(&mut self, path: &str, open: impl FnOnce() -> io::Result<File>) -> bool {
        self.done.insert(path.to_lowercase());
        let read = self.scan.file(|| {
            let mut file = open()?;
            patience::bounded(|| lnk::parse(&mut file))
        });
        match read {
            Ok(Some(link)) => {
                let folder = path.rsplit_once('\\').map_or(path, |(folder, _)| folder);
                let expand = |target: &str| expanded(self.env, target);
                let told = (self.told)(path);
                let found = of_a_browser(&link, path, folder, self.scope, told, expand);
                if let Some(found) = found {
                    self.keep(found);
                }
            }
            Ok(None) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return true,
            Err(_) => self.unread.push(path.to_owned()),
        }
        false
    }

    /// What is known already takes no room from what is not.
    fn keep(&mut self, found: BrowserShortcut) {
        if !(self.told)(&found.path.text) {
            self.fresh += 1;
            self.fresh_bytes += size(&found);
        }
        self.found.push(found);
    }

    fn kept(&mut self) -> Vec<BrowserShortcut> {
        std::mem::take(&mut self.found)
    }
}

fn size(found: &BrowserShortcut) -> usize {
    found.path.text.len() + found.target.text.len() + found.arguments.len()
}

/// The folders to watch. Only their names are looked at: watching them is what opens them.
fn targets(folders: Vec<Folder>, env: &Variables) -> Vec<(Place, Target)> {
    folders
        .into_iter()
        .filter(|item| !item.path.starts_with(r"\\") && !refused(&item.path, env))
        .map(|item| (Place::Shortcuts, folder(item.path, item.deep)))
        .collect()
}

pub(super) fn machine_targets(env: &Variables) -> Vec<(Place, Target)> {
    targets(machine_folders(env).folders, env)
}

pub(super) fn user_targets(
    user: &User,
    env: &Variables,
    last: Option<&UserFolders>,
) -> Vec<(Place, Target)> {
    if of_a_service(user, env) {
        return Vec::new();
    }
    targets(folders_of(user, last).folders, env)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use super::*;
    use crate::autostart::com::{Com, create_shortcut};
    use crate::file_facts::long_path;
    use crate::winpath::oplock::{Oplock, held};

    fn temp(name: &str) -> PathBuf {
        let temp = long_path(std::env::temp_dir().to_string_lossy().into_owned());
        let root = Path::new(&temp).join(format!("tripwarden-{name}-{}", std::process::id()));
        std::fs::create_dir_all(root.join("sub")).expect("create folder");
        root
    }

    fn walked(root: &Path, deep: bool) -> (Vec<BrowserShortcut>, Vec<String>) {
        let env = Variables::default();
        let folder = Folder {
            path: root.to_string_lossy().into_owned(),
            deep,
        };
        let deadline = Instant::now() + Duration::from_secs(60);
        let told = |_: &str| false;
        let mut walk = Walk::new(&UserScope::Machine, &env, &told, deadline);
        walk.folder(&folder, &[]);
        (walk.kept(), walk.unread)
    }

    /// Readings in turns of at most `entries` and `files` each, until one finds the shortcut
    /// to the program; how many it took.
    fn readings_until_found(root: &Path, entries: usize, files: usize) -> usize {
        let env = Variables::default();
        let folder = Folder {
            path: root.to_string_lossy().into_owned(),
            deep: true,
        };
        let told = |_: &str| false;
        let mut from = Cursor::new();
        for reading in 1..=20 {
            let deadline = Instant::now() + Duration::from_secs(60);
            let mut walk = Walk::new(&UserScope::Machine, &env, &told, deadline);
            (walk.most_entries, walk.most_files) = (entries, files);
            let next = walk.folder(&folder, &from);
            // A part of the folder says nothing of what is gone from the rest.
            assert_eq!(walk.cut, next.is_some() || !from.is_empty());
            if !walk.kept().is_empty() {
                return reading;
            }
            from = next.unwrap_or_default();
        }
        panic!("never found");
    }

    /// `count` shortcuts to a browser in `root`, and their paths in the order of the turns.
    fn browser_shortcuts(root: &Path, count: usize) -> Vec<String> {
        let browser = root.join("chrome.exe");
        std::fs::write(&browser, b"x").expect("write program");
        let _com = Com::start();
        (0..count)
            .map(|number| {
                let link = root.join(format!("s{number:03}.lnk"));
                create_shortcut(&link, &browser, "--profile-directory=x").expect("create");
                link.to_string_lossy().into_owned()
            })
            .collect()
    }

    fn at_the_top(root: &Path) -> [Folder; 1] {
        [Folder {
            path: root.to_string_lossy().into_owned(),
            deep: false,
        }]
    }

    fn one_reading(
        root: &Path,
        most_kept: usize,
        turns: &Turns,
        changed: &[String],
        known: &[String],
    ) -> (Vec<String>, Turns) {
        let env = Variables::default();
        let told = |path: &str| known.iter().any(|known| known == path);
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut walk = Walk::new(&UserScope::Machine, &env, &told, deadline);
        walk.most_kept = most_kept;
        let next = walk.all(&at_the_top(root), turns, changed, known);
        let found = walk.kept().into_iter().map(|found| found.path.text);
        (found.collect(), next)
    }

    #[test]
    fn a_folder_left_before_its_end_is_told_until_it_is_read_to_it() {
        let root = temp("left");
        browser_shortcuts(&root, 3);
        let (env, told) = (Variables::default(), |_: &str| false);
        let deadline = Instant::now() + Duration::from_secs(60);
        let top = at_the_top(&root);
        let mut walk = Walk::new(&UserScope::Machine, &env, &told, deadline);
        walk.most_files = 2;
        let next = walk.all(&top, &Turns::new(), &[], &[]);
        let path = top[0].path.clone();
        assert_eq!(walk.partial.get(&path), Some(&Left::Large));
        assert!(walk.whole.is_empty());
        let mut walk = Walk::new(&UserScope::Machine, &env, &told, deadline);
        walk.most_files = 2;
        walk.all(&top, &next, &[], &[]);
        // The round has ended, but the folder is still more than one reading takes.
        assert!(walk.partial.is_empty() && walk.whole.is_empty());
        let mut walk = Walk::new(&UserScope::Machine, &env, &told, deadline);
        walk.all(&top, &Turns::new(), &[], &[]);
        assert_eq!(walk.whole, [path]);
        std::fs::remove_dir_all(&root).expect("remove the folder");
    }

    #[test]
    fn a_folder_that_is_never_watched_is_not_one_left_before_its_end() {
        let root = temp("not-watched");
        let real = root.join("real");
        std::fs::create_dir_all(&real).expect("folder");
        let link = root.join("link");
        let made = std::process::Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J"])
            .args([&link, &real])
            .output()
            .expect("mklink");
        assert!(made.status.success(), "{made:?}");
        let (env, told) = (Variables::default(), |_: &str| false);
        let deadline = Instant::now() + Duration::from_secs(60);
        for path in [link.as_path(), Path::new(r"\\server\share\Desktop")] {
            let folders = at_the_top(path);
            let mut walk = Walk::new(&UserScope::Machine, &env, &told, deadline);
            walk.all(&folders, &Turns::new(), &[], &[]);
            assert!(walk.partial.is_empty(), "{path:?}");
            // The status still says that it is not read.
            assert_eq!(walk.unread, [folders[0].path.clone()]);
            assert!(walk.whole.is_empty());
        }
        std::fs::remove_dir(&link).expect("remove the link");
        std::fs::remove_dir_all(&root).expect("remove the folders");
    }

    #[test]
    fn a_listing_cut_by_the_time_is_not_a_folder_read_whole() {
        let root = temp("cut-listing");
        browser_shortcuts(&root, 1);
        let (env, told) = (Variables::default(), |_: &str| false);
        let path = at_the_top(&root)[0].path.clone();
        let opened = held::folder(&path).expect("open");
        let mut walk = Walk::new(&UserScope::Machine, &env, &told, Instant::now());
        let next = walk.directory(false, &opened, &path, 0, &[], &mut Count::default());
        drop(opened);
        std::fs::remove_dir_all(&root).expect("remove the folder");
        assert_eq!((next, walk.why), (Some(Vec::new()), Some(Left::Slow)));
    }

    #[test]
    fn a_held_known_shortcut_does_not_keep_the_turns_from_going_on() {
        let root = temp("held-known");
        let paths = browser_shortcuts(&root, 3);
        let lock = Oplock::file(Path::new(&paths[0]));
        let first = [paths[0].clone()];
        let turns = Turns::from([(at_the_top(&root)[0].path.clone(), vec!["s001.lnk".into()])]);
        let (found, next) = held(lock, Duration::from_secs(60), || {
            one_reading(&root, MAX_KEPT, &turns, &[], &first)
        });
        std::fs::remove_dir_all(&root).expect("remove folder");
        assert_eq!(found, paths[1..]);
        assert!(next.is_empty());
    }

    #[test]
    fn what_there_is_no_room_for_is_found_at_the_next_turn() {
        let root = temp("room");
        let paths = browser_shortcuts(&root, 5);
        let (found, turns) = one_reading(&root, 2, &Turns::new(), &[], &[]);
        assert_eq!(found, paths[..2]);
        let (found, turns) = one_reading(&root, 2, &turns, &[], &[]);
        assert_eq!(found, paths[2..4]);
        let (found, turns) = one_reading(&root, 2, &turns, &[], &[]);
        assert_eq!(found, paths[4..]);
        assert!(turns.is_empty());
        // Those already known take no room from a new one.
        let (found, turns) = one_reading(&root, 2, &Turns::new(), &[], &paths[..4]);
        std::fs::remove_dir_all(&root).expect("remove folder");
        assert!(found.contains(&paths[4]) && found.len() == 5);
        assert!(turns.is_empty());
    }

    #[test]
    fn a_known_shortcut_that_is_not_there_is_said_missing() {
        let root = temp("missing");
        let gone = root.join("gone.lnk").to_string_lossy().into_owned();
        let env = Variables::default();
        let told = |_: &str| true;
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut walk = Walk::new(&UserScope::Machine, &env, &told, deadline);
        walk.all(
            &at_the_top(&root),
            &Turns::new(),
            &[],
            std::slice::from_ref(&gone),
        );
        std::fs::remove_dir_all(&root).expect("remove folder");
        assert_eq!(walk.missing, [gone]);
    }

    #[test]
    fn a_changed_file_is_read_whatever_the_turn() {
        let root = temp("changed");
        let paths = browser_shortcuts(&root, 3);
        let turns = Turns::from([(at_the_top(&root)[0].path.clone(), vec!["s002.lnk".into()])]);
        let changed = ["s000.lnk".to_owned()];
        let (found, _) = one_reading(&root, MAX_KEPT, &turns, &changed, &[]);
        std::fs::remove_dir_all(&root).expect("remove folder");
        assert_eq!(found, [paths[0].clone(), paths[2].clone()]);
    }

    #[test]
    fn a_folder_with_too_many_entries_is_read_in_turns() {
        let root = temp("turns");
        let browser = root.join("chrome.exe");
        std::fs::write(&browser, b"x").expect("write program");
        for number in 0..9 {
            std::fs::write(root.join(format!("A{number}.lnk")), b"").expect("write");
            std::fs::create_dir(root.join(format!("b{number}"))).expect("create folder");
            std::fs::write(root.join("sub").join(format!("c{number}.lnk")), b"").expect("write");
        }
        {
            let _com = Com::start();
            let link = root.join("sub").join("z.lnk");
            create_shortcut(&link, &browser, "--profile-directory=x").expect("create");
        }
        // 9 empty files and 9 empty folders, then the folder with 9 more before the real one;
        // going back into a folder takes an entry again.
        let few_files = readings_until_found(&root, 100, 4);
        let few_entries = readings_until_found(&root, 5, 100);
        let all = readings_until_found(&root, 100, 100);
        std::fs::remove_dir_all(&root).expect("remove folder");
        assert_eq!((few_files, few_entries, all), (5, 7, 1));
    }

    #[test]
    fn the_shortcuts_of_browsers_in_a_folder_are_read() {
        let root = temp("lnk");
        let browser = root.join("chrome.exe");
        std::fs::write(&browser, b"x").expect("write program");
        std::fs::write(root.join("sub").join("broken.lnk"), b"no").expect("write");
        {
            let _com = Com::start();
            let link = root.join("sub").join("a.lnk");
            create_shortcut(&link, &browser, "--profile-directory=x").expect("create");
            create_shortcut(&root.join("b.lnk"), &root.join("sub"), "").expect("create");
        }
        let top = walked(&root, false);
        let all = walked(&root, true);
        std::fs::remove_dir_all(&root).expect("remove folder");
        assert!(top.0.is_empty());
        let (found, unread) = all;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].arguments, "--profile-directory=x");
        assert!(
            found[0]
                .target
                .text
                .eq_ignore_ascii_case(&browser.to_string_lossy()),
            "{}",
            found[0].target.text
        );
        assert!(unread.is_empty());
    }

    #[test]
    fn a_held_folder_or_shortcut_is_left_unread_in_bounded_time() {
        let root = temp("held-lnk");
        let held_file = root.join("a.lnk");
        std::fs::write(&held_file, b"no").expect("write");
        std::fs::write(root.join("sub").join("b.lnk"), b"no").expect("write");
        let limit = Duration::from_secs(60);
        let lock = Oplock::file(&held_file);
        let (_, unread) = held(lock, limit, || walked(&root, true));
        assert_eq!(unread, [held_file.to_string_lossy()]);
        let lock = Oplock::closed_folder(&root.join("sub"));
        let (_, unread) = held(lock, limit, || walked(&root, true));
        assert_eq!(unread, [root.join("sub").to_string_lossy()]);
        std::fs::remove_dir_all(&root).expect("remove folder");
    }

    #[test]
    fn a_junction_on_the_way_is_not_followed() {
        let root = temp("junction");
        let link = root.join("sub").join("there");
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(std::env::temp_dir())
            .output()
            .expect("run mklink");
        assert!(made.status.success());
        let through = walked(&link, true);
        std::fs::remove_dir(&link).expect("remove junction");
        std::fs::remove_dir_all(&root).expect("remove folder");
        assert_eq!(through.1, [link.to_string_lossy()]);
    }

    #[test]
    fn folders_of_the_system_are_not_folders_of_shortcuts() {
        let env = crate::autostart::variables();
        let windows = env.get("SystemRoot").expect("Windows");
        assert!(refused(r"D:\", &env));
        assert!(refused(&format!(r"{windows}\System32"), &env));
        assert!(!refused(r"C:\Users\a\Desktop", &env));
    }

    #[test]
    fn only_shortcuts_and_folders_count_in_a_folder() {
        let root = temp("decoy-files");
        for n in 0..=MAX_ENTRIES {
            std::fs::write(root.join(format!("a{n}.txt")), b"").expect("write");
        }
        let bytes = lnk::tests::shortcut(&[], r"C:\chrome.exe", "-x", "");
        std::fs::write(root.join("z.lnk"), bytes).expect("write");
        let (found, _) = walked(&root, false);
        std::fs::remove_dir_all(&root).expect("remove folder");
        assert_eq!(found.len(), 1);
    }

    #[test]
    fn a_name_that_is_not_valid_text_is_not_read() {
        use std::os::windows::ffi::OsStringExt;
        let root = temp("bad-name");
        let name: Vec<u16> = [0xD800].into_iter().chain(".lnk".encode_utf16()).collect();
        let file = root.join(std::ffi::OsString::from_wide(&name));
        std::fs::write(&file, b"no").expect("write");
        let (_, unread) = walked(&root, false);
        std::fs::remove_dir_all(&root).expect("remove folder");
        assert_eq!(unread.len(), 1);
    }

    #[test]
    fn a_folder_that_cannot_be_read_keeps_what_was_known() {
        let root = temp("frozen");
        let file = root.join("a-file");
        std::fs::write(&file, b"x").expect("write");
        let env = crate::autostart::variables();
        let windows = env.get("SystemRoot").expect("Windows");
        for desktop in [windows.as_str(), &file.to_string_lossy()] {
            let mut user_env = env.clone();
            user_env.set("USERPROFILE", root.to_string_lossy().into_owned());
            user_env.set("APPDATA", root.to_string_lossy().into_owned());
            let user = User {
                sid: "S-1-5-21-0-0-0-1".to_owned(),
                loaded: false,
                env: user_env,
                startup: None,
            };
            let mut request =
                super::super::Places::default().request(Place::Shortcuts, Some(&user), &env);
            request.folders = Some(UserFolders::at(desktop));
            let reading = super::super::read(request);
            assert!(reading.frozen, "{desktop}");
        }
        std::fs::remove_dir_all(&root).expect("remove folder");
    }

    #[test]
    #[ignore = "a measurement: run by hand"]
    fn cost_of_one_reading_of_a_thousand_shortcuts() {
        let root = temp("cost");
        let arguments = "--profile-directory=Default --app=https://a.example/page";
        let bytes = lnk::tests::shortcut(&[], r"C:\p\chrome.exe", arguments, "");
        for n in 0..MAX_FILES {
            std::fs::write(root.join(format!("{n}.lnk")), &bytes).expect("write");
        }
        // The processor time comes in steps of some milliseconds: many readings are averaged.
        const READINGS: u32 = 20;
        let used = super::super::thread_cpu();
        let start = Instant::now();
        for _ in 0..READINGS {
            let (found, unread) = walked(&root, false);
            assert!(!found.is_empty() && unread.is_empty());
        }
        let elapsed = start.elapsed() / READINGS;
        let cost = super::super::thread_cpu().saturating_sub(used) / READINGS;
        std::fs::remove_dir_all(&root).expect("remove folder");
        // The rest of a scope: a hundred times the cost, at least 5 s, at most 1 minute.
        let rest = (cost * 100).clamp(Duration::from_secs(5), Duration::from_secs(60));
        let share = 100.0 * cost.as_secs_f64() / (rest + elapsed).as_secs_f64();
        println!("processor {cost:?}, elapsed {elapsed:?}, rest {rest:?}, {share:.2}% of a core");
        assert!(share <= 1.0);
    }

    /// Only reads the system.
    #[test]
    fn a_held_reading_costs_only_the_processor_time_it_took() {
        let root = temp("held-cost");
        let file = root.join("a.lnk");
        std::fs::write(&file, b"no").expect("write");
        let env = crate::autostart::variables();
        let mut user_env = env.clone();
        user_env.set("USERPROFILE", root.to_string_lossy().into_owned());
        user_env.set("APPDATA", root.to_string_lossy().into_owned());
        let user = User {
            sid: "S-1-5-21-0-0-0-1".to_owned(),
            loaded: false,
            env: user_env,
            startup: None,
        };
        let mut request =
            super::super::Places::default().request(Place::Shortcuts, Some(&user), &env);
        request.folders = Some(UserFolders::at(&root.to_string_lossy()));
        let lock = Oplock::file(&file);
        let start = Instant::now();
        let reading = super::super::read(request);
        assert!(start.elapsed() >= Duration::from_secs(4), "not held");
        drop(lock);
        std::fs::remove_dir_all(&root).expect("remove folder");
        // A hundred times this is the rest: about the five seconds that are the least.
        assert!(
            reading.cost <= Duration::from_millis(50),
            "{:?}",
            reading.cost
        );
    }

    #[test]
    fn a_shell_folders_key_that_cannot_be_opened_is_told() {
        let env = Variables::default();
        // Longer than a key name may be: opening it fails.
        let user = User {
            sid: "x".repeat(300),
            loaded: true,
            env,
            startup: None,
        };
        assert!(folders_of(&user, Some(&UserFolders::at(r"C:\a"))).denied);
    }
}
