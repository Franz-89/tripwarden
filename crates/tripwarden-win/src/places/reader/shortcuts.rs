//! The shortcuts of the browsers on the desktops, in the Start menu and pinned to the taskbar.
//! The folders of a user are theirs to fill: they are walked with limits, and each file is
//! opened without following links and read as bytes, never given to the shell. What a shortcut
//! starts is never looked at.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs::File;
use std::io;
use std::rc::Rc;
use std::time::Instant;

use tripwarden_core::{BrowserShortcut, UserScope, Weight};
use tripwarden_rules::{browser_of, shortcut_reason};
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

/// Most folders and shortcut files looked at, and shortcuts read, in each of the folders, so
/// that one folder does not take the room of another. Other files cost only their listing.
const MAX_ENTRIES: usize = 4000;
const MAX_FILES: usize = 1000;
/// Most shortcuts kept of one user, or of the machine, and most memory they take.
const MAX_KEPT: usize = 200;
const MAX_KEPT_BYTES: usize = 512 * 1024;
/// Most files that were not reached and are remembered.
const MAX_SKIPPED: usize = 1000;
/// The longest configured folder taken: every path below it repeats it.
const MAX_FOLDER_PATH: usize = 4096;
/// How deep the Start menu is walked.
const MAX_DEPTH: usize = 6;

const SHELL_FOLDERS: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders";
const USER_SHELL_FOLDERS: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";

/// A folder still to be walked: the open folder and the name to open in it, none for the
/// first one; its path and how deep it is.
type Below = (Option<(Rc<File>, String)>, String, usize);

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
    /// Files that were not reached: they are read first the next time.
    pub skipped: Vec<String>,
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
    walk.first(&folders, &request.first);
    for (index, folder) in folders.iter().enumerate() {
        walk.folder(index, folder);
    }
    let found = walk.kept();
    for path in &walk.unread {
        failures.add(path, "not read");
    }
    Gathered {
        found,
        unread: walk.unread,
        skipped: walk.skipped,
        cut: walk.cut,
        frozen: frozen || walk.frozen,
        folders: configured,
    }
}

/// Shortcuts, each with how much the rules would say of it.
type Ranked = Vec<(u8, BrowserShortcut)>;

struct Walk<'a> {
    scope: &'a UserScope,
    env: &'a Variables,
    told: &'a dyn Fn(&str) -> bool,
    deadline: Instant,
    /// For all the files together: many held ones must not add up.
    scan: patience::Scan,
    /// The shortcuts found, by folder and browser, those the rules say most of in front.
    groups: BTreeMap<(usize, Option<&'static str>), Ranked>,
    /// Read already, by lowercase path.
    done: HashSet<String>,
    unread: Vec<String>,
    skipped: Vec<String>,
    cut: bool,
    /// A configured folder could not be read.
    frozen: bool,
}

/// How much the rules would say of a shortcut: the lower, the more. The last are of no
/// browser: they are kept only to tell what a shortcut told before has become.
fn rank(found: &BrowserShortcut) -> u8 {
    if browser_of(&found.target).is_none() {
        return 3;
    }
    match shortcut_reason(found) {
        Some((Weight::Weak, _)) => 1,
        Some(_) => 0,
        None => 2,
    }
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
            groups: BTreeMap::new(),
            done: HashSet::new(),
            unread: Vec::new(),
            skipped: Vec::new(),
            cut: false,
            frozen: false,
        }
    }

    fn out_of_time(&self) -> bool {
        self.scan.spent() || Instant::now() >= self.deadline
    }

    /// Reads the files of `paths` that are still in one of the folders.
    fn first(&mut self, folders: &[Folder], paths: &[String]) {
        for path in paths.iter().take(MAX_SKIPPED) {
            let index = folders
                .iter()
                .position(|folder| crate::changes::under(path, &folder.path));
            if let Some(index) = index
                && !self.out_of_time()
            {
                self.file(index, path, || held::file(path));
            }
        }
    }

    fn folder(&mut self, index: usize, folder: &Folder) {
        let mut left: VecDeque<Below> = VecDeque::from([(None, folder.path.clone(), 0)]);
        let (mut entries, mut files) = (0, 0);
        while let Some((within, path, depth)) = left.pop_front() {
            if self.out_of_time() {
                self.cut = true;
                return;
            }
            let opened = match &within {
                None => held::folder(&path),
                Some((parent, name)) => held::subfolder(parent, name),
            };
            let opened = match opened {
                Ok(opened) => Rc::new(opened),
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                // A link found on the way down is not part of the folder: Windows has its own.
                Err(error) if depth > 0 && error.kind() == io::ErrorKind::Unsupported => continue,
                Err(_) => {
                    self.frozen |= depth == 0;
                    self.unread.push(path);
                    continue;
                }
            };
            let mut names = Vec::new();
            let listed = held::entries(&opened, |name, is_folder| {
                if Instant::now() >= self.deadline {
                    self.cut = true;
                    return false;
                }
                if !is_folder && !is_link_file(&name) {
                    return true;
                }
                entries += 1;
                if entries > MAX_ENTRIES {
                    self.cut = true;
                    return false;
                }
                names.push((name, is_folder));
                true
            });
            if listed.is_err() {
                self.frozen |= depth == 0;
                self.unread.push(path.clone());
            }
            for (name, is_folder) in names {
                let below = format!(r"{}\{name}", path.trim_end_matches('\\'));
                // Not valid UTF-16: it cannot be opened by what it was turned into.
                if name.contains(char::REPLACEMENT_CHARACTER) {
                    self.unread.push(below);
                } else if is_folder {
                    if folder.deep && depth < MAX_DEPTH {
                        let within = Some((Rc::clone(&opened), name));
                        left.push_back((within, below, depth + 1));
                    }
                } else if !self.done.contains(&below.to_lowercase()) {
                    if files >= MAX_FILES || self.out_of_time() {
                        self.cut = true;
                        if self.skipped.len() < MAX_SKIPPED {
                            self.skipped.push(below);
                        }
                        continue;
                    }
                    files += 1;
                    self.file(index, &below, || held::file_in(&opened, &name));
                }
            }
        }
    }

    /// Reads the shortcut at `path`, which `open` opens.
    fn file(&mut self, index: usize, path: &str, open: impl FnOnce() -> io::Result<File>) {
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
                    self.keep(index, found);
                }
            }
            Ok(None) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => self.unread.push(path.to_owned()),
        }
    }

    fn keep(&mut self, index: usize, found: BrowserShortcut) {
        let rank = rank(&found);
        let group = self
            .groups
            .entry((index, browser_of(&found.target)))
            .or_default();
        let at = group.partition_point(|(kept, _)| *kept <= rank);
        group.insert(at, (rank, found));
        // The last one is the one the rules say least of.
        let bytes: usize = group.iter().map(|(_, kept)| size(kept)).sum();
        if group.len() > MAX_KEPT || (bytes > MAX_KEPT_BYTES && group.len() > 1) {
            group.pop();
            self.cut = true;
        }
    }

    /// Shares the room among the folders and browsers: one of each in turn, those the rules
    /// say most of first.
    fn kept(&mut self) -> Vec<BrowserShortcut> {
        let groups: Vec<Ranked> = std::mem::take(&mut self.groups).into_values().collect();
        let longest = groups.iter().map(Vec::len).max().unwrap_or(0);
        let turns = (0..=3).flat_map(|rank| {
            let groups = &groups;
            (0..longest).flat_map(move |at| {
                groups
                    .iter()
                    .filter_map(move |group| group.get(at))
                    .filter(move |(of, _)| *of == rank)
                    .map(|(_, found)| found)
            })
        });
        let mut kept = Vec::new();
        let mut bytes = 0;
        for found in turns {
            if kept.len() >= MAX_KEPT || bytes + size(found) > MAX_KEPT_BYTES {
                self.cut = true;
                continue;
            }
            bytes += size(found);
            kept.push(found.clone());
        }
        kept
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

    use tripwarden_core::WinPath;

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
        walk.folder(0, &folder);
        (walk.kept(), walk.unread)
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
            create_shortcut(&link, &browser, "--load-extension=x").expect("create");
            create_shortcut(&root.join("b.lnk"), &root.join("sub"), "").expect("create");
        }
        let top = walked(&root, false);
        let all = walked(&root, true);
        std::fs::remove_dir_all(&root).expect("remove folder");
        assert!(top.0.is_empty());
        let (found, unread) = all;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].arguments, "--load-extension=x");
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
    fn decoys_do_not_take_the_room_of_one_the_rules_speak_of() {
        let env = Variables::default();
        let told = |_: &str| false;
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut walk = Walk::new(&UserScope::Machine, &env, &told, deadline);
        let found = |name: String, arguments: &str| BrowserShortcut {
            path: WinPath::new(&name),
            target: WinPath::new(r"C:\chrome.exe"),
            arguments: arguments.to_owned(),
            scope: UserScope::Machine,
        };
        for n in 0..3 * MAX_KEPT {
            walk.keep(0, found(format!("d{n}"), "--profile-directory=x"));
        }
        walk.keep(0, found("address".to_owned(), "http://a.example"));
        walk.keep(0, found("dangerous".to_owned(), "--load-extension=c"));
        let kept = walk.kept();
        assert_eq!(kept.len(), MAX_KEPT);
        let first: Vec<&str> = kept.iter().take(2).map(|one| &*one.path.text).collect();
        assert_eq!(first, ["dangerous", "address"]);
    }

    /// Only reads the system.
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

    #[test]
    fn the_room_is_shared_and_arguments_come_first() {
        let env = Variables::default();
        let told = |_: &str| false;
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut walk = Walk::new(&UserScope::Machine, &env, &told, deadline);
        let found = |name: String, program: &str, arguments: &str| BrowserShortcut {
            path: WinPath::new(&name),
            target: WinPath::new(program),
            arguments: arguments.to_owned(),
            scope: UserScope::Machine,
        };
        for n in 0..3 * MAX_KEPT {
            walk.keep(1, found(format!("d{n}"), "chrome.exe", ""));
        }
        walk.keep(2, found("s".to_owned(), "chrome.exe", "--load-extension=c"));
        walk.keep(2, found("m".to_owned(), "msedge.exe", ""));
        let kept = walk.kept();
        assert_eq!(kept.len(), MAX_KEPT);
        assert_eq!(kept[0].path.text, "s");
        assert!(kept.iter().any(|one| one.path.text == "m"));
        assert!(walk.cut);
    }
}
