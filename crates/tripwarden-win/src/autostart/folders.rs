//! Startup folders and the shortcuts in them.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::io::{self, Read};
use std::path::Path;
use std::time::{Duration, Instant};

use tripwarden_core::{AutostartKind, WinPath};

use super::com::{Com, read_shortcut};
use super::registry::common_startup;
use super::{Inventory, User, Variables, quote};
use crate::file_facts::long_path;
use crate::winpath::{canonical, is_local, patience};

/// Most files of one startup folder that one reading takes, far more than one holds in
/// earnest, and the longest it goes on. The next reading of a folder past either goes on
/// from there.
pub(crate) const MAX_FOLDER_ENTRIES: usize = 1000;
const FOLDER_TIME: Duration = Duration::from_secs(10);
/// How long a file is looked at once others have held up a list for all its time: one that
/// does not answer is told as in use.
const QUICK_LOOK: Duration = Duration::from_millis(50);
/// What `failed` says of such a folder.
pub(crate) const NOT_ALL_READ: &str = "not all read";

/// Where the reading of each folder with more than one reading takes goes on: the name of
/// the next file.
pub(crate) type Turns = BTreeMap<String, String>;

/// A folder of which a reading took only a part.
pub(crate) struct Part {
    pub location: String,
    /// The names of the files in it, to tell which are gone; none when they could not all
    /// be listed.
    pub files: Option<HashSet<String>>,
    /// Where the next reading goes on; none when this one ends the round.
    pub next: Option<String>,
}

/// What a reading of the startup folders took of them.
#[derive(Default)]
pub(crate) struct Taken {
    pub parts: Vec<Part>,
    /// The names asked for that there was no time to read.
    pub left: HashSet<String>,
}

/// One turn of the common startup folder and of those of `users`, each from where `turns`
/// says, of at most `most` files of each list: those called `named`, those in use before
/// called `busy`, then the next in turn.
pub(crate) fn read_turns(
    env: &Variables,
    users: &[User],
    turns: &Turns,
    named: &[String],
    busy: &[String],
    most: usize,
    found: &mut Inventory,
) -> Taken {
    let _com = Com::start();
    let mut taken = Taken::default();
    let common = common_startup(env, found).map(|folder| (folder, env));
    let theirs = users
        .iter()
        .filter_map(|user| Some((user.startup.clone()?, &user.env)));
    for (folder, env) in common.into_iter().chain(theirs) {
        let turn = Turn {
            from: turns.get(&folder).map(String::as_str),
            named,
            busy,
            most,
            quick_once_held: true,
        };
        // Each folder by itself, so that what one holds takes no room from the next.
        let mut theirs = Inventory::default();
        let path = Path::new(&folder);
        read_turn(path, None, env, turn, &mut theirs, &mut taken);
        found.entries.extend(theirs.entries);
        found.failed.extend(theirs.failed);
        found.busy.extend(theirs.busy);
    }
    taken
}

/// Adds what the startup folder `folder` runs; a folder that does not exist runs nothing.
/// The caller keeps COM started on this thread.
pub(crate) fn read_folder(folder: &Path, env: &Variables, found: &mut Inventory) {
    read_folder_of(folder, None, env, found);
}

/// [`read_folder`], of the file called `only` when that is given.
pub(crate) fn read_folder_of(
    folder: &Path,
    only: Option<&str>,
    env: &Variables,
    found: &mut Inventory,
) {
    let turn = Turn {
        from: None,
        named: &[],
        busy: &[],
        most: MAX_FOLDER_ENTRIES,
        quick_once_held: false,
    };
    read_turn(folder, only, env, turn, found, &mut Taken::default());
}

/// What one reading of a folder is to take.
struct Turn<'a> {
    from: Option<&'a str>,
    named: &'a [String],
    busy: &'a [String],
    most: usize,
    /// Once others have held up a list for its time, each file of the rest is still looked
    /// at, briefly, instead of being told as in use without being opened.
    quick_once_held: bool,
}

fn read_turn(
    folder: &Path,
    only: Option<&str>,
    env: &Variables,
    turn: Turn<'_>,
    found: &mut Inventory,
    taken: &mut Taken,
) {
    let location = folder.to_string_lossy().into_owned();
    // Opening a network folder would reach the network.
    if !is_local(&location) {
        return found.fail(&location, "network folder, not read".to_owned());
    }
    // The folder of a user can be held like a file of it.
    patience::new_file();
    let entries = match patience::bounded(|| std::fs::read_dir(folder)) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return,
        Err(err) => return found.fail(&location, err.to_string()),
    };
    // The folder of a user is theirs to fill, and holds up the reading of those after it.
    let deadline = Instant::now() + FOLDER_TIME;
    let order = |name: &str| (name.to_uppercase(), name.to_owned());
    let mut listed: Vec<((String, String), OsString)> = Vec::new();
    let mut whole = true;
    for entry in entries {
        if Instant::now() >= deadline {
            whole = false;
            break;
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                found.fail(&location, err.to_string());
                continue;
            }
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        // Explorer opens a folder without running what is in it.
        if entry.file_type().is_ok_and(|kind| kind.is_dir())
            || name.eq_ignore_ascii_case("desktop.ini")
            || only.is_some_and(|only| only != name)
        {
            continue;
        }
        listed.push((order(&name), entry.file_name()));
    }
    listed.sort();
    let files: HashMap<&str, &OsString> = listed
        .iter()
        .map(|((_, name), file)| (name.as_str(), file))
        .collect();
    let wanted: HashSet<&str> = (turn.named.iter().chain(turn.busy))
        .map(String::as_str)
        .collect();
    // Each list has its own time, so that none spends another's, and takes one file at
    // least: the reading always gets further.
    let out =
        |read: usize, until: Instant| read > 0 && (read >= turn.most || Instant::now() >= until);
    let mut done = HashSet::new();
    let mut left = false;
    for list in [turn.named, turn.busy] {
        let (mut read, mut scan) = (0, patience::Scan::default());
        let until = Instant::now() + FOLDER_TIME;
        for name in list {
            let Some(file) = files.get(name.as_str()) else {
                continue;
            };
            if done.contains(name) {
                continue;
            }
            if out(read, until) {
                taken.left.insert(name.clone());
                left = true;
                continue;
            }
            read += 1;
            done.insert(name);
            let path = folder.join(file);
            add(&location, name, &path, env, &turn, &mut scan, found);
        }
    }
    let start = turn.from.map(order);
    let rest = listed.iter().filter(|(key, _)| {
        !wanted.contains(key.1.as_str()) && start.as_ref().is_none_or(|start| key >= start)
    });
    // For all the shortcuts together: many held ones must not add up.
    let mut scan = patience::Scan::default();
    let until = Instant::now() + FOLDER_TIME;
    let (mut next, mut last) = (None, None);
    for (read, ((_, name), file)) in rest.enumerate() {
        if out(read, until) {
            next = Some(name.clone());
            break;
        }
        last = Some(name);
        add(
            &location,
            name,
            &folder.join(file),
            env,
            &turn,
            &mut scan,
            found,
        );
    }
    if !whole {
        // Just after the last one read, so that a folder never listed whole gets further.
        let after = last.map(|name| format!("{name}\0"));
        next = next.or(after).or_else(|| turn.from.map(str::to_owned));
    }
    if next.is_some() || !whole {
        found.fail(&location, NOT_ALL_READ.to_owned());
    }
    if next.is_some() || turn.from.is_some() || !whole || left {
        let files = whole.then(|| listed.into_iter().map(|((_, name), _)| name).collect());
        taken.parts.push(Part {
            location,
            files,
            next,
        });
    }
}

/// Adds what the file called `name` at `path` runs.
fn add(
    location: &str,
    name: &str,
    path: &Path,
    env: &Variables,
    turn: &Turn<'_>,
    scan: &mut patience::Scan,
    found: &mut Inventory,
) {
    {
        let location = location.to_owned();
        let name = name.to_owned();
        let text = path.to_string_lossy().into_owned();
        let is_shortcut = path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("lnk"));
        let (command, target) = if !is_shortcut {
            let target = WinPath {
                lossy: text.contains(char::REPLACEMENT_CHARACTER),
                text: long_path(canonical(&text)),
            };
            (quote(&text), Some(target))
        } else {
            let look = || {
                if !is_local(&text) {
                    return (None, false);
                }
                load(|| read_shortcut(path), || in_use(path))
            };
            // One limit for both opens of a shortcut that another program may hold up.
            let (shortcut, busy) = if !scan.spent() {
                scan.file(look)
            } else if turn.quick_once_held {
                patience::new_file();
                patience::within(QUICK_LOOK, || Ok(look())).unwrap_or((None, true))
            } else {
                (None, true)
            };
            match shortcut {
                Some((program, arguments)) => {
                    let program = quote(&env.expand(&program));
                    let target = env.target(&program);
                    let command = match arguments.trim() {
                        "" => program,
                        arguments => format!("{program} {arguments}"),
                    };
                    (command, target)
                }
                None => {
                    if busy {
                        found.busy.push((location.clone(), name.clone()));
                    }
                    (quote(&text), None)
                }
            }
        };
        found.add(
            AutostartKind::StartupFolder,
            &location,
            &name,
            command,
            target,
        );
    }
}

/// What `read` gives, or whether another program is in the way: one that lets go between
/// the two looks is read after all.
fn load<T>(mut read: impl FnMut() -> Option<T>, held: impl FnOnce() -> bool) -> (Option<T>, bool) {
    if let Some(value) = read() {
        return (Some(value), false);
    }
    if held() {
        return (None, true);
    }
    (read(), false)
}

/// Whether a file that is there cannot be read now, as when someone holds it open.
fn in_use(path: &Path) -> bool {
    use windows_sys::Win32::Foundation::ERROR_OPERATION_ABORTED;
    const SHARING_VIOLATION: i32 = 32;
    const LOCK_VIOLATION: i32 = 33;
    // Reading a little is enough: a byte range lock covers the start of so small a file.
    let read = patience::bounded(|| std::fs::File::open(path))
        .and_then(|file| file.take(64 * 1024).read_to_end(&mut Vec::new()));
    read.is_err_and(|err| match err.raw_os_error() {
        Some(SHARING_VIOLATION | LOCK_VIOLATION) => true,
        // Cancelled: whoever has it never let go of it.
        code => code == Some(ERROR_OPERATION_ABORTED as i32),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autostart::com::{Com, create_shortcut};
    use crate::file_facts::short_path;
    use crate::winpath::oplock::{Oplock, held};

    #[test]
    fn a_folder_with_too_many_files_is_read_in_part_and_said_so() {
        let temp = long_path(std::env::temp_dir().to_string_lossy().into_owned());
        let folder = Path::new(&temp).join(format!("tripwarden-full-{}", std::process::id()));
        std::fs::create_dir_all(&folder).expect("create folder");
        for number in 0..=MAX_FOLDER_ENTRIES {
            std::fs::write(folder.join(format!("{number}.txt")), b"").expect("write");
        }
        let mut found = Inventory::default();
        read_folder(&folder, &Variables::default(), &mut found);
        std::fs::remove_dir_all(&folder).expect("remove folder");
        assert_eq!(found.entries.len(), MAX_FOLDER_ENTRIES);
        assert_eq!(found.failed.len(), 1);
        assert_eq!(found.failed[0].error, NOT_ALL_READ);
    }

    #[test]
    fn every_file_of_a_full_folder_gets_its_turn_the_named_ones_first() {
        let temp = long_path(std::env::temp_dir().to_string_lossy().into_owned());
        let folder = Path::new(&temp).join(format!("tripwarden-turns-{}", std::process::id()));
        std::fs::create_dir_all(&folder).expect("create folder");
        for name in ["a1.txt", "a2.txt", "a3.txt", "m.txt", "z.txt"] {
            std::fs::write(folder.join(name), b"").expect("write");
        }
        let read = |from: Option<&str>, named: &[String]| {
            let mut found = Inventory::default();
            let mut taken = Taken::default();
            let turn = Turn {
                from,
                named,
                busy: &[],
                most: 2,
                quick_once_held: true,
            };
            let env = Variables::default();
            read_turn(&folder, None, &env, turn, &mut found, &mut taken);
            let names: Vec<String> = found.entries.into_iter().map(|e| e.name).collect();
            let part = taken.parts.pop().expect("a part");
            assert_eq!(found.failed.len(), usize::from(part.next.is_some()));
            assert_eq!(part.files.map(|files| files.len()), Some(5));
            (names, part.next)
        };
        let (names, next) = read(None, &["z.txt".to_owned()]);
        assert_eq!(names, ["z.txt", "a1.txt", "a2.txt"]);
        let (names, next) = read(next.as_deref(), &[]);
        assert_eq!(names, ["a3.txt", "m.txt"]);
        let (names, next) = read(next.as_deref(), &[]);
        std::fs::remove_dir_all(&folder).expect("remove folder");
        assert_eq!((names, next), (vec!["z.txt".to_owned()], None));
    }

    #[test]
    fn many_held_files_do_not_cost_a_turn_each() {
        let temp = long_path(std::env::temp_dir().to_string_lossy().into_owned());
        let folder = Path::new(&temp).join(format!("tripwarden-stuck-{}", std::process::id()));
        std::fs::create_dir_all(&folder).expect("create folder");
        let names = ["a.lnk", "b.lnk", "c.lnk", "d.lnk", "e.lnk"];
        for name in names {
            std::fs::write(folder.join(name), b"").expect("write");
        }
        let [a, b, c, d] = [0, 1, 2, 3].map(|n: usize| Oplock::file(&folder.join(names[n])));
        let limit = Duration::from_secs(60);
        let read = || {
            let _com = Com::start();
            let mut found = Inventory::default();
            let mut taken = Taken::default();
            let turn = Turn {
                from: None,
                named: &[],
                busy: &[],
                most: 10,
                quick_once_held: true,
            };
            let env = Variables::default();
            read_turn(&folder, None, &env, turn, &mut found, &mut taken);
            (found, taken.parts.len())
        };
        let began = Instant::now();
        let (found, parts) = held(a, limit, || {
            held(b, limit, || held(c, limit, || held(d, limit, read)))
        });
        let took = began.elapsed();
        std::fs::remove_dir_all(&folder).expect("remove folder");
        // All in one turn: the time of one held file, then a short look at each.
        assert_eq!(parts, 0);
        assert_eq!((found.entries.len(), found.busy.len()), (5, 4));
        assert!(took < 2 * patience::PATIENCE, "{took:?}");
    }

    #[test]
    fn a_shortcut_let_go_of_between_two_looks_is_read() {
        let mut looks = 0;
        let read = || {
            looks += 1;
            (looks > 1).then_some(looks)
        };
        assert_eq!(load(read, || false), (Some(2), false));
        assert_eq!(load(|| None::<u8>, || true), (None, true));
    }

    #[test]
    fn a_folder_that_leads_to_the_network_is_not_opened() {
        let temp = long_path(std::env::temp_dir().to_string_lossy().into_owned());
        let link = Path::new(&temp).join(format!("tripwarden-link-{}", std::process::id()));
        // Making a link only stores its text: nothing is asked to the network.
        if std::os::windows::fs::symlink_dir(r"\\tripwarden.invalid\share", &link).is_err() {
            return println!("no right to create links: not tested");
        }
        let mut found = Inventory::default();
        read_folder(&link, &Variables::default(), &mut found);
        std::fs::remove_dir(&link).expect("remove link");
        assert!(found.entries.is_empty());
        assert_eq!(found.failed.len(), 1);
        assert_eq!(found.failed[0].error, "network folder, not read");
    }

    #[test]
    fn a_shortcut_in_use_is_marked() {
        use std::os::windows::fs::OpenOptionsExt;
        let folder = std::env::temp_dir().join(format!("tripwarden-busy-{}", std::process::id()));
        std::fs::create_dir_all(&folder).expect("create folder");
        let link = folder.join("a.lnk");
        std::fs::write(&link, b"x").expect("write link");
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&link)
            .expect("lock the link");
        let mut found = Inventory::default();
        read_folder(&folder, &Variables::default(), &mut found);
        drop(lock);
        let mut free = Inventory::default();
        read_folder(&folder, &Variables::default(), &mut free);
        std::fs::remove_dir_all(&folder).expect("remove folder");
        assert_eq!(found.busy.len(), 1);
        assert_eq!(found.busy[0].1, "a.lnk");
        // A broken shortcut that can be read is not in use.
        assert!(free.busy.is_empty());
    }

    #[test]
    fn a_shortcut_held_by_a_program_that_never_answers_is_in_use() {
        use crate::winpath::{oplock::Oplock, oplock::held};
        let folder = std::env::temp_dir().join(format!("tripwarden-held-{}", std::process::id()));
        std::fs::create_dir_all(folder.join("links")).expect("create folder");
        let link = folder.join("links").join("a.lnk");
        {
            let _com = Com::start();
            create_shortcut(&link, &folder.join("a.exe"), "").expect("create shortcut");
        }
        let limit = std::time::Duration::from_secs(15);
        let found = held(Oplock::file(&link), limit, || {
            let _com = Com::start();
            let mut found = Inventory::default();
            read_folder(&folder.join("links"), &Variables::default(), &mut found);
            found
        });
        std::fs::remove_dir_all(&folder).expect("remove folder");
        assert_eq!(found.entries[0].target, None);
        assert_eq!(found.busy.len(), 1);
    }

    #[test]
    fn one_scan_waits_for_held_shortcuts_once() {
        use crate::winpath::{oplock::Oplock, oplock::held};
        let folder = std::env::temp_dir().join(format!("tripwarden-many-{}", std::process::id()));
        std::fs::create_dir_all(&folder).expect("create folder");
        let links = ["a.lnk", "b.lnk", "c.lnk"].map(|name| folder.join(name));
        for link in &links {
            std::fs::write(link, b"x").expect("write");
        }
        let _others = [Oplock::file(&links[1]), Oplock::file(&links[2])];
        let limit = std::time::Duration::from_secs(9);
        let found = held(Oplock::file(&links[0]), limit, || {
            let _com = Com::start();
            let mut found = Inventory::default();
            read_folder(&folder, &Variables::default(), &mut found);
            found
        });
        drop(_others);
        std::fs::remove_dir_all(&folder).expect("remove folder");
        assert_eq!((found.entries.len(), found.busy.len()), (3, 3));
    }

    #[test]
    fn lists_files_and_resolves_shortcuts() {
        // The temporary folder can be given by its short name, which a shortcut does not keep.
        let temp = long_path(std::env::temp_dir().to_string_lossy().into_owned());
        let folder = Path::new(&temp).join(format!("tripwarden-startup-{}", std::process::id()));
        std::fs::create_dir_all(folder.join("sub folder")).expect("create folder");
        let program = folder.join("sub folder").join("my app.exe");
        std::fs::write(&program, b"x").expect("write program");
        std::fs::write(folder.join("run.bat"), b"x").expect("write script");
        std::fs::write(folder.join("desktop.ini"), b"x").expect("write desktop.ini");
        std::fs::write(folder.join("broken.lnk"), b"not a shortcut").expect("write broken");
        let _com = Com::start();
        create_shortcut(&folder.join("good.lnk"), &program, "-x y").expect("create shortcut");

        let mut found = Inventory::default();
        read_folder(&folder, &Variables::default(), &mut found);
        let entry = |name: &str| {
            found
                .entries
                .iter()
                .find(|e| e.name == name)
                .unwrap_or_else(|| panic!("no entry {name}"))
        };
        let path = |p: &std::path::Path| p.to_string_lossy().into_owned();

        assert_eq!(found.entries.len(), 3);
        assert!(found.failed.is_empty());
        let good = entry("good.lnk");
        assert_eq!(good.location, path(&folder));
        assert_eq!(good.command, format!("\"{}\" -x y", path(&program)));
        assert_eq!(good.target, Some(WinPath::new(path(&program))));
        assert_eq!(entry("broken.lnk").target, None);
        if let Some(short) = short_path(&program) {
            let target = Variables::default().target(&format!("{short} -x"));
            assert_eq!(target, Some(WinPath::new(path(&program))));
        }
        assert_eq!(
            entry("run.bat").target,
            Some(WinPath::new(path(&folder.join("run.bat"))))
        );

        std::fs::remove_dir_all(&folder).expect("remove folder");
        let mut missing = Inventory::default();
        read_folder(&folder, &Variables::default(), &mut missing);
        assert!(missing.entries.is_empty() && missing.failed.is_empty());
    }
}
