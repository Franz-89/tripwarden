//! Startup folders and the shortcuts in them.

use std::io::{self, Read};
use std::path::Path;

use tripwarden_core::{AutostartKind, WinPath};

use super::com::read_shortcut;
use super::{Inventory, Variables, quote};
use crate::file_facts::long_path;
use crate::winpath::{canonical, is_local, patience};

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
    // For all the shortcuts together: many held ones must not add up.
    let mut scan = patience::Scan::default();
    for entry in entries {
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
        let path = entry.path();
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
        } else if scan.spent() {
            found.busy.push((location.clone(), name.clone()));
            (quote(&text), None)
        } else {
            // One limit for both opens of a shortcut that another program may hold up.
            let (shortcut, busy) = scan.file(|| {
                let shortcut = is_local(&text).then(|| read_shortcut(&path)).flatten();
                let busy = shortcut.is_none() && is_local(&text) && in_use(&path);
                (shortcut, busy)
            });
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
