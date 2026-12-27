//! Startup folders and the shortcuts in them.

use std::io;
use std::path::Path;

use tripwarden_core::{AutostartKind, WinPath};

use super::com::read_shortcut;
use super::{Inventory, Variables, quote};
use crate::file_facts::long_path;

/// Adds what the startup folder `folder` runs; a folder that does not exist runs nothing.
/// The caller keeps COM started on this thread.
pub(super) fn read_folder(folder: &Path, env: &Variables, found: &mut Inventory) {
    let location = folder.to_string_lossy().into_owned();
    // Opening a network folder would reach the network.
    if location.starts_with(r"\\") {
        return found.fail(&location, "network folder, not read".to_owned());
    }
    let entries = match std::fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return,
        Err(err) => return found.fail(&location, err.to_string()),
    };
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
                text: long_path(text.clone()),
            };
            (quote(&text), Some(target))
        } else {
            match read_shortcut(&path) {
                Some((program, arguments)) => {
                    let program = quote(&env.expand(&program));
                    let target = env.target(&program);
                    let command = match arguments.trim() {
                        "" => program,
                        arguments => format!("{program} {arguments}"),
                    };
                    (command, target)
                }
                None => (quote(&text), None),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autostart::com::{Com, create_shortcut};
    use crate::file_facts::short_path;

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
