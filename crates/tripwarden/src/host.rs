//! The files and folders of this PC, as `scan` walks them.

use std::fs::{self, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

use tripwarden_cli::{Entries, NodeKind, StdTree, Tree};
use tripwarden_core::WinPath;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
};

/// Names of a folder read before it is let go.
const HELD_NAMES: usize = 100_000;

/// [`StdTree`], told by Windows what is on the network, and holding the folder it lists.
pub(crate) struct HostTree;

impl Tree for HostTree {
    fn current_folder(&self) -> Option<WinPath> {
        StdTree.current_folder()
    }

    fn kind(&self, path: &str) -> io::Result<NodeKind> {
        StdTree.kind(path)
    }

    fn list(&self, folder: &str) -> io::Result<Entries<'_>> {
        // Not through a link, and with no sharing of deletion: while the handle is held the
        // folder, and those that lead to it, cannot be moved away and replaced by a link.
        let held = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(format!(r"\\?\{folder}"))?;
        let attributes = held.metadata()?.file_attributes();
        let plain = attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT);
        if plain != FILE_ATTRIBUTE_DIRECTORY {
            return Err(io::Error::other("not a plain folder"));
        }
        let mut entries = StdTree.list(folder)?;
        let first: Vec<_> = entries.by_ref().take(HELD_NAMES).collect();
        // Scanning the files takes long: the folder is let go once all its names are read.
        if first.len() < HELD_NAMES {
            return Ok(Box::new(first.into_iter()));
        }
        // Too many to keep: the folder stays held while the rest is read.
        let rest = entries.inspect(move |_| {
            let _ = &held;
        });
        Ok(Box::new(first.into_iter().chain(rest)))
    }

    fn on_network(&self, path: &str) -> bool {
        !tripwarden_win::is_local(path)
    }
}

/// Puts for each typed path where it really leads, with long names: the service follows no
/// junction, so the command does, with the rights of whoever runs it. A link that is itself named
/// stays a link, and a path that cannot be followed stays as typed.
pub(crate) fn real_paths(paths: &mut [String]) {
    // Windows would drop dots and spaces at the end. A share is left to the network's own rule.
    let followed = paths
        .iter_mut()
        .filter(|path| !path.ends_with(['.', ' ']) && !path.starts_with(r"\\"));
    for given in followed {
        if let Some(real) = real_path(given) {
            *given = real;
        }
    }
}

fn real_path(given: &str) -> Option<String> {
    let full = std::path::absolute(given).ok()?;
    // A mapped drive is not connected to: `scan` leaves it out.
    if !tripwarden_win::is_local(full.to_str()?) {
        return None;
    }
    let (folder, name) = (full.parent()?, full.file_name()?);
    let named = folder.join(name);
    let real = if fs::symlink_metadata(&named).ok()?.file_type().is_symlink() {
        fs::canonicalize(folder).ok()?.join(name)
    } else {
        fs::canonicalize(&named).ok()?
    };
    let real = real.to_str()?;
    if let Some(share) = real.strip_prefix(r"\\?\UNC\") {
        return Some(format!(r"\\{share}"));
    }
    let real = real.strip_prefix(r"\\?\")?;
    (real.get(1..3) == Some(r":\")).then(|| real.to_owned())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::process::Command;

    use super::*;

    fn names(folder: &str) -> Vec<String> {
        let entries = HostTree.list(folder).unwrap();
        entries.map(|entry| entry.unwrap().name.text).collect()
    }

    #[test]
    fn a_folder_is_let_go_once_listed_and_a_link_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap();
        let (real, link) = (format!(r"{root}\real"), format!(r"{root}\link"));
        fs::create_dir(&real).unwrap();
        fs::write(format!(r"{real}\a"), "x").unwrap();
        let made = Command::new("cmd")
            .args(["/c", "mklink", "/J", &link, &real])
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");

        assert!(HostTree.list(&link).is_err());
        assert!(HostTree.list(&format!(r"{real}\a")).is_err());
        assert_eq!(names(&real), ["a"]);
        // The names are read and the folder is let go: scanning its files takes long.
        let entries = HostTree.list(&real).unwrap();
        let moved = format!(r"{root}\moved");
        fs::rename(&real, &moved).unwrap();
        assert_eq!(entries.count(), 1);
        assert!(!HostTree.on_network(root));
    }

    #[test]
    fn a_junction_to_the_root_of_a_volume_is_neither_listed_nor_entered() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap();
        let listed = Command::new("mountvol")
            .args([&root[..3], "/L"])
            .output()
            .unwrap();
        let volume = String::from_utf8_lossy(&listed.stdout).trim().to_owned();
        let link = format!(r"{root}\z");
        let made = Command::new("cmd")
            .args(["/c", "mklink", "/J", &link, &volume])
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");

        let kind = HostTree.kind(&link).unwrap();
        let listed = HostTree.list(&link).is_ok();
        fs::remove_dir(&link).unwrap();
        assert_eq!(kind, NodeKind::Link);
        assert!(!listed);
    }

    #[test]
    fn a_typed_path_is_followed_to_where_it_leads_but_not_through_a_named_link() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let root = root.to_str().unwrap().strip_prefix(r"\\?\").unwrap();
        let (real, link) = (format!(r"{root}\real"), format!(r"{root}\link"));
        fs::create_dir(&real).unwrap();
        fs::write(format!(r"{real}\a"), "x").unwrap();
        let made = Command::new("cmd")
            .args(["/c", "mklink", "/J", &link, &real])
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");

        let mut paths = [
            format!(r"{link}\a"),
            link.clone(),
            format!(r"{link}\"),
            format!(r"{link}\missing"),
            format!(r"{root}\a."),
        ];
        let missing = paths[3].clone();
        let dotted = paths[4].clone();
        real_paths(&mut paths);
        assert_eq!(
            paths,
            [format!(r"{real}\a"), link.clone(), link, missing, dotted]
        );
    }
}
