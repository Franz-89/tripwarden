//! The files and folders of the computer, as `scan` walks them.

use std::ffi::OsString;
use std::fs::{self, Metadata};
use std::io;
use std::path::PathBuf;

use tripwarden_core::WinPath;

/// What a name stands for. A link is never followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    File,
    Folder,
    /// A symbolic link or a junction: what it leads to is elsewhere.
    Link,
    /// A folder marked by Windows as a reparse point of another kind, as those of a cloud
    /// drive: it cannot be told apart from a junction well enough to be entered.
    Reparse,
    Other,
}

/// A name in a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: WinPath,
    pub kind: NodeKind,
}

/// The names of a folder, one at a time: a folder of any size takes no memory.
pub type Entries<'a> = Box<dyn Iterator<Item = io::Result<Entry>> + 'a>;

/// The files and folders, read with the rights of who runs the command.
pub trait Tree {
    /// Where relative paths start from.
    fn current_folder(&self) -> Option<WinPath>;
    /// What is at this path, without following it.
    fn kind(&self, path: &str) -> io::Result<NodeKind>;
    /// The names of a folder. `scan` has just found it a plain folder, and looks again once it
    /// is open: in between, anyone who can write there may put a link in its place. A host that
    /// can hold the folder open should fail here when what it opened is not a plain folder, and
    /// keep the handle in [`Entries`] for as long as they are read.
    fn list(&self, folder: &str) -> io::Result<Entries<'_>>;
    /// Whether what is at this path is on another computer, as a mapped drive or a folder
    /// mounted from one: the text of the path does not tell, only who runs the command knows.
    fn on_network(&self, _path: &str) -> bool {
        false
    }
}

fn node(link: bool, folder: bool, file: bool, reparse: bool) -> NodeKind {
    if link {
        NodeKind::Link
    } else if folder && reparse {
        NodeKind::Reparse
    } else if folder {
        NodeKind::Folder
    } else if file {
        NodeKind::File
    } else {
        NodeKind::Other
    }
}

/// The kind of what these facts are about; they must not be those of what a link leads to.
fn kind_of(facts: &Metadata) -> NodeKind {
    let kind = facts.file_type();
    // On Windows `is_symlink` is true for symbolic links and junctions only: there are other
    // reparse points, and only the attribute tells them.
    #[cfg(windows)]
    let reparse = std::os::windows::fs::MetadataExt::file_attributes(facts) & 0x400 != 0;
    #[cfg(not(windows))]
    let reparse = false;
    node(kind.is_symlink(), kind.is_dir(), kind.is_file(), reparse)
}

fn name(text: OsString) -> WinPath {
    match text.into_string() {
        Ok(text) => WinPath::new(text),
        Err(text) => WinPath {
            text: text.to_string_lossy().into_owned(),
            lossy: true,
        },
    }
}

/// The path to give to Windows: after `\\?\` it is taken as written. Without it `name.` would
/// open `name`, and a folder could stand in for another.
fn exact(path: &str) -> PathBuf {
    if cfg!(windows) && path.as_bytes().get(1) == Some(&b':') {
        format!(r"\\?\{path}").into()
    } else {
        path.into()
    }
}

/// The files of the computer.
#[derive(Debug, Clone, Copy, Default)]
pub struct StdTree;

impl Tree for StdTree {
    fn current_folder(&self) -> Option<WinPath> {
        std::env::current_dir()
            .ok()
            .map(|folder| name(folder.into()))
    }

    fn kind(&self, path: &str) -> io::Result<NodeKind> {
        fs::symlink_metadata(exact(path)).map(|facts| kind_of(&facts))
    }

    fn list(&self, folder: &str) -> io::Result<Entries<'_>> {
        let entries = fs::read_dir(exact(folder))?;
        Ok(Box::new(entries.map(|entry| {
            let entry = entry?;
            // The facts of the link and not of what it leads to. A name whose facts cannot be
            // read is still a name that was not examined.
            let kind = entry
                .metadata()
                .map_or(NodeKind::Other, |facts| kind_of(&facts));
            Ok(Entry {
                name: name(entry.file_name()),
                kind,
            })
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_is_told_apart_and_so_is_a_folder_marked_by_windows() {
        for (link, folder, file, reparse, wanted) in [
            (false, false, true, false, NodeKind::File),
            (false, true, false, false, NodeKind::Folder),
            (true, false, false, false, NodeKind::Link),
            // A junction is both.
            (true, false, false, true, NodeKind::Link),
            (false, true, false, true, NodeKind::Reparse),
            // The service judges the file, and says why when it does not read it.
            (false, false, true, true, NodeKind::File),
            (false, false, false, false, NodeKind::Other),
        ] {
            assert_eq!(node(link, folder, file, reparse), wanted);
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_files_of_the_computer_are_listed_without_following_links() {
        use std::os::unix::ffi::OsStringExt;
        let root = std::env::temp_dir().join(format!("tripwarden-tree-{}", std::process::id()));
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("a"), "x").unwrap();
        std::os::unix::fs::symlink(root.join("sub"), root.join("to-folder")).unwrap();
        std::os::unix::fs::symlink(root.join("a"), root.join("to-file")).unwrap();
        let text = root.to_str().unwrap();

        let entries = StdTree.list(text).unwrap().map(|entry| {
            let entry = entry.unwrap();
            (entry.name.text, entry.kind)
        });
        let mut entries: Vec<_> = entries.collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let kinds = [
            StdTree.kind(text).unwrap(),
            StdTree.kind(&format!("{text}/to-folder")).unwrap(),
        ];
        let missing = StdTree.kind(&format!("{text}/no"));
        let current = StdTree.current_folder();
        fs::remove_dir_all(&root).unwrap();

        let wanted = [
            ("a", NodeKind::File),
            ("sub", NodeKind::Folder),
            ("to-file", NodeKind::Link),
            ("to-folder", NodeKind::Link),
        ];
        assert_eq!(entries, wanted.map(|(name, kind)| (name.to_owned(), kind)));
        assert_eq!(kinds, [NodeKind::Folder, NodeKind::Link]);
        assert!(missing.is_err());
        assert_eq!(
            current.unwrap(),
            name(std::env::current_dir().unwrap().into())
        );

        let odd = name(std::ffi::OsString::from_vec(vec![b'a', 0xff]));
        assert_eq!((odd.text.as_str(), odd.lossy), ("a\u{fffd}", true));
    }
}
