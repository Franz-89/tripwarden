//! One canonical form for the paths found on this PC, and whether looking at one would touch
//! the network.

#[cfg(windows)]
use tripwarden_core::WinPath;

/// Most links followed before a path is given up.
#[cfg(any(windows, test))]
const MAX_LINKS: usize = 32;

/// The form of an absolute path that Windows would open for `path`: backslashes, no `.`, `..`,
/// doubled separators, trailing dots or spaces, and no `\\?\` or `\??\` prefix where it says
/// nothing. Only text is looked at. Anything else is returned with backslashes only.
pub(crate) fn canonical(path: &str) -> String {
    let path = path.replace('/', r"\");
    let verbatim = path
        .strip_prefix(r"\\?\")
        .or_else(|| path.strip_prefix(r"\??\"));
    let Some(rest) = verbatim else {
        return tidy(&path);
    };
    if let Some(share) = rest.get(..4).filter(|h| h.eq_ignore_ascii_case(r"UNC\")) {
        return tidy(&format!(r"\\{}", &rest[share.len()..]));
    }
    // A verbatim path is taken letter by letter: it loses its prefix only when that changes
    // nothing.
    if tidy(rest) == rest && is_drive(rest) {
        rest.to_owned()
    } else {
        format!(r"\\?\{rest}")
    }
}

/// `path` as Windows opens it letter by letter: otherwise `a.exe.` would open `a.exe`.
#[cfg(windows)]
pub(crate) fn literal(path: &str) -> std::path::PathBuf {
    if is_drive(path) {
        format!(r"\\?\{path}").into()
    } else {
        path.into()
    }
}

/// `X:\` at the start.
fn is_drive(path: &str) -> bool {
    matches!(path.as_bytes(), [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic())
}

/// Normalises the separators and segments of a drive or network path, as Win32 does.
fn tidy(path: &str) -> String {
    // What the path starts with and how many segments `..` cannot remove.
    let (head, rest, fixed) = if is_drive(path) {
        (&path[..3], &path[3..], 0)
    } else if let Some(rest) = path
        .strip_prefix(r"\\")
        .filter(|rest| !rest.starts_with(['?', '.']))
    {
        (r"\\", rest, 2)
    } else {
        return path.to_owned();
    };
    let ends_open = !rest.ends_with('\\');
    let mut kept: Vec<&str> = Vec::new();
    let mut segments = rest.split('\\').filter(|s| !s.is_empty()).peekable();
    while let Some(segment) = segments.next() {
        match segment {
            "." => {}
            ".." => {
                if kept.len() > fixed {
                    kept.pop();
                }
            }
            _ => {
                let segment = if segments.peek().is_none() && ends_open {
                    segment.trim_end_matches(['.', ' '])
                } else if segment.ends_with('.') && !segment.ends_with("..") {
                    &segment[..segment.len() - 1]
                } else {
                    segment
                };
                if !segment.is_empty() {
                    kept.push(segment);
                }
            }
        }
    }
    format!("{head}{}", kept.join(r"\"))
}

/// Where the volume of a path on a disk ends: after `X:\` or `\\?\Volume{..}\`.
#[cfg(any(windows, test))]
fn root_length(path: &str) -> Option<usize> {
    let drive = path.strip_prefix(r"\\?\").unwrap_or(path);
    if is_drive(drive) {
        return Some(path.len() - drive.len() + 3);
    }
    let volume = r"\\?\Volume{";
    let head = path.get(..volume.len())?;
    head.eq_ignore_ascii_case(volume)
        .then(|| path[volume.len()..].find('\\'))
        .flatten()
        .map(|end| volume.len() + end + 1)
}

/// Whether `path` can be looked at without reaching the network. `remote` tells whether a
/// volume root is not a local disk, and `link` gives where a symbolic link or junction leads.
#[cfg(any(windows, test))]
pub(crate) fn stays_local(
    path: &str,
    remote: &dyn Fn(&str) -> bool,
    link: &dyn Fn(&str) -> Option<String>,
) -> bool {
    let mut path = canonical(path);
    'follow: for _ in 0..MAX_LINKS {
        let Some(root) = root_length(&path) else {
            return false;
        };
        if remote(&path[..root]) {
            return false;
        }
        let ends = path[root..]
            .match_indices('\\')
            .map(|(at, _)| root + at)
            .chain((path.len() > root).then_some(path.len()));
        for end in ends {
            let Some(target) = link(&path[..end]) else {
                continue;
            };
            let target = target.replace('/', r"\");
            let parent = &path[..path[..end].rfind('\\').unwrap_or(0).max(root - 1)];
            let whole = target.starts_with(r"\\") || target.starts_with(r"\??\");
            let absolute = if whole || is_drive(&target) {
                target
            } else if let Some(rooted) = target.strip_prefix('\\') {
                format!("{}{rooted}", &path[..root])
            } else {
                format!(r"{parent}\{target}")
            };
            path = canonical(&format!("{absolute}{}", &path[end..]));
            continue 'follow;
        }
        return true;
    }
    false
}

/// [`stays_local`] on this PC. Links are read without being followed.
#[cfg(windows)]
pub(crate) fn is_local(path: &str) -> bool {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    // `DRIVE_UNKNOWN`, `DRIVE_NO_ROOT_DIR` and `DRIVE_REMOTE`.
    const NOT_LOCAL: [u32; 3] = [0, 1, 4];
    let remote = |root: &str| {
        let root: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: `root` is NUL-terminated.
        NOT_LOCAL.contains(&unsafe { GetDriveTypeW(root.as_ptr()) })
    };
    let link = |prefix: &str| {
        let meta = std::fs::symlink_metadata(prefix).ok()?;
        if !meta.file_type().is_symlink() {
            return None;
        }
        // A link that cannot be read could lead anywhere.
        Some(std::fs::read_link(prefix).map_or_else(
            |_| r"\\unreadable\link".to_owned(),
            |target| target.to_string_lossy().into_owned(),
        ))
    };
    stays_local(path, &remote, &link)
}

/// Whether a file with these attributes keeps its content elsewhere, as OneDrive does: reading it
/// would download it.
#[cfg(windows)]
pub(crate) fn is_online_only(attributes: u32) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
    };
    let elsewhere = FILE_ATTRIBUTE_OFFLINE
        | FILE_ATTRIBUTE_RECALL_ON_OPEN
        | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
    attributes & elsewhere != 0
}

/// Opens the file at `path` to read its content, for the service: only a file on a disk of this
/// PC, letter by letter, not through a symbolic link or other reparse point at its end, and
/// shared so that no other program is disturbed.
#[cfg(windows)]
pub(crate) fn open_local_file(path: &WinPath) -> Result<std::fs::File, OpenError> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    };
    if path.lossy || path.text.contains(['\0', '/']) {
        return Err(OpenError::NotAccepted("The path cannot be used as it is."));
    }
    let literal = literal(&path.text);
    if !literal.to_str().is_some_and(is_local) {
        return Err(OpenError::NotAccepted(
            "The file is not on a disk of this PC.",
        ));
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(literal)
        .map_err(OpenError::System)?;
    let attributes = file
        .metadata()
        .map_err(OpenError::System)?
        .file_attributes();
    if attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(OpenError::NotAccepted(
            "It is a folder or a link, not a file.",
        ));
    }
    if is_online_only(attributes) {
        return Err(OpenError::NotAccepted(
            "The content of the file is not on this PC.",
        ));
    }
    Ok(file)
}

/// Why [`open_local_file`] gave no file.
#[cfg(windows)]
#[derive(Debug)]
pub(crate) enum OpenError {
    /// The service does not open such a path; the reason is a sentence.
    NotAccepted(&'static str),
    System(std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_spelling_of_a_path_becomes_one() {
        for (path, expected) in [
            (r"C:\a\x.exe", r"C:\a\x.exe"),
            (r"C:\Windows\..\Users\a\x.exe", r"C:\Users\a\x.exe"),
            (r"C:\\Program Files\\V\\\a.exe", r"C:\Program Files\V\a.exe"),
            ("C:/Program Files//V/a.exe", r"C:\Program Files\V\a.exe"),
            (r"\\?\C:\a\x.exe", r"C:\a\x.exe"),
            (r"\??\C:\a\x.exe", r"C:\a\x.exe"),
            (r"C:\a\.\b\..\x.exe", r"C:\a\x.exe"),
            (r"C:\..\..\x.exe", r"C:\x.exe"),
            (r"C:\dir.\x.exe. . ", r"C:\dir\x.exe"),
            (r"C:\dir \x.exe", r"C:\dir \x.exe"),
            (r"C:\a\...\x", r"C:\a\...\x"),
            (r"C:\a\", r"C:\a"),
            (r"C:\", r"C:\"),
            (r"C:\a\..", r"C:\"),
            ("//server/share/x", r"\\server\share\x"),
            (r"\\server\share\..\..\x", r"\\server\share\x"),
            (r"\\?\UNC\server\share\x", r"\\server\share\x"),
            (r"\??\unc\server\share\x", r"\\server\share\x"),
            // Names that only a verbatim path can say.
            (r"\\?\C:\dir.\x.exe", r"\\?\C:\dir.\x.exe"),
            (r"\\?\C:\a\..\x.exe", r"\\?\C:\a\..\x.exe"),
            (r"\\.\pipe\x", r"\\.\pipe\x"),
            (r"dir/a.exe", r"dir\a.exe"),
            ("", ""),
        ] {
            assert_eq!(canonical(path), expected, "{path}");
            assert_eq!(canonical(expected), expected, "{path} again");
        }
    }

    #[test]
    fn network_forms_mapped_drives_and_links_out_are_not_local() {
        let remote = |root: &str| root.eq_ignore_ascii_case(r"Z:\");
        let link = |prefix: &str| {
            let target = match prefix {
                r"C:\out" => r"\\?\UNC\server\share",
                r"C:\mapped" => r"Z:\x",
                r"C:\in" => r"D:\data",
                r"C:\d\rel" => r"..\out",
                r"C:\loop" => r"C:\loop",
                r"C:\mount" => r"\\?\Volume{1234}\",
                _ => return None,
            };
            Some(target.to_owned())
        };
        for path in [
            r"C:\a.exe",
            r"c:\in\a.exe",
            r"\\?\C:\dir.\a.exe",
            r"C:\mount\a.exe",
            r"C:\",
        ] {
            assert!(stays_local(path, &remote, &link), "{path}");
        }
        for path in [
            "//server/x",
            r"\\server\x",
            r"\\?\UNC\server\x",
            r"\??\UNC\server\x",
            r"Z:\a.exe",
            r"C:\out\a.exe",
            r"C:\out",
            r"C:\mapped\a.exe",
            r"C:\d\rel\a.exe",
            r"C:\loop\a.exe",
            r"a.exe",
        ] {
            assert!(!stays_local(path, &remote, &link), "{path}");
        }
    }
}
