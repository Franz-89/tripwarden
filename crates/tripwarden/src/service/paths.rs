//! The paths of the files that somebody asks to have read.

use std::fs::File;
use std::os::windows::io::AsRawHandle;

use tripwarden_protocol::ErrorCode;
use tripwarden_win::actions::open_unredirected;
use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;

/// The most UTF-16 units that a path of Windows has.
const MAX_UNITS: usize = 32_767;

/// Where an open file or folder really is, as `X:\...`; `None` when that is not on a drive.
pub(crate) fn final_path(file: &File) -> Option<String> {
    let mut buffer = vec![0u16; 32 * 1024];
    // SAFETY: `buffer` holds the number of units passed; zero asks for the DOS name.
    let length = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            0,
        )
    } as usize;
    let path = String::from_utf16(buffer.get(..length)?).ok()?;
    let path = path.strip_prefix(r"\\?\")?;
    (path.get(1..3) == Some(r":\")).then(|| path.to_owned())
}

/// Whether the path can be opened letter by letter and mean what it says. Another one is left as
/// it is, for the core to refuse: it must not be repaired on the way.
fn is_plain(path: &str) -> bool {
    let bytes = path.as_bytes();
    matches!(bytes, [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic())
        && !path[3..].contains([':', '/'])
        && path[3..]
            .split('\\')
            .all(|part| !part.is_empty() && !part.ends_with(['.', ' ']))
}

/// A part that may be a short name, as `PROGRA~1`.
fn may_be_short(path: &str) -> bool {
    path.split('~')
        .skip(1)
        .any(|after| after.starts_with(|c: char| c.is_ascii_digit()))
}

/// `path` with its long names. Refused when it is longer than a path can be, is not on a disk of
/// this PC, or holds a short name that cannot be expanded. A file that cannot be looked at, as
/// one behind a link, and one whose real path Windows does not give, keep their path: reading
/// them says why.
pub(crate) fn resolve(path: &str) -> Result<String, ErrorCode> {
    if path.encode_utf16().nth(MAX_UNITS).is_some() {
        return Err(ErrorCode::InvalidRequest);
    }
    if !is_plain(path) {
        return Ok(path.to_owned());
    }
    // Before anything is opened.
    if !tripwarden_win::is_local(path) {
        return Err(ErrorCode::InvalidRequest);
    }
    // No link is followed: a folder swapped for a link to a share would make this service, as
    // the system, connect to it. Only attributes are asked for, so that no lock makes it wait.
    let Ok(file) = open_unredirected(path, false) else {
        return if may_be_short(path) {
            Err(ErrorCode::InvalidRequest)
        } else {
            Ok(path.to_owned())
        };
    };
    match final_path(&file.file) {
        None => Ok(path.to_owned()),
        Some(real) if tripwarden_win::is_local(&real) => Ok(real),
        Some(_) => Err(ErrorCode::InvalidRequest),
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::Path;
    use std::process::Command;

    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, GetShortPathNameW};

    use super::*;

    /// A temporary folder by its real path.
    fn folder() -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let held = OpenOptions::new()
            .access_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(dir.path())
            .unwrap();
        let real = final_path(&held).unwrap();
        (dir, real)
    }

    fn junction(from: &str, to: &str) {
        let made = Command::new("cmd")
            .args(["/c", "mklink", "/J", from, to])
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
    }

    fn short(path: &str) -> Option<String> {
        let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
        let mut buffer = [0u16; 1024];
        // SAFETY: `wide` is NUL-terminated and `buffer` is as long as stated.
        let length = unsafe { GetShortPathNameW(wide.as_ptr(), buffer.as_mut_ptr(), 1024) };
        String::from_utf16(buffer.get(..length as usize)?).ok()
    }

    #[test]
    fn a_short_name_becomes_the_long_one_or_is_refused() {
        let (_dir, root) = folder();
        let long = format!(r"{root}\a long name of a program.exe");
        fs::write(&long, "x").unwrap();
        // Not every disk makes short names.
        if let Some(short) = short(&long).filter(|short| *short != long) {
            assert_eq!(resolve(&short), Ok(long));
        }
        let missing = format!(r"{root}\ALONGN~7.EXE");
        assert_eq!(resolve(&missing), Err(ErrorCode::InvalidRequest));
    }

    #[test]
    fn a_link_on_the_way_is_not_followed() {
        let (_dir, root) = folder();
        let (real, link) = (format!(r"{root}\real"), format!(r"{root}\link"));
        fs::create_dir(&real).unwrap();
        fs::write(format!(r"{real}\a.exe"), "x").unwrap();
        junction(&link, &real);
        let through = format!(r"{link}\a.exe");
        let target = format!(r"{real}\a.exe");
        // Left as written: reading it says that a link is in the way.
        assert_eq!(resolve(&through), Ok(through.clone()));
        assert_eq!(resolve(&target), Ok(target));
    }

    #[test]
    fn a_path_longer_than_windows_takes_is_refused_before_anything_else() {
        let long = format!(r"C:\{}", "a".repeat(32_765));
        assert_eq!(resolve(&long), Err(ErrorCode::InvalidRequest));
        // Also one that is otherwise left as written.
        let odd = format!(r"C:\{}.", "a".repeat(32_764));
        assert_eq!(resolve(&odd), Err(ErrorCode::InvalidRequest));
    }

    #[test]
    fn what_is_not_on_a_disk_of_this_pc_is_refused_and_an_odd_path_is_left_as_written() {
        // A drive that is not there stands for one that is not local.
        let drives = (b'D'..=b'Z').map(char::from);
        let free = drives
            .map(|letter| format!(r"{letter}:\"))
            .find(|root| !Path::new(root).exists())
            .unwrap();
        assert_eq!(
            resolve(&format!("{free}a.exe")),
            Err(ErrorCode::InvalidRequest)
        );
        for odd in [r"C:\a\..\b.exe", r"C:\a.exe.", r"C:\a.exe:stream", "a.exe"] {
            assert_eq!(resolve(odd), Ok(odd.to_owned()));
        }
        let (_dir, root) = folder();
        let missing = format!(r"{root}\no.exe");
        assert_eq!(resolve(&missing), Ok(missing));
    }
}
