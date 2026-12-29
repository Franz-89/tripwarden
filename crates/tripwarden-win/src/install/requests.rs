//! Requests on files and folders that ordinary users can read, each with a time limit: such a
//! user can take a lock on one and never answer, and the request of an administrator would wait
//! for ever, perhaps with the service already gone.
//!
//! Some requests are not made here, as Windows does not always give them up, and then the limits
//! of all other requests of the process stop working too: a rename that replaces a file which is
//! held, the end of a file deleted when it is closed, and the functions that delete a file or a
//! folder by its path, those of `std::fs` included.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{ERROR_OPERATION_ABORTED, ERROR_SHARING_VIOLATION};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, DELETE, FILE_ADD_FILE, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE, FileDispositionInfoEx,
    MOVEFILE_DELAY_UNTIL_REBOOT, MOVEFILE_WRITE_THROUGH, MoveFileExW, SetFileInformationByHandle,
};

use crate::access::Descriptor;
use crate::winpath::patience;

/// More than the service gives a file: opening a program just written waits for the antivirus
/// that looks at it, and giving up here is a failed installation.
const LIMIT: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 15 });
/// How long a file that is not shared is asked for again: an antivirus soon lets it go.
const MOMENT: Duration = Duration::from_secs(2);

/// Runs `call`, one request on a file, and gives it up when others hold it up for too long.
pub(super) fn patient<T>(call: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    patience::within(LIMIT, call).map_err(|error| {
        if error.raw_os_error() == Some(ERROR_OPERATION_ABORTED as i32) {
            io::Error::new(io::ErrorKind::TimedOut, "another program is holding it")
        } else {
            error
        }
    })
}

/// As [`patient`], and tries again for a moment while others do not share the file.
pub(super) fn insistent<T>(call: impl Fn() -> io::Result<T>) -> io::Result<T> {
    let begun = Instant::now();
    loop {
        match patient(&call) {
            Err(error)
                if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32)
                    && begun.elapsed() < MOMENT =>
            {
                thread::sleep(Duration::from_millis(50));
            }
            done => return done,
        }
    }
}

/// Has Windows delete a file, or an empty folder, at its next start.
pub(super) fn delete_at_restart(path: &Path) -> io::Result<()> {
    rename(path, None, MOVEFILE_DELAY_UNTIL_REBOOT)
}

/// Holds the folder so that names can be added to it as long as the file is open: whoever
/// lists it without letting others write would otherwise refuse every new name.
pub(super) fn hold_open_to_us(folder: &Path) -> io::Result<File> {
    let mut how = OpenOptions::new();
    how.access_mode(FILE_ADD_FILE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    insistent(|| how.open(folder))
}

/// Gives the file `from` a second name, `to`, which must not be there. In a folder that is held
/// with [`hold_open_to_us`] no ordinary user can refuse or delay it, however they hold the file.
/// They can a rename, even through a handle that we opened first: a lock on a handle that only
/// looks at attributes is enough.
pub(super) fn add_name(from: &Path, to: &Path) -> io::Result<()> {
    insistent(|| fs::hard_link(from, to))
}

/// Renames `from` to `to`, which must not be there.
pub(super) fn move_new(from: &Path, to: &Path) -> io::Result<()> {
    rename(from, Some(to), MOVEFILE_WRITE_THROUGH)
}

fn rename(from: &Path, to: Option<&Path>, how: u32) -> io::Result<()> {
    let from = wide(from);
    let to = to.map(wide);
    let to = to.as_ref().map_or(ptr::null(), |to| to.as_ptr());
    insistent(|| {
        // SAFETY: NUL-terminated paths that outlive the call; no new name means deletion.
        if unsafe { MoveFileExW(from.as_ptr(), to, how) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })
}

pub(super) fn remove_if_there(path: &Path) -> io::Result<()> {
    match remove(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        done => done,
    }
}

/// Deletes a file, an empty folder, or a link itself.
pub(super) fn remove(path: &Path) -> io::Result<()> {
    insistent(|| delete(path))
}

/// The name is free at once, also while others still have the file open.
fn delete(path: &Path) -> io::Result<()> {
    let file = OpenOptions::new()
        .access_mode(DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let how = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    };
    // SAFETY: the handle is open, and the structure is the one of this class, with its size.
    let done = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfoEx,
            (&raw const how).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if done == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Makes the folder with its security from the start; fails when something is there.
pub(super) fn create_folder(path: &Path, sddl: &str) -> io::Result<()> {
    let descriptor = Descriptor::new(sddl)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.as_ptr(),
        bInheritHandle: 0,
    };
    let path = wide(path);
    patient(|| {
        // SAFETY: a NUL-terminated path; the attributes and their descriptor outlive the call.
        if unsafe { CreateDirectoryW(path.as_ptr(), &attributes) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::winpath::oplock::{Oplock, held};

    /// Deleting by path passes this once or twice, then waits for ever.
    #[test]
    fn deleting_what_is_held_is_given_up_every_time() {
        let name = format!("tripwarden-requests-{}", std::process::id());
        let folder = std::env::temp_dir().join(name);
        fs::create_dir(&folder).unwrap();
        let (file, inner) = (folder.join("file"), folder.join("folder"));
        fs::write(&file, "x").unwrap();
        fs::create_dir(&inner).unwrap();
        for path in [&file, &inner] {
            for lock in [Oplock::shared_file, Oplock::attributes_only] {
                for _ in 0..20 {
                    let error = held(lock(path), Duration::from_secs(5), || {
                        patience::within(Duration::from_millis(60), || delete(path))
                    });
                    let code = error.unwrap_err().raw_os_error();
                    assert_eq!(code, Some(ERROR_OPERATION_ABORTED as i32));
                }
            }
            delete(path).unwrap();
            assert!(!path.exists());
        }
        fs::remove_dir(&folder).unwrap();
    }
}
