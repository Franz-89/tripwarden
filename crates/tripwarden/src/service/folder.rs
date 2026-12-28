//! The data folder, which only the system and administrators may enter.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, Prefix};

use tripwarden_win::access::{Descriptor, trusted};
use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, GENERIC_WRITE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL,
};

/// Owned by administrators; only they and the system are granted anything.
const SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// The folder of a running service: while held it cannot be renamed or deleted, and no second
/// service uses it.
#[derive(Debug)]
pub(crate) struct DataFolder {
    _folder: File,
    _lock: File,
}

/// Makes the folder when it is not there, and holds it. One that exists is refused when others
/// could have written in it or when it is a link: it is never taken over.
pub(crate) fn hold(path: &Path) -> Result<DataFolder, String> {
    let on_a_drive = matches!(
        path.components().next(),
        Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
    );
    if !path.is_absolute() || !on_a_drive {
        return Err("the data folder must be a full path on a drive of this PC".into());
    }
    let failed = |error: io::Error| format!("the data folder cannot be used: {error}");
    create(path).map_err(failed)?;
    let folder = OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        // Without `FILE_SHARE_DELETE`.
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(failed)?;
    let attributes = folder.metadata().map_err(failed)?.file_attributes();
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err("the data folder is a link".into());
    }
    if attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err("the data folder is not a folder".into());
    }
    if !trusted(&folder, u32::MAX).map_err(failed)? {
        return Err(
            "the data folder is open to others than the system and administrators; \
             give a folder that does not exist yet"
                .into(),
        );
    }
    let lock = OpenOptions::new()
        .access_mode(GENERIC_WRITE)
        .create(true)
        .truncate(false)
        .write(true)
        .share_mode(0)
        .open(path.join("service.lock"))
        .map_err(|error| format!("another service is using the data folder: {error}"))?;
    Ok(DataFolder {
        _folder: folder,
        _lock: lock,
    })
}

/// Creates the folder with its security from the start; the folders above it as usual.
fn create(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let descriptor = Descriptor::new(SDDL)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.as_ptr(),
        bInheritHandle: 0,
    };
    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: the name is NUL-terminated; the attributes and their descriptor outlive the call.
    if unsafe { CreateDirectoryW(name.as_ptr(), &attributes) } != 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32) {
        return Ok(());
    }
    Err(error)
}
