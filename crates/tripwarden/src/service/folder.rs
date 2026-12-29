//! The data folder, which only the system and administrators may enter.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf, Prefix};

use tripwarden_win::access::{Descriptor, check_above, final_path, trusted};
use tripwarden_win::install::DATA_FOLDER_SDDL;
use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, GENERIC_WRITE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL,
};

/// The folder of a running service: while held it cannot be renamed or deleted, and no second
/// service uses it.
#[derive(Debug)]
pub(crate) struct DataFolder {
    path: PathBuf,
    _folder: File,
    _lock: File,
}

impl DataFolder {
    /// The path of the folder that is held, with nothing left to follow in it: the one to use.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Makes the folder when it is not there, and holds it. One that exists is refused when others
/// could have written in it: it is never taken over. So is a path with a link anywhere in it,
/// or with a folder above that an ordinary user can delete, rename or replace, so that nobody
/// can put something else in its place; `replaceable_above` accepts those folders, which is
/// only for a run while developing.
pub(crate) fn hold(path: &Path, replaceable_above: bool) -> Result<DataFolder, String> {
    let on_a_drive = matches!(
        path.components().next(),
        Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
    );
    let goes_up = path.components().any(|part| part == Component::ParentDir);
    if !path.is_absolute() || !on_a_drive || goes_up {
        return Err("the data folder must be a full path on a drive of this PC".into());
    }
    let failed = |error: io::Error| format!("the data folder cannot be used: {error}");
    // Before anything is made: a path that is refused leaves no trace.
    check_above(path, replaceable_above)?;
    create(path).map_err(failed)?;
    let folder = OpenOptions::new()
        // Listing is asked for so that the share mode counts: for a handle that only reads
        // attributes and permissions it is not looked at.
        .access_mode(FILE_LIST_DIRECTORY | READ_CONTROL | FILE_READ_ATTRIBUTES)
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
    // Where the handle really is, whatever the path said.
    let path = final_path(&folder).map_err(failed)?;
    check_above(&path, replaceable_above)?;
    let lock = OpenOptions::new()
        .access_mode(GENERIC_WRITE)
        .create(true)
        .truncate(false)
        .write(true)
        .share_mode(0)
        .open(path.join("service.lock"))
        .map_err(|error| format!("another service is using the data folder: {error}"))?;
    Ok(DataFolder {
        path,
        _folder: folder,
        _lock: lock,
    })
}

/// Creates the folder with its security from the start; the folders above it as usual.
fn create(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let descriptor = Descriptor::new(DATA_FOLDER_SDDL)?;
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
