//! Opening, creating and renaming by name inside a folder that is held open.
//!
//! A full path is read again at every use, and whoever controls one of its folders can make it
//! lead elsewhere meanwhile. Here each folder down to a file is held, shared so that nobody can
//! rename or delete it, and the next is opened inside it, never through a junction or a symbolic
//! link. A held folder can still be made a junction while it is empty: whoever makes something
//! in one checks [`redirects`] afterwards, when it can no longer be.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::ptr;

use tripwarden_actions::Failure;
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_FOR_BACKUP_INTENT,
    FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION, FILE_SYNCHRONOUS_IO_NONALERT,
    FileRenameInformation, NTCREATEFILE_CREATE_DISPOSITION, NTCREATEFILE_CREATE_OPTIONS,
    NtCreateFile, NtSetInformationFile,
};
use windows_sys::Win32::Foundation::{
    ERROR_INVALID_NAME, HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError,
    UNICODE_STRING,
};
use windows_sys::Win32::Security::SECURITY_DESCRIPTOR;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_READ, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_MODE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_TRAVERSE, FileAttributeTagInfo, GetFileInformationByHandleEx, READ_CONTROL, SYNCHRONIZE,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use super::{failure, file, win32};
use crate::winpath::is_local;
use crate::winpath::patience::{self, bounded};

/// The bit of a reparse tag that says its point stands for another path.
const NAME_SURROGATE: u32 = 0x2000_0000;

fn status_error(status: NTSTATUS) -> io::Error {
    // SAFETY: translates a status into a Win32 code.
    let code = unsafe { RtlNtStatusToDosError(status) };
    io::Error::from_raw_os_error(code as i32)
}

/// One name, or `:stream` of the file that is given as the folder.
fn units(name: &str) -> io::Result<Vec<u16>> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let plain = !matches!(name, "" | "." | "..") && !name.contains(['\\', '/', '\0']);
    let colon = name.find(':');
    if !plain || colon.is_some_and(|at| at != 0) || units.len() >= 32_000 {
        return Err(io::Error::from_raw_os_error(ERROR_INVALID_NAME as i32));
    }
    Ok(units)
}

/// What to open and how.
pub(crate) struct Open {
    pub access: u32,
    pub share: FILE_SHARE_MODE,
    pub disposition: NTCREATEFILE_CREATE_DISPOSITION,
    pub options: NTCREATEFILE_CREATE_OPTIONS,
}

/// Opens or creates `name` inside the open `folder`. A link of that name is opened itself.
pub(crate) fn open_in(folder: &File, name: &str, how: &Open) -> io::Result<File> {
    open_with(folder, name, how, ptr::null())
}

/// Creates the folder `name` inside `folder` with the security descriptor, and opens it.
pub(super) fn create_folder_in(
    folder: &File,
    name: &str,
    how: &Open,
    descriptor: *const SECURITY_DESCRIPTOR,
) -> io::Result<File> {
    let how = Open {
        access: how.access,
        share: how.share,
        disposition: FILE_CREATE,
        options: FILE_DIRECTORY_FILE,
    };
    open_with(folder, name, &how, descriptor)
}

fn open_with(
    folder: &File,
    name: &str,
    how: &Open,
    descriptor: *const SECURITY_DESCRIPTOR,
) -> io::Result<File> {
    let mut units = units(name)?;
    let length = (units.len() * 2) as u16;
    let object = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: units.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: folder.as_raw_handle(),
        ObjectName: &object,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: descriptor,
        SecurityQualityOfService: ptr::null(),
    };
    // An open that breaks a lock waits for its holder, without end.
    bounded(|| {
        let mut handle: HANDLE = ptr::null_mut();
        let mut status_block = IO_STATUS_BLOCK::default();
        // SAFETY: every pointer refers to a value that outlives the call; `descriptor` is null
        // or a valid descriptor of the caller.
        let status = unsafe {
            NtCreateFile(
                &mut handle,
                how.access | SYNCHRONIZE,
                &attributes,
                &mut status_block,
                ptr::null(),
                FILE_ATTRIBUTE_NORMAL,
                how.share,
                how.disposition,
                // With the privileges of a backup, a list that shuts this program out does not.
                how.options
                    | FILE_OPEN_REPARSE_POINT
                    | FILE_SYNCHRONOUS_IO_NONALERT
                    | FILE_OPEN_FOR_BACKUP_INTENT,
                ptr::null(),
                0,
            )
        };
        if status < 0 {
            return Err(status_error(status));
        }
        // SAFETY: a handle just opened, owned by the file from now on.
        Ok(unsafe { File::from_raw_handle(handle) })
    })
}

/// Whether the open file or folder is a junction, a symbolic link or anything else that stands
/// for another path. Other reparse points, as those of files kept online, are not.
pub(crate) fn redirects(file: &File) -> Result<bool, Failure> {
    let mut tag = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: the handle is open and the structure has the size of this class.
    let done = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileAttributeTagInfo,
            (&raw mut tag).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    if done == 0 {
        return Err(failure(&io::Error::last_os_error()));
    }
    Ok(tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        && tag.ReparseTag & NAME_SURROGATE != 0)
}

/// Opens what is at `path`, `X:\...` on a disk of this PC, one name at a time inside the folder
/// before it. A junction or a symbolic link on the way, or at the end, is not followed: it is an
/// error of kind `Unsupported`. With `read` it is opened to be read and cannot be renamed or
/// deleted while it is open; without, only its attributes are asked for, which no lock refuses.
/// Either way no folder that leads to it can be renamed while it is open.
pub fn open_unredirected(path: &str, read: bool) -> io::Result<File> {
    if !file::is_drive_path(path) || !is_local(&path[..3]) {
        return Err(io::Error::other("not on a disk of this PC"));
    }
    let (root, rest) = path.split_at(3);
    let any = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    patience::new_file();
    let mut opened = bounded(|| {
        OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(any)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(format!(r"\\?\{root}"))
    })?;
    let mut names = rest.split('\\').filter(|name| !name.is_empty()).peekable();
    while let Some(name) = names.next() {
        let (access, share) = match names.peek() {
            None if read => (FILE_GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE),
            _ => (FILE_READ_ATTRIBUTES, any),
        };
        let how = Open {
            access,
            share,
            disposition: FILE_OPEN,
            options: 0,
        };
        opened = open_in(&opened, name, &how)?;
        if redirects(&opened).map_err(|_| io::Error::other("what it is cannot be told"))? {
            let link = "a junction or a symbolic link is in the way";
            return Err(io::Error::new(io::ErrorKind::Unsupported, link));
        }
    }
    Ok(opened)
}

/// What to do with a folder of a path that is not there.
#[derive(Clone, Copy)]
pub(super) enum Missing {
    Fail,
    Make,
    /// Also make the last one, with this security descriptor.
    MakeLast(*const SECURITY_DESCRIPTOR),
}

/// A folder and those above it, held open.
pub(super) struct Folders(Vec<File>);

impl Folders {
    /// The folder at the end of the path.
    pub(super) fn last(&self) -> &File {
        &self.0[self.0.len() - 1]
    }
}

const FOLDER_ACCESS: u32 = FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES;

/// Holds the folders of `path`, which is `X:\...`, from the root of the drive down. A link in
/// the way, or a file where a folder was, is `Changed`: the path was a real one when it was
/// told.
pub(super) fn folders(path: &str, missing: Missing) -> Result<Folders, Failure> {
    if !file::is_drive_path(path) {
        return Err(Failure::Refused);
    }
    file::enable_backup_privileges();
    let (root, rest) = path.split_at(3);
    let root = bounded(|| {
        OpenOptions::new()
            .access_mode(FOLDER_ACCESS)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(format!(r"\\?\{root}"))
    })
    .map_err(|error| failure(&error))?;
    let mut held = vec![root];
    let mut names = rest.split('\\').filter(|name| !name.is_empty()).peekable();
    while let Some(name) = names.next() {
        let parent = &held[held.len() - 1];
        let last = names.peek().is_none();
        let descriptor = match missing {
            Missing::MakeLast(descriptor) if last => descriptor,
            _ => ptr::null(),
        };
        // The owner of the last one is read when it may have to be made.
        let extra = match missing {
            Missing::MakeLast(_) if last => READ_CONTROL,
            _ => 0,
        };
        let how = Open {
            access: FOLDER_ACCESS | extra,
            share: FILE_SHARE_READ | FILE_SHARE_WRITE,
            disposition: FILE_OPEN,
            options: 0,
        };
        let opened = match open_in(parent, name, &how) {
            Err(error)
                if error.kind() == io::ErrorKind::NotFound && !matches!(missing, Missing::Fail) =>
            {
                create_folder_in(parent, name, &how, descriptor).or_else(|error| {
                    // Another may have made it meanwhile.
                    open_in(parent, name, &how).map_err(|_| error)
                })
            }
            opened => opened,
        };
        let opened = opened.map_err(|error| failure(&error))?;
        if file::information(&opened)?.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
            || redirects(&opened)?
        {
            return Err(Failure::Changed);
        }
        held.push(opened);
    }
    Ok(Folders(held))
}

/// Holds the folders above the file `path` and gives its name.
pub(super) fn parent_of(path: &str, missing: Missing) -> Result<(Folders, &str), Failure> {
    let (parent, name) = path.rsplit_once('\\').ok_or(Failure::Refused)?;
    // The root of a drive keeps its backslash.
    let parent = match parent.len() {
        2 => &path[..3],
        _ => parent,
    };
    Ok((folders(parent, missing)?, name))
}

/// Renames the open file to `name` inside the open `folder`, never over another file.
pub(super) fn rename_into(file: &File, folder: &File, name: &str) -> io::Result<()> {
    let name = units(name)?;
    let start = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
    // The structure and its name; `u64` elements keep it aligned.
    let size = size_of::<FILE_RENAME_INFORMATION>() + name.len() * 2;
    let mut buffer = vec![0u64; size.div_ceil(8)];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    // SAFETY: the buffer is aligned and holds the structure followed by the name. Everything
    // not written is zero: do not replace.
    unsafe {
        (*info).RootDirectory = folder.as_raw_handle();
        (*info).FileNameLength = (name.len() * 2) as u32;
        ptr::copy_nonoverlapping(
            name.as_ptr(),
            buffer.as_mut_ptr().cast::<u8>().add(start).cast::<u16>(),
            name.len(),
        );
    }
    bounded(|| {
        let mut status_block = IO_STATUS_BLOCK::default();
        // SAFETY: the handle is open and `buffer` holds `size` bytes.
        let status = unsafe {
            NtSetInformationFile(
                file.as_raw_handle(),
                &mut status_block,
                buffer.as_ptr().cast(),
                size as u32,
                FileRenameInformation,
            )
        };
        if status < 0 {
            return Err(status_error(status));
        }
        Ok(())
    })
}

/// Removes the file `name` of `folder`, which this program made and left behind.
pub(super) fn remove_leftover(folder: &File, name: &str) -> Result<(), Failure> {
    let how = Open {
        access: windows_sys::Win32::Storage::FileSystem::DELETE,
        share: 7,
        disposition: FILE_OPEN,
        options: 0,
    };
    match open_in(folder, name, &how) {
        Ok(found) => file::delete(&found).map_err(|error| failure(&error)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(win32(error.raw_os_error().unwrap_or(-1) as u32)),
    }
}
