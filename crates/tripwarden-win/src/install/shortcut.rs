//! The shortcut to the window in the Start menu.

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::GENERIC_READ;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
};
use windows_sys::Win32::UI::Shell::SHCreateMemStream;
use windows_sys::core::{GUID, HRESULT, PCWSTR};

use super::files::{CHANGES, PROGRAM_FILE_SDDL};
use super::flow::Outcome;
use super::requests::{move_new, patient, remove_if_there};
use crate::access;
use crate::autostart::com::{CLSID_SHELL_LINK, Com, IID_SHELL_LINK, Interface, check};
use crate::places::lnk;
use crate::secret_key;

pub(super) const NAME: &str = "Tripwarden.lnk";
/// The shortcut while it is written: after a power cut nothing cut short has its name.
const NEW: &str = "Tripwarden.lnk.new";
/// Ours takes one or two thousand bytes.
const MAX_BYTES: u64 = 64 * 1024;

const IID_PERSIST_STREAM: GUID = GUID::from_u128(0x00000109_0000_0000_c000_000000000046);
// Positions in the method tables.
const SET_WORKING_DIRECTORY: usize = 9;
const SET_PATH: usize = 20;
const PERSIST_STREAM_SAVE: usize = 6;
const STREAM_READ: usize = 3;
const STREAM_SEEK: usize = 5;

enum Found {
    Missing,
    Ours,
    /// Another shortcut or something else, or one that others may change.
    Other,
}

/// Makes the shortcut `path` to `program`, unless something has its place.
pub(super) fn add(path: &Path, program: &Path) -> io::Result<Outcome> {
    let new = path.with_file_name(NEW);
    let free = clear(&new, program);
    match look(path, program)? {
        Found::Ours => return Ok(Outcome::Unchanged),
        Found::Other => return Ok(not_ours(path)),
        Found::Missing => {}
    }
    if !free? {
        return Ok(not_ours(&new));
    }
    let bytes = bytes(program)?;
    // Written by us and not by the shell, which would write over what is there meanwhile.
    let mut file = patient(|| secret_key::create(&new, PROGRAM_FILE_SDDL))?;
    let written = file.write_all(&bytes).and_then(|()| file.sync_all());
    drop(file);
    let done = match written.and_then(|()| move_new(&new, path)) {
        Ok(()) => return Ok(Outcome::Changed),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(not_ours(path)),
        Err(error) => Err(error),
    };
    // What stays is removed by the next run.
    let _ = remove_if_there(&new);
    done
}

/// Removes the shortcut `path` if it is the one to `program`.
pub(super) fn remove(path: &Path, program: &Path) -> io::Result<Outcome> {
    let cleared = clear(&path.with_file_name(NEW), program);
    let outcome = match look(path, program)? {
        Found::Missing => Outcome::Unchanged,
        Found::Other => not_ours(path),
        Found::Ours => remove_if_there(path).map(|()| Outcome::Changed)?,
    };
    cleared.map(|_| outcome)
}

/// Removes what an interrupted run left at `new`. Whether nothing is there now: what is not
/// ours stays.
fn clear(new: &Path, program: &Path) -> io::Result<bool> {
    let mut file = match open(new)? {
        Opened::Missing => return Ok(true),
        Opened::Other => return Ok(false),
        Opened::Trusted(file) => file,
    };
    let mut content = Vec::new();
    patient(|| file.read_to_end(&mut content))?;
    // Cut short, or zeros where Windows had not written yet, but nothing of another program.
    let started = content.iter().all(|&byte| byte == 0) || content.get(4..20) == Some(&lnk::CLASS);
    file.rewind()?;
    let ours = started
        && lnk::parse(&mut file)
            .ok()
            .flatten()
            .is_none_or(|link| leads_to(&link, program));
    drop(file);
    if ours {
        remove_if_there(new)?;
    }
    Ok(ours)
}

fn not_ours(path: &Path) -> Outcome {
    Outcome::NotOurs(path.display().to_string())
}

enum Opened {
    Missing,
    /// A small ordinary file that only an administrator can have written.
    Trusted(File),
    Other,
}

fn open(path: &Path) -> io::Result<Opened> {
    let mut how = OpenOptions::new();
    how.access_mode(GENERIC_READ)
        .share_mode(FILE_SHARE_READ)
        // A link is looked at itself, and a folder can be opened too.
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
    let file = match patient(|| how.open(path)) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Opened::Missing),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return Ok(Opened::Other),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    let other = FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT;
    let trusted = metadata.file_attributes() & other == 0
        && metadata.len() <= MAX_BYTES
        && access::trusted(&file, CHANGES)?;
    Ok(if trusted {
        Opened::Trusted(file)
    } else {
        Opened::Other
    })
}

fn look(path: &Path, program: &Path) -> io::Result<Found> {
    let mut file = match open(path)? {
        Opened::Missing => return Ok(Found::Missing),
        Opened::Other => return Ok(Found::Other),
        Opened::Trusted(file) => file,
    };
    // One that cannot be understood is not ours either.
    let link = patient(|| lnk::parse(&mut file)).ok().flatten();
    let ours = link.is_some_and(|link| !link.targets.is_empty() && leads_to(&link, program));
    Ok(if ours { Found::Ours } else { Found::Other })
}

/// Whether nothing in the shortcut names another program or gives this one arguments.
fn leads_to(link: &lnk::Link, program: &Path) -> bool {
    link.arguments.is_empty()
        && link
            .targets
            .iter()
            .all(|target| program.as_os_str().eq_ignore_ascii_case(target))
}

/// What the file of a shortcut to `program` holds, as Windows writes it.
///
/// `SetPath` has the shell take the path apart, in this process and with its rights: it looks at
/// each folder on the way, and may load what is registered in the PC for such folders. That is
/// accepted: the path is ours, only an administrator can write in its folders, and COM does not
/// use what a user has registered for themselves when a process is elevated.
fn bytes(program: &Path) -> io::Result<Vec<u8>> {
    let _com = Com::start();
    patient(|| {
        save(program)
            .map_err(|status| io::Error::other(format!("the shell refuses: {status:#010x}")))
    })
}

fn save(program: &Path) -> Result<Vec<u8>, HRESULT> {
    let wide = |path: &Path| -> Vec<u16> { path.as_os_str().encode_wide().chain([0]).collect() };
    let link = Interface::create(&CLSID_SHELL_LINK, &IID_SHELL_LINK)?;
    let folder = program.parent().unwrap_or(program);
    for (method, path) in [(SET_PATH, program), (SET_WORKING_DIRECTORY, folder)] {
        let path = wide(path);
        // SAFETY: both are methods of `IShellLinkW` that take a NUL-terminated string.
        let status = unsafe {
            let set: unsafe extern "system" fn(*mut c_void, PCWSTR) -> HRESULT =
                link.method(method);
            set(link.0, path.as_ptr())
        };
        check(status)?;
    }
    let saved = link.query(&IID_PERSIST_STREAM)?;
    // SAFETY: an empty stream in memory, owned from here.
    let stream = Interface::take(0, unsafe { SHCreateMemStream(ptr::null(), 0) })?;
    // SAFETY: `IPersistStream::Save` into a live stream, then `IStream::Seek` to its start; the
    // new position is not asked for.
    unsafe {
        let save: unsafe extern "system" fn(*mut c_void, *mut c_void, i32) -> HRESULT =
            saved.method(PERSIST_STREAM_SAVE);
        check(save(saved.0, stream.0, 1))?;
        let seek: unsafe extern "system" fn(*mut c_void, i64, u32, *mut u64) -> HRESULT =
            stream.method(STREAM_SEEK);
        check(seek(stream.0, 0, 0, ptr::null_mut()))?;
    }
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        let mut length = 0;
        // SAFETY: `IStream::Read` into a buffer as long as stated.
        let status = unsafe {
            let read: unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                u32,
                *mut u32,
            ) -> HRESULT = stream.method(STREAM_READ);
            read(
                stream.0,
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
                &mut length,
            )
        };
        check(status)?;
        match buffer.get(..length as usize) {
            Some(read) if !read.is_empty() => bytes.extend_from_slice(read),
            _ => return Ok(bytes),
        }
    }
}

#[cfg(test)]
mod tests;
