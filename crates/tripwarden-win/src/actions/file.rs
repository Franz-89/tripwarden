//! What is asked to an open file. Everything about a file that is going to be moved is read and
//! done on the handle that holds it, so that it cannot be another file a moment later.

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr;

use sha2::{Digest, Sha256 as Hasher};
use tripwarden_actions::Failure;
use tripwarden_core::Sha256;
use tripwarden_quarantine::MAX_FILE_BYTES;
use windows_sys::Win32::Foundation::{
    ERROR_HANDLE_EOF, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_DATA, ERROR_MORE_DATA, GetLastError,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION,
    GetKernelObjectSecurity, GetSecurityDescriptorControl, GetSecurityDescriptorLength,
    IsValidSecurityDescriptor, LABEL_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES,
    LookupPrivilegeValueW, OWNER_SECURITY_INFORMATION, SE_BACKUP_NAME, SE_DACL_AUTO_INHERIT_REQ,
    SE_DACL_AUTO_INHERITED, SE_PRIVILEGE_ENABLED, SE_RESTORE_NAME, SE_SACL_PRESENT,
    SetKernelObjectSecurity, SetSecurityDescriptorControl, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_PRIVILEGES,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_HIDDEN,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, FILE_ATTRIBUTE_OFFLINE,
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_SYSTEM, FILE_ATTRIBUTE_TEMPORARY, FILE_BASIC_INFO,
    FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_FORCE_IMAGE_SECTION_CHECK,
    FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    FILE_DISPOSITION_INFO_EX, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FileBasicInfo, FileDispositionInfoEx, FileStreamInfo, GetFileInformationByHandle,
    GetFileInformationByHandleEx, GetFinalPathNameByHandleW, SetFileInformationByHandle,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::core::PCWSTR;

use super::{failure, win32};
use crate::winpath::patience::{PATIENCE, bounded, within};

/// Owner, group, permissions and integrity label: what can be read and written back without
/// the privilege for audit settings.
const SECURITY: u32 = OWNER_SECURITY_INFORMATION
    | GROUP_SECURITY_INFORMATION
    | DACL_SECURITY_INFORMATION
    | LABEL_SECURITY_INFORMATION;
/// Attributes that can be written back; the others follow from how a file is stored.
const SETTABLE: u32 = FILE_ATTRIBUTE_READONLY
    | FILE_ATTRIBUTE_HIDDEN
    | FILE_ATTRIBUTE_SYSTEM
    | FILE_ATTRIBUTE_ARCHIVE
    | FILE_ATTRIBUTE_TEMPORARY
    | FILE_ATTRIBUTE_OFFLINE
    | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;

fn last_error() -> Failure {
    // SAFETY: reads the error of the call that just failed on this thread.
    win32(unsafe { GetLastError() })
}

/// Opens a file or an alternate stream to read it while this program may delete it.
pub(super) fn open_to_read(path: &Path) -> io::Result<File> {
    bounded(|| {
        OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    })
}

pub(super) fn information(file: &File) -> Result<BY_HANDLE_FILE_INFORMATION, Failure> {
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open and the structure receives the result.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) } == 0 {
        return Err(last_error());
    }
    Ok(information)
}

/// Where the open file really is, as `X:\...`; refused when it is not on a drive.
pub(crate) fn final_path(file: &File) -> Result<String, Failure> {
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
    if length == 0 {
        return Err(last_error());
    }
    let path = buffer
        .get(..length)
        .and_then(|units| String::from_utf16(units).ok())
        .ok_or(Failure::Refused)?;
    path.strip_prefix(r"\\?\")
        .filter(|path| is_drive_path(path))
        .map(str::to_owned)
        .ok_or(Failure::Refused)
}

#[cfg(test)]
thread_local! {
    /// How many times a test has seen a file sent to the disk.
    pub(super) static FLUSHES: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Returns when the disk knows the file as it is now.
pub(super) fn flush(file: &File) -> io::Result<()> {
    file.sync_all()?;
    #[cfg(test)]
    FLUSHES.set(FLUSHES.get() + 1);
    Ok(())
}

/// `X:\...` without a stream name.
pub(super) fn is_drive_path(path: &str) -> bool {
    matches!(path.as_bytes(), [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic())
        && !path[2..].contains([':', '\0', '/'])
}

/// The names of the alternate streams of the open file.
pub(super) fn streams(file: &File) -> Result<Vec<String>, Failure> {
    // `u64` elements keep the entries aligned.
    let mut buffer = vec![0u64; 1024];
    loop {
        let size = u32::try_from(buffer.len() * 8).map_err(|_| Failure::Refused)?;
        // SAFETY: `buffer` holds `size` bytes.
        let done = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileStreamInfo,
                buffer.as_mut_ptr().cast(),
                size,
            )
        };
        if done != 0 {
            break;
        }
        // SAFETY: the error of the call above.
        match unsafe { GetLastError() } {
            ERROR_HANDLE_EOF => return Ok(Vec::new()),
            ERROR_MORE_DATA | ERROR_INSUFFICIENT_BUFFER if buffer.len() < 1 << 18 => {
                buffer.resize(buffer.len() * 4, 0);
            }
            code => return Err(win32(code)),
        }
    }
    let bytes: Vec<u8> = buffer.iter().flat_map(|unit| unit.to_le_bytes()).collect();
    stream_names(&bytes).ok_or(Failure::Other(ERROR_INVALID_DATA as i32))
}

/// Reads a chain of `FILE_STREAM_INFO`: offset of the next entry, length of the name in bytes,
/// two sizes, then the name as `:name:$DATA`.
fn stream_names(bytes: &[u8]) -> Option<Vec<String>> {
    let mut names = Vec::new();
    let mut at = 0;
    loop {
        let number = |from: usize| {
            Some(u32::from_le_bytes(bytes.get(from..from + 4)?.try_into().ok()?) as usize)
        };
        let next = number(at)?;
        let length = number(at + 4)?;
        let units: Vec<u16> = bytes
            .get(at + 24..(at + 24).checked_add(length)?)?
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&unit| u16::from_le_bytes(unit))
            .collect();
        // A name that is not valid text could not be kept as it is.
        let name = String::from_utf16(&units).ok()?;
        let name = name.strip_prefix(':')?.strip_suffix(":$DATA")?;
        if !name.is_empty() {
            names.push(name.to_owned());
        }
        if next == 0 {
            return Some(names);
        }
        at = at.checked_add(next)?;
    }
}

/// The security descriptor of the open file, self-relative.
pub(super) fn security(file: &File) -> Result<Vec<u8>, Failure> {
    let mut buffer = vec![0u64; 512];
    loop {
        let size = u32::try_from(buffer.len() * 8).map_err(|_| Failure::Refused)?;
        let mut needed = 0;
        // SAFETY: `buffer` holds `size` bytes.
        let done = unsafe {
            GetKernelObjectSecurity(
                file.as_raw_handle(),
                SECURITY,
                buffer.as_mut_ptr().cast(),
                size,
                &mut needed,
            )
        };
        if done != 0 {
            break;
        }
        // SAFETY: the error of the call above.
        match unsafe { GetLastError() } {
            ERROR_INSUFFICIENT_BUFFER if needed > size && needed <= 1 << 16 => {
                buffer.resize(needed.div_ceil(8) as usize, 0);
            }
            code => return Err(win32(code)),
        }
    }
    // SAFETY: the call above wrote a valid descriptor at the start of the buffer.
    let length = unsafe { GetSecurityDescriptorLength(buffer.as_mut_ptr().cast()) } as usize;
    let bytes = buffer.iter().flat_map(|unit| unit.to_le_bytes());
    Ok(bytes.take(length).collect())
}

/// Gives the open file the security descriptor read by [`security`].
pub(super) fn set_security(file: &File, descriptor: &[u8]) -> Result<(), Failure> {
    let invalid = Failure::Other(ERROR_INVALID_DATA as i32);
    if descriptor.len() < 20 || descriptor.len() > 1 << 16 {
        return Err(invalid);
    }
    // Padded and aligned; the padding keeps a damaged offset inside the buffer.
    let mut buffer = vec![0u64; (1 << 17) / 8];
    for (unit, chunk) in buffer.iter_mut().zip(descriptor.chunks(8)) {
        let mut bytes = [0; 8];
        bytes[..chunk.len()].copy_from_slice(chunk);
        *unit = u64::from_le_bytes(bytes);
    }
    let pointer: *mut c_void = buffer.as_mut_ptr().cast();
    // SAFETY: the buffer is far larger than any descriptor of the size accepted above.
    let valid = unsafe {
        IsValidSecurityDescriptor(pointer) != 0
            && GetSecurityDescriptorLength(pointer) as usize <= descriptor.len()
    };
    if !valid {
        return Err(invalid);
    }
    let (mut control, mut revision) = (0, 0);
    // SAFETY: the descriptor is valid and both outputs receive one value.
    if unsafe { GetSecurityDescriptorControl(pointer, &mut control, &mut revision) } == 0 {
        return Err(last_error());
    }
    // Without this request the mark of inherited permissions would be dropped.
    if control & SE_DACL_AUTO_INHERITED != 0 {
        // SAFETY: the descriptor is valid; only a control bit of it changes.
        let done = unsafe {
            SetSecurityDescriptorControl(
                pointer,
                SE_DACL_AUTO_INHERIT_REQ,
                SE_DACL_AUTO_INHERIT_REQ,
            )
        };
        if done == 0 {
            return Err(last_error());
        }
    }
    // Asking to set a label that was not there would leave an empty audit list behind.
    let parts = match control & SE_SACL_PRESENT {
        0 => SECURITY & !LABEL_SECURITY_INFORMATION,
        _ => SECURITY,
    };
    bounded(|| {
        // SAFETY: the handle is open and the descriptor is valid.
        match unsafe { SetKernelObjectSecurity(file.as_raw_handle(), parts, pointer) } {
            0 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        }
    })
    .map_err(|error| failure(&error))
}

/// Turns on what lets this process open what a list shuts it out of, and give a file back to
/// its owner, who may be another account.
pub(super) fn enable_backup_privileges() {
    enable_privileges(&[SE_BACKUP_NAME, SE_RESTORE_NAME]);
}

/// It has no effect on a token without the privileges: the calls that need them then fail on
/// their own.
pub(crate) fn enable_privileges(names: &[PCWSTR]) {
    let mut token = ptr::null_mut();
    // SAFETY: the pseudo handle of this process; `token` receives a handle closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token) } == 0 {
        return;
    }
    for &name in names {
        let mut privileges = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: Default::default(),
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        // SAFETY: a system name and an output for its identifier; then one privilege of this
        // token is turned on. Not having it is not an error here.
        unsafe {
            let luid = &mut privileges.Privileges[0].Luid;
            if LookupPrivilegeValueW(ptr::null(), name, luid) != 0 {
                AdjustTokenPrivileges(token, 0, &privileges, 0, ptr::null_mut(), ptr::null_mut());
            }
        }
    }
    // SAFETY: opened above, closed once.
    unsafe { windows_sys::Win32::Foundation::CloseHandle(token) };
}

pub(super) fn basic(file: &File) -> Result<FILE_BASIC_INFO, Failure> {
    let mut basic = FILE_BASIC_INFO::default();
    // SAFETY: the handle is open and the structure has the size of this class.
    let done = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileBasicInfo,
            (&raw mut basic).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
    if done == 0 {
        return Err(last_error());
    }
    Ok(basic)
}

/// Sets the three times and the attributes.
pub(super) fn set_basic(
    file: &File,
    created: u64,
    modified: u64,
    accessed: u64,
    attributes: u32,
) -> Result<(), Failure> {
    let attributes = match attributes & SETTABLE {
        0 => FILE_ATTRIBUTE_NORMAL,
        attributes => attributes,
    };
    let basic = FILE_BASIC_INFO {
        CreationTime: created as i64,
        LastAccessTime: accessed as i64,
        LastWriteTime: modified as i64,
        ChangeTime: 0,
        FileAttributes: attributes,
    };
    bounded(|| {
        // SAFETY: the handle is open and the structure has the size of this class.
        let done = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileBasicInfo,
                (&raw const basic).cast(),
                size_of::<FILE_BASIC_INFO>() as u32,
            )
        };
        match done {
            0 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        }
    })
    .map_err(|error| failure(&error))
}

/// Deletes the file through its handle, opened with the right to delete: the name goes when
/// the handle is closed. A read-only file goes too; a running program does not.
pub(super) fn delete(file: &File) -> io::Result<()> {
    let disposition = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE
            | FILE_DISPOSITION_FLAG_FORCE_IMAGE_SECTION_CHECK,
    };
    // Waits for a holder of a lock on the handle, as one of others that only read may have.
    bounded(|| {
        // SAFETY: the handle is open and the structure has the size of this class.
        let done = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileDispositionInfoEx,
                (&raw const disposition).cast(),
                size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
            )
        };
        match done {
            0 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        }
    })
}

/// The size of an open file.
pub(super) fn size(file: &File) -> Result<u64, Failure> {
    let information = information(file)?;
    Ok((u64::from(information.nFileSizeHigh) << 32) | u64::from(information.nFileSizeLow))
}

/// The digest and length of the whole content of an open file, `Refused` when it is larger than
/// a container holds: that is told before reading, and again should it grow while read.
pub(super) fn digest(file: &mut File) -> Result<(Sha256, u64), Failure> {
    if size(file)? > MAX_FILE_BYTES {
        return Err(Failure::Refused);
    }
    let mut hasher = Hasher::new();
    file.seek(SeekFrom::Start(0))
        .map_err(|error| failure(&error))?;
    let mut block = vec![0; 64 * 1024];
    let mut size = 0;
    loop {
        // Each read on its own: a large file takes long to read with nobody in the way.
        match within(PATIENCE, || file.read(&mut block)) {
            Ok(0) => return Ok((Sha256(hasher.finalize().into()), size)),
            Ok(read) => {
                hasher.update(&block[..read]);
                size += read as u64;
                if size > MAX_FILE_BYTES {
                    return Err(Failure::Refused);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(failure(&error)),
        }
    }
}
