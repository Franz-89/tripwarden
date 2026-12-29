//! Security descriptors written as text, and whether an open file or folder can be trusted to
//! hold what only the system and administrators put there.

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{GENERIC_ALL, GENERIC_WRITE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
    INHERIT_ONLY_ACE, IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSID,
    WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
    FILE_WRITE_EA, GetFinalPathNameByHandleW, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};

/// A security descriptor made from text, freed when dropped.
pub struct Descriptor(*mut c_void);

impl Descriptor {
    pub fn new(sddl: &str) -> io::Result<Self> {
        let sddl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let mut descriptor = ptr::null_mut();
        // SAFETY: a NUL-terminated string; `descriptor` receives memory freed on drop.
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if converted == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }

    /// Valid as long as `self`.
    pub fn as_ptr(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by the conversion, freed once.
        unsafe { LocalFree(self.0) };
    }
}

/// Whether the file or folder, opened with `READ_CONTROL`, belongs to the system or to
/// administrators and grants to others none of the rights in `forbidden`. With `u32::MAX` no
/// entry may grant anything to others.
pub fn trusted(object: &File, forbidden: u32) -> io::Result<bool> {
    belongs_and_grants(object, forbidden, None)
}

/// Whether someone who is neither the system nor an administrator can delete, rename or
/// replace this folder or what is in it, going by the folder itself; it must be opened with
/// `READ_CONTROL`. The root of a drive (`root`) can itself not be deleted or renamed. Folders
/// of Windows belong to its installer, which counts as the system.
pub fn replaceable(folder: &File, root: bool) -> io::Result<bool> {
    let mut forbidden = WRITE_DAC | WRITE_OWNER | FILE_DELETE_CHILD | GENERIC_ALL;
    if !root {
        forbidden |= DELETE;
    }
    let installer = Sid::new(TRUSTED_INSTALLER)?;
    Ok(!belongs_and_grants(folder, forbidden, Some(&installer))?)
}

/// Looks at the folders above `path` that exist, from the root down: each is safe to look
/// into only when the one above it has been found safe. A link is refused, and so is a folder
/// that an ordinary user can delete, rename or replace, unless `replaceable_above`.
pub fn check_above(path: &Path, replaceable_above: bool) -> Result<(), String> {
    let mut above: Vec<&Path> = path.ancestors().skip(1).collect();
    above.reverse();
    for (depth, folder) in above.into_iter().enumerate() {
        let failed =
            |error: io::Error| format!("{} cannot be looked at: {error}", folder.display());
        let opened = OpenOptions::new()
            .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(folder);
        let opened = match opened {
            Ok(opened) => opened,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(failed(error)),
        };
        let attributes = opened.metadata().map_err(failed)?.file_attributes();
        if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(format!("{} is a link", folder.display()));
        }
        // The root of a drive can be neither deleted nor renamed.
        if !replaceable_above && replaceable(&opened, depth == 0).map_err(failed)? {
            return Err(format!(
                "an ordinary user can delete, rename or replace {}; give a folder below those \
                 of the system",
                folder.display()
            ));
        }
    }
    Ok(())
}

/// The path of an open file or folder on a drive of this PC, as Windows has it.
pub fn final_path(object: &File) -> io::Result<PathBuf> {
    let mut buffer = vec![0u16; 32 * 1024];
    // SAFETY: the handle is open and the buffer is as long as stated.
    let length = unsafe {
        GetFinalPathNameByHandleW(
            object.as_raw_handle(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            0,
        )
    } as usize;
    if length == 0 {
        return Err(io::Error::last_os_error());
    }
    let path = buffer.get(..length).map(String::from_utf16);
    let path = path.and_then(Result::ok);
    // `\\?\C:\...`; anything else is not on a drive.
    path.as_deref()
        .and_then(|path| path.strip_prefix(r"\\?\"))
        .filter(|path| path.as_bytes().get(1) == Some(&b':'))
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::other("it is not on a drive of this PC"))
}

/// The rights that change a file or what is in a folder.
const CHANGING: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | FILE_DELETE_CHILD
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_WRITE
    | GENERIC_ALL;

/// The real path of `program`, when only the system, the installer of Windows and administrators
/// can change it, put something beside it or take the place of a folder above it. Then what an
/// administrator is asked to start from there is what was installed.
pub fn unchangeable(program: &Path) -> Result<PathBuf, String> {
    let open = |path: &Path, flags| {
        OpenOptions::new()
            .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | flags)
            .open(path)
    };
    let failed = |error: io::Error| format!("{} cannot be looked at: {error}", program.display());
    let path = final_path(&open(program, 0).map_err(failed)?).map_err(failed)?;
    check_above(&path, false)?;
    let folder = path.parent().ok_or("the program has no folder")?;
    let installer = Sid::new(TRUSTED_INSTALLER).map_err(failed)?;
    // Opened again only now that nobody else can put another in its place.
    for (object, flags) in [(folder, FILE_FLAG_BACKUP_SEMANTICS), (&*path, 0)] {
        let opened = open(object, flags).map_err(failed)?;
        let attributes = opened.metadata().map_err(failed)?.file_attributes();
        if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(format!("{} is a link", object.display()));
        }
        if !belongs_and_grants(&opened, CHANGING, Some(&installer)).map_err(failed)? {
            return Err(format!("an ordinary user can change {}", object.display()));
        }
    }
    Ok(path)
}

/// `NT SERVICE\TrustedInstaller`.
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

struct Sid(PSID);

impl Sid {
    fn new(text: &str) -> io::Result<Self> {
        let text: Vec<u16> = text.encode_utf16().chain([0]).collect();
        let mut sid = ptr::null_mut();
        // SAFETY: a NUL-terminated string; `sid` receives memory freed on drop.
        if unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut sid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(sid))
    }
}

impl Drop for Sid {
    fn drop(&mut self) {
        // SAFETY: allocated by the conversion, freed once.
        unsafe { LocalFree(self.0) };
    }
}

fn belongs_and_grants(object: &File, forbidden: u32, also: Option<&Sid>) -> io::Result<bool> {
    let mut owner: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut descriptor = ptr::null_mut();
    // SAFETY: the handle is open; `owner` and `dacl` point into `descriptor`, freed once below.
    let status = unsafe {
        GetSecurityInfo(
            object.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let trusted = |sid: PSID| {
        // SAFETY: `sid` points to an identifier inside the descriptor.
        unsafe {
            IsWellKnownSid(sid, WinLocalSystemSid) != 0
                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
                || also.is_some_and(|also| EqualSid(sid, also.0) != 0)
        }
    };
    // A missing list grants everything to everyone.
    let mut safe = !owner.is_null() && trusted(owner) && !dacl.is_null();
    if safe {
        // SAFETY: the list is valid; each entry asked for is within its count.
        unsafe {
            for index in 0..u32::from((*dacl).AceCount) {
                let mut ace = ptr::null_mut();
                if GetAce(dacl, index, &mut ace) == 0 {
                    safe = false;
                    break;
                }
                // Allowing entries (0) must name a trusted account, denying ones (1) only take
                // away; any other kind is not understood.
                let header = ace.cast::<ACE_HEADER>();
                safe = match (*header).AceType {
                    0 => {
                        let allowed = ace.cast::<ACCESS_ALLOWED_ACE>();
                        // An entry only for what is made inside says nothing of the folder
                        // itself, unless every right is forbidden.
                        let inherited_only = u32::from((*header).AceFlags) & INHERIT_ONLY_ACE != 0;
                        trusted((&raw mut (*allowed).SidStart).cast())
                            || (forbidden != u32::MAX
                                && (inherited_only || (*allowed).Mask & forbidden == 0))
                    }
                    kind => kind == 1,
                };
                if !safe {
                    break;
                }
            }
        }
    }
    // SAFETY: allocated by `GetSecurityInfo`, freed once.
    unsafe { LocalFree(descriptor) };
    Ok(safe)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_is_trusted_only_where_users_cannot_write() {
        let windows = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        let program = windows.join(r"System32\cmd.exe");
        let found = unchangeable(&program).unwrap();
        assert_eq!(
            found.to_string_lossy().to_lowercase(),
            program.to_string_lossy().to_lowercase()
        );

        // This test is somewhere the user builds.
        assert!(unchangeable(&std::env::current_exe().unwrap()).is_err());
        assert!(unchangeable(&windows.join("not-there.exe")).is_err());
        assert!(unchangeable(Path::new(r"\\.\pipe")).is_err());
    }

    #[test]
    fn a_right_to_write_is_enough_to_change_a_program() {
        let name = format!("tripwarden-access-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, "x").unwrap();
        let opened = OpenOptions::new()
            .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
            .open(&path)
            .unwrap();
        let safe = belongs_and_grants(&opened, CHANGING, None).unwrap();
        drop(opened);
        std::fs::remove_file(&path).unwrap();
        assert!(!safe);
    }
}
