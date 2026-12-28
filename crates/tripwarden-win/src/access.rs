//! Security descriptors written as text, and whether an open file or folder can be trusted to
//! hold what only the system and administrators put there.

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::ptr;

use windows_sys::Win32::Foundation::{GENERIC_ALL, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
    INHERIT_ONLY_ACE, IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSID,
    WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_DELETE_CHILD, WRITE_DAC, WRITE_OWNER};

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
