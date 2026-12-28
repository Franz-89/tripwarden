//! Who owns what this process makes. The programs that talk to the service trust its pipe only
//! when the system or the administrators own it; an administrator who runs the service by hand
//! would otherwise own it in person.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;

use windows_sys::Win32::Security::{
    CreateWellKnownSid, SECURITY_MAX_SID_SIZE, SetTokenInformation, TOKEN_ADJUST_DEFAULT,
    TOKEN_OWNER, TokenOwner, WinBuiltinAdministratorsSid,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Makes the administrators the owner of what this process creates from now on. Only the token
/// of this process changes. It needs an administrator.
pub(crate) fn administrators() -> io::Result<()> {
    let mut token = ptr::null_mut();
    // SAFETY: `token` receives a handle that is owned below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_DEFAULT, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the handle is new and owned here.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    // Aligned as the identifier it holds.
    let mut sid = [0u32; SECURITY_MAX_SID_SIZE as usize / 4];
    let mut size = SECURITY_MAX_SID_SIZE;
    // SAFETY: `sid` holds the number of bytes that `size` says.
    let made = unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            ptr::null_mut(),
            sid.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if made == 0 {
        return Err(io::Error::last_os_error());
    }
    let owner = TOKEN_OWNER {
        Owner: sid.as_mut_ptr().cast(),
    };
    // SAFETY: the handle is open; the structure and the identifier live across the call.
    let set = unsafe {
        SetTokenInformation(
            token.as_raw_handle(),
            TokenOwner,
            (&raw const owner).cast(),
            size_of::<TOKEN_OWNER>() as u32,
        )
    };
    if set == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
