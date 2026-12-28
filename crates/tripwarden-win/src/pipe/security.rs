//! Who may open the pipe, who opened it, and who owns it.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;

use tripwarden_protocol::{Caller, UserId, Who};
use windows_sys::Win32::Foundation::{HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, DuplicateToken, GetTokenInformation,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, RevertToSelf, SECURITY_ATTRIBUTES,
    SecurityIdentification, TOKEN_DUPLICATE, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
    TokenElevation, TokenUser, WinBuiltinAdministratorsSid,
};
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, ImpersonateNamedPipeClient};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcess, OpenProcessToken, OpenThreadToken,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

pub(super) const SYSTEM: &str = "S-1-5-18";
pub(super) const ADMINISTRATORS: &str = "S-1-5-32-544";

/// No inheritance. Nothing for network logons and anonymous callers; everything for the system
/// and administrators; read and write, without creating instances, for interactive users. With no
/// entry for any package, AppContainers get nothing.
const DACL: &str = "D:P(D;;FA;;;NU)(D;;FA;;;AN)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019b;;;IU)";
/// Medium integrity, closed to lower ones for reading too: else they could take a connection.
const LABEL: &str = "S:(ML;;NWNRNX;;;ME)";

/// The security descriptor of the pipe.
pub(super) struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    pub(super) fn new() -> io::Result<Self> {
        // A server that is not the system, as in tests or by hand, must also grant itself the
        // right to create its own instances. The service gets exactly `DACL`.
        let user = own_user()?;
        let own = if user == SYSTEM {
            String::new()
        } else {
            format!("(A;;FA;;;{user})")
        };
        let text: Vec<u16> = format!("{DACL}{own}{LABEL}")
            .encode_utf16()
            .chain([0])
            .collect();
        let mut descriptor = ptr::null_mut();
        // SAFETY: the text is NUL-terminated; `descriptor` is released by `drop`.
        let done = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        check(done)?;
        Ok(Self(descriptor))
    }

    /// Valid as long as `self`.
    pub(super) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by the conversion, released once.
        unsafe { LocalFree(self.0) };
    }
}

fn check(done: i32) -> io::Result<()> {
    if done == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// # Safety
/// `handle` is null, or new and given to the caller.
unsafe fn owned(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the caller's promise.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// # Safety
/// `sid` points to a valid identifier.
unsafe fn sid_text(sid: PSID) -> io::Result<String> {
    let mut text = ptr::null_mut();
    // SAFETY: the caller's promise; `text` receives a string that `LocalFree` releases.
    check(unsafe { ConvertSidToStringSidW(sid, &mut text) })?;
    let mut length = 0;
    // SAFETY: the string is NUL-terminated; it is released once, after the copy.
    unsafe {
        while *text.add(length) != 0 {
            length += 1;
        }
        let result = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        Ok(result)
    }
}

/// The user of a token.
fn user_of(token: &OwnedHandle) -> io::Result<String> {
    // A TOKEN_USER and the longest SID fit; words for the alignment.
    let mut buffer = [0u64; 16];
    let mut length = 0;
    // SAFETY: the buffer is as long as stated.
    check(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut length,
        )
    })?;
    // SAFETY: the call filled the buffer with a TOKEN_USER, whose SID points inside it.
    unsafe { sid_text((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid) }
}

/// An administrator only when elevated and with the Administrators group enabled.
/// `token` is an impersonation token.
fn role_of(token: &OwnedHandle) -> io::Result<Caller> {
    let mut elevation = TOKEN_ELEVATION::default();
    let mut length = 0;
    // SAFETY: the structure receives what is asked for and is as long as stated.
    check(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&raw mut elevation).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut length,
        )
    })?;
    let mut sid = [0u64; 16];
    let mut size = size_of_val(&sid) as u32;
    // SAFETY: the buffer is as long as stated.
    check(unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            ptr::null_mut(),
            sid.as_mut_ptr().cast(),
            &mut size,
        )
    })?;
    let mut member = 0;
    // SAFETY: the token is open and the SID was just written.
    check(unsafe {
        CheckTokenMembership(token.as_raw_handle(), sid.as_mut_ptr().cast(), &mut member)
    })?;
    Ok(if elevation.TokenIsElevated != 0 && member != 0 {
        Caller::Administrator
    } else {
        Caller::User
    })
}

/// Ends the impersonation on every path.
struct Impersonation;

impl Drop for Impersonation {
    fn drop(&mut self) {
        // SAFETY: no arguments.
        if unsafe { RevertToSelf() } == 0 {
            // The thread would go on as the caller. Nothing that runs here can be trusted to
            // avoid it, so the process ends.
            std::process::abort();
        }
    }
}

/// The role and user in the token that Windows associates with the connection. Something must
/// have been read from the pipe before.
///
/// The caller chooses how Windows tracks its identity, and by default it is taken when the pipe
/// is opened: it is that of who opened it, not necessarily of the process that writes into it
/// later, which may have been handed the handle.
pub(super) fn client_role(pipe: HANDLE) -> io::Result<Who> {
    let token = {
        // SAFETY: the pipe is open and connected.
        check(unsafe { ImpersonateNamedPipeClient(pipe) })?;
        let _revert = Impersonation;
        let mut token = ptr::null_mut();
        // SAFETY: the pseudo handle of this thread; `token` receives a new handle. An anonymous
        // caller has no token to open, and the connection is refused.
        check(unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) })?;
        // SAFETY: the call succeeded, so the handle is new.
        unsafe { owned(token)? }
    };
    Ok(Who {
        caller: role_of(&token)?,
        user: user_of(&token).ok().map(UserId::new),
    })
}

fn process_token(process: HANDLE) -> io::Result<OwnedHandle> {
    let mut token = ptr::null_mut();
    // SAFETY: `process` is open or the pseudo handle; `token` receives a new handle.
    check(unsafe { OpenProcessToken(process, TOKEN_QUERY | TOKEN_DUPLICATE, &mut token) })?;
    // SAFETY: the call succeeded, so the handle is new.
    unsafe { owned(token) }
}

fn own_user() -> io::Result<String> {
    // SAFETY: the pseudo handle of this process needs no closing.
    user_of(&process_token(unsafe { GetCurrentProcess() })?)
}

/// The user and role of the process that opened the pipe, known before it has sent anything.
///
/// Only good to share out the connections: what a caller may do is decided by [`client_role`].
pub(super) fn client_account(pipe: HANDLE) -> io::Result<(String, Caller)> {
    let mut id = 0;
    // SAFETY: the pipe is open and `id` receives one value.
    check(unsafe { GetNamedPipeClientProcessId(pipe, &mut id) })?;
    // SAFETY: the handle is new, or null.
    let process = unsafe { owned(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, id))? };
    let token = process_token(process.as_raw_handle())?;
    let mut copy = ptr::null_mut();
    // SAFETY: the token allows duplication; `copy` receives a new handle.
    check(unsafe { DuplicateToken(token.as_raw_handle(), SecurityIdentification, &mut copy) })?;
    // SAFETY: the call succeeded, so the handle is new.
    let copy = unsafe { owned(copy)? };
    Ok((user_of(&token)?, role_of(&copy)?))
}

/// The owner of the object behind an open handle.
pub(super) fn owner(handle: HANDLE) -> io::Result<String> {
    let mut sid: PSID = ptr::null_mut();
    let mut descriptor = ptr::null_mut();
    // SAFETY: `sid` will point into `descriptor`, which is released below.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut sid,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    // SAFETY: the call succeeded, so both are valid until the release.
    let text = unsafe { sid_text(sid) };
    // SAFETY: allocated by the call above, released once.
    unsafe { LocalFree(descriptor) };
    text
}
