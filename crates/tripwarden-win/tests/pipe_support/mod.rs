//! What the pipe tests need of Windows: raw handles to the pipe, other tokens, a false server.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use tripwarden_protocol::{Caller, Request, Response, read_hello, write_hello};
use tripwarden_win::pipe::{Client, ClientError, Handler, NewsSender};
use windows_sys::Win32::Foundation::{
    ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, GetSecurityInfo,
    SDDL_REVISION_1, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateRestrictedToken, DACL_SECURITY_INFORMATION, DuplicateTokenEx,
    GetTokenInformation, ImpersonateLoggedOnUser, LABEL_SECURITY_INFORMATION, PSID, RevertToSelf,
    SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES, SecurityImpersonation, SetTokenInformation,
    TOKEN_ALL_ACCESS, TOKEN_ELEVATION, TOKEN_MANDATORY_LABEL, TOKEN_USER, TokenElevation,
    TokenImpersonation, TokenIntegrityLevel, TokenOwner, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{ConnectNamedPipe, CreateNamedPipeW, PeekNamedPipe};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub const WAIT: Duration = Duration::from_secs(5);
/// Read and write without the right to create instances.
pub const CLIENT_ACCESS: u32 = 0x12_019B;
pub const GENERIC_READ: u32 = 0x8000_0000;
pub const READ_CONTROL: u32 = 0x2_0000;
pub const FILE_READ_ATTRIBUTES: u32 = 0x80;
pub const ADMINISTRATORS: &str = "S-1-5-32-544";

pub fn unique(what: &str) -> String {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    format!(
        r"\\.\pipe\tripwarden-test-{}-{number}-{what}",
        std::process::id()
    )
}

pub fn done(_: &Request, _: Caller) -> Response {
    Response::Done
}

/// Answers `Done` and keeps what it was asked.
pub struct Recorder {
    seen: mpsc::Sender<(Request, Caller)>,
    pub senders: Arc<Mutex<Vec<NewsSender>>>,
}

impl Recorder {
    pub fn new() -> (Self, mpsc::Receiver<(Request, Caller)>) {
        let (seen, receiver) = mpsc::channel();
        let senders = Arc::default();
        (Self { seen, senders }, receiver)
    }
}

impl Handler for Recorder {
    fn handle(&self, request: &Request, caller: Caller) -> Response {
        let _ = self.seen.send((request.clone(), caller));
        Response::Done
    }

    fn subscribed(&self, news: NewsSender) {
        self.senders.lock().unwrap().push(news);
    }
}

pub fn try_client(name: &str) -> Result<Client, ClientError> {
    Client::connect_expecting(name, &owner())
}

pub fn client(name: &str) -> Client {
    try_client(name).unwrap()
}

/// For what becomes possible a moment after something else: the server frees a place.
pub fn retry<T, E: std::fmt::Debug>(mut attempt: impl FnMut() -> Result<T, E>) -> T {
    let begun = Instant::now();
    loop {
        match attempt() {
            Ok(value) => return value,
            Err(error) if begun.elapsed() > WAIT => panic!("{error:?}"),
            Err(_) => thread::sleep(Duration::from_millis(20)),
        }
    }
}

/// Waits until the server has begun to send something that is not read yet.
pub fn sending(pipe: &File) {
    retry(|| {
        let mut available = 0;
        // SAFETY: the handle is open and only the number of waiting bytes is asked for.
        let done = unsafe {
            PeekNamedPipe(
                pipe.as_raw_handle(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                &mut available,
                ptr::null_mut(),
            )
        };
        if done != 0 && available > 0 {
            Ok(())
        } else {
            Err("nothing sent yet")
        }
    });
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn owned(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the handle is new and owned here.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// The pipe as a plain file, to send what a well-behaved client would not.
pub fn open(name: &str, access: u32) -> io::Result<File> {
    let name = wide(name);
    let begun = Instant::now();
    loop {
        // SAFETY: the name is NUL-terminated.
        let pipe = owned(unsafe {
            CreateFileW(
                name.as_ptr(),
                access,
                0,
                ptr::null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                ptr::null_mut(),
            )
        });
        match pipe {
            // A moment with no instance listening looks busy.
            Err(error)
                if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32)
                    && begun.elapsed() < WAIT =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            other => return other.map(File::from),
        }
    }
}

pub fn try_greeted(name: &str) -> Result<File, String> {
    let mut pipe = open(name, CLIENT_ACCESS).map_err(|error| error.to_string())?;
    write_hello(&mut pipe).map_err(|error| error.to_string())?;
    read_hello(&mut pipe).map_err(|error| error.to_string())?;
    Ok(pipe)
}

pub fn greeted(name: &str) -> File {
    try_greeted(name).unwrap()
}

/// Reads until the server closes; `false` if it sends something without end.
pub fn ended(pipe: &mut File) -> bool {
    let mut buffer = [0; 4096];
    for _ in 0..10_000 {
        match pipe.read(&mut buffer) {
            Ok(0) | Err(_) => return true,
            Ok(_) => {}
        }
    }
    false
}

pub fn denied(error: &ClientError) -> bool {
    matches!(error, ClientError::Io(error) if error.raw_os_error() == Some(5))
}

fn own_token() -> OwnedHandle {
    let mut token = ptr::null_mut();
    // SAFETY: `token` receives a new handle.
    let done = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut token) };
    assert_ne!(done, 0, "{}", io::Error::last_os_error());
    owned(token).unwrap()
}

fn information(token: &OwnedHandle, class: i32) -> [u64; 64] {
    let mut buffer = [0u64; 64];
    let mut length = 0;
    // SAFETY: the buffer is as long as stated and aligned for the structures.
    let done = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut length,
        )
    };
    assert_ne!(done, 0, "{}", io::Error::last_os_error());
    buffer
}

/// Whether the service takes these tests for an administrator.
pub fn administrator() -> bool {
    elevated() && member_of(ADMINISTRATORS)
}

fn elevated() -> bool {
    let token = own_token();
    let mut elevation = TOKEN_ELEVATION::default();
    let mut length = 0;
    // SAFETY: the structure is as long as stated; this class accepts no other length.
    let done = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&raw mut elevation).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut length,
        )
    };
    assert_ne!(done, 0, "{}", io::Error::last_os_error());
    elevation.TokenIsElevated != 0
}

/// A string returned by a conversion, released here.
///
/// # Safety
/// `text` is NUL-terminated and came from `LocalAlloc`.
unsafe fn take(text: *mut u16) -> String {
    let mut length = 0;
    // SAFETY: the caller's promise.
    unsafe {
        while *text.add(length) != 0 {
            length += 1;
        }
        let result = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        result
    }
}

/// # Safety
/// `sid` points to a valid identifier.
unsafe fn sid_text(sid: PSID) -> String {
    let mut text = ptr::null_mut();
    // SAFETY: the caller's promise; `text` receives a new string.
    unsafe {
        assert_ne!(ConvertSidToStringSidW(sid, &mut text), 0);
        take(text)
    }
}

pub fn user_sid() -> String {
    let buffer = information(&own_token(), TokenUser);
    // SAFETY: the buffer holds a TOKEN_USER, whose SID points inside it.
    unsafe { sid_text((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid) }
}

/// Who owns a pipe created by these tests: what the client is told to expect.
pub fn owner() -> String {
    // Read once, before any test puts on a token that may not open the one of the process.
    static OWNER: OnceLock<String> = OnceLock::new();
    OWNER.get_or_init(read_owner).clone()
}

fn read_owner() -> String {
    let buffer = information(&own_token(), TokenOwner);
    // SAFETY: the buffer starts with the pointer to the SID, which is inside it.
    unsafe { sid_text(*buffer.as_ptr().cast::<PSID>()) }
}

struct Sid(PSID);

impl Sid {
    fn new(text: &str) -> Self {
        let mut sid = ptr::null_mut();
        // SAFETY: the text is NUL-terminated and `sid` receives a new identifier.
        let done = unsafe { ConvertStringSidToSidW(wide(text).as_ptr(), &mut sid) };
        assert_ne!(done, 0);
        Self(sid)
    }
}

impl Drop for Sid {
    fn drop(&mut self) {
        // SAFETY: allocated by the conversion.
        unsafe { LocalFree(self.0) };
    }
}

pub fn interactive() -> bool {
    member_of("S-1-5-4")
}

/// Whether the group is enabled in the token of this thread.
fn member_of(group: &str) -> bool {
    let sid = Sid::new(group);
    let mut member = 0;
    // SAFETY: a null token stands for that of this thread.
    let done = unsafe { CheckTokenMembership(ptr::null_mut(), sid.0, &mut member) };
    done != 0 && member != 0
}

/// Another token, made from that of this process.
pub struct Token(OwnedHandle);

impl Token {
    /// With these groups, or this user, good for refusals only.
    pub fn without(sids: &[&str]) -> Self {
        let sids: Vec<Sid> = sids.iter().map(|sid| Sid::new(sid)).collect();
        let disabled: Vec<SID_AND_ATTRIBUTES> = sids
            .iter()
            .map(|sid| SID_AND_ATTRIBUTES {
                Sid: sid.0,
                Attributes: 0,
            })
            .collect();
        let own = own_token();
        let mut token = ptr::null_mut();
        // SAFETY: the list has the length given and its SIDs live through the call.
        let done = unsafe {
            CreateRestrictedToken(
                own.as_raw_handle(),
                0,
                disabled.len() as u32,
                disabled.as_ptr(),
                0,
                ptr::null(),
                0,
                ptr::null(),
                &mut token,
            )
        };
        assert_ne!(done, 0, "{}", io::Error::last_os_error());
        Self(owned(token).unwrap())
    }

    pub fn low_integrity() -> Self {
        let own = own_token();
        let mut token = ptr::null_mut();
        // SAFETY: `token` receives a new handle.
        let done = unsafe {
            DuplicateTokenEx(
                own.as_raw_handle(),
                TOKEN_ALL_ACCESS,
                ptr::null(),
                SecurityImpersonation,
                TokenImpersonation,
                &mut token,
            )
        };
        assert_ne!(done, 0, "{}", io::Error::last_os_error());
        let token = owned(token).unwrap();
        let low = Sid::new("S-1-16-4096");
        let label = TOKEN_MANDATORY_LABEL {
            Label: SID_AND_ATTRIBUTES {
                Sid: low.0,
                // SE_GROUP_INTEGRITY
                Attributes: 0x20,
            },
        };
        // SAFETY: the structure and the SID it points to live through the call; a SID with one
        // part takes 12 bytes.
        let done = unsafe {
            SetTokenInformation(
                token.as_raw_handle(),
                TokenIntegrityLevel,
                (&raw const label).cast(),
                size_of::<TOKEN_MANDATORY_LABEL>() as u32 + 12,
            )
        };
        assert_ne!(done, 0, "{}", io::Error::last_os_error());
        Self(token)
    }
}

/// Runs `body` with this thread acting under `token`.
pub fn as_token(token: &Token, body: impl FnOnce()) {
    owner();
    struct Back;
    impl Drop for Back {
        fn drop(&mut self) {
            // SAFETY: no arguments.
            assert_ne!(unsafe { RevertToSelf() }, 0);
        }
    }
    // SAFETY: the token is open.
    let done = unsafe { ImpersonateLoggedOnUser(token.0.as_raw_handle()) };
    assert_ne!(done, 0, "{}", io::Error::last_os_error());
    let _back = Back;
    body();
}

pub fn descriptor(pipe: &File) -> String {
    let what = DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION;
    let mut descriptor = ptr::null_mut();
    // SAFETY: only `descriptor` is asked for, and released below.
    let status = unsafe {
        GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_KERNEL_OBJECT,
            what,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    assert_eq!(status, 0);
    let mut text = ptr::null_mut();
    // SAFETY: the descriptor is valid; the string is released by `take`.
    unsafe {
        let done = ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            what,
            &mut text,
            ptr::null_mut(),
        );
        assert_ne!(done, 0);
        LocalFree(descriptor);
        take(text)
    }
}

fn instance(name: &str, flags: u32, attributes: *const SECURITY_ATTRIBUTES) -> io::Result<File> {
    let name = wide(name);
    // SAFETY: the name is NUL-terminated and `attributes` is null or valid.
    owned(unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | flags,
            0,
            255,
            4096,
            4096,
            0,
            attributes,
        )
    })
    .map(File::from)
}

pub fn another_instance(name: &str) -> io::Result<File> {
    instance(name, 0, ptr::null())
}

/// Someone who took the name, as themself and open to themself.
pub struct FakeServer(File);

impl FakeServer {
    pub fn new(name: &str) -> Self {
        // The owner is named, so that an elevated test does not give it to the administrators.
        let user = user_sid();
        let text = wide(&format!("O:{user}D:(A;;FA;;;{user})"));
        let mut descriptor = ptr::null_mut();
        // SAFETY: the text is NUL-terminated; the descriptor is released below.
        let done = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        assert_ne!(done, 0);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let pipe = instance(name, FILE_FLAG_FIRST_PIPE_INSTANCE, &attributes);
        // SAFETY: allocated by the conversion; the pipe has its own copy.
        unsafe { LocalFree(descriptor) };
        Self(pipe.unwrap())
    }

    fn connected(&self) {
        // SAFETY: a synchronous handle, so no overlapped structure.
        let done = unsafe { ConnectNamedPipe(self.0.as_raw_handle(), ptr::null_mut()) };
        let error = io::Error::last_os_error().raw_os_error();
        // Also when the client has already come, or come and gone.
        assert!(
            done != 0
                || error == Some(ERROR_PIPE_CONNECTED as i32)
                || error == Some(ERROR_NO_DATA as i32)
        );
    }

    /// A client connects, is greeted, and gets `bytes`.
    pub fn send(&mut self, bytes: &[u8]) {
        self.connected();
        read_hello(&mut self.0).unwrap();
        write_hello(&mut self.0).unwrap();
        self.0.write_all(bytes).unwrap();
    }

    /// Everything a client sent before leaving.
    pub fn received(mut self) -> Vec<u8> {
        self.connected();
        let mut bytes = Vec::new();
        let _ = self.0.read_to_end(&mut bytes);
        bytes
    }
}
